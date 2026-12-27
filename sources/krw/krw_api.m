#import "krw_internal.h"
#import "krw_private.h"

#import <mach/mach_time.h>

static KRWContext *gContext;
static krw_log_block_t gLogger;
static NSString *gLastError = @"";
static const NSTimeInterval KRWDeinitQuiesceTimeout = 180.0;

static NSRecursiveLock *GlobalLock(void) {
    static NSRecursiveLock *lock;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        lock = [NSRecursiveLock new];
        lock.name = @"Terminus.krw";
    });
    return lock;
}

static BOOL IsCanonicalKernelAddress(uint64_t address) {
    // Accept real kernel logical addresses carrying an MTE tag in bits 59:56.
    // The unmodified tagged address is passed to the selected primitive.
    uint64_t normalized = address | 0x0f00000000000000ULL;
    return (normalized & 0xffff800000000000ULL) ==
        0xffff800000000000ULL;
}

static NSString *Hex64(uint64_t value) {
    return [NSString stringWithFormat:@"0x%016llx", value];
}

static uint64_t ElapsedMilliseconds(uint64_t startTicks) {
    if (!startTicks) return 0;
    static mach_timebase_info_data_t timebase;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        mach_timebase_info(&timebase);
    });
    uint64_t elapsedTicks = mach_absolute_time() - startTicks;
    __uint128_t nanoseconds = (__uint128_t)elapsedTicks * timebase.numer /
        timebase.denom;
    return (uint64_t)(nanoseconds / 1000000ULL);
}

static int SetError(KRWStatus status, NSString *message) {
    gLastError = [message copy] ?: @"unknown KRW error";
    if (gContext) {
        [gContext recordAPIEvent:[NSString stringWithFormat:
            @"KRW_API FAIL status=%ld %@", (long)status, gLastError]];
    } else if (gLogger) {
        gLogger(gLastError);
    }
    return (int)status;
}

static int ValidateBuffer(uint64_t address,
                          const void *buffer,
                          size_t size,
                          NSString *operation) {
    if (!gContext.universalPrimitiveActive) {
        return SetError(KRWStatusNotReady, @"KRW is not initialized");
    }
    if (size == 0) return KRWStatusOK;
    if (!buffer) {
        return SetError(KRWStatusInvalidArgument,
            [NSString stringWithFormat:@"%@ buffer is null", operation]);
    }

    uint64_t end = 0;
    if (!IsCanonicalKernelAddress(address) ||
        __builtin_add_overflow(address, (uint64_t)size - 1, &end) ||
        !IsCanonicalKernelAddress(end)) {
        return SetError(KRWStatusOutOfRange,
            [NSString stringWithFormat:
                @"%@ range %@+0x%zx is not canonical kernel memory",
                operation, Hex64(address), size]);
    }
    return KRWStatusOK;
}

int krw_init(krw_log_block_t logger) {
    uint64_t start = mach_absolute_time();
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        if (logger) gLogger = [logger copy];
        if (!gContext) {
            gContext = [[KRWContext alloc] initWithLogger:gLogger];
        }

        NSError *error = nil;
        if (![gContext initializeWithError:&error]) {
            return SetError(KRWStatusPrimitiveFailed,
                error.localizedDescription ?: gContext.lastError);
        }
        if (gContext.staged) {
            gLastError = @"slide cached by the KASLR-only run";
            [gContext recordAPIEvent:[NSString stringWithFormat:
                @"KRW_API INIT staged elapsed_ms=%llu",
                ElapsedMilliseconds(start)]];
            return KRWStatusSlideStaged;
        }
        if (!gContext.ready) {
            return SetError(KRWStatusNotReady,
                            @"KRW initialization returned not-ready");
        }

        if (![gContext activateUniversalPrimitiveWithError:&error]) {
            NSString *message = error.localizedDescription ?:
                gContext.lastError ?: @"KRW primitive activation failed";
            NSError *cleanupError = nil;
            [gContext quiesceTransportWithTimeout:KRWDeinitQuiesceTimeout
                                           error:&cleanupError];
            if (![gContext teardownWithError:&cleanupError] && cleanupError) {
                message = [message stringByAppendingFormat:@"; cleanup: %@",
                    cleanupError.localizedDescription];
            }
            gContext.ready = NO;
            gContext = nil;
            return SetError(KRWStatusPrimitiveFailed, message);
        }

        gLastError = @"";
        [gContext recordAPIEvent:[NSString stringWithFormat:
            @"KRW_API INIT ready slide=%@ base=%@ elapsed_ms=%llu",
            Hex64(gContext.slide), Hex64(gContext.runtimeKernelBase),
            ElapsedMilliseconds(start)]];
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_deinit(void) {
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        if (gContext) {
            [gContext recordAPIEvent:@"KRW_API DEINIT BEGIN"];
            if (gContext.isBulkReadSessionActive) {
                NSError *bulkError = nil;
                if (![gContext endBulkReadSessionWithError:&bulkError]) {
                    return SetError(KRWStatusPrimitiveFailed,
                        [NSString stringWithFormat:
                            @"bulk cleanup before deinit failed: %@",
                            bulkError.localizedDescription ?:
                                @"cache-pointer cleanup failed"]);
                }
            }
            NSError *quiesceError = nil;
            if (![gContext
                    quiesceTransportWithTimeout:KRWDeinitQuiesceTimeout
                                          error:&quiesceError]) {
                return SetError(KRWStatusPrimitiveFailed,
                    [NSString stringWithFormat:
                        @"transport quiesce before deinit failed: %@",
                        quiesceError.localizedDescription ?:
                            @"ANE unload drain failed"]);
            }
            NSError *error = nil;
            if (![gContext teardownWithError:&error]) {
                return SetError(KRWStatusPrimitiveFailed,
                    error.localizedDescription ?: @"KRW teardown failed");
            }
            gContext.ready = NO;
        }
        gContext = nil;
        gLogger = nil;
        gLastError = @"";
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kreadbuf(uint64_t address, void *output, size_t size) {
    uint64_t start = mach_absolute_time();
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        int status = ValidateBuffer(address, output, size, @"kreadbuf");
        if (status != KRWStatusOK || size == 0) return status;

        NSError *error = nil;
        if (![gContext readAtAddress:address output:output size:size
                               error:&error]) {
            return SetError(KRWStatusPrimitiveFailed,
                [NSString stringWithFormat:@"kreadbuf %@ failed: %@",
                    Hex64(address),
                    error.localizedDescription ?: gContext.lastError]);
        }
        gLastError = @"";
        [gContext recordAPIEvent:[NSString stringWithFormat:
            @"KRW_API kreadbuf PASS address=%@ size=0x%zx elapsed_ms=%llu",
            Hex64(address), size, ElapsedMilliseconds(start)]];
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kwritebuf(uint64_t address, const void *input, size_t size) {
    uint64_t start = mach_absolute_time();
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        int status = ValidateBuffer(address, input, size, @"kwritebuf");
        if (status != KRWStatusOK || size == 0) return status;

        NSError *error = nil;
        if (![gContext writeAtAddress:address input:input size:size
                                error:&error]) {
            return SetError(KRWStatusPrimitiveFailed,
                [NSString stringWithFormat:@"kwritebuf %@ failed: %@",
                    Hex64(address),
                    error.localizedDescription ?: gContext.lastError]);
        }
        gLastError = @"";
        [gContext recordAPIEvent:[NSString stringWithFormat:
            @"KRW_API kwritebuf PASS address=%@ size=0x%zx elapsed_ms=%llu",
            Hex64(address), size, ElapsedMilliseconds(start)]];
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

BOOL krw_is_ready(void) {
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        return gContext.universalPrimitiveActive;
    } @finally {
        [lock unlock];
    }
}

KRWInfo krw_info(void) {
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        KRWInfo info = {0};
        if (!gContext.universalPrimitiveActive) return info;
        info.kernelSlide = gContext.slide;
        info.kernelBase = gContext.runtimeKernelBase;
        return info;
    } @finally {
        [lock unlock];
    }
}

NSString *krw_last_error(void) {
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        return [gLastError copy] ?: @"";
    } @finally {
        [lock unlock];
    }
}

#pragma mark - Bundled demo operations

int krw_kread_bulk_session_begin(void) {
    uint64_t start = mach_absolute_time();
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        if (!gContext.universalPrimitiveActive) {
            return SetError(KRWStatusNotReady,
                @"bulk session requested before KRW initialization");
        }
        if ([gContext supportsStableSocketCarrier]) {
            return SetError(KRWStatusInvalidArgument,
                @"bulk ANE session is unavailable with the socket primitive");
        }
        NSError *error = nil;
        if (![gContext beginBulkReadSessionWithError:&error]) {
            return SetError(KRWStatusPrimitiveFailed,
                error.localizedDescription ?: @"bulk session begin failed");
        }
        gLastError = @"";
        [gContext recordAPIEvent:[NSString stringWithFormat:
            @"KRW_API bulk_session_begin PASS elapsed_ms=%llu",
            ElapsedMilliseconds(start)]];
        [gContext setSuppressLogging:YES];
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kread_bulk_session_end(void) {
    uint64_t start = mach_absolute_time();
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        if (!gContext) {
            return SetError(KRWStatusNotReady,
                @"bulk cleanup requested without a context");
        }
        NSError *error = nil;
        if (![gContext endBulkReadSessionWithError:&error]) {
            return SetError(KRWStatusPrimitiveFailed,
                error.localizedDescription ?: @"bulk session cleanup failed");
        }
        gLastError = @"";
        [gContext recordAPIEvent:[NSString stringWithFormat:
            @"KRW_API bulk_session_end PASS elapsed_ms=%llu",
            ElapsedMilliseconds(start)]];
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kmax64(uint64_t address, uint64_t value) {
    uint64_t start = mach_absolute_time();
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        if (!gContext.universalPrimitiveActive) {
            return SetError(KRWStatusNotReady, @"kmax64 before krw_init");
        }
        if ([gContext supportsStableSocketCarrier]) {
            return SetError(KRWStatusInvalidArgument,
                @"atomic kmax64 is unavailable after ANE stops");
        }
        NSError *error = nil;
        if (![gContext write64MaxAtAddress:address value:value
                                loadResult:NULL error:&error]) {
            return SetError(KRWStatusPrimitiveFailed,
                [NSString stringWithFormat:@"kmax64 %@ failed: %@",
                    Hex64(address),
                    error.localizedDescription ?: gContext.lastError]);
        }
        gLastError = @"";
        [gContext recordAPIEvent:[NSString stringWithFormat:
            @"KRW_API kmax64 PASS address=%@ value=%@ elapsed_ms=%llu",
            Hex64(address), Hex64(value), ElapsedMilliseconds(start)]];
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kwrite64_exact(uint64_t address, uint64_t value) {
    uint64_t start = mach_absolute_time();
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        if (!gContext.universalPrimitiveActive) {
            return SetError(KRWStatusNotReady, @"kwrite64_exact before krw_init");
        }
        if ([gContext supportsStableSocketCarrier]) {
            return krw_kwritebuf(address, &value, sizeof(value));
        }
        NSError *error = nil;
        if (![gContext write64ExactAtAddress:address value:value error:&error]) {
            return SetError(KRWStatusPrimitiveFailed,
                [NSString stringWithFormat:@"kwrite64_exact %@ failed: %@",
                    Hex64(address),
                    error.localizedDescription ?: gContext.lastError]);
        }
        gLastError = @"";
        [gContext recordAPIEvent:[NSString stringWithFormat:
            @"KRW_API kwrite64_exact PASS address=%@ value=%@ elapsed_ms=%llu",
            Hex64(address), Hex64(value), ElapsedMilliseconds(start)]];
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_transport_quiesce(uint32_t timeout_ms) {
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        if (!gContext) {
            return SetError(KRWStatusNotReady,
                @"transport quiesce requested without a context");
        }
        NSError *error = nil;
        NSTimeInterval timeout = (NSTimeInterval)timeout_ms / 1000.0;
        if (![gContext quiesceTransportWithTimeout:timeout error:&error]) {
            return SetError(KRWStatusPrimitiveFailed,
                error.localizedDescription ?: @"ANE unload drain failed");
        }
        gLastError = @"";
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kwrite64_observed(uint64_t address, uint64_t value) {
    uint64_t start = mach_absolute_time();
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        int status = ValidateBuffer(address, &value, sizeof(value),
                                    @"kwrite64_observed");
        if (status != KRWStatusOK) return status;
        if ((address & 7) != 0) {
            return SetError(KRWStatusInvalidArgument,
                @"kwrite64_observed requires an aligned qword");
        }
        if (!gContext.isBulkReadSessionActive) {
            return SetError(KRWStatusNotReady,
                @"kwrite64_observed requires an open bulk session");
        }
        NSError *error = nil;
        if (![gContext observedWrite64AtAddress:address value:value
                                          error:&error]) {
            return SetError(KRWStatusPrimitiveFailed,
                [NSString stringWithFormat:
                    @"kwrite64_observed %@ failed: %@", Hex64(address),
                    error.localizedDescription ?: gContext.lastError]);
        }
        gLastError = @"";
        [gContext recordAPIEvent:[NSString stringWithFormat:
            @"KRW_API kwrite64_observed PASS address=%@ elapsed_ms=%llu",
            Hex64(address), ElapsedMilliseconds(start)]];
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}
