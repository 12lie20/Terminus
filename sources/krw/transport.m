#import "transport.h"

#import <dlfcn.h>
#import <objc/message.h>
#import <sys/sysctl.h>
#import <unistd.h>

static NSString *const KRWTransportErrorDomain = @"com.0xjohnny.krw.transport";
static const NSUInteger KRWLoadRetryLimit = 5;
static const NSUInteger KRWPendingUnloadHighWater = 4;
static const useconds_t KRWLoadRetryDelayUS = 400 * 1000;
static const int64_t KRWUnloadDelayNS = 1500 * NSEC_PER_MSEC;
static const NSTimeInterval KRWLoadAdmissionTimeout = 30.0;
static const NSTimeInterval KRWCloneLoadTimeout = 60.0;
/*
 * This is the tiny compiler-service envelope used by the proven H14 clone
 * transport.  The only architecture-bearing payload is the single "h14g"
 * token; KRWH12CloneMLIR retargets it to "h12g" before giving the package to
 * ANECompilerService.  The compiler output is not used.  Compilation exists
 * only to make the service copy the sibling carrier into aned's trusted clone
 * directory, from which the carrier is loaded without a client sandbox token.
 */
static NSString *const KRWCloneMLIRBase64 =
    @"TUzvUg1NTElSMjIuMC4wZ2l0AAEfBQMHBwMHHQUJAQkLDxMXA7OVEwOVDw8PDwsLCwsLjwuPCw/zCwsPCwsPCw8LCwsLCwsL"
    @"GwsLEwsLCwsLCwsLCwsTCwsLDwsLHwsPCwcTCxsLEzMLMwsLDzMLCwsLFwsDEw8jCw8HEw8PGwLGBREFABEBBR2PkREBAQUN"
    @"DQkFDwURBRMlC0EBAAAAAAAAAEAAAAAAAAAAAQAAAAAAAAABAAAAAAAAAAUVJQtBABAAAAAAAABAAAAAAAAAAEAAAAAAAAAA"
    @"AgAAAAAAAAAFFxEFAQM7HwEhIyUZJykrLS8BMQEzNTc5Oz0/GUFDRQdHAUkbSwFNAU8bUQFTAVUDV1lbA10HX2FjB2VnaWtt"
    @"AQUZBRsRAR0FHQUfEQ0BBSERAQ0FIwUlBScFKQUrAQEFLREB6PE5BgUvBTERB4ICBTMFNQU3BTkFOwU9BT8FQQVDBUURASID"
    @"BUcFSQVLEQEJBU0FTxEBEIDABkAFUREPAQVTHwMDc3UFVQMFd3mDhQVXAQV7fwMLCQsNAw99ERMVFwVZAwsJCw0DD4ERExUX"
    @"BVsFXQEDhwMLCQsNAw+JERMVFwVfDREFYQVjF5OqAwEFZQEKBBsJBQICBQUJAQkBBgQJGwMRBwEKAgECBAUFAwMDAwRVBQFR"
    @"bx0BBwRDAwEFA1EFcQMHBC0DBwsFBwUHBQAFBgUDAwUBAwcEBQMFBgMBBQEAKhVn8gMFKTcPNTUNER8vGTspMS1PVys3MzVL"
    @"Qz0fLy8pHQoCJS81QTMZNT8LEQ0LFxkPCQsPEQltcHMAYnVpbHRpbgBtb2R1bGUAZnVuYwBhZGQAcmV0dXJuAGVsZW1lbnRU"
    @"eXBlAGludGVybGVhdmUAbmFtZQBzaGFwZQBzdHJpZGVzAGgxNGcAbXBzLmFkZFVuaXF1ZUlkVG9NTElSTG9jYXRpb25zAG1w"
    @"cy5hbGxvd2VkQ29tcHV0ZURldmljZXMAbXBzLmFuZUFyY2gAbXBzLmFuZUJvbmRlZENvbXBpbGVNb2RlAG1wcy5hbmVDb21w"
    @"aWxlclNwYXRpYWxTcGxpdHRpbmcAbXBzLmFuZUVuYWJsZUZXVG9GV1NpZ25hbABtcHMuYW5lRW5hYmxlTGF0ZUxhdGNoAG1w"
    @"cy5hbmVSZWdpb25zU0hBADdERjY4ODIyMjk5Q0NFRTRBNDgxOUMyNDc0Njc3OEFBMUZENDA2MENBMUNBQkEwNkQ1M0I0MzAw"
    @"NzQyMjNCQTJfRTNCMEM0NDI5OEZDMUMxNDlBRkJGNEM4OTk2RkI5MjQyN0FFNDFFNDY0OUI5MzRDQTQ5NTk5MUI3ODUyQjg1"
    @"NQBtcHMuY2FsbGFibGVzAG1wcy5jb21waWxlck9wdGlvbnMAbXBzLmRldmljZUFyY2hpdGVjdHVyZQBtcHMuZGV2aWNlR1BV"
    @"Q29yZUNvdW50AG1wcy5kZXZpY2VUeXBlAG1wcy5lbmFibGVBTkVDSFdSYW5rUHJvbW90aW9uAG1wcy5lbmFibGVBTkVDVmFs"
    @"aWRhdGlvbldvcmtmbG93AG1wcy5lbmFibGVDb21waWxlUmVzb3VyY2VzRm9yUGFja2FnZQBtcHMuZW5hYmxlTUxJUkRpYWdu"
    @"b3N0aWNzAG1wcy5lbmFibGVQYXJhbGxlbEVuY29kZQBtcHMuZW5hYmxlU2hhcGVFcXVpdmFsZW5jZQBtcHMuaW5jbHVkZURl"
    @"YnVnSW5mbwBtcHMubWF4aW11bU51bWJlck9mUGFyYWxsZWxFbmNvZGluZ1JlZ2lvbnMAbXBzLm1pbmltdW1OdW1iZXJPZk9w"
    @"c0luUGFyYWxsZWxSZWdpb24AbXBzLm9wdGltaXphdGlvbkxldmVsAG1wcy5vcHRpbWl6YXRpb25Qcm9maWxlAG1wcy5wcmVm"
    @"ZXJyZWREZXZpY2UAbXBzLnJlZHVjZWRQcmVjaXNpb25GYXN0TWF0aABtcHMuc2RrSW5mbwBtcHMuc2hhcGVGdW5jdGlvbkNv"
    @"dW50AG1wcy51c2VBTkVMTElSAGlvX2luZm8AaW5wdXQAbWFpbl9BTkVfcmVnaW9uXzBfMF9fYXJnMABtYWluX0FORV9yZWdp"
    @"b25fMF8wX19hcmcxAG91dHB1dABtYWluX0FORV9yZWdpb25fMF8wX19vdXQ6MABtYWluX0FORV9yZWdpb25fMF8wAHoAKG1w"
    @"c0ZpbGVMb2MpOiAvQXBwbGVJbnRlcm5hbC9MaWJyYXJ5L0J1aWxkUm9vdHMvNH5DYXg0dWdDckhmMWtCODVGS2hvMXRZbDhh"
    @"UURiVmJHZ2pudmNUMmcvTGlicmFyeS9DYWNoZXMvY29tLmFwcGxlLnhicy9UZW1wb3JhcnlEaXJlY3RvcnkuSDZKN2cwL1Nv"
    @"dXJjZXMvTWV0YWxQZXJmb3JtYW5jZVNoYWRlcnNHcmFwaC9tcHNncmFwaC9NZXRhbFBlcmZvcm1hbmNlU2hhZGVyc0dyYXBo"
    @"L0NvcmUvRmlsZXMvTVBTR3JhcGhVdGlsaXRpZXMubW0ACBUFBQEBCwGLAY0B";

static BOOL KRWNeedsLegacyMPSDialectVersion(void);

static NSData *KRWH12CloneMLIR(void) {
    static NSData *mlir;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSData *decoded = [[NSData alloc]
            initWithBase64EncodedString:KRWCloneMLIRBase64 options:0];
        NSMutableData *retargeted = [decoded mutableCopy];
        NSData *oldArchitecture = [@"h14g"
            dataUsingEncoding:NSASCIIStringEncoding];
        NSRange range = [retargeted rangeOfData:oldArchitecture options:0
                                          range:NSMakeRange(0,
                                              retargeted.length)];
        if (decoded.length == 1917 && range.location != NSNotFound) {
            const char replacement[] = "h12g";
            [retargeted replaceBytesInRange:range
                                  withBytes:replacement
                                     length:sizeof(replacement) - 1];
            if (KRWNeedsLegacyMPSDialectVersion() &&
                retargeted.length > 0x1b) {
                uint8_t *bytes = retargeted.mutableBytes;
                if (bytes[0x1b] == 0x1d) {
                    // MPS dialect 1.3.14 (patch varint 0x1d) -> 1.3.13
                    // (0x1b). The 24A446 compiler rejects newer versions.
                    bytes[0x1b] = 0x1b;
                }
            }
            mlir = [retargeted copy];
        }
    });
    return mlir;
}

static NSString *KRWSysctlString(const char *name) {
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size == 0) {
        return nil;
    }
    NSMutableData *data = [NSMutableData dataWithLength:size];
    if (sysctlbyname(name, data.mutableBytes, &size, NULL, 0) != 0) {
        return nil;
    }
    const char *bytes = data.bytes;
    if (!bytes || bytes[0] == '\0') return nil;
    return [NSString stringWithUTF8String:bytes];
}

static BOOL KRWNeedsH12CloneTransport(void) {
    NSString *machine = KRWSysctlString("hw.machine");
    NSString *build = KRWSysctlString("kern.osversion");
    // A13 H12 targets need the compiler-clone route: the direct precompiled
    // loader rejects their carrier at program create.
    return ([machine isEqualToString:@"iPhone12,1"] &&
            [build isEqualToString:@"24B156"]) ||
        ([machine isEqualToString:@"iPhone12,3"] &&
         [build isEqualToString:@"24B156"]) ||
        ([machine isEqualToString:@"iPhone12,8"] &&
         ([build isEqualToString:@"24A446"] ||
          [build isEqualToString:@"24B156"]));
}

static BOOL KRWNeedsLegacyMPSDialectVersion(void) {
    // 24A446's ANE compiler ships the MPS dialect at 1.3.13; the pinned
    // envelope was emitted against 1.3.14 and is rejected as too new.
    return [KRWSysctlString("hw.machine") isEqualToString:@"iPhone12,8"] &&
        [KRWSysctlString("kern.osversion") isEqualToString:@"24A446"];
}

static NSString *KRWModelOperationName(KRWModelOperation operation) {
    switch (operation) {
        case KRWModelOperationZero: return @"zero";
        case KRWModelOperationMaximum: return @"max";
        case KRWModelOperationExactWrite: return @"exact";
        case KRWModelOperationRead: return @"read";
    }
    return nil;
}

@interface KRWModelUnloadTicket : NSObject
@property(nonatomic, strong) id model;
@property(nonatomic, strong) NSDictionary *options;
@property(nonatomic, strong) NSData *data;
@property(nonatomic, strong) NSURL *url;
@property(nonatomic) NSUInteger sequence;
@property(nonatomic) KRWModelOperation operation;
@property(nonatomic) BOOL claimed;
@end

@implementation KRWModelUnloadTicket
@end

@interface KRWModelLoadResult ()
@property(nonatomic, strong, nullable) KRWModelUnloadTicket *unloadTicket;
@end

@implementation KRWModelLoadResult
@end

static NSString *KRWErrorChain(NSError *error) {
    if (!error) return @"none";
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    NSMutableSet<NSValue *> *seen = [NSMutableSet set];
    NSError *cursor = error;
    while (cursor &&
           ![seen containsObject:[NSValue valueWithNonretainedObject:cursor]]) {
        [seen addObject:[NSValue valueWithNonretainedObject:cursor]];
        [parts addObject:[NSString stringWithFormat:@"%@:%ld %@",
            cursor.domain, (long)cursor.code,
            cursor.localizedDescription ?: @"no-description"]];
        id next = cursor.userInfo[NSUnderlyingErrorKey];
        cursor = [next isKindOfClass:NSError.class] ? next : nil;
    }
    return [parts componentsJoinedByString:@" -> "];
}

static BOOL KRWIsTransientResourceError(NSError *error) {
    NSMutableSet<NSValue *> *seen = [NSMutableSet set];
    NSError *cursor = error;
    while (cursor &&
           ![seen containsObject:[NSValue valueWithNonretainedObject:cursor]]) {
        [seen addObject:[NSValue valueWithNonretainedObject:cursor]];
        if ([cursor.domain isEqualToString:@"com.apple.appleneuralengine"] &&
            (cursor.code == 54 || cursor.code == 6)) {
            // 54 is the pinned transient resource error. 6 is the
            // createProgramInstance refusal observed on 24B156 when the
            // larger H12 read carrier arrives while zero-carrier programs
            // are still inside their post-load unload window.
            return YES;
        }
        id next = cursor.userInfo[NSUnderlyingErrorKey];
        cursor = [next isKindOfClass:NSError.class] ? next : nil;
    }
    return NO;
}

static BOOL KRWIsReadPostStoreReject(NSError *error) {
    // This exact ANE response follows a completed malformed read store on
    // 24B156. The caller still checks the copied value and relay change,
    // then restores the relay before accepting the kernel read.
    return [error.domain isEqualToString:@"com.apple.appleneuralengine"] &&
        error.code == 6 &&
        [error.userInfo[@"_ANEErrorUnderlyingStatus"] isKindOfClass:NSNumber.class] &&
        [error.userInfo[@"_ANEErrorUnderlyingStatus"] unsignedIntValue] == 2 &&
        [error.userInfo[@"_ANEErrorLoadStage"] isKindOfClass:NSNumber.class] &&
        [error.userInfo[@"_ANEErrorLoadStage"] unsignedIntValue] == 4;
}

static void KRWRemoveHeldObject(NSMutableArray *objects, id object) {
    NSUInteger index = [objects indexOfObjectIdenticalTo:object];
    if (index != NSNotFound) [objects removeObjectAtIndex:index];
}

static NSError *KRWTransportError(NSInteger code, NSString *description) {
    return [NSError errorWithDomain:KRWTransportErrorDomain code:code
        userInfo:@{NSLocalizedDescriptionKey: description ?: @"ANE transport error"}];
}

static id KRWSafeValue(id object, NSString *key) {
    if (!object || key.length == 0) return nil;
    @try {
        return [object valueForKey:key];
    } @catch (__unused NSException *exception) {
        return nil;
    }
}

static BOOL KRWHydrateClonedModel(
    id model, NSDictionary *attributes, uint64_t programHandle,
    uint64_t intermediateHandle, char queueDepth, uint32_t numInputs,
    uint32_t numOutputs, NSString *cacheIdentifier) {
    Class controllerClass = NSClassFromString(@"_ANEDeviceController");
    Class programClass = NSClassFromString(@"_ANEProgramForEvaluation");
    Class mapperClass = NSClassFromString(@"_ANEProgramIOSurfacesMapper");
    SEL updateSelector = NSSelectorFromString(
        @"updateModelAttributes:state:programHandle:intermediateBufferHandle:queueDepth:numInputs:numOutputs:");
    SEL controllerSelector =
        NSSelectorFromString(@"controllerWithProgramHandle:");
    SEL programSelector = NSSelectorFromString(
        @"programWithController:intermediateBufferHandle:queueDepth:");
    SEL mapperSelector = NSSelectorFromString(@"mapperWithController:");
    SEL setProgramSelector = NSSelectorFromString(@"setProgram:");
    SEL setMapperSelector = NSSelectorFromString(@"setMapper:");
    SEL setCacheSelector =
        NSSelectorFromString(@"setCacheURLIdentifier:");
    if (!controllerClass || !programClass || !mapperClass ||
        ![model respondsToSelector:updateSelector] ||
        ![model respondsToSelector:setProgramSelector] ||
        ![model respondsToSelector:setMapperSelector]) {
        return NO;
    }

    void (*update)(id, SEL, id, uint64_t, uint64_t, uint64_t, char,
                   uint32_t, uint32_t) =
        (void (*)(id, SEL, id, uint64_t, uint64_t, uint64_t, char,
                  uint32_t, uint32_t))objc_msgSend;
    update(model, updateSelector, attributes ?: @{}, 3, programHandle,
           intermediateHandle, queueDepth, numInputs, numOutputs);
    if ([model respondsToSelector:setCacheSelector]) {
        ((void (*)(id, SEL, id))objc_msgSend)(
            model, setCacheSelector, cacheIdentifier);
    }

    id controller = ((id (*)(id, SEL, uint64_t))objc_msgSend)(
        controllerClass, controllerSelector, programHandle);
    id program = ((id (*)(id, SEL, id, uint64_t, char))objc_msgSend)(
        programClass, programSelector, controller, intermediateHandle,
        queueDepth);
    id mapper = ((id (*)(id, SEL, id))objc_msgSend)(
        mapperClass, mapperSelector, controller);
    if (!controller || !program || !mapper) return NO;
    ((void (*)(id, SEL, id))objc_msgSend)(
        model, setProgramSelector, program);
    ((void (*)(id, SEL, id))objc_msgSend)(
        model, setMapperSelector, mapper);
    return YES;
}

static BOOL KRWDirectLoadClonedModel(
    id connection, id model, NSDictionary *options, unsigned int qos,
    NSError **resultError, NSException **resultException,
    uint64_t *resultHandle, uint32_t *resultNumInputs,
    uint32_t *resultNumOutputs) {
    SEL selector = NSSelectorFromString(
        @"loadModel:sandboxExtension:options:qos:withReply:");
    if (!connection || ![connection respondsToSelector:selector]) {
        if (resultError) {
            *resultError = KRWTransportError(
                21, @"aned clone connection lacks direct-load selector");
        }
        return NO;
    }

    __block BOOL success = NO;
    __block BOOL hydrated = NO;
    __block NSError *replyError = nil;
    __block uint64_t programHandle = 0;
    __block uint32_t numInputs = 0;
    __block uint32_t numOutputs = 0;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    void (^reply)(BOOL, NSDictionary *, uint64_t, uint64_t, char,
                  unsigned int, unsigned int, NSString *, NSError *) =
        ^(BOOL ok, NSDictionary *attributes, uint64_t handle,
          uint64_t intermediateHandle, char queueDepth,
          unsigned int inputs, unsigned int outputs,
          NSString *cacheIdentifier, NSError *error) {
            success = ok;
            replyError = error;
            programHandle = handle;
            numInputs = inputs;
            numOutputs = outputs;
            if (ok) {
                hydrated = KRWHydrateClonedModel(
                    model, attributes, handle, intermediateHandle,
                    queueDepth, inputs, outputs, cacheIdentifier);
            }
            dispatch_semaphore_signal(done);
        };

    NSException *caught = nil;
    @try {
        ((void (*)(id, SEL, id, id, NSDictionary *, unsigned int, id))
            objc_msgSend)(connection, selector, model, nil, options, qos,
                          reply);
    } @catch (NSException *exception) {
        caught = exception;
    }
    long waitResult = caught ? 0 : dispatch_semaphore_wait(
        done, dispatch_time(DISPATCH_TIME_NOW,
            (int64_t)(KRWCloneLoadTimeout * NSEC_PER_SEC)));
    if (caught) {
        if (resultException) *resultException = caught;
        return NO;
    }
    if (waitResult != 0) {
        replyError = KRWTransportError(22,
            @"timed out waiting for direct clone load reply");
        success = NO;
    } else if (success && !hydrated) {
        replyError = KRWTransportError(23,
            @"cloned ANE model loaded but runtime hydration failed");
        success = NO;
    }
    if (resultError) *resultError = replyError;
    if (resultHandle) *resultHandle = programHandle;
    if (resultNumInputs) *resultNumInputs = numInputs;
    if (resultNumOutputs) *resultNumOutputs = numOutputs;
    return success;
}

@interface KRWTransport () {
    void *_framework;
    id _client;
    Class _modelClass;
    SEL _modelSelector;
    SEL _loadSelector;
    SEL _unloadSelector;
    SEL _handleSelector;
    SEL _inputsSelector;
    SEL _outputsSelector;
    NSMutableArray *_heldObjects;
    dispatch_queue_t _cleanupQueue;
    NSLock *_loadAdmissionLock;
    NSCondition *_unloadCondition;
    NSUInteger _pendingUnloads;
    NSUInteger _unloadFailureCount;
    NSString *_lastUnloadFailure;
    NSURL *_modelDirectory;
    unsigned int _qos;
    NSUInteger _sequence;
    BOOL _useH12CloneTransport;
    BOOL _stopReadRetriesAfterObservedStore;
    BOOL _started;
}
@end

@implementation KRWTransport

- (void)setStopReadRetriesAfterObservedStore:(BOOL)enabled {
    @synchronized (self) {
        _stopReadRetriesAfterObservedStore = enabled;
    }
}

- (BOOL)startWithError:(NSError **)error {
    @synchronized (self) {
        if (_started) return YES;

        if (!_framework) {
            _framework = dlopen(
                "/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine",
                RTLD_NOW | RTLD_LOCAL);
        }
        Class clientClass = NSClassFromString(@"_ANEClient");
        Class qosClass = NSClassFromString(@"_ANEQoSMapper");
        _modelClass = NSClassFromString(@"_ANEModel");
        if (!_framework || !clientClass || !qosClass || !_modelClass) {
            if (error) *error = KRWTransportError(1, @"private ANE framework/classes unavailable");
            return NO;
        }

        SEL qosSelector = NSSelectorFromString(@"aneDefaultTaskQoS");
        SEL sharedSelector = NSSelectorFromString(@"sharedConnection");
        _modelSelector = NSSelectorFromString(@"modelAtURL:key:");
        _loadSelector = NSSelectorFromString(@"loadModel:options:qos:error:");
        _unloadSelector =
            NSSelectorFromString(@"unloadModel:options:qos:error:");
        _handleSelector = NSSelectorFromString(@"programHandle");
        _inputsSelector = NSSelectorFromString(@"numInputs");
        _outputsSelector = NSSelectorFromString(@"numOutputs");
        if (![(id)qosClass respondsToSelector:qosSelector] ||
            ![(id)clientClass respondsToSelector:sharedSelector] ||
            ![(id)_modelClass respondsToSelector:_modelSelector]) {
            if (error) *error = KRWTransportError(2, @"private ANE selectors unavailable");
            return NO;
        }

        _qos = ((unsigned int (*)(id, SEL))objc_msgSend)((id)qosClass,
                                                         qosSelector);
        _client = ((id (*)(id, SEL))objc_msgSend)((id)clientClass,
                                                  sharedSelector);
        if (!_client || _qos != 0x15U ||
            ![_client respondsToSelector:_loadSelector] ||
            ![_client respondsToSelector:_unloadSelector]) {
            if (error) *error = KRWTransportError(3,
                [NSString stringWithFormat:@"ANE client/qos mismatch (%u)", _qos]);
            return NO;
        }

        _useH12CloneTransport = KRWNeedsH12CloneTransport();
        if (_useH12CloneTransport) {
            SEL modelWithConstants =
                NSSelectorFromString(@"modelAtURL:key:mpsConstants:");
            SEL compileSelector =
                NSSelectorFromString(@"compileModel:options:qos:error:");
            SEL connectionSelector = NSSelectorFromString(
                @"connectionForLoadingModel:options:");
            if (![(id)_modelClass respondsToSelector:modelWithConstants] ||
                ![_client respondsToSelector:compileSelector] ||
                ![_client respondsToSelector:connectionSelector] ||
                !KRWH12CloneMLIR()) {
                if (error) *error = KRWTransportError(
                    20, @"H12 compiler-clone transport unavailable");
                return NO;
            }
        }

        NSURL *support = [[[NSFileManager defaultManager]
            URLsForDirectory:NSApplicationSupportDirectory
                   inDomains:NSUserDomainMask] firstObject];
        _modelDirectory = [support URLByAppendingPathComponent:@"krw-models"
                                                   isDirectory:YES];
        NSError *directoryError = nil;
        if (![[NSFileManager defaultManager]
                createDirectoryAtURL:_modelDirectory
          withIntermediateDirectories:YES attributes:nil
                               error:&directoryError]) {
            if (error) *error = directoryError;
            return NO;
        }
        _heldObjects = [NSMutableArray array];
        [_heldObjects addObject:_client];
        _cleanupQueue = dispatch_queue_create(
            "com.0xjohnny.krw.ane-cleanup", DISPATCH_QUEUE_SERIAL);
        _loadAdmissionLock = [NSLock new];
        _loadAdmissionLock.name = @"com.0xjohnny.krw.ane-load-admission";
        _unloadCondition = [NSCondition new];
        _unloadCondition.name = @"com.0xjohnny.krw.ane-unloads";
        _pendingUnloads = 0;
        _unloadFailureCount = 0;
        _lastUnloadFailure = nil;
        _started = YES;
        return YES;
    }
}

- (void)performUnloadTicket:(KRWModelUnloadTicket *)ticket {
    @synchronized (ticket) {
        if (ticket.claimed) return;
        ticket.claimed = YES;
    }

    NSCondition *condition = _unloadCondition;
    @autoreleasepool {
        NSError *unloadError = nil;
        uint64_t handleAfter = UINT64_MAX;
        NSString *failure = nil;
        @try {
            @synchronized (self) {
                ((BOOL (*)(id, SEL, id, id, unsigned int,
                           NSError **))objc_msgSend)(
                    _client, _unloadSelector, ticket.model, ticket.options,
                    _qos, &unloadError);
                handleAfter = ((uint64_t (*)(id, SEL))objc_msgSend)(
                    ticket.model, _handleSelector);
                if (handleAfter == 0) {
                    KRWRemoveHeldObject(_heldObjects, ticket.url);
                    KRWRemoveHeldObject(_heldObjects, ticket.model);
                    KRWRemoveHeldObject(_heldObjects, ticket.options);
                    KRWRemoveHeldObject(_heldObjects, ticket.data);
                    [[NSFileManager defaultManager] removeItemAtURL:ticket.url
                                                              error:nil];
                } else {
                    failure = [NSString stringWithFormat:
                        @"unload seq=%lu operation=%@ left handle %llu (%@)",
                        (unsigned long)ticket.sequence,
                        KRWModelOperationName(ticket.operation), handleAfter,
                        KRWErrorChain(unloadError)];
                }
            }
        } @catch (NSException *exception) {
            failure = [NSString stringWithFormat:
                @"unload seq=%lu operation=%@ raised %@",
                (unsigned long)ticket.sequence,
                KRWModelOperationName(ticket.operation),
                exception.description ?: @"unknown exception"];
        } @finally {
            [condition lock];
            if (failure.length) {
                ++_unloadFailureCount;
                _lastUnloadFailure = [failure copy];
            }
            if (_pendingUnloads != 0) --_pendingUnloads;
            [condition broadcast];
            [condition unlock];
        }
    }
}

- (KRWModelUnloadTicket *)scheduleUnloadModel:(id)model
                                      options:(NSDictionary *)options
                                         data:(NSData *)data
                                          url:(NSURL *)url
                                     sequence:(NSUInteger)sequence
                                    operation:(KRWModelOperation)operation {
    KRWModelUnloadTicket *ticket = [KRWModelUnloadTicket new];
    ticket.model = model;
    ticket.options = options;
    ticket.data = data;
    ticket.url = url;
    ticket.sequence = sequence;
    ticket.operation = operation;

    NSCondition *condition = _unloadCondition;
    [condition lock];
    ++_pendingUnloads;
    [condition unlock];

    // Unobserved callers keep the conservative, device-bounded fallback.
    // A caller that has synchronously observed its exact mapped store may ask
    // for immediate teardown through acknowledgeObservedLoadResult:error:.
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, KRWUnloadDelayNS),
                   _cleanupQueue, ^{
        [self performUnloadTicket:ticket];
    });
    return ticket;
}

- (BOOL)acknowledgeObservedLoadResult:(KRWModelLoadResult *)result
                                error:(NSError **)error {
    if (!result) {
        if (error) *error = KRWTransportError(13,
            @"cannot acknowledge a missing ANE load result");
        return NO;
    }
    if (result.programHandle == 0) return YES;
    KRWModelUnloadTicket *ticket = result.unloadTicket;
    if (!ticket) {
        if (error) *error = KRWTransportError(13,
            @"loaded ANE result has no unload ticket");
        return NO;
    }
    dispatch_async(_cleanupQueue, ^{
        [self performUnloadTicket:ticket];
    });
    return YES;
}

- (BOOL)drainPendingUnloadsWithTimeout:(NSTimeInterval)timeout
                                 error:(NSError **)error {
    if (!(timeout > 0)) {
        if (error) *error = KRWTransportError(7,
            @"ANE unload drain timeout must be positive");
        return NO;
    }

    NSCondition *condition = nil;
    @synchronized (self) {
        if (!_started) return YES;
        condition = _unloadCondition;
    }
    if (!condition) {
        if (error) *error = KRWTransportError(7,
            @"ANE transport started without unload tracking");
        return NO;
    }

    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeout];
    [condition lock];
    while (_pendingUnloads != 0) {
        if (![condition waitUntilDate:deadline] && _pendingUnloads != 0) {
            NSUInteger pending = _pendingUnloads;
            NSUInteger failures = _unloadFailureCount;
            [condition unlock];
            NSString *message = [NSString stringWithFormat:
                @"ANE unload drain timed out with %lu pending and %lu failures",
                (unsigned long)pending, (unsigned long)failures];
            if (error) *error = KRWTransportError(8, message);
            return NO;
        }
    }
    NSUInteger failures = _unloadFailureCount;
    NSString *lastFailure = [_lastUnloadFailure copy];
    [condition unlock];

    if (failures != 0) {
        NSString *message = [NSString stringWithFormat:
            @"ANE unload drain found %lu failed unloads%@%@",
            (unsigned long)failures,
            lastFailure.length ? @": " : @"",
            lastFailure ?: @""];
        if (error) *error = KRWTransportError(9, message);
        return NO;
    }
    return YES;
}

- (BOOL)waitForLoadCapacityWithTimeout:(NSTimeInterval)timeout
                                  error:(NSError **)error {
    NSCondition *condition = nil;
    @synchronized (self) {
        if (!_started) return YES;
        condition = _unloadCondition;
    }
    if (!condition || !(timeout > 0)) {
        if (error) *error = KRWTransportError(10,
            @"ANE load admission is unavailable");
        return NO;
    }

    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeout];
    [condition lock];
    while (_pendingUnloads >= KRWPendingUnloadHighWater &&
           _unloadFailureCount == 0) {
        if (![condition waitUntilDate:deadline] &&
            _pendingUnloads >= KRWPendingUnloadHighWater) {
            NSUInteger pending = _pendingUnloads;
            [condition unlock];
            if (error) *error = KRWTransportError(11,
                [NSString stringWithFormat:
                    @"ANE load admission timed out with %lu pending unloads",
                    (unsigned long)pending]);
            return NO;
        }
    }
    NSUInteger failures = _unloadFailureCount;
    NSString *lastFailure = [_lastUnloadFailure copy];
    [condition unlock];
    if (failures != 0) {
        if (error) *error = KRWTransportError(12,
            [NSString stringWithFormat:
                @"ANE load admission found %lu failed unloads%@%@",
                (unsigned long)failures,
                lastFailure.length ? @": " : @"", lastFailure ?: @""]);
        return NO;
    }
    return YES;
}

- (KRWModelLoadResult *)loadH12ClonedModelData:(NSData *)data
                                      operation:(KRWModelOperation)operation
                                          error:(NSError **)error {
    NSString *operationName = KRWModelOperationName(operation);
    if (!operationName) {
        if (error) *error = KRWTransportError(4, @"invalid model operation");
        return nil;
    }
    NSString *uuid = NSUUID.UUID.UUIDString;
    NSUInteger sequence = ++_sequence;
    NSString *packageName = [NSString stringWithFormat:
        @"%04lu-%@-%@.anepackage", (unsigned long)sequence,
        operationName, uuid];
    NSURL *packageURL = [_modelDirectory
        URLByAppendingPathComponent:packageName isDirectory:YES];
    NSFileManager *fileManager = NSFileManager.defaultManager;
    NSError *setupError = nil;
    if (![fileManager createDirectoryAtURL:packageURL
                withIntermediateDirectories:NO attributes:nil
                                     error:&setupError]) {
        if (error) *error = setupError;
        return nil;
    }

    NSDictionary *architectureOptions = @{
        @"TargetArchitecture": @"h12",
        @"UseExtendedMachoFormat": @YES,
    };
    NSDictionary *compilerPlist = @{
        @"all": architectureOptions,
        @"h12": architectureOptions,
    };
    NSData *compilerData = [NSPropertyListSerialization
        dataWithPropertyList:compilerPlist
                      format:NSPropertyListXMLFormat_v1_0
                     options:0 error:&setupError];
    NSData *mlirData = KRWH12CloneMLIR();
    NSURL *compilerURL = [packageURL
        URLByAppendingPathComponent:@"compiler_options.plist"];
    NSURL *mlirURL = [packageURL
        URLByAppendingPathComponent:@"main_ANE_region_0_0.bc.mlir"];
    NSURL *carrierURL = [packageURL
        URLByAppendingPathComponent:@"carrier.H12.espresso.hwx"];
    BOOL packageReady = compilerData && mlirData &&
        [compilerData writeToURL:compilerURL
                         options:NSDataWritingAtomic error:&setupError] &&
        [mlirData writeToURL:mlirURL
                     options:NSDataWritingAtomic error:&setupError] &&
        [data writeToURL:carrierURL options:NSDataWritingAtomic
                   error:&setupError];
    if (!packageReady) {
        [fileManager removeItemAtURL:packageURL error:nil];
        if (error) *error = setupError ?: KRWTransportError(
            24, @"failed to construct H12 compiler-clone package");
        return nil;
    }

    SEL modelSelector =
        NSSelectorFromString(@"modelAtURL:key:mpsConstants:");
    NSString *compileKey = [NSString stringWithFormat:
        @"krw-h12-clone-compile-%@", uuid];
    id compileModel = ((id (*)(id, SEL, id, id, id))objc_msgSend)(
        (id)_modelClass, modelSelector, packageURL, compileKey,
        @"krw-h12-clone-constants");
    if (!compileModel) {
        [fileManager removeItemAtURL:packageURL error:nil];
        if (error) *error = KRWTransportError(
            25, @"failed to create H12 compiler-clone model");
        return nil;
    }

    NSDictionary *compileOptions = @{
        @"kANEFModelType": @"kANEFModelANECIR",
        @"kANEFCompilerOptionsFilenameKey": @"compiler_options.plist",
        @"kANEFNetPlistFilenameKey": @"main_ANE_region_0_0.bc.mlir",
        @"kANEFTargetArchitectureKey": @"h12",
        @"kANEFRetainModelsWithoutSourceURLKey": @YES,
    };
    NSError *compileError = nil;
    SEL compileSelector =
        NSSelectorFromString(@"compileModel:options:qos:error:");
    BOOL compiled = ((BOOL (*)(id, SEL, id, NSDictionary *, unsigned int,
                               NSError **))objc_msgSend)(
        _client, compileSelector, compileModel, compileOptions, _qos,
        &compileError);
    NSDictionary *attributes = KRWSafeValue(compileModel, @"modelAttributes");
    id compiledInputObject = attributes[@"CompiledInputSourceFileName"];
    NSString *compiledInput =
        [compiledInputObject isKindOfClass:NSURL.class]
            ? [(NSURL *)compiledInputObject path]
            : ([compiledInputObject isKindOfClass:NSString.class]
                ? compiledInputObject : nil);
    if (!compiled || compiledInput.length == 0) {
        [fileManager removeItemAtURL:packageURL error:nil];
        if (error) *error = compileError ?: KRWTransportError(
            26, @"H12 compiler service did not return a clone path");
        return nil;
    }

    NSString *cloneDirectory =
        [compiledInput stringByDeletingLastPathComponent];
    NSString *clonedCarrierPath = [cloneDirectory
        stringByAppendingPathComponent:@"carrier.H12.espresso.hwx"];
    NSURL *clonedCarrierURL =
        [NSURL fileURLWithPath:clonedCarrierPath isDirectory:NO];
    NSString *loadKey = [NSString stringWithFormat:
        @"krw-h12-clone-load-%@", uuid];
    id model = ((id (*)(id, SEL, id, id, id))objc_msgSend)(
        (id)_modelClass, modelSelector, clonedCarrierURL, loadKey,
        @"krw-h12-clone-constants");
    if (!model || ![model respondsToSelector:_handleSelector]) {
        [fileManager removeItemAtURL:packageURL error:nil];
        if (error) *error = KRWTransportError(
            27, @"failed to construct cloned H12 carrier model");
        return nil;
    }

    NSDictionary *options = @{
        @"kANEFModelType": @"kANEFModelPreCompiled",
        @"kANEFPerformanceStatsMask": @2,
    };
    SEL connectionSelector = NSSelectorFromString(
        @"connectionForLoadingModel:options:");
    id loadConnection = ((id (*)(id, SEL, id, id))objc_msgSend)(
        _client, connectionSelector, model, options);
    if (!loadConnection) {
        [fileManager removeItemAtURL:packageURL error:nil];
        if (error) *error = KRWTransportError(
            28, @"failed to select aned connection for cloned H12 carrier");
        return nil;
    }

    [_heldObjects addObjectsFromArray:@[packageURL, model, options, data]];
    NSError *loadError = nil;
    NSException *caught = nil;
    uint64_t programHandle = 0;
    uint32_t numInputs = 0;
    uint32_t numOutputs = 0;
    BOOL loaded = NO;
    // The clone route used to load exactly once. The larger H12 read
    // carrier can be refused with an ANE createProgramInstance resource
    // error while zero-carrier programs are still inside their post-load
    // unload window, so retry the same clone after a short delay.
    for (NSUInteger attempt = 1;
         attempt <= KRWLoadRetryLimit; ++attempt) {
        loadError = nil;
        caught = nil;
        programHandle = 0;
        numInputs = 0;
        numOutputs = 0;
        loaded = KRWDirectLoadClonedModel(
            loadConnection, model, options, _qos, &loadError, &caught,
            &programHandle, &numInputs, &numOutputs);
        if (loaded || caught ||
            !KRWIsTransientResourceError(loadError) ||
            attempt == KRWLoadRetryLimit) {
            break;
        }
        usleep(KRWLoadRetryDelayUS);
    }
    KRWModelLoadResult *result = [KRWModelLoadResult new];
    result.loaded = loaded;
    result.exceptionRaised = caught != nil;
    result.loadError = loadError;
    result.errorChain = caught ? caught.description :
        KRWErrorChain(loadError);
    result.programHandle = programHandle;
    result.numInputs = numInputs;
    result.numOutputs = numOutputs;

    NSArray *loadObjects = @[packageURL, model, options, data];
    if (programHandle != 0) {
        result.unloadTicket = [self scheduleUnloadModel:model
            options:options data:data url:packageURL sequence:sequence
            operation:operation];
    } else {
        for (id object in loadObjects) {
            KRWRemoveHeldObject(_heldObjects, object);
        }
        [fileManager removeItemAtURL:packageURL error:nil];
    }
    return result;
}

- (KRWModelLoadResult *)loadModelData:(NSData *)data
                            operation:(KRWModelOperation)operation
                                error:(NSError **)error {
    NSString *operationName = KRWModelOperationName(operation);
    if (!data.length || !operationName) {
        if (error) *error = KRWTransportError(
            4, @"empty model or invalid operation");
        return nil;
    }

    NSLock *admissionLock = nil;
    BOOL stopAfterObservedRead = NO;
    @synchronized (self) {
        if (!_started && ![self startWithError:error]) return nil;
        admissionLock = _loadAdmissionLock;
        stopAfterObservedRead = _stopReadRetriesAfterObservedStore &&
            operation == KRWModelOperationRead;
    }
    if (!admissionLock) {
        if (error) *error = KRWTransportError(10,
            @"ANE load admission lock is unavailable");
        return nil;
    }
    [admissionLock lock];
    @try {
        /* During socket setup, the read carrier can exhaust its retries if
         * earlier setup stores are still unloading. Drain them before this
         * read. Other profiles keep their original admission policy. */
        if (stopAfterObservedRead) {
            BOOL drained = [self
                drainPendingUnloadsWithTimeout:KRWLoadAdmissionTimeout
                                         error:error];
            if (!drained) return nil;
        }
        if (![self waitForLoadCapacityWithTimeout:KRWLoadAdmissionTimeout
                                             error:error]) return nil;
        @synchronized (self) {
            if (_useH12CloneTransport) {
                return [self loadH12ClonedModelData:data operation:operation
                                             error:error];
            }

            NSString *uuid = NSUUID.UUID.UUIDString;
            NSString *filename = [NSString stringWithFormat:
                @"%04lu-%@-%@.hwx", (unsigned long)++_sequence,
                operationName, uuid];
            NSURL *url = [_modelDirectory
                URLByAppendingPathComponent:filename];
            NSError *writeError = nil;
            if (![data writeToURL:url options:0 error:&writeError]) {
                if (error) *error = writeError;
                return nil;
            }

            NSString *key = [NSString stringWithFormat:@"krw-%@", uuid];
            id model = ((id (*)(id, SEL, id, id))objc_msgSend)(
                (id)_modelClass, _modelSelector, url, key);
            if (!model || ![model respondsToSelector:_handleSelector]) {
                if (error) *error = KRWTransportError(
                    5, @"_ANEModel creation failed");
                return nil;
            }
            uint64_t preHandle = ((uint64_t (*)(id, SEL))objc_msgSend)(
                model, _handleSelector);
            if (preHandle != 0) {
                if (error) *error = KRWTransportError(
                    6, @"new model has a nonzero handle");
                return nil;
            }

            NSDictionary *options = @{
                @"kANEFModelType": @"kANEFModelPreCompiled",
                @"kANEFPerformanceStatsMask": @2,
            };

            // Retain every object through the private call and the delayed
            // unload. A completed malformed model is unloaded only after its
            // mapped-store visibility window; rejected models are released
            // immediately below.
            [_heldObjects addObjectsFromArray:@[url, model, options, data]];

            NSError *loadError = nil;
            BOOL loaded = NO;
            NSException *caught = nil;
            for (NSUInteger attempt = 1;
                 attempt <= KRWLoadRetryLimit; ++attempt) {
                loadError = nil;
                caught = nil;
                @try {
                    loaded = ((BOOL (*)(id, SEL, id, id, unsigned int,
                                        NSError **))objc_msgSend)(
                        _client, _loadSelector, model, options, _qos,
                        &loadError);
                } @catch (NSException *exception) {
                    caught = exception;
                }
                // Socket setup accepts this failure only after its own
                // copyout and exact relay-restore checks. A second ANE load
                // cannot improve a store that already reached the relay.
                if (stopAfterObservedRead &&
                    KRWIsReadPostStoreReject(loadError)) {
                    break;
                }
                if (loaded || caught ||
                    !KRWIsTransientResourceError(loadError) ||
                    attempt == KRWLoadRetryLimit) {
                    break;
                }
                usleep(KRWLoadRetryDelayUS);
            }
            KRWModelLoadResult *result = [KRWModelLoadResult new];
            result.loaded = loaded;
            result.exceptionRaised = caught != nil;
            result.loadError = loadError;
            result.errorChain = caught ? caught.description :
                KRWErrorChain(loadError);
            if (!caught) {
                result.programHandle =
                    ((uint64_t (*)(id, SEL))objc_msgSend)(
                        model, _handleSelector);
                if ([model respondsToSelector:_inputsSelector]) {
                    result.numInputs =
                        ((uint32_t (*)(id, SEL))objc_msgSend)(
                            model, _inputsSelector);
                }
                if ([model respondsToSelector:_outputsSelector]) {
                    result.numOutputs =
                        ((uint32_t (*)(id, SEL))objc_msgSend)(
                            model, _outputsSelector);
                }
            }
            NSArray *loadObjects = @[url, model, options, data];
            if (result.programHandle != 0) {
                result.unloadTicket = [self scheduleUnloadModel:model
                    options:options data:data url:url sequence:_sequence
                    operation:operation];
            } else {
                for (id object in loadObjects) {
                    KRWRemoveHeldObject(_heldObjects, object);
                }
                [[NSFileManager defaultManager] removeItemAtURL:url
                                                           error:nil];
            }
            return result;
        }
    } @finally {
        [admissionLock unlock];
    }
}

@end
