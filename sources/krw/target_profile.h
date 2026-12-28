#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(uint8_t, KRWReadCarrierKind) {
    KRWReadCarrierGeneric,
    KRWReadCarrierNativeH12,
};

typedef struct {
    const char *identifier;
    const char *machine;
    // Optional second hardware identifier that ships the same exact
    // kernelcache and ANE layout.
    const char * _Nullable machineAlias;
    const char *build;
    // YES when an exact store clears its 8-byte word before applying unsigned
    // maximum.
    BOOL transientZeroWrite;
    // Selects the read-model layout. The template name identifies a resource;
    // it does not control runtime behavior.
    KRWReadCarrierKind readCarrierKind;
    // Uses the older compiler envelope required by 24A446 H12 targets.
    BOOL legacyMPSDialect;

    // The disclosure validates its exact kernelcache against the running
    // build, then this profile independently seals the expected static base.
    uint64_t staticKernelBase;
    uint64_t imageSize;
    uint64_t traceRingBase;
    uint64_t traceRingCounter;
    uint64_t scratchBase;
    uint64_t scratchSize;
    uint64_t hostVMInfo64ControlBase;
    uint64_t hostVMInfo64DataBase;
    size_t hostVMInfo64Size;
    // A complete nonzero set enables the persistent socket carrier. Each
    // value is an unslid kernel virtual byte address for this exact build.
    // The descriptor locates this process by PID. The aperture fields locate
    // the locked app page. The 32-bit value at socketDebug must be zero before
    // the carrier changes the receive queue.
    uint64_t socketPIDHashDescriptor;
    uint64_t socketApertureCountPointer;
    uint64_t socketApertureTablePointer;
    uint64_t socketDebug;
    // Exact-build host_statistics64 cache record used for bounded bulk
    // copyout. Zero disables the cache-pointer backend for that profile.
    uint64_t bulkReadControlBase;
    uint64_t bulkReadDataBase;
    int32_t bulkReadFlavor;
    uint32_t bulkReadCount;
    // A second frozen cache observes bulkReadControlBase+0x18 as data. This
    // acknowledges each primary-pointer store before it can be dereferenced.
    uint64_t bulkReadAckControlBase;
    uint64_t bulkReadAckDataBase;
    int32_t bulkReadAckFlavor;
    uint32_t bulkReadAckCount;
    // Optional base of the post-parser {auxiliary, read-envelope} pointer
    // pair.  Zero means the target's caller uses the legacy pair below.
    uint32_t readPostObjectLinkOffset;
    uint32_t readSinkLowPlane;
    uint32_t readSinkHighPlane;
    uint32_t hwxCPUSubtype;

    const char *readTemplate;
    size_t readTemplateSize;
    const char *readTemplateSHA256;
    const char *writeTemplate;
    size_t writeTemplateSize;
    const char *writeTemplateSHA256;
    uint32_t writeLowPlane;
    uint32_t writeHighPlane;
    uint32_t exactBindVectorOffset;
    const char *exactWriteTemplate;
    size_t exactWriteTemplateSize;
    const char *exactWriteTemplateSHA256;
    const char *zeroTemplate;
    size_t zeroTemplateSize;
    const char *zeroTemplateSHA256;
    uint32_t zeroMapCount;
} KRWTargetProfile;

FOUNDATION_EXPORT const KRWTargetProfile *_Nullable
KRWTargetProfileFind(NSString *machine, NSString *build);

FOUNDATION_EXPORT NSString *KRWTargetProfileName(const KRWTargetProfile *profile);

NS_ASSUME_NONNULL_END
