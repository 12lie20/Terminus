#import <Foundation/Foundation.h>
#import "../kaslr/kernel_layout.h"

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(uint8_t, KRWReadCarrierKind) {
    KRWReadCarrierGeneric,
    KRWReadCarrierNativeH12,
};

typedef NS_ENUM(uint8_t, KRWANEFamily) {
    KRWANEFamilyUnknown,
    KRWANEFamilyH12,
    KRWANEFamilyH14,
    KRWANEFamilyH18,
};

// One runtime target descriptor. All addresses are unslid kernel virtual byte
// addresses copied from KRWKernelLayout. All sizes and scratch offsets are
// bytes. Plane values are ANE tensor-plane indices, and map counts count model
// records. Bulk flavors select host_statistics64 data, and bulk counts count
// 32-bit words. The remaining controls describe one ANE carrier family. Family
// selection uses only the ANE interface generation and kernel virtual-address
// band found in the image. No machine or build row contributes a value.
// Template names and hashes identify sealed resources verified before use.
typedef struct {
    KRWANEFamily family;
    BOOL transientZeroWrite;
    BOOL socketCompatible;
    KRWReadCarrierKind readCarrierKind;

    uint64_t staticKernelBase;
    uint64_t imageSize;
    uint64_t traceRingBase;
    uint64_t traceRingCounter;
    uint64_t scratchBase;
    uint64_t scratchSize;
    uint64_t hostVMInfo64ControlBase;
    uint64_t hostVMInfo64DataBase;
    size_t hostVMInfo64Size;
    uint64_t socketPIDHashDescriptor;
    uint64_t socketApertureCountPointer;
    uint64_t socketApertureTablePointer;
    uint64_t socketDebug;
    uint64_t bulkReadControlBase;
    uint64_t bulkReadDataBase;
    int32_t bulkReadFlavor;
    uint32_t bulkReadCount;
    uint64_t bulkReadAckControlBase;
    uint64_t bulkReadAckDataBase;
    int32_t bulkReadAckFlavor;
    uint32_t bulkReadAckCount;

    uint32_t readPostObjectLinkOffset;
    uint32_t readSinkLowPlane;
    uint32_t readSinkHighPlane;
    uint32_t hwxCPUSubtype;
    uint32_t writeLowPlane;
    uint32_t writeHighPlane;
    uint32_t zeroMapCount;

    const char *readTemplate;
    size_t readTemplateSize;
    const char *readTemplateSHA256;
    const char *writeTemplate;
    size_t writeTemplateSize;
    const char *writeTemplateSHA256;
    const char *exactWriteTemplate;
    size_t exactWriteTemplateSize;
    const char *exactWriteTemplateSHA256;
    const char *zeroTemplate;
    size_t zeroTemplateSize;
    const char *zeroTemplateSHA256;
} KRWTarget;

// Convert a structurally verified kernel layout into the ANE carrier family
// used by the bundled models. The function rejects unknown interface and
// address-band combinations instead of consulting a device list.
FOUNDATION_EXPORT BOOL KRWTargetConfigure(
    const KRWKernelLayout *layout,
    KRWTarget *target,
    NSString * _Nullable * _Nullable errorMessage);

FOUNDATION_EXPORT NSString *KRWTargetFamilyName(const KRWTarget *target);

NS_ASSUME_NONNULL_END
