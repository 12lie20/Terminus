#import "target.h"

static BOOL KRWTargetFail(NSString * _Nullable * _Nullable errorMessage,
                          NSString *message) {
    if (errorMessage) *errorMessage = message;
    return NO;
}

BOOL KRWTargetConfigure(const KRWKernelLayout *layout,
                        KRWTarget *target,
                        NSString * _Nullable * _Nullable errorMessage) {
    if (target) memset(target, 0, sizeof(*target));
    if (!layout || !target) {
        return KRWTargetFail(errorMessage,
            @"missing kernel layout or target output");
    }

    char validation[160] = {0};
    if (krw_kernel_layout_validate(layout, validation,
                                   sizeof(validation)) != 0) {
        return KRWTargetFail(errorMessage,
            [NSString stringWithFormat:@"invalid derived kernel layout: %s",
                validation]);
    }

    KRWTarget configured = {0};
    const uint64_t addressBand = layout->staticKernelBase >> 40;
    const BOOL supported =
        (layout->aneGeneration == KRWANEGenerationH11 &&
         addressBand == 0xffffff) ||
        (layout->aneGeneration == KRWANEGenerationH16 &&
         (addressBand == 0xffffff || addressBand == 0xfffffe));
    if (!supported) {
        return KRWTargetFail(errorMessage,
            [NSString stringWithFormat:
                @"unsupported derived ANE generation %u in address band 0x%llx",
                layout->aneGeneration, addressBand]);
    }
    if (layout->aneGeneration == KRWANEGenerationH11) {
        configured.family = KRWANEFamilyH12;
        configured.transientZeroWrite = YES;
        configured.socketCompatible = YES;
        configured.readCarrierKind = KRWReadCarrierNativeH12;
        configured.readSinkLowPlane = 235;
        configured.readSinkHighPlane = 236;
        configured.hwxCPUSubtype = 3;
        configured.writeLowPlane = 91;
        configured.writeHighPlane = 92;
        configured.zeroMapCount = 1;
        configured.readTemplate = "read_h12_template";
        configured.readTemplateSize = 65536;
        configured.readTemplateSHA256 =
            "d877368e572f5f2fb95f4a4597ad199b2cae84e4f7d574418e3272fc045bd20b";
        configured.zeroTemplate = "zero_h12_template";
        configured.zeroTemplateSize = 65536;
        configured.zeroTemplateSHA256 =
            "f2bd0dbb4838a10763c8ba381cbedc551528b7c7dc40f285e0e1fd6e2fad16dc";
    } else {
        configured.readCarrierKind = KRWReadCarrierGeneric;
        configured.readTemplate = "read_template";
        configured.readTemplateSize = 65536;
        configured.readTemplateSHA256 =
            "40105d616b233d7cc629b5ab58f213d419ae00c2840d3d5771ce337b08cb1e24";
        if (addressBand == 0xffffff) {
            configured.family = KRWANEFamilyH14;
            configured.socketCompatible = YES;
            configured.readSinkLowPlane = 235;
            configured.readSinkHighPlane = 236;
            configured.hwxCPUSubtype = 7;
            configured.writeLowPlane = 91;
            configured.writeHighPlane = 92;
            configured.zeroMapCount = 1;
            configured.zeroTemplate = "zero_template";
            configured.zeroTemplateSize = 65536;
            configured.zeroTemplateSHA256 =
                "2b75edc7f48c90260ede274c2934d835d4e3f9b918fd11e82a9aca9c5af44d63";
        } else {
            configured.family = KRWANEFamilyH18;
            configured.transientZeroWrite = YES;
            configured.readPostObjectLinkOffset = 0x2710;
            configured.readSinkLowPlane = 237;
            configured.readSinkHighPlane = 238;
            configured.hwxCPUSubtype = 11;
            configured.writeLowPlane = 93;
            configured.writeHighPlane = 94;
            configured.zeroMapCount = 2;
            configured.zeroTemplate = "zero_h18_template";
            configured.zeroTemplateSize = 81920;
            configured.zeroTemplateSHA256 =
                "c12e9328a4a7a0c16a402ad9a9706ba77c3a480853ebaab8f4db116c8747b83d";
        }
    }

    configured.staticKernelBase = layout->staticKernelBase;
    configured.imageSize = layout->imageSize;
    configured.traceRingBase = layout->traceRingBase;
    configured.traceRingCounter = layout->traceRingCounter;
    configured.scratchBase = layout->scratchBase;
    configured.scratchSize = layout->scratchSize;
    configured.hostVMInfo64ControlBase = layout->hostVMInfo64ControlBase;
    configured.hostVMInfo64DataBase = layout->hostVMInfo64DataBase;
    configured.hostVMInfo64Size = (size_t)layout->hostVMInfo64Size;
    configured.socketPIDHashDescriptor = layout->socketPIDHashDescriptor;
    configured.socketApertureCountPointer =
        layout->socketApertureCountPointer;
    configured.socketApertureTablePointer =
        layout->socketApertureTablePointer;
    configured.socketDebug = layout->socketDebug;
    configured.bulkReadControlBase = layout->bulkReadControlBase;
    configured.bulkReadDataBase = layout->bulkReadDataBase;
    configured.bulkReadFlavor = 3;
    configured.bulkReadCount = 4;
    configured.bulkReadAckControlBase = layout->bulkReadAckControlBase;
    configured.bulkReadAckDataBase = layout->bulkReadAckDataBase;
    configured.bulkReadAckFlavor = 5;
    configured.bulkReadAckCount = 12;

    configured.writeTemplate = "write_max_template";
    configured.writeTemplateSize = 81920;
    configured.writeTemplateSHA256 =
        "e42142a4703dc6f575eda8ce3b3044a77a4b35b51b22a731455c3585d188e280";
    configured.exactWriteTemplate = "write_exact6_template";
    configured.exactWriteTemplateSize = 81920;
    configured.exactWriteTemplateSHA256 =
        "8c176a4379c7c7ad30558ba5452c3f1f573f7b3bb430ddff48ae14a08cc8b636";
    *target = configured;
    return YES;
}

NSString *KRWTargetFamilyName(const KRWTarget *target) {
    if (!target) return @"unresolved";
    switch (target->family) {
        case KRWANEFamilyH12: return @"H12";
        case KRWANEFamilyH14: return @"H14";
        case KRWANEFamilyH18: return @"H18";
        case KRWANEFamilyUnknown: break;
    }
    return @"unresolved";
}
