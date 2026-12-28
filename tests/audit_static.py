#!/usr/bin/env python3

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
KRW = ROOT / "sources" / "krw"
RESOURCES = ROOT / "resources"

TEMPLATES = {
    "read_template.hwx": "40105d616b233d7cc629b5ab58f213d419ae00c2840d3d5771ce337b08cb1e24",
    "read_h12_template.hwx": "d877368e572f5f2fb95f4a4597ad199b2cae84e4f7d574418e3272fc045bd20b",
    "read_h13_template.hwx": "729e2cea6e95b2676c1d5c30de811eebe6846a95b49421a5ca2e503ca7009802",
    "read_s6_template.hwx": "51f58675461f9581c129241d1a24dd031802d291e31c96b8470df7eb5407ba9a",
    "read_s9_template.hwx": "87ded250e2962d0ca0831c8c9eb0a189481e6522b9f509feba7fcc4625a0ad91",
    "write_max_template.hwx": "e42142a4703dc6f575eda8ce3b3044a77a4b35b51b22a731455c3585d188e280",
    "write_exact6_template.hwx": "8c176a4379c7c7ad30558ba5452c3f1f573f7b3bb430ddff48ae14a08cc8b636",
    "zero_template.hwx": "2b75edc7f48c90260ede274c2934d835d4e3f9b918fd11e82a9aca9c5af44d63",
    "zero_h12_template.hwx": "f2bd0dbb4838a10763c8ba381cbedc551528b7c7dc40f285e0e1fd6e2fad16dc",
    "zero_h18_template.hwx": "c12e9328a4a7a0c16a402ad9a9706ba77c3a480853ebaab8f4db116c8747b83d",
    "zero_s6_template.hwx": "033b23a9b4f4d9cca3fd2621b0ffca87e0aa706f16e91f66a9d2d991206ff931",
}


def read(path: Path) -> str:
    return path.read_text(errors="strict")


def main() -> None:
    for name, digest in TEMPLATES.items():
        assert hashlib.sha256((RESOURCES / name).read_bytes()).hexdigest() == digest

    target = read(KRW / "target.m")
    kernel_layout = read(ROOT / "sources" / "kaslr" / "kernel_layout.c")
    assert not (KRW / "target_profile.h").exists()
    assert not (KRW / "target_profile.m").exists()
    assert "KRWTargetConfigure" in target
    assert "KRWTargetProfileFind" not in target
    for exact_identity in (
        "iPad16,1", "iPhone12,1", "iPhone12,3", "iPhone12,5",
        "iPhone12,8", "iPhone19,2", "iPhone19,4",
        "24A446", "24B156", "24A94425",
    ):
        assert exact_identity not in target

    public = read(KRW / "krw.h")
    private_api = read(KRW / "krw_private.h")
    private = read(KRW / "krw_internal.h")
    app = read(SRC / "main.m")
    api = read(KRW / "krw_api.m")
    private_impl = read(KRW / "krw_private.m")
    assert "@interface KRWContext" not in public
    assert "@interface KRWContext" in private
    assert 'setTitle:@"START"' in app
    assert "viewDidAppear:" in app
    assert "if (self.started) return;" in app
    assert "krw_run_probe" not in app
    for symbol in (
        "krw_kread_bulk_session_begin",
        "krw_kread_bulk_session_end",
        "krw_kwrite64_observed",
        "krw_kmax64",
        "krw_kwrite64_exact",
        "krw_transport_quiesce",
    ):
        assert symbol not in public
        assert symbol in private_api
        assert symbol not in api
        assert symbol in private_impl
    assert "KRWCapabilities" not in public
    assert "KRWTargetFeature" not in public
    assert "krw_kzero64" not in public
    assert "KRWStatusSlideStaged" not in public
    assert public.count("FOUNDATION_EXPORT") == 7
    assert "activatePrimitiveWithError" in api
    assert "[gContext readAtAddress:address" in api
    assert "[gContext writeAtAddress:address" in api
    assert "krw_run_probe" not in api
    assert not (KRW / "libkrw_conformance.h").exists()
    assert not (KRW / "libkrw_conformance.m").exists()

    project = read(ROOT / "Terminus.xcodeproj" / "project.pbxproj")
    assert "PRODUCT_BUNDLE_IDENTIFIER = com.0xjohnny.Terminus;" in project
    assert "name = Terminus;" in project
    assert "/Users/" not in project
    assert "DEVELOPMENT_TEAM" not in project
    assert "preflight.m in Sources" not in project
    assert "kaslr_slide.c in Sources" in project
    assert "kernel_layout.c in Sources" in project
    assert "leak.c in Sources" in project
    assert "grabkernel.m in Sources" in project
    assert "krw_ane_read.m in Sources" in project
    assert "krw_ane_write.m in Sources" in project
    assert "krw_socket.m in Sources" in project
    assert "krw_util.m in Sources" in project
    assert "krw_bulk.m in Sources" in project
    assert "-DKRW_SETUP_ONLY=1" in project
    assert "krw_private.m" in project
    assert "krw_private.m in Sources" not in project
    assert "libkrw_conformance" not in project

    engine = read(KRW / "krw.m")
    ane_read = read(KRW / "krw_ane_read.m")
    ane_write = read(KRW / "krw_ane_write.m")
    hwx_layout = read(KRW / "hwx_layout.m")
    bulk = read(KRW / "krw_bulk.m")
    socket = read(KRW / "krw_socket.m")
    implementation = engine + ane_read + ane_write + bulk + socket
    transport = read(KRW / "transport.m")
    transport_header = read(KRW / "transport.h")
    readme = read(ROOT / "readme.md")
    assert ".read = KRWANEDirectRead" in engine
    assert ".write = KRWANEDirectWrite" in engine
    assert ".read = KRWBulkRead" in bulk
    assert ".write = KRWSessionWrite" in bulk
    assert ".read = KRWSocketRead" in engine
    assert ".write = KRWSocketWrite" in engine
    assert "socketCarrierReadAtAddress" in socket
    assert "socketCarrierWriteAtAddress" in socket
    assert "SocketTargetForProfile" not in socket
    assert "socketPIDHashDescriptor" in kernel_layout
    assert "readCarrierKind" in target
    assert "startForTarget:" in transport
    assert "KRWTargetProfileFind" not in implementation + transport + target
    assert "target_profile" not in project
    assert "device_profiles" not in project
    assert "KRWNeedsH12CloneTransport" not in transport
    assert "runProofWithError" not in implementation
    assert "runBulkProbeWithError" not in implementation
    assert "krw-relay-before.bin" not in implementation
    assert "krw-session.txt" not in implementation
    assert "_transcript" not in implementation
    assert "elapsed_ms" not in implementation
    assert "setSuppressLogging" not in implementation + api + private_impl
    assert "recordAPIEvent" not in implementation + api + private
    assert "tag:" not in implementation
    for operation in ("Zero", "Maximum", "ExactWrite", "Read"):
        assert f"operation:KRWModelOperation{operation}" in implementation
    assert "typedef NS_ENUM(NSUInteger, KRWModelOperation)" in transport_header
    assert 'hasPrefix:@"read-' not in transport
    assert "stopAfterObservedRead" in transport
    assert transport.count("operation == KRWModelOperationRead") == 1
    assert "bootstrapRead64AtAddress" not in implementation
    assert "bootstrapWrite64AtAddress" not in implementation
    assert "composedWrite64AtAddress" in ane_write
    assert "KRWHWXResolveMaximumWriteLayout" in hwx_layout
    assert "KRWHWXResolveExactWriteLayout" in hwx_layout
    for frozen_offset in (
        "0x4204", "0x5328", "0x40d0", "0x51f4",
        "0x4f40", "0x6064", "0x6aa8", "0x5cc8", "0x4ca0",
        "0x6600", "0x6734", "0x6638", "0x676c",
        "0x6d70", "0x6ea4", "0x6fd8", "0x710c",
        "0x6fa0", "0x70d4", "0x5158",
    ):
        assert frozen_offset not in ane_write
    assert (ROOT / "tools" / "kernel_layout.py").exists()
    assert (ROOT / "tools" / "hwx_layout.py").exists()
    assert (ROOT / "device_profiles" / "hwx-layouts.json").exists()
    assert "NSProcessInfo" not in engine
    assert "KRW_SEED_SLIDE" not in engine
    assert "KRW_REQUIRE_SEED" not in engine
    assert "KRW_BOOT_SESSION" not in engine
    assert "KRWAPICleanupContext" in api
    assert "cleanup incomplete" in api
    assert '"24C65"' not in target
    assert "krw-load-journal.txt" not in transport
    assert "KRWAppendLoadJournal" not in transport
    assert "beginBufferedJournal" not in transport_header
    assert "beginBatchedJournal" not in transport_header
    for flag in (
        "--krw-proof",
        "--fast-bulk-rw-proof",
        "--zero-only",
        "--max-only",
        "--exact-only",
        "--bootstrap-count-probe",
        "--bootstrap-value-probe",
        "--diagnostic-read64",
        "--h12-read-isolate",
        "--kaslr-timeout",
    ):
        assert flag not in implementation
    assert 'containsObject:@"--auto"' not in app
    assert "sceneDidEnterBackground:" in app
    assert "stopWithCompletion:" in app
    assert '#import "kaslr_slide.h"' in engine
    assert "kslide_resolve(" in engine
    assert "https://x.com/ecc521" in readme
    assert "ecdsa521" not in readme
    assert "https://github.com/alfiecg24/libgrabkernel2" in readme
    assert "Alfie CG" in readme
    assert "for developing the ANE kernel exploit" in readme
    assert "research that helped exploit the" in readme
    assert "helped me exploit" not in readme
    assert readme.index("[Alfie CG]") > readme.index("### Additional credits")

    print("PASS")


if __name__ == "__main__":
    main()
