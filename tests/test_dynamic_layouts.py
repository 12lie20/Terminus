#!/usr/bin/env python3

import ctypes
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hwx_layout  # noqa: E402
import kernel_layout  # noqa: E402


class RuntimeKernelLayout(ctypes.Structure):
    _fields_ = [
        ("staticKernelBase", ctypes.c_uint64),
        ("imageSize", ctypes.c_uint64),
        ("traceRingBase", ctypes.c_uint64),
        ("traceRingCounter", ctypes.c_uint64),
        ("scratchBase", ctypes.c_uint64),
        ("scratchSize", ctypes.c_uint64),
        ("hostVMInfo64ControlBase", ctypes.c_uint64),
        ("hostVMInfo64DataBase", ctypes.c_uint64),
        ("hostVMInfo64Size", ctypes.c_uint64),
        ("socketPIDHashDescriptor", ctypes.c_uint64),
        ("socketApertureCountPointer", ctypes.c_uint64),
        ("socketApertureTablePointer", ctypes.c_uint64),
        ("socketDebug", ctypes.c_uint64),
        ("bulkReadControlBase", ctypes.c_uint64),
        ("bulkReadDataBase", ctypes.c_uint64),
        ("bulkReadAckControlBase", ctypes.c_uint64),
        ("bulkReadAckDataBase", ctypes.c_uint64),
        ("aneGeneration", ctypes.c_uint32),
        ("readPostObjectLinkOffset", ctypes.c_uint32),
        ("readSinkLowPlane", ctypes.c_uint32),
        ("readSinkHighPlane", ctypes.c_uint32),
        ("writeLowPlane", ctypes.c_uint32),
        ("writeHighPlane", ctypes.c_uint32),
    ]


RUNTIME_ADDRESS_FIELDS = {
    "staticKernelBase": "static_kernel_base",
    "imageSize": "image_size",
    "traceRingBase": "trace_ring_base",
    "traceRingCounter": "trace_ring_counter",
    "scratchBase": "scratch_base",
    "scratchSize": "scratch_size",
    "hostVMInfo64ControlBase": "host_vm_info64_control_base",
    "hostVMInfo64DataBase": "host_vm_info64_data_base",
    "hostVMInfo64Size": "host_vm_info64_size",
    "socketPIDHashDescriptor": "socket_pid_hash_descriptor",
    "socketApertureCountPointer": "socket_aperture_count_pointer",
    "socketApertureTablePointer": "socket_aperture_table_pointer",
    "socketDebug": "socket_debug",
    "bulkReadControlBase": "bulk_read_control_base",
    "bulkReadDataBase": "bulk_read_data_base",
    "bulkReadAckControlBase": "bulk_read_ack_control_base",
    "bulkReadAckDataBase": "bulk_read_ack_data_base",
}

PID_HASH_SIGNATURE = b"".join(value.to_bytes(4, "little") for value in (
    0x4A404008, 0x5286A5A9, 0x72AFFD69,
    0x1B097D08, 0x4A483D08, 0x5294D169,
    0x72B08D89, 0x1B097D08, 0x4A484116,
))


class DynamicLayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._runtime_tmp = tempfile.TemporaryDirectory(
            prefix="terminus-layout-test."
        )
        cls.addClassCleanup(cls._runtime_tmp.cleanup)
        library_path = Path(cls._runtime_tmp.name) / "libkernel_layout.dylib"
        subprocess.run([
            "clang", "-std=gnu17", "-Wall", "-Wextra", "-Werror",
            "-dynamiclib", "-I", str(ROOT / "sources" / "kaslr"),
            str(ROOT / "sources" / "kaslr" / "kernel_layout.c"),
            "-o", str(library_path),
        ], check=True)
        library = ctypes.CDLL(str(library_path))
        cls.runtime_resolve = library.krw_kernel_layout_resolve
        cls.runtime_resolve.argtypes = [
            ctypes.c_void_p, ctypes.c_size_t,
            ctypes.POINTER(RuntimeKernelLayout),
            ctypes.POINTER(ctypes.c_char), ctypes.c_size_t,
        ]
        cls.runtime_resolve.restype = ctypes.c_int

    def resolve_runtime(self, blob: bytes):
        buffer = ctypes.create_string_buffer(blob, len(blob))
        layout = RuntimeKernelLayout()
        reason = ctypes.create_string_buffer(256)
        status = self.runtime_resolve(
            buffer, len(blob), ctypes.byref(layout), reason, len(reason)
        )
        return status, layout, reason.value.decode()

    def test_hwx_layouts_match_confirmed_fixture(self) -> None:
        expected = json.loads(
            (ROOT / "device_profiles" / "hwx-layouts.json").read_text()
        )["templates"]
        actual = {}
        for path in sorted((ROOT / "resources").glob("*.hwx")):
            actual[path.name] = hwx_layout.describe(hwx_layout.parse(path))
        self.assertEqual(actual, expected)

    def test_runtime_has_no_frozen_hwx_patch_offsets(self) -> None:
        source = (ROOT / "sources" / "krw" / "krw_ane_write.m").read_text()
        for offset in (
            "0x4204", "0x5328", "0x40d0", "0x51f4",
            "0x4f40", "0x6064", "0x6aa8", "0x5cc8", "0x4ca0",
            "0x6600", "0x6734", "0x6638", "0x676c",
            "0x6d70", "0x6ea4", "0x6fd8", "0x710c",
            "0x6fa0", "0x70d4", "0x5158",
        ):
            self.assertNotIn(offset, source)

    def test_runtime_rejects_non_kernelcache_input(self) -> None:
        status, _, reason = self.resolve_runtime(bytes(64))
        self.assertNotEqual(status, 0)
        self.assertTrue(reason)

    @unittest.skipUnless(
        os.environ.get("TERMINUS_KERNEL_REFERENCE_MANIFEST"),
        "set TERMINUS_KERNEL_REFERENCE_MANIFEST to test local kernelcaches",
    )
    def test_kernel_layouts_match_confirmed_devices(self) -> None:
        manifest_path = Path(
            os.environ["TERMINUS_KERNEL_REFERENCE_MANIFEST"]
        )
        records = json.loads(manifest_path.read_text())
        self.assertGreaterEqual(len(records), 1)
        for record in records:
            reference_path = ROOT / record["reference"]
            reference = json.loads(reference_path.read_text())
            blob = Path(record["kernelcache"]).read_bytes()

            independent = kernel_layout.derive(
                blob, reference["machine"], reference["build"]
            )
            checked = kernel_layout.compare_reference(
                independent, reference_path
            )
            self.assertEqual(checked["status"], "match")

            status, runtime, reason = self.resolve_runtime(blob)
            self.assertEqual(status, 0, reason)
            exceptions = set(
                reference.get("dynamic_reference_exceptions", [])
            )
            for runtime_name, reference_name in (
                RUNTIME_ADDRESS_FIELDS.items()
            ):
                if (reference_name not in reference["addresses"] or
                        reference_name in exceptions):
                    continue
                self.assertEqual(
                    getattr(runtime, runtime_name),
                    int(reference["addresses"][reference_name], 0),
                    f"{reference['machine']} {runtime_name}",
                )
            expected_generation = 11 if reference[
                "ane_interface"
            ].endswith("H11ANEInterface") else 16
            self.assertEqual(runtime.aneGeneration, expected_generation)

            if runtime.staticKernelBase >> 40 == 0xFFFFFE:
                self.assertEqual(blob.count(PID_HASH_SIGNATURE), 1)
                changed = bytearray(blob)
                changed[blob.index(PID_HASH_SIGNATURE)] ^= 1
                status, without_socket, reason = self.resolve_runtime(
                    bytes(changed)
                )
                self.assertEqual(status, 0, reason)
                self.assertEqual(
                    (
                        without_socket.socketPIDHashDescriptor,
                        without_socket.socketApertureCountPointer,
                        without_socket.socketApertureTablePointer,
                        without_socket.socketDebug,
                    ),
                    (0, 0, 0, 0),
                )


if __name__ == "__main__":
    unittest.main()
