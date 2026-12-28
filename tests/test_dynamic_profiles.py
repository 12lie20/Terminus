#!/usr/bin/env python3

import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hwx_profile  # noqa: E402
import kernel_profile  # noqa: E402


class DynamicProfileTests(unittest.TestCase):
    def test_hwx_layouts_match_confirmed_fixture(self) -> None:
        expected = json.loads(
            (ROOT / "device_profiles" / "hwx-layouts.json").read_text()
        )["templates"]
        actual = {}
        for path in sorted((ROOT / "resources").glob("*.hwx")):
            actual[path.name] = hwx_profile.describe(hwx_profile.parse(path))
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

    @unittest.skipUnless(
        os.environ.get("TERMINUS_KERNEL_REFERENCE_MANIFEST"),
        "set TERMINUS_KERNEL_REFERENCE_MANIFEST to test local kernelcaches",
    )
    def test_kernel_profiles_match_confirmed_devices(self) -> None:
        manifest_path = Path(
            os.environ["TERMINUS_KERNEL_REFERENCE_MANIFEST"]
        )
        records = json.loads(manifest_path.read_text())
        self.assertGreaterEqual(len(records), 1)
        for record in records:
            profile_path = ROOT / record["profile"]
            profile = json.loads(profile_path.read_text())
            result = kernel_profile.derive(
                Path(record["kernelcache"]).read_bytes(),
                profile["machine"],
                profile["build"],
            )
            checked = kernel_profile.compare_reference(result, profile_path)
            self.assertEqual(checked["status"], "match")


if __name__ == "__main__":
    unittest.main()
