#!/usr/bin/env python3
"""Derive a kernel layout from a raw fileset kernelcache."""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import struct
from dataclasses import dataclass

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_FILESET_ENTRY = 0x80000035
DYLD_CHAINED_PTR_64_KERNEL_CACHE = 8

HOST_STATS_LEGACY_SIGNATURE = bytes.fromhex("08058052e97ea89b")
HOST_STATS_X1_HEAD = 0x2A1703E8
HOST_STATS_X1_STRIDE = 0x5280050A
HOST_STATS_X1_MADDPT = 0x9B6A2508

PID_HASH_WORDS = (
    0x4A404008,
    0x5286A5A9,
    0x72AFFD69,
    0x1B097D08,
    0x4A483D08,
    0x5294D169,
    0x72B08D89,
    0x1B097D08,
    0x4A484116,
)

# Each pair is (value, mask). Address immediates and branch displacements move
# between builds. Registers, access widths and loop geometry do not.
APERTURE_PATTERN = (
    (0xD503245F, 0xFFFFFFFF),  # BTI c
    (0x90000008, 0x9F00001F),  # ADRP x8
    (0x39400108, 0xFFC003FF),  # LDRB w8, [x8, #imm]
    (0x36000008, 0xFFF8001F),  # TBZ w8, #0, target
    (0xB4000001, 0xFF00001F),  # CBZ x1, target
    (0x90000008, 0x9F00001F),  # ADRP x8
    (0xF9400108, 0xFFC003FF),  # LDR x8, [x8, #imm]
    (0xB9400108, 0xFFFFFFFF),  # LDR w8, [x8]
    (0x34000008, 0xFF00001F),  # CBZ w8, target
    (0xD2800009, 0xFFFFFFFF),  # MOV x9, #0
    (0x9000000A, 0x9F00001F),  # ADRP x10
    (0xF940014A, 0xFFC003FF),  # LDR x10, [x10, #imm]
    (0x9100414B, 0xFFFFFFFF),  # ADD x11, x10, #0x10
    (0x14000000, 0xFC000000),  # B target
    (0x91000529, 0xFFFFFFFF),  # ADD x9, x9, #1
    (0x9100616B, 0xFFFFFFFF),  # ADD x11, x11, #0x18
    (0xF1000508, 0xFFFFFFFF),  # SUBS x8, x8, #1
    (0x54000000, 0xFF00001F),  # B.EQ target
)


@dataclass(frozen=True)
class Section:
    name: str
    segment_name: str
    vmaddr: int
    size: int
    fileoff: int
    flags: int

    @property
    def end(self) -> int:
        return self.vmaddr + self.size


@dataclass(frozen=True)
class Segment:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    initprot: int
    sections: tuple[Section, ...]

    @property
    def end(self) -> int:
        return self.vmaddr + self.vmsize

    def section(self, name: str) -> Section:
        matches = [section for section in self.sections if section.name == name]
        if len(matches) != 1:
            raise ValueError(
                f"{self.name}: expected one {name} section, got {len(matches)}"
            )
        return matches[0]


@dataclass(frozen=True)
class Image:
    name: str
    fileoff: int
    vmaddr: int
    segments: tuple[Segment, ...]

    def segment(self, name: str) -> Segment:
        matches = [segment for segment in self.segments if segment.name == name]
        if len(matches) != 1:
            raise ValueError(f"{self.name}: expected one {name}, got {len(matches)}")
        return matches[0]


def checked_range(blob: bytes, offset: int, size: int, label: str) -> None:
    if offset < 0 or size < 0 or offset > len(blob) or size > len(blob) - offset:
        raise ValueError(f"{label} exceeds the kernelcache")


def u16(blob: bytes, offset: int) -> int:
    checked_range(blob, offset, 2, "16-bit field")
    return struct.unpack_from("<H", blob, offset)[0]


def u32(blob: bytes, offset: int) -> int:
    checked_range(blob, offset, 4, "32-bit field")
    return struct.unpack_from("<I", blob, offset)[0]


def u64(blob: bytes, offset: int) -> int:
    checked_range(blob, offset, 8, "64-bit field")
    return struct.unpack_from("<Q", blob, offset)[0]


def cstring(blob: bytes, offset: int, limit: int) -> str:
    checked_range(blob, offset, limit - offset, "load-command string")
    end = blob.find(b"\0", offset, limit)
    if end < 0:
        raise ValueError("unterminated load-command string")
    return blob[offset:end].decode("utf-8")


def load_commands(blob: bytes, fileoff: int):
    checked_range(blob, fileoff, 32, "Mach-O header")
    magic, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from(
        "<IiiIIIII", blob, fileoff
    )
    if magic != MH_MAGIC_64:
        raise ValueError(f"not a little-endian 64-bit Mach-O at 0x{fileoff:x}")
    cursor = fileoff + 32
    commands_end = cursor + sizeofcmds
    checked_range(blob, cursor, sizeofcmds, "Mach-O load commands")
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", blob, cursor)
        if cmdsize < 8 or cursor + cmdsize > commands_end:
            raise ValueError("invalid Mach-O load command")
        yield cursor, cmd, cmdsize
        cursor += cmdsize
    if cursor != commands_end:
        raise ValueError("Mach-O load-command size mismatch")


def fixed_name(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("ascii")


def segments(blob: bytes, fileoff: int) -> tuple[Segment, ...]:
    result: list[Segment] = []
    for cursor, cmd, cmdsize in load_commands(blob, fileoff):
        if cmd != LC_SEGMENT_64:
            continue
        if cmdsize < 72:
            raise ValueError("truncated segment command")
        (name_raw, vmaddr, vmsize, segment_fileoff, filesize,
         _, initprot, section_count, _) = struct.unpack_from(
            "<16sQQQQiiII", blob, cursor + 8
        )
        if 72 + section_count * 80 > cmdsize:
            raise ValueError("segment section table exceeds its command")
        section_records: list[Section] = []
        for index in range(section_count):
            section_offset = cursor + 72 + index * 80
            (section_raw, section_segment_raw, address, size,
             section_fileoff, _, _, _, flags) = struct.unpack_from(
                "<16s16sQQIIIII", blob, section_offset
            )
            section_records.append(Section(
                fixed_name(section_raw),
                fixed_name(section_segment_raw),
                address,
                size,
                section_fileoff,
                flags,
            ))
        result.append(Segment(fixed_name(name_raw), vmaddr, vmsize,
                              segment_fileoff, filesize, initprot,
                              tuple(section_records)))
    return tuple(result)


def images(blob: bytes) -> dict[str, Image]:
    result: dict[str, Image] = {}
    for cursor, cmd, cmdsize in load_commands(blob, 0):
        if cmd != LC_FILESET_ENTRY:
            continue
        vmaddr, fileoff, name_offset, _ = struct.unpack_from(
            "<QQII", blob, cursor + 8
        )
        name = cstring(blob, cursor + name_offset, cursor + cmdsize)
        result[name] = Image(name, fileoff, vmaddr, segments(blob, fileoff))
    if "com.apple.kernel" not in result:
        raise ValueError("kernelcache has no com.apple.kernel fileset entry")
    return result


def vm_to_file(mapping: tuple[Segment, ...], address: int, size: int = 1) -> int:
    for segment in mapping:
        if address < segment.vmaddr:
            continue
        delta = address - segment.vmaddr
        if delta <= segment.filesize and size <= segment.filesize - delta:
            return segment.fileoff + delta
    raise ValueError(f"address 0x{address:016x} has no file-backed mapping")


def file_to_vm(mapping: tuple[Segment, ...], fileoff: int) -> int:
    for segment in mapping:
        if segment.fileoff <= fileoff < segment.fileoff + segment.filesize:
            return segment.vmaddr + fileoff - segment.fileoff
    raise ValueError(f"file offset 0x{fileoff:x} has no virtual mapping")


def in_vm_range(mapping: tuple[Segment, ...], address: int,
                size: int = 1) -> bool:
    return any(address >= segment.vmaddr and
               size <= segment.vmsize - (address - segment.vmaddr)
               for segment in mapping if address >= segment.vmaddr)


def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def adrp_page(pc: int, instruction: int) -> tuple[int, int]:
    if instruction & 0x9F000000 != 0x90000000:
        raise ValueError(f"expected ADRP, got 0x{instruction:08x}")
    immediate = ((instruction >> 29) & 0x3) | (
        ((instruction >> 5) & 0x7FFFF) << 2
    )
    page = (pc & ~0xFFF) + (sign_extend(immediate, 21) << 12)
    return page & 0xFFFFFFFFFFFFFFFF, instruction & 0x1F


def adrp_add_address(pc: int, adrp: int, add: int) -> int:
    page, register = adrp_page(pc, adrp)
    if add & 0xFF000000 != 0x91000000:
        raise ValueError(f"expected 64-bit ADD immediate, got 0x{add:08x}")
    if (add & 0x1F) != register or ((add >> 5) & 0x1F) != register:
        raise ValueError("ADRP/ADD register mismatch")
    immediate = (add >> 10) & 0xFFF
    if add & (1 << 22):
        immediate <<= 12
    return (page + immediate) & 0xFFFFFFFFFFFFFFFF


def adrp_load_address(pc: int, adrp: int, load: int) -> int:
    page, register = adrp_page(pc, adrp)
    scales = {
        0x39400000: 1,
        0xB9400000: 4,
        0xF9400000: 8,
    }
    scale = scales.get(load & 0xFFC00000)
    if scale is None or ((load >> 5) & 0x1F) != register:
        raise ValueError(f"unsupported ADRP/load pair: 0x{load:08x}")
    return (page + ((load >> 10) & 0xFFF) * scale) & 0xFFFFFFFFFFFFFFFF


def code_word(code: bytes, offset: int) -> int:
    return struct.unpack_from("<I", code, offset)[0]


def find_host_stats(blob: bytes, text: Segment) -> tuple[int, int, int, str]:
    code = blob[text.fileoff:text.fileoff + text.filesize]
    hits: list[tuple[int, int, int, str]] = []
    cursor = 0
    while True:
        cursor = code.find(HOST_STATS_LEGACY_SIGNATURE, cursor)
        if cursor < 0:
            break
        if cursor >= 20 and cursor + 16 <= len(code):
            pc = text.vmaddr + cursor
            cache = adrp_add_address(
                pc + 8, code_word(code, cursor + 8),
                code_word(code, cursor + 12)
            )
            backing = adrp_add_address(
                pc - 20, code_word(code, cursor - 20),
                code_word(code, cursor - 16)
            )
            hits.append((pc, cache + 0x28, backing + 8, "umull"))
        cursor += 4

    for offset in range(20, len(code) - 20, 4):
        if (code_word(code, offset) != HOST_STATS_X1_HEAD or
                code_word(code, offset + 12) != HOST_STATS_X1_STRIDE or
                code_word(code, offset + 16) != HOST_STATS_X1_MADDPT):
            continue
        pc = text.vmaddr + offset
        cache = adrp_add_address(
            pc + 4, code_word(code, offset + 4),
            code_word(code, offset + 8)
        )
        backing = adrp_add_address(
            pc - 20, code_word(code, offset - 20),
            code_word(code, offset - 16)
        )
        hits.append((pc, cache + 0x28, backing + 8, "maddpt"))

    if len(hits) != 1:
        raise ValueError(
            f"HOST_VM_INFO64 signature count is {len(hits)}, expected 1"
        )
    return hits[0]


def find_pid_hash_descriptor(blob: bytes,
                             text: Segment) -> tuple[int, int]:
    code = blob[text.fileoff:text.fileoff + text.filesize]
    signature = struct.pack("<9I", *PID_HASH_WORDS)
    hits: list[tuple[int, int]] = []
    cursor = 0
    while True:
        cursor = code.find(signature, cursor)
        if cursor < 0:
            break
        if cursor & 3 == 0 and cursor + 18 * 4 <= len(code):
            pc = text.vmaddr + cursor
            try:
                descriptor = adrp_load_address(
                    pc + 14 * 4,
                    code_word(code, cursor + 14 * 4),
                    code_word(code, cursor + 17 * 4),
                )
            except ValueError:
                descriptor = 0
            if descriptor:
                hits.append((pc, descriptor))
        cursor += 4
    if len(hits) != 1:
        raise ValueError(f"PID hash signature count is {len(hits)}, expected 1")
    return hits[0]


def pattern_matches(code: bytes, offset: int,
                    pattern: tuple[tuple[int, int], ...]) -> bool:
    return all(code_word(code, offset + index * 4) & mask == value
               for index, (value, mask) in enumerate(pattern))


def find_aperture_table(blob: bytes,
                        text: Segment) -> tuple[int, int, int]:
    code = blob[text.fileoff:text.fileoff + text.filesize]
    size = len(APERTURE_PATTERN) * 4
    hits: list[tuple[int, int, int]] = []
    for offset in range(0, len(code) - size + 1, 4):
        if not pattern_matches(code, offset, APERTURE_PATTERN):
            continue
        pc = text.vmaddr + offset
        count = adrp_load_address(
            pc + 5 * 4,
            code_word(code, offset + 5 * 4),
            code_word(code, offset + 6 * 4),
        )
        table = adrp_load_address(
            pc + 10 * 4,
            code_word(code, offset + 10 * 4),
            code_word(code, offset + 11 * 4),
        )
        hits.append((pc, count, table))
    if len(hits) != 1:
        raise ValueError(
            f"physical-aperture signature count is {len(hits)}, expected 1"
        )
    return hits[0]


def find_string_addresses(blob: bytes, mapping: tuple[Segment, ...],
                          value: bytes) -> set[int]:
    result: set[int] = set()
    cursor = 0
    while True:
        cursor = blob.find(value, cursor)
        if cursor < 0:
            break
        try:
            result.add(file_to_vm(mapping, cursor))
        except ValueError:
            pass
        cursor += 1
    return result


def find_socket_debug(blob: bytes, root: tuple[Segment, ...],
                      text: Segment) -> tuple[int, int]:
    strings = find_string_addresses(blob, root, b"sbappendstream\0")
    if not strings:
        raise ValueError("kernelcache has no sbappendstream string")
    code = blob[text.fileoff:text.fileoff + text.filesize]
    hits: list[tuple[int, int]] = []
    for offset in range(20, len(code) - 8, 4):
        adrp = code_word(code, offset)
        add = code_word(code, offset + 4)
        if (adrp & 0x9F00001F) != 0x90000001:
            continue
        try:
            target = adrp_add_address(text.vmaddr + offset, adrp, add)
        except ValueError:
            continue
        if target not in strings:
            continue
        # The string is used only when the 32-bit debug switch is nonzero.
        # The five preceding instructions load the switch, preserve the queue
        # tail and branch around this diagnostic call. Require that complete
        # flow so an unrelated string reference cannot become a kernel write.
        if (code_word(code, offset - 20) != 0xF9401A74 or
                (code_word(code, offset - 16) & 0x9F00001F) != 0x90000017 or
                (code_word(code, offset - 12) & 0xFFC003FF) != 0xB94002E9 or
                code_word(code, offset - 8) != 0xAA1403E8 or
                (code_word(code, offset - 4) & 0xFF00001F) != 0x34000009):
            continue
        debug = adrp_load_address(
            text.vmaddr + offset - 16,
            code_word(code, offset - 16),
            code_word(code, offset - 12),
        )
        hits.append((text.vmaddr + offset, debug))
    if len(hits) != 1:
        raise ValueError(
            f"sbappendstream debug signature count is {len(hits)}, expected 1"
        )
    return hits[0]


def chained_pointer_values(blob: bytes, root: tuple[Segment, ...],
                           addresses: set[int]) -> dict[int, int]:
    desired = {vm_to_file(root, address, 8): address for address in addresses}
    result: dict[int, int] = {}
    commands = [(cursor, size) for cursor, command, size in load_commands(blob, 0)
                if command == LC_DYLD_CHAINED_FIXUPS]
    if len(commands) != 1:
        raise ValueError(
            f"expected one chained-fixup command, got {len(commands)}"
        )
    cursor, command_size = commands[0]
    if command_size < 16:
        raise ValueError("truncated chained-fixup command")
    dataoff, datasize = struct.unpack_from("<II", blob, cursor + 8)
    checked_range(blob, dataoff, datasize, "chained-fixup data")
    if datasize < 28 or u32(blob, dataoff) != 0:
        raise ValueError("unsupported chained-fixup header")
    starts = dataoff + u32(blob, dataoff + 4)
    checked_range(blob, starts, 4, "chained starts")
    segment_count = u32(blob, starts)
    if segment_count > len(root):
        raise ValueError("chained starts has too many segments")
    checked_range(blob, starts + 4, segment_count * 4,
                  "chained segment offsets")
    image_base = min(segment.vmaddr for segment in root)

    for segment_index in range(segment_count):
        relative = u32(blob, starts + 4 + segment_index * 4)
        if relative == 0:
            continue
        record = starts + relative
        checked_range(blob, record, 22, "chained segment record")
        record_size = u32(blob, record)
        page_size = u16(blob, record + 4)
        pointer_format = u16(blob, record + 6)
        segment_offset = u64(blob, record + 8)
        page_count = u16(blob, record + 20)
        if (record_size < 22 + page_count * 2 or
                pointer_format != DYLD_CHAINED_PTR_64_KERNEL_CACHE or
                page_size == 0):
            raise ValueError("unsupported chained segment format")
        checked_range(blob, record, record_size, "chained segment record")
        segment = root[segment_index]
        if image_base + segment_offset != segment.vmaddr:
            raise ValueError("chained segment offset does not match Mach-O")
        for page_index in range(page_count):
            start = u16(blob, record + 22 + page_index * 2)
            if start == 0xFFFF:
                continue
            if start & 0x8000:
                raise ValueError("multi-start chained page is unsupported")
            pointer = segment.fileoff + page_index * page_size + start
            page_end = min(segment.fileoff + (page_index + 1) * page_size,
                           segment.fileoff + segment.filesize)
            while True:
                checked_range(blob, pointer, 8, "chained pointer")
                if pointer >= page_end:
                    raise ValueError("chained pointer left its page")
                raw = u64(blob, pointer)
                if pointer in desired:
                    cache_level = (raw >> 30) & 0x3
                    if cache_level != 0:
                        raise ValueError("kernel pointer uses another cache level")
                    result[desired[pointer]] = image_base + (raw & 0x3FFFFFFF)
                next_delta = (raw >> 51) & 0xFFF
                if next_delta == 0:
                    break
                pointer += next_delta * 4
            if len(result) == len(addresses):
                return result
    missing = sorted(addresses - result.keys())
    raise ValueError(
        "fields are not in chained fixups: " +
        ", ".join(f"0x{address:016x}" for address in missing)
    )


def derive_trace(graphics: Image) -> tuple[int, int, Section]:
    common = graphics.segment("__DATA").section("__common")
    if common.size < 0x18004:
        raise ValueError("IOMobileGraphicsFamily.__common is too small")
    counter = common.end - 4
    ring = counter - 0x18000
    if ring < common.vmaddr:
        raise ValueError("graphics trace ring exceeds __common")
    return ring, counter, common


def scratch_candidates(kernel: Image, ane_name: str,
                       trace_ring: int,
                       trace_counter: int) -> list[tuple[int, str]]:
    size = 0x3000
    kernel_text = kernel.segment("__TEXT")
    address_prefix = kernel_text.vmaddr >> 40
    if not (ane_name.endswith("AppleH11ANEInterface") or
            ane_name.endswith("AppleH16ANEInterface")):
        raise ValueError(f"unsupported ANE interface for scratch: {ane_name}")

    candidates: dict[str, int] = {}
    data = kernel.segment("__DATA")
    try:
        bss = data.section("__bss")
    except ValueError:
        bss = None
    if bss:
        data_pad = (data.end - size) & ~0xFFF
        if (data_pad >= bss.end and data_pad + size <= data.end and
                not any(section.size and section.end > data_pad and
                        section.vmaddr < data_pad + size
                        for section in data.sections)):
            candidates["kernel __DATA linker tail"] = data_pad
    ring_tail = trace_counter - size
    if ring_tail >= trace_ring and ring_tail + size <= trace_counter:
        candidates["final 0x3000 bytes of the graphics trace ring"] = ring_tail
    linkinfo = kernel.segment("__LINKINFO")
    if linkinfo.vmaddr >= size:
        candidates["anonymous prelink tail before __LINKINFO"] = \
            linkinfo.vmaddr - size

    if address_prefix == 0xFFFFFE:
        order = ("anonymous prelink tail before __LINKINFO",
                 "final 0x3000 bytes of the graphics trace ring",
                 "kernel __DATA linker tail")
    elif ane_name.endswith("AppleH16ANEInterface"):
        order = ("final 0x3000 bytes of the graphics trace ring",
                 "kernel __DATA linker tail",
                 "anonymous prelink tail before __LINKINFO")
    else:
        order = ("kernel __DATA linker tail",
                 "final 0x3000 bytes of the graphics trace ring",
                 "anonymous prelink tail before __LINKINFO")
    return [(candidates[kind], kind) for kind in order if kind in candidates]


def validate_scratch(blob: bytes, root: tuple[Segment, ...],
                     members: dict[str, Image], scratch: int,
                     scratch_kind: str) -> None:
    size = 0x3000
    containers = [segment for segment in root
                  if segment.vmaddr <= scratch and
                  scratch + size <= segment.end]
    if len(containers) != 1 or not containers[0].initprot & 2:
        raise ValueError("scratch is not inside one writable BootKC segment")
    fileoff = vm_to_file(root, scratch, size)
    if any(blob[fileoff:fileoff + size]):
        raise ValueError("scratch is not zero-filled in the release image")

    # A linker tail is owned only by the kernel segment, a trace tail only by
    # the graphics segment, and an anonymous prelink tail by no member image.
    # This complete ownership rule rejects an apparently empty range that a
    # different fileset member will initialize or use at runtime.
    owners = sorted((image.name, segment.name)
                    for image in members.values()
                    for segment in image.segments
                    if segment.vmsize and segment.end > scratch and
                    segment.vmaddr < scratch + size)
    expected = {
        "kernel __DATA linker tail": [
            ("com.apple.kernel", "__DATA"),
        ],
        "final 0x3000 bytes of the graphics trace ring": [
            ("com.apple.iokit.IOMobileGraphicsFamily", "__DATA"),
        ],
        "anonymous prelink tail before __LINKINFO": [],
    }[scratch_kind]
    if owners != expected:
        raise ValueError(
            f"scratch ownership changed: expected {expected}, got {owners}"
        )


def h64(value: int) -> str:
    return f"0x{value:016x}"


def derive(blob: bytes, machine: str, build: str) -> dict[str, object]:
    members = images(blob)
    root = segments(blob, 0)
    kernel = members["com.apple.kernel"]
    graphics = members.get("com.apple.iokit.IOMobileGraphicsFamily")
    if not graphics:
        raise ValueError("kernelcache has no IOMobileGraphicsFamily")
    ane_names = sorted(name for name in members if re.fullmatch(
        r"com\.apple\.driver\.AppleH\d+ANEInterface", name
    ))
    if len(ane_names) != 1:
        raise ValueError(f"expected one AppleH*ANEInterface, got {ane_names}")
    ane_name = ane_names[0]

    kernel_text = kernel.segment("__TEXT")
    kernel_exec = kernel.segment("__TEXT_EXEC")
    linkinfo = kernel.segment("__LINKINFO")
    trace_ring, trace_counter, trace_common = derive_trace(graphics)
    scratch = 0
    scratch_kind = ""
    for candidate, kind in scratch_candidates(
            kernel, ane_name, trace_ring, trace_counter):
        try:
            validate_scratch(blob, root, members, candidate, kind)
        except ValueError:
            continue
        scratch, scratch_kind = candidate, kind
        break
    if not scratch:
        raise ValueError("no structurally unused 0x3000-byte scratch range")

    host_signature, host_control, host_data_from_code, host_variant = \
        find_host_stats(blob, kernel_exec)
    pid_signature, pid_hash = find_pid_hash_descriptor(blob, kernel_exec)
    aperture_signature, aperture_count, aperture_table = find_aperture_table(
        blob, kernel_exec
    )
    socket_signature, socket_debug = find_socket_debug(blob, root, kernel_exec)

    ack_control = host_control + 0x28
    bulk_control = host_control + 0xF0
    pointer_fields = {
        host_control + 0x18,
        ack_control + 0x18,
        bulk_control + 0x18,
    }
    pointers = chained_pointer_values(blob, root, pointer_fields)
    host_data = pointers[host_control + 0x18]
    if host_data != host_data_from_code:
        raise ValueError(
            "HOST_VM_INFO64 code path and chained pointer disagree: "
            f"0x{host_data_from_code:016x} != 0x{host_data:016x}"
        )

    image_size = linkinfo.vmaddr - kernel_text.vmaddr
    image_end = kernel_text.vmaddr + image_size
    for label, address, size in (
        ("trace ring", trace_ring, 0x18000),
        ("trace counter", trace_counter, 4),
        ("scratch", scratch, 0x3000),
        ("host control", host_control, 0x28),
        ("host data", host_data, 0x1A0),
        ("PID hash descriptor", pid_hash, 8),
        ("aperture count pointer", aperture_count, 8),
        ("aperture table pointer", aperture_table, 8),
        ("socket debug", socket_debug, 4),
    ):
        if address < kernel_text.vmaddr or address + size > image_end:
            raise ValueError(f"{label} is outside the measured BootKC image")
    for label, address in (
        ("PID hash descriptor", pid_hash),
        ("aperture count pointer", aperture_count),
        ("aperture table pointer", aperture_table),
        ("socket debug", socket_debug),
    ):
        if not in_vm_range(root, address):
            raise ValueError(f"{label} has no mapped kernel range")

    return {
        "schema": 2,
        "status": "candidate",
        "machine": machine,
        "build": build,
        "kernel_sha256": hashlib.sha256(blob).hexdigest(),
        "ane_interface": ane_name,
        "addresses": {
            "static_kernel_base": h64(kernel_text.vmaddr),
            "image_size": f"0x{image_size:x}",
            "text_exec_base": h64(kernel_exec.vmaddr),
            "text_exec_probe_size": f"0x{min(kernel_exec.vmsize, 0x100000):x}",
            "trace_ring_base": h64(trace_ring),
            "trace_ring_counter": h64(trace_counter),
            "scratch_base": h64(scratch),
            "scratch_size": "0x3000",
            "host_vm_info64_control_base": h64(host_control),
            "host_vm_info64_data_base": h64(host_data),
            "host_vm_info64_size": "0x1a0",
            "socket_pid_hash_descriptor": h64(pid_hash),
            "socket_aperture_count_pointer": h64(aperture_count),
            "socket_aperture_table_pointer": h64(aperture_table),
            "socket_debug": h64(socket_debug),
            "bulk_read_control_base": h64(bulk_control),
            "bulk_read_data_base": h64(pointers[bulk_control + 0x18]),
            "bulk_read_ack_control_base": h64(ack_control),
            "bulk_read_ack_data_base": h64(pointers[ack_control + 0x18]),
        },
        "evidence": {
            "host_stats_signature": h64(host_signature),
            "host_stats_variant": host_variant,
            "pid_hash_signature": h64(pid_signature),
            "physical_aperture_signature": h64(aperture_signature),
            "socket_debug_string_reference": h64(socket_signature),
            "graphics_common_base": h64(trace_common.vmaddr),
            "graphics_common_size": f"0x{trace_common.size:x}",
            "scratch_derivation": scratch_kind,
            "chained_fixup_base": h64(min(segment.vmaddr for segment in root)),
        },
    }


def integer(value: object) -> int:
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value, 0)
    raise ValueError(f"address value is not an integer: {value!r}")


def compare_reference(result: dict[str, object],
                      path: pathlib.Path) -> dict[str, object]:
    reference = json.loads(path.read_text())
    mismatches: list[str] = []
    for key in ("machine", "build", "kernel_sha256", "ane_interface"):
        if reference.get(key) != result.get(key):
            mismatches.append(
                f"{key}: reference={reference.get(key)!r} "
                f"derived={result.get(key)!r}"
            )
    expected_addresses = reference.get("addresses", {})
    actual_addresses = result.get("addresses", {})
    exceptions = set(reference.get("dynamic_reference_exceptions", []))
    compared = 0
    for key, expected in expected_addresses.items():
        if key in exceptions or key not in actual_addresses:
            continue
        compared += 1
        if integer(expected) != integer(actual_addresses[key]):
            mismatches.append(
                f"addresses.{key}: reference={expected} "
                f"derived={actual_addresses[key]}"
            )
    if mismatches:
        raise ValueError("reference mismatch:\n  " + "\n  ".join(mismatches))
    return {
        "path": str(path),
        "status": "match",
        "address_fields_compared": compared,
        "exceptions": sorted(exceptions),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernelcache", type=pathlib.Path,
                        help="raw, decompressed fileset kernelcache")
    parser.add_argument("--machine")
    parser.add_argument("--build")
    parser.add_argument("--reference", type=pathlib.Path,
                        help="confirmed device profile to check")
    args = parser.parse_args()

    reference = json.loads(args.reference.read_text()) if args.reference else {}
    machine = args.machine or reference.get("machine")
    build = args.build or reference.get("build")
    if not machine or not build:
        parser.error("--machine and --build are required without --reference")
    result = derive(args.kernelcache.read_bytes(), machine, build)
    if args.reference:
        result["reference"] = compare_reference(result, args.reference)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
