#!/usr/bin/env python3
"""Derive patch locations from sealed Terminus HWX templates."""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import struct
from dataclasses import dataclass

HWX_MAGIC_64 = 0xBEEFFACE
HWX_CPU_TYPE = 0x80
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x02

MACH_HEADER_64_SIZE = 0x20
SEGMENT_COMMAND_64_SIZE = 0x48
SECTION_64_SIZE = 0x50
NLIST_64_SIZE = 0x10
RELOCATION_SIZE = 0x08
PLANAR_MAP_MINIMUM_SIZE = 0xDC

MAXIMUM_LOAD_COMMANDS = 128
MAXIMUM_SECTIONS = 256
MAXIMUM_SYMBOLS = 4096
MAXIMUM_RELOCATIONS = 16384
MAXIMUM_PLANAR_MAPS = 512


@dataclass(frozen=True)
class Symbol:
    name: str
    value: int


@dataclass(frozen=True)
class Relocation:
    address: int
    info: int
    file_offset: int

    @property
    def symbol(self) -> int:
        return self.info & 0x00FFFFFF

    @property
    def kind(self) -> int:
        return self.info >> 24


@dataclass(frozen=True)
class PlanarMap:
    file_offset: int
    runtime_offset: int
    map_type: int
    plane: int
    assignment: int
    additive: int
    self_symbol: int
    prefix_symbol: int
    group_symbol: int
    prefix_value: int


@dataclass(frozen=True)
class HWXImage:
    path: pathlib.Path
    blob: bytes
    cpu_subtype: int
    runtime_file_offset: int
    runtime_size: int
    runtime_address: int
    symbols: tuple[Symbol, ...]
    relocations: tuple[Relocation, ...]
    maps: tuple[PlanarMap, ...]

    def symbol_index(self, name: str) -> int:
        matches = [index for index, symbol in enumerate(self.symbols)
                   if symbol.name == name]
        if len(matches) != 1:
            raise ValueError(
                f"{self.path.name}: expected one symbol {name!r}, got {len(matches)}"
            )
        return matches[0]

    def symbol_file_offset(self, name: str) -> int:
        symbol = self.symbols[self.symbol_index(name)]
        if not (self.runtime_address <= symbol.value <
                self.runtime_address + self.runtime_size):
            raise ValueError(
                f"{self.path.name}: symbol {name!r} is outside __runtime"
            )
        return self.runtime_file_offset + symbol.value - self.runtime_address

    def group_name(self, planar_map: PlanarMap) -> str:
        return self.symbols[planar_map.group_symbol].name


def checked_range(blob: bytes, offset: int, size: int, label: str) -> None:
    if offset < 0 or size < 0 or offset > len(blob) or size > len(blob) - offset:
        raise ValueError(f"{label} exceeds the HWX file")


def u32(blob: bytes, offset: int) -> int:
    checked_range(blob, offset, 4, "32-bit field")
    return struct.unpack_from("<I", blob, offset)[0]


def u64(blob: bytes, offset: int) -> int:
    checked_range(blob, offset, 8, "64-bit field")
    return struct.unpack_from("<Q", blob, offset)[0]


def fixed_name(blob: bytes, offset: int) -> str:
    checked_range(blob, offset, 16, "fixed name")
    return blob[offset:offset + 16].split(b"\0", 1)[0].decode("ascii")


def cstring(blob: bytes, offset: int, end: int) -> str:
    checked_range(blob, offset, end - offset, "string table")
    terminator = blob.find(b"\0", offset, end)
    if terminator < 0:
        raise ValueError("unterminated HWX symbol name")
    return blob[offset:terminator].decode("utf-8")


def relocation_matches(relocations: dict[int, Relocation],
                       address: int, symbol: int) -> bool:
    relocation = relocations.get(address)
    return bool(relocation and relocation.kind == 0x0D and
                relocation.symbol == symbol)


def parse(path: pathlib.Path) -> HWXImage:
    blob = path.read_bytes()
    checked_range(blob, 0, MACH_HEADER_64_SIZE, "HWX header")
    if u32(blob, 0) != HWX_MAGIC_64 or u32(blob, 4) != HWX_CPU_TYPE:
        raise ValueError(f"{path.name}: invalid HWX 64-bit header")
    cpu_subtype = u32(blob, 8)
    command_count = u32(blob, 16)
    command_bytes = u32(blob, 20)
    if command_count == 0 or command_count > MAXIMUM_LOAD_COMMANDS:
        raise ValueError(f"{path.name}: invalid load-command count")
    checked_range(blob, MACH_HEADER_64_SIZE, command_bytes,
                  "HWX load commands")
    commands_end = MACH_HEADER_64_SIZE + command_bytes

    runtime_records: list[tuple[int, int, int, int, int]] = []
    symtab_records: list[tuple[int, int, int, int]] = []
    cursor = MACH_HEADER_64_SIZE
    for _ in range(command_count):
        command = u32(blob, cursor)
        command_size = u32(blob, cursor + 4)
        if command_size < 8 or command_size & 7 or command_size > commands_end - cursor:
            raise ValueError(f"{path.name}: invalid HWX load command")
        if command == LC_SEGMENT_64:
            if command_size < SEGMENT_COMMAND_64_SIZE:
                raise ValueError(f"{path.name}: truncated segment command")
            section_count = u32(blob, cursor + 64)
            if section_count > MAXIMUM_SECTIONS or (
                    SEGMENT_COMMAND_64_SIZE + section_count * SECTION_64_SIZE >
                    command_size):
                raise ValueError(f"{path.name}: invalid section table")
            if fixed_name(blob, cursor + 8) == "__RUNTIME":
                for index in range(section_count):
                    section = cursor + SEGMENT_COMMAND_64_SIZE + index * SECTION_64_SIZE
                    if (fixed_name(blob, section) != "__runtime" or
                            fixed_name(blob, section + 16) != "__RUNTIME"):
                        continue
                    runtime_records.append((
                        u64(blob, section + 32),
                        u64(blob, section + 40),
                        u32(blob, section + 48),
                        u32(blob, section + 56),
                        u32(blob, section + 60),
                    ))
        elif command == LC_SYMTAB:
            if command_size < 24:
                raise ValueError(f"{path.name}: truncated symbol command")
            symtab_records.append((
                u32(blob, cursor + 8),
                u32(blob, cursor + 12),
                u32(blob, cursor + 16),
                u32(blob, cursor + 20),
            ))
        cursor += command_size
    if cursor != commands_end:
        raise ValueError(f"{path.name}: load-command size mismatch")
    if len(runtime_records) != 1 or len(symtab_records) != 1:
        raise ValueError(
            f"{path.name}: expected one __runtime section and one symbol table"
        )

    (runtime_address, runtime_size, runtime_file_offset,
     relocation_file_offset, relocation_count) = runtime_records[0]
    symbol_file_offset, symbol_count, string_file_offset, string_size = symtab_records[0]
    if runtime_size < PLANAR_MAP_MINIMUM_SIZE:
        raise ValueError(f"{path.name}: __runtime is too small")
    checked_range(blob, runtime_file_offset, runtime_size, "HWX __runtime")
    if symbol_count == 0 or symbol_count > MAXIMUM_SYMBOLS:
        raise ValueError(f"{path.name}: invalid symbol count")
    checked_range(blob, symbol_file_offset, symbol_count * NLIST_64_SIZE,
                  "HWX symbol table")
    checked_range(blob, string_file_offset, string_size, "HWX string table")
    if relocation_count == 0 or relocation_count > MAXIMUM_RELOCATIONS:
        raise ValueError(f"{path.name}: invalid relocation count")
    checked_range(blob, relocation_file_offset,
                  relocation_count * RELOCATION_SIZE,
                  "HWX relocation table")

    symbols: list[Symbol] = []
    for index in range(symbol_count):
        record = symbol_file_offset + index * NLIST_64_SIZE
        string_index = u32(blob, record)
        if string_index >= string_size:
            raise ValueError(f"{path.name}: symbol name exceeds string table")
        name = cstring(blob, string_file_offset + string_index,
                       string_file_offset + string_size)
        symbols.append(Symbol(name, u64(blob, record + 8)))

    relocations: list[Relocation] = []
    prior_address = -1
    for index in range(relocation_count):
        record = relocation_file_offset + index * RELOCATION_SIZE
        address = u32(blob, record)
        if address >= runtime_size or address <= prior_address:
            raise ValueError(f"{path.name}: invalid or unsorted relocation table")
        relocations.append(Relocation(address, u32(blob, record + 4), record))
        prior_address = address
    relocations_by_address = {relocation.address: relocation
                              for relocation in relocations}

    maps: list[PlanarMap] = []
    seen_symbols: set[int] = set()
    for runtime_offset in range(0, runtime_size - PLANAR_MAP_MINIMUM_SIZE + 1, 4):
        file_offset = runtime_file_offset + runtime_offset
        size_words = u32(blob, file_offset + 4)
        if (size_words < PLANAR_MAP_MINIMUM_SIZE // 4 or
                size_words * 4 > runtime_size - runtime_offset or
                u32(blob, file_offset + 0x24) != 4):
            continue
        map_type = u32(blob, file_offset + 0x34)
        if map_type >> 16 not in (6, 7, 8):
            continue
        self_symbol = u32(blob, file_offset + 0x1C)
        prefix_symbol = u32(blob, file_offset + 0x58)
        group_symbol = u32(blob, file_offset + 0xD8)
        if max(self_symbol, prefix_symbol, group_symbol) >= len(symbols):
            continue
        if symbols[self_symbol].value != runtime_address + runtime_offset:
            continue
        if not (relocation_matches(relocations_by_address,
                                   runtime_offset + 0x1C, self_symbol) and
                relocation_matches(relocations_by_address,
                                   runtime_offset + 0x58, prefix_symbol) and
                relocation_matches(relocations_by_address,
                                   runtime_offset + 0xD8, group_symbol)):
            continue
        if self_symbol in seen_symbols:
            raise ValueError(f"{path.name}: duplicate PlanarMap symbol")
        seen_symbols.add(self_symbol)
        maps.append(PlanarMap(
            file_offset=file_offset,
            runtime_offset=runtime_offset,
            map_type=map_type,
            plane=u32(blob, file_offset + 0x64),
            assignment=u32(blob, file_offset + 0x9C),
            additive=u32(blob, file_offset + 0xB8),
            self_symbol=self_symbol,
            prefix_symbol=prefix_symbol,
            group_symbol=group_symbol,
            prefix_value=symbols[prefix_symbol].value,
        ))
        if len(maps) > MAXIMUM_PLANAR_MAPS:
            raise ValueError(f"{path.name}: too many PlanarMaps")
    if not maps:
        raise ValueError(f"{path.name}: no verified PlanarMaps")
    return HWXImage(path, blob, cpu_subtype, runtime_file_offset,
                    runtime_size, runtime_address, tuple(symbols),
                    tuple(relocations), tuple(maps))


def hex_offsets(values: list[int] | tuple[int, ...]) -> list[str]:
    return [f"0x{value:x}" for value in values]


def next_power_of_two(value: int) -> int:
    result = 1
    while result < value:
        result *= 2
    return result


def resolve_native_read(image: HWXImage) -> dict[str, object]:
    inputs = sorted(
        (planar_map for planar_map in image.maps
         if planar_map.map_type >> 16 in (6, 8)),
        key=lambda planar_map: (
            planar_map.prefix_value,
            planar_map.group_symbol,
            planar_map.plane,
            planar_map.map_type,
            planar_map.runtime_offset,
        ),
    )
    if len({planar_map.prefix_value for planar_map in inputs}) != len(inputs):
        raise ValueError(f"{image.path.name}: native-read prefix order is ambiguous")
    candidates: list[tuple[int, list[PlanarMap]]] = []
    for group in {planar_map.group_symbol for planar_map in inputs}:
        indices = [index for index, planar_map in enumerate(inputs)
                   if planar_map.group_symbol == group]
        maps = [inputs[index] for index in indices]
        planes = {planar_map.plane for planar_map in maps}
        if (len(maps) == 4 and indices == list(range(indices[0], indices[0] + 4)) and
                all(planar_map.assignment == 0 and planar_map.additive == 0
                    for planar_map in maps) and
                planes in ({235, 236, 251, 252}, {237, 238, 251, 252})):
            candidates.append((indices[0], maps))
    if len(candidates) != 1:
        raise ValueError(
            f"{image.path.name}: native-read layout matches {len(candidates)} groups"
        )
    common_index, maps = candidates[0]
    capacity = next_power_of_two(common_index + 1)
    if any(common_index * 0x80 + 0x50 + planar_map.plane * 4 + 4 >
           capacity * 0x80 for planar_map in maps):
        raise ValueError(f"{image.path.name}: native-read plane exceeds vector")
    return {
        "map_file_offsets_by_plane": {
            str(planar_map.plane): f"0x{planar_map.file_offset:x}"
            for planar_map in maps
        },
        "common_input_index": common_index,
        "vector_capacity_records": capacity,
    }


def indexed_ordinary_map(image: HWXImage,
                         planar_map: PlanarMap) -> tuple[str, int, int] | None:
    if (planar_map.map_type != 0x00060001 or
            planar_map.prefix_symbol != planar_map.group_symbol or
            planar_map.assignment == 0 or
            planar_map.assignment != planar_map.additive):
        return None
    match = re.fullmatch(r"([A-Za-z])(\d{2,9})",
                         image.group_name(planar_map))
    if not match:
        return None
    return match.group(1), len(match.group(2)), int(match.group(2))


def resolve_generic_read(image: HWXImage) -> dict[str, object]:
    common_candidates: list[tuple[int, int]] = []
    for low_index, low in enumerate(image.maps):
        if (low.map_type != 0x00080002 or low.additive != 0 or
                low.prefix_symbol != low.group_symbol):
            continue
        members = [(index, planar_map)
                   for index, planar_map in enumerate(image.maps)
                   if planar_map.group_symbol == low.group_symbol]
        highs = [(index, planar_map) for index, planar_map in members
                 if planar_map.map_type == 0x00080001 and
                 planar_map.additive == 0 and
                 planar_map.prefix_symbol == planar_map.group_symbol]
        if (len(members) == 2 and len(highs) == 1 and
                highs[0][0] == low_index + 1 and
                highs[0][1].plane == low.plane + 1):
            common_candidates.append((low_index, highs[0][0]))
    if len(common_candidates) != 1:
        raise ValueError(
            f"{image.path.name}: generic-read common pair matches "
            f"{len(common_candidates)} groups"
        )
    common_low_index, common_high_index = common_candidates[0]
    common_low = image.maps[common_low_index]
    common_name = image.group_name(common_low)

    runs: list[tuple[int, int]] = []
    index = 0
    while index < common_low_index:
        current = indexed_ordinary_map(image, image.maps[index])
        if not current:
            index += 1
            continue
        prefix, digits, number = current
        start = index
        end = index
        while end + 1 < common_low_index:
            following = indexed_ordinary_map(image, image.maps[end + 1])
            if not following:
                break
            next_prefix, next_digits, next_number = following
            if (next_prefix != prefix or next_digits != digits or number == 0 or
                    next_number + 1 != number):
                break
            end += 1
            number = next_number
        if (end - start + 1 >= 2 and
                image.group_name(image.maps[start]) > common_name and
                image.group_name(image.maps[end]) > common_name):
            runs.append((start, end))
        index = end + 1
    if len(runs) != 1:
        raise ValueError(
            f"{image.path.name}: generic-read promotion run matches {len(runs)} runs"
        )
    run_start, run_end = runs[0]
    promoted = (image.maps[run_end - 1], image.maps[run_end])

    groups: dict[int, str] = {}
    names: set[str] = set()
    for planar_map in image.maps:
        if planar_map.map_type >> 16 not in (6, 8):
            continue
        if planar_map.prefix_symbol != planar_map.group_symbol:
            raise ValueError(
                f"{image.path.name}: generic-read input prefix topology changed"
            )
        name = image.group_name(planar_map)
        if planar_map.group_symbol not in groups and name in names:
            raise ValueError(f"{image.path.name}: duplicate input group name")
        groups[planar_map.group_symbol] = name
        names.add(name)
    if common_low.group_symbol not in groups:
        raise ValueError(f"{image.path.name}: common input group is missing")
    common_input_index = sum(
        name < common_name for symbol, name in groups.items()
        if symbol != common_low.group_symbol
    )
    capacity = next_power_of_two(common_input_index + 1)

    relocation_by_address = {relocation.address: relocation
                             for relocation in image.relocations}
    prefix_relocations: list[int] = []
    group_relocations: list[int] = []
    for planar_map in promoted:
        prefix = relocation_by_address.get(planar_map.runtime_offset + 0x58)
        group = relocation_by_address.get(planar_map.runtime_offset + 0xD8)
        if not prefix or not group:
            raise ValueError(f"{image.path.name}: promotion relocation is missing")
        prefix_relocations.append(prefix.file_offset)
        group_relocations.append(group.file_offset)
    return {
        "promoted_map_file_offsets": hex_offsets(
            [planar_map.file_offset for planar_map in promoted]
        ),
        "promoted_prefix_relocation_file_offsets": hex_offsets(prefix_relocations),
        "promoted_group_relocation_file_offsets": hex_offsets(group_relocations),
        "common_map_file_offsets": hex_offsets([
            common_low.file_offset,
            image.maps[common_high_index].file_offset,
        ]),
        "common_symbol": common_low.group_symbol,
        "common_input_index": common_input_index,
        "vector_capacity_records": capacity,
        "source_run_length": run_end - run_start + 1,
    }


def resolve_zero(image: HWXImage) -> dict[str, object]:
    lows = sorted((planar_map for planar_map in image.maps
                   if planar_map.map_type == 0x00080002 and
                   planar_map.plane == 105 and planar_map.additive == 0),
                  key=lambda planar_map: planar_map.runtime_offset)
    highs = sorted((planar_map for planar_map in image.maps
                    if planar_map.map_type == 0x00080001 and
                    planar_map.plane == 106 and planar_map.additive == 0),
                   key=lambda planar_map: planar_map.runtime_offset)
    if not lows or len(lows) != len(highs) or len(lows) > 2:
        raise ValueError(f"{image.path.name}: invalid zero-map pair count")
    group = lows[0].group_symbol
    for index, (low, high) in enumerate(zip(lows, highs)):
        if (not low.runtime_offset < high.runtime_offset or
                (index + 1 < len(lows) and
                 not high.runtime_offset < lows[index + 1].runtime_offset) or
                low.group_symbol != group or high.group_symbol != group):
            raise ValueError(f"{image.path.name}: zero maps are not one ordered group")
    result: dict[str, object] = {
        "pair_count": len(lows),
        "low_map_file_offsets": hex_offsets(
            [planar_map.file_offset for planar_map in lows]
        ),
        "high_map_file_offsets": hex_offsets(
            [planar_map.file_offset for planar_map in highs]
        ),
    }
    if len(lows) == 2:
        redirect_lows = sorted((planar_map for planar_map in image.maps
                                if planar_map.map_type == 0x00060001 and
                                planar_map.plane == 103 and
                                planar_map.assignment == 0 and
                                planar_map.additive == 0),
                               key=lambda planar_map: planar_map.runtime_offset)
        redirect_highs = sorted((planar_map for planar_map in image.maps
                                 if planar_map.map_type == 0x00070002 and
                                 planar_map.plane == 104 and
                                 planar_map.assignment == 0 and
                                 planar_map.additive == 0),
                                key=lambda planar_map: planar_map.runtime_offset)
        if len(redirect_lows) != 2 or len(redirect_highs) != 2:
            raise ValueError(f"{image.path.name}: invalid zero redirect pair count")
        descriptors = sorted([
            image.symbol_file_offset(
                "rt_op_map_text__ane0_P_main__nonbonded"
            ),
            image.symbol_file_offset(
                "rt_op_map_text__ane0_P_main__bonded"
            ),
        ])
        for index in range(2):
            if not (redirect_highs[index].runtime_offset <
                    redirect_lows[index].runtime_offset <
                    lows[index].runtime_offset < highs[index].runtime_offset <
                    descriptors[index] - image.runtime_file_offset):
                raise ValueError(f"{image.path.name}: zero redirect block order changed")
        result.update({
            "redirect_low_map_file_offsets": hex_offsets(
                [planar_map.file_offset for planar_map in redirect_lows]
            ),
            "redirect_high_map_file_offsets": hex_offsets(
                [planar_map.file_offset for planar_map in redirect_highs]
            ),
            "descriptor_file_offsets": hex_offsets(descriptors),
        })
    return result


def resolve_maximum_write(image: HWXImage) -> dict[str, object]:
    value_objects = {
        name: image.symbol_file_offset(name)
        for name in ("v_c_host_only", "v_a_host_only", "v_b_host_only")
    }
    value_offsets = [value_objects[name] + 0x3C
                     for name in ("v_c_host_only", "v_a_host_only",
                                  "v_b_host_only")]
    active_object = value_objects["v_c_host_only"]
    candidates: list[tuple[PlanarMap, PlanarMap]] = []
    for low, high in zip(image.maps, image.maps[1:]):
        if (low.file_offset < active_object and
                low.map_type == 0x00080002 and high.map_type == 0x00080001 and
                low.group_symbol == high.group_symbol and
                low.plane == 0 and high.plane == 1 and
                low.assignment == high.assignment == 0 and
                low.additive == high.additive == 0):
            candidates.append((low, high))
    if not candidates:
        raise ValueError(f"{image.path.name}: maximum-write target pair is missing")
    low, high = max(candidates, key=lambda pair: pair[1].runtime_offset)
    if any(planar_map.file_offset < active_object and
           planar_map.file_offset > high.file_offset
           for planar_map in image.maps
           if planar_map.map_type >> 16 == 8):
        raise ValueError(f"{image.path.name}: maximum-write target pair is ambiguous")
    load_control = image.symbol_file_offset(
        "rt_op_load_rt_op_map_text__ane0_P_main_ane_0"
    ) - 8
    return {
        "target_map_file_offsets": hex_offsets([low.file_offset, high.file_offset]),
        "target_plane_file_offsets": hex_offsets([
            low.file_offset + 0x64, high.file_offset + 0x64,
        ]),
        "target_assignment_file_offsets": hex_offsets([
            low.file_offset + 0x9C, high.file_offset + 0x9C,
        ]),
        "value_low_file_offsets": hex_offsets(value_offsets),
        "load_control_file_offset": f"0x{load_control:x}",
    }


def resolve_exact_write(image: HWXImage) -> dict[str, object]:
    candidates: list[list[PlanarMap]] = []
    for group in {planar_map.group_symbol for planar_map in image.maps}:
        members = sorted((planar_map for planar_map in image.maps
                          if planar_map.group_symbol == group and
                          planar_map.map_type >> 16 == 8 and
                          planar_map.assignment == 0 and
                          planar_map.additive == 0),
                         key=lambda planar_map: planar_map.runtime_offset)
        if (len(members) == 6 and
                all(members[index].map_type ==
                    (0x00080002 if index % 2 == 0 else 0x00080001)
                    for index in range(6)) and
                all(members[index + 1].plane == members[index].plane + 1
                    for index in (0, 2, 4))):
            candidates.append(members)
    if len(candidates) != 1:
        raise ValueError(
            f"{image.path.name}: exact-write layout matches {len(candidates)} groups"
        )
    maps = candidates[0]
    load_control = image.symbol_file_offset(
        "rt_op_load_rt_op_map_text__ane0_P_main_ane_0"
    ) - 8
    return {
        "map_file_offsets": hex_offsets(
            [planar_map.file_offset for planar_map in maps]
        ),
        "planes": [planar_map.plane for planar_map in maps],
        "assignment_file_offsets": hex_offsets(
            [planar_map.file_offset + 0x9C for planar_map in maps]
        ),
        "plane_file_offsets": hex_offsets(
            [planar_map.file_offset + 0x64 for planar_map in maps]
        ),
        "load_control_file_offset": f"0x{load_control:x}",
    }


def layout_for(image: HWXImage) -> dict[str, object]:
    name = image.path.name
    if name in {"read_h12_template.hwx", "read_h13_template.hwx"}:
        return {"kind": "native_read", **resolve_native_read(image)}
    if name in {"read_template.hwx", "read_s6_template.hwx",
                "read_s9_template.hwx"}:
        return {"kind": "generic_read", **resolve_generic_read(image)}
    if name == "write_max_template.hwx":
        return {"kind": "maximum_write", **resolve_maximum_write(image)}
    if name == "write_exact6_template.hwx":
        return {"kind": "exact_write", **resolve_exact_write(image)}
    if name in {"zero_template.hwx", "zero_h12_template.hwx",
                "zero_h18_template.hwx", "zero_s6_template.hwx"}:
        return {"kind": "zero_write", **resolve_zero(image)}
    raise ValueError(f"{name}: template role is not known")


def describe(image: HWXImage) -> dict[str, object]:
    return {
        "size": len(image.blob),
        "sha256": hashlib.sha256(image.blob).hexdigest(),
        "cpu_subtype": image.cpu_subtype,
        "layout": layout_for(image),
    }


def compare_reference(result: dict[str, object], reference_path: pathlib.Path) -> None:
    reference = json.loads(reference_path.read_text())
    if reference.get("schema") != result.get("schema"):
        raise ValueError("HWX reference schema does not match")
    expected = reference.get("templates")
    actual = result.get("templates")
    if not isinstance(expected, dict) or not isinstance(actual, dict):
        raise ValueError("HWX reference has no template table")
    for name, record in actual.items():
        if expected.get(name) != record:
            raise ValueError(f"{name}: derived HWX layout does not match reference")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("template_directory", type=pathlib.Path,
                        help="directory that contains the sealed HWX templates")
    parser.add_argument("--reference", type=pathlib.Path,
                        help="confirmed HWX layout fixture")
    args = parser.parse_args()
    paths = sorted(args.template_directory.glob("*.hwx"))
    if not paths:
        raise ValueError("template directory contains no HWX files")
    result = {
        "schema": 1,
        "templates": {path.name: describe(parse(path)) for path in paths},
    }
    if args.reference:
        compare_reference(result, args.reference)
        result["reference"] = {
            "path": str(args.reference),
            "status": "match",
        }
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
