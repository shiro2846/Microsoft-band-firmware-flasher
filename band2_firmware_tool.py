#!/usr/bin/env python3
"""
Microsoft Band 1 / Band 2 (Envoy) firmware container inspector, unpacker, and repacker.

Supports the 0xC35F firmware update container format used by:
- Band 2 (Envoy, PCB ID 26/27): e.g. envoy-2.0.5202.0.bin
- Band 1 (Cargo, PCB ID 9):     e.g. FirmwareUpdate.bin

Pure Python 3 standard library; no third-party packages required.
"""

from __future__ import annotations

import argparse
import datetime
import json
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

CONTAINER_MAGIC = 0xC35F
CONTAINER_HEADER_SIZE = 0x1B  # 27 bytes
SECTION_ENTRY_SIZE = 10       # <HII (type, offset, size)
SECTION_HEADER_SIZE = 0x30    # 48 bytes
FLASH_SECTOR_SIZE = 0x1000    # 4096 bytes (2UP programs C000/C001 in 4 KiB sectors)

MAX_STAGING_BIN_SIZE = 0x003E5000  # Enforced by SRAMFWUpdate_LoadData (0x11592E / 0x1FFF54CE)
BAND2_C000_FIXED_SIZE = 0x00018000 # 96 KiB (2UP flash loop at 0x1FFF4F10 / 0x0001EF80)
BAND1_C000_FIXED_SIZE = 0x00010000 # 64 KiB
BAND2_C001_MAX_SIZE = 0x001E1000   # 1,970,176 B (0x0001D000..0x001FE000, at 0x1FFF5190)

SEC_TYPE_UPDATER = 0xC000
SEC_TYPE_APP = 0xC001
SEC_TYPE_EFLASH_MAP = 0xC002

SEC_MAGIC_UPDATER = 0x0042849F
SEC_MAGIC_APP = 0x7DB74819
SEC_MAGIC_RESOURCE = 0x82E74A21
KNOWN_SECTION_MAGICS = {SEC_MAGIC_UPDATER, SEC_MAGIC_APP, SEC_MAGIC_RESOURCE}

FILETIME_EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)


def calc_crc32_with_zero_hole(buf: bytes | bytearray, zero_offset: int) -> int:
    """IEEE CRC-32 with init=0xFFFFFFFF, xorout=0xFFFFFFFF, zeroing 4 bytes at zero_offset."""
    tmp = bytearray(buf)
    tmp[zero_offset : zero_offset + 4] = b"\x00\x00\x00\x00"
    return (zlib.crc32(tmp, 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def filetime_to_iso(ft: int) -> str | None:
    if ft == 0:
        return None
    try:
        dt = FILETIME_EPOCH + datetime.timedelta(microseconds=ft // 10)
        return dt.isoformat()
    except OverflowError:
        return None


def iso_to_filetime(iso_str: str) -> int:
    dt = datetime.datetime.fromisoformat(iso_str)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    delta = dt - FILETIME_EPOCH
    return (delta.days * 86_400_000_000 + delta.seconds * 1_000_000 + delta.microseconds) * 10


def parse_version_str(ver_str: str) -> tuple[int, int, int, int]:
    parts = [int(p, 0) for p in ver_str.split(".")]
    if len(parts) not in (3, 4):
        raise ValueError(f"Expected MAJOR.MINOR.BUILD[.REVISION], got {ver_str!r}")
    major, minor, build = parts[0], parts[1], parts[2]
    rev = parts[3] if len(parts) == 4 else 0
    return major, minor, build, rev


def has_standard_section_header(stype: int, sec: bytes) -> bool:
    if stype == SEC_TYPE_EFLASH_MAP or len(sec) < SECTION_HEADER_SIZE:
        return False
    magic, _, _, _, size2 = struct.unpack_from("<IIIII", sec, 0)
    return magic in KNOWN_SECTION_MAGICS or size2 == len(sec)


def parse_section_header(sec: bytes) -> dict[str, Any]:
    magic, minor, major, build, target_or_id, size, entry_point, crc32_val, vtor = (
        struct.unpack_from("<IHHIIIIII", sec, 0)
    )
    flags_28 = sec[0x28]
    pcb_id = sec[0x2A]
    # Note: revision is an unaligned uint32_le at +0x2B (read via ldr.w r0, [r5, #43] at 0x0002D9D6)
    revision_u32 = struct.unpack_from("<I", sec, 0x2B)[0]
    debug_byte = sec[0x2F]
    calc_crc = calc_crc32_with_zero_hole(sec, 0x18)
    return {
        "magic": magic,
        "major": major,
        "minor": minor,
        "build": build,
        "revision": revision_u32,
        "version": f"{major}.{minor}.{build}.{revision_u32}",
        "target_or_id": target_or_id,
        "header_size_field": size,
        "entry_point": entry_point,
        "crc32": crc32_val,
        "computed_crc32": calc_crc,
        "crc_ok": crc32_val == calc_crc and size == len(sec),
        "vtor": vtor,
        "flags": flags_28,
        "pcb_id": pcb_id,
        "debug": debug_byte,
        "header_hex": sec[:SECTION_HEADER_SIZE].hex(),
    }


def check_code_section_constraints(pcb_id: int, stype: int, size: int) -> list[str]:
    issues: list[str] = []
    if stype in (SEC_TYPE_UPDATER, SEC_TYPE_APP):
        if size % FLASH_SECTOR_SIZE != 0:
            issues.append(
                f"section 0x{stype:04X} size 0x{size:X} is not a multiple of 4 KiB (0x1000)"
            )
    if pcb_id >= 20:  # Band 2 (Envoy)
        if stype == SEC_TYPE_UPDATER and size != BAND2_C000_FIXED_SIZE:
            issues.append(
                f"Band 2 0xC000 size 0x{size:X} != expected 0x{BAND2_C000_FIXED_SIZE:X}"
            )
        elif stype == SEC_TYPE_APP and size > BAND2_C001_MAX_SIZE:
            issues.append(
                f"Band 2 0xC001 size 0x{size:X} exceeds flash partition max 0x{BAND2_C001_MAX_SIZE:X}"
            )
    elif pcb_id > 0:  # Band 1 (Cargo)
        if stype == SEC_TYPE_UPDATER and size != BAND1_C000_FIXED_SIZE:
            issues.append(
                f"Band 1 0xC000 size 0x{size:X} != expected 0x{BAND1_C000_FIXED_SIZE:X}"
            )
    return issues


def armlib_decompress_lz77(src: bytes, pos: int, out_size: int) -> bytes:
    """Decompresses an ARM Compiler (__scatterload_decompress) RW data initializer."""
    out = bytearray()
    while len(out) < out_size:
        b = src[pos]
        pos += 1
        lit = b & 7
        if lit == 0:
            lit = src[pos]
            pos += 1
        mlen = b >> 4
        if mlen == 0:
            mlen = src[pos]
            pos += 1
        for _ in range(lit - 1):
            out.append(src[pos])
            pos += 1
        if b & 8:
            back = src[pos]
            pos += 1
            for _ in range(mlen + 2):
                out.append(out[-back])
        else:
            out.extend(b"\x00" * mlen)
    return bytes(out[:out_size])


def try_extract_c001_sram_overlay(c001_bytes: bytes, out_dir: Path) -> str | None:
    """
    Reconstructs Band 2 C001's initialized internal SRAM .data segment (0x20006000..0x200098CC)
    from its ARM __scatterload table for direct import into Ghidra.
    """
    base = 0x0001D000
    # Entry 0x0001D030: bl __scatterload (0x00110140 in 2.0.5202.0)
    if len(c001_bytes) < 0x38:
        return None
    hw1, hw2 = struct.unpack_from("<HH", c001_bytes, 0x30)
    if (hw1 & 0xF800) != 0xF000 or (hw2 & 0xD000) != 0xD000:
        return None
    s = (hw1 >> 10) & 1
    j1 = (hw2 >> 13) & 1
    j2 = (hw2 >> 11) & 1
    i1 = ~(j1 ^ s) & 1
    i2 = ~(j2 ^ s) & 1
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((hw1 & 0x3FF) << 12) | ((hw2 & 0x7FF) << 1)
    if s:
        imm -= 0x2000000
    scatter_fn = base + 0x34 + imm
    tptr = ((scatter_fn + 4) & ~3) + 40
    if not (base <= tptr <= base + len(c001_bytes) - 8):
        return None
    s_rel, e_rel = struct.unpack_from("<II", c001_bytes, tptr - base)
    s_addr = (tptr + s_rel) & 0xFFFFFFFF
    e_addr = (tptr + e_rel) & 0xFFFFFFFF
    if not (base <= s_addr < e_addr <= base + len(c001_bytes)) or (e_addr - s_addr) > 256:
        return None

    r7 = s_addr - 1
    regions: list[tuple[int, bytes]] = []
    for a in range(s_addr, e_addr, 16):
        src, dst, sz, fn = struct.unpack_from("<IIII", c001_bytes, a - base)
        real_fn = ((r7 - fn) | 1) if (fn & 1) else (fn | 1)
        # Identify copy vs zeroinit vs lz77 by first instruction at handler
        fn_off = (real_fn & ~1) - base
        if not (0 <= fn_off < len(c001_bytes) - 8):
            continue
        first_hw = struct.unpack_from("<H", c001_bytes, fn_off)[0]
        if first_hw == 0x440A:  # add r2, r1 (__scatterload_decompress)
            blob = armlib_decompress_lz77(c001_bytes, src - base, sz)
            regions.append((dst, blob))
        elif first_hw == 0x3A10:  # subs r2, #16 (copy or zero; check previous/next)
            # In __scatterload_copy, ldmia r0! (0xC878) appears within +6 bytes
            window = c001_bytes[fn_off : fn_off + 12]
            if b"\x78\xc8" in window:
                blob = c001_bytes[src - base : src - base + sz]
                regions.append((dst, blob))

    if not regions:
        return None
    min_dst = min(d for d, _ in regions)
    max_end = max(d + len(b) for d, b in regions)
    overlay = bytearray(max_end - min_dst)
    for d, b in regions:
        overlay[d - min_dst : d - min_dst + len(b)] = b
    fname = f"c001_sram_data_0x{min_dst:08X}.bin"
    (out_dir / fname).write_bytes(overlay)
    return fname


def parse_container(data: bytes) -> dict[str, Any]:
    if len(data) < CONTAINER_HEADER_SIZE:
        raise ValueError(f"File too small ({len(data)} bytes) for container header")

    magic, fmt_ver, pcb_id, timestamp, num_sections, fwsize, main_crc = struct.unpack_from(
        "<HBIQIII", data, 0
    )
    if magic != CONTAINER_MAGIC:
        raise ValueError(f"Invalid container magic: 0x{magic:04X} (expected 0x{CONTAINER_MAGIC:04X})")

    table_end = CONTAINER_HEADER_SIZE + num_sections * SECTION_ENTRY_SIZE
    if len(data) < table_end:
        raise ValueError("File truncated inside section table")

    calc_main_crc = calc_crc32_with_zero_hole(data, 0x17)
    sections = []
    constraint_issues: list[str] = []
    if len(data) > MAX_STAGING_BIN_SIZE:
        constraint_issues.append(
            f"container size 0x{len(data):X} exceeds staging buffer limit 0x{MAX_STAGING_BIN_SIZE:X}"
        )

    off = CONTAINER_HEADER_SIZE
    for idx in range(num_sections):
        stype, soff, ssize = struct.unpack_from("<HII", data, off)
        off += SECTION_ENTRY_SIZE
        if soff + ssize > len(data):
            raise ValueError(
                f"Section {idx} (0x{stype:04X}) exceeds file size: 0x{soff:X}+0x{ssize:X} > 0x{len(data):X}"
            )
        sec_bytes = data[soff : soff + ssize]
        constraint_issues.extend(check_code_section_constraints(pcb_id, stype, ssize))
        entry: dict[str, Any] = {
            "index": idx,
            "type": stype,
            "offset": soff,
            "size": ssize,
            "has_header": has_standard_section_header(stype, sec_bytes),
        }
        if entry["has_header"]:
            entry["header"] = parse_section_header(sec_bytes)
        elif stype == SEC_TYPE_EFLASH_MAP:
            entry["eflash_entries"] = len(sec_bytes) // 8
        sections.append(entry)

    return {
        "magic": magic,
        "format_version": fmt_ver,
        "pcb_id": pcb_id,
        "timestamp_filetime": timestamp,
        "timestamp_iso": filetime_to_iso(timestamp),
        "num_sections": num_sections,
        "header_fwsize": fwsize,
        "actual_fwsize": len(data),
        "size_ok": fwsize == len(data),
        "main_crc32": main_crc,
        "computed_main_crc32": calc_main_crc,
        "main_crc_ok": main_crc == calc_main_crc,
        "constraint_issues": constraint_issues,
        "sections": sections,
    }


def section_label(stype: int) -> str:
    if stype == SEC_TYPE_UPDATER:
        return "2UP Updater (SRAM 0x1FFF0000 / Flash 0x3000)"
    if stype == SEC_TYPE_APP:
        return "Main App (Flash 0x1D000)"
    if stype == SEC_TYPE_EFLASH_MAP:
        return "EFlash Partition/Slot Table"
    if 0x001C <= stype <= 0x002B:
        return "Localization String Table (UTF-16LE)"
    if stype in (0x0033, 0x0034, 0x0035, 0x0036, 0x0037, 0x0039):
        return "Font / Glyph / Bitmap Asset"
    if stype == 0x0068:
        return "Stock Tile / App Descriptors"
    return "EFlash Resource"


def cmd_inspect(args: argparse.Namespace) -> int:
    data = Path(args.firmware).read_bytes()
    info = parse_container(data)
    print(f"File:           {args.firmware} ({info['actual_fwsize']} bytes / 0x{info['actual_fwsize']:08X})")
    print(f"Magic:          0x{info['magic']:04X} (fmt={info['format_version']})")
    print(f"PCB ID:         {info['pcb_id']} (0x{info['pcb_id']:02X})")
    print(f"Timestamp:      0x{info['timestamp_filetime']:016X} ({info['timestamp_iso'] or 'none'})")
    print(f"Header Size:    0x{info['header_fwsize']:08X} (match={info['size_ok']})")
    print(
        f"Main CRC-32:    0x{info['main_crc32']:08X} "
        f"(computed=0x{info['computed_main_crc32']:08X}, ok={info['main_crc_ok']})"
    )
    print(f"Sections:       {info['num_sections']}")
    if info["constraint_issues"]:
        print(f"Warnings:       {info['constraint_issues']}")
    print()
    print("Idx  Type    Offset      Size        CRC-32      Version       Target/ID   VTOR        Description")
    print("---  ------  ----------  ----------  ----------  ------------  ----------  ----------  -----------")
    for s in info["sections"]:
        if s["has_header"]:
            h = s["header"]
            crc_str = f"0x{h['crc32']:08X}" + ("" if h["crc_ok"] else "!")
            ver_str = h["version"]
            tgt_str = f"0x{h['target_or_id']:08X}"
            vtor_str = f"0x{h['vtor']:08X}" if h["vtor"] else "-"
        elif s["type"] == SEC_TYPE_EFLASH_MAP:
            crc_str = "(none)"
            ver_str = "-"
            tgt_str = f"{s['eflash_entries']} slots"
            vtor_str = "-"
        else:
            crc_str = "(raw)"
            ver_str = "-"
            tgt_str = "-"
            vtor_str = "-"
        print(
            f"{s['index']:3d}  0x{s['type']:04X}  0x{s['offset']:08X}  0x{s['size']:08X}  "
            f"{crc_str:<10s}  {ver_str:<12s}  {tgt_str:<10s}  {vtor_str:<10s}  {section_label(s['type'])}"
        )
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    data = Path(args.firmware).read_bytes()
    info = parse_container(data)
    bad_sections = [s for s in info["sections"] if s["has_header"] and not s["header"]["crc_ok"]]
    issues = info["constraint_issues"]
    ok = info["size_ok"] and info["main_crc_ok"] and not bad_sections and not issues
    print(
        f"size_ok={info['size_ok']} main_crc_ok={info['main_crc_ok']} "
        f"bad_sections={[hex(s['type']) for s in bad_sections]} "
        f"constraint_issues={issues}"
    )
    return 0 if ok else 1


def cmd_unpack(args: argparse.Namespace) -> int:
    fw_path = Path(args.firmware)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    data = fw_path.read_bytes()
    info = parse_container(data)

    manifest_sections = []
    for s in info["sections"]:
        soff, ssize, stype = s["offset"], s["size"], s["type"]
        sec_bytes = data[soff : soff + ssize]
        fname = f"sec_{s['index']:02d}_0x{stype:04X}.bin"
        (out_dir / fname).write_bytes(sec_bytes)

        m_entry: dict[str, Any] = {
            "index": s["index"],
            "type": f"0x{stype:04X}",
            "file": fname,
            "has_header": s["has_header"],
            "description": section_label(stype),
        }
        if s["has_header"]:
            h = s["header"]
            m_entry["magic"] = f"0x{h['magic']:08X}"
            m_entry["version"] = h["version"]
            m_entry["target_or_id"] = f"0x{h['target_or_id']:08X}"
            m_entry["entry_point"] = f"0x{h['entry_point']:08X}"
            m_entry["vtor"] = f"0x{h['vtor']:08X}"
            m_entry["flags"] = h["flags"]
            m_entry["pcb_id"] = h["pcb_id"]
            m_entry["debug"] = h["debug"]
            if args.extract_bodies:
                if stype == SEC_TYPE_APP:
                    overlay_file = try_extract_c001_sram_overlay(sec_bytes, out_dir)
                    if overlay_file:
                        m_entry["ghidra_sram_data_overlay"] = overlay_file
                elif stype != SEC_TYPE_UPDATER:
                    body_name = f"sec_{s['index']:02d}_0x{stype:04X}_eflash_payload.bin"
                    (out_dir / body_name).write_bytes(sec_bytes[SECTION_HEADER_SIZE:])
                    m_entry["eflash_payload_file"] = body_name
        elif stype == SEC_TYPE_EFLASH_MAP and args.extract_bodies:
            slots = [
                {"address": f"0x{a:08X}", "size": f"0x{sz:08X}"}
                for a, sz in struct.iter_unpack("<II", sec_bytes)
            ]
            (out_dir / "eflash_map.json").write_text(json.dumps(slots, indent=2) + "\n")
        manifest_sections.append(m_entry)

    manifest = {
        "source_file": fw_path.name,
        "magic": f"0x{info['magic']:04X}",
        "format_version": info["format_version"],
        "pcb_id": info["pcb_id"],
        "timestamp_filetime": f"0x{info['timestamp_filetime']:016X}",
        "timestamp_iso": info["timestamp_iso"],
        "sections": manifest_sections,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"Unpacked {len(manifest_sections)} sections to {out_dir}")
    return 0


def patch_section_header(
    sec_bytes: bytearray,
    version: tuple[int, int, int, int] | None = None,
    recalc_crc: bool = True,
) -> bytearray:
    if len(sec_bytes) < SECTION_HEADER_SIZE:
        raise ValueError("Section shorter than 48-byte header")

    if version is not None:
        major, minor, build, rev = version
        struct.pack_into("<HHI", sec_bytes, 0x04, minor & 0xFFFF, major & 0xFFFF, build)
        struct.pack_into("<I", sec_bytes, 0x2B, rev)

    # Keep header size field synchronized with actual section byte length.
    struct.pack_into("<I", sec_bytes, 0x10, len(sec_bytes))

    if recalc_crc:
        crc = calc_crc32_with_zero_hole(sec_bytes, 0x18)
        struct.pack_into("<I", sec_bytes, 0x18, crc)

    return sec_bytes


def cmd_repack(args: argparse.Namespace) -> int:
    in_dir = Path(args.unpacked_dir)
    manifest = json.loads((in_dir / "manifest.json").read_text())

    magic = int(manifest["magic"], 0)
    fmt_ver = int(manifest["format_version"])
    pcb_id = int(manifest["pcb_id"])
    timestamp = int(manifest["timestamp_filetime"], 0)
    if args.now_timestamp:
        now = datetime.datetime.now(datetime.timezone.utc)
        timestamp = iso_to_filetime(now.isoformat())

    new_version = parse_version_str(args.version) if args.version else None
    sec_defs = manifest["sections"]
    num_sections = len(sec_defs)
    header_plus_table = CONTAINER_HEADER_SIZE + num_sections * SECTION_ENTRY_SIZE

    sec_blobs: list[tuple[int, bytes]] = []
    for entry in sec_defs:
        stype = int(entry["type"], 0)
        sec_path = in_dir / entry["file"]
        sec_buf = bytearray(sec_path.read_bytes())

        if args.pad_code_sections and stype in (SEC_TYPE_UPDATER, SEC_TYPE_APP):
            rem = len(sec_buf) % FLASH_SECTOR_SIZE
            if rem != 0:
                sec_buf.extend(b"\xFF" * (FLASH_SECTOR_SIZE - rem))

        issues = check_code_section_constraints(pcb_id, stype, len(sec_buf))
        if issues and not args.allow_nonstandard_sizes:
            raise ValueError(
                "; ".join(issues)
                + " (use --pad-code-sections to 0xFF-pad to 4 KiB, or --allow-nonstandard-sizes to override)"
            )

        if entry.get("has_header", False):
            patch_section_header(
                sec_buf,
                version=new_version,
                recalc_crc=not args.no_crc_update,
            )
        sec_blobs.append((stype, bytes(sec_buf)))

    total_size = header_plus_table + sum(len(b) for _, b in sec_blobs)
    if total_size > MAX_STAGING_BIN_SIZE and not args.allow_nonstandard_sizes:
        raise ValueError(
            f"Total container size 0x{total_size:X} exceeds PSRAM staging limit 0x{MAX_STAGING_BIN_SIZE:X}"
        )

    out = bytearray(total_size)

    # Outer header with placeholder zero CRC at 0x17..0x1B
    struct.pack_into(
        "<HBIQIII",
        out,
        0,
        magic,
        fmt_ver,
        pcb_id,
        timestamp,
        num_sections,
        total_size,
        0,
    )

    table_off = CONTAINER_HEADER_SIZE
    data_off = header_plus_table
    for stype, blob in sec_blobs:
        struct.pack_into("<HII", out, table_off, stype, data_off, len(blob))
        out[data_off : data_off + len(blob)] = blob
        table_off += SECTION_ENTRY_SIZE
        data_off += len(blob)

    main_crc = calc_crc32_with_zero_hole(out, 0x17)
    struct.pack_into("<I", out, 0x17, main_crc)

    out_path = Path(args.output)
    out_path.write_bytes(out)
    print(
        f"Repacked {num_sections} sections -> {out_path} "
        f"({total_size} bytes, main CRC-32=0x{main_crc:08X})"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Inspect, verify, unpack, and repack Microsoft Band 1/2 firmware containers."
    )
    sub = p.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="Print container header and section table")
    p_ins.add_argument("firmware", help="Path to firmware .bin file")
    p_ins.set_defaults(func=cmd_inspect)

    p_ver = sub.add_parser("verify", help="Verify size, alignment, section CRCs, and main CRC-32")
    p_ver.add_argument("firmware", help="Path to firmware .bin file")
    p_ver.set_defaults(func=cmd_verify)

    p_unp = sub.add_parser("unpack", help="Unpack firmware container to manifest + section files")
    p_unp.add_argument("firmware", help="Path to firmware .bin file")
    p_unp.add_argument("-o", "--out-dir", required=True, help="Output directory")
    p_unp.add_argument(
        "--extract-bodies",
        action="store_true",
        help="Also write read-only helper artifacts: Ghidra C001 SRAM .data overlay, stripped EFlash payloads, and eflash_map.json",
    )
    p_unp.set_defaults(func=cmd_unpack)

    p_rep = sub.add_parser(
        "repack",
        help="Repack manifest.json + sec_XX_0xTTTT.bin files into a firmware .bin",
    )
    p_rep.add_argument("unpacked_dir", help="Directory containing manifest.json and sec_XX_0xTTTT.bin files")
    p_rep.add_argument("-o", "--output", required=True, help="Output .bin path")
    p_rep.add_argument(
        "--version",
        help="Optional new version MAJOR.MINOR.BUILD[.REVISION] written to section headers",
    )
    p_rep.add_argument(
        "--now-timestamp",
        action="store_true",
        help="Update container FILETIME timestamp to current UTC time",
    )
    p_rep.add_argument(
        "--pad-code-sections",
        action="store_true",
        help="0xFF-pad 0xC000/0xC001 sections to 4 KiB (0x1000) flash sector multiples",
    )
    p_rep.add_argument(
        "--allow-nonstandard-sizes",
        action="store_true",
        help="Bypass 4 KiB sector alignment and flash partition size guardrails",
    )
    p_rep.add_argument(
        "--no-crc-update",
        action="store_true",
        help="Leave section CRCs untouched (still updates container size and main CRC-32)",
    )
    p_rep.set_defaults(func=cmd_repack)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
