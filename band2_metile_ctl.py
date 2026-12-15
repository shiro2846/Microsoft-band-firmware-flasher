#!/usr/bin/env python3
"""
Runtime controller for Microsoft Band 2 custom Me Tile hooks (firmware 2.0.5202.2+).

Uses Cargo Facility 0xFE:
  - 0xFE01 (Write): Custom_SetMeTileConfig (16-byte inline args)
  - 0xFE81 (Read) : Custom_GetMeTileConfig (16-byte response)

After sending `set` or `reset`, swipe away from the Me Tile and back (or wake
the screen) so the Me Tile constructor (0x000CD166) re-runs with the new config.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import band2_usb_flasher as usb_fw  # noqa: E402

CMD_SET_METILE_CFG = 0xFE01
CMD_GET_METILE_CFG = 0xFE81
CMD_WRITE_ANIM_FRAME = 0xFE02
CMD_SET_ANIM_CFG = 0xFE03
METILE_CFG_MAGIC = 0x4D455443  # 'METC'
ANIM_CFG_MAGIC = 0x4D414E49    # 'MANI'
FRAME_W, FRAME_H = 310, 128
FRAME_BYTES = FRAME_W * FRAME_H * 2  # 79,360

FLAG_POS = 1 << 0
FLAG_FONT = 1 << 1
FLAG_COLOR = 1 << 2


def parse_color_rgb565(s: str) -> int:
    s = s.strip()
    if s.startswith("#"):
        rgb = int(s[1:], 16)
        r = (rgb >> 16) & 0xFF
        g = (rgb >> 8) & 0xFF
        b = rgb & 0xFF
        return ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3)
    val = int(s, 0)
    if not (0 <= val <= 0xFFFF):
        raise ValueError(f"RGB565 color out of range: {s}")
    return val


def pack_cfg(
    magic: int,
    flags: int,
    font_slot: int,
    pos_x: int,
    pos_y: int,
    clock_color: int,
    reserved: int = 0,
) -> bytes:
    return struct.pack("<IBBhhHI", magic, flags, font_slot, pos_x, pos_y, clock_color, reserved)


def unpack_cfg(data: bytes) -> dict:
    magic, flags, font_slot, pos_x, pos_y, clock_color, reserved = struct.unpack("<IBBhhHI", data[:16])
    return {
        "magic": magic,
        "active": magic == METILE_CFG_MAGIC,
        "flags": flags,
        "font_slot": font_slot,
        "pos_x": pos_x,
        "pos_y": pos_y,
        "clock_color": clock_color,
        "reserved": reserved,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Control Band 2 Me Tile hooks (firmware 2.0.5202.2+).")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("get", help="Read current 16-byte MeTileConfig from Band 2 SRAM")
    sub.add_parser("reset", help="Clear magic so Me Tile reverts to 100% stock defaults")

    p_set = sub.add_parser("set", help="Set custom Me Tile clock position, font slot, and/or color")
    p_set.add_argument("--x", type=int, default=None, help="Clock/metric row X offset (stock: 15)")
    p_set.add_argument("--y", type=int, default=None, help="Clock/metric row Y offset (stock: 0)")
    p_set.add_argument("--font", type=int, choices=[3, 4, 6], default=None, help="Clock font slot (6=85pt, 4=67pt, 3=47pt)")
    p_set.add_argument("--color", type=str, default=None, help="Clock color as RGB565 (0x07FF) or hex RGB (#00FFFF)")

    p_anim = sub.add_parser("anim", help="Upload 2..4 animated wallpaper frames (GIF or built-in --demo)")
    p_anim.add_argument("--gif", type=Path, default=None, help="Path to animated GIF/WebP (requires Pillow)")
    p_anim.add_argument("--demo", action="store_true", help="Upload built-in 4-frame smooth color wave demo")
    p_anim.add_argument("--interval", type=int, default=25, help="Frame interval in timer ticks (min 15, default: 25)")

    sub.add_parser("anim-stop", help="Stop animated wallpaper and revert to static Frame 0")

    args = ap.parse_args()

    transport = usb_fw.LibusbCtypesTransport()
    client = usb_fw.Band2UsbClient(transport)
    try:
        if args.cmd == "get":
            data = client.execute_command(
                name="Custom_GetMeTileConfig",
                facility=0xFE,
                code=1,
                transferless=True,
                expected_len=16,
            )
            print(f"OK, raw={data.hex(' ')}")
            if len(data) >= 16:
                cfg = unpack_cfg(data)
                print(f"  active     : {cfg['active']} (magic=0x{cfg['magic']:08X})")
                print(f"  flags      : 0x{cfg['flags']:02X} (pos={bool(cfg['flags']&1)}, font={bool(cfg['flags']&2)}, color={bool(cfg['flags']&4)})")
                print(f"  pos        : ({cfg['pos_x']}, {cfg['pos_y']})")
                print(f"  font_slot  : {cfg['font_slot']}")
                print(f"  clock_color: 0x{cfg['clock_color']:04X}")
        elif args.cmd == "reset":
            payload = pack_cfg(0, 0, 6, 15, 0, 0xFFFF)
            client.execute_command(
                name="Custom_SetMeTileConfig",
                facility=0xFE,
                code=1,
                transferless=False,
                args=payload,
            )
            print("Reset MeTileConfig -> OK")
        elif args.cmd == "set":
            flags = 0
            pos_x = 15 if args.x is None else args.x
            pos_y = 0 if args.y is None else args.y
            if args.x is not None or args.y is not None:
                flags |= FLAG_POS
            font_slot = 6 if args.font is None else args.font
            if args.font is not None:
                flags |= FLAG_FONT
            clock_color = 0xFFFF if args.color is None else parse_color_rgb565(args.color)
            if args.color is not None:
                flags |= FLAG_COLOR

            payload = pack_cfg(METILE_CFG_MAGIC, flags, font_slot, pos_x, pos_y, clock_color)
            client.execute_command(
                name="Custom_SetMeTileConfig",
                facility=0xFE,
                code=1,
                transferless=False,
                args=payload,
            )
            print(f"Set MeTileConfig (flags=0x{flags:02X}, pos=({pos_x},{pos_y}), font={font_slot}, color=0x{clock_color:04X}) -> OK")
            print("Swipe away from Me Tile and back (or wake screen) to see the change.")
        elif args.cmd == "anim-stop":
            cfg = struct.pack("<IBBH", 0, 0, 0, 15)
            client.execute_command("Custom_SetAnimConfig", 0xFE, 3, transferless=False, args=cfg)
            print("Animated wallpaper stopped -> OK")
        elif args.cmd == "anim":
            frames: list[bytes] = []
            if args.gif is not None:
                from PIL import Image, ImageSequence  # type: ignore
                im = Image.open(args.gif)
                raw_frames = [f.convert("RGB").resize((FRAME_W, FRAME_H)) for f in ImageSequence.Iterator(im)]
                if len(raw_frames) < 2:
                    raise SystemExit("GIF must have at least 2 frames")
                # Pick up to 4 evenly spaced frames
                step = max(1, len(raw_frames) // 4)
                picked = raw_frames[::step][:4]
                for img in picked:
                    px = img.tobytes()
                    buf = bytearray(FRAME_BYTES)
                    for i in range(FRAME_W * FRAME_H):
                        r, g, b = px[i * 3], px[i * 3 + 1], px[i * 3 + 2]
                        c = ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3)
                        buf[i * 2] = c & 0xFF
                        buf[i * 2 + 1] = (c >> 8) & 0xFF
                    frames.append(bytes(buf))
            elif args.demo:
                # 4-frame smooth horizontal gradient wave demo
                palettes = [
                    ((0, 40, 120), (0, 200, 255)),
                    ((40, 0, 140), (180, 40, 255)),
                    ((120, 0, 80), (255, 80, 120)),
                    ((0, 90, 90), (0, 255, 160)),
                ]
                for (r0, g0, b0), (r1, g1, b1) in palettes:
                    row = bytearray(FRAME_W * 2)
                    for x in range(FRAME_W):
                        t = x / (FRAME_W - 1)
                        r = int(r0 + (r1 - r0) * t)
                        g = int(g0 + (g1 - g0) * t)
                        b = int(b0 + (b1 - b0) * t)
                        c = ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3)
                        row[x * 2] = c & 0xFF
                        row[x * 2 + 1] = (c >> 8) & 0xFF
                    frames.append(bytes(row) * FRAME_H)
            else:
                raise SystemExit("Specify --demo or --gif <path>")

            for idx, fb in enumerate(frames):
                print(f"Uploading frame {idx + 1}/{len(frames)} ({len(fb):,} bytes)...")
                hdr_args = struct.pack("<BBHI", idx, 0, 0, 0)
                client.execute_command(
                    name=f"Custom_WriteAnimFrame_{idx}",
                    facility=0xFE,
                    code=2,
                    transferless=False,
                    args=hdr_args,
                    data_stage=fb,
                    chunk_size=4096,
                )
            cfg = struct.pack("<IBBH", ANIM_CFG_MAGIC, len(frames), 0, max(1, args.interval))
            client.execute_command("Custom_SetAnimConfig", 0xFE, 3, transferless=False, args=cfg)
            print(f"Animation enabled ({len(frames)} frames, interval={args.interval}) -> OK!")
            print("Swipe away from Me Tile and back to start animation.")
    finally:
        transport.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
