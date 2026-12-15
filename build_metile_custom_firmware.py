#!/usr/bin/env python3
"""
Builds a modified Microsoft Band 2 (Envoy) firmware container (default 2.0.5202.15)
based on stock envoy-2.0.5202.0.bin that includes:

1. All 4 read-only DriverEFlash (Facility 0x33) Cargo commands from 2.0.5202.1:
     - 0x3380: EFlash_GetSectorSizeOrStatus
     - 0x3381: EFlash_ReadUnaligned
     - 0x3384: EFlash_GetInfo
     - 0x3386: EFlash_ReadJedecId

2. Runtime-configurable Me Tile hooks (stock behavior preserved until configured):
     - Hook 1 at 0x000CD200 (BL 0x00096232): overrides clock/metric row X/Y
     - Hook 2 at 0x000CD240 (BL 0x000DAE8A): overrides live clock font slot (0x000929CE)
       and RGB565 ink color (0x00095336, slots 2 & 3)
     - Config struct at unused SRAM_U 0x2002FF00 (16 bytes, guarded by magic 'METC' = 0x4D455443)

3. Two custom Cargo commands in relocated Table 3 (Facility 0xFE):
     - 0xFE01: Custom_SetMeTileConfig (Write, 16-byte inline args_buf -> 0x2002FF00)
     - 0xFE81: Custom_GetMeTileConfig (Read, 16-byte response <- 0x2002FF00)
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import band2_firmware_tool as fw  # noqa: E402

STOCK_SHA256 = "2473896b8281b2ff81e462374a48be8a3e8901fb6b2c55af0fe9125930a60727"
C001_BASE_VMA = 0x0001D000

# Verified addresses in envoy-2.0.5202.0 C001 (Main App)
VMA_TABLE3_PTR_LIT = 0x000AC844       # Points to 0x0011F8CC
VMA_TABLE3_CNT_PTR_LIT = 0x000AC848   # Points to 0x00120E34
VMA_ORIG_TABLE3 = 0x0011F8CC          # 167 entries * 12 B = 2004 B
VMA_ORIG_TABLE3_CNT = 0x00120E34      # uint32_le = 167 (0xA7)
ORIG_TABLE3_COUNT = 167

# Unused 0xFF tail padding inside 0xC001 (0x00140E2C..0x00141FFF = 4,564 B)
VMA_NEW_TABLE3 = 0x00140E2C           # 177 entries * 12 B = 2,124 B -> ends 0x00141678
VMA_CODE_CAVE = 0x001416A0            # Thumb-2 hooks & Cargo handlers
PADDING_END_VMA = 0x00142000

# Hook call sites in Me Tile constructor (0x000CD166) & event handler (0x000CD428)
VMA_HOOK_POS_SITE = 0x000CD200        # Original: BL 0x00096232
VMA_HOOK_CLK_SITE = 0x000CD240        # Original: BL 0x000DAE8A
VMA_HOOK_ATTACH_METRIC = 0x000CD366   # Original: c3 69 30 46 98 47 (r6->AddChild(metric, 1))
VMA_HOOK_MODE_SITE1 = 0x000CD3FC      # Original: BL 0x000CD084 (constructor)
VMA_HOOK_MODE_SITE2 = 0x000CD468      # Original: BL 0x000CD084 (event 0x4C toggle)
VMA_HOOK_REFRESH_SITE1 = 0x000CD402   # Original: BL 0x000CCF9E (constructor)
VMA_HOOK_REFRESH_SITE2 = 0x000CD49A   # Original: BL 0x000CCF9E (event 0x42 refresh)
VMA_HOOK_TIMER_SITE = 0x000CD4E6      # Original: BL 0x000912D0 (event 0x20 timer)
VMA_MODE_WRAP_1 = 0x000CD460          # Original: cmp r1, #7 (07 29) -> cmp r1, #8 (08 29)
VMA_MODE_WRAP_2 = 0x000CD136          # Original: cmp r0, #7 (07 28) -> cmp r0, #8 (08 28)
VMA_SIRF_DISPATCH_PTR = 0x000EDEB0    # Original: 0x0010C919 (DispatchSirfMessage callback ptr)
VMA_SGEE_HDR_CB_PTR = 0x0010A6B8      # Original: 0x0010A477 (SendSgeeHeader callback ptr)
VMA_HOOK_SLEEP_EPOCH = 0x0010817C     # Original: BL 0x000D727A (30s sleep classifier commit)

# Target firmware functions (Thumb bit set for linker symbols)
FN_RECT_INIT = 0x00096622 | 1
FN_RECT_MOVETO = 0x00096232 | 1
FN_TRANSLATE_WIDGET = 0x0009505C | 1
FN_SET_BASELINE = 0x00092FD0 | 1
FN_ROOT_ADD_CHILD = 0x000944AE | 1
FN_CLOCK_INIT_000DAE8A = 0x000DAE8A | 1
FN_SET_FONT = 0x000929CE | 1
FN_SET_COLOR = 0x00095336 | 1
FN_METILE_SET_MODE = 0x000CD084 | 1
FN_METILE_REFRESH = 0x000CCF9E | 1
FN_WIDGET_HIDE = 0x00094B42 | 1
FN_WIDGET_SHOW = 0x000943F4 | 1
FN_BATTERY_SET_TEXT = 0x0007BB48 | 1
FN_SCHEDULE_TIMER = 0x000912D0 | 1
FN_INVALIDATE_RECT = 0x0009436C | 1
FN_DISPATCH_SIRF = 0x0010C918 | 1
FN_SEND_SIRF_PKT = 0x0010D40C | 1
FN_SEND_SGEE_HDR = 0x0010A476 | 1
FN_FILE_SEEK = 0x000B0B7A | 1
FN_FILE_READ_ASYNC = 0x000B0A2A | 1
FN_SCHED_CB = 0x000B46DE | 1
FN_SLEEP_EPOCH_COMMIT = 0x000D727A | 1
FN_IS_OFF_WRIST = 0x0010842C | 1
FN_GET_ACTIVE_ACTIVITY = 0x0005F2DA | 1
FN_SLEEP_GET_INST = 0x00093FB6 | 1
FN_SLEEP_IS_ACTIVE = 0x000A9326 | 1
FN_SLEEP_START = 0x000A9F60 | 1
FN_SLEEP_END = 0x000A9654 | 1
FN_SLEEP_RESET_UI = 0x000AA176 | 1
FN_UI_GET_INST = 0x000A73FA | 1
FN_UI_GET_TIME = 0x000A73FE | 1

SRAM_FILE4_HANDLE = 0x20016070
OEPH_MAGIC = 0x4850454F                 # 'OEPH'

SRAM_METILE_MODE = 0x20008804
SRAM_METILE_CFG = 0x2002FF00
SRAM_ANIM_CFG = 0x2002FF10
SRAM_AUTOSLEEP_CFG = 0x2002FF30         # 16-byte autonomous sleep state/config ('ASLP')
SRAM_WALLPAPER_PIXELS_PTR = 0x20020444  # 0x20020438 + 0x0C
PSRAM_FRAME0 = 0xA217B370
PSRAM_EXTRA_BASE = 0xA2280000           # Verified unused 1.4 MiB PSRAM gap (0xA2270000..0xA23E4FFF)
PSRAM_B2AN_MAX_SIZE = 0x00150000        # 1,376,256 bytes (0xA2280000..0xA23CFFFF, safe below 0xA23E5000)
PSRAM_GPS_PROBE = 0xA23D0000            # Moved to 0xA23D0000 (safe below heap 0xA23E5000, leaves 1.375 MiB for B2AN!)
PSRAM_OEPH_TIMER_OBJ = 0xA23D0180       # Dedicated 64-byte timer struct
PSRAM_SLEEP_TIMER_OBJ = 0xA23D01C0      # Dedicated 64-byte timer struct for headless sleep start/stop
MAX_ANIM_FRAMES = 8                     # Raw RGB565 frame limit
FRAME_SIZE = 0x13600                    # 79,360 bytes (310 * 128 * 2)
METILE_CFG_MAGIC = 0x4D455443           # 'METC'
ANIM_CFG_MAGIC = 0x4D414E49             # 'MANI' (raw 2..8 frames)
B2AN_MAGIC = 0x4E413242                 # 'B2AN' (compressed palette+RLE+delta, up to 120 frames)
AUTOSLEEP_MAGIC = 0x504C5341            # 'ASLP'

# Exact verified read-only DriverEFlash (0x33) entries from Table 2
READONLY_EFLASH_ENTRIES: list[tuple[int, int, int, int]] = [
    (0x001202E0, 0x00003380, 0x00000000, 0x00110BDB),  # EFlash_GetSectorSizeOrStatus
    (0x0012031C, 0x00003381, 0x00110E23, 0x00110E45),  # EFlash_ReadUnaligned
    (0x001202F8, 0x00003384, 0x00110CD3, 0x000AC5C9),  # EFlash_GetInfo
    (0x00120310, 0x00003386, 0x00000000, 0x00110C27),  # EFlash_ReadJedecId
]

TOOLCHAIN_BIN = Path("/opt/devkitpro/devkitARM/bin")


def _tool(name: str) -> str:
    cand = TOOLCHAIN_BIN / name
    if cand.exists():
        return str(cand)
    found = shutil.which(name)
    if found:
        return found
    raise FileNotFoundError(f"Required ARM toolchain binary not found: {name}")


def encode_thumb2_bl(src_vma: int, dst_vma: int) -> bytes:
    """Encode a 4-byte Thumb-2 BL instruction from src_vma to dst_vma."""
    offset = (dst_vma & ~1) - (src_vma + 4)
    if offset < -(1 << 24) or offset >= (1 << 24) or (offset & 1):
        raise ValueError(f"BL target out of range or misaligned: 0x{src_vma:08X} -> 0x{dst_vma:08X}")
    s = (offset >> 24) & 1
    i1 = (offset >> 23) & 1
    i2 = (offset >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    imm10 = (offset >> 12) & 0x3FF
    imm11 = (offset >> 1) & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = 0xD000 | (j1 << 13) | (j2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


# Revision .16 opts into two GUI timer events per compressed frame. Older
# builds must retain their original timing and binary layout.
ASM_SOURCE = f"""
.syntax unified
.cpu cortex-m4
.thumb

.equ CFG_ADDR,  0x{SRAM_METILE_CFG:08X}
.equ CFG_MAGIC, 0x{METILE_CFG_MAGIC:08X}

.text
.align 2

@ ---------------------------------------------------------------------------
@ 1. hook_metile_pos(&rect, x=15, y=0)
@    Replaces BL 0x00096232 at 0x000CD200.
@    If CFG->magic == 'METC' and (CFG->flags & 1), overrides r1=pos_x, r2=pos_y.
@ ---------------------------------------------------------------------------
.global hook_metile_pos
.thumb_func
hook_metile_pos:
    push {{r3, r4, lr}}
    ldr r3, =CFG_ADDR
    ldr r4, [r3, #0]
    ldr lr, =CFG_MAGIC
    cmp r4, lr
    bne 1f
    ldrb r4, [r3, #4]
    tst r4, #1
    beq 1f
    ldrsh r1, [r3, #6]
    ldrsh r2, [r3, #8]
1:
    bl fn_rect_moveto
    pop {{r3, r4, pc}}

@ ---------------------------------------------------------------------------
@ 2. hook_metile_clock(clock_widget)
@    Replaces BL 0x000DAE8A at 0x000CD240.
@    Preserves 0x000DAE8A(clock_widget), then optionally applies:
@      flags & 2 -> fn_set_font(clock_widget, font_slot)
@      flags & 4 -> fn_set_color(clock_widget, 2, rgb565)
@                   fn_set_color(clock_widget, 3, rgb565)
@ ---------------------------------------------------------------------------
.global hook_metile_clock
.thumb_func
hook_metile_clock:
    push {{r4, r5, lr}}
    mov r4, r0
    bl fn_clock_init
    ldr r5, =CFG_ADDR
    ldr r0, [r5, #0]
    ldr r1, =CFG_MAGIC
    cmp r0, r1
    bne 2f
    ldrb r0, [r5, #4]
    tst r0, #2
    beq 1f
    ldrb r1, [r5, #5]
    mov r0, r4
    bl fn_set_font
1:
    ldrb r0, [r5, #4]
    tst r0, #4
    beq 2f
    ldrh r2, [r5, #10]
    movs r1, #2
    mov r0, r4
    bl fn_set_color
    ldrh r2, [r5, #10]
    movs r1, #3
    mov r0, r4
    bl fn_set_color
2:
    pop {{r4, r5, pc}}

@ ---------------------------------------------------------------------------
@ 3. cmd_set_metile_cfg(data_size, args_buf) -> status (0 = OK)
@    Cargo 0xFE01 init_fn (xfer_fn = 0). Copies 16 bytes args_buf -> CFG_ADDR.
@ ---------------------------------------------------------------------------
.global cmd_set_metile_cfg
.thumb_func
cmd_set_metile_cfg:
    ldr r2, =CFG_ADDR
    ldr r3, [r1, #0]
    str r3, [r2, #0]
    ldr r3, [r1, #4]
    str r3, [r2, #4]
    ldr r3, [r1, #8]
    str r3, [r2, #8]
    ldr r3, [r1, #12]
    str r3, [r2, #12]
    movs r0, #0
    bx lr

@ ---------------------------------------------------------------------------
@ 3b. cmd_noop_xfer() -> status (0 = OK)
@     Cargo 0xFE01 xfer_fn so data_len=0 writes return cleanly without NULL call.
@ ---------------------------------------------------------------------------
.global cmd_noop_xfer
.thumb_func
cmd_noop_xfer:
    movs r0, #0
    bx lr

@ ---------------------------------------------------------------------------
@ 4. cmd_get_metile_cfg(out_buf, buf_len, out_bytes_written) -> status
@    Cargo 0xFE81 xfer_fn (init_fn = 0). Copies 16 bytes CFG_ADDR -> out_buf.
@ ---------------------------------------------------------------------------
.global cmd_get_metile_cfg
.thumb_func
cmd_get_metile_cfg:
    cmp r1, #16
    bcs 1f
    movs r3, #0
    str r3, [r2, #0]
    mov.w r0, #0xA0000000
    bx lr
1:
    ldr r1, =CFG_ADDR
    ldr r3, [r1, #0]
    str r3, [r0, #0]
    ldr r3, [r1, #4]
    str r3, [r0, #4]
    ldr r3, [r1, #8]
    str r3, [r0, #8]
    ldr r3, [r1, #12]
    str r3, [r0, #12]
    movs r3, #16
    str r3, [r2, #0]
    movs r0, #0
    bx lr

@ ---------------------------------------------------------------------------
@ 5. hook_metile_mode(metile) — adds Mode 7 (Battery %) to metric toggle
@    Replaces BL 0x000CD084 at 0x000CD3FC and 0x000CD468.
@ ---------------------------------------------------------------------------
.global hook_metile_mode
.thumb_func
hook_metile_mode:
    push {{r4, lr}}
    mov r4, r0
    bl fn_metile_set_mode
    ldr r0, =0x{SRAM_METILE_MODE:08X}
    ldrh r0, [r0, #0]
    cmp r0, #7
    bne 1f
    @ Hide mode icon (+0x70), show label (+0x6C) with "BAT", set value (+0x68) to "XX%"
    mov r0, r4
    ldr r1, [r4, #0x70]
    bl fn_widget_hide
    mov r0, r4
    ldr r1, [r4, #0x6C]
    bl fn_widget_show
    ldr r0, [r4, #0x6C]
    ldr r3, [r0, #0]
    ldr.w r3, [r3, #0xA4]
    adr r1, str_bat_utf16
    movs r2, #1
    blx r3
    ldr r0, [r4, #0x68]
    bl fn_battery_set_text
1:
    @ If animated wallpaper (MANI or B2AN) is active, ensure event 0x20 timer is running
    ldr r2, =0x{SRAM_ANIM_CFG:08X}
    ldr r0, [r2, #0]
    ldr r1, =0x{ANIM_CFG_MAGIC:08X}
    cmp r0, r1
    beq 4f
    ldr r1, =0x{B2AN_MAGIC:08X}
    cmp r0, r1
    bne 2f
4:
    ldrb r0, [r2, #4]
    cmp r0, #2
    bcc 2f
    ldrh r2, [r2, #6]
    cmp r2, #B2AN_MIN_TICKS
    bcs 3f
    movs r2, #10
3:
    movs r3, #0
    movs r1, #1
    mov r0, r4
    bl fn_schedule_timer
2:
    pop {{r4, pc}}

@ ---------------------------------------------------------------------------
@ 6. hook_metile_refresh(metile) — refreshes Battery % on event 0x42
@    Replaces BL 0x000CCF9E at 0x000CD402 and 0x000CD49A.
@ ---------------------------------------------------------------------------
.global hook_metile_refresh
.thumb_func
hook_metile_refresh:
    push {{r4, lr}}
    mov r4, r0
    bl fn_metile_refresh
    ldr r0, =0x{SRAM_METILE_MODE:08X}
    ldrh r0, [r0, #0]
    cmp r0, #7
    bne 1f
    ldr r0, [r4, #0x68]
    bl fn_battery_set_text
1:
    pop {{r4, pc}}

@ ---------------------------------------------------------------------------
@ 7. hook_metile_timer(metile, timer_id=1, interval=15, arg=0)
@    Replaces BL 0x000912D0 at 0x000CD4E6 (event 0x20).
@    Supports BOTH:
@      - 'MANI': raw 2..8 RGB565 frames in PSRAM
@      - 'B2AN': compressed 256-color palette + RLE + skip-delta (up to 120 frames)
@                decoded in < 1 ms straight into PSRAM_FRAME0 (0xA217B370).
@ ---------------------------------------------------------------------------
.global hook_metile_timer
.thumb_func
hook_metile_timer:
    push {{r4, r5, r6, r7, r8, r9, lr}}
    mov r4, r0
    mov r5, r2
    ldr r6, =0x{SRAM_ANIM_CFG:08X}
    ldr r0, [r6, #0]
    ldr r1, =0x{B2AN_MAGIC:08X}
    cmp r0, r1
    beq b2an_tick
    ldr r1, =0x{ANIM_CFG_MAGIC:08X}
    cmp r0, r1
    bne 9f
    ldrb r1, [r6, #4]          @ frame_count (2..8)
    cmp r1, #2
    bcc 9f
    cmp r1, #{MAX_ANIM_FRAMES}
    bhi 9f
    ldrb r0, [r6, #5]          @ cur_frame
    adds r0, r0, #1
    cmp r0, r1
    bcc 1f
    movs r0, #0
1:
    strb r0, [r6, #5]
    cmp r0, #0
    bne 2f
    ldr r1, =0x{PSRAM_FRAME0:08X}
    b 3f
2:
    subs r0, r0, #1
    ldr r2, =0x{FRAME_SIZE:08X}
    mul r0, r0, r2
    ldr r1, =0x{PSRAM_EXTRA_BASE:08X}
    add r1, r1, r0
3:
    ldr r2, =0x{SRAM_WALLPAPER_PIXELS_PTR:08X}
    str r1, [r2, #0]
    mov r0, r4
    add.w r1, r4, #8
    bl fn_invalidate_rect
    ldrh r5, [r6, #6]
    cmp r5, #15
    bcs 9f
    movs r5, #25
    b 9f

b2an_tick:
    ldr r7, =0x{PSRAM_EXTRA_BASE:08X}  @ B2AN base
    ldr r0, [r7, #0]
    ldr r1, =0x{B2AN_MAGIC:08X}
    cmp r0, r1
    bne 9f
    ldrh r1, [r7, #4]          @ frame_count (2..120)
    cmp r1, #2
    bcc 9f
    ldrh r0, [r7, #8]          @ cur_frame
    adds r0, r0, #1
    cmp r0, r1
    bcc 10f
    movs r0, #0
10:
    strh r0, [r7, #8]
    @ src = B2AN_base + frame_offset[cur_frame] (offset table at +0x210)
    add.w r2, r7, #0x210
    ldr r2, [r2, r0, lsl #2]
    add r8, r7, r2             @ r8 = opcode src ptr
    adds r7, r7, #0x10         @ r7 = uint16_t palette[256]
    ldr r9, =0x{PSRAM_FRAME0:08X}      @ r9 = dst ptr in framebuffer
    ldr r3, =0x{PSRAM_FRAME0 + FRAME_SIZE:08X}  @ r3 = dst end guard
b2an_loop:
    ldrb r0, [r8], #1          @ opcode byte
    cmp r0, #0
    beq b2an_done
    cmp r0, #0x80
    bcs b2an_not_skip
    @ 0x01..0x7F: skip r0 unchanged pixels
    add.w r9, r9, r0, lsl #1
    cmp r9, r3
    bcc b2an_loop
    b b2an_done
b2an_not_skip:
    cmp r0, #0xC0
    bcs b2an_lit
    @ 0x80..0xBF: RLE repeat ((op & 0x3F) + 1) of pal[next_byte]
    and r0, r0, #0x3F
    adds r0, r0, #1
    ldrb r1, [r8], #1
    ldrh r2, [r7, r1, lsl #1]
11:
    cmp r9, r3
    bcs b2an_done
    strh r2, [r9], #2
    subs r0, r0, #1
    bne 11b
    b b2an_loop
b2an_lit:
    @ 0xC0..0xFF: literal run ((op & 0x3F) + 1) palette indices
    and r0, r0, #0x3F
    adds r0, r0, #1
12:
    cmp r9, r3
    bcs b2an_done
    ldrb r1, [r8], #1
    ldrh r2, [r7, r1, lsl #1]
    strh r2, [r9], #2
    subs r0, r0, #1
    bne 12b
    b b2an_loop
b2an_done:
    ldr r1, =0x{PSRAM_FRAME0:08X}
    ldr r2, =0x{SRAM_WALLPAPER_PIXELS_PTR:08X}
    str r1, [r2, #0]
    mov r0, r4
    add.w r1, r4, #8
    bl fn_invalidate_rect
    ldrh r5, [r6, #6]
    cmp r5, #B2AN_MIN_TICKS
    bcs 9f
    movs r5, #10
9:
    mov r0, r4
    movs r1, #1
    mov r2, r5
    movs r3, #0
    bl fn_schedule_timer
    pop {{r4, r5, r6, r7, r8, r9, pc}}

@ ---------------------------------------------------------------------------
@ 8. cmd_anim_write_init(data_size, args_buf) -> status
@    Cargo 0xFE02 init_fn:
@      args[0]=frame_idx (0..7 for raw RGB565, or 0xFF for B2AN blob at 0xA2280000+offset)
@      args[4..7]=offset
@ ---------------------------------------------------------------------------
.global cmd_anim_write_init
.thumb_func
cmd_anim_write_init:
    ldrb r2, [r1, #0]
    ldr r3, [r1, #4]           @ offset
    cmp r2, #0xFF
    beq 5f                     @ B2AN stream mode
    cmp r2, #{MAX_ANIM_FRAMES}
    bcs 9f
    add r1, r3, r0             @ offset + data_size
    ldr r12, =0x{FRAME_SIZE:08X}
    cmp r1, r12
    bhi 9f
    cmp r2, #0
    bne 1f
    ldr r1, =0x{PSRAM_FRAME0:08X}
    b 2f
1:
    subs r2, r2, #1
    mul r2, r2, r12
    ldr r1, =0x{PSRAM_EXTRA_BASE:08X}
    add r1, r1, r2
2:
    add r1, r1, r3             @ dst = base + offset
    ldr r2, =0x{SRAM_ANIM_CFG:08X}
    str r1, [r2, #8]           @ write_cursor
    str r0, [r2, #12]          @ write_rem
    movs r0, #0
    bx lr
5:
    @ B2AN stream: dst = PSRAM_EXTRA_BASE + offset, check <= PSRAM_B2AN_MAX_SIZE
    add r1, r3, r0
    ldr r12, =0x{PSRAM_B2AN_MAX_SIZE:08X}
    cmp r1, r12
    bhi 9f
    ldr r1, =0x{PSRAM_EXTRA_BASE:08X}
    b 2b
9:
    mov.w r0, #0xA0000000
    bx lr

@ ---------------------------------------------------------------------------
@ 9. cmd_anim_write_xfer(in_buf, chunk_len) -> status
@    Cargo 0xFE02 xfer_fn: copies chunk_len bytes into PSRAM write_cursor
@ ---------------------------------------------------------------------------
.global cmd_anim_write_xfer
.thumb_func
cmd_anim_write_xfer:
    push {{r4, r5, lr}}
    ldr r2, =0x{SRAM_ANIM_CFG:08X}
    ldr r3, [r2, #8]           @ dst
    ldr r4, [r2, #12]          @ rem
    cmp r1, r4
    bhi 9f
    subs r4, r4, r1
    str r4, [r2, #12]
    movs r5, #0
1:
    cmp r5, r1
    bcs 2f
    ldrb r4, [r0, r5]
    strb r4, [r3, r5]
    adds r5, r5, #1
    b 1b
2:
    add r3, r3, r1
    str r3, [r2, #8]
    movs r0, #0
    pop {{r4, r5, pc}}
9:
    mov.w r0, #0xA0000000
    pop {{r4, r5, pc}}

@ ---------------------------------------------------------------------------
@ 10. cmd_anim_set_cfg(data_size, args_buf) -> status
@     Cargo 0xFE03 init_fn (xfer_fn = cmd_noop_xfer):
@     Copies 8 bytes (magic, frame_count, cur_frame, interval_ticks) -> 0x2002FF10
@ ---------------------------------------------------------------------------
.global cmd_anim_set_cfg
.thumb_func
cmd_anim_set_cfg:
    ldr r2, =0x{SRAM_ANIM_CFG:08X}
    ldr r3, [r1, #0]
    str r3, [r2, #0]
    ldr r3, [r1, #4]
    str r3, [r2, #4]
    movs r0, #0
    bx lr

@ ---------------------------------------------------------------------------
@ 11. hook_sirf_dispatch(payload, len, arg2)
@     Replaces callback pointer at 0x000EDEB0 (stock 0x0010C919).
@     Captures MID 11 (ACK), MID 12 (NACK), MID 41 summary, and intercepts
@     MID 15 (Ephemeris) into PSRAM_GPS_PROBE (0xA2320000).
@ ---------------------------------------------------------------------------
.global hook_sirf_dispatch
.thumb_func
hook_sirf_dispatch:
    push {{r0, r1, r2, r4, r5, r6, lr}}
    ldr r4, =0x{PSRAM_GPS_PROBE:08X}
    @ Zero-initialize capture struct once after cold boot (magic 'GPSP' at +0xFC)
    ldr r5, [r4, #0xFC]
    ldr r6, =0x47505350
    cmp r5, r6
    beq 0f
    str r6, [r4, #0xFC]
    movs r5, #0
    movs r6, #0
7:
    cmp r6, #128
    bcs 0f
    str r5, [r4, r6]
    adds r6, r6, #4
    b 7b
0:
    ldr r5, [r4, #0]
    adds r5, r5, #1
    str r5, [r4, #0]           @ rx_total++
    ldrb r5, [r0, #0]          @ MID
    cmp r5, #11                @ MID 11: ACK
    bne 1f
    ldr r6, [r4, #8]
    adds r6, r6, #1
    str r6, [r4, #8]
    ldrb r6, [r0, #1]
    strb r6, [r4, #0x10]       @ last_ack_mid
    cmp r1, #3
    bcc 8f
    ldrb r6, [r0, #2]
    strb r6, [r4, #0x11]       @ last_ack_sub
    b 8f
1:
    cmp r5, #12                @ MID 12: NACK
    bne 2f
    ldr r6, [r4, #0xC]
    adds r6, r6, #1
    str r6, [r4, #0xC]
    ldrb r6, [r0, #1]
    strb r6, [r4, #0x12]       @ last_nack_mid
    cmp r1, #3
    bcc 8f
    ldrb r6, [r0, #2]
    strb r6, [r4, #0x13]       @ last_nack_sub
    b 8f
2:
    cmp r5, #41                @ MID 41: Geodetic Nav
    bne 3f
    ldr r6, [r4, #4]
    adds r6, r6, #1
    str r6, [r4, #4]
    cmp r1, #5
    bcc 8f
    ldrh r6, [r0, #1]
    strh r6, [r4, #0x1A]       @ last_mid41_nav_valid (raw BE)
    ldrh r6, [r0, #3]
    strh r6, [r4, #0x1C]       @ last_mid41_nav_type (raw BE)
    b 8f
3:
    cmp r5, #15                @ MID 15: Ephemeris Data (intercept!)
    bne 8f
    ldr r6, [r4, #0x14]
    adds r6, r6, #1
    str r6, [r4, #0x14]        @ mid15_count++
    strh r1, [r4, #0x18]       @ mid15_len
    mov r5, r1
    cmp r5, #96
    bls 4f
    movs r5, #96
4:
    adds r4, r4, #0x20
    movs r6, #0
5:
    cmp r6, r5
    bcs 6f
    ldrb r2, [r0, r6]
    strb r2, [r4, r6]
    adds r6, r6, #1
    b 5b
6:
    pop {{r0, r1, r2, r4, r5, r6, pc}}  @ swallow MID 15 (skip rate-0 fallback)
8:
    pop {{r0, r1, r2, r4, r5, r6, lr}}
    b.w fn_dispatch_sirf

@ ---------------------------------------------------------------------------
@ 12. cmd_gps_send_init(data_size, args_buf) -> status
@     Cargo 0xFE04 init_fn: prepares SendSirfPacket staging buffer at +0x100
@ ---------------------------------------------------------------------------
.global cmd_gps_send_init
.thumb_func
cmd_gps_send_init:
    cmp r0, #1
    bcc 9f
    cmp r0, #250
    bhi 9f
    ldr r2, =0x{PSRAM_GPS_PROBE:08X}
    add.w r3, r2, #0x100
    strh r0, [r3, #0]          @ native uint16_le payload_len
    adds r3, r3, #2            @ payload starts at +0x102 (MID byte)
    str r3, [r2, #0xF0]        @ write_cursor
    str r0, [r2, #0xF4]        @ write_rem
    movs r0, #0
    bx lr
9:
    mov.w r0, #0xA0000000
    bx lr

@ ---------------------------------------------------------------------------
@ 13. cmd_gps_send_xfer(in_buf, chunk_len) -> status
@     Cargo 0xFE04 xfer_fn: copies payload and calls SendSirfPacket(0x100)
@ ---------------------------------------------------------------------------
.global cmd_gps_send_xfer
.thumb_func
cmd_gps_send_xfer:
    push {{r4, r5, r6, lr}}
    ldr r4, =0x{PSRAM_GPS_PROBE:08X}
    ldr r3, [r4, #0xF0]        @ dst
    ldr r5, [r4, #0xF4]        @ rem
    cmp r1, r5
    bhi 9f
    subs r5, r5, r1
    str r5, [r4, #0xF4]
    movs r6, #0
1:
    cmp r6, r1
    bcs 2f
    ldrb r2, [r0, r6]
    strb r2, [r3, r6]
    adds r6, r6, #1
    b 1b
2:
    add r3, r3, r1
    str r3, [r4, #0xF0]
    cmp r5, #0
    bne 3f
    @ Full packet received -> transmit via SendSirfPacket
    add.w r0, r4, #0x100
    bl fn_send_sirf_pkt
    strh r0, [r4, #0x1E]       @ last_tx_result
3:
    movs r0, #0
    pop {{r4, r5, r6, pc}}
9:
    mov.w r0, #0xA0000000
    pop {{r4, r5, r6, pc}}

@ ---------------------------------------------------------------------------
@ 14. cmd_gps_get_probe(out_buf, buf_len, out_bytes_written) -> status
@     Cargo 0xFE85 xfer_fn: reads 32-byte GPS OSP probe header (fits in 1 USB pkt)
@ ---------------------------------------------------------------------------
.global cmd_gps_get_probe
.thumb_func
cmd_gps_get_probe:
    push {{r4, r5, lr}}
    cmp r1, #32
    bcs 1f
    movs r3, #0
    str r3, [r2, #0]
    mov.w r0, #0xA0000000
    pop {{r4, r5, pc}}
1:
    ldr r4, =0x{PSRAM_GPS_PROBE:08X}
    ldr r3, [r4, #0xFC]
    ldr r5, =0x47505350
    cmp r3, r5
    beq 2f
    @ Not initialized yet -> return 32 zero bytes
    movs r3, #0
    movs r5, #0
4:
    cmp r5, #32
    bcs 3f
    str r3, [r0, r5]
    adds r5, r5, #4
    b 4b
2:
    movs r5, #0
5:
    cmp r5, #32
    bcs 3f
    ldr r3, [r4, r5]
    str r3, [r0, r5]
    adds r5, r5, #4
    b 5b
3:
    movs r3, #32
    str r3, [r2, #0]
    movs r0, #0
    pop {{r4, r5, pc}}

@ ---------------------------------------------------------------------------
@ 15. hook_sgee_header(timer, buf) — Slot 3 OEPH vs Stock SGEE dispatcher
@     Replaces callback pointer at 0x0010A6B8 (stock 0x0010A477).
@     If File4[0..3] (at buf+0x0C) == 'OEPH', reads sv_count*91 bytes from
@     File4[0x190..] into PSRAM 0xA2320200 and paces MID 149 injection.
@     Otherwise tail-calls stock SendSgeeHeader (100% stock .ee unchanged!).
@ ---------------------------------------------------------------------------
.global hook_sgee_header
.thumb_func
hook_sgee_header:
    ldr r2, [r1, #0x0C]
    ldr r3, =0x{OEPH_MAGIC:08X}
    cmp r2, r3
    beq 1f
    b.w fn_send_sgee_header
1:
    push {{r4, r5, lr}}
    sub sp, #8
    ldrh r4, [r1, #0x10]       @ sv_count
    cmp r4, #1
    bcc 9f
    cmp r4, #32
    bls 2f
    movs r4, #32
2:
    ldr r5, =0x{PSRAM_GPS_PROBE:08X}
    str r4, [r5, #0xE0]        @ oeph_count
    movs r0, #0
    str r0, [r5, #0xE4]        @ oeph_idx = 0
    @ Zero our dedicated 64-byte timer struct at PSRAM_OEPH_TIMER_OBJ
    ldr r1, =0x{PSRAM_OEPH_TIMER_OBJ:08X}
    movs r2, #0
3:
    cmp r2, #64
    bcs 4f
    str r0, [r1, r2]
    adds r2, r2, #4
    b 3b
4:
    @ Explicitly seek File 4 to offset 0x190 before reading OEPH payloads
    ldr r0, =0x{SRAM_FILE4_HANDLE:08X}
    mov.w r1, #0x190
    movs r2, #0
    bl fn_file_seek
    cmp r0, #0
    blt 9f
    movs r0, #91
    mul r2, r4, r0             @ len = sv_count * 91
    add.w r1, r5, #0x200       @ dst = 0xA2320200
    str r1, [sp, #0]           @ ctx (5th arg on stack)
    adr r3, oeph_read_done
    orr r3, r3, #1             @ Thumb bit
    ldr r0, =0x{SRAM_FILE4_HANDLE:08X}
    bl fn_file_read_async
9:
    add sp, #8
    pop {{r4, r5, pc}}

.align 2
.global oeph_read_done
.thumb_func
oeph_read_done:
    cmp r0, #0
    blt 1f
    push {{lr}}
    ldr r0, =0x{PSRAM_OEPH_TIMER_OBJ:08X}
    adr r1, oeph_send_next
    orr r1, r1, #1
    movs r2, #0
    movs r3, #100
    bl fn_sched_cb
    pop {{pc}}
1:
    bx lr

.align 2
.global oeph_send_next
.thumb_func
oeph_send_next:
    push {{r4, r5, r6, lr}}
    ldr r4, =0x{PSRAM_GPS_PROBE:08X}
    ldr r5, [r4, #0xE4]        @ idx
    ldr r6, [r4, #0xE0]        @ count
    cmp r5, r6
    bcs 9f
    @ Copy 91 bytes from 0xA2320200 + idx*91 -> 0xA2320102
    movs r0, #91
    mul r1, r5, r0
    add.w r2, r4, #0x200
    add r2, r2, r1             @ src
    add.w r3, r4, #0x100
    strh r0, [r3, #0]          @ len = 91
    adds r3, r3, #2            @ dst
    movs r1, #0
1:
    cmp r1, #91
    bcs 2f
    ldrb r0, [r2, r1]
    strb r0, [r3, r1]
    adds r1, r1, #1
    b 1b
2:
    add.w r0, r4, #0x100
    bl fn_send_sirf_pkt
    strh r0, [r4, #0x1E]
    cmp r0, #1
    bne 3f
    adds r5, r5, #1
    str r5, [r4, #0xE4]
3:
    cmp r5, r6
    bcs 9f
    ldr r0, =0x{PSRAM_OEPH_TIMER_OBJ:08X}
    adr r1, oeph_send_next
    orr r1, r1, #1
    movs r2, #0
    movs r3, #100
    bl fn_sched_cb
9:
    pop {{r4, r5, r6, pc}}

@ ---------------------------------------------------------------------------
@ 16. hook_attach_metric(r6_vtable, metric_block, visible=1)
@     Replaces 6 bytes at 0x000CD366 (ldr r3,[r0,#0x1c]; mov r0,r6; blx r3).
@     - flags & 16 (Hide Metric): skips attaching metric_block completely.
@     - flags & 8  (Split Layout): translates the whole metric subtree to
@       (metric_x, metric_y) AFTER children were built at local x=0, then
@       attaches metric_block directly to root Me Tile (r4).
@     - Otherwise: stock r6->AddChild(metric_block, 1).
@ ---------------------------------------------------------------------------
.global hook_attach_metric
.thumb_func
hook_attach_metric:
    push {{r0, r1, r2, r3, r5, lr}}
    ldr r5, =CFG_ADDR
    ldr r3, [r5, #0]
    ldr r12, =CFG_MAGIC
    cmp r3, r12
    bne 2f
    ldrb r3, [r5, #4]
    tst r3, #16                @ FLAG_HIDE_METRIC
    beq 1f
    pop {{r0, r1, r2, r3, r5, pc}} @ skip attaching metric block!
1:
    tst r3, #8                 @ FLAG_SPLIT_METRIC
    beq 2f
    @ Starts at (0,0). Translate all three rects and the already-built children.
    ldr r0, [sp, #4]           @ metric_block (saved r1)
    ldrsh r1, [r5, #12]        @ metric_x
    ldrsh r2, [r5, #14]        @ metric_y
    bl fn_translate_widget
    mov r0, r4                 @ root Me Tile
    ldr r1, [sp, #4]           @ metric_block
    movs r2, #1
    bl fn_root_add_child
    pop {{r0, r1, r2, r3, r5, pc}}
2:
    pop {{r0, r1, r2, r3, r5, lr}}
    ldr r3, [r0, #0x1c]
    mov r0, r6
    bx r3

@ 0x92FD0 normally selects absolute Y (0x800). For positioned Me Tile
@ text, select the renderer's relative Y branch (0x1000) instead. Use
@ original local tops, because the widgets are moved AFTER construction.
.global hook_clock_baseline
.thumb_func
hook_clock_baseline:
    movs r2, #0
    b adjust_baseline
.global hook_weekday_baseline
.thumb_func
hook_weekday_baseline:
    movs r2, #61
    b adjust_baseline
.global hook_value_baseline
.thumb_func
hook_value_baseline:
    movs r2, #85
adjust_baseline:
    ldr r3, =CFG_ADDR
    ldr r12, [r3]
    push {{r4, lr}}
    ldr r4, =CFG_MAGIC
    cmp r12, r4
    bne 1f
    ldrb r3, [r3, #4]
    tst r3, #9                @ custom position or split
    beq 1f
    subs r1, r1, r2           @ 110, 19, 25 (22 for missing HR)
    str r1, [r0, #0x70]
    ldr r3, [r0, #0x3c]
    bic r3, r3, #0x800
    orr r3, r3, #0x1000
    str r3, [r0, #0x3c]
    pop {{r4, pc}}
1:
    pop {{r4, lr}}
    b.w fn_set_baseline

.align 2
str_bat_utf16:
    .hword 'B', 'A', 'T', 0

@ ---------------------------------------------------------------------------
@ 17. Autonomous On-Wrist Sleep (2.0.5202.18+)
@     SRAM_AUTOSLEEP_CFG (16 bytes at 0x2002FF30):
@       +0  u32 magic          ('ASLP' = 0x504C5341)
@       +4  u8  flags          (bit0=enabled, bit1=ignore_night_window)
@       +5  u8  start_epochs   (default 30 = 15 min of 30s asleep epochs)
@       +6  u8  stop_epochs    (default 10 = 5 min of 30s awake/off-wrist)
@       +7  u8  auto_owned     (1 = active sleep was started by firmware)
@       +8  u8  pending_action (0=none, 1=headless start, 2=headless stop)
@       +9  u8  asleep_streak
@       +10 u8  awake_streak
@       +11 u8  last_epoch     (bits0..3=class, bit6=is_sleeping, bit7=off_wrist)
@       +12 u16 auto_starts
@       +14 u16 auto_stops
@ ---------------------------------------------------------------------------
.align 2
schedule_sleep_action:
    @ r0 = action (1=start, 2=stop), preserves r4..r7
    push {{r4, lr}}
    ldr r4, =0x{SRAM_AUTOSLEEP_CFG:08X}
    strb r0, [r4, #8]          @ pending_action = action
    ldr r0, =0x{PSRAM_SLEEP_TIMER_OBJ:08X}
    movs r1, #0
    movs r2, #0
1:
    cmp r2, #64
    bcs 2f
    str r1, [r0, r2]
    adds r2, r2, #4
    b 1b
2:
    adr r1, sleep_action_cb
    orr r1, r1, #1
    movs r2, #0
    movs r3, #50
    bl fn_sched_cb
    pop {{r4, pc}}

.align 2
.global sleep_action_cb
.thumb_func
sleep_action_cb:
    push {{r4, r5, lr}}
    ldr r4, =0x{SRAM_AUTOSLEEP_CFG:08X}
    ldrb r5, [r4, #8]          @ pending_action
    movs r0, #0
    strb r0, [r4, #8]          @ clear pending_action
    cmp r5, #1
    beq .Lsleep_do_start
    cmp r5, #2
    beq .Lsleep_do_stop
    pop {{r4, r5, pc}}

.Lsleep_do_start:
    bl fn_get_active_activity
    cmp r0, #0
    bne .Lsleep_cb_done        @ never interrupt an active workout or manual sleep
    bl fn_sleep_get_inst
    mov r5, r0
    bl fn_sleep_start          @ headless SleepManager::StartSleep(mgr)
    movs r0, #2
    strb r0, [r5, #0x55]       @ background sleep (screen stays off)
    movs r0, #1
    strb r0, [r4, #7]          @ auto_owned = 1
    movs r0, #0
    strb r0, [r4, #10]         @ awake_streak = 0
    ldrh r0, [r4, #12]
    adds r0, r0, #1
    strh r0, [r4, #12]         @ auto_starts++
    pop {{r4, r5, pc}}

.Lsleep_do_stop:
    ldrb r0, [r4, #7]
    cmp r0, #0
    beq .Lsleep_cb_done        @ never stop a manual sleep session
    bl fn_sleep_get_inst
    movs r1, #0                @ showSummaryScreen = 0 (headless)
    bl fn_sleep_end
    bl fn_sleep_reset_ui       @ mgr->0x55 = 0
    movs r0, #0
    strb r0, [r4, #7]          @ auto_owned = 0
    strb r0, [r4, #9]          @ asleep_streak = 0
    ldrh r0, [r4, #14]
    adds r0, r0, #1
    strh r0, [r4, #14]         @ auto_stops++
.Lsleep_cb_done:
    pop {{r4, r5, pc}}

.align 2
.global hook_sleep_epoch
.thumb_func
hook_sleep_epoch:
    push {{r4, r5, r6, r7, lr}}
    ldrb r4, [r0, #0]          @ classifier class (2=asleep, 1=awake)
    bl fn_sleep_epoch_commit   @ call stock 0x000D727A(r0)
    mov r5, r0                 @ preserve stock return value
    ldr r6, =0x{SRAM_AUTOSLEEP_CFG:08X}
    bl fn_is_off_wrist
    mov r7, r0                 @ r7 = off_wrist (0=worn, !=0 off-wrist)
    bl fn_sleep_is_active
    mov r12, r0                @ r12 = is_sleeping (0 or 1)
    @ Build diagnostic last_epoch byte: (class & 0x0F) | (is_sleeping<<6) | (off_wrist<<7)
    and r1, r4, #0x0F
    cmp r12, #0
    beq 1f
    orr r1, r1, #0x40
1:
    cmp r7, #0
    beq 2f
    orr r1, r1, #0x80
2:
    strb r1, [r6, #11]         @ last_epoch
    @ Check magic == 'ASLP' and (flags & 1)
    ldr r0, [r6, #0]
    ldr r1, =0x{AUTOSLEEP_MAGIC:08X}
    cmp r0, r1
    bne .Lepoch_ret
    ldrb r0, [r6, #4]
    tst r0, #1
    beq .Lepoch_ret

    cmp r12, #0
    bne .Lepoch_sleeping

    @ --- Not sleeping ---
    movs r0, #0
    strb r0, [r6, #7]          @ clear stale auto_owned if user ended manually
    strb r0, [r6, #10]         @ awake_streak = 0
    cmp r7, #0
    bne .Lepoch_reset_asleep   @ off-wrist -> reset
    cmp r4, #2
    bne .Lepoch_reset_asleep   @ not asleep -> reset
    @ Night window check (21:00..06:59) unless flags & 2
    ldrb r0, [r6, #4]
    tst r0, #2
    bne .Lepoch_inc_asleep
    bl fn_ui_get_inst
    bl fn_ui_get_time
    ldrh r0, [r0, #8]          @ local hour (0..23)
    cmp r0, #7
    bcc .Lepoch_inc_asleep     @ hour < 7 -> OK
    cmp r0, #21
    bcs .Lepoch_inc_asleep     @ hour >= 21 -> OK
.Lepoch_reset_asleep:
    movs r0, #0
    strb r0, [r6, #9]
    b .Lepoch_ret

.Lepoch_inc_asleep:
    ldrb r0, [r6, #9]
    cmp r0, #255
    bcs 3f
    adds r0, r0, #1
3:
    strb r0, [r6, #9]
    ldrb r1, [r6, #5]          @ start_epochs
    cmp r1, #0
    bne 4f
    movs r1, #30               @ default 30 epochs = 15 min
4:
    cmp r0, r1
    bcc .Lepoch_ret
    movs r0, #0
    strb r0, [r6, #9]
    movs r0, #1                @ action = StartSleep
    bl schedule_sleep_action
    b .Lepoch_ret

.Lepoch_sleeping:
    movs r0, #0
    strb r0, [r6, #9]          @ asleep_streak = 0
    ldrb r0, [r6, #7]          @ auto_owned?
    cmp r0, #0
    beq .Lepoch_ret            @ manual sleep -> never interfere!
    cmp r7, #0
    bne .Lepoch_inc_awake      @ off-wrist -> count toward auto-stop
    cmp r4, #2
    bne .Lepoch_inc_awake      @ awake -> count toward auto-stop
    movs r0, #0
    strb r0, [r6, #10]         @ still asleep -> reset awake_streak
    b .Lepoch_ret

.Lepoch_inc_awake:
    ldrb r0, [r6, #10]
    cmp r0, #255
    bcs 5f
    adds r0, r0, #1
5:
    strb r0, [r6, #10]
    ldrb r1, [r6, #6]          @ stop_epochs
    cmp r1, #0
    bne 6f
    movs r1, #10               @ default 10 epochs = 5 min
6:
    cmp r0, r1
    bcc .Lepoch_ret
    movs r0, #0
    strb r0, [r6, #10]
    movs r0, #2                @ action = StopSleep
    bl schedule_sleep_action

.Lepoch_ret:
    mov r0, r5
    pop {{r4, r5, r6, r7, pc}}

@ Cargo 0xFE06 init_fn(data_size, args_buf): configure Auto-Sleep + optional test action
.align 2
.global cmd_set_autosleep
.thumb_func
cmd_set_autosleep:
    push {{r4, lr}}
    ldr r4, =0x{SRAM_AUTOSLEEP_CFG:08X}
    ldr r2, [r1, #0]           @ magic ('ASLP' or 0 to disable)
    str r2, [r4, #0]
    ldrb r2, [r1, #4]          @ flags
    strb r2, [r4, #4]
    ldrb r2, [r1, #5]          @ start_epochs
    strb r2, [r4, #5]
    ldrb r2, [r1, #6]          @ stop_epochs
    strb r2, [r4, #6]
    ldrb r0, [r1, #8]          @ requested_action (0=none, 1=test start, 2=test stop, 3=reset streaks)
    cmp r0, #1
    beq 1f
    cmp r0, #2
    beq 1f
    cmp r0, #3
    bne 2f
    movs r2, #0
    strb r2, [r4, #9]
    strb r2, [r4, #10]
    b 2f
1:
    bl schedule_sleep_action
2:
    movs r0, #0
    pop {{r4, pc}}

@ Cargo 0xFE86 xfer_fn(out_buf, buf_len, out_bytes_written): read 16-byte Auto-Sleep state
.align 2
.global cmd_get_autosleep
.thumb_func
cmd_get_autosleep:
    cmp r1, #16
    bcs 1f
    movs r3, #0
    str r3, [r2, #0]
    mov.w r0, #0xA0000000
    bx lr
1:
    ldr r3, =0x{SRAM_AUTOSLEEP_CFG:08X}
    ldr r1, [r3, #0]
    str r1, [r0, #0]
    ldr r1, [r3, #4]
    str r1, [r0, #4]
    ldr r1, [r3, #8]
    str r1, [r0, #8]
    ldr r1, [r3, #12]
    str r1, [r0, #12]
    movs r3, #16
    str r3, [r2, #0]
    movs r0, #0
    bx lr

.pool
"""


def assemble_code_cave(*, fast_animation: bool = False) -> tuple[bytes, dict[str, int]]:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        src = tmp / "cave.s"
        obj = tmp / "cave.o"
        elf = tmp / "cave.elf"
        bin_path = tmp / "cave.bin"
        src.write_text(f".equ B2AN_MIN_TICKS, {2 if fast_animation else 6}\n" + ASM_SOURCE)

        subprocess.run(
            [_tool("arm-none-eabi-as"), "-mcpu=cortex-m4", "-mthumb", str(src), "-o", str(obj)],
            check=True,
        )
        subprocess.run(
            [
                _tool("arm-none-eabi-ld"),
                "-Ttext", f"0x{VMA_CODE_CAVE:08X}",
                "--defsym", f"fn_rect_init=0x{FN_RECT_INIT:08X}",
                "--defsym", f"fn_rect_moveto=0x{FN_RECT_MOVETO:08X}",
                "--defsym", f"fn_translate_widget=0x{FN_TRANSLATE_WIDGET:08X}",
                "--defsym", f"fn_set_baseline=0x{FN_SET_BASELINE:08X}",
                "--defsym", f"fn_root_add_child=0x{FN_ROOT_ADD_CHILD:08X}",
                "--defsym", f"fn_clock_init=0x{FN_CLOCK_INIT_000DAE8A:08X}",
                "--defsym", f"fn_set_font=0x{FN_SET_FONT:08X}",
                "--defsym", f"fn_set_color=0x{FN_SET_COLOR:08X}",
                "--defsym", f"fn_metile_set_mode=0x{FN_METILE_SET_MODE:08X}",
                "--defsym", f"fn_metile_refresh=0x{FN_METILE_REFRESH:08X}",
                "--defsym", f"fn_widget_hide=0x{FN_WIDGET_HIDE:08X}",
                "--defsym", f"fn_widget_show=0x{FN_WIDGET_SHOW:08X}",
                "--defsym", f"fn_battery_set_text=0x{FN_BATTERY_SET_TEXT:08X}",
                "--defsym", f"fn_schedule_timer=0x{FN_SCHEDULE_TIMER:08X}",
                "--defsym", f"fn_invalidate_rect=0x{FN_INVALIDATE_RECT:08X}",
                "--defsym", f"fn_dispatch_sirf=0x{FN_DISPATCH_SIRF:08X}",
                "--defsym", f"fn_send_sirf_pkt=0x{FN_SEND_SIRF_PKT:08X}",
                "--defsym", f"fn_send_sgee_header=0x{FN_SEND_SGEE_HDR:08X}",
                "--defsym", f"fn_file_seek=0x{FN_FILE_SEEK:08X}",
                "--defsym", f"fn_file_read_async=0x{FN_FILE_READ_ASYNC:08X}",
                "--defsym", f"fn_sched_cb=0x{FN_SCHED_CB:08X}",
                "--defsym", f"fn_sleep_epoch_commit=0x{FN_SLEEP_EPOCH_COMMIT:08X}",
                "--defsym", f"fn_is_off_wrist=0x{FN_IS_OFF_WRIST:08X}",
                "--defsym", f"fn_get_active_activity=0x{FN_GET_ACTIVE_ACTIVITY:08X}",
                "--defsym", f"fn_sleep_get_inst=0x{FN_SLEEP_GET_INST:08X}",
                "--defsym", f"fn_sleep_is_active=0x{FN_SLEEP_IS_ACTIVE:08X}",
                "--defsym", f"fn_sleep_start=0x{FN_SLEEP_START:08X}",
                "--defsym", f"fn_sleep_end=0x{FN_SLEEP_END:08X}",
                "--defsym", f"fn_sleep_reset_ui=0x{FN_SLEEP_RESET_UI:08X}",
                "--defsym", f"fn_ui_get_inst=0x{FN_UI_GET_INST:08X}",
                "--defsym", f"fn_ui_get_time=0x{FN_UI_GET_TIME:08X}",
                str(obj),
                "-o", str(elf),
            ],
            check=True,
        )
        subprocess.run(
            [_tool("arm-none-eabi-objcopy"), "-O", "binary", str(elf), str(bin_path)],
            check=True,
        )
        nm_out = subprocess.check_output([_tool("arm-none-eabi-nm"), str(elf)], text=True)
        syms: dict[str, int] = {}
        for line in nm_out.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                syms[parts[2]] = int(parts[0], 16)
        return bin_path.read_bytes(), syms


def parse_version_quad(ver_str: str) -> tuple[int, int, int, int]:
    parts = [int(x, 0) for x in ver_str.strip().split(".")]
    if len(parts) != 4:
        raise ValueError(f"Version '{ver_str}' must have 4 parts: Major.Minor.Build.Revision")
    return parts[0], parts[1], parts[2], parts[3]


def build_patched_firmware(input_path: Path, output_path: Path, app_version: str) -> None:
    raw = input_path.read_bytes()
    in_sha = hashlib.sha256(raw).hexdigest()
    if in_sha != STOCK_SHA256:
        raise ValueError(
            f"Input SHA-256 mismatch: got {in_sha}, expected stock envoy-2.0.5202.0.bin ({STOCK_SHA256})"
        )

    info = fw.parse_container(raw)
    sec_c001_meta = info["sections"][1]
    if sec_c001_meta["type"] != fw.SEC_TYPE_APP:
        raise ValueError("Section [1] is not 0xC001 (Main App)")

    c001_off = sec_c001_meta["offset"]
    c001_sz = sec_c001_meta["size"]
    c001 = bytearray(raw[c001_off : c001_off + c001_sz])

    # 1. Verify stock Table 3 metadata
    t3_ptr = struct.unpack_from("<I", c001, VMA_TABLE3_PTR_LIT - C001_BASE_VMA)[0]
    t3_cnt_ptr = struct.unpack_from("<I", c001, VMA_TABLE3_CNT_PTR_LIT - C001_BASE_VMA)[0]
    t3_cnt = struct.unpack_from("<I", c001, VMA_ORIG_TABLE3_CNT - C001_BASE_VMA)[0]
    if t3_ptr != VMA_ORIG_TABLE3 or t3_cnt_ptr != VMA_ORIG_TABLE3_CNT or t3_cnt != ORIG_TABLE3_COUNT:
        raise ValueError(
            f"Unexpected Table 3 metadata: ptr=0x{t3_ptr:08X}, cnt_ptr=0x{t3_cnt_ptr:08X}, cnt={t3_cnt}"
        )

    # 2. Verify original BL instructions at the two Me Tile hook sites
    exp_pos_bl = encode_thumb2_bl(VMA_HOOK_POS_SITE, FN_RECT_MOVETO)
    exp_clk_bl = encode_thumb2_bl(VMA_HOOK_CLK_SITE, FN_CLOCK_INIT_000DAE8A)
    got_pos_bl = bytes(c001[VMA_HOOK_POS_SITE - C001_BASE_VMA : VMA_HOOK_POS_SITE - C001_BASE_VMA + 4])
    got_clk_bl = bytes(c001[VMA_HOOK_CLK_SITE - C001_BASE_VMA : VMA_HOOK_CLK_SITE - C001_BASE_VMA + 4])
    if got_pos_bl != exp_pos_bl:
        raise ValueError(f"0x{VMA_HOOK_POS_SITE:08X} mismatch: got {got_pos_bl.hex()}, expected {exp_pos_bl.hex()}")
    if got_clk_bl != exp_clk_bl:
        raise ValueError(f"0x{VMA_HOOK_CLK_SITE:08X} mismatch: got {got_clk_bl.hex()}, expected {exp_clk_bl.hex()}")

    # 3. Assemble code cave
    cave_bytes, syms = assemble_code_cave(fast_animation=parse_version_quad(app_version) >= (2, 0, 5202, 16))
    if VMA_CODE_CAVE + len(cave_bytes) > PADDING_END_VMA:
        raise ValueError("Code cave exceeds C001 padding region")

    # 4. Build relocated Table 3 (167 stock + 4 RO EFlash + 2 Custom MeTile = 173)
    extra_table_bytes = bytearray()
    for t2_vma, exp_cw, exp_init, exp_xfer in READONLY_EFLASH_ENTRIES:
        cw, init_fn, xfer_fn = struct.unpack_from("<III", c001, t2_vma - C001_BASE_VMA)
        if (cw, init_fn, xfer_fn) != (exp_cw, exp_init, exp_xfer):
            raise ValueError(f"Table 2 entry mismatch at 0x{t2_vma:08X}")
        extra_table_bytes += struct.pack("<III", cw, init_fn, xfer_fn)

    # Custom 0xFE01..0xFE85 (MeTile + Anim + GPS OSP Probe)
    extra_table_bytes += struct.pack("<III", 0x0000FE01, syms["cmd_set_metile_cfg"] | 1, syms["cmd_noop_xfer"] | 1)
    extra_table_bytes += struct.pack("<III", 0x0000FE81, 0x00000000, syms["cmd_get_metile_cfg"] | 1)
    extra_table_bytes += struct.pack("<III", 0x0000FE02, syms["cmd_anim_write_init"] | 1, syms["cmd_anim_write_xfer"] | 1)
    extra_table_bytes += struct.pack("<III", 0x0000FE03, syms["cmd_anim_set_cfg"] | 1, syms["cmd_noop_xfer"] | 1)
    extra_table_bytes += struct.pack("<III", 0x0000FE04, syms["cmd_gps_send_init"] | 1, syms["cmd_gps_send_xfer"] | 1)
    extra_table_bytes += struct.pack("<III", 0x0000FE85, 0x00000000, syms["cmd_gps_get_probe"] | 1)

    # .17 exposes only the original two-byte screen ID reader for Sleep tracing.
    if parse_version_quad(app_version) >= (2, 0, 5202, 17):
        screen_entry = struct.unpack_from("<III", c001, 0x120CDC - C001_BASE_VMA)
        if screen_entry != (0xC381, 0, 0x116CF1):
            raise ValueError("Unexpected FireballUI_GetScreenId entry")
        extra_table_bytes += struct.pack("<III", *screen_entry)

    # .18 adds autonomous on-wrist sleep control (0xFE06 / 0xFE86).
    if parse_version_quad(app_version) >= (2, 0, 5202, 18):
        extra_table_bytes += struct.pack("<III", 0x0000FE06, syms["cmd_set_autosleep"] | 1, syms["cmd_noop_xfer"] | 1)
        extra_table_bytes += struct.pack("<III", 0x0000FE86, 0x00000000, syms["cmd_get_autosleep"] | 1)

    orig_t3_bytes = bytes(
        c001[VMA_ORIG_TABLE3 - C001_BASE_VMA : VMA_ORIG_TABLE3 - C001_BASE_VMA + ORIG_TABLE3_COUNT * 12]
    )
    new_t3_bytes = orig_t3_bytes + bytes(extra_table_bytes)
    new_t3_count = len(new_t3_bytes) // 12

    if VMA_NEW_TABLE3 + len(new_t3_bytes) > VMA_CODE_CAVE:
        raise ValueError("Relocated Table 3 overlaps code cave")

    # 5. Verify destination padding 0x00140E2C..0x00141FFF is 100% 0xFF
    dst_off = VMA_NEW_TABLE3 - C001_BASE_VMA
    if any(b != 0xFF for b in c001[dst_off:]):
        raise ValueError("Expected 0x00140E2C..0x00141FFF tail padding to be all 0xFF")

    # 6. Write relocated Table 3, code cave, and the two BL hooks
    c001[dst_off : dst_off + len(new_t3_bytes)] = new_t3_bytes
    struct.pack_into("<I", c001, VMA_TABLE3_PTR_LIT - C001_BASE_VMA, VMA_NEW_TABLE3)
    struct.pack_into("<I", c001, VMA_ORIG_TABLE3_CNT - C001_BASE_VMA, new_t3_count)

    cave_off = VMA_CODE_CAVE - C001_BASE_VMA
    c001[cave_off : cave_off + len(cave_bytes)] = cave_bytes

    new_pos_bl = encode_thumb2_bl(VMA_HOOK_POS_SITE, syms["hook_metile_pos"])
    new_clk_bl = encode_thumb2_bl(VMA_HOOK_CLK_SITE, syms["hook_metile_clock"])
    c001[VMA_HOOK_POS_SITE - C001_BASE_VMA : VMA_HOOK_POS_SITE - C001_BASE_VMA + 4] = new_pos_bl
    c001[VMA_HOOK_CLK_SITE - C001_BASE_VMA : VMA_HOOK_CLK_SITE - C001_BASE_VMA + 4] = new_clk_bl

    # Verify each original call before replacing it.
    for site, orig_fn, dst_sym in [
        (0xCD22E, FN_SET_BASELINE, "hook_clock_baseline"),
        (0xCD300, FN_SET_BASELINE, "hook_weekday_baseline"),
        (0xCD350, FN_SET_BASELINE, "hook_value_baseline"),
        (0xCD050, FN_SET_BASELINE, "hook_value_baseline"),
        (VMA_HOOK_MODE_SITE1, FN_METILE_SET_MODE, "hook_metile_mode"),
        (VMA_HOOK_MODE_SITE2, FN_METILE_SET_MODE, "hook_metile_mode"),
        (VMA_HOOK_REFRESH_SITE1, FN_METILE_REFRESH, "hook_metile_refresh"),
        (VMA_HOOK_REFRESH_SITE2, FN_METILE_REFRESH, "hook_metile_refresh"),
        (VMA_HOOK_TIMER_SITE, FN_SCHEDULE_TIMER, "hook_metile_timer"),
    ]:
        exp_bl = encode_thumb2_bl(site, orig_fn)
        got_bl = bytes(c001[site - C001_BASE_VMA : site - C001_BASE_VMA + 4])
        if got_bl != exp_bl:
            raise ValueError(f"0x{site:08X} mismatch: got {got_bl.hex()}, expected {exp_bl.hex()}")
        c001[site - C001_BASE_VMA : site - C001_BASE_VMA + 4] = encode_thumb2_bl(site, syms[dst_sym])

    # Split-layout attach hook at 0x000CD366 (6 bytes -> BL hook_attach_metric + NOP)
    exp_attach = bytes.fromhex("c36930469847")
    got_attach = bytes(c001[VMA_HOOK_ATTACH_METRIC - C001_BASE_VMA : VMA_HOOK_ATTACH_METRIC - C001_BASE_VMA + 6])
    if got_attach != exp_attach:
        raise ValueError(f"0x{VMA_HOOK_ATTACH_METRIC:08X} mismatch: got {got_attach.hex()}, expected {exp_attach.hex()}")
    c001[VMA_HOOK_ATTACH_METRIC - C001_BASE_VMA : VMA_HOOK_ATTACH_METRIC - C001_BASE_VMA + 6] = (
        encode_thumb2_bl(VMA_HOOK_ATTACH_METRIC, syms["hook_attach_metric"]) + b"\x00\xbf"
    )

    for addr, exp_b, new_b in [
        (VMA_MODE_WRAP_1, b"\x07\x29", b"\x08\x29"),
        (VMA_MODE_WRAP_2, b"\x07\x28", b"\x08\x28"),
    ]:
        got_b = bytes(c001[addr - C001_BASE_VMA : addr - C001_BASE_VMA + 2])
        if got_b != exp_b:
            raise ValueError(f"0x{addr:08X} mismatch: got {got_b.hex()}, expected {exp_b.hex()}")
        c001[addr - C001_BASE_VMA : addr - C001_BASE_VMA + 2] = new_b

    # GPS DispatchSirfMessage callback pointer hook at 0x000EDEB0
    got_sirf_ptr = struct.unpack_from("<I", c001, VMA_SIRF_DISPATCH_PTR - C001_BASE_VMA)[0]
    if got_sirf_ptr != FN_DISPATCH_SIRF:
        raise ValueError(f"0x{VMA_SIRF_DISPATCH_PTR:08X} mismatch: got 0x{got_sirf_ptr:08X}, expected 0x{FN_DISPATCH_SIRF:08X}")
    struct.pack_into("<I", c001, VMA_SIRF_DISPATCH_PTR - C001_BASE_VMA, syms["hook_sirf_dispatch"] | 1)

    # GPS Slot 3 OEPH vs Stock SGEE callback pointer hook at 0x0010A6B8
    got_sgee_ptr = struct.unpack_from("<I", c001, VMA_SGEE_HDR_CB_PTR - C001_BASE_VMA)[0]
    if got_sgee_ptr != FN_SEND_SGEE_HDR:
        raise ValueError(f"0x{VMA_SGEE_HDR_CB_PTR:08X} mismatch: got 0x{got_sgee_ptr:08X}, expected 0x{FN_SEND_SGEE_HDR:08X}")
    struct.pack_into("<I", c001, VMA_SGEE_HDR_CB_PTR - C001_BASE_VMA, syms["hook_sgee_header"] | 1)

    # .18 autonomous 30s sleep classifier hook at 0x0010817C (BL 0x000D727A)
    if parse_version_quad(app_version) >= (2, 0, 5202, 18):
        exp_sleep_bl = encode_thumb2_bl(VMA_HOOK_SLEEP_EPOCH, FN_SLEEP_EPOCH_COMMIT)
        got_sleep_bl = bytes(c001[VMA_HOOK_SLEEP_EPOCH - C001_BASE_VMA : VMA_HOOK_SLEEP_EPOCH - C001_BASE_VMA + 4])
        if got_sleep_bl != exp_sleep_bl:
            raise ValueError(f"0x{VMA_HOOK_SLEEP_EPOCH:08X} mismatch: got {got_sleep_bl.hex()}, expected {exp_sleep_bl.hex()}")
        c001[VMA_HOOK_SLEEP_EPOCH - C001_BASE_VMA : VMA_HOOK_SLEEP_EPOCH - C001_BASE_VMA + 4] = (
            encode_thumb2_bl(VMA_HOOK_SLEEP_EPOCH, syms["hook_sleep_epoch"])
        )

    # 7. Update ONLY C001's version & recompute C001 + Main CRC-32
    major, minor, build, rev = parse_version_quad(app_version)
    if (major, minor, build, rev) <= (2, 0, 5202, 0):
        raise ValueError(f"App version {app_version} must be strictly > 2.0.5202.0 for stock updater")
    struct.pack_into("<HHI", c001, 0x04, minor, major, build)
    struct.pack_into("<I", c001, 0x2B, rev)
    c001_crc = fw.calc_crc32_with_zero_hole(c001, 0x18)
    struct.pack_into("<I", c001, 0x18, c001_crc)

    out_buf = bytearray(raw)
    out_buf[c001_off : c001_off + c001_sz] = c001
    main_crc = fw.calc_crc32_with_zero_hole(out_buf, 0x17)
    struct.pack_into("<I", out_buf, 0x17, main_crc)
    out_bytes = bytes(out_buf)

    # 8. Full structural + CRC + alignment verification via band2_firmware_tool
    ver_info = fw.parse_container(out_bytes)
    if not ver_info["size_ok"] or not ver_info["main_crc_ok"]:
        raise AssertionError("Outer container size or Main CRC-32 verification failed")
    for s in ver_info["sections"]:
        if s["has_header"] and not s["header"]["crc_ok"]:
            raise AssertionError(f"Section [{s['index']}] 0x{s['type']:04X} CRC-32 failed")
    if ver_info["constraint_issues"]:
        raise AssertionError(f"Code section constraint issues: {ver_info['constraint_issues']}")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(out_bytes)

    print(f"Built: {output_path} ({len(out_bytes):,} bytes)")
    print(f"  App version     : {major}.{minor}.{build}.{rev}")
    print(f"  Table 3         : 0x{VMA_NEW_TABLE3:08X} ({new_t3_count} entries)")
    print(f"  Code cave       : 0x{VMA_CODE_CAVE:08X} ({len(cave_bytes)} bytes)")
    print(f"  hook_metile_pos : 0x{syms['hook_metile_pos']:08X} (hooked at 0x{VMA_HOOK_POS_SITE:08X})")
    print(f"  hook_metile_clk : 0x{syms['hook_metile_clock']:08X} (hooked at 0x{VMA_HOOK_CLK_SITE:08X})")
    print(f"  0xFE01 SetCfg   : 0x{syms['cmd_set_metile_cfg']:08X}")
    print(f"  0xFE81 GetCfg   : 0x{syms['cmd_get_metile_cfg']:08X}")
    print(f"  All CRCs        : OK (SHA-256: {hashlib.sha256(out_bytes).hexdigest()[:16]}...)")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build Band 2 custom Me Tile + RO-EFlash firmware.")
    ap.add_argument(
        "--input",
        type=Path,
        default=Path("/home/shiro-kun/Downloads/envoy-2.0.5202.0.bin"),
        help="Path to stock envoy-2.0.5202.0.bin",
    )
    ap.add_argument(
        "--output",
        type=Path,
        default=Path("firmware/envoy-2.0.5202.15-custom.bin"),
        help="Output patched firmware path",
    )
    ap.add_argument(
        "--version",
        default="2.0.5202.15",
        help="App version quad (must be > installed version, default 2.0.5202.15)",
    )
    args = ap.parse_args()
    build_patched_firmware(args.input, args.output, args.version)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
