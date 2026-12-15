#!/usr/bin/env python3
"""
Standalone USB firmware flasher for Microsoft Band 1 (Cargo / 1st Gen).

Communicates directly with the Band 1 over USB (VID=0x045E, PID=0x02D7,
WinUSB/libusb bulk endpoints IN=0x81, OUT=0x02) using the Cargo protocol.

Verified from stock firmware/cargo-1.3.3304.0.bin:
  - Outer container magic: 0xC35F (fmt=1), PCB ID = 9 (< 20 = Cargo)
  - 2UP Updater (0xC000): 0x10000 B at 0x00003000, VTOR 0x1FFF0200, USB PID 0x02D7 ("Microsoft Band Updater")
  - Main App    (0xC001): 0x0EB000 B at 0x00015000, VTOR 0x000EAE00, USB PID 0x02D7

Safety guards:
  - Verifies outer container size, Main CRC-32, and all section CRC-32s.
  - Refuses to flash a Band 2 (Envoy, PCB ID >= 20) image onto a Band 1.
  - Supports both 2UP (WhoAmI=2) and UpApp (WhoAmI=4) after 0x9801 boot-to-update.

Usage:
  python3 scripts/band1_usb_flasher.py info
  python3 scripts/band1_usb_flasher.py flash firmware/cargo-1.3.3304.0.bin
  python3 scripts/band1_usb_flasher.py validate-assets
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import band2_firmware_tool as fw  # noqa: E402
import band2_usb_flasher as b2  # noqa: E402

BAND1_VID = 0x045E
BAND1_PID = 0x02D7  # Verified from cargo-1.3.3304.0.bin (2UP @ 0x7287 & App @ 0xD0527)
CARGO_MAX_PCB_ID = 19  # Band 1 (Cargo) PCB IDs < 20 (stock 1.3.3304.0 = 9); Band 2 (Envoy) >= 20


class Band1UsbTransport(b2.LibusbCtypesTransport):
    """libusb-1.0 bulk transport bound to Microsoft Band 1 (045E:02D7)."""

    def __init__(self, vid: int = BAND1_VID, pid: int = BAND1_PID) -> None:
        super().__init__(vid=vid, pid=pid)


def validate_band1_container(fw_bytes: bytes) -> dict:
    """Validate outer CRC, all section CRCs, and confirm this is a Band 1 (Cargo) image."""
    info = fw.parse_container(fw_bytes)
    if not info["size_ok"]:
        raise ValueError(
            f"Container size mismatch: header=0x{info['header_size']:X}, actual=0x{info['file_size']:X}"
        )
    if not info["main_crc_ok"]:
        raise ValueError(
            f"Main CRC-32 mismatch: stored=0x{info['main_crc_stored']:08X}, "
            f"computed=0x{info['main_crc_computed']:08X}"
        )
    pcb_id = info["pcb_id"]
    if pcb_id > CARGO_MAX_PCB_ID:
        raise ValueError(
            f"Refusing to flash non-Band-1 firmware onto Band 1 (PCB ID={pcb_id}; Band 1 expects <= {CARGO_MAX_PCB_ID})."
        )
    for sec in info["sections"]:
        if sec["has_header"] and not sec["header"]["crc_ok"]:
            raise ValueError(
                f"Section [{sec['index']}] 0x{sec['type']:04X} CRC-32 mismatch: "
                f"stored=0x{sec['header']['crc_stored']:08X}, computed=0x{sec['header']['crc_computed']:08X}"
            )
    return info


def wait_for_band1(
    expected_whoamis: tuple[int, ...] | None = None,
    timeout_s: float = 45.0,
    poll_s: float = 0.5,
) -> tuple[Band1UsbTransport, b2.Band2CargoClient, int]:
    """Poll USB (045E:02D7) until Band 1 enumerates and responds to CoreModule_WhoAmI."""
    deadline = time.monotonic() + timeout_s
    last_err = ""
    while time.monotonic() < deadline:
        t = Band1UsbTransport()
        try:
            t.open()
            c = b2.Band2CargoClient(t)
            whoami = c.who_am_i()
            if expected_whoamis is None or whoami in expected_whoamis:
                return t, c, whoami
            last_err = f"Band 1 is in WhoAmI={whoami} ({b2.WHOAMI_NAMES.get(whoami, '?')}), expected {expected_whoamis}"
            t.close()
        except Exception as exc:
            last_err = str(exc)
            t.close()
        time.sleep(poll_s)
    raise TimeoutError(
        f"Timed out after {timeout_s:.0f}s waiting for Band 1 USB (045E:02D7, expected WhoAmI={expected_whoamis}); "
        f"last error: {last_err}"
    )


def cmd_info() -> int:
    t = Band1UsbTransport()
    t.open()
    try:
        c = b2.Band2CargoClient(t)
        whoami = c.who_am_i()
        print(f"Microsoft Band 1 (USB {BAND1_VID:04X}:{BAND1_PID:04X})")
        print(f"  WhoAmI : {whoami} ({b2.WHOAMI_NAMES.get(whoami, 'Unknown')})")
        try:
            versions = c.get_versions()
            for role, ver in versions.items():
                print(f"  {role:7s}: {ver}")
        except Exception as exc:
            print(f"  Versions unavailable in current mode: {exc}")
        return 0
    finally:
        t.close()


def cmd_validate_assets() -> int:
    t = Band1UsbTransport()
    t.open()
    try:
        c = b2.Band2CargoClient(t)
        whoami = c.who_am_i()
        print(f"Connected to Band 1 (WhoAmI={whoami}). Calling SRAMFWUpdate_ValidateAssets (0x9882)...")
        ok = c.validate_assets()
        print(f"Assets valid: {ok}")
        return 0 if ok else 1
    finally:
        t.close()


def cmd_boot_update() -> int:
    t = Band1UsbTransport()
    t.open()
    try:
        c = b2.Band2CargoClient(t)
        whoami = c.who_am_i()
        if whoami in (2, 4):
            print(f"Band 1 is already in update mode (WhoAmI={whoami}: {b2.WHOAMI_NAMES.get(whoami)}).")
            return 0
        print(f"Connected in WhoAmI={whoami}. Sending CargoSRAMFWUpdateBootIntoUpdateMode (0x9801)...")
        c.boot_into_update_mode()
    finally:
        t.close()

    time.sleep(5.0)
    t2, _, new_whoami = wait_for_band1(expected_whoamis=(2, 4), timeout_s=30.0)
    t2.close()
    print(f"Band 1 reconnected in update mode (WhoAmI={new_whoami}: {b2.WHOAMI_NAMES.get(new_whoami)}).")
    return 0


def cmd_flash(fw_path: Path, dry_run: bool = False) -> int:
    fw_bytes = fw_path.read_bytes()
    info = validate_band1_container(fw_bytes)
    app_sec = next((s for s in info["sections"] if s["type"] == fw.SEC_TYPE_APP), None)
    app_ver = app_sec["header"]["version"] if app_sec and app_sec["has_header"] else "unknown"
    print(
        f"Validated Band 1 firmware: {fw_path} ({len(fw_bytes):,} bytes, "
        f"PCB ID={info['pcb_id']}, App={app_ver}, {len(info['sections'])} sections, CRCs=OK)"
    )
    if dry_run:
        print("Dry-run requested; stopping before USB access.")
        return 0

    t = Band1UsbTransport()
    t.open()
    try:
        c = b2.Band2CargoClient(t)
        whoami = c.who_am_i()
        print(f"Connected to Band 1: WhoAmI={whoami} ({b2.WHOAMI_NAMES.get(whoami, '?')})")
        if whoami == 3:
            print("\n[1/4] Sending CargoSRAMFWUpdateBootIntoUpdateMode (0x9801)...")
            c.boot_into_update_mode()
            t.close()
            time.sleep(5.0)
            print("Waiting for Band 1 to reconnect in 2UP (2) or UpApp (4)...")
            t, c, whoami = wait_for_band1(expected_whoamis=(2, 4), timeout_s=30.0)
            print(f"Reconnected in WhoAmI={whoami} ({b2.WHOAMI_NAMES.get(whoami, '?')}).")
        elif whoami in (2, 4):
            print(f"\n[1/4] Band 1 is already in update mode (WhoAmI={whoami}).")
        else:
            raise RuntimeError(f"Unsupported Band 1 WhoAmI mode for flashing: {whoami}")

        print(f"\n[2/4] Uploading {len(fw_bytes):,} bytes via SRAMFWUpdate_LoadData (0x9800)...")
        start_ts = time.monotonic()

        def on_progress(sent: int, total: int) -> None:
            pct = (sent * 100.0) / max(1, total)
            elapsed = max(0.001, time.monotonic() - start_ts)
            kbps = (sent / 1024.0) / elapsed
            print(f"\r  Progress: {sent:>9,}/{total:,} bytes ({pct:5.1f}%)  {kbps:6.1f} KiB/s", end="", flush=True)

        c.load_firmware_data(fw_bytes, progress_cb=on_progress)
        print("\n  Upload complete.")
    finally:
        t.close()

    print("\n[3/4] Waiting for Band 1 to commit flash and reboot into App (WhoAmI=3)...")
    time.sleep(5.0)
    t_final, c_final, final_whoami = wait_for_band1(expected_whoamis=(3,), timeout_s=240.0, poll_s=2.0)
    try:
        print(f"Reconnected in WhoAmI={final_whoami} (App).")
        print("\n[4/4] Verifying versions & assets...")
        try:
            for role, ver in c_final.get_versions().items():
                print(f"  {role:7s}: {ver}")
        except Exception as exc:
            print(f"  Version read warning: {exc}")
        try:
            valid = c_final.validate_assets()
            print(f"  Assets valid: {valid}")
        except Exception as exc:
            print(f"  ValidateAssets warning: {exc}")
    finally:
        t_final.close()

    print("\nBand 1 firmware flash complete!")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="USB firmware flasher for Microsoft Band 1 (Cargo, 045E:02D7).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info", help="Read Band 1 WhoAmI mode and firmware versions over USB.")
    sub.add_parser("boot-update", help="Reboot Band 1 into update mode (2UP/UpApp).")
    sub.add_parser("validate-assets", help="Run SRAMFWUpdate_ValidateAssets (0x9882) on Band 1.")
    p_flash = sub.add_parser("flash", help="Validate and flash a Band 1 firmware .bin over USB.")
    p_flash.add_argument("firmware", type=Path, help="Path to Band 1 firmware .bin file.")
    p_flash.add_argument("--dry-run", action="store_true", help="Validate container CRCs & PCB ID only.")
    args = ap.parse_args()

    if args.cmd == "info":
        return cmd_info()
    if args.cmd == "boot-update":
        return cmd_boot_update()
    if args.cmd == "validate-assets":
        return cmd_validate_assets()
    if args.cmd == "flash":
        return cmd_flash(args.firmware, dry_run=args.dry_run)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
