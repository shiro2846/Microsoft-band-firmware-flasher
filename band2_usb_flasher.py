#!/usr/bin/env python3
"""
Microsoft Band 2 (Envoy) USB Cargo Protocol Inspector & Firmware Flasher.

Communicates directly with the Band 2 over USB (VID=0x045E, PID=0x02D6,
WinUSB bulk endpoints EP_IN=0x81, EP_OUT=0x02) without needing Microsoft Band
Sync or cloud servers.

Works out-of-the-box on Linux via ctypes + libusb-1.0.so.0 (no pip install
required), and falls back to PyUSB (usb.core) on Windows or Linux if libusb
shared library lookup via ctypes fails.

Update sequence mirrors Microsoft.Band.Admin.Desktop CargoClient (decompiled from
Microsoft Band Sync):
  1. In App (WhoAmI=3): send CargoSRAMFWUpdateBootIntoUpdateMode (0x9801, no data),
     ignore status read errors, disconnect.
  2. Sleep 5 s, reconnect (retry every 0.5 s), require UpApp (WhoAmI=4).
  3. CargoSRAMFWUpdateLoadData (0x9800) with the whole container, 8192-byte chunks.
  4. Disconnect; Band validates, writes and reboots itself. Reconnect (initial 5 s,
     retry every 2 s, max 4 min), verify App version and ValidateAssets (0x9882).
  In 2UP (WhoAmI=2) recovery, 0x9800 is sent directly.
NOTE: Do NOT use 0xA603 (Power_BootToUpdateAppWithCaboMagic 'OBAC'); Microsoft's updater
never sends it, and on real hardware it leaves the Band on a solid red screen without USB.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import hashlib
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional, Protocol

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import band2_firmware_tool as fw  # noqa: E402

BAND2_VID = 0x045E
BAND2_PID = 0x02D6
USB_INTERFACE = 0
USB_EP_IN = 0x81
USB_EP_OUT = 0x02
USB_MAX_PACKET = 64

CARGO_CMD_MAGIC = 0x2EF9
CARGO_STATUS_MAGIC = 0xA6FE  # 0xFE 0xA6 little-endian

WHOAMI_NAMES = {
    1: "1BL",
    2: "2UP (Updater)",
    3: "App",
    4: "UpApp (Update Staging)",
}

KNOWN_STATUS_CODES = {
    0x00000000: "Success",
    0xA0000000: "GenericFailure",
    0xA0720001: "UsbCmdProtocolBadCommand",
    0xA072000B: "UsbCmdProtocolNotSupportedForNativeEntity",
    0xA0720014: "UsbCmdProtocolInvalidArgument",
    0xA0980003: "SRAMFWUpdateValidationFailed",
    0xA0980013: "SRAMFWUpdateTimeout",
    0xA0980014: "SRAMFWUpdateFlushTimeout",
    0xA0980018: "SRAMFWUpdateTooLarge",
}


class CargoError(RuntimeError):
    """Raised when the Band returns a non-zero Cargo status word or bad framing."""

    def __init__(self, command_name: str, status_code: int, detail: str = "") -> None:
        self.command_name = command_name
        self.status_code = status_code & 0xFFFFFFFF
        name = KNOWN_STATUS_CODES.get(self.status_code, "")
        suffix = f" ({name})" if name else ""
        extra = f": {detail}" if detail else ""
        super().__init__(f"{command_name} failed with status 0x{self.status_code:08X}{suffix}{extra}")


class UsbNotFoundError(RuntimeError):
    """Raised when no Band 2 USB device (045E:02D6) is currently attached."""


class UsbPermissionError(RuntimeError):
    """Raised when opening the Band 2 USB device fails due to permissions."""


class UsbBusyError(RuntimeError):
    """Raised when another process/driver is holding the Band 2 USB interface."""


# ---------------------------------------------------------------------------
# libusb-1.0 ctypes backend (zero external Python dependencies on Linux)
# ---------------------------------------------------------------------------

LIBUSB_SUCCESS = 0
LIBUSB_ERROR_IO = -1
LIBUSB_ERROR_INVALID_PARAM = -2
LIBUSB_ERROR_ACCESS = -3
LIBUSB_ERROR_NO_DEVICE = -4
LIBUSB_ERROR_NOT_FOUND = -5
LIBUSB_ERROR_BUSY = -6
LIBUSB_ERROR_TIMEOUT = -7
LIBUSB_ERROR_OVERFLOW = -8
LIBUSB_ERROR_PIPE = -9
LIBUSB_ERROR_INTERRUPTED = -10
LIBUSB_ERROR_NO_MEM = -11
LIBUSB_ERROR_NOT_SUPPORTED = -12


class _LibusbDeviceDescriptor(ctypes.Structure):
    _fields_ = [
        ("bLength", ctypes.c_uint8),
        ("bDescriptorType", ctypes.c_uint8),
        ("bcdUSB", ctypes.c_uint16),
        ("bDeviceClass", ctypes.c_uint8),
        ("bDeviceSubClass", ctypes.c_uint8),
        ("bDeviceProtocol", ctypes.c_uint8),
        ("bMaxPacketSize0", ctypes.c_uint8),
        ("idVendor", ctypes.c_uint16),
        ("idProduct", ctypes.c_uint16),
        ("bcdDevice", ctypes.c_uint16),
        ("iManufacturer", ctypes.c_uint8),
        ("iProduct", ctypes.c_uint8),
        ("iSerialNumber", ctypes.c_uint8),
        ("bNumConfigurations", ctypes.c_uint8),
    ]


def _load_libusb() -> Optional[ctypes.CDLL]:
    candidates = []
    found = ctypes.util.find_library("usb-1.0")
    if found:
        candidates.append(found)
    candidates.extend([
        "libusb-1.0.so.0",
        "libusb-1.0.so",
        "libusb-1.0.dylib",
        "libusb-1.0.dll",
    ])
    for name in candidates:
        try:
            lib = ctypes.CDLL(name)
        except OSError:
            continue
        lib.libusb_init.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        lib.libusb_init.restype = ctypes.c_int

        lib.libusb_exit.argtypes = [ctypes.c_void_p]
        lib.libusb_exit.restype = None

        lib.libusb_open_device_with_vid_pid.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint16,
            ctypes.c_uint16,
        ]
        lib.libusb_open_device_with_vid_pid.restype = ctypes.c_void_p

        lib.libusb_get_device.argtypes = [ctypes.c_void_p]
        lib.libusb_get_device.restype = ctypes.c_void_p

        lib.libusb_get_device_descriptor.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_LibusbDeviceDescriptor),
        ]
        lib.libusb_get_device_descriptor.restype = ctypes.c_int

        lib.libusb_get_device_list.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)),
        ]
        lib.libusb_get_device_list.restype = ctypes.c_ssize_t

        lib.libusb_free_device_list.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_int]
        lib.libusb_free_device_list.restype = None

        lib.libusb_open.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        lib.libusb_open.restype = ctypes.c_int

        lib.libusb_set_auto_detach_kernel_driver.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.libusb_set_auto_detach_kernel_driver.restype = ctypes.c_int

        lib.libusb_claim_interface.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.libusb_claim_interface.restype = ctypes.c_int

        lib.libusb_release_interface.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.libusb_release_interface.restype = ctypes.c_int

        lib.libusb_close.argtypes = [ctypes.c_void_p]
        lib.libusb_close.restype = None

        lib.libusb_bulk_transfer.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint8,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_uint,
        ]
        lib.libusb_bulk_transfer.restype = ctypes.c_int

        if hasattr(lib, "libusb_strerror"):
            lib.libusb_strerror.argtypes = [ctypes.c_int]
            lib.libusb_strerror.restype = ctypes.c_char_p
        return lib
    return None


class UsbTransportProtocol(Protocol):
    bcd_device: int

    def bulk_write(self, data: bytes, timeout_ms: int = 5000) -> int: ...
    def bulk_read(self, length: int, timeout_ms: int = 5000) -> bytes: ...
    def close(self) -> None: ...


class LibusbCtypesTransport:
    """Direct libusb-1.0 transport via ctypes."""

    def __init__(self, vid: int = BAND2_VID, pid: int = BAND2_PID) -> None:
        lib = _load_libusb()
        if lib is None:
            raise RuntimeError("libusb-1.0 shared library not found")
        self._lib = lib
        self._ctx = ctypes.c_void_p()
        rc = lib.libusb_init(ctypes.byref(self._ctx))
        if rc != 0:
            raise RuntimeError(f"libusb_init failed ({self._err_str(rc)})")

        self._handle = ctypes.c_void_p()
        self._claimed = False
        self.bcd_device = 0

        try:
            dev_list = ctypes.POINTER(ctypes.c_void_p)()
            count = lib.libusb_get_device_list(self._ctx, ctypes.byref(dev_list))
            if count < 0:
                raise RuntimeError(f"libusb_get_device_list failed ({self._err_str(int(count))})")

            matched_dev = None
            matched_desc = _LibusbDeviceDescriptor()
            try:
                for i in range(int(count)):
                    dev = dev_list[i]
                    desc = _LibusbDeviceDescriptor()
                    if lib.libusb_get_device_descriptor(dev, ctypes.byref(desc)) == 0:
                        if desc.idVendor == vid and desc.idProduct == pid:
                            matched_dev = dev
                            matched_desc = desc
                            break
                if matched_dev is None:
                    raise UsbNotFoundError(
                        f"Microsoft Band 2 (USB {vid:04X}:{pid:04X}) not found. "
                        "Make sure the magnetic charging cable is connected and seated."
                    )
                self.bcd_device = int(matched_desc.bcdDevice)
                rc = lib.libusb_open(matched_dev, ctypes.byref(self._handle))
            finally:
                lib.libusb_free_device_list(dev_list, 1)

            if rc == LIBUSB_ERROR_ACCESS:
                raise UsbPermissionError(
                    f"Permission denied opening USB {vid:04X}:{pid:04X}. "
                    "Run with sudo or install a udev rule for 045e:02d6."
                )
            if rc != 0 or not self._handle:
                raise RuntimeError(f"libusb_open failed ({self._err_str(rc)})")

            rc_detach = lib.libusb_set_auto_detach_kernel_driver(self._handle, 1)
            if rc_detach not in (0, LIBUSB_ERROR_NOT_SUPPORTED):
                # Non-fatal on platforms without kernel driver detach support
                pass

            rc_claim = lib.libusb_claim_interface(self._handle, USB_INTERFACE)
            if rc_claim == LIBUSB_ERROR_BUSY:
                raise UsbBusyError(
                    f"USB interface {USB_INTERFACE} on {vid:04X}:{pid:04X} is busy "
                    "(close any other Band sync/update tool)."
                )
            if rc_claim == LIBUSB_ERROR_ACCESS:
                raise UsbPermissionError(
                    f"Permission denied claiming USB interface on {vid:04X}:{pid:04X}."
                )
            if rc_claim != 0:
                raise RuntimeError(f"libusb_claim_interface failed ({self._err_str(rc_claim)})")
            self._claimed = True
        except Exception:
            self.close()
            raise

    def _err_str(self, rc: int) -> str:
        if hasattr(self._lib, "libusb_strerror"):
            msg = self._lib.libusb_strerror(rc)
            if msg:
                return f"{rc}: {msg.decode('utf-8', errors='replace')}"
        return str(rc)

    def bulk_write(self, data: bytes, timeout_ms: int = 5000) -> int:
        if not self._handle:
            raise RuntimeError("USB transport is closed")
        total = 0
        view = memoryview(data)
        while total < len(data):
            chunk = bytes(view[total:])
            buf = (ctypes.c_uint8 * len(chunk)).from_buffer_copy(chunk)
            transferred = ctypes.c_int(0)
            rc = self._lib.libusb_bulk_transfer(
                self._handle,
                USB_EP_OUT,
                buf,
                len(chunk),
                ctypes.byref(transferred),
                timeout_ms,
            )
            if rc != 0:
                raise RuntimeError(f"USB bulk write failed ({self._err_str(rc)})")
            if transferred.value <= 0:
                raise RuntimeError("USB bulk write transferred 0 bytes")
            total += transferred.value
        return total

    def bulk_read(self, length: int = 512, timeout_ms: int = 5000) -> bytes:
        if not self._handle:
            raise RuntimeError("USB transport is closed")
        read_sz = max(USB_MAX_PACKET, length)
        buf = (ctypes.c_uint8 * read_sz)()
        transferred = ctypes.c_int(0)
        rc = self._lib.libusb_bulk_transfer(
            self._handle,
            USB_EP_IN,
            buf,
            read_sz,
            ctypes.byref(transferred),
            timeout_ms,
        )
        if rc == LIBUSB_ERROR_TIMEOUT:
            raise TimeoutError(f"USB bulk read timed out after {timeout_ms} ms")
        if rc != 0:
            raise RuntimeError(f"USB bulk read failed ({self._err_str(rc)})")
        return bytes(buf[: transferred.value])

    def close(self) -> None:
        if getattr(self, "_handle", None):
            if getattr(self, "_claimed", False):
                try:
                    self._lib.libusb_release_interface(self._handle, USB_INTERFACE)
                except Exception:
                    pass
                self._claimed = False
            try:
                self._lib.libusb_close(self._handle)
            except Exception:
                pass
            self._handle = ctypes.c_void_p()
        if getattr(self, "_ctx", None):
            try:
                self._lib.libusb_exit(self._ctx)
            except Exception:
                pass
            self._ctx = ctypes.c_void_p()


class PyUsbTransport:
    """Fallback PyUSB (usb.core) transport for Windows or environments without ctypes libusb."""

    def __init__(self, vid: int = BAND2_VID, pid: int = BAND2_PID) -> None:
        import usb.core  # type: ignore
        import usb.util  # type: ignore

        self._usb_util = usb.util
        dev = usb.core.find(idVendor=vid, idProduct=pid)
        if dev is None:
            raise UsbNotFoundError(
                f"Microsoft Band 2 (USB {vid:04X}:{pid:04X}) not found."
            )
        self._dev = dev
        self.bcd_device = int(dev.bcdDevice)
        try:
            if dev.is_kernel_driver_active(USB_INTERFACE):
                dev.detach_kernel_driver(USB_INTERFACE)
        except Exception:
            pass
        try:
            dev.set_configuration()
        except Exception:
            pass
        usb.util.claim_interface(dev, USB_INTERFACE)

    def bulk_write(self, data: bytes, timeout_ms: int = 5000) -> int:
        written = self._dev.write(USB_EP_OUT, data, timeout=timeout_ms)
        if written != len(data):
            raise RuntimeError(f"PyUSB short write: {written} != {len(data)}")
        return int(written)

    def bulk_read(self, length: int = 512, timeout_ms: int = 5000) -> bytes:
        read_sz = max(USB_MAX_PACKET, length)
        return bytes(self._dev.read(USB_EP_IN, read_sz, timeout=timeout_ms))

    def close(self) -> None:
        try:
            self._usb_util.release_interface(self._dev, USB_INTERFACE)
        except Exception:
            pass
        try:
            self._usb_util.dispose_resources(self._dev)
        except Exception:
            pass


def open_usb_transport(vid: int = BAND2_VID, pid: int = BAND2_PID) -> UsbTransportProtocol:
    """Opens a Band 2 USB transport using libusb-1.0 ctypes, falling back to PyUSB."""
    if _load_libusb() is not None:
        return LibusbCtypesTransport(vid=vid, pid=pid)
    try:
        return PyUsbTransport(vid=vid, pid=pid)
    except ImportError as exc:
        raise RuntimeError(
            "Neither libusb-1.0 shared library nor PyUSB ('pip install pyusb libusb') is available."
        ) from exc


# ---------------------------------------------------------------------------
# Cargo Protocol over USB
# ---------------------------------------------------------------------------


def build_usb_command_packet(
    facility: int,
    code: int,
    transferless: bool,
    data_length: int,
    args: bytes = b"",
) -> bytes:
    """Builds the raw 8+N byte Cargo command packet (no 1-byte BT length prefix on USB)."""
    encoded_code = (code & 0x7F) | (0x80 if transferless else 0x00)
    return struct.pack("<HBBI", CARGO_CMD_MAGIC, encoded_code, facility & 0xFF, data_length) + args


@dataclass
class ModuleVersion:
    name: str
    pcb_id: int
    major: int
    minor: int
    revision: int
    build: int
    debug: bool

    @property
    def version_tuple(self) -> tuple[int, int, int, int]:
        return (self.major, self.minor, self.build, self.revision)

    @property
    def version_str(self) -> str:
        return f"{self.major}.{self.minor}.{self.build}.{self.revision}"


class Band2UsbClient:
    """Cargo protocol client over a Band 2 USB transport."""

    def __init__(self, transport: UsbTransportProtocol) -> None:
        self.transport = transport

    def execute_command(
        self,
        name: str,
        facility: int,
        code: int,
        transferless: bool,
        expected_len: int = 0,
        args: bytes = b"",
        data_stage: bytes = b"",
        chunk_size: int = 4096,
        cmd_timeout_ms: int = 5000,
        resp_timeout_ms: int = 10000,
        progress_cb: Optional[Callable[[int, int], None]] = None,
    ) -> bytes:
        data_len = expected_len if transferless else len(data_stage)
        pkt = build_usb_command_packet(
            facility=facility,
            code=code,
            transferless=transferless,
            data_length=data_len,
            args=args,
        )
        self.transport.bulk_write(pkt, timeout_ms=cmd_timeout_ms)

        if data_stage:
            total = len(data_stage)
            sent = 0
            view = memoryview(data_stage)
            while sent < total:
                end = min(sent + chunk_size, total)
                self.transport.bulk_write(bytes(view[sent:end]), timeout_ms=10000)
                sent = end
                if progress_cb is not None:
                    progress_cb(sent, total)

        payload, status = self._read_response(name, expected_len, timeout_ms=resp_timeout_ms)
        if (status & 0x80000000) != 0 or status != 0:
            raise CargoError(name, status)
        return payload

    def _read_response(self, name: str, expected_len: int, timeout_ms: int) -> tuple[bytes, int]:
        buf = bytearray()
        target_total = expected_len + 6
        deadline = time.monotonic() + (timeout_ms / 1000.0)

        while len(buf) < target_total:
            rem_ms = max(100, int((deadline - time.monotonic()) * 1000))
            chunk = self.transport.bulk_read(max(512, target_total - len(buf)), timeout_ms=rem_ms)
            if not chunk:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"{name}: timed out reading Cargo response")
                continue
            buf.extend(chunk)

            # Check for standalone 6-byte error status packet when payload was expected
            if expected_len > 0 and len(buf) == 6:
                marker, status = struct.unpack_from("<HI", buf, 0)
                is_error = (status & 0x80000000) != 0
                if marker == CARGO_STATUS_MAGIC and (is_error or expected_len == 6):
                    return b"", status

        if len(buf) > target_total:
            raise CargoError(
                name,
                0xA0000000,
                f"unexpected extra response bytes ({len(buf)} > {target_total}): {bytes(buf[:32]).hex(' ')}",
            )

        marker, status = struct.unpack_from("<HI", buf, expected_len)
        if marker != CARGO_STATUS_MAGIC:
            raise CargoError(
                name,
                0xA0000000,
                f"invalid Cargo status marker 0x{marker:04X} (expected 0x{CARGO_STATUS_MAGIC:04X}), raw={bytes(buf).hex(' ')}",
            )
        return bytes(buf[:expected_len]), status

    # --- Verified Cargo commands ---

    def who_ami(self) -> int:
        raw = self.execute_command("CoreModule_WhoAmI", facility=0x76, code=3, transferless=True, expected_len=1)
        return raw[0]

    def get_versions(self) -> dict[str, ModuleVersion]:
        raw = self.execute_command("CoreModule_GetVersion", facility=0x76, code=1, transferless=True, expected_len=57)
        versions: dict[str, ModuleVersion] = {}
        for off in range(0, len(raw) - 18, 19):
            name = raw[off : off + 5].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            pcb_id = raw[off + 5]
            major, minor, rev, build = struct.unpack_from("<HHII", raw, off + 6)
            debug = (raw[off + 18] & 1) != 0
            if name:
                versions[name] = ModuleVersion(
                    name=name,
                    pcb_id=pcb_id,
                    major=major,
                    minor=minor,
                    revision=rev,
                    build=build,
                    debug=debug,
                )
        return versions

    def boot_into_update_mode(self) -> None:
        """CargoSRAMFWUpdateBootIntoUpdateMode (0x9801), exactly as Microsoft.Band.Admin does it:
        ProtocolWrite(0x9801, timeout 5000, swallowStatusReadException: true), then disconnect.
        The Band may reboot before (or instead of) sending its status, so read errors are ignored."""
        pkt = build_usb_command_packet(facility=0x98, code=1, transferless=False, data_length=0)
        self.transport.bulk_write(pkt, timeout_ms=5000)
        try:
            _payload, status = self._read_response("SRAMFWUpdate_BootIntoUpdateMode", 0, timeout_ms=5000)
        except Exception:
            return
        if (status & 0x80000000) != 0:
            raise CargoError("SRAMFWUpdate_BootIntoUpdateMode", status)

    def load_firmware_data(
        self,
        fw_bytes: bytes,
        chunk_size: int = 8192,
        progress_cb: Optional[Callable[[int, int], None]] = None,
    ) -> None:
        # Microsoft.Band.Admin: ProtocolBeginWrite(0x9800, size), 8192-byte chunks, 30 s timeouts,
        # then CheckStatus(ThrowAnyNonZero).
        self.execute_command(
            "SRAMFWUpdate_LoadData",
            facility=0x98,
            code=0,
            transferless=False,
            data_stage=fw_bytes,
            chunk_size=chunk_size,
            resp_timeout_ms=30000,
            progress_cb=progress_cb,
        )

    def validate_assets(self) -> bool:
        """CargoSRAMFWUpdateValidateAssets (0x9882): 3 x 19-byte CargoVersion + bool32."""
        raw = self.execute_command(
            "SRAMFWUpdate_ValidateAssets",
            facility=0x98,
            code=2,
            transferless=True,
            expected_len=57 + 4,
            resp_timeout_ms=10000,
        )
        return struct.unpack_from("<I", raw, 57)[0] != 0

    def eflash_jedec_id(self) -> bytes:
        return self.execute_command("EFlash_ReadJedecId", facility=0x33, code=6, transferless=True, expected_len=3)

    def eflash_get_info(self) -> bytes:
        return self.execute_command("EFlash_GetInfo", facility=0x33, code=4, transferless=True, expected_len=32)


# ---------------------------------------------------------------------------
# Local container validation & flash orchestration
# ---------------------------------------------------------------------------


@dataclass
class ValidatedFirmware:
    path: Path
    raw: bytes
    sha256: str
    pcb_id: int
    main_crc32: int
    app_version: tuple[int, int, int, int]
    app_crc32: int
    updater_version: tuple[int, int, int, int]
    updater_crc32: int
    num_sections: int


def validate_firmware_file(path: Path) -> ValidatedFirmware:
    if not path.is_file():
        raise ValueError(f"Firmware file not found: {path}")
    raw = path.read_bytes()
    info = fw.parse_container(raw)

    if not info["size_ok"]:
        raise ValueError(
            f"Container size mismatch: header=0x{info['header_fwsize']:X}, actual=0x{info['actual_fwsize']:X}"
        )
    if not info["main_crc_ok"]:
        raise ValueError(
            f"Main CRC-32 mismatch: header=0x{info['main_crc32']:08X}, computed=0x{info['computed_main_crc32']:08X}"
        )
    if info["constraint_issues"]:
        raise ValueError("Container constraint errors: " + "; ".join(info["constraint_issues"]))

    app_sec = None
    updater_sec = None
    for sec in info["sections"]:
        if sec.get("has_header"):
            hdr = sec["header"]
            if not hdr["crc_ok"]:
                raise ValueError(
                    f"Section [{sec['index']}] 0x{sec['type']:04X} failed CRC-32 "
                    f"(0x{hdr['crc32']:08X} != 0x{hdr['computed_crc32']:08X})"
                )
            if sec["type"] == fw.SEC_TYPE_APP:
                app_sec = hdr
            elif sec["type"] == fw.SEC_TYPE_UPDATER:
                updater_sec = hdr

    if app_sec is None or updater_sec is None:
        raise ValueError("Container is missing 0xC000 (2UP) or 0xC001 (App) section")

    return ValidatedFirmware(
        path=path,
        raw=raw,
        sha256=hashlib.sha256(raw).hexdigest(),
        pcb_id=info["pcb_id"],
        main_crc32=info["main_crc32"],
        app_version=(app_sec["major"], app_sec["minor"], app_sec["build"], app_sec["revision"]),
        app_crc32=app_sec["crc32"],
        updater_version=(
            updater_sec["major"],
            updater_sec["minor"],
            updater_sec["build"],
            updater_sec["revision"],
        ),
        updater_crc32=updater_sec["crc32"],
        num_sections=info["num_sections"],
    )


def format_ver(ver: tuple[int, int, int, int]) -> str:
    return f"{ver[0]}.{ver[1]}.{ver[2]}.{ver[3]}"


def wait_for_usb_mode(
    expected_whoami: Optional[int],
    timeout_s: float = 45.0,
    initial_delay_s: float = 1.5,
    retry_interval_s: float = 0.5,
) -> tuple[UsbTransportProtocol, Band2UsbClient, int]:
    """Polls USB until Band 2 re-enumerates and responds to CoreModule_WhoAmI."""
    if initial_delay_s > 0:
        time.sleep(initial_delay_s)
    deadline = time.monotonic() + timeout_s
    last_err: Optional[Exception] = None
    while time.monotonic() < deadline:
        transport: Optional[UsbTransportProtocol] = None
        try:
            transport = open_usb_transport()
            client = Band2UsbClient(transport)
            mode = client.who_ami()
            if expected_whoami is None or mode == expected_whoami:
                return transport, client, mode
            transport.close()
        except Exception as exc:
            last_err = exc
            if transport is not None:
                transport.close()
        time.sleep(retry_interval_s)
    raise TimeoutError(
        f"Timed out after {timeout_s:.0f}s waiting for Band 2 USB (expected WhoAmI={expected_whoami}); "
        f"last error: {last_err}"
    )


def print_device_info(bcd_device: int, whoami: int, versions: dict[str, ModuleVersion]) -> None:
    mode_label = WHOAMI_NAMES.get(whoami, f"Unknown ({whoami})")
    print(f"USB bcdDevice : 0x{bcd_device:04X}")
    print(f"Running Mode  : {whoami} ({mode_label})")
    for key in ("1BL", "2UP", "App"):
        mv = versions.get(key)
        if mv is not None:
            dbg = "D" if mv.debug else "R"
            print(f"  {key:<4s}        : {mv.version_str}  (PCB ID={mv.pcb_id}, {dbg})")


def cmd_info(_args: argparse.Namespace) -> int:
    transport = open_usb_transport()
    try:
        client = Band2UsbClient(transport)
        whoami = client.who_ami()
        versions = client.get_versions()
        print_device_info(transport.bcd_device, whoami, versions)
        return 0
    finally:
        transport.close()


def cmd_eflash_check(_args: argparse.Namespace) -> int:
    transport = open_usb_transport()
    try:
        client = Band2UsbClient(transport)
        whoami = client.who_ami()
        versions = client.get_versions()
        app = versions.get("App")
        print(
            f"Connected: WhoAmI={whoami} ({WHOAMI_NAMES.get(whoami, '?')}), "
            f"App={app.version_str if app else 'unknown'}"
        )
        jedec = client.eflash_jedec_id()
        info = client.eflash_get_info()
        print(f"EFlash_ReadJedecId (0x3386): {jedec.hex(' ')}")
        print(f"EFlash_GetInfo     (0x3384): {info.hex(' ')}")
        return 0
    finally:
        transport.close()


def cmd_flash(args: argparse.Namespace) -> int:
    fw_path = Path(args.firmware)
    print(f"Validating local container: {fw_path}")
    vf = validate_firmware_file(fw_path)

    transport = open_usb_transport()
    try:
        client = Band2UsbClient(transport)
        whoami = client.who_ami()
        versions = client.get_versions()
        print("\nConnected Band 2:")
        print_device_info(transport.bcd_device, whoami, versions)

        installed_app = versions.get("App")
        device_pcb = (
            installed_app.pcb_id
            if installed_app is not None
            else (versions["2UP"].pcb_id if "2UP" in versions else None)
        )
        if device_pcb is not None and device_pcb != vf.pcb_id:
            raise ValueError(
                f"PCB ID mismatch: Band reports {device_pcb}, firmware is for PCB ID {vf.pcb_id}"
            )

        if whoami != 2 and installed_app is not None:
            if vf.app_version <= installed_app.version_tuple:
                raise ValueError(
                    f"Target App version {format_ver(vf.app_version)} is NOT strictly newer than "
                    f"installed {installed_app.version_str}. Stock UpApp/2UP rejects equal or older versions; "
                    f"repack with a higher revision using band2_firmware_tool.py."
                )

        print("\nTarget Firmware Summary:")
        print(f"  File         : {vf.path} ({len(vf.raw):,} bytes / 0x{len(vf.raw):X})")
        print(f"  SHA-256      : {vf.sha256}")
        print(f"  PCB ID       : {vf.pcb_id}")
        print(f"  Main CRC-32  : 0x{vf.main_crc32:08X} (OK)")
        print(f"  2UP  0xC000  : {format_ver(vf.updater_version)} (CRC 0x{vf.updater_crc32:08X})")
        print(f"  App  0xC001  : {format_ver(vf.app_version)} (CRC 0x{vf.app_crc32:08X})")
        print(f"  Sections     : {vf.num_sections} (all section CRCs verified OK)")

        if args.dry_run:
            print("\nDry-run passed; no commands were sent to the Band.")
            return 0

        if not args.yes:
            print(
                "\nWARNING: Keep the USB cable connected until the Band finishes rebooting.\n"
                "Note: Stock 2UP enforces strictly higher versions, so returning to stock later\n"
                "requires repacking stock envoy-2.0.5202.0.bin with a higher revision (e.g. 2.0.5202.2)."
            )
            reply = input("Type FLASH to proceed: ").strip()
            if reply != "FLASH":
                print("Aborted.")
                return 1

        # Sequence mirrors Microsoft.Band.Admin.Desktop CargoClient.UploadDeviceFirmware*():
        #   2UP:  LoadData(0x9800) -> disconnect -> wait for reboot (expected ~20 s)
        #   App:  BootIntoUpdateMode(0x9801) -> disconnect -> sleep 5 s -> reconnect
        #         (retry every 0.5 s, max 40) -> require UpApp -> LoadData(0x9800)
        #         -> disconnect -> wait for reboot (initial 5 s, retry 2 s, max 4 min)
        #         -> verify App version + ValidateAssets(0x9882)
        t0 = 0.0

        def on_progress(sent: int, total: int) -> None:
            dt = max(1e-3, time.monotonic() - t0)
            pct = (sent * 100.0) / total
            kbps = (sent / 1024.0) / dt
            sys.stdout.write(f"\r  {sent:>9,d} / {total:,d} bytes ({pct:5.1f}%, {kbps:6.1f} KB/s)")
            sys.stdout.flush()

        if whoami == 2:
            print("\n[2UP] Band is in 2UP recovery mode; sending image directly (rescue update)...")
            t0 = time.monotonic()
            client.load_firmware_data(vf.raw, chunk_size=args.chunk_size, progress_cb=on_progress)
            print()
            transport.close()
            transport = None  # type: ignore[assignment]
            print("Waiting for Band 2 to reboot after 2UP update (expected ~20 s, max 4 min)...")
            transport, client, whoami = wait_for_usb_mode(expected_whoami=None, timeout_s=240.0, initial_delay_s=5.0)
            versions = client.get_versions()
            print_device_info(transport.bcd_device, whoami, versions)
            installed_app = versions.get("App")
            if installed_app is not None and installed_app.version_tuple == vf.app_version and whoami == 3:
                print("App already at target version after 2UP rescue update.")
                return 0

        if whoami == 3:
            print("\n[1/4] Sending SRAMFWUpdate_BootIntoUpdateMode (0x9801)...")
            client.boot_into_update_mode()
            transport.close()
            transport = None  # type: ignore[assignment]
            print("Waiting for Band 2 to reconnect in UpApp (WhoAmI=4)...")
            transport, client, whoami = wait_for_usb_mode(expected_whoami=None, timeout_s=60.0, initial_delay_s=5.0)
            if whoami != 4:
                raise RuntimeError(
                    f"Band reconnected in WhoAmI={whoami} ({WHOAMI_NAMES.get(whoami, '?')}), not UpApp (4); aborting "
                    "before upload (same check as Microsoft's DeviceNotInUpdateMode)."
                )
            upapp_versions = client.get_versions()
            before_1bl = versions.get("1BL")
            after_1bl = upapp_versions.get("1BL")
            if before_1bl and after_1bl and before_1bl.version_tuple != after_1bl.version_tuple:
                raise RuntimeError("Wrong device after reboot (1BL version changed); aborting.")
            print("Reconnected in UpApp (WhoAmI=4).")
        elif whoami == 4:
            print("\n[1/4] Band is already in UpApp (WhoAmI=4).")
        else:
            raise RuntimeError(f"Unsupported WhoAmI mode for flashing: {whoami}")

        print(f"\n[2/4] Streaming {len(vf.raw):,} bytes via SRAMFWUpdate_LoadData (0x9800)...")
        t0 = time.monotonic()
        client.load_firmware_data(vf.raw, chunk_size=args.chunk_size, progress_cb=on_progress)
        print()
        print("[3/4] Upload accepted (status 0). Band is validating, writing, and rebooting on its own.")
        transport.close()
        transport = None  # type: ignore[assignment]

        print("\n[4/4] Waiting for Band 2 to reboot into App (expected ~40 s, max 4 min)...")
        transport, client, final_mode = wait_for_usb_mode(
            expected_whoami=3, timeout_s=240.0, initial_delay_s=5.0, retry_interval_s=2.0
        )
        final_versions = client.get_versions()
        print("\nDevice back online:")
        print_device_info(transport.bcd_device, final_mode, final_versions)

        final_app = final_versions.get("App")
        if final_app is None or final_app.version_tuple != vf.app_version:
            raise RuntimeError(
                f"Post-flash version mismatch: expected {format_ver(vf.app_version)}, "
                f"got {final_app.version_str if final_app else 'missing'}"
            )
        assets_ok = client.validate_assets()
        print(f"SRAMFWUpdate_ValidateAssets (0x9882): {'Valid' if assets_ok else 'INVALID'}")
        if not assets_ok:
            raise RuntimeError("App version matches, but the Band reports its firmware assets as invalid.")
        print("Flash complete!")
        return 0
    finally:
        if transport is not None:
            transport.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inspect and flash Microsoft Band 2 (Envoy) firmware directly over USB."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="Read Band 2 WhoAmI mode and firmware versions over USB.")
    p_info.set_defaults(func=cmd_info)

    p_flash = sub.add_parser("flash", help="Validate and flash a 0xC35F firmware .bin over USB.")
    p_flash.add_argument("firmware", help="Path to firmware .bin (e.g. firmware/envoy-2.0.5202.1-eflash-ro.bin)")
    p_flash.add_argument("--dry-run", action="store_true", help="Validate file & device compatibility without flashing.")
    p_flash.add_argument("--yes", action="store_true", help="Skip the interactive FLASH confirmation prompt.")
    p_flash.add_argument("--chunk-size", type=int, default=8192, help="USB bulk write chunk size (default: 8192, as in Microsoft's updater)")
    p_flash.set_defaults(func=cmd_flash)

    p_eflash = sub.add_parser(
        "eflash-check",
        help="Test read-only DriverEFlash commands (0x3386 JEDEC ID + 0x3384 GetInfo) over USB.",
    )
    p_eflash.set_defaults(func=cmd_eflash_check)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (UsbNotFoundError, UsbPermissionError, UsbBusyError, CargoError, ValueError, TimeoutError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
