#!/usr/bin/env python3
"""
GPS OSP / SiRFstarIV GSD4e live hardware probe for Band 2 custom firmware 2.0.5202.8+.

Uses Cargo Facility 0xFE:
  - 0xFE04 (Write): Custom_GpsSendSirf — sends raw SiRF payload [MID, ...] via SendSirfPacket
  - 0xFE85 (Read) : Custom_GpsGetProbe — reads 128-byte capture struct from PSRAM 0xA2320000

NOTE: Start an outdoor/Run GPS session on the Band 2 first so the GSD4e chip is
powered on and talking over UART before running `poll-eph`, `test-mid211`, or `test-mid149`.
"""

from __future__ import annotations

import argparse
import gzip
import math
import struct
import sys
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import band2_usb_flasher as usb_fw  # noqa: E402

PI = 3.1415926535898  # GPS ICD exact pi


def read_probe(client: usb_fw.Band2UsbClient) -> dict:
    raw = client.execute_command(
        name="Custom_GpsGetProbe",
        facility=0xFE,
        code=5,
        transferless=True,
        expected_len=32,
    )
    (
        rx_total,
        mid41_count,
        ack_count,
        nack_count,
        last_ack_mid,
        last_ack_sub,
        last_nack_mid,
        last_nack_sub,
        mid15_count,
        mid15_len,
        nav_valid_raw,
        nav_type_raw,
        last_tx_res,
    ) = struct.unpack_from("<IIIIBBBBIHHHH", raw, 0)
    # nav_valid and nav_type were stored from payload+1/+3 (big-endian in SiRF)
    nav_valid = ((nav_valid_raw & 0xFF) << 8) | (nav_valid_raw >> 8)
    nav_type = ((nav_type_raw & 0xFF) << 8) | (nav_type_raw >> 8)
    mid15_buf = b""
    return {
        "rx_total": rx_total,
        "mid41_count": mid41_count,
        "ack_count": ack_count,
        "nack_count": nack_count,
        "last_ack": (last_ack_mid, last_ack_sub),
        "last_nack": (last_nack_mid, last_nack_sub),
        "mid15_count": mid15_count,
        "mid15_len": mid15_len,
        "nav_valid": nav_valid,
        "nav_type": nav_type,
        "last_tx_res": last_tx_res,
        "mid15_buf": mid15_buf,
    }


def print_probe(p: dict) -> None:
    print(f"RX total      : {p['rx_total']} (MID 41 count={p['mid41_count']})")
    print(f"MID 41 latest : NavValid=0x{p['nav_valid']:04X}, NavType=0x{p['nav_type']:04X} (fix={p['nav_type'] & 7})")
    print(f"ACK  (MID 11) : count={p['ack_count']}, last=(MID {p['last_ack'][0]} / 0x{p['last_ack'][0]:02X}, sub=0x{p['last_ack'][1]:02X})")
    print(f"NACK (MID 12) : count={p['nack_count']}, last=(MID {p['last_nack'][0]} / 0x{p['last_nack'][0]:02X}, sub=0x{p['last_nack'][1]:02X})")
    print(f"Last TX result: {p['last_tx_res']} (0=OK, 2=GPS_OFF/NOT_READY, 5=TOO_LONG)")
    print(f"MID 15 (Eph)  : count={p['mid15_count']}, len={p['mid15_len']}")
    if p["mid15_buf"]:
        print(f"  MID 15 hex  : {p['mid15_buf'][:48].hex(' ')}...")


def send_sirf(client: usb_fw.Band2UsbClient, payload: bytes) -> None:
    client.execute_command(
        name="Custom_GpsSendSirf",
        facility=0xFE,
        code=4,
        transferless=False,
        data_stage=payload,
        chunk_size=250,
    )


def parse_rinex2_first_record(path: Path, prn_filter: int | None = None) -> dict:
    """Parse first GPS broadcast ephemeris record from a RINEX 2.11 nav file (.26n, .gz, or .Z)."""
    import subprocess
    raw = path.read_bytes()
    if raw[:2] == b"\x1f\x8b":
        text = gzip.decompress(raw).decode("ascii", errors="replace")
    elif raw[:2] == b"\x1f\x9d":
        text = subprocess.check_output(["gzip", "-dc", str(path)]).decode("ascii", errors="replace")
    else:
        text = raw.decode("ascii", errors="replace")

    lines = text.splitlines()
    idx = 0
    while idx < len(lines) and "END OF HEADER" not in lines[idx]:
        idx += 1
    idx += 1

    def f(s: str) -> float:
        return float(s.strip().replace("D", "E").replace("d", "e"))

    while idx + 7 < len(lines):
        l0 = lines[idx]
        if len(l0) < 22 or not l0[:2].strip().isdigit():
            idx += 1
            continue
        prn = int(l0[:2].strip())
        if prn_filter is not None and prn != prn_filter:
            idx += 8
            continue
        rec = {
            "prn": prn,
            "af0": f(l0[22:41]),
            "af1": f(l0[41:60]),
            "af2": f(l0[60:79]),
            "iode": int(round(f(lines[idx + 1][3:22]))),
            "crs": f(lines[idx + 1][22:41]),
            "delta_n": f(lines[idx + 1][41:60]),
            "m0": f(lines[idx + 1][60:79]),
            "cuc": f(lines[idx + 2][3:22]),
            "e": f(lines[idx + 2][22:41]),
            "cus": f(lines[idx + 2][41:60]),
            "sqrt_a": f(lines[idx + 2][60:79]),
            "toe": f(lines[idx + 3][3:22]),
            "cic": f(lines[idx + 3][22:41]),
            "omega0": f(lines[idx + 3][41:60]),
            "cis": f(lines[idx + 3][60:79]),
            "i0": f(lines[idx + 4][3:22]),
            "crc": f(lines[idx + 4][22:41]),
            "omega": f(lines[idx + 4][41:60]),
            "omegadot": f(lines[idx + 4][60:79]),
            "idot": f(lines[idx + 5][3:22]),
            "week": int(round(f(lines[idx + 5][41:60]))),
            "ura": 0,
            "tgd": f(lines[idx + 6][41:60]),
            "toc": f(lines[idx + 3][3:22]),  # Toe ~= Toc for broadcast test
        }
        return rec
    raise ValueError(f"No matching RINEX 2.11 record found in {path}")


def build_mid211_sub2_single_sv(rec: dict) -> bytes:
    """
    Build OSP MID 211 (0xD3), Sub ID 2 (SET_EPH_CLOCK) for 1 SV (66 bytes total).
    Scaling per CSR SiRFstarIV OSP ICD Issue 8 (CS-129291-TCP8) pp. 169-172.
    """
    def s_int(val: float, scale_pow2: int, bits: int, signed: bool = True) -> int:
        q = int(round(val * (2.0 ** (-scale_pow2))))
        if signed:
            lo, hi = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
        else:
            lo, hi = 0, (1 << bits) - 1
        return max(lo, min(hi, q))

    # Header: MID=0xD3, SubID=0x02, NUM_SVS=1 (3 bytes)
    out = bytearray([0xD3, 0x02, 0x01])
    # Per-SV block (63 bytes, big-endian):
    # EPH_FLAG(U8=1 broadcast), SV_PRN(U8), URA_IND(U8), IODE(U8),
    # C_RS(S16, 2^-5), DELTA_N(S16, 2^-43 sc/s), M0(S32, 2^-31 sc),
    # C_UC(S16, 2^-29), ECC(U32, 2^-33), C_US(S16, 2^-29), A_SQRT(U32, 2^-19),
    # TOE(U16, 2^4), C_IC(S16, 2^-29), OMEGA_0(S32, 2^-31 sc), C_IS(S16, 2^-29),
    # I0(S32, 2^-31 sc), C_RC(S16, 2^-5), OMEGA(S32, 2^-31 sc),
    # OMEGADOT(S32, 2^-43 sc/s), IDOT(S16, 2^-43 sc/s),
    # TOC(U16, 2^4), T_GD(S8, 2^-31), AF2(S8, 2^-55), AF1(S16, 2^-43), AF0(S32, 2^-31)
    out += struct.pack(
        ">BBBBhhihIhIHhihihiihHbbhi",
        1,  # EPH_FLAG = 1 (Broadcast)
        rec["prn"],
        rec["ura"],
        rec["iode"] & 0xFF,
        s_int(rec["crs"], -5, 16, True),
        s_int(rec["delta_n"] / PI, -43, 16, True),
        s_int(rec["m0"] / PI, -31, 32, True),
        s_int(rec["cuc"], -29, 16, True),
        s_int(rec["e"], -33, 32, False),
        s_int(rec["cus"], -29, 16, True),
        s_int(rec["sqrt_a"], -19, 32, False),
        s_int(rec["toe"], 4, 16, False),
        s_int(rec["cic"], -29, 16, True),
        s_int(rec["omega0"] / PI, -31, 32, True),
        s_int(rec["cis"], -29, 16, True),
        s_int(rec["i0"] / PI, -31, 32, True),
        s_int(rec["crc"], -5, 16, True),
        s_int(rec["omega"] / PI, -31, 32, True),
        s_int(rec["omegadot"] / PI, -43, 32, True),
        s_int(rec["idot"] / PI, -43, 16, True),
        s_int(rec["toc"], 4, 16, False),
        s_int(rec["tgd"], -31, 8, True),
        s_int(rec["af2"], -55, 8, True),
        s_int(rec["af1"], -43, 16, True),
        s_int(rec["af0"], -31, 32, True),
    )
    return bytes(out)


def build_mid149_from_rinex(rec: dict) -> bytes:
    """
    Build OSP MID 149 (0x95, Set Ephemeris) 91-byte payload from a RINEX 2.11 record,
    matching SiRF OSP ICD Issue 8 pp. 504-505 ([3][15] big-endian UINT16s).
    """
    def q(val: float, scale_pow2: int, bits: int, signed: bool = True) -> int:
        v = int(round(val * (2.0 ** (-scale_pow2))))
        if signed:
            lo, hi = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
            v = max(lo, min(hi, v))
            return v & ((1 << bits) - 1)
        return max(0, min((1 << bits) - 1, v))

    prn = rec["prn"] & 0xFF
    week10 = rec["week"] & 0x3FF
    iode = rec["iode"] & 0xFF
    iodc = iode  # 10-bit IODC low 8 bits == IODE

    # Helper to pack eight 24-bit GPS words (W3..W10 = 192 bits) into twelve 16-bit ints D[3..14]
    def words_to_d3_14(words: list[int]) -> list[int]:
        bits = 0
        for w in words:
            bits = (bits << 24) | (w & 0xFFFFFF)
        out = []
        for shift in range(192 - 16, -1, -16):
            out.append((bits >> shift) & 0xFFFF)
        return out

    # Subframe 1 (W3..W10)
    tgd = q(rec["tgd"], -31, 8, True)
    toc = q(rec["toc"], 4, 16, False)
    af2 = q(rec["af2"], -55, 8, True)
    af1 = q(rec["af1"], -43, 16, True)
    af0 = q(rec["af0"], -31, 22, True)
    sf1_w = [
        (week10 << 14) | (1 << 12) | ((rec["ura"] & 0xF) << 8) | (0 << 2) | ((iodc >> 8) & 0x3),  # W3
        0,  # W4 (L2P=0)
        0,  # W5
        0,  # W6
        tgd,  # W7 (bits 17..24 = TGD)
        ((iodc & 0xFF) << 16) | toc,  # W8
        (af2 << 16) | af1,  # W9
        (af0 << 2),  # W10
    ]
    sf1 = [prn, 0, (1 << 2)] + words_to_d3_14(sf1_w)

    # Subframe 2 (W3..W10)
    crs = q(rec["crs"], -5, 16, True)
    dn = q(rec["delta_n"] / PI, -43, 16, True)
    m0 = q(rec["m0"] / PI, -31, 32, True)
    cuc = q(rec["cuc"], -29, 16, True)
    ecc = q(rec["e"], -33, 32, False)
    cus = q(rec["cus"], -29, 16, True)
    sqa = q(rec["sqrt_a"], -19, 32, False)
    toe = q(rec["toe"], 4, 16, False)
    sf2_w = [
        (iode << 16) | crs,                     # W3
        (dn << 8) | ((m0 >> 24) & 0xFF),        # W4
        m0 & 0xFFFFFF,                          # W5
        (cuc << 8) | ((ecc >> 24) & 0xFF),      # W6
        ecc & 0xFFFFFF,                         # W7
        (cus << 8) | ((sqa >> 24) & 0xFF),      # W8
        sqa & 0xFFFFFF,                         # W9
        (toe << 8),                             # W10 (fit=0, aodo=0)
    ]
    sf2 = [prn, 0, (2 << 2)] + words_to_d3_14(sf2_w)

    # Subframe 3 (W3..W10)
    cic = q(rec["cic"], -29, 16, True)
    om0 = q(rec["omega0"] / PI, -31, 32, True)
    cis = q(rec["cis"], -29, 16, True)
    i0 = q(rec["i0"] / PI, -31, 32, True)
    crc = q(rec["crc"], -5, 16, True)
    om = q(rec["omega"] / PI, -31, 32, True)
    omd = q(rec["omegadot"] / PI, -43, 24, True)
    idot = q(rec["idot"] / PI, -43, 14, True)
    sf3_w = [
        (cic << 8) | ((om0 >> 24) & 0xFF),      # W3
        om0 & 0xFFFFFF,                         # W4
        (cis << 8) | ((i0 >> 24) & 0xFF),       # W5
        i0 & 0xFFFFFF,                          # W6
        (crc << 8) | ((om >> 24) & 0xFF),       # W7
        om & 0xFFFFFF,                          # W8
        omd,                                    # W9
        (iode << 16) | (idot << 2),             # W10
    ]
    sf3 = [prn, 0, (3 << 2)] + words_to_d3_14(sf3_w)

    return bytes([0x95]) + struct.pack(">45H", *(sf1 + sf2 + sf3))


def main() -> int:
    ap = argparse.ArgumentParser(description="Band 2 GPS OSP / SiRFstarIV hardware probe (fw 2.0.5202.8+).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="Read live GPS RX/ACK/NACK/MID15/MID41 probe counters")

    p_poll = sub.add_parser("poll-eph", help="Send MID 147 (Poll Ephemeris) for a PRN and check MID 15 / ACK / NACK")
    p_poll.add_argument("prn", type=int, help="GPS PRN (1..32, or 0 for all)")

    p_211 = sub.add_parser("test-mid211", help="Send 1-SV MID 211 Sub ID 2 (SET_EPH_CLOCK) from a RINEX 2.11 file")
    p_211.add_argument("rinex", type=Path, help="Path to RINEX 2.11 broadcast nav file (.26n or .gz)")
    p_211.add_argument("--prn", type=int, default=None, help="Optional PRN to pick")

    p_149 = sub.add_parser("test-mid149", help="Send real RINEX-encoded 91-byte MID 149 (Set Ephemeris)")
    p_149.add_argument("rinex", type=Path, help="Path to RINEX 2.11 broadcast nav file (.26n, .gz, or .Z)")
    p_149.add_argument("--prn", type=int, default=None, help="Optional PRN to pick")

    args = ap.parse_args()
    transport = usb_fw.LibusbCtypesTransport()
    client = usb_fw.Band2UsbClient(transport)
    try:
        if args.cmd == "status":
            print_probe(read_probe(client))
        elif args.cmd == "poll-eph":
            before = read_probe(client)
            payload = bytes([0x93, args.prn & 0xFF, 0x00])
            print(f"Sending MID 147 (Poll Ephemeris PRN={args.prn}): {payload.hex(' ')}")
            send_sirf(client, payload)
            time.sleep(0.5)
            after = read_probe(client)
            print_probe(after)
            if after["mid15_count"] > before["mid15_count"]:
                print("==> SUCCESS: Received MID 15 Ephemeris Data!")
        elif args.cmd == "test-mid211":
            rec = parse_rinex2_first_record(args.rinex, args.prn)
            payload = build_mid211_sub2_single_sv(rec)
            print(f"Sending MID 211 Sub ID 2 (SET_EPH_CLOCK, PRN={rec['prn']}, IODE={rec['iode']}, {len(payload)} B)...")
            before = read_probe(client)
            send_sirf(client, payload)
            time.sleep(0.5)
            after = read_probe(client)
            print_probe(after)
            if after["ack_count"] > before["ack_count"] and after["last_ack"][0] == 211:
                print("==> ACCEPTED! GSD4e ACKed MID 211 Sub ID 2 (SET_EPH_CLOCK)!")
            elif after["nack_count"] > before["nack_count"] and after["last_nack"][0] == 211:
                print("==> NACKed: GSD4e rejected MID 211 Sub ID 2.")
        elif args.cmd == "test-mid149":
            rec = parse_rinex2_first_record(args.rinex, args.prn)
            payload = build_mid149_from_rinex(rec)
            print(f"Sending real RINEX MID 149 (PRN={rec['prn']}, week={rec['week']}, IODE={rec['iode']}, {len(payload)} B)...")
            before = read_probe(client)
            send_sirf(client, payload)
            time.sleep(0.5)
            after = read_probe(client)
            print_probe(after)
            if after["ack_count"] > before["ack_count"] and after["last_ack"][0] == 149:
                print("==> ACCEPTED!! GSD4e ACKed MID 149 (Set Ephemeris)!!")
            elif after["nack_count"] > before["nack_count"] and after["last_nack"][0] == 149:
                print("==> NACKed MID 149.")
    finally:
        transport.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
