# ReBand Firmware Tools

Python USB flashing, firmware analysis, and custom-firmware build utilities for the **Microsoft Band 2 (Envoy)** and **Microsoft Band 1 (Cargo)** — companion tooling for [ReBand](https://github.com/shiro2846/ReBand).

> [!WARNING]
> **Flashing firmware carries risk.** Interrupted transfers, low battery, or modified firmware images can brick your Band. Always ensure your Band is charged and use a reliable USB cable. You use these tools entirely at your own risk.

---

## Device Support Status

| Device | Status | Notes |
|---|---|---|
| **Microsoft Band 2 (Envoy)** | **Tested on live hardware** | USB updater, firmware unpacking/repacking, custom Me Tile / animated wallpaper / split clock, modern GPS ephemeris, and autonomous on-wrist Auto-Sleep patches verified on a real Band 2. |
| **Microsoft Band 1 (Cargo)** | **Experimental / Best-Effort (Untested)** | `band1_usb_flasher.py` was built from static analysis of Band 1 firmware (`1.3.3304.0`) and Cargo USB protocol references, and has **not yet been tested on a physical Band 1 device**. Proceed with caution and please open an issue if you test it! |

---

## Included Scripts

| Script | Target | Purpose |
|---|---|---|
| `band2_usb_flasher.py` | Band 2 | USB firmware flasher & updater for Microsoft Band 2 |
| `band2_firmware_tool.py` | Band 2 | Inspect, unpack, and verify Band 2 firmware packages |
| `build_metile_custom_firmware.py` | Band 2 | Build patched Band 2 custom firmware (animated Me Tile, split clock/metric, modern GPS ephemeris, on-wrist Auto-Sleep) |
| `band2_metile_ctl.py` | Band 2 | Control custom Me Tile layout/animation parameters |
| `band2_autosleep_ctl.py` | Band 2 | Query and configure autonomous on-wrist Auto-Sleep |
| `band2_gps_probe.py` | Band 2 | Inspect and test Band 2 GPS ephemeris / A-GPS state |
| `band1_usb_flasher.py` | Band 1 *(Untested)* | Best-effort USB firmware flasher for Microsoft Band 1 |

---

## Requirements

- **Python 3.10+**
- `pyusb` (and `libusb` installed on your OS)
- On Linux: udev rules or `sudo` access for Microsoft Band USB VID `0x045E`
- **Stock Microsoft firmware binaries are NOT included** in this repository for copyright reasons; you must supply your own `.bin` files.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install pyusb
```

---

## Usage

Run any script with `--help` to see all available flags and safety checks:

```bash
# Band 2 USB flasher
python3 band2_usb_flasher.py --help

# Band 1 USB flasher (experimental / untested on live hardware)
python3 band1_usb_flasher.py --help

```

---


## AI-Assisted Development Disclosure

These scripts, tests, and documentation were developed with the assistance of AI coding tools (**Gemini**, **Qwen**, and **Codex**) under human direction, review, and Band 2 hardware testing.

## License

Released under the [MIT License](LICENSE).

*Microsoft Band is a trademark of Microsoft Corporation. This project is independent and not affiliated with or endorsed by Microsoft.*
