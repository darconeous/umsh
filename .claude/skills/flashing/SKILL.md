---
name: flashing
description: Flash UMSH firmware to a board. Per-board `make flash-*` targets, DFU entry, UF2 drive names and family IDs, app base addresses, and the flash-layout gotchas for T-Echo, T1000-E, Wio Tracker L1, SenseCAP Solar P1, XIAO nRF52840, Heltec V3, Heltec V4, Heltec V2, T-Beam Supreme, T-LoRa Pager, and XIAO ESP32S3.
---

# Flashing UMSH firmware

Use the Makefile—don't invoke objcopy/uf2conv/espflash by hand.

## nRF52840

UF2/DFU via `scripts/flash.py`; device must be in DFU mode: 1200-baud touch, double-tap
reset, or the per-board button gesture.

**The entry path does not decide the flashing method.** However the board reached the
Adafruit bootloader, it presents both the UF2 mass-storage volume *and* a CDC serial-DFU
port, so `flash-<board>` (copy) and `flash-<board>-serial` (adafruit-nrfutil) both work.
The one exception is a board sent there by `enter_dfu_serial()` (GPREGRET `0x4e`), which
is serial-only by design and mounts no drive; the 1200-baud touch in shipped UMSH firmware
uses `0x57`, which offers both. The bootloader's serial port is not the one the
application enumerates—pass `DFU_SERIAL_PORT=/dev/cu.usbmodem<N>` explicitly.

- `make flash-techo`
- `make flash-wio-tracker-l1` (UF2 drive `/Volumes/TRACKER L1`; app base `0x27000`—S140 v7.3.0, **not** the T-Echo's `0x26000`)
- `make flash-t1000e` (UF2 drive `/Volumes/T1000-E`). **T1000-E has exactly two DFU entry paths: hold the user button while cycling USB power twice, or enter from software. There is no hold-the-button-while-plugging-in gesture**—do not describe one, and note there is no double-tap reset on this board either. Both paths land in the same bootloader, so `make flash-t1000e` and `make flash-t1000e-serial` (override `DFU_SERIAL_PORT=/dev/cu.usbmodemN`) are equally usable from either one. The board is factory-sealed with no debug header—a damaged bootloader is unrecoverable
- `make flash-sensecap-solar`
- `make flash-xiao-nrf52` (Seeed XIAO nRF52840 + Wio-SX1262 kit; app base `0x27000`, **app window ends `0xEA000`**). Volume is `/Volumes/XIAO-BOOT` under the OTAFIX bootloader, `/Volumes/XIAO-SENSE` on retail units still running Seeed's 0.6.1 *Sense* config; `--copy-default` takes either and warns on the old one (bootloader update in `firmware/xiao-nrf52/README.md`). Packed with the generic `0xADA52840` family, not a Seeed one, which both accept, and **a wrong-family UF2 is copied with no error and silently not written**—if a flash "succeeds" but the old image still runs, check the family first

To perform a 1200 baud DFU touch (resetting the board into bootloader mode by opening and
closing the serial port at 1200 baud) using the `stty` command on Linux, run
`stty -F /dev/ttyACM0 1200` (or `stty -f /dev/cu.usbmodemXXXX 1200` on macOS) immediately
before launching your flashing tool.

## ESP32

Build from `firmware-esp32/`; needs the espup toolchain
(`cargo install espup espflash && espup install`). Flash via ROM serial bootloader—
cannot be bricked, stays attached as monitor.

- `make flash-heltec-v3` (override `ESPFLASH_PORT=...`)
- `make flash-heltec-v3-bridge`—the Heltec V3's second image: Wi-Fi and the bridge client, no BLE. Same board, same journals.
- `make flash-heltec-v4` (V4.2 and V4.3, **not the V4-R8**)—native USB-Serial-JTAG (`303a:1001`), no bridge chip and no auto-reset circuit: if the running firmware is asleep or has taken over the USB pins, hold PRG, tap RST, release PRG, then flash. Never run it without an antenna: it transmits up to 29 dBm
- `make flash-heltec-v2` (classic ESP32; same CP2102 flow, `--chip esp32`)
- `make flash-tbeam-supreme`—native USB-Serial-JTAG (`303a:1001`), no bridge chip; espflash resets it into the ROM bootloader on its own
- `make flash-tlora-pager`—native USB like the T-Beam; restarts by watchdog after the write instead of staying attached as a monitor
- `make flash-xiao-esp32s3` (Seeed XIAO ESP32S3 + Wio-SX1262 kit)—native USB like the T-Beam. **Over the factory Meshtastic image** (TinyUSB, `2886:0059`): the first run fails to connect because the board reboots into the ROM on a *new* port (`303a:1001`); rerun with that `ESPFLASH_PORT`. The factory image also latched `RTC_CNTL_OPTION1.FORCE_DOWNLOAD_BOOT`, which espflash never clears, so the new image boots back into the ROM (`boot:0x23 (DOWNLOAD(USB/UART0))`, `waiting for download`) until the board loses power: unplug USB and any battery once. `esptool.py --chip esp32s3 --before no_reset --after hard_reset read_mem 0x6000812C` also clears it. BOOT and RESET are under the carrier and cannot be pressed; the carrier's **USR** button is not BOOT
- `make flash-tdeck-keyboard`—the T-Deck **keyboard's** ESP32-C3, not the S3. The S3 cannot reach it: a 3.3 V USB-UART adapter goes on the 6-pin header beside the keyboard's reset button (TX, RX, BOOT, RST, GND, VCC from the top), with BOOT held to ground at power-on. `make backup-tdeck-keyboard` first, once per keyboard (`TKEYBOARD_BACKUP=<file>`, 4 MB), and keep the file: `espflash write-bin --chip esp32c3 0 <file>` restores LilyGO's firmware. Details in `docs/tdeck-keyboard-firmware.md`
- ESP32 flashes rewrite the partition table (`partitions-umsh.csv`, carries the 64 KB `umsh` data partition)—reflashing loses data past the old factory partition. The communicator boards (T-LoRa Pager, T-Deck) have their own table, `partitions-umsh-communicator.csv` (16 MB, `umsh` at `0xFF0000`, flashed with `-s 16mb`); moving a board between the two layouts loses its identity and saved state.
