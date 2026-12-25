# Heltec Wireless Paper Hardware Reference

This document describes the **Heltec Wireless Paper**, an ESP32-S3 and SX1262
board built onto the back of a 2.13" e-paper panel, for anyone writing firmware
for it. It combines:

- Heltec's schematic (`Wireless_Paper_V0.4`, dated 2023-08-25), datasheet
  (Rev. 1.0), hardware update log, and factory-test sketches
- The panel makers' datasheets for all three e-paper panels the board has
  shipped with
- Espressif's ESP32-S3 datasheet (v2.2) and hardware design guidelines
- Meshtastic's and MeshCore's board definitions and panel drivers, and Todd
  Herbert's `heltec-eink-modules` library

Where sources disagree, the disagreement is stated and the schematic wins on
wiring questions. Statements marked **(analysis)** are worked out from the
schematic and component datasheets rather than reported by anyone. Statements
marked **(measured)** come from one V1.2 board, using its own ADC and eFuses and
no external meter. What still needs measuring is in §15.

> **Identification warning**
>
> - The board has shipped with **three different e-paper panels** that need
>   different drivers. Identify yours first (§2).
> - Heltec has published **one schematic**, which predates V1.2. V1.2 changed
>   the PCB, and there is no public schematic for it.
> - The **Vision Master E213** uses the same panels but is a different board
>   with a different pinout. The **Wireless Tracker** and **WiFi LoRa 32 V3**
>   share the SX1262 pinout but not the power, battery, or display pins.

---

## 1. Summary

- ESP32-S3FN8: dual-core Xtensa LX7 at up to 240 MHz, 8 MiB in-package flash,
  **no PSRAM**
- SX1262 with a TCXO on DIO3 and an antenna switch on DIO2; U.FL/IPEX connector
- 2.13" black-and-white e-paper, 250×122, on its own write-only SPI bus
- CP2102 USB-to-UART bridge on USB-C. **The ESP32-S3's native USB is not
  available**: its pins are used for battery sensing
- TP4054 linear charger set for 500 mA; 2-pin 1.25 mm LiPo connector
- One switched 3.3 V rail (`Vext`), which powers the display and nothing else
- Two buttons (PRG on GPIO0, RST), one user LED, one charge LED
- 32.768 kHz crystal on GPIO15/16
- **No headers, no expansion pads, no I²C devices, no sensors, no power switch**
- 72 × 30 mm

| Function | GPIO | Notes |
|---|---:|---|
| PRG button | 0 | Active low, external 10 kΩ pull-up; boot strap |
| E-paper data (SDI) | 2 | |
| E-paper clock | 3 | Boot strap (JTAG source) |
| E-paper CS | 4 | Active low |
| E-paper D/C | 5 | Low = command |
| E-paper reset | 6 | Active low, RC on the board (§5.2) |
| E-paper BUSY | 7 | **Polarity depends on the panel** (§5.3) |
| SX1262 NSS | 8 | |
| SX1262 SCK | 9 | |
| SX1262 MOSI | 10 | |
| SX1262 MISO | 11 | |
| SX1262 NRESET | 12 | Active low, external pull-up |
| SX1262 BUSY | 13 | |
| SX1262 DIO1 | 14 | IRQ |
| 32.768 kHz crystal | 15, 16 | |
| User LED | 18 | Active high |
| Battery divider enable | 19 | Active low; external 10 kΩ pull-up; USB D− pad |
| Battery sense | 20 | ADC2 channel 9; USB D+ pad |
| UART0 TX / RX | 43 / 44 | To the CP2102 |
| `Vext` enable | 45 | Active low; external 10 kΩ pull-up; boot strap |

Every source agrees on these assignments except where §14 says otherwise.

## 2. Revisions

| Revision | Panel | Controller | How to recognize it |
|---|---|---|---|
| V1.0 | DKE `DEPG0213BNS800` | SSD1680 | First release, July 2023 |
| V1.1 | Wisevast `LCMEN2R13EFC1` | JD79656 (Fitipower) | Green pull tab on the screen's protective film; some carry a "V1.1" sticker |
| V1.1.1 | SEEKINK `E0213A367` | SSD1682 | "V1.1.1" sticker over the silkscreen; same PCB as V1.1 |
| V1.2 | SEEKINK `E0213A367` | SSD1682 | New PCB |

- Heltec's log gives two changes for V1.2: the new panel and "improved crystal
  oscillator stability". It does not say which crystal.
- Heltec told a customer that the V1.1 panel's manufacturer stopped supplying
  it, which is why the panel changed (`heltec-eink-modules` issue #22).
- The label on the flex cable, visible on its hidden side, is **not** a reliable
  identifier. `LCMEN2R13EFC1` reads `HINK-E0213A162-FPC-A0` and `E0213A367`
  reads `HINK-E0213A162-A1`. `DEPG0213BNS800` reads `FPC-7528B`.
- Firmware can tell the V1.1 panel from the later one at boot (§5.4).

There are also two radio variants:

| Variant | Range |
|---|---|
| Wireless Paper-LF | 470–510 MHz (datasheet); 433–510 MHz (product page) |
| Wireless Paper-HF | 863–928 MHz |

The fitted one of two 0 Ω positions labeled `HF` and `LF` in a corner of the PCB
marks the variant. They connect to nothing on the schematic, so firmware
**cannot read the variant**. The matching network differs, so an HF board is not
a usable 433 or 470 MHz radio even though the SX1262 will tune there.

## 3. MCU and memory

### 3.1 ESP32-S3FN8

The 8 MiB quad flash is in the package and there is no PSRAM. Arduino's board
entry has a `psram_type=qspi` setting; that is boilerplate, not evidence of
PSRAM. A `default_8MB` partition table and DIO flash mode are what the Arduino
core uses.

With 8 MiB of flash and no PSRAM, a full 250×122 framebuffer is cheap (4000
bytes), but Wi-Fi, BLE, and everything else share the internal SRAM.

### 3.2 Boot straps

All four ESP32-S3 strapping pins matter here, and three are in use:

| Pin | On this board | Consequence |
|---|---|---|
| GPIO0 | PRG button, 10 kΩ pull-up | Hold during reset for download mode |
| GPIO3 | E-paper clock, floating at reset | Selects the JTAG source, but only if the `STRAP_JTAG_SEL` eFuse is burned. Harmless as shipped |
| GPIO45 | `Vext` enable, 10 kΩ pull-up | See below |
| GPIO46 | Not connected; internal pull-down | Correct level for download mode |

**GPIO45 is pulled the "wrong" way.** It selects the flash supply voltage at
reset: low for 3.3 V, high for 1.8 V. The FN8's flash needs 3.3 V, yet R19 holds
GPIO45 high to keep `Vext` off. This is safe only if the chip's `VDD_SPI_FORCE`
eFuse is burned with `VDD_SPI_TIEH = 1`, which makes the strap irrelevant.
Espressif's guidelines describe this arrangement for in-package flash, and a V1.2
board has both burned **(measured)**. Two things follow:

- Ignore the strapping-pin warning ESPHome and similar tools give for GPIO45.
- Do not transplant this circuit, or replace the MCU, without checking those
  eFuses. `espefuse.py --port <port> summary` reads them.

### 3.3 Unused GPIOs

GPIO1, 17, 21, 26, 33–42, 46, 47, and 48 have no function on the schematic. None
appears on a header, pad, or test point there, and photographs of the V1.1.1 PCB
show none. Using one means soldering to the QFN. Board definitions
that name I²C pins (41/42 in Meshtastic, 21/22 in Arduino) are placeholders.

GPIO39–42 are the JTAG pins, so hardware debugging needs the same soldering. USB
JTAG is unavailable (§8.2).

## 4. Power

### 4.1 Power path

From the schematic:

```text
VBUS ── F1 ── VDD_5V ─┬─ D2 (1N5819) ─────────────┬── U3 (LDO) ── 3.3V ── Q2 ── Vext
                      ├─ U5 (CP2102)              │
                      └─ U4 (TP4054) ──┬── Q1 ────┘
                                       │
                                      VBAT ── JP1 (cell)
```

- With USB present, the system runs from VBUS through a Schottky diode. Q1
  (AO3401 P-FET, gate on `VDD_5V`) turns off and disconnects the cell.
- With USB absent, a 10 kΩ bleeder pulls `VDD_5V` down and Q1 connects the cell.
- U3 is a CE6260B33M 3.3 V LDO with its enable tied to its input. **It is always
  on.** There is no power switch, no PMIC, and no software power-off: the lowest
  state is deep sleep with the cell still connected.
- The 3.3 V rail falls out of regulation as the cell approaches 3.3 V plus the
  LDO's dropout. A linear regulator also means battery current equals load
  current.

| Rail | Loads |
|---|---|
| `VDD_5V` (USB only) | Charger, charge LED, CP2102 |
| `3.3V` (always) | ESP32-S3, SX1262, antenna switch, pull-ups |
| `Vext` (GPIO45) | E-paper panel and its boost converter |

### 4.2 `Vext` (GPIO45)

GPIO45 **low** turns on Q2 and powers the panel. The 10 kΩ pull-up holds it off
through reset and in deep sleep.

That pull-up is not the whole story **(analysis)**. GPIO45's internal 45 kΩ
pull-down is enabled at and after reset, so the pin sits near 2.7 V until firmware
acts. That leaves about 0.6 V of gate drive on a part whose threshold can be as
low as 0.5 V, so `Vext` may leak slightly. Drive GPIO45 high early. If you release
it instead, disable the internal pull-down.

After enabling it, wait before talking to the panel: `heltec-eink-modules`
allows 50 ms and Heltec's sketches 100 ms.

**The radio is not on `Vext`.** The `heltec-eink-modules` documentation says that
GPIO45 also powers the "wireless hardware". The schematic shows the SX1262, its
antenna switch, and its pull-ups on the permanent 3.3 V rail. Turning `Vext` off
does not power down the radio; it must be put to sleep by command (§6.3).

Before turning `Vext` off, stop driving the panel's pins high. GPIO6 is the
clearest case **(analysis)**: the board's 10 kΩ reset pull-up goes to `Vext`, so
a high output on GPIO6 feeds the dead rail through it. The other lines can do the
same through the panel's input protection. Drive them low or make them inputs
without pull-ups.

### 4.3 Charger

A TP4054 with a 2 kΩ program resistor: 500 mA constant current, 4.2 V. Its
`CHRG` output drives an orange LED and **reaches no GPIO**. Neither does VBUS.
Firmware has no direct way to know whether USB is connected or the cell is
charging.

- 500 mA is more than 1C for any cell under 500 mAh. For a small cell, change
  R14: the current is 1000 V divided by the resistance.
- The charger, the CP2102, and the whole running system share F1, marked 6 V 500
  mA on the schematic (type not stated; probably a resettable polyfuse).
  Charging at full current while transmitting at 22 dBm (290 mA at 5 V by
  Heltec's figure) exceeds its rating **(analysis)**. Suspect this if a board
  browns out on USB with a flat cell attached.

### 4.4 Battery connector

JP1 is a 2-pin, 1.25 mm pitch connector for a single LiPo cell. Heltec supplies
a mating lead. Pin 1 is positive and pin 2 is ground on the schematic, but there
is no reverse-polarity protection and small LiPo leads are not wired
consistently. **Check polarity with a meter before connecting a cell.**

There is no undervoltage cutoff on the board. Use a protected cell.

### 4.5 Battery measurement (GPIO19, GPIO20)

```text
VBAT ── R21 10 kΩ ── Q3 (AO3401) ──┬── GPIO20 (ADC2_CH9)
                     gate          └── R26 10 kΩ ── GND
                      └── 1 kΩ ── GPIO19, 10 kΩ pull-up to 3.3 V
```

To read the cell: drive GPIO19 **low**, let it settle, sample GPIO20 with 12 dB
attenuation and calibration, multiply by **2**, and return GPIO19 high. A full
cell puts 2.1 V on the pin. The divider draws 210 µA from a full cell while
enabled.

There are four traps:

**1. These are the USB pins.** After reset, GPIO20 belongs to the
USB-Serial-JTAG block, which enables a strong pull-up on D+. That swamps a
10 kΩ divider. Something must release the pads (clear
`USB_SERIAL_JTAG_USB_PAD_ENABLE`) first. ESP-IDF and `esp-hal` both do so when
GPIO19 or GPIO20 is configured as an ordinary pin; code that programs the ADC
registers directly must do it itself. Any build option that starts USB CDC will
fight over the same pins.

**2. It is on ADC2, which Wi-Fi also uses.** ESP-IDF arbitrates in
`adc_oneshot_read()`, so a read can fail with a timeout while Wi-Fi is active.
Treat that as "no new sample" and keep the previous value.

**3. The multiplier is 2, but Arduino can make it look like 8.**

| Source | Conversion |
|---|---|
| Schematic | 10 kΩ / 10 kΩ, so 2.0 |
| Meshtastic | Calibrated ADC2, 12 dB, `ADC_MULTIPLIER 2` |
| MeshCore | Uncalibrated 10-bit reads, `8.4 × 3.3 V × raw / 1024` (explained below) |
| A MeshCore contributor, on V1.2 | "Voltage divider has two 100k resistors" (issue #1262) |

On a V1.2 board on USB power with a cell attached, a calibrated ADC2 read at 12 dB
gave 2071 mV on GPIO20 **(measured)**. Doubled, that is 4142 mV, a plausible
voltage for a cell on a 4.2 V charger. The cell was not measured independently, so
this is consistent with a 2:1 divider rather than proof of one. It says nothing
about the resistor values: 100 kΩ parts on V1.2 remain possible. The reading was
stable from the first conversion after GPIO19 went low, so no long settling delay
is needed.

MeshCore's 8.4 compensates for a bug in arduino-esp32 2.0.17, the version it
builds this board with. For an ADC2 pin, `analogRead()` applies the resolution
scaling twice, so a 10-bit read comes out four times too low: 2 × 4 = 8, and the
last few percent is probably uncalibrated scaling. ADC1 pins are not affected. On
that core, leave the resolution at its native 12 bits, for
`analogReadMilliVolts()` too, and multiply by 2.

**4. "Off" depends on a marginal gate voltage.** GPIO19 can only pull Q3's gate
to 3.3 V. With a full cell its source sits near 4.2 V, leaving about 0.9 V of
gate drive on a part whose threshold is specified as 0.5 to 1.3 V, so some
boards could leak through the divider **(analysis)**. On one V1.2 board with
GPIO19 high, GPIO20 read 7 mV **(measured)**, which is zero within the ADC's ±50
mV error. That rules out gross leakage, but not a few microamps.

### 4.6 Current consumption

Heltec's figures, at 3.7 V:

| Mode | Current |
|---|---:|
| LoRa transmit, 14 / 17 / 22 dBm | 165 / 180 / 215 mA |
| Wi-Fi scan / AP | 115 / 150 mA |
| Bluetooth | 115 mA |
| "Sleep" | 20 µA |
| "Deep sleep" | 5 µA |

Heltec contradicts itself on the last two: the product page and the same
datasheet's feature list both say 20 µA **in deep sleep**. The
`heltec-eink-modules` author quotes 18 µA, on the battery connector only. Plan
for about 20 µA (§10).

## 5. E-paper display

### 5.1 Common properties

| | |
|---|---|
| Resolution | 122 × 250 native portrait, 250 × 122 landscape |
| Active area | 23.7 × 48.55 mm, 130 dpi |
| Colors | Black and white |
| Interface | 4-wire SPI (BS1 tied low), mode 0, MSB first |
| Operating temperature | 0–50 °C. Full quality is guaranteed only to 30 °C (V1.1) or 35 °C (V1.1.1, V1.2) |
| Frame buffer | 16 bytes × 250 rows = 4000 bytes |

122 is not a multiple of eight, so each row is 16 bytes with 6 unused bits.
Whether those bits, or a whole unused byte, fall at the start or end of a row
depends on the panel and the scan direction chosen.

With the settings in §5.5 and §5.6, a RAM bit of **1 is white and 0 is black**,
most significant bit first, on every panel.

The panel's high voltages come from a boost converter on the main board (10 µH
inductor, N-FET, three Schottky diodes) that the panel controller runs. It draws
from `Vext`, so an update is a load on the 3.3 V rail.

### 5.2 Signals

| Signal | GPIO | Notes |
|---|---:|---|
| Clock | 3 | |
| Data | 2 | Bidirectional at the panel; no separate MISO |
| CS | 4 | |
| D/C | 5 | Low = command, high = data |
| Reset | 6 | 10 kΩ to `Vext`, 1 µF to ground |
| BUSY | 7 | Driven by the panel |

**The bus is separate from the radio's.** Use a second SPI host. There are
reports of the radio failing once display code is added (`heltec-eink-modules`
issue #15, `Heltec_ESP32` issue #149), but no confirmed cause. In #15 the
library's author suspected display updates run from the receive interrupt, and
also saw Heltec's own LoRa example freeze while RadioLib worked.

**Reset is slow to rise.** The RC time constant is 10 ms. If firmware releases
reset to the pull-up rather than driving it high, allow a few time constants. The
same RC holds the panel in reset briefly after `Vext` comes up.

Bus speed: Heltec and Meshtastic run 6 MHz on the V1.1 panel; Heltec uses 6 MHz
and Meshtastic 4 MHz on the newer one. The JD79656 datasheet allows writes up to
10 MHz, and the V1.0 panel's gives 20 MHz writes but only 2.5 MHz reads. The
`E0213A367` datasheet has no timing table.

### 5.3 Panel differences

| | V1.0 `DEPG0213BNS800` | V1.1 `LCMEN2R13EFC1` | V1.1.1 / V1.2 `E0213A367` |
|---|---|---|---|
| Controller | SSD1680 | JD79656 | SSD1682 |
| Command set | Solomon SSD16xx | UC8151-like | Solomon SSD16xx |
| **BUSY while busy** | **High** | **Low** | **High** |
| RAM X offset | 1 byte, or `21 00 80` (§5.6) | None | None |
| RAM Y addresses | 2 bytes | — | **1 byte** |
| Full refresh waveform | OTP | OTP | OTP |
| Fast refresh waveform | Loaded by the host | Loaded by the host | OTP |
| Full / fast refresh time | > 3.5 s / > 0.5 s | > 3.65 s / > 0.72 s | > 1.5 s / > 0.5 s |
| Panel deep sleep, max | 5 µA | 0.3 or 3 µA (its datasheet gives both) | 3 µA |
| Energy per update, max | — | 20 mAs | 80 mAs |

The times are the points at which Meshtastic's drivers begin polling BUSY, so
they are lower bounds. Real durations grow in the cold.

**Get the BUSY polarity right.** The wrong polarity does not fail cleanly: the
driver either hangs at the first wait or never waits and corrupts the update.
Always put a timeout on the wait.

### 5.4 Detecting the panel

Two methods are in use. Both need `Vext` on and settled.

**BUSY level in reset** (Meshtastic, MeshCore). Drive reset low, wait 10 ms, and
read BUSY as an input. A controller held in reset reports busy, so the level
shows its polarity:

- **Low:** JD79656, so V1.1
- **High:** Solomon controller, so V1.1.1 or V1.2

**Status register** (Heltec's `E-ink_Firmware_Query`). Reset the panel, send
command `0x2F`, drive D/C high, turn the data pin around to an input with a
pull-up, and clock in one byte. If the low two bits are `01`, it is an
`E0213A367`; otherwise Heltec assumes `LCMEN2R13EFC1`.

**Neither identifies V1.0 (analysis).** The SSD1680 is also busy-high, and its
datasheet gives the same `01` chip ID, so a V1.0 board looks like a V1.2. The two
need different RAM offsets. Meshtastic ships V1.0 as a separate build. If V1.0
matters, make it a configuration choice.

### 5.5 Driving the `E0213A367` (V1.1.1, V1.2)

The SSD1682 is close to the well-documented SSD1680, with **single-byte** row
addresses in `0x45` and `0x4F`. Sending two bytes there, as SSD1680 code does,
breaks addressing.

| Step | Command | Data |
|---|---|---|
| Hardware reset | — | Low 10 ms, high, wait for BUSY low |
| Software reset | `12` | Wait for BUSY low |
| Data entry mode | `11` | `03` (X then Y, both increasing) |
| RAM X range | `44` | `00 0F` |
| RAM Y range | `45` | `00 F9` |
| RAM X, Y counters | `4E`, `4F` | `00`; `00` |
| Driver output control | `01` | `F9 00` (250 gates) |
| Display option | `37` | `40 80 03 0E` |
| Border | `3C` | `01` full; `80` or `81` fast |
| New image | `24` | 4000 bytes |
| Old image | `26` | 4000 bytes, before a full refresh |
| Update sequence | `22` | `F7` full; `FF` fast |
| Start | `20` | Wait for BUSY low |
| Deep sleep | `10` | `01` (keeps RAM). **Do not wait on BUSY** |

- After `10`, BUSY stays high until a hardware reset, so a driver that waits for
  BUSY low before its next command hangs. Wake the panel with a reset and repeat
  the setup. This is the SSD1680 datasheet's description; Meshtastic uses the same
  command here.
- `37` comes from Heltec and is not in the panel datasheet. It appears to say
  which OTP waveforms are differential. `heltec-eink-modules` sends `00` as its
  first byte, and Meshtastic's driver notes no noticeable effect from doing so.
- Heltec's driver also sends `18 80`, which selects the internal temperature
  sensor on the related SSD1680.
- A fast refresh compares new RAM (`24`) with old RAM (`26`). After each one,
  copy the image just shown into `26`, or the next will be drawn against the
  wrong baseline.

### 5.6 Driving the `LCMEN2R13EFC1` (V1.1)

The JD79656 is a different family. Stock SSD16xx drivers do nothing useful on it.

| Step | Command | Data |
|---|---|---|
| Hardware reset | — | Low 10 ms, release, wait for BUSY **high** |
| Panel setting | `00` | `DF` full (OTP waveform); `FF` fast (waveform from registers) |
| VCOM and data interval | `50` | `B7` full; `D7` fast |
| Fast waveforms | `20`–`24` | 56 bytes each: VCOM, WW, BW, WB, BB |
| New image | `13` | 4000 bytes |
| Old image | `10` | 4000 bytes, before a full refresh |
| Panel power on | `04` | Wait for BUSY high |
| Refresh | `12` | Wait for BUSY high |
| Panel power off | `02` | Wait for BUSY high |

- The OTP holds only the full-refresh waveform. Working fast-refresh tables are
  in Meshtastic's `LCMEN2R13EFC1.cpp` and in `heltec-eink-modules`; check the
  license before copying either.
- Command `12` means "refresh" here and "software reset" on the Solomon parts.
- As above, copy the shown image to `10` after a fast refresh.
- Deep sleep is `07` with check byte `A5`. Only a hardware reset wakes it.

For the V1.0 panel, use GxEPD2's `GxEPD2_213_BN` as it is. It selects sources
S8–S167 with `21 00 80`, so it needs no RAM offset. A driver that leaves `21` at
its default must instead start RAM X at 1 (`44 01 10`, `4E 01`). Doing both shifts
the image by 8 pixels.

### 5.7 Refresh practice

- Follow several fast refreshes with a full one to clear ghosting. Meshtastic's
  InkHUD allows 10 fast updates per full on the V1.1 panel and 15 on the newer
  one. Its standard build, which covers both, allows 10 and marks the display as
  prone to ghosting.
- The V1.1 and `E0213A367` datasheets both suggest updating once a day.
- Keep refreshes out of interrupt handlers. A blocking refresh takes seconds,
  which is also long enough to miss received packets if one task runs both the
  display and the radio.
- The image survives power loss, so nothing on the screen proves the firmware is
  running.
- Remove power with a clean sequence: finish the update, put the controller to
  sleep or power it off, set the pins as in §4.2, and only then drop `Vext`.
  Dropping `Vext` loses the controller's RAM, so the next refresh must be full,
  or both RAM banks must be rewritten first.

## 6. LoRa radio

### 6.1 Interface

| SX1262 | GPIO |
|---|---:|
| NSS | 8 |
| SCK | 9 |
| MOSI | 10 |
| MISO | 11 |
| NRESET | 12 |
| BUSY | 13 |
| DIO1 | 14 |

This is the pinout Heltec uses across its ESP32-S3 boards, so radio code for the
WiFi LoRa 32 V3 works unchanged.

### 6.2 Board-specific configuration

- **DIO2 drives the antenna switch.** Enable `SetDio2AsRfSwitchCtrl`. A
  transistor inverts it for the switch's second control line, so no GPIO is
  involved. Without this the radio initializes and appears to work, but with very
  poor range.
- **DIO3 powers the TCXO.** The schematic does not state the voltage; Meshtastic
  and MeshCore both use 1.8 V. Configure it before calibration. A driver that
  assumes a plain crystal will fail to start.
- **The DC-DC inductor is fitted**, so use the DC-DC regulator mode.
- MeshCore requests 22 dBm with a 140 mA current limit and boosted receive gain.
- NRESET has an external pull-up. MeshCore declares it unconnected, which works
  but forgoes the hardware reset; the schematic and every other source put it on
  GPIO12 (MeshCore PR #2059 proposes the fix).

### 6.3 Sleep

The radio is always powered, so send `SetSleep` before sleeping the MCU. NSS has
no external pull-up on the schematic and a falling edge on NSS wakes the SX1262,
so hold GPIO8 high through deep sleep with `gpio_hold_en`.

**Release the hold on wake** with `gpio_hold_dis` before initializing the radio,
but first configure GPIO8 as an output driven high. Releasing it before that
lets NSS float, and a falling edge wakes the radio. Forgetting this gives "chip
not found" after every deep sleep, though the first boot works
(`heltec-eink-modules` issue #21).

GPIO14 is an RTC GPIO, so DIO1 can wake the MCU from deep sleep if the radio is
left receiving. The radio's own receive current then dominates the budget.

### 6.4 Antennas

The LoRa antenna attaches to the U.FL/IPEX connector. Never transmit without one.
The 2.4 GHz antenna is on the board, at the display-connector end; keep metal and
the battery away from it.

## 7. Buttons and LEDs

| Part | Connection | Notes |
|---|---|---|
| PRG | GPIO0 to ground | 10 kΩ pull-up; RTC GPIO, so it can wake deep sleep |
| RST | `CHIP_PU` to ground | 10 kΩ and 2.2 µF, about 20 ms rise |
| User LED | GPIO18, active high, 330 Ω | Orange |
| Charge LED | TP4054 `CHRG` | Orange; no firmware control |

- PRG is the only input the firmware can read. There is no hardware debounce.
- The two LEDs sit side by side beside the battery connector and are the same
  color, so a lit orange LED on USB power is usually the charger.
- Both buttons and both LEDs are on the back of the board, away from the screen.

## 8. USB and serial

### 8.1 CP2102

USB-C carries USB 2.0 data to a CP2102 (`10C4:EA60`), which connects to UART0:
GPIO43 is the ESP32's transmit, through 499 Ω, and GPIO44 its receive. Both CC
pins have their own 5.1 kΩ pull-down, so USB-C to USB-C cables work.

DTR and RTS drive GPIO0 and `CHIP_PU` through the usual cross-coupled pair, so
`esptool` enters download mode by itself. Manual entry: hold PRG, tap RST,
release PRG. Terminal programs that assert DTR or RTS on opening can reset the
board.

On one V1.2 board, full flash reads failed with corrupted packets at 921600 and
460800 baud, and a write at 115200 worked **(measured)**. Reads at 115200 and
faster writes were not tried, so this does not isolate the cause. Meshtastic
uploads to this board at 115200 in one build and 921600 in another. If transfers
fail, try 115200.

### 8.2 No native USB

GPIO19 and GPIO20 are the battery circuit and do not reach the connector. So:

- No USB CDC console, USB JTAG, USB HID, or USB mass storage.
- Consoles must use UART0. In Arduino, leave `ARDUINO_USB_CDC_ON_BOOT` at 0.
  Setting it to 1 sends `Serial` to a port that does not exist and cost MeshCore
  a release with no console (issue #1276).
- Firmware cannot detect a USB host.

Heltec's FAQ page for this board carries a paragraph about the Wireless Tracker's
internal USB. It does not apply here.

## 9. Clocks

- 40 MHz crystal for the ESP32-S3
- 32.768 kHz crystal on GPIO15/16, available as the RTC slow clock
- TCXO for the SX1262

If firmware selects the 32 kHz crystal, give it a fallback to the internal
oscillator in case it fails to start. V1.2's "improved crystal oscillator
stability" may refer to it. There is no battery-backed RTC: time survives deep
sleep but not a dead or disconnected cell.

## 10. Deep sleep

To approach Heltec's 20 µA, following `heltec-eink-modules`:

1. Finish any display update and put the panel to sleep (§5.7).
2. Send the SX1262 `SetSleep` (warm start if you want it to keep its
   configuration).
3. Drive GPIO45 high to turn off `Vext`, and disable its internal pull-down so
   that the board's pull-up holds it once the pin is released.
4. Drive GPIO19 high, or release it, to turn off the battery divider.
5. Turn off the user LED.
6. Make the radio's other pins (9–13) high-impedance.
7. Drive GPIO8 high and `gpio_hold_en` it.
8. Set the wake sources: timer, GPIO0 (PRG), GPIO14 (DIO1).

GPIO0–21 are RTC GPIOs and can wake the chip or hold a level in deep sleep.
GPIO45 is not, so it relies on the board's pull-up (§4.2).

Measure on the battery connector. On USB, the CP2102 and the charger add their
own current, and the charge LED may be lit.

## 11. Suggested startup sequence

1. Drive GPIO45 high (`Vext` off) and GPIO19 high (divider off). Release the USB
   pads if your framework does not.
2. Configure GPIO8 as an output, high, and then release any pad hold on it.
3. Start the console on UART0.
4. Reset the SX1262 with GPIO12, wait for BUSY low, then set the TCXO voltage,
   calibrate, and enable DIO2 switch control.
5. Drive GPIO45 low and wait 50–100 ms.
6. Detect the panel (§5.4), then initialize its driver on a second SPI host.
7. Sample the battery, preferably before starting Wi-Fi.

## 12. Bring-up checklist

- [ ] Record the revision, panel label, and HF or LF marking
- [ ] `esptool.py flash_id` reports an ESP32-S3 with 8 MB of embedded flash
- [ ] Console output on UART0 at 115200
- [ ] LED on GPIO18 and button on GPIO0
- [ ] 3.3 V appears on `Vext` when GPIO45 goes low
- [ ] Panel detection agrees with the label
- [ ] Full refresh, then fast refresh, with correct orientation and no shifted
      columns
- [ ] SX1262 answers, and BUSY and DIO1 toggle
- [ ] Transmit and receive with an antenna fitted, at the expected signal strength
- [ ] Battery reading against a meter, with and without Wi-Fi running
- [ ] Radio still initializes after a deep-sleep wake
- [ ] Deep-sleep current from the battery connector

## 13. Vendor software notes

- Heltec's own LoRa library wants a **per-chip license code** and prints "Please
  provide a correct license" without one. Nothing in the hardware requires it.
  RadioLib and other independent drivers need no license.
- The Arduino core includes this board as `heltec_wireless_paper`. Its variant
  file has errors (§14).
- Heltec's `Wireless_Paper_E0213A367_FactoryTest` detects both current panels and
  is the best vendor example, provided the license step is dealt with.

## 14. Known discrepancies

| Claim | Source | Reality |
|---|---|---|
| `LED_BUILTIN = 35` | Arduino variant | LED is GPIO18. The same file defines `LED = 18` |
| `SDA = 21`, `SCL = 22`, `*_OLED` pins, 128×64 display | Arduino variant | Leftovers from another board. ESP32-S3 has no GPIO22 |
| GPIO45 also powers the radio | `heltec-eink-modules` docs | Display only (§4.2) |
| Radio reset not connected | MeshCore | GPIO12 (§6.2) |
| Battery multiplier 8.4 | MeshCore | 2; the rest compensates for an Arduino core bug (§4.5) |
| Battery on GPIO1, gated by GPIO45 | User code (`heltec-eink-modules` issue #27) | GPIO20, gated by GPIO19. GPIO1 is the WiFi LoRa 32 V3's pin |
| Internal USB, in a paragraph about the Wireless Tracker | Heltec FAQ for this board | CP2102 (§8.2) |
| Deep sleep is 5 µA | Datasheet table 2.2 | Datasheet features and product page say 20 µA |
| Panel pins 4, 5 are VGL, VGH | Schematic connector symbol | The panels use 21 and 23 for VGH and VGL, which the board also wires |
| Operating range | Datasheet lists −25 to 70 °C as a feature | 0–50 °C, limited by the panel |

## 15. Open questions for hardware

### 15.1 Checks for a V1.2 board

No V1.2 schematic is public, so these compare a V1.2 board with the published
one. Component designators are from that schematic and may not match a V1.2 PCB.

Done: the flash-voltage eFuses (§3.2). An ADC reading is consistent with a 2:1
divider (§4.5) but needs the first check below to confirm it.

1. **Battery reading against a meter.** Measure the cell and GPIO20 together,
   with the divider on, and again with it off to look for leakage. USB can stay
   connected, since the divider senses the cell directly.
2. **Divider resistors.** With USB and the cell disconnected, measure GPIO20 to
   ground: 10 kΩ on the published schematic, 100 kΩ by the MeshCore report. Swap
   the probes and take the higher reading.
3. **Rails.** Measure the panel's supply (`Vext`) with GPIO45 high, low, and as
   an input. Expect 0 V, 3.3 V, and 0 V. A small voltage with the pin as an
   input may be the pull-down effect in §4.2. With `Vext` off, confirm that the
   SX1262 still answers, which shows that the radio is not on that rail.
4. **Panel detection.** Hold GPIO6 low for 10 ms with `Vext` on and read GPIO7.
   Expect high (§5.4).
5. **Charger.** With a partly discharged cell of at least 1000 mAh, measure charge
   current in series with the cell. Expect about 500 mA. Note the marking on the
   charger IC: Heltec changed the charger on the WiFi LoRa 32 V3.2.
6. **Deep-sleep current.** Follow §10, supply the battery connector, and measure
   at 4.2 V and 3.7 V. Expect about 20 µA at both.

### 15.2 Other unknowns

1. Actual full and fast refresh times per panel, and current during a refresh.
2. Whether the TCXO starts reliably at 1.8 V across temperature.
3. Behavior of the fuse with a flat cell charging during transmit (§4.3).
4. Whether any V1.0 board can be told from a V1.2 in software (§5.4).

## 16. Sources

Heltec:

- Schematic (`Wireless_Paper_V0.4`):
  https://resource.heltec.cn/download/Wireless_Paper/Wireless_Paper_V0.4_Schematic_Diagram.pdf
- Datasheet (Rev. 1.0, May 2023):
  https://resource.heltec.cn/download/Wireless_Paper/Wireless-Paper.pdf
- File index, including panel datasheets:
  https://resource.heltec.cn/download/Wireless_Paper/
- Product page: https://heltec.org/project/wireless-paper/
- Wiki: https://wiki.heltec.org/docs/devices/open-source-hardware/esp32-series/lora-32/wireless-paper/
- Hardware update log:
  https://wiki.heltec.org/docs/devices/open-source-hardware/esp32-series/lora-32/wireless-paper/hardware-update-log
- FAQ: https://wiki.heltec.org/docs/devices/open-source-hardware/esp32-series/lora-32/wireless-paper/Frequently%20Asked%20Questions
- Arduino library: https://github.com/HelTecAutomation/Heltec_ESP32
  (`examples/Factory_Test/Wireless_Paper_*`,
  `examples/Wireless_paper/E-ink_Firmware_Query`, `src/HT_E0213A367.h`)

Panel datasheets:

- `E0213A367` (V1.1.1, V1.2):
  https://resource.heltec.cn/download/Wireless_Paper/E-Ink%20Datasheet/V1.2-E0213A367-BW.pdf
- `LCMEN2R13EFC1` (V1.1), including the JD79656 command set:
  https://resource.heltec.cn/download/Wireless_Paper/E-Ink%20Datasheet/LCMEN2R13EFC1.pdf
- `DEPG0213BNS800` (V1.0), including the SSD1680 command set:
  https://github.com/todd-herbert/heltec-eink-modules/blob/main/docs/Datasheets/DEPG0213BNS800.pdf

Components:

- ESP32-S3 datasheet: https://documentation.espressif.com/esp32-s3_datasheet_en.pdf
- ESP32-S3 hardware design guidelines:
  https://docs.espressif.com/projects/esp-hardware-design-guidelines/en/latest/esp32s3/schematic-checklist.html
- SX1262: https://www.semtech.com/products/wireless-rf/lora-connect/sx1262
- AO3401: https://www.aosmd.com/res/data_sheets/AO3401.pdf

Firmware:

- Meshtastic: https://github.com/meshtastic/firmware
  (`variants/esp32s3/heltec_wireless_paper`,
  `variants/esp32s3/heltec_wireless_paper_v1`,
  `src/graphics/niche/Drivers/EInk`)
- MeshCore: https://github.com/meshcore-dev/MeshCore
  (`variants/heltec_wireless_paper`, `variants/heltec_v3/HeltecV3Board.h`,
  `src/helpers/ui/E213Display.cpp`)
  - Battery: https://github.com/meshcore-dev/MeshCore/issues/1262,
    https://github.com/meshcore-dev/MeshCore/pull/2164
  - Console: https://github.com/meshcore-dev/MeshCore/issues/1276
  - Radio reset: https://github.com/meshcore-dev/MeshCore/pull/2059
- `heltec-eink-modules`: https://github.com/todd-herbert/heltec-eink-modules
  - V1.1.1 panel, with photographs of the PCB and flex label:
    https://github.com/todd-herbert/heltec-eink-modules/issues/22
  - Radio after deep sleep:
    https://github.com/todd-herbert/heltec-eink-modules/issues/21
- ESPHome component for the V1.1 panel:
  https://github.com/RonnyHempel1981/esphome-heltec-wireless-paper
- ADC2 scaling bug (`__analogReadRaw`, `__analogRead`):
  https://github.com/espressif/arduino-esp32/blob/2.0.17/cores/esp32/esp32-hal-adc.c
- Arduino variant:
  https://github.com/espressif/arduino-esp32/blob/master/variants/heltec_wireless_paper/pins_arduino.h

## 17. Machine-readable summary

```yaml
board:
  manufacturer: Heltec Automation
  model: Wireless Paper
  revisions: [V1.0, V1.1, V1.1.1, V1.2]
  published_schematic: Wireless_Paper_V0.4
  dimensions_mm: [72, 30]
  expansion_headers: false

mcu:
  part: ESP32-S3FN8
  flash_bytes: 8388608
  psram: false
  native_usb_available: false

radio:
  part: SX1262
  spi: { nss: 8, sck: 9, mosi: 10, miso: 11 }
  reset: 12
  busy: 13
  dio1: 14
  dio2_function: rf_switch_control
  dio3_function: tcxo_control
  tcxo_voltage: 1.8
  powered_by: 3V3_always_on

display:
  type: epaper_bw
  width: 250
  height: 122
  spi: { cs: 4, sck: 3, mosi: 2 }
  dc: 5
  reset: 6
  busy: 7
  powered_by: Vext
  panels:
    - { revisions: [V1.0], part: DEPG0213BNS800, controller: SSD1680, busy_level: high }
    - { revisions: [V1.1], part: LCMEN2R13EFC1, controller: JD79656, busy_level: low }
    - { revisions: [V1.1.1, V1.2], part: E0213A367, controller: SSD1682, busy_level: high }

user_io:
  button: { gpio: 0, active_level: low }
  led: { gpio: 18, active_level: high }

vext:
  enable_gpio: 45
  active_level: low
  powers: [display]

battery_measurement:
  adc_gpio: 20
  adc_unit: ADC2
  adc_channel: 9
  control_gpio: 19
  control_active_level: low
  multiplier: 2.0
  verified_on_v1_2: consistent_no_meter

charger:
  part: TP4054
  current_ma: 500
  status_gpio: null

serial:
  uart: 0
  tx_gpio: 43
  rx_gpio: 44
  bridge: CP2102
  auto_bootloader_control: true

rtc_crystal:
  frequency_hz: 32768
  gpio: [15, 16]

strapping_gpio: [0, 3, 45, 46]
unconnected_gpio: [1, 17, 21, 26, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 46, 47, 48]
```
