# Heltec WiFi LoRa 32 V4 Hardware Reference

This document describes the **Heltec WiFi LoRa 32 V4** ("Heltec V4"), an ESP32-S3
and SX1262 development board with an external LoRa power amplifier and receive
amplifier, for anyone writing firmware for it. It combines:

- Heltec's schematics for V4.1 (alpha), V4.2, V4.3, the no-amplifier "V4.0 LF",
  and the V4-R8, plus its datasheets, pin maps, update log, and power
  measurements
- Datasheets for the GC1109 front end, the CN3165 charger, the regulators, and
  the ESP32-S3 (v2.2)
- Meshtastic's, MeshCore's, and Heltec's own board support, and an open Zephyr
  board port
- Issue reports and measurements published by users

Where sources disagree, the disagreement is stated and the schematic wins on
wiring questions. Statements marked **(analysis)** are worked out from the
schematics and component datasheets rather than reported by anyone.
**Nothing here was measured by this document's authors.** Measurements are
attributed to whoever made them.

> **Read this first**
>
> - **Two different radio front ends have shipped under the name "V4"**, with
>   different control pins. Firmware must tell them apart (§5.3).
> - **The SX1262's power setting is not the antenna power.** The amplifier adds
>   11 to 13 dB at low and middle settings and about 7 dB at the top. Once the
>   amplifier is enabled, a V3's setting of 22 transmits 28 to 29 dBm (§5.5).
>   Never transmit without an antenna.
> - **`Vext` is active low.** Heltec's current datasheet says the opposite (§4.5).
> - **GPIO26 is on a header but belongs to the PSRAM** (§3.2).
> - The **V4-R8** is a different board that needs different firmware (§14).

---

## 1. Summary

- ESP32-S3R2: dual-core Xtensa LX7 at up to 240 MHz, 2 MiB in-package quad PSRAM
- 16 MiB external quad SPI flash (W25Q128)
- SX1262 with a TCXO on DIO3
- External front-end module (FEM) with a power amplifier and a low-noise
  amplifier: **GC1109 on V4.2, KCT8103L on V4.3**. Rated 28 ± 1 dBm
- 0.96" 128×64 OLED (SSD1315) on a detachable board-to-board connector
- **Native USB** on USB-C. There is no USB-to-UART bridge
- CN3165 charger set for 540 mA, with battery and solar connectors
- Three 3.3 V regulators: always-on, `Vext` (switched), and `Vfem` (switched,
  **on by default**)
- 8-pin GNSS connector with its own power switch. No receiver is fitted
- Two buttons (PRG on GPIO0, RST), one user LED, one charge LED
- Two 18-pin headers and two 2-pin headers, mostly compatible with the V3 (§11)
- No 32.768 kHz crystal, no power switch, no battery undervoltage cutoff
- 51.7 × 25.4 × 10.7 mm, or 15.6 mm high with header pins (§11)

| Function | GPIO | Notes |
|---|---:|---|
| PRG button | 0 | Active low, external 10 kΩ pull-up; boot strap |
| Battery sense | 1 | ADC1 channel 0; multiply by 4.9 |
| FEM enable (`CSD`) | 2 | Active high. **Pulled down on V4.2, up on V4.3** |
| Free | 3, 4, 6 | GPIO3 is a boot strap |
| FEM `CTX` | 5 | **V4.3 only**; free on V4.2 |
| FEM supply enable | 7 | Active high; weak external pull-up, so on by default |
| SX1262 NSS | 8 | External 10 kΩ pull-up |
| SX1262 SCK | 9 | |
| SX1262 MOSI | 10 | |
| SX1262 MISO | 11 | |
| SX1262 NRESET | 12 | Active low, external 10 kΩ pull-up |
| SX1262 BUSY | 13 | |
| SX1262 DIO1 | 14 | IRQ |
| Free | 15, 16 | On header P4 and the display connector |
| OLED SDA / SCL | 17 / 18 | Address `0x3C`; no pull-ups on the main board (§6) |
| USB D− / D+ | 19 / 20 | |
| OLED reset | 21 | Active low |
| PSRAM chip select | 26 | **Do not use**, though it is on a header |
| Free | 33, 47, 48 | Also on the display connector |
| GNSS power enable | 34 | Active low; external 10 kΩ pull-up |
| User LED | 35 | Active high, white |
| `Vext` enable | 36 | Active low; external 100 kΩ pull-up |
| Battery divider enable | 37 | Active high |
| GNSS module RXD | 38 | MCU transmits |
| GNSS module TXD | 39 | MCU receives |
| GNSS wake | 40 | |
| GNSS PPS | 41 | |
| GNSS reset | 42 | Active low |
| UART0 TX / RX | 43 / 44 | On a header; not connected to USB |
| Unused | 45 | Boot strap. **Must not be high at reset** (§3.3) |
| FEM `CPS` | 46 | **V4.2 only**; free on V4.3. 10 kΩ pull-down on both; boot strap |

This table is for V4.2 and V4.3. The schematics, Meshtastic, MeshCore, and
Heltec's library all agree on it. Exceptions are in §16.

## 2. Revisions and variants

### 2.1 Revisions

| Marking | FEM | Dates | Notes |
|---|---|---|---|
| V4.1 | GC1109 | Datasheet table: 2025-08-11 | "Internal beta version". Schematic is public |
| **V4.2** | GC1109 | Datasheet table: 2025-09-11 | First public release |
| **V4.3**, "V4.3.1" | KCT8103L | Update log: 2026-02-25 | Heltec uses both names; no difference between them is documented |
| "V4.0 LF" (`HTIT-WBR2N`) | None | Schematic: 2026-11-21 | Newest drawing, despite its number |

- Heltec's update log calls the first public release "V4.0" and dates its sale to
  2025-09-24. The datasheet calls the release of that month V4.2.0, and Heltec
  has published no schematic for an amplified "V4.0". Boards sold as V4 or V4.0 in 2025 are
  most likely V4.2 **(analysis)**.
- **Read the back of the board.** It is printed `HTIT-WB32LAF V4.2` or
  `HTIT-WB32LAF V4.3`.

### 2.2 What changed from V4.2 to V4.3

| Item | V4.2 | V4.3 |
|---|---|---|
| FEM | GC1109 | KCT8103L |
| Receive amplifier | Always in the path | Can be bypassed by firmware |
| GPIO2 (`CSD`) resistor | 10 kΩ to ground | 10 kΩ to `Vfem` |
| GPIO5 | Free | FEM `CTX`, 10 kΩ pull-down |
| GPIO46 | FEM `CPS` | Free, still pulled down by 10 kΩ |
| SX1262 DIO2 drives | FEM `CTX` | FEM `CPS` |
| Attenuator before the FEM | 17 dB (labeled) | 21 dB (59/280/59 Ω) |
| Main and `Vext` regulators | CE6260B33M, 500 mA | CE6232B33M, 300 mA |
| Battery-sense switch | 1 kΩ and 10 kΩ drive | 10 MΩ drive, 10 MΩ pull-down on GPIO37 |
| Reverse-polarity FET | AO3400A | Si2302CDS |
| Band filter footprints (U10, U11) | None | Present (§2.4) |

V4.1 alpha matches V4.2 except for a 15 dB attenuator, a 792 mA charger setting,
a 100 kΩ pull-up on GPIO7, different 2.4 GHz antenna matching parts, and **no
resistor on GPIO2**.

### 2.3 Variants

| Model | Range | Output |
|---|---|---|
| `HTIT-WB32LAF` | 863–928 MHz | 28 ± 1 dBm |
| `HTIT-WB32LAF-N` | 433, 470–510, or 863–928 MHz | 21 ± 1 dBm |

- The `-N` models have no FEM. The only no-FEM schematic is `HTIT-WBR2N` ("V4.0
  LF"), which uses a UPG2179 antenna switch driven by DIO2. GPIO2, 5, and 7 go
  only to the headers there.
- The two resistor positions marked `868` and `915` are both empty on the
  amplified boards. Heltec's FAQ says one build covers both bands. They connect
  to nothing, so firmware cannot read them.
- The GC1109 is specified for 860–930 MHz. An amplified board is not a 433 or
  470 MHz radio, though the SX1262 will tune there.

### 2.4 Boards with a SAW filter

V4.3 has footprints for two band filters: U10 ahead of the receive amplifier and
U11 after it. Both are empty on the V4.3 schematic. In November 2026 Heltec
wrote that V4.3 boards are sold with or without a filter, and also that the
latest boards all have one at U10.

- It uses different filters for 868 and 915 MHz, so a board with one is probably
  a **single-band receiver (analysis)**. Firmware cannot detect the filter.
- To fit one yourself at U10, remove R32 and fit 0 Ω at R37 and R38. For U11,
  remove R30 and fit R35 and R36. Heltec's FAQ and the schematic agree on this.
  The update log's instructions are wrong: they put the 0 Ω part back where it
  was and leave out the other two, so the filter stays disconnected.

## 3. MCU and memory

### 3.1 ESP32-S3R2

The S3R2 has 2 MiB of **quad** PSRAM in the package and no flash. The 16 MiB
flash is external, on GPIO27–32. Meshtastic and MeshCore both use QIO flash and
quad PSRAM (`qio_qspi`) at 80 MHz with a `default_16MB` partition table.

- Heltec's Arduino core defaults to a **4 MB** flash layout with PSRAM
  **disabled**. Change both in the board menu.
- GPIO33–37 are ordinary pins here. Only *octal* PSRAM uses them.
- Espressif lists the S3R2 as end-of-life, replaced by the S3RH2. Whether current
  boards use the new part is unknown.

### 3.2 GPIO26 belongs to the PSRAM

GPIO26 is `SPICS1`, the chip select of the in-package PSRAM. It is on header J2,
pin 15, and Heltec's datasheet and pin map list it as an ordinary I/O without a
warning. It was free on the V3.

Using it while PSRAM is enabled corrupts the PSRAM. A Meshtastic contributor who
used it as an SPI input on a V4 reported exactly that (PR #11218). With PSRAM
disabled, driving the pin low still selects the PSRAM on the bus it shares with
the flash **(analysis)**. Leave it unconnected.

### 3.3 Boot straps

| Pin | On this board | Consequence |
|---|---|---|
| GPIO0 | PRG button, 10 kΩ pull-up | Hold during reset for download mode |
| GPIO3 | Header only, floating | Selects the JTAG source, but only if the `STRAP_JTAG_SEL` eFuse is burned |
| GPIO45 | Header and display connector, **no board pull** | See below |
| GPIO46 | 10 kΩ pull-down | An external pull-up below about 25 kΩ can block download mode **(analysis)** |

**Do not let anything pull GPIO45 high at reset.** It selects the flash supply:
low for 3.3 V, high for 1.8 V. The flash needs 3.3 V, so with default eFuses the
board will not boot. The chip's internal pull-down is about 45 kΩ, so an external
pull-up of 15 kΩ or less reads as high, and only 135 kΩ or more is safely low
**(analysis)**. An I²C pull-up on this pin is enough to cause it.

If the `VDD_SPI_FORCE` eFuse is burned, the strap is ignored. Whether Heltec's
parts have it burned is unknown; `espefuse.py --port <port> summary` shows it.

### 3.4 Clocks

- 40 MHz crystal for the ESP32-S3
- 32 MHz TCXO for the SX1262
- **No 32.768 kHz crystal.** The V3 had one on GPIO15/16. Those pins now go to
  header P4, so the RTC slow clock is the internal oscillator. Do not select an
  external crystal.

## 4. Power

### 4.1 Power path

From the schematics (the same on V4.2 and V4.3):

```text
USB-C / 5V pin ── F1 ── VDD_5V ─┬─ D2 ────────┬──┬── U1 ── 3V3  (always on)
                                │             │  ├── U2 ── Vext (on when GPIO36 is low)
                                │             │  └── U3 ── Vfem (on when GPIO7 is high)
                                │             Q1 (on only without USB)
                                │             │
                                └─ D3 ─┬─ U4 ─┴── VBAT ── JP2 (cell)
SOLAR ── Q3 ───────────────────────────┘  charger
```

- **USB present:** the system runs from USB through D2, and Q1 disconnects the
  cell. The charger runs from USB through D3.
- **USB absent:** Q1 connects the cell to the three regulators.
- **Solar feeds only the charger.** Without USB, the board and the cell share the
  charger's output, at most 540 mA. USB and solar can both be connected. USB
  wins and turns Q3 off, but a panel above roughly 5.3 V still feeds the charger
  through Q3's body diode. D3 keeps that out of the USB side **(analysis)**.
- There is no power switch and no software power-off. The lowest state is deep
  sleep.
- No GPIO shows USB power, solar power, or charge state. Firmware can detect a
  USB *host* through the native USB port (`HWCDC::isPlugged()` in Arduino), but a
  wall charger or power bank looks the same as no USB.

| Rail | Loads |
|---|---|
| `3V3` (always) | ESP32-S3, flash, SX1262, GNSS connector (one pin direct, one switched by GPIO34), 3V3 header pins |
| `Vext` (GPIO36) | Display connector, `Ve` header pins |
| `Vfem` (GPIO7) | FEM only |

### 4.2 Regulators

| | U1 (`3V3`) and U2 (`Vext`) | U3 (`Vfem`) |
|---|---|---|
| V4.2 | CE6260B33M: 500 mA, 6 µA quiescent | TLV75733P: 1 A, 25 µA quiescent |
| V4.3 | CE6232B33M: **300 mA**, 0.8 µA quiescent | TLV75733P |

- Heltec's datasheet still promises 500 mA from the 3V3 and `Ve` pins on V4.3.
  That is more than the CE6232's rating, and the ESP32-S3 shares the 3V3 rail.
  Its Wi-Fi transmit peaks alone reach 340 mA.
- All three are linear, so battery current equals load current.
- The FEM's supply sags with the cell. Expect less transmit power near the end of
  a discharge.

### 4.3 Battery and solar connectors

Both are 2-pin, 1.25 mm pitch, and the same type, so they are **easy to swap**.
Heltec's name for them is "SH1.25-2P". Genuine JST SH has a 1.0 mm pitch and does
not fit. Pin 1 is positive on both.

- The battery input has reverse-polarity protection, an N-FET in the **negative**
  lead. So the cell's negative terminal is not board ground. Joining the two, as
  a shared external charger might, bypasses the protection.
- That protection may not hold if a cell is reversed while USB or solar power is
  present, because the charger can turn the FET on **(analysis)**.
- **The solar input has no surge or overvoltage protection.** Q3 should block a
  reversed panel **(analysis)**, but nobody has reported testing it. Heltec
  specifies 4.7 to 6 V, and the charger's absolute maximum is 6.5 V. When the
  cell is full the panel rises to its open-circuit voltage, so choose a panel by
  that figure, not its nominal voltage **(analysis)**.
- Check polarity with a meter before connecting either one.

### 4.4 Charger

A CN3165 with a 2.2 kΩ program resistor: 1188 V / 2.2 kΩ = 540 mA, to 4.2 V.

- It reduces charge current to hold up a weak input, which suits a small solar
  panel. It is not a maximum-power-point tracker.
- Its charge output drives a red LED and nothing else. Its "done" output is
  grounded.
- Temperature sensing is disabled, so the board will charge a frozen cell.
- 540 mA is more than 1C for a cell under 540 mAh. For a small cell, change R13.
- Charging while transmitting can take well over 1 A from USB **(analysis)**.
- **There is no undervoltage cutoff.** Use a protected cell. A solar builder
  reports boot loops as the cell runs down, lost settings, and boards that
  needed a manual reset after the sun came back. Check the battery voltage before
  starting the radio, and consider an external cutoff for unattended sites.

### 4.5 `Vext` (GPIO36)

**Drive GPIO36 low to turn `Vext` on.** A P-FET with a 100 kΩ pull-up controls the
regulator's enable, so the rail is off at reset, while the pin floats, and in
deep sleep. This is the same on every V4 schematic and the same as on the V3.

The polarity is widely misreported:

| Source | Says |
|---|---|
| All V4 schematics | Low = on |
| Heltec datasheet V4.2.0 | Low = on |
| **Heltec datasheet V4.3.1** | "Needs to be pulled high". Wrong |
| Meshtastic, Zephyr port, Heltec factory test | Low = on |
| **MeshCore** | Declares active-high. Works by accident (below) |
| **Heltec library, 2026-03-11 to 2026-04-02** | Active-high (PR #225), then reverted (PR #229). A comment in its `VextControl` example still says active high |

A Meshtastic user measured 3.3 V on the `Ve` pin with GPIO36 low on a V4.3
(issue #12546), and the Zephyr port's author found that the OLED answers only
with GPIO36 low.

MeshCore sets `PIN_VEXT_EN_ACTIVE=HIGH`. At startup it drives the pin to what it
believes is the *inactive* level, low, which turns the rail on. Nothing in that
build ever claims the rail, so it stays on. Code that did claim it would turn the
display off.

**`Vext` does not power the radio.** Comments in Meshtastic and MeshCore say that
it feeds the "lora antenna boost". The FEM has its own regulator (§4.6).

**Turn the display's pins off before its supply.** A MeshCore developer measured
about 26 mA *more* idle current with `Vext` off than on. The likely cause is
GPIO17, 18, and 21 feeding the unpowered panel **(analysis)**. Drive them low or
release them first.

### 4.6 `Vfem` (GPIO7)

GPIO7 drives the FEM regulator's enable directly, high for on. A 5.1 MΩ pull-up
(100 kΩ on V4.1) keeps it **on whenever GPIO7 floats**, including during deep
sleep.

This is the usual cause of poor sleep current on V4.3, where the FEM is also
enabled by default. Two owners measured 8 and 12 mA in deep sleep. Driving GPIO7
low **and holding it**, with GPIO8 and GPIO36 also held high, brought one to about
17 µA. The other reached 0.8 mA with GPIO7 held, then about 20 µA after also
holding GPIO8 high.

The regulator takes about 550 µs to start. Meshtastic and MeshCore wait 1 ms.

### 4.7 Battery measurement (GPIO1, GPIO37)

```text
VBAT ── Q5 (P-FET) ── R27 390 kΩ ──┬── GPIO1 (ADC1_CH0), 3 pF
           │                       └── R28 100 kΩ ── GND
          Q6 ── GPIO37 (high = on)
```

Drive GPIO37 **high**, wait 10 ms, sample GPIO1 with **2.5 dB** attenuation and
calibration, multiply by **4.9**, and return GPIO37 low.

- A full cell puts 857 mV on the pin. The 2.5 dB range covers 0 to 1100 mV. The 0
  dB range ends at 850 mV, and at 12 dB the ADC's ±50 mV error becomes about
  ±245 mV at the cell.
- It is on ADC1, so it does not conflict with Wi-Fi.
- Heltec's datasheet prints the formula upside down:
  `VBAT = 100 / (100+390) * VADC`. The correct form is `VADC * 490 / 100`.
- GPIO37 is active **high**. Much V3 example code drives it low.
- Do not leave GPIO37 high on V4.2. The switch itself draws about 3 mA
  **(analysis)**. On V4.3 the switch and divider together take about 10 µA.
- Do not sample during a transmission. The cell sags, and MeshCore users have
  seen false low-battery shutdowns (issue #3388).
- With no cell fitted and USB connected, the pin reads the charger's output,
  about 4.1 to 4.2 V. A plausible reading does not prove that a cell is present.

| Source | Conversion |
|---|---|
| Schematic, Zephyr port | 4.9 |
| Meshtastic | 4.9 × 1.045 = 5.12, calibrated, 2.5 dB |
| MeshCore | 5.42 on uncalibrated 10-bit reads, about 17 mV per step |

The extra factors are empirical, and nobody has published a meter comparison to
support them. MeshCore PR #2689 proposes calibrated reads and 4.9.

### 4.8 Current consumption

Heltec's figures, printed identically in the V4.2 and V4.3.1 datasheets:

| Mode | Current |
|---|---:|
| LoRa transmit, 14 / 17 / 22 / 27 dBm at the antenna | 290 / 330 / 400 / 750 mA |
| LoRa receive | 75 mA |
| Wi-Fi scan / AP | 119 / 170 mA |
| Bluetooth | 115 mA |
| Sleep, USB / battery | 2 mA / 20 µA |

Users' measurements:

| Condition | Current | Source |
|---|---:|---|
| Deep sleep, V4.3, GPIO7 held low | 14–20 µA | Heltec and Arduino forums |
| MeshCore power saving, GC1109 board, radio receiving, FEM off / on | 11.1 / 12.3 mA | MeshCore PR #1600 |
| MeshCore power saving, V4.3, radio receiving, amplifier bypassed / on | 5.8 / 12.3–12.8 mA | MeshCore issue #2128 |
| Transmit at SX1262 setting 22, GC1109 board, 3.8 V | 741 mA | MeshCore issue #1708 |

MeshCore's power saving uses light sleep in the version read here, so those two
rows are not deep-sleep figures.

On battery, a user testing for Heltec saw erratic behavior below 3.45 V and
resets at 3.40 V, with transmit peaks near 1 A. Use a cell and lead that can
supply that.

### 4.9 Power pins on the headers

| Pin | Connection | Cautions |
|---|---|---|
| `5V` (J2-2) | USB `VBUS`, ahead of the fuse | Never feed it with USB connected. Dead on battery and solar |
| `3V3` (J3-2, J3-3) | Always-on rail | Do not feed it with a cell connected: U1 may conduct backward into the battery path **(analysis)** |
| `Ve` (J2-3, J2-4) | `Vext` | Output only |

## 5. LoRa radio

### 5.1 SX1262 interface

| SX1262 | GPIO |
|---|---:|
| NSS | 8 |
| SCK | 9 |
| MOSI | 10 |
| MISO | 11 |
| NRESET | 12 |
| BUSY | 13 |
| DIO1 | 14 |

These are the V3's pins. **The V3's driver still needs changes.** Without FEM
control, a V4.2 leaves its FEM shut down and neither receives nor transmits
usefully. A V4.3 leaves its FEM in receive mode, so it receives normally, but its
transmissions never reach the amplifier **(analysis)**.

- **DIO3 powers the TCXO.** No schematic states the voltage. Meshtastic, MeshCore,
  Heltec, and the Zephyr port all use 1.8 V. Heltec allows it 5 ms to start.
  Configure it before calibration.
- **DIO2 is wired to the FEM.** Enable `SetDio2AsRfSwitchCtrl` on every revision.
- **The DC-DC inductor is fitted**, so use the DC-DC regulator mode.
- Both mesh projects set a 140 mA current limit. It protects only the SX1262, not
  the external amplifier.

### 5.2 Front-end control

```text
SX1262 TX ── attenuator ── FEM TX ─▷─ PA ─── filter ──┐
                                                      ├── ANT
SX1262 RX ─────────────── FEM RX ─◁─ LNA ─────────────┘
```

The two FEMs have the same package and pin names but **swap the roles of `CTX` and
`CPS`**:

| FEM pin | V4.2 (GC1109) | V4.3 (KCT8103L) |
|---|---|---|
| Supply | `Vfem`, GPIO7 | `Vfem`, GPIO7 |
| `CSD` (enable) | GPIO2, 10 kΩ down | GPIO2, 10 kΩ up to `Vfem` |
| `CTX` | **SX1262 DIO2** | **GPIO5**, 10 kΩ down |
| `CPS` | **GPIO46**, 10 kΩ down | **SX1262 DIO2** |

V4.2, with DIO2 driven by the radio:

| State | GPIO7 | GPIO2 | GPIO46 | DIO2 |
|---|:-:|:-:|:-:|:-:|
| Off | any | 0 | any | any |
| Receive | 1 | 1 | any | 0 |
| Transmit | 1 | 1 | 1 | 1 |
| Transmit, amplifier bypassed | 1 | 1 | 0 | 1 |

V4.3:

| State | GPIO7 | GPIO2 | GPIO5 | DIO2 |
|---|:-:|:-:|:-:|:-:|
| Off | any | 0 | any | any |
| Receive, amplifier on | 1 | 1 | 0 | 0 |
| Receive, amplifier bypassed | 1 | 1 | 1 | 0 |
| Transmit | 1 | 1 | 1 | 1 |

What follows from these:

- **On V4.3, set GPIO5 high before every transmission** and restore it
  afterward. DIO2 alone does not key the amplifier.
- **On V4.2, GPIO46 selects full power or bypass.** It is not a transmit/receive
  switch, though some code and pin maps say so. It is ignored in receive, so it
  can simply stay high.
- The GC1109 has no receive bypass. The KCT8103L has no transmit bypass.
- V4.2 bypass gives only about 4 dBm, because the attenuator is still in the path
  **(analysis)**. For lower power, reduce the SX1262 setting instead.
- Turn on `Vfem` before raising GPIO2. The GC1109 datasheet forbids control
  inputs above its supply. On V4.3, driving GPIO2 high with `Vfem` off feeds the
  rail through the 10 kΩ resistor.

### 5.3 Detecting the front end

GPIO2's pull resistor differs between revisions, so firmware can read it. Both
Meshtastic and MeshCore do this:

1. Drive GPIO7 high, then release any RTC hold on it, and wait at least 1 ms.
2. Release any RTC hold on GPIO2.
3. Make GPIO2 an input with **no internal pull**, and wait 1 ms.
4. Read it. **Low is a GC1109 (V4.2); high is a KCT8103L (V4.3).**

Things to know:

- **`Vfem` must be on.** The V4.3 resistor pulls to `Vfem`, so with GPIO7 low a
  V4.3 reads as a V4.2.
- MeshCore's comments credit pulls inside the FEMs. The schematics show external
  10 kΩ resistors that decide it.
- GPIO2 is on a header. Anything connected there can defeat the test.
- V4.1 and the no-FEM boards have no resistor, so the pin floats and the result is
  meaningless. Neither project detects this. Reading the pin twice, with the
  internal pull-up and then the pull-down, should expose a floating pin
  **(analysis)**. The margin on V4.3 is thin: about 2.7 V against a 2.5 V
  threshold. Nobody has reported trying it.
- A wrong answer is quiet. Either mistake leaves the board receiving but with
  little or no transmit power **(analysis)**.

### 5.4 Transmit sequence

1. Set the FEM pins for transmit (§5.2).
2. Start the transmission. The SX1262 raises DIO2 itself.
3. After `TxDone` or a timeout, restore the receive settings.

Keep the FEM enabled between receiving and a prompt reply. On a V4.2, a Heltec
library user found that 7% of frames sent 10 ms after a reception were corrupted
(10 of 146) when the library both put the radio to sleep and disabled the FEM
(GPIO2 low, its supply still on). Either one alone caused almost none: 0 of 146
and 1 of 149 (`Heltec_ESP32` issue #248).

### 5.5 Transmit power

The SX1262 drives an attenuator and then the amplifier. Below, "setting" means the
SX1262's nominal output power. That equals the number sent to `SetTxParams` **only
with `SetPaConfig(0x04, 0x07, 0x00, 0x01)`**, which Heltec's library uses by
default. Send that first. RadioLib 7.8.1 takes the same nominal power but picks
other register values from a table: 10 dBm becomes `SetTxParams` 22 with a smaller
PA configuration. Do not mix the two schemes.

Output at the antenna connector, measured by Heltec in dBm. Heltec does not state
the PA configuration used:

| SX1262 setting | V4.2, 868 MHz | V4.2, 915 MHz | V4.3, average |
|---:|---:|---:|---:|
| −9 | — | — | 4.3 |
| 1 | 12.2 | 12.0 | 14.0 |
| 5 | 15.8 | 15.5 | 17.8 |
| 8 | 18.9 | 18.5 | 20.9 |
| 10 | 21.3 | 20.9 | 22.9 |
| 12 | 23.2 | 22.5 | 24.7 |
| 14 | 24.6 | 24.9 | 26.5 |
| 16 | 26.6 | 25.9 | 27.8 |
| 18 | 27.9 | 27.2 | 28.6 |
| 20 | 28.6 | 28.1 | 28.9 |
| 22 | 29.0 | 28.4 | 29.0 |

The V4.3 column averages two boards at 868 and 915 MHz, which differ by up to 1
dB. Practical settings:

| Target at the antenna | V4.2 | V4.3 |
|---|---:|---:|
| 14 dBm | 3 | 1 |
| 22 dBm | 11 | 9 |
| 27 dBm | 17 at 868 MHz, 18 at 915 MHz | 15 |

These are the closest settings, not ceilings. Some boards measured up to 0.4 dB
over the target. If the target is a legal limit, go lower and allow for antenna
gain.

- **Above about 17 the return falls off.** Going from 17 to 22 adds 0.7 dB on V4.3
  and 1.8 dB on V4.2, where it also took about 150 mA more in one user's test.
- An independent power-sensor measurement of three GC1109 boards gave 27.1 dBm at 17
  and 28.4 dBm at 22. Another user, with a cheaper instrument, read 3 to 5 dB
  less than Heltec at low settings.
- **Setting 22 on V4.2 leaves no margin.** The GC1109's absolute maximum input is
  +5 dBm, and 22 dBm less the 17 dB attenuator is +5 dBm. Actual drive is a
  little lower because of matching losses. V4.1's 15 dB attenuator would exceed
  the limit **(analysis)**. Staying at 20 or below costs 0.3 to 0.7 dB, and
  Heltec's own library caps V4.2 at 20. No report of damage was found.
- V4.3 cannot transmit below about 4 dBm.

**Firmware projects mean different things by "power":**

| Project | Its power setting |
|---|---|
| Meshtastic | Antenna power. It subtracts a gain table for the detected FEM, but **not in licensed (ham) mode** |
| MeshCore | The raw SX1262 setting. Its default of 10 gives 21 to 23 dBm |
| Heltec library | Antenna power on V4, but the raw setting on the V4-R8 |
| Zephyr port | The raw SX1262 setting |

### 5.6 Regulatory limits

The advertised 28 dBm exceeds the limit in many bands, and the published radio
test reports cover much less than that. They are inside the two ZIP files in
Heltec's `CERT` folder:

- FCC ID `2A2GJ-HTIT-WBR2H`: about 8 dBm for 125 kHz channels, hopping over 64
  channels, and about 12 dBm at 500 kHz.
- EU report under EN 300 220: about 10 dBm ERP.

The `FCC Report 15B` PDF in the same folder covers unintentional emissions only,
and the `CE-RoHS` file is a chemical test.

No published measurement of this board's harmonics at full power was found. The
schematics show a filter at the amplifier's output, but Heltec does not give its
values.

### 5.7 Receiving

The receive amplifier adds about 17 dB on V4.2, by the GC1109 datasheet. For V4.3,
Meshtastic's header says 21 dB, but its developers measured 23 to 25 dB. Two
effects confuse people:

- **RSSI and noise floor read high.** The SX1262 measures after the amplifier. A
  Meshtastic developer measured a 23.6 dB rise on V4.3, and Meshtastic subtracts
  23 dB there. A floor near −90 dBm with the amplifier on is not by itself a
  fault. Compare boards by SNR or packet loss, not RSSI.
- **More gain is not always better.** It helps at a quiet site. Near strong
  transmitters it can overload the receiver. One V4.3 site saw CRC errors fall
  from 58% to 25% with the amplifier on. A V4-R8 in a dense city decoded nothing
  in 60 hours with it on, and 5022 packets in one night with it off (Meshtastic
  issue #12121).

So make it a setting on V4.3. Defaults differ:

- **Meshtastic** chooses automatically from the noise floor on a fresh install or
  factory reset. It keeps a stored setting, so an upgraded node may stay bypassed.
- **MeshCore** turns it on unless a saved setting says off, and offers
  `set radio.fem.rxgain`.
- **Heltec's library** turns it off.

MeshCore's `radio.rxgain` is a different control, the SX1262's own boosted gain.

**"V4.2 is deaf"** is a common complaint (MeshCore issue #2145), and it is
unresolved. Some users report far worse reception than a V3 at the same site;
others report better. Overload by strong nearby transmitters explains some of the
reports, since V4.2 has neither a bypass nor a band filter: one user 300 m from a
cell tower matched a V3 after adding an external filter. It does not explain all
of them. The original reporter, with three deaf boards, tried two filters without
improvement.

### 5.8 SX1262 gain-control lockup

After strong interference, the SX1262 can stop adjusting its gain and go nearly
deaf until its receiver is restarted (standby, then receive). It can lock again
at once if the interference is still there. This affects SX1262 boards generally, but an external
amplifier makes strong signals more common. The known remedies are undocumented by
Semtech:

- **Set bit 0 of register `0x8B5`** with a read-modify-write. A Heltec
  engineer published this, reportedly on Semtech's advice. Meshtastic, MeshCore,
  and Heltec's library all use it.
- **`0x8A3 &= 0x01`**, from ST's STM32WL driver. In one user's test on a V4.2
  it stopped the lockup equally well and received more weak packets beside a
  strong signal. At SF8 it was 78% against 13% with the signal 500 kHz away, and
  none with either register at 182 kHz. At SF11 it was 62% against 15% at 182 kHz.
  Two others found the same direction on other SX1262
  boards with an amplifier. MeshCore added it as a build option in December 2026
  (PR #4187) and still defaults to `0x8B5`.

Radio sleep and `Calibrate(0x7F)` can clear these. Write them again after waking,
recalibrating, or resetting the radio. They prevent the lockup; they do not
improve ordinary sensitivity.

A noise floor stuck at exactly −120 dBm in MeshCore is its software limit, not a
measurement.

### 5.9 Sleep

Send `SetSleep` before sleeping the MCU, and then set the FEM pins as in §12. NSS
has an external pull-up, but a user reached the lowest current only after also
holding GPIO8 high.

GPIO14 is an RTC GPIO, so DIO1 can wake the MCU from deep sleep if the radio is
left receiving. The FEM must then stay on (§12).

### 5.10 Antenna

The LoRa antenna attaches to the U.FL/IPEX connector on the front, at the end
opposite USB. The 2.4 GHz IPEX connector is on the back. **Do not confuse them.**

## 6. Display

A 0.96" 128×64 monochrome OLED with an SSD1315 controller. Drivers for the
SSD1306 work.

- I²C address `0x3C`; SDA on GPIO17, SCL on GPIO18; Heltec runs it at 500 kHz.
- Powered from `Vext`: drive GPIO36 low and wait before using it.
- **Pulse the reset pin (GPIO21) low** at startup. Some panels stay blank without
  it (Meshtastic PR #8691).
- **The main board has no I²C pull-ups on GPIO17/18.** They may be on the
  display's carrier board, which has no published schematic. Arduino's `Wire`
  enables the ESP32-S3's internal pull-ups, so working Arduino code does not prove
  that others exist. Enable them in your own driver too. Do not assume the bus
  idles high without the display fitted or with `Vext` off.

The display plugs into a 20-pin, 0.4 mm connector that also accepts Heltec's
touch-screen board (§14.2):

| Pin | Net | Pin | Net |
|---:|---|---:|---|
| 1 | GPIO18 | 2 | `Vext` |
| 3 | GPIO17 | 4 | `Vext` |
| 5 | GPIO16 | 6 | `Vext` |
| 7 | GPIO15 | 8 | GPIO43 |
| 9 | GND | 10 | GPIO44 |
| 11 | GND | 12 | GPIO45 |
| 13 | GPIO33 | 14 | GND |
| 15 | GPIO47 | 16 | GND |
| 17 | GPIO48 | 18 | GND |
| 19 | GPIO21 | 20 | GND |

A dark screen after flashing often means the wrong image: one for the touch
screen, or for the V4-R8. Some MeshCore users with the right image had to erase
the whole flash and flash again (issue #3641). That also erases the node's
identity and settings, so back them up first.

## 7. GNSS connector

An 8-pin, 1.25 mm connector on the back. No receiver is fitted.

| Pin | Net | Direction |
|---:|---|---|
| 1 | Reset, GPIO42 | To module, active low |
| 2 | PPS, GPIO41 | From module |
| 3 | Wake, GPIO40 | To module |
| 4 | GPIO38 | To module (its RXD) |
| 5 | GPIO39 | From module (its TXD) |
| 6 | 3.3 V, always on | Backup supply |
| 7 | 3.3 V, switched | On when **GPIO34 is low** |
| 8 | GND | |

- **The MCU receives on GPIO39 and transmits on GPIO38.** The schematic's names,
  `TX_GPS` and `RX_GPS`, are from the module's side. Meshtastic and MeshCore name
  these pins oppositely but wire them the same way. A report that they are swapped
  (Meshtastic issue #11584) was settled by listening on both pins: the code was
  right and only its comments were wrong.
- GNSS power comes from the 3V3 rail, not `Vext`. It is off at reset. Keeping it
  on costs 0.33 mA through GPIO34's pull-up **(analysis)**.
- Modules from Heltec's kits run at 9600 baud, 8N1.
- The pin map inside Heltec's V4.3.1 datasheet labels pin 6 as 5 V and pin 7 as
  GPIO37. Both are wrong. The separate pin map image is right.
- With nothing connected, GPIO38–42 are free. GPIO39–42 are also the JTAG pins.

## 8. Buttons and LEDs

| Part | Connection | Notes |
|---|---|---|
| PRG | GPIO0 to ground | 10 kΩ pull-up, no debounce; RTC GPIO, so it can wake deep sleep |
| RST | `CHIP_PU` to ground | 10 kΩ and 2.2 µF |
| User LED | GPIO35, active high, 330 Ω | White |
| Charge LED | Charger output | Red; no firmware control |

The white LED is not a charge indicator, though users have taken it for one.

## 9. USB and serial

USB-C connects through 22 Ω resistors to the ESP32-S3's own USB on GPIO19/20
(`303A:1001`). Both CC pins have 5.1 kΩ pull-downs, so USB-C to USB-C cables
should work. The V3's CP2102 is gone.

- In Arduino, set `ARDUINO_USB_CDC_ON_BOOT=1` or `Serial` output goes to
  UART0 and appears to be missing. Meshtastic and MeshCore also set
  `ARDUINO_USB_MODE=1`, which lets `esptool` reset the board by itself.
- **There is no hardware auto-reset circuit.** Automatic download mode depends on
  the running firmware keeping the USB Serial/JTAG peripheral alive. In deep
  sleep, or with firmware that takes over the USB pins, use the buttons: hold PRG,
  tap RST, release PRG. Or hold PRG while plugging in.
- Some users must press RST after flashing.
- The port disappears in deep sleep and may return under another name.
- USB JTAG works without extra hardware.
- arduino-esp32 2.0.17 can lock up its USB serial output under load. It is fixed
  in 3.3.9 (MeshCore issue #3751).
- The datasheet claims ESD protection, but the schematic shows it only on `VBUS`,
  not on the data lines.

UART0 (GPIO43/44) is free on the header. The ROM prints its boot log there as well
as on USB.

## 10. 2.4 GHz antenna

The Wi-Fi and Bluetooth antenna is a flexible one stuck to the plastic display
bracket, touching a pad on the board. **Removing the bracket removes the
antenna.** One of the bracket's screws is plastic on purpose.

The 2.4 GHz IPEX connector on the back is **not connected** as shipped. To use it:

- **V4.2:** remove L1 and fit 0 Ω at L2.
- **V4.3:** move the 0 Ω resistor from R43 to R44.

## 11. Headers

Pin 1 is at the USB end. Seen from the front with USB at the bottom, J2 is on the
right and J3 on the left. The schematic calls them JP4 and JP5.

| Pin | J2 | J3 |
|---:|---|---|
| 1 | GND | GND |
| 2 | 5V (USB `VBUS`) | 3V3 |
| 3 | `Vext` | 3V3 |
| 4 | `Vext` | GPIO37 (battery divider) |
| 5 | GPIO44 (UART0 RX) | GPIO46 (FEM on V4.2) |
| 6 | GPIO43 (UART0 TX) | GPIO45 (strap) |
| 7 | RST | GPIO42 |
| 8 | GPIO0 (PRG) | GPIO41 |
| 9 | GPIO36 (`Vext` enable) | GPIO40 |
| 10 | GPIO35 (LED) | GPIO39 |
| 11 | GPIO34 (GNSS power) | GPIO38 |
| 12 | GPIO33 | GPIO1 (battery sense) |
| 13 | GPIO47 | GPIO2 (**FEM**) |
| 14 | GPIO48 | GPIO3 |
| 15 | GPIO26 (**PSRAM**) | GPIO4 |
| 16 | GPIO21 (OLED reset) | GPIO5 (**FEM on V4.3**) |
| 17 | GPIO20 (USB D+) | GPIO6 |
| 18 | GPIO19 (USB D−) | GPIO7 (**FEM supply**) |

The pitch is 2.54 mm, the two rows are 22.86 mm apart, and pin 1 to pin 18 is 43.18
mm. Parts on the back, including the battery, solar, and GNSS connectors, reach 3.6
mm below the board. A carrier board needs taller sockets than that, or an opening.

Two 2-pin headers beside the LoRa connector carry GPIO15/16 (P4) and GPIO17/18
(P5, the OLED bus).

**Best pins for a project that must run on every revision:** GPIO3, 4, 6, 15, 16,
33, 47, and 48. GPIO3, 4, 6, 15, and 16 are RTC GPIOs; 3, 4, and 6 are on ADC1,
and 15 and 16 on ADC2. If the GNSS connector is unused, add GPIO38–42.

**For a second I²C bus, use SDA on GPIO4 and SCL on GPIO3.** Heltec's expansion
kit is wired that way. The Arduino variant files have them reversed (§16).

### 11.1 Differences from the V3

The header order, radio, OLED, LED, and `Vext` pins match. These do not:

| Pin | V3 | V4 |
|---|---|---|
| GPIO2, 7 | Free | FEM |
| GPIO5 | Free | FEM on V4.3 |
| GPIO46 | Free | FEM on V4.2 |
| GPIO26 | Free | PSRAM |
| GPIO19, 20 | Free | USB |
| GPIO34 | Free | GNSS power; 10 kΩ pull-up |
| GPIO38–42 | Free | GNSS connector |
| GPIO43, 44 | CP2102 | Free UART |
| GPIO15, 16 | 32 kHz crystal | Header P4 |
| GPIO37 | Active low (V3, V3.1) or high (V3.2) | Active high |

A V3 image may boot and appear to work, but it does not control the FEM.

## 12. Deep sleep

Only GPIO0–21 are RTC GPIOs, so GPIO2, 5, 7, and 8 can be held through deep sleep
with `rtc_gpio_hold_en`. GPIO34–37 and 46 are not RTC GPIOs. Released, their
board pulls leave `Vext`, GNSS power, and (on V4.3) the battery divider off, so
they need no hold. On V4.2, GPIO37 has no pull and floats. To hold it, or any
other digital pin, call `gpio_hold_en` on it and then `gpio_deep_sleep_hold_en`.
That hold lasts after waking until `gpio_hold_dis` releases it.

What the FEM does with nothing driven:

| | V4.2 | V4.3 |
|---|---|---|
| `Vfem` | On | On |
| FEM | Off (GPIO2 pulled down) | **On, receive amplifier running** |

**Lowest current** (about 20 µA by Heltec's figure, 14 to 20 µA by users'):

1. Turn off the display: send its sleep command, drive or release GPIO17, 18, and
   21 low, and then set GPIO36 high.
2. Send the SX1262 `SetSleep`.
3. Drive GPIO46 (V4.2) or GPIO5 (V4.3) low, then GPIO2 low, then GPIO7 low. The
   control pins go first because they must not be above the FEM's supply. Hold
   GPIO2 and GPIO7. GPIO7 is the essential one: **without a hold, its pull-up turns
   the regulator back on** once the chip sleeps.
4. Drive GPIO8 high and hold it.
5. Drive GPIO37 low, GPIO34 high, and GPIO35 low. On V4.2, hold GPIO37.
6. Set the wake sources: timer, or GPIO0 (PRG).

**Receiving while asleep:**

- Hold GPIO7 high and GPIO2 high. On V4.2 this is mandatory, because GPIO2's
  pull-down otherwise turns the FEM off and the receiver goes nearly deaf.
- On V4.3, also hold GPIO5: high bypasses the amplifier and saves about 7 mA; low
  keeps it on.
- Hold GPIO8 high, and wake on GPIO14 (DIO1) going **high**, with its RTC
  pull-down on. PRG (GPIO0) is active low, and one `ext1` source has a single
  polarity on the ESP32-S3. To wake on both, use `ext0` for one and `ext1` for the
  other.

**On waking, set each pin to its new level before releasing its hold,** and
release every hold before transmitting. Meshtastic shipped a bug where GPIO5
stayed held after sleep, so V4.3 boards transmitted without the amplifier (PR
#10617).

Measure on the battery connector. On USB, the board's own bleed resistor and the
charger add 1 to 2 mA.

## 13. Startup and bring-up

### 13.1 Suggested startup sequence

This is for a cold start. After a wake on DIO1, do steps 1 to 4 and then read the
waiting packet from the SX1262. The reset in step 6 would discard it
**(analysis)**.

1. Set GPIO36 high (`Vext` off), GPIO37 low (divider off), and GPIO34 high (GNSS
   off). Release any holds on them.
2. Set GPIO8 as an output, high, and release its hold.
3. Set GPIO7 as an output, high, release its hold, and wait 1 ms.
4. Release GPIO2 and detect the FEM (§5.3). Set the receive state (§5.2), and
   release any hold on GPIO5 once its new level is set.
5. Read the battery. If it is low, shut down the radio and FEM as in §12, with
   the holds, and sleep.
6. Reset the SX1262 with GPIO12 and wait for BUSY low. Then:
   - Set the TCXO voltage, calibrate, and wait for BUSY low.
   - Select the DC-DC regulator and enable DIO2 switch control.
   - Run `CalibrateImage` for the operating band. `Calibrate(0x7F)` assumes 902 to
     928 MHz.
   - **Wait at least 20 ms before writing registers.** BUSY does not cover image
     calibration. On another SX1262 board, writes made sooner often failed
     (Meshtastic PR #11774, which waits 50 ms).
   - Apply the register fix (§5.8).
7. Convert the requested antenna power to an SX1262 setting (§5.5).
8. Set GPIO36 low, pulse GPIO21, and initialize the OLED. Meshtastic drives GPIO21
   high for 2 ms, low for 10 ms, then high again.

### 13.2 Bring-up checklist

- [ ] Record the marking on the back of the board
- [ ] `esptool.py flash_id` reports an ESP32-S3 with 2 MB of embedded PSRAM and a
      16 MB flash. **8 MB of PSRAM means a V4-R8**
- [ ] Console output over USB
- [ ] LED on GPIO35 and button on GPIO0
- [ ] 3.3 V appears on `Ve` when GPIO36 goes low
- [ ] OLED answers at `0x3C`
- [ ] FEM detection agrees with the marking
- [ ] SX1262 answers, and BUSY and DIO1 toggle
- [ ] Transmit into an antenna or a dummy load, at the expected power for the
      setting. Start low
- [ ] Receive, compared with a known-good radio by SNR
- [ ] On V4.3, noise floor changes by about 20 dB when GPIO5 is toggled
- [ ] Battery reading against a meter
- [ ] Full transmit power after a deep-sleep wake
- [ ] Deep-sleep current from the battery connector

## 14. Related boards

### 14.1 WiFi LoRa 32 V4-R8

The V4-R8 (`HTIT-WBR8H`) looks like a V4.3 and shares its radio circuit, but it
has an ESP32-S3R8 with 8 MiB of octal PSRAM. That takes over GPIO33–37, so several
functions moved:

| Function | V4.3 | V4-R8 |
|---|---:|---:|
| `Vext` enable (active low) | 36 | **40** |
| GNSS power enable (active low) | 34 | **42** |
| User LED (active high) | 35 | **46** |
| Battery divider enable | 37 | None; always connected |
| GNSS reset, wake | 42, 40 | No dedicated pins; see below |
| GPIO33–37 | Usable | **Not usable**, though still labeled on the header |

- **Use separate images.** Heltec, Meshtastic, and MeshCore all do. A V4 image on
  an R8 leaves the display dark and drives PSRAM pins.
- Software can tell them apart by the PSRAM capacity in eFuse, which `esptool`
  also prints: 2 MB or 8 MB. USB IDs, flash size, and the FEM test are the same on
  V4.3 and V4-R8.
- **Check GNSS connector pins 1 and 3 with a meter before fitting a module.** The
  schematic still prints `RST_GPS` beside GPIO42 and `WAKE_UP` beside GPIO40, now
  the GNSS power and `Vext` enables. Whether they are connected is unclear. Heltec's
  pin map shows pin 1 unconnected and pin 3 on GPIO40.
- Heltec's Arduino core sets the R8's LED to GPIO45. The schematic and every other
  source say GPIO46.
- Its datasheet repeats two V4 errors: it says to drive `Vext` high and prints the
  battery formula upside down. It also still names GPIO37 as the divider enable,
  which this board does not have.
- Espressif rates the S3R8 to 65 °C, or 85 °C with PSRAM error correction on.
  Heltec claims 85 °C without qualification.

### 14.2 Expansion kits

The first Expansion Kit fits the V4. Kit V2 fits the V4-R8 and has different
wiring. Kit V1 with the V4:

| Part | Connection |
|---|---|
| GNSS (CM121, or L76K by Heltec's page) | As in §7 |
| Sensor bus, with DA217 accelerometer at `0x26` | **SDA 4, SCL 3**; pull-ups and power from `Vext` |
| Buzzer module | GPIO6 |
| KEY button | **GPIO35** to ground |
| 2.8" ST7789 240×320 display (touch version) | SCK 17, MOSI 33, D/C 16, CS 15, reset 18, backlight 21 |
| Touch controller at `0x2E` (touch version) | SDA 47, SCL 48, reset 44, interrupt 45 |

- **The KEY button shares the LED's pin** and shorts it to ground with no
  resistor. Do not drive GPIO35 high with this kit.
- The sensor sockets also carry GPIO5, which controls the FEM on V4.3, and
  GPIO45, the flash-voltage strap (§3.3).
- The touch version replaces the OLED and reuses its pins, so it needs its own
  image. It also takes GPIO44, UART0's receive pin.

## 15. How existing firmware drives the board

Read from Meshtastic `30ff12ee1` (2026-12-27), MeshCore `0ec908371` (2026-12-10),
and Heltec's library `6ab5cf916` (2026-08-24).

| | Meshtastic | MeshCore | Heltec library |
|---|---|---|---|
| FEM selection | Detected | Detected | Build menu; default KCT8103L |
| FEM off in radio sleep, V4.2 | GPIO2 low | Not used | GPIO2 low, held |
| FEM off in radio sleep, V4.3 | GPIO2 and 7 low | Not used | GPIO2 and 7 low, both held |
| FEM off in deep sleep | GPIO2 isolated; on V4.3 GPIO7 also low, but no hold found | GPIO7 low, held (power-off) | As in radio sleep; the factory test also holds GPIO7 low |
| V4.3 receive amplifier | Automatic on fresh installs; stored setting kept | On unless a saved setting says off | Off |
| V4.3 receiving in deep sleep | Router roles; amplifier bypassed. No DIO1 deep-sleep wake was found | Not used on V4 | Example holds GPIO2 only |
| TCXO | 1.8 V | 1.8 V; retries at 0 V | 1.8 V |
| Current limit | 140 mA | 140 mA | 140 mA |
| Boosted receive gain | On, adjustable | On, adjustable | Off by default |
| `0x8B5` fix | Yes | Yes | Yes |
| Power setting means | Antenna | SX1262 | Antenna |
| `Vext` | Low = on | Always on (§4.5) | Low = on |

- On V4.3, Meshtastic lowers GPIO2 and GPIO7 before deep sleep. It isolates GPIO2,
  which should latch it low, but no hold on GPIO7 was found in the ordinary path.
  If so, `Vfem` comes back on with the FEM itself disabled, wasting about 0.35 mA
  **(analysis)**. This has not been measured.
- Heltec's LoRa code depends on a closed library that contains license checks.
  Nothing in the hardware requires it, and RadioLib and other drivers need no
  license.

## 16. Known discrepancies

| Claim | Source | Reality |
|---|---|---|
| `Vext` needs GPIO36 high | Heltec V4.3.1 datasheet; MeshCore's flag | Low = on (§4.5) |
| `VBAT = 100/(100+390) * VADC` | Heltec datasheets | Multiply by 4.9 (§4.7) |
| `Vext` powers the LoRa boost | Meshtastic, MeshCore comments | The FEM has its own rail (§4.6) |
| 500 mA from 3V3 and `Ve` | V4.3.1 datasheet | V4.3's regulators are rated 300 mA |
| GPIO26 is a general I/O | Datasheets, pin map | PSRAM chip select (§3.2) |
| GPIO46 is the FEM control | Pin map | V4.2 only |
| GPIO5 is unused | V4.3.1 datasheet | FEM `CTX` on V4.3 |
| GPIO46 switches transmit and receive | Early code and posts | It selects amplifier or bypass; DIO2 switches |
| GPIO2 levels come from pulls inside the FEM | MeshCore comment | External 10 kΩ resistors |
| `SDA = 3`, `SCL = 4` | Arduino variants, one MeshCore build | SDA 4, SCL 3 on Heltec's kit |
| GNSS RX and TX are swapped | Old Meshtastic comments, users | GPIO39 is the MCU's RX (§7) |
| GNSS connector pin 6 is 5 V, pin 7 is GPIO37 | Pin map inside the V4.3.1 datasheet | 3.3 V always on, and 3.3 V switched by GPIO34 |
| `ADC2_CH9` on both USB pins | Pin map | GPIO19 is `ADC2_CH8` |
| Current limit is 160 mA | Heltec library comment | The value it writes is 140 mA |
| 4 MB flash, no PSRAM | Heltec Arduino core defaults | 16 MB and 2 MB |
| Refit 0 Ω at R32 for a SAW filter | Update log | Fit R37 and R38 (§2.4) |
| Setting 22 is the output power | Code carried over from V3 | 28 to 29 dBm (§5.5) |

## 17. Open questions

1. The state of the `VDD_SPI_FORCE` eFuse, which decides whether GPIO45 can stop
   the board from booting.
2. How a no-FEM or V4.1 board reads in the FEM test.
3. Whether the display board has I²C pull-ups.
4. A receive sensitivity measurement of V4.2 against V4.3 on a bench, and the cause
   of the "deaf" reports.
5. Harmonics at 28 dBm.
6. How boards with a SAW filter are marked.
7. The TCXO's part number and rated voltage.
8. Which physical side pin 1 is on, on the battery and solar connectors.
9. Why one user measured no voltage at a GC1109's supply during sleep with GPIO7
   released, when the schematic predicts 3.3 V. Hold GPIO7 at the level you want
   rather than relying on its pull-up.

## 18. Sources

Heltec:

- File index: https://resource.heltec.cn/download/WiFi_LoRa_32_V4/
- Schematics:
  - V4.3: https://resource.heltec.cn/download/WiFi_LoRa_32_V4/Schematic/HTIT-WB32LAF_V4.3.pdf
  - V4.2: https://resource.heltec.cn/download/WiFi_LoRa_32_V4/Schematic/WiFi_LoRa_32_V4.2.pdf
  - V4.1 alpha (filed as a datasheet):
    https://resource.heltec.cn/download/WiFi_LoRa_32_V4/datasheet/WiFi_LoRa_32_V4.1_alpha.pdf
  - "V4.0 LF", no FEM:
    https://resource.heltec.cn/download/WiFi_LoRa_32_V4/Schematic/HTIT-WBR2N%20V4.0%20LF.pdf
  - V4-R8: https://resource.heltec.cn/download/WiFi_LoRa_32_V4-R8/Schematic/HTIT-WBR8H_V4.3.2.pdf
  - Expansion Kit board:
    https://resource.heltec.cn/download/WiFi_LoRa_32_V4/Schematic/Expansion_board_V0.7.pdf
  - Touch display board: https://resource.heltec.cn/download/WiFi_LoRa_32_V4/Schematic/touch.pdf
  - Expansion Kit V2 board:
    https://resource.heltec.cn/download/WiFi_LoRa_32_Expansion_Kit-V2/schematic/Expansion_board_V2.03.pdf
- Datasheets:
  - V4.3.1: https://resource.heltec.cn/download/WiFi_LoRa_32_V4/datasheet/WiFi_LoRa_32_V4.3.1_Datasheet.pdf
  - V4.2.0: https://resource.heltec.cn/download/WiFi_LoRa_32_V4/datasheet/WiFi_LoRa_32_V4.2.0.pdf
  - V4-R8: https://resource.heltec.cn/download/WiFi_LoRa_32_V4-R8/datasheet/WiFi_LoRa_32_V4R8.pdf
- Pin map: https://resource.heltec.cn/download/WiFi_LoRa_32_V4/Pinmap/V4_pinmap.png
- V4.3.1 transmit power measurements:
  https://resource.heltec.cn/download/WiFi_LoRa_32_V4/HTIT-WB32LAF_V4.3.1_Transmi-Power-Comparison.xlsx
- V4.2 transmit power measurements: https://github.com/meshtastic/firmware/issues/8070
- Product page: https://heltec.org/project/wifi-lora-32-v4/
- Hardware update log:
  https://wiki.heltec.org/docs/devices/open-source-hardware/esp32-series/lora-32/wifi-lora-32-v4/hardware-update-log
- FAQ:
  https://wiki.heltec.org/docs/devices/open-source-hardware/esp32-series/lora-32/wifi-lora-32-v4/frequently-asked-questions
- Receive amplifier guide: https://wiki.heltec.org/news/lna/lna
- SAW filter article: https://wiki.heltec.org/news/saw/saw
- User battery test: https://wiki.heltec.org/news/heltec-v4-test-result/heltec-v4-test-result
- Test reports: https://resource.heltec.cn/download/WiFi_LoRa_32_V4/CERT/
- Library: https://github.com/HelTecAutomation/Heltec_ESP32
  - `Vext` polarity: pull requests
    [#225](https://github.com/HelTecAutomation/Heltec_ESP32/pull/225) and
    [#229](https://github.com/HelTecAutomation/Heltec_ESP32/pull/229)
  - Corrupted replies: https://github.com/HelTecAutomation/Heltec_ESP32/issues/248
- Arduino core: https://github.com/Heltec-Aaron-Lee/WiFi_Kit_series
  (`variants/heltec_wifi_lora_32_V4`)

Components:

- GC1109: https://resource.heltec.cn/download/WiFi_LoRa_32_V4/datasheet/GC1109_EN_V0.9.2.pdf
- KCT8103L: the copy on Heltec's server is marked confidential, so it is neither
  linked nor quoted here. Control logic is from Meshtastic's
  `variant.h` and Heltec's receive amplifier guide. Gain figures are from
  Meshtastic.
- CN3165: https://static.chipdip.ru/lib/914/DOC012914782.pdf
- CE6232: https://datasheet.lcsc.com/datasheet/pdf/22f8043987f2cfe9d615aa03cafb64fb.pdf
- TLV757P: https://www.ti.com/lit/ds/symlink/tlv757p.pdf
- ESP32-S3 datasheet: https://documentation.espressif.com/esp32-s3_datasheet_en.pdf
- SX1262: https://www.semtech.com/products/wireless-rf/lora-connect/sx1262
- CM121 GNSS module:
  https://resource.heltec.cn/download/WiFi_LoRa_32_V4/datasheet/ICOE_CM121_User%20Manual_EN_R1.0.0.pdf

Firmware:

- Meshtastic: https://github.com/meshtastic/firmware (`variants/esp32s3/heltec_v4`,
  `src/mesh/LoRaFEMInterface.cpp`)
  - V4.3 support and detection: https://github.com/meshtastic/firmware/pull/9753
  - What GPIO46 does: https://github.com/meshtastic/firmware/pull/9029
  - Holds after sleep: https://github.com/meshtastic/firmware/pull/10617
  - Automatic receive amplifier: https://github.com/meshtastic/firmware/pull/12380
  - Receive amplifier comparisons: https://github.com/meshtastic/firmware/issues/12121
  - `Vext` measurement: https://github.com/meshtastic/firmware/issues/12546
  - GNSS pins: https://github.com/meshtastic/firmware/issues/11584
  - OLED reset: https://github.com/meshtastic/firmware/pull/8691
  - GPIO26: https://github.com/meshtastic/firmware/pull/11218
  - Wait after image calibration: https://github.com/meshtastic/firmware/pull/11774
- RadioLib PA table: https://github.com/jgromes/RadioLib/blob/7.8.1/src/modules/SX126x/SX1262.cpp
- MeshCore: https://github.com/meshcore-dev/MeshCore (`variants/heltec_v4`)
  - Measured transmit power: https://github.com/meshcore-dev/MeshCore/issues/1708
  - `Vext` and idle current: https://github.com/meshcore-dev/MeshCore/pull/1569
  - Receive during sleep: https://github.com/meshcore-dev/MeshCore/pull/1600
  - "Deaf" V4.2: https://github.com/meshcore-dev/MeshCore/issues/2145
  - V4.3 amplifier and current: https://github.com/meshcore-dev/MeshCore/issues/2128
  - Battery scaling: https://github.com/meshcore-dev/MeshCore/pull/2689
  - Battery reads during transmit: https://github.com/meshcore-dev/MeshCore/issues/3388
  - Dark display after an update: https://github.com/meshcore-dev/MeshCore/issues/3641
  - Gain lockup: https://github.com/meshcore-dev/MeshCore/pull/3824,
    https://github.com/meshcore-dev/MeshCore/issues/4172,
    https://github.com/meshcore-dev/MeshCore/pull/4187
  - USB serial lockup: https://github.com/meshcore-dev/MeshCore/issues/3751
- Zephyr board port (open pull request):
  https://github.com/zephyrproject-rtos/zephyr/pull/130159
- Deep-sleep measurements:
  http://community.heltec.cn/t/wifi-lora-v4-deep-sleep-current/22739,
  https://forum.arduino.cc/t/esp32-dev-module-optimized-for-battery/1448643/41
- Solar operation: https://linuxslate.com/forum/viewtopic.php?t=38

## 19. Machine-readable summary

Values are for V4.2 and V4.3. The V4-R8 differs (§14.1).

```yaml
board:
  manufacturer: Heltec Automation
  model: WiFi LoRa 32 V4
  model_numbers: [HTIT-WB32LAF]
  revisions: [V4.2, V4.3]
  dimensions_mm: [51.7, 25.4, 10.7]

mcu:
  part: ESP32-S3R2
  flash_bytes: 16777216
  flash_mode: qio
  psram_bytes: 2097152
  psram_mode: quad
  native_usb_available: true
  crystal_32k: false

radio:
  part: SX1262
  spi: { nss: 8, sck: 9, mosi: 10, miso: 11 }
  reset: 12
  busy: 13
  dio1: 14
  dio2_function: rf_switch_control
  dio3_function: tcxo_control
  pa_config: [0x04, 0x07, 0x00, 0x01]
  tcxo_voltage: 1.8
  regulator: dcdc
  powered_by: 3V3_always_on

front_end:
  supply_enable: { gpio: 7, active_level: high, default: on }
  detect:
    gpio: 2
    requires: gpio7_high
    low: GC1109
    high: KCT8103L
  variants:
    - revision: V4.2
      part: GC1109
      csd: { gpio: 2, pull: down }
      ctx: sx1262_dio2
      cps: { gpio: 46, pull: down }
      transmit: { gpio2: 1, gpio46: 1 }
      receive: { gpio2: 1 }
      rx_bypass: false
      sx1262_setting_for_22_dbm: 11
      sx1262_setting_for_27_dbm: 17
    - revision: V4.3
      part: KCT8103L
      csd: { gpio: 2, pull: up_to_vfem }
      ctx: { gpio: 5, pull: down }
      cps: sx1262_dio2
      transmit: { gpio2: 1, gpio5: 1 }
      receive_lna: { gpio2: 1, gpio5: 0 }
      receive_bypass: { gpio2: 1, gpio5: 1 }
      rx_bypass: true
      sx1262_setting_for_22_dbm: 9
      sx1262_setting_for_27_dbm: 15

display:
  type: oled_mono
  controller: SSD1315
  width: 128
  height: 64
  i2c: { address: 0x3C, sda: 17, scl: 18 }
  reset: 21
  powered_by: Vext

user_io:
  button: { gpio: 0, active_level: low }
  led: { gpio: 35, active_level: high }

vext:
  enable_gpio: 36
  active_level: low
  powers: [display, header_ve]

battery_measurement:
  adc_gpio: 1
  adc_unit: ADC1
  adc_channel: 0
  attenuation_db: 2.5
  control_gpio: 37
  control_active_level: high
  multiplier: 4.9

charger:
  part: CN3165
  current_ma: 540
  solar_input_v: [4.7, 6.0]
  status_gpio: null

gnss_connector:
  receiver_fitted: false
  power_enable: { gpio: 34, active_level: low }
  mcu_rx: 39
  mcu_tx: 38
  wake: 40
  pps: 41
  reset: { gpio: 42, active_level: low }

serial:
  usb: { dm: 19, dp: 20, vid: 0x303A, pid: 0x1001 }
  uart0: { tx: 43, rx: 44, bridge: null }

strapping_gpio: [0, 3, 45, 46]
reserved_gpio: [26]
free_gpio: [3, 4, 6, 15, 16, 33, 47, 48]
```
