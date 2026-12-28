# RAKwireless WisMesh 1W Booster Kit (RAK3401 + RAK13302) Hardware Reference

This document describes the **RAK10724 WisMesh 1W Booster Starter Kit**: a
**RAK3401** WisBlock Core (nRF52840, no LoRa radio of its own), a **RAK13302**
1 W LoRa module (SX1262 + SKY66122-11), and a **RAK19007** base board. It is
written at the level needed to write firmware for the kit in any language or
framework. It combines:

- RAK's published schematics for the RAK3401, the RAK13302 (board versions VC
  and VD), and the RAK19007
- RAK's datasheets and guides for all three boards and for the kit
- Component datasheets: Skyworks SKY66122-11, SGMICRO SGM66051
- RAK's bootloader source for the RAK4631, which the RAK3401 shares
- The MeshCore, Meshtastic, and Zephyr board support
- RAK forum threads and firmware issue reports, cited where they are the only
  source
- Photographs of one kit, with a VD module of the battery-powered variant

Nothing here has been measured on that kit. Where sources disagree, the
disagreement is stated, and the schematic wins on wiring questions. Values marked
*calculated* are derived from schematic component values. Facts that need a
physical board are collected in §16.

> **Read these first**
>
> 1. **Never transmit without an antenna on the RAK13302.** The connector on the
>    core module is for Bluetooth (§5.8).
> 2. **Three GPIOs must be right before the radio works:** IO2 (P1.02) powers the
>    amplifier, IO3 (P0.21) enables it, and DIO2 of the SX1262 switches it between
>    transmit and receive (§5.3).
> 3. **The power given to the SX1262 is not the power at the antenna.** A setting of
>    22 dBm produces about 30 dBm (§5.4).
> 4. **An unpowered amplifier is an attenuator, not a bypass.** The radio still
>    appears to work, with a range of a few meters (§5.5).
> 5. **The radio's BUSY and interrupt lines are on the nRF52840's NFC pins**, and
>    the MCU's I/O voltage defaults to 1.8 V. Both depend on UICR settings that a
>    full chip erase destroys (§3.3).
> 6. **The battery variant needs a battery.** USB alone cannot supply a 1 W
>    transmission (§7.3).

---

## 1. Summary

- Nordic **nRF52840**: Cortex-M4F at 64 MHz, 1 MB flash, 256 KB RAM, Bluetooth LE,
  native USB, hardware random number generator
- Semtech **SX1262** on the RAK13302, with a TCXO on DIO3
- Skyworks **SKY66122-11** front end: power amplifier, receive amplifier (LNA), and
  antenna switch in one part. Up to about 30 dBm
- A SAW filter in both the transmit and the receive path, so each module works in
  **one band only**: 902–928 MHz or the 868 MHz band
- SGMICRO **SGM66051** boost converter that makes the amplifier's 5 V from the
  battery (battery variant only)
- Base board: USB-C, single-cell Li-ion charger (about 350 mA), solar input, 3.3 V
  buck, one switched 3.3 V sensor rail, two user LEDs, a reset button
- Separate miniature coaxial connectors for LoRa and Bluetooth
- UF2 bootloader with SoftDevice S140 6.1.1, identifying itself as a **RAK4631**
- **No user button, display, GNSS, PMIC, fuel gauge, external flash, or
  charge-status signal**

## 2. Identification

### 2.1 Part names

| Part | What it is |
|---|---|
| **RAK10724** | The kit |
| **RAK3400** | The shielded stamp module: an nRF52840 and nothing else. This is what the label says |
| **RAK3401** | The WisBlock Core card that carries the RAK3400 |
| **RAK13302** | The 1 W LoRa module, in the IO slot |
| **RAK19007** | The base board |

The **RAK3400** has the footprint and pin map of the RAK4630 without its SX1262.
The **RAK3401** is likewise a RAK4631 without a radio. RAK's documentation,
bootloader, and Arduino support treat the two as the same board, and the RAK3401
schematic is the RAK4631 schematic with the RAK4630 name still on it.

RAK sells the same boards in other products. Meshtastic lists the RAK10729 WisMesh
Repeater Mini V2 HP as the same three boards with a solar battery.

### 2.2 RAK13302 versions

The version is printed on the board, next to the "LoRa Boost" silkscreen.

| Version | Amplifier supply | Boost converter enable |
|---|---|---|
| **VC**, discontinued | Battery or external 5 V, chosen with a 3-pin jumper | Always on |
| **VD, label code 001** | **Battery only** | IO2 |
| **VD, label code 002** | **External 5 V only** | No boost converter fitted |

- The code is printed under the QR code on the shield.
- The 001 variant has no 5 V connector on its underside. The 002 variant does.
- The VD schematic states the difference: battery version, U5 fitted and E2 not
  fitted; external version, E2 fitted and U5 not fitted.
- Many guides, including Meshtastic's, still describe the jumper. It does not exist
  on a VD board.
- The schematic RAK publishes for VC is titled "VB", dated 2025-04-21. The VD
  schematic is dated 2026-07-01.

### 2.3 Frequency band

Two resistor footprints on the RAK13302, marked **868** and **915**, show the band.
The one that is fitted (R30 or R26) names the band. It is a label only: both ends of
each resistor are grounded, so **firmware cannot read it**.

| Fitted | SAW filters FL1, FL2 | Band |
|---|---|---|
| R26, "915" | B39921B3728U410 | 902–928 MHz |
| R30, "868" | B39871B3717U410 | 868 MHz band |

RAK's datasheet lists only 902–928 MHz.

### 2.4 The photographed kit

A VD module, code 001 (battery only), with the 915 resistor fitted. The boost
inductor is fitted, which agrees with the code.

## 3. MCU: nRF52840

### 3.1 Clocks

The MeshCore and Meshtastic builds both use a 32.768 kHz crystal for the
low-frequency clock. The bootloader uses the RC oscillator, only so that it can run
on any board.

### 3.2 Regulators

The nRF52840 runs in its **high-voltage mode**. On the RAK3401 schematic:

- VDDH (`VBAT_NRF`) connects to **VBAT**, the battery net, through R1 (0 Ω).
- R4, which would connect the MCU's VDD to the board's 3V3 rail, is not fitted. VDD
  is the output of the chip's own first-stage regulator, REG0.

This has several consequences:

- **There are two different 3.3 V supplies.** The MCU makes its own from the battery
  net. The radio, sensors, and I²C pull-ups use the base board's buck converter.
- **The MCU shares its supply with the 1 W boost converter**, so a sagging battery
  reaches the MCU directly.
- The MCU's VDD falls below 3.3 V as the battery approaches 3.3 V plus the
  regulator's dropout. Anything measured relative to VDD shifts with it, including
  the LPCOMP reference.
- VDDH can be measured internally, through the SAADC's `VDDHDIV5` input. That gives
  a battery reading that does not depend on the high-impedance divider in §7.6.

REG1's DC-DC converter can be enabled (`DCDCEN`). MeshCore does so, and Zephyr's
RAK3400 definition does too. No source enables the REG0 converter (`DCDCEN0`), and
no published schematic shows whether its inductor exists, so leave it off.

### 3.3 UICR settings that must be present

Three settings live in UICR, which survives normal flashing but **not a full chip
erase**. All take effect only after a reset.

| Register | Needed value | If missing |
|---|---|---|
| `REGOUT0` (0x10001304) | 3.3 V (`VOUT` = 5) | I/O runs at **1.8 V** against 3.3 V parts |
| `NFCPINS` (0x1000120C) | `PROTECT` = 0, GPIO | P0.09 and P0.10 are NFC antenna pins: **no BUSY, no radio interrupt** |
| `PSELRESET[0..1]` (0x10001200) | P0.18 | The RESET button does nothing |

RAK's bootloader build sets all three. Meshtastic and MeshCore can therefore take
them for granted. **Firmware loaded over SWD without that bootloader cannot**, and
has to write them itself and reset. Zephyr's RAK3401 board does this for `REGOUT0`
in its early-init hook, for exactly this reason.

With `REGOUT0` missing, the SX1262's 3.3 V outputs and the I²C pull-ups drive MCU
pins well above its 1.8 V supply. Fix it before enabling anything else.

### 3.4 Randomness and cryptography

The nRF52840 has a hardware random number generator and a CryptoCell-310. Nothing
on this board interferes with either.

### 3.5 No external flash

The RAK3401 schematic shows a QSPI flash, U2. RAK staff state that it is **not
fitted**. It could not coexist with the RAK13302 anyway, because both use the same
chip select. `EXTERNAL_FLASH_DEVICES IS25LP080D` in the MeshCore and Meshtastic
headers is inherited from another board.

## 4. Pin map

### 4.1 Radio

| nRF52840 | Arduino number | WisBlock | Conn | RAK13302 signal |
|---|---:|---|---:|---|
| **P0.03** | 3 | SPI_CLK | 26 | SX1262 SCK |
| **P0.30** | 30 | SPI_MOSI | 28 | SX1262 MOSI |
| **P0.29** | 29 | SPI_MISO | 27 | SX1262 MISO |
| **P0.26** | 26 | SPI_CS | 25 | SX1262 NSS |
| **P0.04** | 4 | IO4 | 32 | SX1262 NRESET, active low |
| **P0.09** (NFC1) | 9 | IO5 | 37 | SX1262 BUSY |
| **P0.10** (NFC2) | 10 | IO6 | 38 | SX1262 DIO1 |
| **P0.21** | 21 | IO3 | 31 | Front-end enable: CSD and CPS together |
| **P1.02** | 34 | IO2 | 30 | Boost converter enable (VD 001), **and** the base board's 3V3_S switch |

MeshCore, Meshtastic, Zephyr's connector map, and the schematics all agree on these.

Not connected to the MCU:

| SX1262 pin | Goes to |
|---|---|
| DIO2 | SKY66122 CTX, transmit/receive select, through 100 Ω and 1 nF |
| DIO3 | TCXO supply |

The front end's power detector output, VDET, reaches AIN1 only through R2, which is
marked not fitted.

### 4.2 Everything else

"Conn" is the 40-pin WisBlock connector pin.

| nRF52840 | Arduino number | WisBlock | Conn | Use |
|---|---:|---|---:|---|
| P1.03 | 35 | LED1 | 14 | Green LED, active high |
| P1.04 | 36 | LED2 | 15 | Blue LED, active high |
| P0.05 / AIN3 | 5 | AIN0 | 21 | Battery voltage, through a divider (§7.6) |
| P0.31 / AIN7 | 31 | AIN1 | 22 | Free. Header J11. Common choice for a button (§8.4) |
| P0.17 | 17 | IO1 | 29 | Free. Header J11, Slots A and B |
| P0.13 | 13 | I2C1_SDA | 19 | I²C, 4.7 kΩ pull-up on the base |
| P0.14 | 14 | I2C1_SCL | 20 | I²C, 4.7 kΩ pull-up on the base |
| P0.16 | 16 | TXD1 | 33 | UART. Header J10, Slots A and D |
| P0.15 | 15 | RXD1 | 34 | UART. Header J10, Slots A and D |
| P0.20 | 20 | TXD0 | 11 | UART, IO slot only |
| P0.19 | 19 | RXD0 | 12 | UART, IO slot only |
| P0.24 | 24 | I2C2_SDA | 35 | IO slot only, 4.7 kΩ pull-up on the base |
| P0.25 | 25 | I2C2_SCL | 36 | IO slot only, 4.7 kΩ pull-up on the base |
| P1.01 | 33 | SW1 | 10 | IO slot only |
| P0.28 / AIN4 | 28 | IO7 | 24 | IO slot only |
| P0.02 / AIN0 | 2 | IO8 / LED3 | 16 | IO slot only |
| P0.18 | 18 | RESET | 13 | Reset button |

"IO slot only" pins cannot be reached while the RAK13302 occupies the slot, since it
has no pass-through connector.

BOOT0 (connector pin 23) goes to a test point on the RAK3401 and not to the MCU.

These pins exist on the nRF52840 but do not leave the RAK3400: P1.05, P1.06, and
P1.10 through P1.15. On a RAK4631 they are the internal SX1262 (§5.9).

### 4.3 Naming traps

- **IO2 is P1.02, not P0.34.** Comments in MeshCore's `variant.h` and
  `RAK3401Board.cpp` say P0.34, which does not exist. The Arduino number 34 is
  32 + 2, meaning P1.02. The code is right.
- **WisBlock connector pins are not GPIO numbers.** An early MeshCore change treated
  connector pin 31 and others as GPIOs. The current code is correct, but the old
  discussion (MeshCore #1836, Meshtastic #9742) still says that CTX needs a GPIO and
  that DIO2 is not connected to it. The published schematics show DIO2 driving CTX.
- **UART numbering differs by source.** RAK's module pinout calls P0.15/P0.16
  "UART2" and P0.19/P0.20 "UART1". The base board calls them TXD1/RXD1 and
  TXD0/RXD0.
- **AIN0 means two things:** the WisBlock signal on P0.05, and the nRF52840's own
  analog input 0, which is P0.02.
- **RAK's RAK13302 pin table has errors**, in both datasheets:

  | Pin | Table says | Schematic says |
  |---:|---|---|
  | 5 | Not connected | **3V3**, always on. This powers the SX1262 |
  | 6 | 3V3_S | Not connected (R5 not fitted) |
  | 9 | Not connected | **EX_5V**, through diode D1 |
  | 10 | EX_5V | Not connected |

  RAK staff have confirmed that EX_5V goes to pin 9, VBUS.
- **The full-page VC schematic has shifted net labels.** It appears to connect EX_5V
  to USB+ and MISO to MOSI. It does not. Use the detail views, or the VD sheet.

## 5. LoRa radio

### 5.1 Signal path

```text
                                             SKY66122-11
SX1262 RFO ─▶ 20.6 dB pad ─▶ SAW FL1 ─▶ PA ──────┐
                                                 ├── filter ── J1
SX1262 RFI ◀──────────────── LNA ◀─ SAW FL2 ◀────┘
SX1262 DIO2 ───────────────────────▶ CTX
IO3 (P0.21) ───────────────────────▶ CSD + CPS
IO2 (P1.02) ─▶ SGM66051 boost ─▶ 5 V (VD 001)
```

### 5.2 SX1262 configuration

| Setting | Value | Basis |
|---|---|---|
| SPI | Mode 0, MSB first | SX1262. Up to 16 MHz by its datasheet; nRF52840 SPIM0–2 reach 8 MHz |
| TCXO on DIO3 | **1.8 V** | MeshCore and Meshtastic. The schematic does not name the TCXO part |
| DIO2 as RF switch | **Enabled, required** | Schematic |
| Regulator | **DC-DC** | L5 (15 µH) is fitted. Both projects use it |
| PA setting | SX1262 high-power PA, at most +22 dBm | §5.4 |
| Over-current limit | 140 mA | Both projects |
| Image calibration | 902–928 or 863–870 MHz | By band (§2.3) |
| Interrupt | DIO1 only | DIO2 and DIO3 are in use |

The SX1262 runs from the **always-on 3V3 rail**, not from 3V3_S. Turning IO2 off
removes the amplifier's 5 V but leaves the SX1262 powered and configured. It must be
put to sleep by command.

### 5.3 Front-end control

SKY66122-11 mode table, from its datasheet. The RAK13302 ties CSD and CPS together
on IO3:

| IO3 (CSD + CPS) | DIO2 (CTX) | Mode |
|---|---|---|
| High | Low | Receive, through the LNA |
| High | High | Transmit, through the PA |
| Low | Any | Shutdown |

- **There is no bypass.** Reception always uses the LNA, and transmission always uses
  the PA. Separate LNA and PA switches, as some boards have, are not possible here.
- The control pins need at least 1.6 V for high and no more than 0.3 V for low, and
  are rated to 3.6 V.
- The schematic has **no pull resistor** on either control line, although the
  Skyworks datasheet asks for one. The front end's state is undefined until firmware
  drives IO3. Drive it early.
- The datasheet guarantees the 1 µA shutdown current only with CSD, CTX, and CPS all
  low.
- Switching takes 1 µs into transmit and 3 µs into receive, so DIO2's own timing is
  sufficient. No GPIO is needed around a transmission.

A startup order that respects both datasheets:

1. Check UICR (§3.3).
2. Drive NSS high and IO3 low.
3. Drive IO2 high, and allow a few milliseconds for the 5 V rail to rise.
4. Reset the SX1262 through P0.04 and wait for BUSY to go low.
5. Configure the TCXO, regulator, calibration, and DIO2 switch control.
6. Drive IO3 high.

For shutdown, put the SX1262 to sleep, then drive IO3 low, then IO2 low (§9.2).

### 5.4 Transmit power

RAK's figures, for a 5 V supply:

| SX1262 setting (dBm) | Antenna power (dBm) | Peak current at 5 V (mA) | Battery current at 3.7 V (A), *calculated* |
|---:|---:|---:|---:|
| 22 | 30 | 1000 | 1.5 |
| 19 | 27 | 740 | 1.1 |
| 16 | 24 | 560 | 0.84 |
| 13 | 21 | 410 | 0.62 |
| 10 | 18 | 300 | 0.45 |
| 7 | 15 | 230 | 0.35 |
| 4 | 12 | 170 | 0.26 |
| 1 | 9 | 110 | 0.17 |

The battery column assumes a 90 % efficient boost converter.

**The net gain is only 8 dB** because the board first throws power away. The
resistors R22 (300 Ω), R23, and R24 (68 Ω each) form a **20.6 dB** attenuator
(*calculated*) between the SX1262 and the amplifier. The amplifier then adds about
33 dB. The attenuator protects the amplifier, whose input limit is +16 dBm, from
the SX1262's +22 dBm. **Do not remove or bypass the attenuator.** The unfitted
resistor R21 is not part of it: R21 bypasses only the SAW filter FL1 that follows.

Sources do not agree on the shape of the gain curve:

| Source | Gain over the SX1262 setting |
|---|---|
| RAK datasheet | 8 dB throughout |
| Meshtastic, RAK3401 build | 7–9 dB, 9 dB over most of the range, 8 dB at the top |
| Meshtastic, Raspberry Pi configuration for the same module | 8–12 dB, 12 dB at settings of 11–18, 8 dB at the top |

All three agree at full power. At a setting of 18 they span 26 to 30 dBm, so
intermediate levels need a measurement (§16).

MeshCore exposes the raw SX1262 setting, so its "22 dBm" is about 30 dBm at the
antenna. Meshtastic takes the antenna power and subtracts the gain.

**Regulatory limits.** They apply to the antenna power, plus antenna gain where the
rules say so. The FCC grant for the RAK13302 (2AF6B-13302, August 2026) lists peak
conducted power of 0.2897 W (24.6 dBm) at 902.3–914.9 MHz and 0.2831 W (24.5 dBm) at
903–914.2 MHz, which is **below** what the hardware can produce. It also requires
20 cm of separation from people and restricts antennas to those in the filing.

**Heat.** At 30 dBm the front end takes 640 mA from 5 V, so about 2.2 W becomes heat
while transmitting (*calculated*). Skyworks tested its temperature rating at 30 dBm
with a 30 % duty cycle.

### 5.5 When the amplifier does not engage

This is the most common complaint about the module. If the amplifier is unpowered or
disabled, the signal still passes the 20.6 dB attenuator and then leaks through a
switched-off part. The result is far weaker than a bare SX1262, while everything on
the SX1262 looks normal: it initializes, transmits, and raises TxDone.

Reported cases include 34–49 dB below a 22 dBm board, and one Raspberry Pi setup that
gained 54 dB when the two enable lines were finally held high.

Known causes:

| Cause | Applies to |
|---|---|
| IO3 or IO2 not driven high | All |
| No battery, or a weak one | VD 001, VC on internal supply |
| Powered from USB or battery without 5 V on the module's own connector | VD 002, VC on external supply |
| Battery sag under load. One user saw it below about 3.6–3.7 V | VD 001, VC on internal supply |
| 5 V dropout while solar charging starts. One user's report, avoided by an external supply | VC |
| Firmware lowering its power setting. Some Meshtastic builds subtracted the gain again after each radio recovery, fixed in #11782 (September 2026) | Affected Meshtastic builds |

**Not every report is explained.** One user with three VC kits, and one with a **VD
001** on a 4.2 V bench supply, saw no amplification with Meshtastic 2.7.26. The
latter measured a constant 30–35 mA during a 467 ms transmission. RAK moved that case
to private support, and no cause was published.

**Supply current is the simplest check.** A full-power transmission draws more than
1 A from the battery. If the current barely moves, the amplifier is off: measure the
5 V rail, then IO2, then IO3.

### 5.6 Receiving

- The LNA adds about 16 dB with a 2.6 dB noise figure. The SAW filter comes before
  the LNA's input and costs about 2 dB.
- **RSSI and noise-floor readings are higher than on a bare SX1262** by roughly the
  net gain. Reports for this kit range from -84 to -102 dBm. Any fixed threshold,
  such as a listen-before-talk limit, needs an offset or a measured noise floor.
- **It overloads sooner than a bare SX1262.** The LNA's input compression point is
  -10 dBm. RAK's engineers confirmed that nearby transmitters in the band can
  desensitize it, and described the module as designed for end nodes.
- RAK's sensitivity figures at 125 kHz: SF7 -125, SF8 -128, SF9 -133, SF10 -134,
  SF11 -137, SF12 -140 dBm.

**SX1262 boosted gain.** MeshCore enables it by default on this board. Some users
report that turning it off *improved* reception behind this LNA. Others saw no
difference.

**AGC lockup.** A strong signal can leave the SX1262's automatic gain control stuck
at low gain, which makes the receiver deaf until it is restarted. This is a chip
behavior, not specific to this board. Two undocumented register changes prevent it:

| Register | Change | Origin |
|---|---|---|
| 0x8B5 | Set bit 0 | Heltec. Used by MeshCore and Meshtastic |
| 0x8A3 | AND with 0x01 | ST's driver for the STM32WL, which contains the same radio |

One MeshCore contributor's bench test included this kit. Without a change it locked
in 71 of 72 attempts, and with either change in 0 of 72. With a strong signal on a
nearby frequency, it received 67 of 96 weak packets with 0x8A3 and 17 of 96 with
0x8B5. That is one unit and one test. Both registers return to their defaults after
any SX1262 sleep, including warm sleep.

There are also reports, without a cause, of units that gradually lose reception
(MeshCore #3937).

### 5.7 Receive power and duty cycling

The front end draws 6.5 mA at 5 V whenever IO3 is high and it is not transmitting.
That is about 10 mA from a 3.7 V battery (*calculated*), more than the SX1262's own
receive current.

The SX1262's built-in receive duty cycle does not control IO3. The LNA therefore
**stays on while the SX1262 sleeps**, which removes much of the saving. Switching IO3
from the MCU in step with the SX1262 would be necessary to avoid that, and no
project does it.

### 5.8 Antennas

| Connector | On | For |
|---|---|---|
| J1, at the module edge | RAK13302 | **LoRa** |
| Next to the "BLE ▸" mark | RAK3400 | **Bluetooth, 2.4 GHz** |

Both are the same kind of miniature connector. The kit includes one Bluetooth
antenna and two alternative LoRa antennas: a flat PCB antenna, and a rubber antenna
with an SMA adapter cable.

RAK warns that operating without an antenna can damage the RF section. The front
end itself is rated to survive a 10:1 mismatch at 30 dBm.

### 5.9 Using a RAK4631 in place of the RAK3401

A RAK4631 also works with the RAK13302. Its internal SX1262 is on separate pins and a
separate SPI bus, and it idles in standby if firmware ignores it, which wastes power.

The two cores cannot be told apart by USB ID or bootloader. MeshCore probes for the
internal radio at boot and puts it to sleep if found:

| Signal | Pin |
|---|---|
| NSS, SCK, MOSI, MISO | P1.10, P1.11, P1.12, P1.13 |
| BUSY, DIO1 | P1.14, P1.15 |
| NRESET | P1.06 |
| RF switch supply | P1.05 |

On a RAK3401 those pins are unconnected. Use a pull-up on BUSY and a timeout, as
MeshCore does, because nothing drives it.

## 6. Boot and flashing

### 6.1 Bootloader

RAK ships its RAK4631 bootloader, a build of the Adafruit nRF52 UF2 bootloader with
SoftDevice S140 6.1.1.

| Item | Value |
|---|---|
| UF2 drive name | `RAK4631` |
| UF2 board ID | `WisBlock-RAK4631-Board` |
| UF2 family | `0xADA52840` |
| USB ID in the bootloader | 239A:0029 (with UF2 drive), 239A:002A (serial only) |
| USB ID used by Arduino applications | 239A:8029 |
| Application start | `0x26000` |
| Bootloader | `0xF4000` in RAK's 0.4.3 source |
| MBR parameters, bootloader settings | `0xFE000`, `0xFF000` |

The core announces itself as a RAK4631 everywhere, so a flashing tool **cannot tell a
RAK3401 from a RAK4631**. Firmware for the wrong one will load and run without a
working radio.

The OTAFIX project publishes a bootloader with a separate `wiscore_rak3401` build. A
user report shows version 0.9.2-OTAFIX2.3 running on this kit.

### 6.2 Entering the bootloader

- **Press RESET twice quickly.** This works whatever the firmware is doing.
- Open the USB serial port at 1200 baud, if the running firmware supports it.
- From firmware, set `GPREGRET` and reset, as with any Adafruit nRF52 bootloader.

There is **no bootloader button**. RAK's build assigns its two button functions to
P0.08, which is not connected. BOOT0 on header J10 has no effect with this core.

### 6.3 SWD

A row of five unpopulated holes on the RAK3401 (J2). Pin 1 is the square pad.

| Pin | Signal |
|---:|---|
| 1 | 3V3 |
| 2 | SWDIO |
| 3 | SWCLK |
| 4 | GND |
| 5 | RST |

The MCU is a standard nRF52840 target for J-Link, OpenOCD, pyOCD, and probe-rs.

- Pin 1 is the base board's 3V3 rail, while the SWD pins run from the MCU's own VDD.
  They are both 3.3 V only when `REGOUT0` is set.
- **A full chip erase clears UICR** (§3.3) as well as the bootloader and SoftDevice.
  RAK publishes a combined `.hex` for recovery.

## 7. Power

The RAK19007 is described in more detail, including its two switch revisions, in the
[RAK11720 reference](rak-wisblock-rak11720-hardware.md) (§8). This section covers
what matters with this core and radio.

### 7.1 Power tree

```text
USB VBUS ─D2─┐
Solar P2 ─D4─┼─ VBUS_D ─┬─ TP4054 charger ─▶ VBAT ◀─▶ battery P1
IO slot  ─D7─┘          │                     ├─▶ nRF52840 VDDH ─▶ its own 3.3 V
(EX_5V, VC and VD 002)  │                     ├─▶ user LEDs
                        │                     ├─▶ SGM66051 ─▶ 5 V ─▶ SKY66122 (VD 001)
                        │                     │   enabled by IO2
                        │                     └─ Q3, off while VBUS_D is present
                        └─D8─▶ VCC ◀──────────────┘
                               └─▶ SGM6036 buck ─▶ 3V3 ─┬─▶ SX1262, I²C pull-ups
                                                        └─▶ switch, IO2 ─▶ 3V3_S
```

**The MCU and the amplifier always run from the battery net**, even with USB
connected. USB power reaches them only through the 350 mA charger.

### 7.2 IO2 controls two things

On a VD 001 module, **IO2 switches both the 5 V boost converter and the sensor
rail**. They cannot be controlled separately.

- Turning off the sensors also turns off the amplifier, which stops reception as well
  as transmission. IO2 must stay high whenever the radio is in use.
- Any library that toggles IO2 breaks the radio. RAK's RAK12035 soil-sensor library
  does, and both projects work around it.
- On a VC board, the published schematic ties the converter's enable to VBAT (R27)
  and leaves IO2 disconnected from it (R28 not fitted). IO2 then switches only the
  sensors, and only IO3 can shut down the amplifier. MeshCore's comments describe the
  VD wiring.

### 7.3 Power sources by variant

| Source | VD 001 (battery) | VD 002 (external 5 V) |
|---|---|---|
| Battery on P1 | **Full function** | MCU and SX1262 run; **amplifier off** |
| USB or solar only | MCU runs; **1 W transmission not possible** | MCU and SX1262 run; **amplifier off** |
| USB or solar, plus battery | Full function, and charges | Amplifier off |
| 5 V on the module's connector | No connector | **Full function**, powers the whole stack, and charges |

- "Amplifier off" includes the LNA, so **reception is lost as well**, apart from very
  strong signals.
- RAK specifies 5 V at 1.5 A for the external supply, and says that it can be used
  together with USB.
- Without a battery, a full-power transmission asks for about 1.5 A from a 350 mA
  charger. Expect the battery net to collapse and the MCU to reset. For bench work on
  USB alone, keep the transmit power low.
- While charging, full-power transmissions draw about four times what the charger
  supplies. Above roughly 20 % airtime the battery drains even with USB connected
  (*calculated*).

### 7.4 Battery requirements

- One Li-ion or LiPo cell. The charger's 4.2 V is fixed, so LiFePO₄ cannot be charged
  by this board.
- It must deliver **about 1.5–1.8 A** in bursts at low charge (*calculated*). The
  boost converter's own switch limit is 2.15 A minimum, 2.7 A typical.
- Small, old, or cold cells sag under that load. Lowering the transmit power as the
  battery empties is an effective remedy: 3 dB less saves about a quarter of the
  current. One user did this in steps starting at 3.95 V.
- The base board's RAK datasheet specifies "at least 500 mA" of discharge current.
  That predates this module and is not enough.

**Check the polarity.** There is no reverse-battery protection, and JST-PH packs are
not standardized. On P1, positive is the contact nearest the USB-C connector. At
least one owner of this kit damaged a base board this way.

### 7.5 Deep discharge

The board has **no undervoltage cutoff**, and the kit does not always recover from an
empty battery. One user twice found that a repeater stayed dead after its battery
recharged from 3.2 V to about 4 V, until RESET was pressed (MeshCore #3883).

For unattended use:

- Stop transmitting and enter System OFF well before the battery reaches the point
  where the supplies sag. MeshCore's optional code uses 3.3 V.
- Wake from System OFF on LPCOMP, on AIN3 (P0.05). A reference of 5/8 VDD corresponds
  to a battery voltage of 3.44 V with VDD at 3.3 V, and 3.13 V with VDD at 3.0 V
  (*calculated*).
- MeshCore has this code for the RAK3401, but `NRF52_POWER_MANAGEMENT` is **not
  defined** in its build. Meshtastic enables its equivalent only in the RAK10729
  build.
- An external voltage supervisor on the reset line, or a protection circuit with a
  high cutoff, covers the case that firmware cannot.

### 7.6 Battery voltage

AIN0 (P0.05, nRF AIN3) reads the battery through 1 MΩ and 1.5 MΩ on the base board.
Unlike some other cores, the RAK3401 adds no second divider.

```text
V(P0.05) = VBAT × 1.5 / 2.5 = 0.6 × VBAT
VBAT     = 1.667 × V(P0.05)
```

| VBAT | P0.05 |
|---:|---:|
| 4.2 V | 2.52 V |
| 3.7 V | 2.22 V |
| 3.3 V | 1.98 V |

- Use gain 1/6 with the internal 0.6 V reference (3.6 V full scale), or gain 1/5
  (3.0 V full scale).
- **Use the longest acquisition time, 40 µs.** The divider's source impedance is
  600 kΩ, with no capacitor at the pin. Nordic allows up to 800 kΩ at 40 µs, but only
  10 kΩ at 3 µs, the Arduino core's default.
- The firmware projects compensate for low readings with a larger factor: 1.73 in
  Meshtastic and an effective 1.711 in MeshCore, instead of 1.667. Those factors
  belong to their sampling settings. **Do not combine them with a 40 µs acquisition.**
- Do not sample during a transmission or just after one. The battery sags by a
  significant amount.
- The divider draws about 1.7 µA and cannot be turned off.

### 7.7 LEDs

| LED | Pin | Control |
|---|---|---|
| Green | P1.03 | Active high |
| Blue | P1.04 | Active high |
| Red | — | Charger only, not connected to the MCU |

## 8. Slots, headers, and conflicts

The radio uses the shared SPI bus and most of the WisBlock IO signals, so **many
WisBlock modules cannot be used with it**.

### 8.1 Sensor slots

| Slot | Position | Pin 10 | Pin 12 | UART1 | Conflict |
|---|---|---|---|---|---|
| **A** | Top | IO2 | IO1 | Yes | IO2 must stay high |
| **B** | Top | IO1 | IO2 | No | IO2 must stay high |
| **C** | Bottom | **IO4** | **IO3** | No | Radio reset, amplifier enable |
| **D** | Bottom | **IO6** | **IO5** | Yes | Radio interrupt, BUSY |

- **I²C-only modules** that leave pins 10 and 12 alone work in any slot.
- **SPI modules do not work.** Every slot shares the radio's chip select, P0.26. This
  rules out the RAK15001 flash module, as RAK staff have confirmed.
- **Do not put a GNSS module in Slot D.** A RAK12500 there drives its 1PPS output onto
  BUSY and shares the radio's interrupt line. A user traced intermittent radio
  failure to exactly this (MeshCore #3738). Slot D is where RAK's base-board guide
  suggests placing GNSS modules.
- **Use Slot A for GNSS.** It has the UART, and 1PPS arrives on IO1 (P0.17). The
  module's reset is then on IO2, which is held high anyway.
- WisBlock e-paper modules share the SPI pins and IO4 with the radio.

RAK's WisMap tool checks combinations before you buy.

### 8.2 Headers

All are unpopulated 2.54 mm holes. Pin 1 is the square pad.

| Pin | J10 | J11 | J12 |
|---:|---|---|---|
| 1 | BOOT0, no function | AIN1, P0.31 | VDD, 3.3 V |
| 2 | GND | IO1, P0.17 | GND |
| 3 | TXD1, P0.16 | **IO2, P1.02** | SCL, P0.14 |
| 4 | RXD1, P0.15 | VBAT | SDA, P0.13 |

J12 matches the pin order of the RAK1921 OLED.

### 8.3 I²C

SDA is P0.13 and SCL is P0.14, with 4.7 kΩ pull-ups to the always-on supply. There are
no I²C devices on any of the three boards. The pull-ups keep feeding a module whose
3V3_S supply has been turned off.

### 8.4 Button

None is fitted. The usual addition is a momentary switch from **AIN1 (P0.31, J11
pin 1) to ground**, with the internal pull-up enabled. MeshCore's companion builds
use that pin. Meshtastic leaves the pin configurable.

## 9. Power consumption

### 9.1 Published figures

| Condition | Current | Source |
|---|---:|---|
| RAK3401 alone, sleep | 2.0 µA | RAK datasheet |
| RAK3401, Bluetooth transmit at 4 dBm | 9 mA | RAK datasheet |
| RAK3401, Bluetooth receive at 2 Mbps | 11.5 mA | RAK datasheet |
| RAK13302, receiving | 12 mA at 5 V | RAK datasheet |
| Front end alone, receiving | 6.5 mA at 5 V | Skyworks |
| Boost converter, no load | 20 µA | SGMICRO |
| Whole kit after shutdown, IO2 and IO3 left high | 9.6 mA | MeshCore #4217, one user |
| Whole kit after shutdown, IO2 and IO3 low | Under 0.4 mA, the meter's limit | MeshCore #4217, same user |

### 9.2 Reaching a low sleep current

1. Put the SX1262 to sleep by command. It is on an always-on rail.
2. **Drive IO3 low**, which shuts down the front end.
3. **Drive IO2 low**, which turns off the boost converter (VD 001) and the sensors.
4. Hold NSS high, so that the SX1262 does not wake.
5. Then enter System OFF. **The nRF52840 holds its outputs in System OFF**, so
   anything left high stays on.

Lower IO3 before IO2, so that the front end's control pins are not driven while its
supply is absent.

## 10. Bluetooth LE

Standard nRF52840. The antenna is external (§5.8), so range is poor until one is
connected. RAK specifies up to +4 dBm. The chip itself supports +8 dBm.

## 11. Comparison of existing firmware

Checked at MeshCore `0ec9083` (2026-12-10) and Meshtastic `30ff12e` (2026-12-27).

| | MeshCore `variants/rak3401` | Meshtastic `rak3401_1watt` |
|---|---|---|
| Radio pins | As §4.1 | As §4.1 |
| IO3 | High at boot | High at radio start, low in sleep |
| IO2 | High at boot, and kept high | High at boot, low in deep sleep |
| DIO2 as RF switch | Yes | Yes |
| TCXO | 1.8 V. Retries without it on failure | 1.8 V |
| Transmit power | Raw SX1262 setting, default 22 | Antenna power, converted by a 22-point table |
| Current limit | 140 mA | 140 mA |
| 0x8B5 change | Yes | Yes |
| Battery factor | 1.711 effective, 3.6 V full scale | 1.73, 3.0 V full scale |
| Low-battery shutdown | Written, not compiled in | Only in the RAK10729 build |
| Shutdown | **Leaves IO2 and IO3 high.** Fix proposed in #4217 | Turns both off |
| Internal radio of a RAK4631 | Detected and put to sleep | Not handled |
| Button | AIN1, in companion builds | Configurable |

The two agree on every pin and on the radio configuration.

## 12. Software support

| Project | Status |
|---|---|
| **Meshtastic** | Supported: `rak3401-1watt`. Factory firmware on the kit |
| **MeshCore** | Supported: repeater, room server, companion, sensor, and KISS modem builds |
| **Zephyr** | Board `rak3401` and shield `rakwireless_rak19007` exist. **No RAK13302 shield**, so the radio needs a custom overlay |
| **RAK Arduino BSP** | Use the RAK4631 board. RAK's LoRa examples target the RAK4631's internal radio and do not apply |
| **Rust** | nRF52840 has mature support in Embassy, probe-rs, and TrouBLE. The radio is an ordinary SX1262 with one extra enable pin |

Zephyr's default partition table puts MCUboot at address 0 and expects SWD. It does not
fit the factory bootloader.

## 13. Mechanical

| Item | Value |
|---|---|
| RAK19007 | 60 × 30 mm |
| RAK3401 | 20 × 30 mm |
| RAK13302 | 35 × 25 mm, 1.0 mm PCB, **overhangs the end of the base** |
| RAK13302 mounting holes | Two of 2.8 mm, 21 mm apart, plus three of 1.5 mm for M1.2 screws |
| Operating temperature | -40 to +85 °C (RAK13302) |

Fit all the RAK13302's screws. It carries its high-current supply through a 0.4 mm
pitch board-to-board connector.

## 14. Quirks at a glance

| Quirk | Section |
|---|---|
| "22 dBm" is 30 dBm | §5.4 |
| Amplifier failure is silent and looks like a working radio | §5.5 |
| Radio BUSY and interrupt on NFC pins | §3.3 |
| Chip erase drops I/O to 1.8 V | §3.3 |
| IO2 powers both the amplifier and the sensors | §7.2 |
| VC and VD wire the boost enable differently | §2.2, §7.2 |
| VD modules cannot change their power source | §7.3 |
| MCU runs from the battery net, not from 3V3 | §3.2 |
| RSSI and noise floor read high | §5.6 |
| LNA defeats the SX1262's receive duty cycling | §5.7 |
| Slot D breaks the radio when a GNSS module is fitted | §8.1 |
| No SPI module can be added | §8.1 |
| The board calls itself a RAK4631 | §6.1 |
| RAK's RAK13302 pin table is wrong for four pins | §4.3 |

## 15. Suggested bring-up order

1. Fit both antennas. Connect a charged Li-ion cell after checking its polarity.
2. Read `REGOUT0`, `NFCPINS`, and `PSELRESET`.
3. Blink P1.03, then read the battery with a 40 µs acquisition and compare it with a
   meter.
4. Drive IO2 high and measure 5.0 V on the RAK13302 (across C33 or C34).
5. Read the SX1262's status over SPI. Confirm that BUSY and DIO1 both change.
6. Receive a known signal, with IO3 low and then high. The difference shows whether
   the LNA works.
7. Transmit at a low setting through an attenuator into a power meter, while
   watching the supply current. Raise the power in steps.
8. Measure sleep current with IO2 and IO3 low.

## 16. Open questions for hardware

- Antenna power against SX1262 setting, particularly below 22, where the sources
  differ by up to 4 dB
- The battery voltage at which a VD 001 module stops producing full power
- Why a VD 001 module on a bench supply failed to amplify (§5.5), and whether
  shipped VD boards match the published schematic
- The state of IO3 and the front end between reset and firmware start
- Whether DIO2 stays low while the SX1262 sleeps, which decides the front end's mode
  if IO3 is left high
- The rise time of the 5 V rail after IO2 goes high
- Actual ADC readings against battery voltage at a 40 µs acquisition
- Which base-board revision is fitted
- Whether a VC board really leaves its boost converter on, as its schematic shows
- Whether the REG0 inductor is present in the RAK3400
- Sleep current of the complete kit
- Which bootloader version the kit ships with. Read `INFO_UF2.TXT`

## 17. Sources

### Schematics

- RAK13302, version VD:
  <https://res.rakwireless.com/ext/images.docs.rakwireless.com/wisblock/rak13302/datasheet/rak13302-schematic-vd.svg>
- RAK13302, version VC:
  <https://res.rakwireless.com/ext/images.docs.rakwireless.com/wisblock/rak13302/datasheet/rak13302-schematic.svg>
- RAK3401:
  <https://res.rakwireless.com/ext/images.docs.rakwireless.com/wisblock/rak3401/datasheet/schematic.svg>
- RAK19007 power sheet:
  <https://images.docs.rakwireless.com/wisblock/rak19007/datasheet/power-schematic.png>
- RAK19007 slots sheet:
  <https://images.docs.rakwireless.com/wisblock/rak19007/datasheet/slots-schematic.png>

### Vendor documentation

- Kit overview:
  <https://docs.rakwireless.com/product-categories/meshtastic/wismesh-starter-kit-rak3401/overview/>
- Kit quick start:
  <https://docs.rakwireless.com/product-categories/meshtastic/wismesh-starter-kit-rak3401/quickstart/>
- RAK13302 datasheet, VD:
  <https://docs.rakwireless.com/product-categories/wisblock/rak13302/datasheet-vd/>
- RAK13302 datasheet, VC:
  <https://docs.rakwireless.com/product-categories/wisblock/rak13302/datasheet/>
- RAK3401 datasheet:
  <https://docs.rakwireless.com/product-categories/wisblock/rak3401/datasheet/>
- RAK3401 bootloader update:
  <https://docs.rakwireless.com/product-categories/wisblock/rak3401/bootloader-update/>
- RAK19007 datasheet:
  <https://docs.rakwireless.com/product-categories/wisblock/rak19007/datasheet/>
- WisMap module compatibility tool: <https://wismap.rakwireless.com/>
- RAK13302 3D model:
  <https://downloads.rakwireless.com/3D_File/WisBlock/3D_RAK13302.stp>
- FCC filings: <https://fccid.io/2AF6B-13302> and <https://fccid.io/2AF6B-RAK3400>

### Component datasheets

- SKY66122-11, 204782G:
  <https://www.skyworksinc.com/-/media/SkyWorks/Documents/Products/2901-3000/SKY66122-11_204782G.pdf>
- SGM66051:
  <https://www.sg-micro.com/rect/assets/eda31bac-7dd0-47c6-8b39-d7f833382093/SGM66051.pdf>

### Source code

- MeshCore:
  <https://github.com/meshcore-dev/MeshCore/tree/main/variants/rak3401>
- Meshtastic:
  <https://github.com/meshtastic/firmware/tree/develop/variants/nrf52840/rak3401_1watt>
- Meshtastic gain table:
  <https://github.com/meshtastic/firmware/blob/develop/src/configuration.h>
- Zephyr RAK3401 board:
  <https://github.com/zephyrproject-rtos/zephyr/tree/main/boards/rakwireless/rak3401>
- Zephyr RAK3400 module, with the pinout from the FCC user guide:
  <https://github.com/zephyrproject-rtos/zephyr/blob/main/dts/vendor/rakwireless/rak3400.dtsi>
- RAK bootloader source and binaries:
  <https://github.com/RAKWireless/WisBlock/tree/master/bootloader/RAK4630>
- OTAFIX bootloader:
  <https://github.com/oltaco/Adafruit_nRF52_Bootloader_OTAFIX>

### Issues

- Front-end control:
  <https://github.com/meshcore-dev/MeshCore/pull/1836>,
  <https://github.com/meshtastic/firmware/pull/9742>
- No separate LNA and PA control:
  <https://github.com/meshcore-dev/MeshCore/issues/3796>
- Amplifier not engaging:
  <https://github.com/meshtastic/firmware/issues/11089>,
  <https://github.com/meshtastic/firmware/issues/10979>
- Repeated gain subtraction:
  <https://github.com/meshtastic/firmware/pull/11782>
- Low battery and transmit power:
  <https://github.com/meshcore-dev/MeshCore/issues/1697>
- No recovery after deep discharge:
  <https://github.com/meshcore-dev/MeshCore/issues/3883>
- GNSS in Slot D:
  <https://github.com/meshcore-dev/MeshCore/issues/3738>
- AGC lockup registers:
  <https://github.com/meshcore-dev/MeshCore/issues/4172>
- Gradual loss of reception:
  <https://github.com/meshcore-dev/MeshCore/issues/3937>
- Noise floor:
  <https://github.com/meshcore-dev/MeshCore/issues/2045>,
  <https://github.com/meshtastic/firmware/issues/12292>
- Shutdown current:
  <https://github.com/meshcore-dev/MeshCore/pull/4217>
- RAK4631 with a RAK13302:
  <https://github.com/meshcore-dev/MeshCore/pull/3613>

### Forum threads

- VD 001 amplifier not engaging: <https://forum.rakwireless.com/t/17735>
- Kit amplifier not engaging: <https://forum.rakwireless.com/t/17383>
- Enable lines on a Raspberry Pi: <https://forum.rakwireless.com/t/17123>
- Schematic errors: <https://forum.rakwireless.com/t/17387>,
  <https://forum.rakwireless.com/t/17895>
- No flash fitted, and use with a RAK4631: <https://forum.rakwireless.com/t/17289>
- External flash: <https://forum.rakwireless.com/t/17349>
- Receive overload: <https://forum.rakwireless.com/t/17964>
- External 5 V together with USB: <https://forum.rakwireless.com/t/17292>
- Weak transmission while solar charging: <https://forum.rakwireless.com/t/16717>
- Reversed battery: <https://forum.rakwireless.com/t/18196>
