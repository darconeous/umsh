# Seeed Studio SenseCAP MeshTracker X1 Hardware Reference

This document describes the **SenseCAP MeshTracker X1**, a sealed, card-sized
tracker built on the nRF52840, Semtech's LR2021 radio, and Airoha's dual-band
AG3335M GNSS receiver, for anyone writing firmware for it.

**Seeed does not publish a schematic.** What it does publish is a pin table, a
block diagram, an exploded view, and a battery certification report. The rest
of this document comes from:

- Component datasheets
- Seeed's bootloader source
- The board definitions in Meshtastic, MeshCore, ZephCore, SoftRF, skyblip,
  gregario-hrm, cb-tfc, and paraglidingBeacon
- Test results that those projects' authors have published

Every statement has one of these behind it:

- **Unmarked** or **(vendor)**: published by Seeed or by the component's maker
- **(measured)**: someone observed it on a real X1, or on another board where the
  text says so, and published the result. None of these measurements were made
  for this document
- **(code)**: working firmware assumes it. The ports copy from each other, so
  several of them agreeing is weak evidence (§14)
- **(analysis)**: worked out from datasheets and the facts above

Source revisions are listed in §18, and open questions in §17.

> **Before you flash anything**
>
> - There is **no reset button, no exposed debug port, and no removable
>   battery**. Read §11 first.
> - The bootloader expects **SoftDevice S140 7.3.0**, with applications starting
>   at `0x27000`. An image linked for S140 6.1.1 (`0x26000`) overwrites the end
>   of the SoftDevice.
> - The X1 is **not a T1000-E**. They share a USB ID and many pin numbers, but
>   several GPIOs do different jobs (§2.3).

---

## 1. Summary

- nRF52840: Cortex-M4F at 64 MHz, 1 MiB flash, 256 KiB RAM, Bluetooth LE
- Semtech **LR2021** (not an SX126x or LR11xx), 863–928 MHz, TCXO, no RF switch
- Airoha **AG3335M** GNSS, L1 + L5, 115200 baud, **1 Hz maximum**
- GigaDevice GD25Q64E 8 MiB QSPI flash on its own power switch
- YSN8900 real-time clock on its own I²C bus and power switch
- Goertek SPA06-003 barometer, TI DRV2605L haptic driver with an LRA motor,
  buzzer
- One RGB LED, one button, no display
- 1100 mAh **high-voltage** (4.4 V) lithium polymer cell, not user-replaceable
- USB-C for charging and data
- IMU and magnetometer: planned for, **not fitted**
- 90 × 57 × 8 mm, 45 g, IP66, internal antennas

| Function | Pin | Notes |
|---|---|---|
| **LR2021** SCK / MOSI / MISO | P0.11 / P1.09 / P1.08 | SPI mode 0, 16 MHz maximum |
| LR2021 NSS | P0.12 | |
| LR2021 NRESET | P1.10 | Active low |
| LR2021 BUSY | P0.07 | High = busy |
| LR2021 IRQ | P1.01 | **Chip pin DIO8** |
| **GNSS** UART, nRF TX → GNSS | P0.13 | 115200 8N1 |
| GNSS UART, GNSS → nRF RX | P0.14 | |
| GNSS main power | P1.11 | Active high |
| GNSS backup (RTC) power | P1.13 | Active high |
| GNSS reset | P0.08 | **Active high**; missing from Seeed's documents (§6.2) |
| GNSS `Sleep_INT` | P0.30 | High while running |
| GNSS `RTC_INT` | P0.29 | Idle low; high pulse wakes the receiver |
| GNSS PPS | P0.04 | Input, no pull |
| **Sensor I²C** SDA / SCL | P1.15 / P1.14 | 0x77 barometer, 0x5A haptic driver |
| Sensor, haptic, and buzzer power | P1.07 | Active high |
| Haptic driver EN | P1.05 | Active high; a logic enable, not a supply |
| Buzzer | P0.25 | PWM; needs P1.07 high |
| **RTC I²C** SDA / SCL | P0.26 / P0.27 | 0x32 |
| RTC power | P0.09 | Active high; **NFC pin** (§3.3) |
| RTC output | P0.31 | Function not documented (§9) |
| **QSPI** SCK / CS | P0.19 / P0.20 | |
| QSPI IO0 / IO1 / IO2 / IO3 | P0.21 / P0.22 / P0.23 / P1.00 | |
| QSPI flash power | P0.15 | Active high |
| **LED** red / green / blue | P0.03 / P0.24 / P0.28 | Active high |
| **Button** | P0.06 | **Active high**; use the internal pull-down |
| **Battery** sense | P0.02 (AIN0) | 2:1 divider |
| Battery divider enable | P1.06 | Active high |
| USB power detect | P0.05 | Prefer the SoC's VBUS detector (§4.3) |
| Charge status | P1.03 | Low = charging; needs a pull-up |
| Second charger status | P1.04 | **Not "charge complete"** (§4.3) |
| nRESET | P0.18 | Driven by the button-and-USB gate (§11.1) |

Pin numbers are Seeed's, except P0.08 and P0.18, which come from firmware.
**Seeed's documents give no active levels.** Those, the pulls, and the divider
ratio are **(code)**, except that the LED and button levels have been confirmed on
hardware (§7). The sources agree except where §15 says otherwise.

## 2. Versions and identification

### 2.1 Models

| Product | SKU | Ships with |
|---|---|---|
| MeshTracker X1 for Meshtastic | 100093876 | Meshtastic |
| MeshTracker X1 for MeshCore | 100019795 | MeshCore |

- No source describes a hardware difference between the two, and none states
  that they are identical.
- The CE certificate also lists an "X1 Pro" and a "SenseCAP LoRaWAN Tracker"
  X1-A and X1-B. Nothing else about them is public.
- Seeed's render of the main board is marked `MeshTracker X1 v1.0`. No other PCB
  revision is known.
- The `-v1` in the factory bootloader's Board-ID is not a hardware revision. Two
  different bootloader variants both use it (§11.2).

### 2.2 The missing motion sensors

Seeed's current documents mention a "future version" with an IMU. Its first block
diagram, still online, names the parts and marks them DNP (do not populate):

| Part | Address | Interrupt |
|---|---|---|
| LSM6DSOW 6-axis IMU | 0x6A | P1.02 |
| BMM350 3-axis magnetometer | 0x14 | P1.12 |

Both would sit on the sensor I²C bus behind P1.07. A bus scan of one retail unit
found neither **(measured)**. Treat P1.02 and P1.12 as unconnected, and probe for
the parts at run time if you want one image to cover a later version.

### 2.3 Telling it from a T1000-E

Both boards use an nRF52840, an AG3335-family receiver, and USB ID `2886:0057` in
the bootloader. The bootloader checks an update file's USB ID but not its board,
so **an X1 accepts a T1000-E bootloader update**. An image that mistook an X1 for
a T1000-E has already caused a boot loop (paraglidingBeacon issue #8).

- In the bootloader, read `INFO_UF2.TXT`. The Board-ID starts with
  `nRF52840-MeshTracker-X1`.
- In firmware, **ask the radio first**. Both boards wire the radio's SPI, NSS,
  NRESET, and BUSY to the same pins, and both radios accept `GetVersion`
  (0x0101). The LR2021 sends **two** status bytes before the version (`01 18`); the
  T1000-E's LR1110 sends one. Reading the X1's reply one byte too early is what
  caused that boot loop.
- Do not start with an I²C scan. On a T1000-E, the X1's sensor bus pins (P1.15 and
  P1.14) are the GNSS receiver's reset lines.

## 3. MCU

### 3.1 Supply and DC/DC

- The render shows a test pad marked `3V0`, so the logic rail is probably about
  **3.0 V, not 3.3 V** **(analysis)**. No one has published a measurement. Names
  like `PIN_3V3_EN` in firmware are not evidence.
- The regulator is not identified. Whether the nRF52840 runs in normal or
  high-voltage (VDDH) mode is not known either; the pad suggests normal mode with
  an external regulator.

| Regulator stage | Status |
|---|---|
| REG1 DC/DC | MeshCore and ZephCore enable it on shipping units, so the inductor is very probably fitted **(analysis)** |
| REG0 DC/DC | Leave off. ZephCore enables it; gregario deliberately does not. It has no effect in normal-voltage mode |

Nordic warns that enabling a DC/DC stage without its external filter stops the
device from working, debug access included. On this sealed board that is not an
experiment to try.

### 3.2 Clocks

- 32.768 kHz crystal on P0.00/P0.01 **(analysis)**. No vendor document mentions
  it, but most ports select it, and one unit ran BLE on it for 32 hours
  **(measured)**.
- The 32 MHz crystal is required for BLE. The LR2021 has its own TCXO.

### 3.3 UICR settings this board needs

| Setting | Why |
|---|---|
| `NFCPINS` = GPIO | P0.09 is an NFC antenna pin by default, and it switches the RTC's power |
| `PSELRESET` = P0.18 | Without it, the button-and-USB reset does nothing |

The bootloader builds configure both.

**Never erase UICR on its own.** It also holds the bootloader's start address
(`0x10001014` = `0xF4000`) and the MBR parameter page address (`0x10001018` =
`0xFE000`). Without the first, the bootloader never starts, DFU is gone, and only a
debug probe can bring the unit back. `REGOUT0`, which sets the logic voltage in
high-voltage mode, may matter too (§3.1). Before any full erase, save the whole of
UICR, and restore all of it.

### 3.4 Pin restrictions

Nordic's pin table marks P0.02, P0.03, P0.09, P0.10, P0.28–P0.31, P1.01–P1.07, and
P1.10–P1.15 as "standard drive, low frequency I/O only", meaning up to 10 kHz.
Faster signals there can reduce the sensitivity of the nRF52840's own receiver.

- **The sensor I²C bus is on two of these pins** (P1.14, P1.15), and the board
  leaves no choice. Prefer 100 kHz and short transfers, made while BLE is idle
  where possible. The effect has not been measured.
- Keep PWM on the red and blue LEDs (P0.03, P0.28) below 10 kHz.
- Do not have the RTC output 32 kHz on P0.31.
- The radio SPI, QSPI, GNSS UART, RTC I²C, buzzer, and green LED are not on
  restricted pins.

### 3.5 Unused and undocumented pins

| Pin | What is known |
|---|---|
| P0.16, P0.17 | Meshtastic and MeshCore define a second UART here (TX, RX). SoftRF uses them as a console and says they are not exposed. In neither Seeed document |
| P0.10 | No source uses it. NFC pin |
| P1.02, P1.12 | Interrupts of the unfitted motion sensors (§2.2) |

## 4. Power

### 4.1 Power path

```
USB-C ──► charger ──► cell ──► (regulator) ──► ~3.0 V rail ──► nRF52840, LR2021
            │                                       │
            └─ P1.03, P1.04 status                  ├─ P1.07 ─► barometer, haptic driver, buzzer
                                                    ├─ P0.15 ─► QSPI flash
USB VBUS ──► P0.05                                  ├─ P0.09 ─► RTC
                                                    ├─ P1.11 ─► GNSS main supply
cell ──► P1.06 switch ──► divider ──► P0.02         └─ P1.13 ─► GNSS backup supply
```

The regulator and the origin of the switched rails are **(analysis)**; the
switches and what they feed are from Seeed's diagram.

- **The LR2021 has no power switch.** Firmware must put it to sleep. MeshCore's
  power-off skips that and the rest of its peripheral shutdown, and the board then
  draws about 10.8 mA **(measured)**. The radio is probably most of it
  **(analysis)**.
- **P1.07 feeds only the barometer, haptic driver, and buzzer.** A comment in
  cb-tfc says it also feeds the radio and GNSS; the diagram and the off-state
  measurements contradict that.
- The system appears to run from the cell even on USB **(analysis)**. After
  charging finished, one unit's cell sagged by about 100 mV and was topped up
  again, repeatedly, with the cable still in **(measured)**.

### 4.2 Settling after a rail comes up

| Rail | What goes wrong | Working delay |
|---|---|---|
| P1.07 | Barometer and haptic driver NACK if addressed immediately **(code)** | 30 ms (SoftRF, skyblip). ZephCore allows 5 ms but calls it unvalidated, and leaves both parts until much later |
| P0.15 | Flash ID reads `00 00 00` **(measured)** | 5 ms was enough for one port; ZephCore uses 100 ms |

A warm reboot can hide a missing delay, because the rail may still be charged.

### 4.3 Charger

Which charger is fitted is not settled. Seeed's first diagram says SG Micro
**SGM40571**; the current one says TI **BQ24045**. Seeed has not explained the
change. The two have the same package, status pins, and status behavior, so the
rest of this section applies to both.

| Signal | Meaning |
|---|---|
| P1.03 | The charger's charge-status output. Low while the first charge cycle runs, released when it finishes **(measured)** |
| P1.04 | Almost certainly the *power good* output: low whenever USB power is present **(analysis)** |
| P0.05 | USB power sense. High = present **(code)** |

- **Do not treat P1.04 as "charge complete".** SoftRF and paraglidingBeacon do.
  Neither charger has such an output, and two projects saw P1.04 low both while
  charging and when full **(measured)**. No one has published its level with USB
  unplugged.
- Both status pins are open-drain. Enable the nRF's pull-ups.
- Use `POWER.USBREGSTATUS.VBUSDETECT` for USB presence. Most ports do, and no
  source documents P0.05's circuit.
- **Charging** = VBUS present and P1.03 low.
- **Probably full** = VBUS present and P1.03 high. Confirm it with the battery
  voltage: the charger also releases the pin when its safety timer expires or the
  input voltage is wrong. Later top-up cycles do not pull P1.03 low.
- P1.03 can stay low for many hours if the load keeps the charge current above the
  termination threshold **(analysis)**. The safety timer (10 h on the BQ24045, 12 h
  on the SGM40571, longer when charging is throttled) ends that.
- No LED is wired to the charger. Charge indication is up to firmware.

Charge current is not published. Seeed gives "5 V, 0.55 A" for the device input
and "4.4 V, 0.22 A" for the battery input, which match the cell's maximum and
standard charge currents. One charge from 3.80 V took 4 h 11 min with firmware
running **(measured)**. Seeed specifies charging at 5 to 45 °C. Its getting-started
pages also say not to use a fast charger, without giving a reason. Whether the
USB-C port has the pull-downs that a C-to-C cable needs is not documented.

### 4.4 Battery

From the IEC 62133-2 report in Seeed's battery certification archive:

| Property | Value |
|---|---|
| Pack | Shenzhen Jinghao `JH 553147`, 1S1P, LiCoO₂ pouch |
| Capacity | 1100 mAh, 4.24 Wh, 3.85 V nominal |
| Charge limit | **4.4 V** |
| Charge current | 220 mA standard, 550 mA maximum |
| Discharge current | **550 mA maximum** |
| Protection | HY2113-OB1B: 4.40 V overcharge, 2.8 V overdischarge |
| Connector | 3-pin: positive, thermistor, negative |

**4.2 V is not full.** A display that assumes an ordinary lithium cell shows 100 %
long before this one is charged. A rested full cell reads about 4.30–4.33 V
**(measured)**.

If you replace the cell, use a 4.4 V type with a thermistor. The charger has no
4.2 V setting that firmware can select. The thermistor is probably 10 kΩ, the
only value the BQ24045 supports **(analysis)**. No GPIO is known to read it.

### 4.5 Battery measurement (P0.02, P1.06)

1. Drive P1.06 high.
2. Wait 10 ms. That is what the ports use; the real settling time is not known.
3. Sample AIN0, averaging several readings.
4. Multiply by 2.
5. Drive P1.06 low.

- **Reference:** a 4.4 V cell puts 2.2 V on the pin. The internal 0.6 V reference
  with 1/6 gain (3.6 V full scale) or 1/5 gain (3.0 V) both cover it.
- **Ratio:** 2:1 in every port **(code)**. Full-charge readings are plausible, but
  no one has published a comparison with a meter. SoftRF gives the resistors as
  100 kΩ + 100 kΩ without a source. An acquisition time of 10 µs suits that value;
  40 µs is safer.
- **Noise:** readings spread over 260 mV within seconds on USB, and up to 139 mV
  within half an hour on battery **(measured)**. Require several consecutive low
  readings before shutting down.
- While P1.06 is high, the divider drains the cell: about 21 µA at SoftRF's values
  **(analysis)**. MeshCore leaves it on while running, and Meshtastic even when
  switched off.

### 4.6 Discharge curve

| Charge | Seeed's table (mV) | One measured run (mV) |
|---:|---:|---:|
| 100 % | 4290 | 4320 |
| 90 % | 4118 | ≈ 4190 |
| 80 % | 4002 | ≈ 4090 |
| 70 % | 3889 | ≈ 3985 |
| 60 % | 3798 | ≈ 3890 |
| 50 % | 3728 | ≈ 3820 |
| 40 % | 3677 | ≈ 3780 |
| 30 % | 3643 | ≈ 3745 |
| 20 % | 3594 | ≈ 3710 |
| 10 % | 3500 | ≈ 3660 |
| 0 % | 3100 | 3200 |

- Most firmware uses Seeed's table. Seeed does not say how it was made.
- The measured column is interpolated from skyblip's published curve: one unit at
  a steady load of about 35 mA and 21 °C.
- Its percentages are the share of the run's time remaining.
- They disagree most in the lower half. At 3700 mV Seeed's table says about 45 % and
  the measured run had 17 % left. At 3594 mV it is 20 % against about 4 %. The
  voltage falls quickly below 3.65 V.
- Shutdown thresholds in use range from 3100 mV (Meshtastic) to 3500 mV
  (gregario). The pack's own protection cuts off at about 2.8 V.

### 4.7 Current consumption

Seeed's figures, from a spreadsheet for Meshtastic that states no test
conditions:

| Condition | Current |
|---|---:|
| LoRa receive, used as the all-day baseline | 8.55 mA |
| Transmit, EU868 / US915 | 110.5 / 123 mA |
| GNSS running | 15.8 mA |
| Vibration motor | 41.8 mA |
| Buzzer | 3.8 mA |

Its "up to 5 days" assumes GNSS runs for only six minutes a day.

Published by others **(measured)**:

| Condition | Current | Source |
|---|---:|---|
| MeshCore over BLE, GNSS on | ≈ 30 mA | MeshCore PR #3472 |
| MeshCore over BLE, GNSS off | 13.8 mA | MeshCore PR #3472 |
| BLE, GNSS, and continuous 1090 MHz receive | ≈ 34.5 mA | skyblip; computed from a 31 h 52 min run |
| "Off" in released MeshCore, which skips the radio and peripheral shutdown | **10.8 mA** | MeshCore issue #3567 |
| Off, radio asleep and all rails cut | **≈ 30 µA** | MeshCore PR #3472 |

The PR #3472 figures are user-reported and come from that PR's patched build. They
do not state an instrument or a voltage.

## 5. LoRa radio

### 5.1 Interface

- The LR2021 is a new command set. SX126x and LR11xx drivers do not work on it.
- SPI mode 0, 16 MHz maximum. Opcodes are 16 bits.
- **Most reads take two NSS transactions**: one sends the command, the next returns
  two status bytes and then the data. LR11xx parts return one status byte. The
  exception is reading the receive FIFO, which uses a single transaction, with the
  data right after the two status bytes.
- **Send 0x00 while reading.** The SPIM's `ORC` register sets the filler byte. It
  resets to 0x00, but nrfx and Zephyr set it to 0xFF by default, and the chip can
  take those bytes for an invalid command and flag an error **(code)**. In Zephyr,
  set `overrun-character = <0x00>`.
- Wait for BUSY low before every command, **except to wake the chip**. BUSY stays
  high during sleep, so do not wait for it after `SetSleep`. To wake the radio, hold
  NSS low for at least 100 µs, then wait for BUSY low.
- BUSY rises on every falling edge of NSS, so sampling it right after a transfer
  reads that transfer's own effect.
- If you use both I²C buses, put the radio on SPIM2 or SPIM3. SPIM0 and SPIM1
  share hardware with TWIM0 and TWIM1. SPIM2 is limited to 8 MHz, which is also the
  fastest clock that the X1 firmware examined uses.

Every X1 with a published `GetVersion` reply reports firmware 1.24 (`01 18`)
**(measured)**.

### 5.2 Board-specific configuration

| Setting | Value |
|---|---|
| IRQ | **DIO8**, active high. No DIO is an IRQ until configured, and RadioLib assumes DIO5 |
| TCXO | **1.6 V**, from the chip's VTCXO pin |
| Regulator | LDO after reset. DC-DC probably works, but is unconfirmed (§5.3) |
| RF switch | None. Configure no DIO for it |
| Path | Sub-GHz (LF) only |
| Transmit power | +22 dBm maximum, but see §5.4 |

- **DIO8:** `SetDioFunction` (0x0112) selects the IRQ function, and works only in
  `STDBY_RC`. `SetDioIrqConfig` (0x0115) then maps the interrupts. In RadioLib, set
  `irqDioNum = 8` before `begin()`. No other DIO is known to be connected.
- **TCXO:** some code calls this "TCXO on DIO3". That is left over from the SX126x;
  the LR2021 has no DIO3. `SetTcxoMode` (0x0120) must also be sent from `STDBY_RC`,
  and only a reset leaves TCXO mode.
- **TCXO start-up time** is counted in periods of 32 MHz, not in the SX126x's 15.6 µs
  steps or a 32 kHz clock.
  - Use about **5 ms** (160,000 counts), as ZephCore and ESPHome do. ESPHome's
    author confirmed it on an X1 **(measured)**. About 0.1 ms was too short.
  - On an X1, BUSY stayed high for the whole period at every TCXO start: 100 ms on
    waking, and 223 ms at calibration, with a 100 ms setting **(measured)**. Do not
    set it generously, and make the BUSY timeout longer than twice the value.
  - ESPHome's pull request text and Seeed's tutorial still say that the X1 needs
    100 ms. That figure came from a driver with the wrong units, since fixed.
  - RadioLib converts with 30.52 µs steps, so its "1 second" default is really about
    1 ms **(analysis)**. It works on X1s, with less margin than intended.
- If the radio fails to start, **do not retry in crystal mode**. MeshCore and
  ZephCore both do. It cannot work on this board, and it hides the real fault.

### 5.3 The radio's DC-DC converter

The LR2021 can supply itself from its LDO, which it uses after reset, or from its
DC-DC converter. The converter needs an external 2.2 µH inductor. **The X1 probably
has it (analysis), but no one has confirmed it.**

The choice matters most for a radio that listens all the time. Semtech says that DC-DC
cuts consumption by up to 50%. On a Meshnology W12, also an LR2021 board, it took
idle current from 16.1 to 12.7 mA **(measured on that board, MeshCore PR #3563)**.

Evidence that the inductor is fitted:

- Seeed fits one on its own Wio-LR2021 module (L11 on the schematic).
- Seeed's T1000-E runs its LR1110 on DC-DC, which also needs an inductor
  **(measured, MeshCore PR #3427)**.
- Seeed's 8.55 mA receive figure (§4.7) is close to the datasheet's DC-DC figures:
  5.7 mA for receive, 1.2 mA for boosted gain, and 1.5 mA for the TCXO. Seeed does
  not state the regulator or the conditions.

Evidence against, or merely cautious: Seeed's own X1 examples select the LDO, and
Meshtastic and ZephCore keep the X1 on it because the inductor is unconfirmed.

According to Meshtastic's developers, the chip **accepts the DC-DC command either
way**, so firmware would see success on a radio that cannot run (PR #12476; not
demonstrated on an X1). An accepted command therefore proves nothing.
An open MeshCore change (PR #3563) would enable DC-DC on every LR2021 board. A
reviewer who owns an X1 reports that it works on five or six boards, without naming
them.

To test it on a unit:

- Send `SetRegMode` (0x0121) with 0x02 from `STDBY_RC`, before calibration.
- Load Semtech's LR2021 patch first, or apply the equivalent register workaround.
  Without either, DC-DC costs sub-GHz sensitivity.
- Judge the result by battery current and by packets sent and received, not by the
  command status.
- Keep DFU entry independent of the radio. The setting is lost when the radio is
  reset, and the converter supplies only the radio, so a failed test should be
  recoverable **(analysis)**.

### 5.4 Transmit power

- Each output level needs a matched set of power, duty cycle, and slice values.
  Table 7-19 of the LR2021 datasheet gives sets for Semtech's 915 MHz reference
  design. Seeed publishes none for the X1. The table in Rev. 2.1 (numbered 7-16) has
  slightly different values.
- **RadioLib's default table is wrong for this chip**, as its maintainer has
  confirmed (issue #1928, open). Supply your own.
  - On an X1, settings from +14 to +22 all transmitted at the same level
    **(measured, relative)**.
  - On a Meshnology W12, +22 produced 15.8 dBm with RadioLib's table and 20.8 dBm
    with the one from datasheet Rev. 2.1 **(measured on that board, ±1.2 dB)**.
- **The FCC grant lists about 12 mW (10.9 dBm) conducted** in 902–928 MHz, far below
  the advertised 22 dBm. The reason is not known. It says what was certified, not
  what the hardware can do.
- No antenna gain was found. The FCC filing lists antenna and RF test reports that
  may answer both points, but they could not be read for this document.

### 5.5 Receive

- Receive boost is a level from 0 to 7, not a switch. The sub-GHz default is 0.
  Level 7 costs about 1.2 mA.
- **Calibrate the front end** (`CalibFE`, 0x0123) after every reset and cold
  wake. The chip does not do it by itself, and receive fails without it, setting
  `RXFREQ_NO_FE_CAL_ERR`. It holds up to three frequencies, in 4 MHz steps.
- Repeat it after a change of more than 10 MHz or 10 °C. Repeat the PLL and AAF
  blocks of `Calibrate` (0x0122) after more than 50 MHz or 20 °C.

### 5.6 Bands

- The antenna and matching are specified for 863–928 MHz only.
- The chip also supports 433 MHz and 1.5–2.5 GHz. No source shows the
  high-frequency port connected on the X1. Treat it as unavailable.
- FSK works on the X1 (FLARM, ADS-L) **(measured)**. FLRC is a chip feature that no
  X1 firmware examined here uses.
- 1090 MHz ADS-B reception works through the internal antenna, out to 163 km from
  a rooftop **(measured)**, although it is outside the chip's rated range.

### 5.7 Firmware patch

Semtech strongly recommends loading a RAM patch after every reset. X1s do not come
with one loaded **(measured)**.

1. Reset the chip.
2. Write the image to `0x801000` with `WriteRegMem32`, then send `01 2D 00`.
3. Read `0x800FF8` and expect `0x600DB002`.
4. Only then configure the TCXO, calibration, and modem.

The patch survives sleep with retention but not reset or cold sleep. The image is
in Semtech's `usp` repository: use `lr20xx_pram_lr2021.h`, not
`lr20xx_pram_lr20x2.h`, which is for other chips. Of the firmware examined, only
ZephCore loads it.

### 5.8 Sleep

`SetSleep` (0x0127) takes the chip to 0.47 µA, or 0.65 µA with retention (typical at
room temperature, chip RTC off).

- Cold sleep loses the patch, the calibration, and all settings.
- Retention keeps them, but not values written directly to registers, unless you
  list those with `SetAdditionalRegToRetain`.
- **Keep NSS and NRESET high** while the radio sleeps. NSS low for 100 µs or any
  reset wakes it.
- Holding NRESET low is the fallback for a radio that does not answer. Its current
  is not known.

## 6. GNSS

### 6.1 Receiver

- AG3335M, reporting firmware `AG3335M_V3.3.0` **(measured)**. The antenna is
  internal, with an external LNA.
- The diagram shows L1 and L5. **No one has published evidence that L5 is actually
  tracked** on an X1.
- **The fix rate is limited to 1 Hz.** The receiver rejects `$PAIR050` for anything
  faster **(measured)**. Seeed support told a forum user that this is a hardware
  limit.
- No public Airoha manual was found. Quectel's LC29H protocol specification covers
  the same chip family and is the best substitute, but it describes Quectel's
  firmware.

### 6.2 Signals

| Signal | Behavior |
|---|---|
| UART | Seeed lists "GNSS TX P0.13, RX P0.14". **Those names are the nRF's**: the nRF transmits on P0.13 and receives on P0.14 **(measured)** |
| Reset (P0.08) | Active high: pulse high for 10 ms, then hold low **(code)**. In neither Seeed document. Every port that runs the GNSS holds it low in use, and several pulse it at start |
| `Sleep_INT` (P0.30) | Every port that runs the GNSS holds it high while running **(code)**. Most lower it only when the whole board shuts down. Seeed's diagram draws it as an output of the receiver |
| `RTC_INT` (P0.29) | Hold low; pulse high for 3–5 ms to wake the receiver from backup |
| PPS (P0.04) | Rising edge marks the UTC second. **Weakly driven**: the nRF's pull-down holds it low, so use no pull **(measured)** |
| Backup supply (P1.13) | Keep high to preserve time and orbit data |

Older Meshtastic code and a MeshCore comment call P0.04 `VCC_ADC`. That is wrong.

### 6.3 Sequences

These come from working firmware **(code)**. The sleep and wake pair was also tested
on one X1 over eight cycles **(measured)**. MeshCore and ZephCore use slightly
different wake timing: a 10 ms wait and a 5 ms pulse.

**Boot:** P1.13 high, P1.11 low, P0.08 low, P0.30 high, P0.29 low.

**Start from cold**

1. P1.11 high; wait 50 ms.
2. Pulse P0.08 high for 10 ms.
3. Wait for a few NMEA sentences before sending commands. Commands sent during
   start-up left one unit silent **(measured)**.
4. Send `$PAIR382,1*2E` to stop the receiver from dozing, then repeat each setting
   until its `$PAIR001` reply arrives. Without it, a receiver kept reporting but
   ignored commands for about 12 s **(measured on a T1000-E)**.

**Sleep, keeping backup data**

1. Send `$PAIR650,0*25` until `$PAIR001,650,0` comes back, repeating it about every
   40 ms. **Give up after about 400 ms** and continue: a receiver that is already
   asleep does not answer.
2. Wait 50 ms.
3. Drive P1.11 low. Leave P1.13 high.
4. Stop the UART and release P0.13 and P0.14. An idle TX pin is high and can feed the
   unpowered receiver **(analysis)**. paraglidingBeacon pulls P0.30 low here too;
   most ports leave it high.

**Wake**

1. P1.11 and P0.30 high; restart the UART; wait 50 ms.
2. Pulse P0.29 high for 3 ms; wait 50 ms. Do not pulse reset.

Sending the backup command first is worth it. On one unit fixing every 30 s, waking
took **4–5 s to a fix** with it and 9–34 s after only cutting power **(measured)**.
Expect longer after a long sleep.

**Full off:** as for sleep, then drive P1.13, P0.08, P0.29, and P0.30 low. The next
start is a cold start.

### 6.4 Traps

- **`$PAIR003` (GNSS off) silences the receiver until it is reset.** Neither
  `RTC_INT` nor `Sleep_INT` brought it back **(measured)**. Quectel's manual says
  the receiver keeps listening if `$PAIR382,1*2E` was acknowledged first; no one has
  published a test of that on an X1.
- `$PAIR513` saves settings in the receiver itself, and Meshtastic uses it. Which
  sentences you receive can therefore depend on firmware the unit ran before.
  Configure what you need at every start.
- **Use a large receive buffer or DMA.** The Arduino core's 64-byte default covers
  5.6 ms at 115200 baud. An overrun can corrupt a sentence and still pass NMEA's
  8-bit checksum, so check the range of every position.
- With L5 active, satellites may be reported once per band.
- `$PAIR410,1*22` with `$PAIR400,2*20` enables SBAS, and corrections were received
  in North America **(measured)**. A SouthPAN user who sent only `$PAIR410,1` got
  none **(measured)**. SoftRF's author says SBAS is already on in the factory
  settings.

### 6.5 Time

- The end of a second's sentences arrives 65–100 ms after its PPS edge
  **(measured)**.
- The receiver's backup clock is separate from the YSN8900 (§9).
- P1.13 floats at every start, because the bootloader releases all pins (§12). That
  may lose the backup data **(analysis)**. Drive it high as early as possible.

## 7. Sensors and feedback

The barometer, haptic driver, and buzzer need **P1.07 high**. The LED and button do
not.

### 7.1 Barometer: SPA06-003

- Address 0x77. ID register 0x0D reads 0x11 **(measured)**.
- Similar to the SPL06 and DPS310, but with **two more calibration coefficients**
  (`c31`, `c40`). A driver for those parts either rejects the ID or computes
  slightly wrong values.
- Wait for `COEF_RDY` in register 0x08 before reading the coefficients.
- Seeed's datasheet quotes ±0.03 hPa. Goertek gives that as *relative* accuracy;
  absolute accuracy is ±0.3 hPa.
- Its temperature reading is of the inside of a sealed case and runs high. Seeed
  says so too.

### 7.2 Haptic driver: DRV2605L

- Address 0x5A. The status register reports device ID 7 **(measured)**.
- **The motor is almost certainly an LRA.** Most ports treat it as one **(code)**, and
  the driver's LRA auto-calibration passed on one unit, which had buzzed very
  weakly in ERM mode **(measured)**. Set `N_ERM_LRA` in register 0x1A and use
  **waveform library 6**. Meshtastic and MeshCore select library 1, which TI
  documents as an ERM library.
- Raise P1.05, wait at least 1 ms **(code)**, then use I²C. Clear standby by writing
  0x00 to register 0x01. Zephyr's stock driver does not wait, and fails with a NACK.
- Settings survive P1.05 going low, but not P1.07. Write them again each time the
  rail comes up, including any saved calibration.
- TI recommends auto-calibration. One unit's results were `A_CAL_COMP` 0x22,
  `A_CAL_BEMF` 0xB9, `BEMF_GAIN` 2 **(measured)**. The motor's part number, rated
  voltage, and resonance are not known.
- The part's one-time-programmable memory was blank on the unit checked. Leave it
  that way.

### 7.3 Buzzer

- Driven by PWM on P0.25. It behaves as a passive buzzer: its pitch follows the PWM
  frequency **(measured)**. Seeed calls it a piezo in one tutorial.
- Tones from 392 Hz to about 4 kHz are audible **(measured)**. Lowering the duty
  cycle hardly reduces the volume.
- Keep P0.25 low, or as an input with a pull-down, when silent.

### 7.4 LED

- One RGB LED, active high on all three channels **(measured)**.
- **Green is much brighter than red.** Full red with about 10 % green looks
  yellow **(measured, by eye)**.
- Steady white is the bootloader's DFU indication (§11.4). Avoid it in
  applications.

### 7.5 Button

- P0.06, active high **(measured)**. Enable the internal pull-down. ZephCore
  claims an external one, without evidence.
- It bounces enough for one press to count more than once **(measured)**.
- It wakes the nRF52840 from System OFF with `SENSE` high (§10).
- Holding it while USB is plugged in resets the chip (§11.1).

## 8. QSPI flash

GD25Q64E, 8 MiB, JEDEC ID `C8 40 17` **(measured)**. P0.15 switches its supply.
Seeed's pin table omits that pin. Whether the switch is off while P0.15 floats is
not documented, so always drive it.

- **Quad mode:** the quad-enable bit is **bit 1 of status register 2** (S9). Many
  drivers, and Zephyr's default, use bit 6 of status register 1. On this part that
  is a block-protect bit. The ID still reads correctly, but quad transfers return
  garbage **(measured)**.
- ZephCore and skyblip use single-line mode. MeshCore enables quad mode through
  Adafruit's `GD25Q64C` profile, which has the same ID and the correct bit.
- **Clock:** on one skyblip unit at 32 MHz with standard drive, two firmware updates
  in a row were found damaged in the flash. The next, at 8 MHz with high drive,
  succeeded **(measured, cause not proven)**. ZephCore uses 16 MHz.
- For low power, use deep power-down (`B9h`) or turn off P0.15 with the bus pins
  released.

Meshtastic does not use this flash and never drives P0.15.

## 9. Real-time clock

YSN8900EP3 at 0x32 on its own bus (P0.26, P0.27), powered by P0.09. The RTC is
missing from Seeed's pin table and appears only on the block diagram.

- The registers follow the Epson **RX8900**, not the RX8130CE, which uses the same
  address. The weekday register is one-hot.
- **It does not keep time across a reboot** **(measured)**. The pin that powers it is
  released, the chip loses power, and it sets its voltage-low flag (`VLF`, register
  0x0E bit 1). No backup supply is shown.
- It should keep running *during* System OFF if P0.09 is held high, since the
  nRF52840 holds its outputs. But the bootloader releases every pin when the unit
  wakes, before the application starts, so expect to lose the time then
  **(analysis)**.
- The maker's manual covers the AP3, AP5, and APF versions; none was found for the
  EP3. It asks for more than 2.5 V at power-on, and more than 10 s with no power
  before powering up again. A quick reboot breaks the second rule, so check `VLF`
  every time. After power-up or with `VLF` set, initialize every register.
- Because P0.09 is an NFC pin, `NFCPINS` must be set to GPIO (§3.3).
- **RTC output (P0.31):** the chip has both an open-drain interrupt and a clock
  output, and no source says which is connected.

ZephCore is the only firmware examined that uses it for time. The GNSS receiver has a
backup clock of its own, but its supply (P1.13) is released in the same way, and
reading it means running the receiver.

## 10. System OFF

**Before entering**

1. Put the LR2021 to sleep. This is the step that matters most (§4.7). Then **keep
   NSS (P0.12) and NRESET (P1.10) driven high**, or the radio can wake again.
2. Put the GNSS receiver in backup and drive P1.11 low. Drive P1.13 low too if a
   cold start is acceptable. Drive P0.08, P0.29, and P0.30 low so that they do not
   feed an unpowered receiver.
3. Stop the UART, QSPI, and both I²C buses, and **release their pins and
   pull-ups**. A pull-up into an unpowered chip feeds it.
4. Drive P1.05, P1.07, P1.06, P0.15, P0.09, and P0.25 low, and turn off the LEDs.
   Outputs keep their level in System OFF.
5. Wait for the button to be released.
6. Configure P0.06 as an input with **pull-down** and `SENSE` high. If the pin reads
   high at that moment, because it floats or is still pressed, the chip wakes at
   once.
7. With the SoftDevice enabled, use `sd_power_system_off`. Direct writes to the
   register are ignored.

**Wake sources**

| Source | Notes |
|---|---|
| Button | **(measured)** |
| Plugging in USB | **(measured)** Wakes through the VBUS detector, whatever firmware wants. If the device should stay off while charging, check `RESETREAS` and go back to sleep |

**`GPREGRET` trap:** Meshtastic, SoftRF, and paraglidingBeacon write `0x6D` ("skip
DFU") to `GPREGRET` before System OFF. Seeed's bootloader acts on it before
checking the button, so waking the unit with the button and holding on does not
reach DFU **(analysis)**. Plugging in USB with the button held should still work,
because a pin reset clears `GPREGRET`. Write `0x00` instead.

## 11. Reset, bootloader, and recovery

### 11.1 The reset circuit

There is no reset button. The button and USB power feed a NAND gate that drives
nRESET. It appears to respond only at the moment USB is plugged in. Both of these
are **(measured)**:

| Action | Result |
|---|---|
| Hold the button, then plug in USB | **Resets the chip** |
| Press the button with USB already connected | No reset |

So **unplug, hold the button, plug in, and release at once** is a forced reboot. Keep
holding for 3 s and it enters DFU instead. Seeed recommends it for units that stop
responding. It should work in any state in which nRESET is configured, but no one
has published a test on a deliberately hung unit.

### 11.2 Bootloaders

All are Adafruit-derived, with a UF2 drive named `X1`, USB ID `2886:0057`, and
serial DFU.

| Bootloader | SoftDevice | Hold-to-DFU |
|---|---|---|
| Seeed `0.10.0-18-gb93789f` (seen on retail units) | S140 7.3.0 | Yes |
| Seeed, earlier variant | S140 7.3.0 | **No**; double reset only |
| Meshtastic 2.6.x | S140 7.3.0 | Yes |
| SoftRF 0.11.0 | **S140 6.1.1** | No; double reset only |

Seeed's source is public, in an engineer's personal fork (§18). The Board-ID is not
enough to tell these apart: Seeed's two variants **and SoftRF's** all report
`nRF52840-MeshTracker-X1-v1`. Only Meshtastic's drops the `-v1`. Check the version,
`Model`, and `SoftDevice` lines. Seeed's current build says:

```
UF2 Bootloader 0.10.0-18-gb93789f
Model: Seeed MeshTracker-X1
Board-ID: nRF52840-MeshTracker-X1-v1
Date: Aug 12 2026
SoftDevice: S140 7.3.0
```

Whether any retail unit shipped with the earlier variant is not known.

### 11.3 Entering DFU

| Method | Notes |
|---|---|
| Hold the button, plug in USB, keep holding 3 s until the LED is white | Works on Seeed's current build and Meshtastic's **(measured)**. Seeed says it may take several tries |
| Hold the button, plug in, unplug, and plug in again within half a second | Double reset, for the earlier bootloaders |
| Open the port at 1200 baud | Depends on the running application. Meshtastic starts serial DFU **without the UF2 drive** |

From an application, write `GPREGRET` and reset. With the SoftDevice enabled, call
`sd_power_gpregret_clr` and then `sd_power_gpregret_set`, which only sets bits.

| Value | Mode |
|---|---|
| `0x57` | UF2 drive and serial DFU |
| `0x4E` | Serial DFU only |
| `0xA8` | BLE OTA. No published test on an X1 was found |

If no USB host appears within 3 s, DFU entered by the button hold, `0x57`, or `0x4E`
gives up and starts the application **(measured on Meshtastic 2.6.3; Seeed's source
does the same)**. DFU entered by double reset has no such limit. With no valid
application, Seeed's build waits for USB indefinitely, and Meshtastic's (2.6.0 and
later) waits for a BLE update.

### 11.4 In DFU

- The LED is steady white, with two exceptions that **make a unit in DFU look dead**:
  - Meshtastic's bootloaders before 2.6.2 leave it off.
  - Seeed's current build leaves it off when it is in DFU because there is no valid
    application, such as after a SoftDevice install **(analysis, from its source)**.

  Connect a computer and look for the `X1` drive before assuming the worst.
- Leave by copying a UF2, or with the forced reboot in §11.1. Ejecting the drive
  also works on Meshtastic's build, but not on Seeed's according to its source.
- After six idle minutes, Meshtastic's build (2.6.0 and later) starts the application
  if there is a valid one. One user saw Seeed's `0.10.0-18` do the same
  **(measured)**, although its published source has no such timer. The retail binary
  may not match that source exactly.

### 11.5 Flash layout

| Range | Contents |
|---|---|
| `0x00000`–`0x01000` | MBR |
| `0x01000`–`0x27000` | S140 7.3.0 |
| `0x27000`–`0xEA000` | Application (780 KiB) |
| `0xEA000`–`0xF4000` | Application data, 40 KiB. UF2 writes stop below it |
| `0xF4000`–`0xFE000` | Bootloader and its configuration |
| `0xFE000`–`0xFF000` | MBR parameters |
| `0xFF000`–`0x100000` | Bootloader settings |

- UF2 family ID: `0xADA52840`.
- Both Seeed's and Meshtastic's bootloaders use `0xE0000`–`0xEA000` as scratch space
  for a UF2 update of the bootloader itself. An application that reaches it has to be
  installed again afterwards. Meshtastic's (2.6.0 and later) marks such an
  application invalid; Seeed's does not, and will try to start it **(analysis)**.
- Seeed's build write-protects the MBR and the bootloader before starting the
  application. Meshtastic's does not. Neither protects the SoftDevice.
- Firmware that does not use the SoftDevice should still start at `0x27000` and leave
  S140 in place, because the bootloader looks there as long as it finds S140. If
  S140 is overwritten, BLE OTA is lost, and Meshtastic and MeshCore will not run
  until it is reinstalled.

### 11.6 How to brick it, and how not to

- **Flashing an S140 6.1.1 image.** It overwrites the last page of S140 7.3.0.
  - This has happened: Meshtastic's web flasher once served X1s the wrong erase file.
    **SoftRF and cb-tfc images are also built for 6.1.1** and need SoftRF's
    bootloader. Do not copy either to a unit with the stock bootloader.
  - Seeed's bootloader does not check. Meshtastic's (2.6.0 and later) rejects such
    files.
  - Reflashing the application does not repair it. Installing a bootloader package
    that includes S140 7.3.0 over serial DFU does. Use Meshtastic's
    `mesh_tracker_x1_bootloader-…_s140_7.3.0.zip`, 2.6.2 or later. The package on
    Seeed's wiki, `0.10.0-13`, is numbered before hold-to-DFU was added, so it
    probably lacks it **(analysis)**.
  - Do not unplug during that install, and expect to copy the application again.
  - The same install is needed before moving a unit from SoftRF or cb-tfc to firmware
    built for `0x27000`.
- **Erasing UICR.** The bootloader's address is stored there (§3.3).
- **Installing the T1000-E's bootloader.** The X1 accepts it (§2.3). Read the file
  name before copying any `update-….uf2`.
- **Hanging with no way back.** The forced reboot (§11.1) should recover this, as
  long as `PSELRESET` is intact. During development, also start a watchdog early and
  keep a button-to-DFU path in every build.
- **Inheriting a watchdog.** A watchdog survives a soft reset and cannot be
  reconfigured while it runs. Firmware written over a running Meshtastic can inherit
  its 90 s watchdog **(measured)**. System OFF clears it **(measured)**, and so should
  a watchdog reset or the forced reboot. Check `RUNSTATUS` at startup, and feed every
  reload register enabled in `RREN`. Both bootloaders feed a running watchdog in DFU.
- **Last resort with the case closed:** let the battery run down for a few days,
  then connect USB. This is Seeed's own advice.

**Going back to stock:** Seeed hosts the factory Meshtastic UF2, linked from its
getting-started page, and reflashing Meshtastic's release is reported to work. The
bootloader drive's `CURRENT.UF2` holds the SoftDevice and application
(`0x1000`–`0xEA000`), but not the bootloader, UICR, or data. Restoring from it has not
been tested.

### 11.7 Debug access

Seeed's render shows labeled pads on the button side of the main board: `RST`,
`SWDIO`, `SWCLK`, `GND`, and `3V0`, plus `GNSS_TX` and `GNSS_RX`. There are more
pads than labels in that area, so confirm each one before connecting.

- Take the probe's reference voltage from the `3V0` pad.
- The case has to be opened. No source describes how, or whether it can be
  resealed to IP66.
- The factory state of readback protection (`APPROTECT`) is not published. Newer
  nRF52840 revisions lock the debug port unless both UICR and the firmware unlock it,
  so expect it to be locked. Unlocking means a full erase, including the bootloader,
  S140, and UICR. Have all three ready to restore first (§3.3).
- **pyOCD erases a protected chip as it connects, by default.** Pass
  `-O auto_unlock=false`.

## 12. Suggested startup sequence

The bootloader returns every GPIO to its default state before it starts the
application, even after a wake from System OFF. Treat every switched rail as having
been off or floating.

1. Drive P1.13 high, to protect the GNSS backup data. Drive P1.11, P0.08, and P0.29
   low. The ports also drive P0.30 high here, before the receiver has power. Holding
   it low until P1.11 goes high would avoid feeding an unpowered receiver, but no
   port has tried that.
2. Drive P1.06, P1.05, and P0.25 low, and the LEDs off. Drive P0.15 and P0.09
   explicitly, high or low.
3. Pull P0.06 down. Pull P1.03 and P1.04 up. Leave P0.04 without a pull.
4. Read and clear `RESETREAS`. Decide whether a USB wake should go back to sleep.
5. Start the watchdog, or feed the one that is already running (§11.6). Check the
   button for a DFU request.
6. Start the LR2021:
   1. Hold NRESET low for at least 100 µs, then wait for BUSY low.
   2. Load the patch.
   3. Clear the error flags. The chip may have looked for its oscillator before the
      TCXO had power.
   4. Set the TCXO to 1.6 V, run `Calibrate` (0x0122) on all blocks, and check the
      errors.
   5. Route the IRQ to DIO8, set the frequency, and run `CalibFE`.
7. Drive P1.07 high, wait 30 ms, then probe 0x77. Raise P1.05, wait 1 ms, and probe
   0x5A.
8. If the flash is used, drive P0.15 high, wait, and check for `C8 40 17`. Retry
   before declaring it missing.
9. Start the GNSS receiver only when it is needed (§6.3).

## 13. Bring-up checklist

- [ ] Save `INFO_UF2.TXT` and `CURRENT.UF2`, and note the bootloader version
- [ ] Download the stock application and a bootloader package with S140 7.3.0
- [ ] Forced reboot and hold-to-DFU both work, **before** flashing anything new
- [ ] The new image starts at `0x27000` and has its own way into DFU
- [ ] Red, green, and blue light on the right pins
- [ ] Button reads high when pressed
- [ ] 0x77 and 0x5A answer with P1.07 high; 0x32 answers with P0.09 high
- [ ] LR2021 `GetVersion` answers, BUSY toggles, and the IRQ arrives on P1.01
- [ ] Transmit power changes across the whole range of settings
- [ ] Transmit and receive with another device
- [ ] NMEA arrives on P0.14, commands are acknowledged, and PPS toggles
- [ ] Flash ID reads `C8 40 17` after a cold start, not only a warm one
- [ ] Battery reading is about 4.3 V when full
- [ ] P1.03 is low while charging and releases when full
- [ ] System OFF current is in the tens of microamps
- [ ] The button and USB both wake it

## 14. Software support

| Project | Framework | Notes |
|---|---|---|
| [Meshtastic](https://github.com/meshtastic/firmware) | Arduino | `variants/nrf52840/seeed_mesh_tracker_X1`. Does not use the QSPI flash or RTC |
| [MeshCore](https://github.com/meshcore-dev/MeshCore) | Arduino | `variants/meshtracker_x1`. Does not use the RTC |
| [ZephCore](https://github.com/liquidraver/ZephCore) | Zephyr | MeshCore-compatible. The most complete devicetree, with useful comments. Drives the RTC and loads the LR2021 patch |
| [SoftRF](https://github.com/lyusupov/SoftRF) | Arduino | Aviation. The first public pin map. Installs S140 6.1.1 |
| [skyblip](https://github.com/fcatuhe/skyblip) | Zephyr | Aviation. Best published bench data (issue #169, `docs/bench`) |
| [gregario-hrm](https://github.com/okanon/gregario-hrm) | Zephyr | BLE relay. Best record of bootloader and reset behavior |
| [cb-tfc](https://github.com/perryc/cb-tfc) | Arduino | Aviation, with ADS-B reception. **Needs SoftRF's S140 6.1.1 bootloader** |
| [paraglidingBeacon](https://github.com/Breezedude/paraglidingBeacon) | Arduino | FANET, FLARM, and ADS-L. Detailed GNSS notes in `DEVELOPMENT.md` |
| [RadioLib](https://github.com/jgromes/RadioLib) | C++ library | LR2021 driver used by most of these. See §5.2 and §5.4 |

**These are not independent.**

- SoftRF (April 2026) and Meshtastic (July 2026) had pin maps before Seeed published
  its pin table. Neither says where the numbers came from.
- MeshCore's was cross-checked against Seeed's table and Meshtastic's.
- gregario's board files come from ZephCore.
- skyblip used SoftRF, Meshtastic, and Seeed. paraglidingBeacon used Meshtastic and
  Seeed. cb-tfc cites Seeed, and SoftRF for the PPS pin.

**Licenses:** Meshtastic and SoftRF are GPL-3.0. MeshCore, skyblip, cb-tfc, RadioLib,
and ZephCore's board files are MIT. gregario-hrm is Apache-2.0. Check
paraglidingBeacon's terms before reusing its code.

Known firmware problems on this board, as of 2026-12-24:

| Problem | Firmware |
|---|---|
| Draws about 10.8 mA when off, because power-off skips the shared shutdown code. Issue #3567 is closed, but the fixes (PRs #4036 and #3472) are still open | MeshCore |
| Transmit power hardly changes from +14 to +22, because of RadioLib's default power table (§5.4) | Meshtastic, MeshCore, and other RadioLib users |
| The LR2021 patch is not loaded. Meshtastic PR #12181 is open | Meshtastic, MeshCore |
| Transmit stops after two or three messages with `agc.reset.interval` set to 4; 0 works (issue #4139, one report) | MeshCore |
| Back-to-back packets can be dropped, from stale header state in the driver. Seen on an X1 running other firmware that shares it. PR #3956 is open, and a reviewer says it does not cover MeshCore's own receive path | MeshCore |
| Battery divider left on: while running (MeshCore), and also when switched off (Meshtastic) | MeshCore, Meshtastic |

## 15. Known discrepancies

| Claim | Source | Reality |
|---|---|---|
| "GNSS TX P0.13, RX P0.14" | Seeed pin table | Named from the nRF's side (§6.2) |
| No GNSS reset pin | Seeed pin table and diagram | P0.08, active high (§6.2) |
| No RTC, flash power switch, battery measurement, charger status, or USB detect | Seeed pin table | All are on the block diagram (§1) |
| P0.04 is `VCC_ADC` | MeshCore comment, older Meshtastic | GNSS PPS **(measured)** |
| P1.04 means "charge complete" | SoftRF, paraglidingBeacon | Probably power good (§4.3) |
| P1.07 powers the radio and GNSS | cb-tfc comment | Barometer, haptic driver, and buzzer only (§4.1) |
| TCXO on DIO3 | ZephCore's comment, and a Meshtastic macro name | VTCXO pin (§5.2) |
| TCXO needs 100 ms to start | ESPHome's pull request text, Seeed's tutorial | About 5 ms; the figure came from a units error, since fixed (§5.2) |
| Application may extend to `0xED000` or `0xEC000` | MeshCore's default linker script; gregario's partition table | UF2 writes stop at `0xEA000` (§11.5) |
| Waveform library 1 | Meshtastic, MeshCore | Library 6 for an LRA (§7.2) |
| No UF2 drive in Seeed's bootloader | cb-tfc README | There is one **(measured)**. The 1200-baud entry from Meshtastic hides it |
| Charger is a BQ24045 | Current diagram | First diagram: SGM40571. Not settled (§4.3) |
| Up to 22 dBm | Seeed | Certified by the FCC at about 11 dBm (§5.4) |
| Fully charged at 4.37 V | Seeed wiki | Cell limit 4.4 V. The BQ24045 regulates at 4.35 V typical; the SGM40571 comes in 4.2, 4.35, and 4.4 V versions. About 4.3 V at rest **(measured)** |
| Operates up to 60 °C | Seeed wiki, PDF datasheet | Product page says 55 °C |
| 8 mm thick | Seeed | Seeed's CAD file measures about 9 mm overall |
| Arrow directions on the block diagram | Seeed diagram | Some are backwards, such as the LR2021's reset and BUSY. Do not rely on them |

## 16. Regulatory

| Region | Reference |
|---|---|
| FCC | `Z4T-TRACKER-X1`, granted 2026-12-03. The schematic, block diagram, and bill of materials are withheld. Internal photos, RF reports, and antenna reports are listed as public, but could not be read for this document |
| EU | Test-lab verification LGT26F105C01 and Seeed's declaration of conformity, under EN 300 220 and EN 300 328 |
| UK | Seeed's declaration of conformity, under the BS versions of the same standards |
| Japan | Seeed claims TELEC certification without giving a number |

The EU and UK declarations name only the Meshtastic SKU, and give no power or antenna
gain.

## 17. Open questions for hardware

### 17.1 With the case closed

1. P1.04 and P0.05 with USB unplugged. This settles what P1.04 is.
2. The nRF52840's `MAINREGSTATUS` and `REGOUT0`, which give the voltage mode and
   possibly the logic voltage.
3. Whether L5 is tracked: the reply to `$PAIR105`, and signal IDs in `GSV`.
4. Battery reading against a meter, and the divider's real settling time.
5. Whether RTC output (P0.31) is the interrupt or the clock output.
6. Radio current asleep, and with NRESET held low.
7. GNSS current in backup.
8. Whether a USB-C to USB-C cable charges it.
9. What answered once at 0x0E on the sensor bus during a skyblip scan.
10. Antenna gain, and the power setting used for certification. The FCC's antenna and
    RF reports may answer both.

### 17.2 With the case open

The FCC's internal photos may answer items 1–3 without opening a unit.

1. The charger's marking, and its current-setting resistor.
2. **Whether the LR2021's DC-DC inductor is fitted** (§5.3). A current measurement
   on each regulator would also answer this, without opening the case.
3. Whether the nRF52840's REG0 and REG1 inductors are fitted.
4. The logic rail's voltage and its regulator.
5. SWD pad positions and `APPROTECT` state.
6. Conducted transmit power, and antenna match at 868 and 915 MHz.
7. Motor, buzzer, and TCXO part numbers.
8. How to open and reseal the case.

## 18. Sources

Seeed:

- Introduction and pin table: https://wiki.seeedstudio.com/meshtracker_x1_intro/
- Block diagram, current:
  https://files.seeedstudio.com/wiki/SenseCAP/MeshTrackerX1/HardwareDiagram729.png
- Block diagram, first version, with the unfitted sensors:
  https://files.seeedstudio.com/wiki/SenseCAP/MeshTrackerX1/HardwareDiagram.png
- Exploded view, with test pad labels:
  https://files.seeedstudio.com/wiki/SenseCAP/MeshTrackerX1/HardwareDiagramBu.png
- Datasheet: https://files.seeedstudio.com/Bazaar/product_pdf/100093876.pdf
- Getting started, with DFU and recovery steps:
  https://wiki.seeedstudio.com/x1_get_started_for_meshtastic/ (Meshtastic),
  https://wiki.seeedstudio.com/sensecap_meshtracker_x1_meshcore/ (MeshCore)
- Battery certification:
  https://files.seeedstudio.com/wiki/SenseCAP/MeshTrackerX1/Battry_Certification.zip
- Power consumption spreadsheet:
  https://files.seeedstudio.com/wiki/SenseCAP/MeshTrackerX1/X1_for_Meshtastic_Consumption_Test_and_Battery_Life_Calculation.xlsx
- Case (STEP):
  https://files.seeedstudio.com/wiki/SenseCAP/Meshtastic/X1_Shell_20260914.stp
- Product pages:
  https://www.seeedstudio.com/sensecap-meshtracker-x1-meshtastic-gps-tracker-p-6935.html,
  https://www.seeedstudio.com/SenseCAP-MeshTracker-X1-for-Meshcore-p-7047.html
- CE certificate:
  https://files.seeedstudio.com/Seeed_Certificate/documents_certificate/100093876-CE.pdf
- FCC filing: https://fccid.io/Z4T-TRACKER-X1

Bootloaders:

- Seeed's build:
  https://github.com/WayenWeng/Adafruit_nRF52_Bootloader/tree/b93789fe53e1e096912439e52fa990cf98bed81e/src/boards/mesh_tracker_x1_v2
- Meshtastic's build:
  https://github.com/meshtastic/nRF52_Bootloader/tree/master/src/boards/mesh_tracker_x1
- SoftRF's build (S140 6.1.1):
  https://github.com/lyusupov/Adafruit_nRF52_Bootloader/releases/tag/0.11.0
- The S140 6.1.1 problem: https://github.com/meshtastic/web-flasher/pull/419

Components:

- nRF52840: https://docs.nordicsemi.com/bundle/ps_nrf52840/page/keyfeatures_html5.html
- LR2021 datasheet, Rev. 2.2 (section and table numbers here are from this revision):
  https://components101.com/sites/default/files/2026-08/LR20xx-Datasheet-.pdf
- LR2021 datasheet, Rev. 2.1:
  https://mm.digikey.com/Volume0/opasdata/d220001/medias/docus/8924/600_62785538.LR20xxDatasheet_V2_1.pdf
- LR2021 product page: https://www.semtech.com/products/wireless-rf/lora-plus/lr2021
- LR2021 driver, power tables, and patch: https://github.com/Lora-net/usp
- AG3335 commands (Quectel LC29H, same family):
  https://forums.quectel.com/uploads/short-url/gJTnPOK8MkEJIgLFR7QgjvrpUey.pdf
- BQ24045: https://www.ti.com/lit/ds/symlink/bq24045.pdf
- SGM40571: https://sg-micro.com/product/SGM40571
- DRV2605L: https://www.ti.com/lit/ds/symlink/drv2605l.pdf
- SPA06-003: https://www.lcsc.com/product-detail/C30589048.html
- GD25Q64E: https://download.gigadevice.com/Datasheet/DS-00484-GD25Q64E-Rev1.6.pdf
- YSN8900 application manual (AP3, AP5, and APF versions; none found for the EP3):
  https://atta.szlcsc.com/upload/public/pdf/source/20260413/774278875D37C2548F5646C53400CD1C.pdf

Firmware, at the revisions examined on 2026-12-24:

- Meshtastic `566e23b`:
  https://github.com/meshtastic/firmware/tree/566e23b/variants/nrf52840/seeed_mesh_tracker_X1
  - GNSS backup and wake: https://github.com/meshtastic/firmware/pull/11889
  - PPS: https://github.com/meshtastic/firmware/pull/12324
  - LR2021 DC-DC: https://github.com/meshtastic/firmware/pull/12476
  - LR2021 patch: https://github.com/meshtastic/firmware/pull/12181
  - SBAS: https://github.com/meshtastic/firmware/issues/12384
- MeshCore `0ec9083`:
  https://github.com/meshcore-dev/MeshCore/tree/0ec9083/variants/meshtracker_x1
  - Off current: https://github.com/meshcore-dev/MeshCore/issues/3567,
    https://github.com/meshcore-dev/MeshCore/pull/4036,
    https://github.com/meshcore-dev/MeshCore/pull/3472
  - Charger status: https://github.com/meshcore-dev/MeshCore/pull/3125
  - LR1110 DC-DC on the T1000-E: https://github.com/meshcore-dev/MeshCore/pull/3427
  - LR2021: https://github.com/meshcore-dev/MeshCore/pull/3563 (DC-DC),
    https://github.com/meshcore-dev/MeshCore/pull/3956,
    https://github.com/meshcore-dev/MeshCore/issues/4139
- ZephCore `e6da09f`:
  https://github.com/liquidraver/ZephCore/tree/e6da09f/zephcore/boards/nrf52840/meshtracker_x1
- gregario-hrm `c70b84f`:
  https://github.com/okanon/gregario-hrm/blob/c70b84f/docs/boards/meshtracker_x1.md
- skyblip `4483be8`:
  https://github.com/fcatuhe/skyblip/tree/4483be8/firmware/boards/seeed/meshtracker_x1
  - Bench log: https://github.com/fcatuhe/skyblip/issues/169
  - Discharge run:
    https://github.com/fcatuhe/skyblip/blob/4483be8/docs/bench/2026-12-02-power-run-D582.md
- SoftRF `06a2eb3`:
  https://github.com/lyusupov/SoftRF/blob/06a2eb359f812595bba3ca169b8aa719c38917d3/software/firmware/source/SoftRF/src/platform/iomap/Seeed_X1.h
- cb-tfc `4bbe5ea`:
  https://github.com/perryc/cb-tfc/blob/4bbe5ea/firmware/cb-tfc/src/board.h
- paraglidingBeacon `1ad44bc`:
  https://github.com/Breezedude/paraglidingBeacon/blob/1ad44bc/DEVELOPMENT.md
  - X1 mistaken for a T1000-E: https://github.com/Breezedude/paraglidingBeacon/issues/8
- RadioLib `b134edb`, power table: https://github.com/jgromes/RadioLib/issues/1928,
  https://github.com/jgromes/RadioLib/pull/1909
- ESPHome LR2021 support: https://github.com/esphome/esphome/pull/24062
- GNSS rate limit and `$PAIR003`:
  https://forum.seeedstudio.com/t/mesh-tracker-x1-ag3335m-v3-3-0-refuses-fix-rates-above-1-hz-pair050-fails/296047

## 19. Machine-readable summary

```yaml
board:
  manufacturer: Seeed Studio
  model: SenseCAP MeshTracker X1
  skus: [100093876, 100019795]
  pcb_revisions_known: [v1.0]
  published_schematic: false
  fcc_id: Z4T-TRACKER-X1
  dimensions_mm: [90, 57, 8]

mcu:
  part: nRF52840
  flash_bytes: 1048576
  ram_bytes: 262144
  lfclk: crystal_32768hz        # inferred
  logic_voltage: 3.0            # inferred from a pad label
  lfclk_pins: [P0.00, P0.01]    # inferred
  uicr: { nfcpins: gpio, pselreset: P0.18, bootloader_address: 0xF4000, mbr_params_page: 0xFE000 }

radio:
  part: LR2021
  spi: { sck: P0.11, mosi: P1.09, miso: P1.08, nss: P0.12, mode: 0, max_hz: 16000000 }
  reset: { pin: P1.10, active_level: low }
  busy: { pin: P0.07, active_level: high }
  irq: { pin: P1.01, chip_dio: 8, active_level: high }
  tcxo_voltage: 1.6
  tcxo_startup_ms: 5
  regulator: [ldo, dcdc]        # LDO after reset; DC-DC probable but unconfirmed
  rf_switch: none
  band_mhz: [863, 928]
  power_switch: none

gnss:
  part: AG3335M
  uart: { mcu_tx: P0.13, mcu_rx: P0.14, baud: 115200 }
  power: { pin: P1.11, active_level: high }
  backup_power: { pin: P1.13, active_level: high }
  reset: { pin: P0.08, active_level: high }
  sleep_int: { pin: P0.30, running_level: high }
  rtc_int: { pin: P0.29, idle_level: low, wake: high_pulse }
  pps: { pin: P0.04, edge: rising, pull: none }
  max_fix_rate_hz: 1

sensor_rail:
  enable: { pin: P1.07, active_level: high }
  powers: [barometer, haptic, buzzer]

i2c:
  sensors: { sda: P1.15, scl: P1.14 }
  rtc: { sda: P0.26, scl: P0.27 }

barometer: { part: SPA06-003, address: 0x77, id_register: 0x0D, id: 0x11 }
haptic: { part: DRV2605L, address: 0x5A, enable: { pin: P1.05, active_level: high }, actuator: LRA, library: 6 }
buzzer: { pin: P0.25, type: passive }

rtc:
  part: YSN8900EP3
  address: 0x32
  register_layout: RX8900
  power: { pin: P0.09, active_level: high }
  output: P0.31
  retains_time_across_reboot: false

flash:
  part: GD25Q64E
  size_bytes: 8388608
  jedec_id: [0xC8, 0x40, 0x17]
  qspi: { sck: P0.19, cs: P0.20, io: [P0.21, P0.22, P0.23, P1.00] }
  power: { pin: P0.15, active_level: high }
  quad_enable: status_register_2_bit_1

user_io:
  button: { pin: P0.06, active_level: high, pull: down }
  led: { red: P0.03, green: P0.24, blue: P0.28, active_level: high }

battery:
  capacity_mah: 1100
  cell_charge_limit_v: 4.4
  rested_full_v: 4.3            # measured, 4.30-4.33
  adc: { pin: P0.02, channel: AIN0, multiplier: 2.0 }
  divider_enable: { pin: P1.06, active_level: high }

charger:
  part: [BQ24045, SGM40571]     # sources disagree
  charging: { pin: P1.03, active_level: low, pull: up }
  power_good: { pin: P1.04, active_level: low, pull: up }   # inferred
  usb_detect: { pin: P0.05, active_level: high }            # level from code only

bootloader:
  type: adafruit_uf2
  usb_id: "2886:0057"
  volume: X1
  softdevice: S140 7.3.0
  application_start: 0x27000
  application_end: 0xEA000
  uf2_family: 0xADA52840

not_fitted:
  - { part: LSM6DSOW, address: 0x6A, interrupt: P1.02 }
  - { part: BMM350, address: 0x14, interrupt: P1.12 }
unassigned_pins: [P0.10, P0.16, P0.17]   # some ports define a UART on P0.16, P0.17
```
