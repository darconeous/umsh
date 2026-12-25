# Seeed Studio Wio Tracker L2 / L2 Pro Hardware Reference

This document describes the **Seeed Studio Wio Tracker L2** and **L2 Pro**, an
ESP32-S3 and SX1262 board with a 3.2" touchscreen, for anyone writing firmware
for them. It combines:

- Seeed's block diagram, pin table, product datasheets, photographs, and power
  spreadsheet for the L2
- Seeed's datasheet and KiCad schematic for the **Wio-S3** module that carries
  the ESP32-S3 and the radio
- Datasheets for the parts on the board, where public
- Meshtastic's `seeed_wio_tracker_L2` variant and MeshCore's proposed
  `wio-tracker-l2` variant
- Several independent ports whose authors report running them on a real unit,
  chiefly spangap, Tactility, meshpunk, wadamesh, and micropixel

**Seeed has not published a schematic for the board itself**, only for the
module. What Seeed labels "Schematic Diagram" is a block diagram. Everything
about the board outside the module therefore rests on that diagram, the pin
table, photographs, and what firmware does.

Where sources disagree, the disagreement is stated. Statements are marked:

- **(analysis)**: worked out here from datasheets, schematics, or code
- **(reported)**: someone else says they observed it on hardware

None of it has been checked on a unit for this document. What needs checking is
in §19. Most pin maps in circulation were copied from Meshtastic's, so several
projects agreeing is not independent confirmation.

> **Identification warning**
>
> - The **Wio Tracker L1** is a different, nRF52840 board. Nothing here applies
>   to it ([`seeed-wio-tracker-l1-pro-hardware.md`](seeed-wio-tracker-l1-pro-hardware.md)).
> - Seeed writes expander pins as `EXP_Pxy`, meaning port *x*, bit *y*.
>   `EXP_P15` is port 1 bit 5, or linear index **13**, not 15 (§5.2).
> - Pre-release material calls the board `square`, "alpha", or "DVT". No pin
>   change between those units and retail ones has been reported.

---

## 1. Summary

- **Wio-S3 module**: ESP32-S3R8 at up to 240 MHz, 16 MiB quad flash, 8 MiB
  **octal** PSRAM, and an SX1262 on a private SPI bus
- SX1262 with a TCXO **and the antenna switch** powered from DIO3, which must be
  set to **3.0 V** (§6.2)
- 3.2" IPS LCD, NV3031B controller on **quad SPI**, used as 320×240 landscape,
  with no D/C, tearing, or readback line
- GT911 capacitive touch and an LP5814 backlight driver, both on I²C
- A 16-bit **I²C GPIO expander** that switches almost every rail and reset. No
  peripheral except the radio works until it is set up
- Quectel L76K GNSS receiver; microSD on 1-bit SDMMC
- ES8311 speaker DAC, ES7243E microphone ADC, and a speaker amplifier
- ADS1115 for battery voltage; AW35615 USB-C controller, which can also source
  5 V
- USB-C on the ESP32-S3's native USB; no USB-UART bridge
- USB, solar, and Li-ion inputs behind one charger. **No charge status reaches
  firmware**
- A slide switch that cuts system power and USB data; no software power-off
- **No RTC, no 32 kHz crystal, no fuel gauge, no accelerometer, no haptics**

### 1.1 GPIO map

| GPIO | Function | Notes |
|---:|---|---|
| 0 | User/Boot button | Active low; 10 kΩ pull-up in the module; strap |
| 1 | microSD D0 | |
| 2 | microSD CLK | |
| 3 | microSD CMD | Strap (JTAG source; ignored by default) |
| 4 | SX1262 SCK | Inside the module |
| 5 | SX1262 MISO | Inside the module |
| 6 | SX1262 MOSI | Inside the module |
| 7 | SX1262 NRESET | Inside the module |
| 8 | SX1262 BUSY | Inside the module |
| 9 | SX1262 DIO1 | Inside the module; can wake from deep sleep |
| 10 | I²S MCLK | Both codecs |
| 11 | I²S BCLK | Both codecs |
| 12 | I²S LRCK | Both codecs |
| 13 | Grove D2 | SDA by convention |
| 14 | Grove D1 | SCL by convention |
| 15 | I²S data in | From the ES7243E |
| 16 | I²S data out | To the ES8311 |
| 17 | GNSS UART, ESP32 **TX** | To the receiver's RXD |
| 18 | GNSS UART, ESP32 **RX** | From the receiver's TXD |
| 19, 20 | USB D−, D+ | |
| 21 | SX1262 NSS | Inside the module |
| 38–41 | LCD D3, D2, D1, D0 | In that order: D0 is 41 |
| 42 | LCD clock | |
| 43 | Mesh LED (green), active high | Also UART0 TX (§13) |
| 44 | Not assigned by Seeed | UART0 RX |
| 45 | Expander interrupt, active low | **Flash-voltage strap** (§4.1) |
| 46 | LCD chip select | Boot-mode strap |
| 47 | I²C SDA | |
| 48 | I²C SCL | |

GPIO26–37 belong to the flash and PSRAM. The only GPIOs on a user connector are
the two on the Grove port. The `RX` and `TX` holes (§4.2) may expose two more.

GPIO45 is missing from Seeed's pin table and diagram. It comes from Meshtastic,
and spangap confirms it on a unit **(reported)**.

### 1.2 I²C map

One bus, SDA 47 and SCL 48:

| Address | Part | Notes |
|---|---|---|
| `0x14` | ES7243E microphone ADC | Needs expander P0.4. Also a GT911 address (§8.1) |
| `0x18` | ES8311 speaker DAC | Probably needs P0.4 |
| `0x21` | GPIO expander | |
| `0x22` | AW35615 USB-C controller | |
| `0x2C` | LP5814 backlight driver | |
| `0x34` | LP5814 **broadcast** address | Not a second chip. Scanners take it for a TCA8418 or an AXP PMIC |
| `0x48` | ADS1115 | |
| `0x5D` | GT911 touch | Needs P0.5 and the reset strap |

## 2. Variants and identification

| | Wio Tracker L2 | Wio Tracker L2 Pro |
|---|---|---|
| SKU | 100026809 | 100029766 |
| Form | Board and screen, no case | Case, battery and antennas fitted |
| Size | 81.6 × 63.6 × 23 mm | 87.5 × 69 × 26.6 mm, antenna folded |
| Weight | Not published | 171.5 g |
| In the box | LoRa, 2.4 GHz, and GNSS antennas, speaker, 3000 mAh battery, RP-SMA to SMA adapter | RP-SMA to SMA adapter |

The electronics appear identical: every port uses one image for both, and no
source describes a way to tell them apart in firmware.

Both carry the module's FCC ID, `Z4T-WIO-S3`. The rear plate is marked
"Wio Tracker L2 -Fixed v1.0"; no revision mark is visible on the main board in
the photographs. Meshtastic's hardware model number is 137
(`SEEED_WIO_TRACKER_L2`).

The pin table also describes an e-paper version (§7.7). No such product or port
was found.

## 3. The Wio-S3 module

The module has its own datasheet and a full KiCad schematic (§20), so this
section is well supported.

| Item | Part |
|---|---|
| MCU | ESP32-S3R8: 8 MiB octal PSRAM in the package, 3.3 V |
| Flash | W25Q128JVSIQ, 16 MiB, quad, **2.7–3.6 V** |
| Main crystal | 40 MHz |
| Radio | SX1262IMLTRT, with its DC-DC inductor fitted |
| Radio clock | 32 MHz TCXO, 2 ppm |
| Antenna switch | SKY13453-385LF |
| Antennas | Two U.FL/IPEX sockets: 2.4 GHz and sub-GHz |
| Supply | One 3.3 V pin, 3.0–3.6 V |

- Flash runs in QIO mode and PSRAM in octal mode, both at 80 MHz (`qio_opi` in
  Arduino terms).
- A 32 MiB flash position exists on the schematic, marked not fitted. No L2 with
  32 MiB has been reported.
- There is **no 32.768 kHz crystal**. Its pins, GPIO15 and 16, carry I²S data.
  The RTC slow clock is the internal RC oscillator, so timekeeping across deep
  sleep is poor. There is no RTC chip either: the time must come from GNSS, a
  phone, or the network.
- The operating limit is 65 °C, set by the octal PSRAM. The datasheet's own
  "85 °C" applies only with PSRAM ECC, which costs 1/16 of the memory.

## 4. Boot, USB, and flashing

### 4.1 Straps

The only pull resistors in the module are 10 kΩ pull-ups on reset and GPIO0. The
board's own pulls are unknown.

| Pin | On this board | Consequence |
|---|---|---|
| GPIO0 | User/Boot button | Hold during reset for download mode |
| GPIO3 | microSD CMD | Selects the JTAG source, but only if the `STRAP_JTAG_SEL` eFuse is burned. Harmless as shipped |
| GPIO45 | Expander interrupt | See below |
| GPIO46 | LCD chip select | Must read low, with GPIO0 low, for download mode |

**Do not add a pull-up to GPIO45.** At reset it selects the flash supply: low for
3.3 V, high for 1.8 V, and this flash needs at least 2.7 V. The expander's
interrupt is an open-drain output that idles released, so it would normally have
an external pull-up of about 10 kΩ, which would overpower the chip's internal
45 kΩ pull-down and stop the board booting **(analysis)**. Shipping boards do
boot, so either there is no strong pull-up, or the module's `VDD_SPI_FORCE`
eFuse is burned and the strap is ignored. Nobody has published which. Ports that
use the interrupt turn on the ESP32's internal pull-up after boot, which is safe
because the strap has been read by then. Others poll the expander and leave
GPIO45 alone.

Pressing the WAKE button can only pull GPIO45 low, which is the safe direction.

**Do not pull GPIO46 up either**, or the User/Boot button stops being able to
enter download mode.

### 4.2 USB

The USB-C port goes to the ESP32-S3's USB-Serial-JTAG block (`303A:1001`). There
is no bridge chip and no UF2 bootloader. Use it for the console: UART0's TX pin
drives an LED (§13).

Three plated holes beside the GNSS connector are marked `GND`, `RX`, and `TX`.
Seeed does not say which UART they belong to.

**The slide switch must be on.** Seeed's block diagram shows it controlling a
switch in the USB data lines, so the board does not enumerate when off.

### 4.3 Download mode

Hold **User/Boot**, press and release **RST**, then release User/Boot. Seeed also
documents: switch off, connect USB, hold User/Boot, switch on, and release after
two seconds. The screen stays black.

Automatic reset is unreliable **(reported)**:

- With the factory firmware running, `esptool`'s default reset failed for one
  user and `--before usb-reset` worked.
- After writing, a unit can stay in the ROM loader. Use
  `--after watchdog-reset`, or press RST.
- Meshtastic's board file asks for a 1200 bps touch. That needs cooperating
  firmware, so it is no help with a blank or crashed board **(analysis)**.

### 4.4 Backup, restore, and layout

**Back up the flash first.** No download link for Seeed's factory image was found.

```text
esptool --chip esp32s3 read-flash 0 0x1000000 l2-backup.bin
```

The backup includes the stock firmware's private node key, so store it
accordingly.

The board ships with Meshtastic. Meshtastic's released build is
`seeed_wio_tracker_L2-tft`, in the ESP32-S3 archive of each release that supports
the board, and its web flasher lists the board as "Seeed Wio Tracker L2". Write
the `.factory.bin` at offset 0 after a full erase.

Meshtastic and Cairn both use Arduino's `default_16MB.csv`:

| Partition | Offset | Size |
|---|---|---|
| Bootloader | `0x0` | |
| Partition table | `0x8000` | |
| `nvs` | `0x9000` | `0x5000` |
| `otadata` | `0xE000` | `0x2000` |
| `app0` | `0x10000` | `0x640000` |
| `app1` | `0x650000` | `0x640000` |
| `spiffs` | `0xC90000` | `0x360000` |
| `coredump` | `0xFF0000` | `0x10000` |

Writing only an application at `0x10000` appears to do nothing if the last OTA
update left `app1` active. Erase `otadata` as well.

## 5. GPIO expander

### 5.1 The part

A 16-bit, PCA9535-compatible expander at `0x21`. Sources call it TCA9535,
PCA9535, or PCA9555. PCA9535 is the best supported: micropixel names it, citing
Seeed's board support code and a schematic. The register map is the same for all of
them:

| Register | Ports 0, 1 | Power-on value |
|---|---|---|
| Input | `0x00`, `0x01` | |
| Output | `0x02`, `0x03` | `FF FF` |
| Polarity | `0x04`, `0x05` | `00 00` |
| Configuration (1 = input) | `0x06`, `0x07` | `FF FF` |

A multi-byte write alternates within a pair: starting at `0x03` writes port 1 and
then port 0.

The 9555 versions have internal input pull-ups and the 9535 versions do not. Do
not depend on them.

### 5.2 Line map

| Line | Index | Function | Direction and polarity |
|---|---:|---|---|
| P0.0 | 0 | WAKE button | Input, low = pressed |
| P0.1 | 1 | "I²C interrupt" | Input; what drives it is unknown (§5.4) |
| P0.2 | 2 | microSD card detect | Input, low = card present (§11.3) |
| P0.3 | 3 | GT911 INT and address strap | Low during touch reset (§8.1) |
| P0.4 | 4 | **Audio codec supply** | High = on. Usually mislabeled (§5.3) |
| P0.5 | 5 | LCD and touch supply | High = on |
| P0.6 | 6 | LCD reset | Low = reset |
| P0.7 | 7 | Grove 5 V supply | High = on |
| P1.0 | 8 | GT911 reset | Low = reset |
| P1.1 | 9 | GNSS reset | **High = reset** |
| P1.2 | 10 | User LED | Disputed; probably high = lit (§13) |
| P1.3 | 11 | USB-C 5 V **output** | High = on. Keep low (§9.6) |
| P1.4 | 12 | Speaker amplifier | High = on |
| P1.5 | 13 | GNSS supply | High = on |
| P1.6 | 14 | microSD supply | High = on |
| P1.7 | 15 | Battery divider | High = on |

Seeed's table covers P0.0, P0.2, P0.5–P0.7, P1.1, P1.2, and P1.5. The rest come
from Meshtastic's variant and the ports that followed it.

Launcher's `connections.md` writes linear indices as `P08`–`P15`, so its `P11` is
the USB output while Seeed's `EXP_P11` is the GNSS reset.

### 5.3 P0.4 is not the LCD chip select

Meshtastic and MeshCore call P0.4 `LCD_CS`. The panel's chip select is GPIO46, in
Seeed's table and in both of those projects' own display drivers. Independent
accounts say P0.4 powers audio:

- Tactility: "After a cold boot the audio codecs only answer with this high"
  **(reported)**.
- micropixel names it the codec supply, citing Seeed's non-public board support
  code.
- spangap: it supplies the ES7243E. With it low, the unpowered codec holds SDA
  and SCL down and "every transaction on the board bus fails" **(reported)**.

It is not settled whether P0.4 feeds one codec or both. The bus-clamping effect
cannot hold in every state either: at power-on P0.4 is off and the expander
still answers. The safe rule is to **drive P0.4 high in the first write and leave
it high** until power-down.

### 5.4 Traps

**State outlives the ESP32.** The expander has no reset pin. Its outputs survive
the RST button, reflashing, and deep sleep; only the slide switch clears them. A
warm boot inherits whatever the last firmware left on, amplifier and 5 V output
included. Write every register at startup and never assume power-on values.

**Write levels before directions.** Output latches power up high. Making a line an
output before writing its latch drives it high for a moment. For P1.3 that puts
5 V on the USB connector, and for P1.4 it turns the amplifier on. Meshtastic's
startup does both.

**One owner must read the inputs.** Any input change asserts the interrupt, and
reading the port clears it. If a card-detect or button poll reads the port on its
own, it can swallow another line's event.

**Read before sleeping or waiting for an edge.** The interrupt stays low until the
port is read or the input returns to its previous level. A change that happened
before the handler was attached, and still holds, blocks every later edge. The
reverse matters too: if a button is released before the port is read, the falling
edge is the only evidence of the press.

**The interrupt can vanish early.** TI's PCA9535 and PCA9555 datasheets describe an
erratum: if the last register addressed was `0x00`, reading *another* device on
the bus releases the interrupt. meshpunk reports that touch reads clear
GPIO45 on this board **(reported)**, which fits. Latch the falling edge
rather than sampling the level, and finish each input read by writing a lone
pointer byte such as `0x02`.

**A failed read is not a pressed button.** Meshtastic's expander driver returns 0
on an I²C error, which reads as "pressed" on the active-low WAKE line.

### 5.5 I²C bus

- **Speed.** Meshtastic, spangap, Tactility, and wadamesh run 100 kHz.
  micropixel runs 400 kHz on a pre-release unit **(reported)**, and Meshtastic's
  display library uses 400 kHz for touch. Start at 100 kHz.
- **Pull-ups** are not documented. Ports also enable the ESP32's internal ones.
- **Unpowered parts load the bus.** Besides P0.4 above, Meshtastic says that once
  the LCD supply drops, "the unpowered touch controller clamps SDA/SCL". Make
  turning off P0.4 and P0.5 the last I²C write before power-down (§14.3).
- **Resetting the ESP32 cannot fix a bus clamped by an expander output.** If a
  retry of the "supplies on" write fails, only the slide switch will clear it
  **(analysis)**.
- **Use one driver.** LovyanGFX drives the touch controller through its own I²C
  code, outside Arduino `Wire`'s lock, and the collisions have caused errors in
  several ports.
- **Bound every wait.** Adafruit's ADS1115 library loops forever if the chip stops
  answering; wadamesh measured stalls of 3 to 94 seconds **(reported)**.

## 6. LoRa radio

### 6.1 Interface

| Signal | GPIO | Notes |
|---|---:|---|
| NSS | 21 | No external pull-up |
| SCK | 4 | 33 Ω series and 33 pF in the module |
| MOSI | 6 | |
| MISO | 5 | |
| NRESET | 7 | Active low |
| BUSY | 8 | |
| DIO1 | 9 | Interrupt |
| DIO2 | — | Antenna switch control, high = transmit |
| DIO3 | — | TCXO **and antenna switch** supply |

Every source agrees, including the module schematic. The bus is private. The
radio has no supply switch: put it to sleep by command, or it stays in standby.

Meshtastic defines `LORA_DIO2 8`. That is BUSY; the chip's DIO2 does not reach a
GPIO.

### 6.2 Set DIO3 to 3.0 V

| Source | DIO3 voltage |
|---|---|
| Wio-S3 datasheet | "recommended … 3.0 V" |
| Meshtastic, since PR 11960 (September 2026) | 3.0 V |
| spangap, Tactility, SquachWatch, Zephyr PR | 3.0 V |
| Meshtastic before that | 1.8 V |
| **MeshCore PRs 3381 and 3529** | **1.8 V** |
| wadamesh, Camillia, trail-mate | 1.8 V |

**Use 3.0 V** (`SetDIO3AsTCXOCtrl`, voltage code `0x06`). On the module schematic
DIO3 supplies both the TCXO and the SKY13453 antenna switch. The TCXO is listed
for 1.68–3.63 V, so it starts happily at 1.8 V and the radio initializes. The
switch is specified for 2.5–3.5 V, and its control input should not exceed its
supply. At 1.8 V the supply is out of range, and the control input, which DIO2
drives to about 3.3 V in transmit, is far above it **(analysis)**. At 3.0 V the
supply is in range. The control input can still sit about 0.3 V high, which is
inherent in the module's design.

The radio still works after a fashion at 1.8 V: MeshCore's author reports
sending and receiving. Expect unspecified loss and isolation, with no error to
show for it. **A successful initialization says nothing about this setting.** No
one has published a comparison.

Do not choose 3.3 V: the SX1262 needs its supply 200 mV above the DIO3 voltage.

Other points:

- Allow 5 ms for the TCXO to start: `97 06 00 01 40`. Its datasheet was not found.
- A `XOSC_START_ERR` flag after power-up is expected. Clear it and recalibrate.
- Disable any fallback to "no TCXO". RadioLib-based drivers may retry with DIO3
  at 0 V. There is no crystal, and the antenna switch would lose its supply.
- DIO3 is off in `STDBY_RC` and sleep, so the switch is unpowered there too.

### 6.3 Remaining configuration

| Setting | Value | Command |
|---|---|---|
| Antenna switch | DIO2 as RF switch | `9D 01` |
| Regulator | DC-DC; the inductor is fitted | `96 01` |
| Overcurrent limit | 140 mA | Register `0x08E7` = `0x38` |
| Image calibration | For the band in use | |

RadioLib's `begin()` sets the current limit to 60 mA and later power changes
preserve it. Set 140 mA explicitly to reach full power.

There is no external power amplifier, front-end module, or receive amplifier, and
no transmit or receive enable GPIO.

### 6.4 Band and power

| Claim | Source | Meaning |
|---|---|---|
| 22 dBm US915, 14 dBm EU868 | Seeed's wiki | Chip setting, and the EU regulatory limit |
| 20 dBm | Product datasheets | Rounded output |
| 20.9 dBm at 868 MHz, 20.74 dBm at 915 MHz | Module datasheet | Measured output |
| 0.109–0.116 W (20.4–20.6 dBm) | FCC grant, 902–928 MHz | Conducted output |

The right-hand column is **(analysis)**. One hardware version covers 863–928 MHz,
and the hardware does not enforce regional limits: that is up to firmware. The
wiki's introduction says 862–930 MHz; the specification tables say 863–928 MHz.

The module datasheet gives a sensitivity of −137 dBm at SF12, 125 kHz, 868 MHz.

### 6.5 Antennas

Three identical-looking U.FL/IPEX sockets sit close together:

| Socket | Location | Silkscreen |
|---|---|---|
| Sub-GHz | On the module, lower right corner in the rear photo | `SUB-G` |
| 2.4 GHz | On the module, upper left corner | `2.4G` |
| GNSS | On the main board, next to the GNSS module | `GNSS` |

The Pro's external connector is **RP-SMA**. An ordinary SMA antenna needs the
supplied adapter. On the bare L2 the antenna is loose in the box: connect it
before transmitting.

### 6.6 DIO1 as a light-sleep wake source

`gpio_wakeup_enable()` with a level trigger also changes the pin's normal
interrupt type. With an edge handler still attached, the handler then fires
continuously while DIO1 is high and trips the interrupt watchdog. This crashed
Meshtastic on this board (PR 12131) and applies to any ESP32 radio board:

1. Disable the DIO1 interrupt, then arm the level wake.
2. If DIO1 is already high, service the radio instead of sleeping.
3. After waking, disable the wake, restore the edge type, and re-enable the
   interrupt.
4. If DIO1 is still high, read the radio's status directly: that edge was missed.

## 7. Display

### 7.1 Interface

| Signal | Connection |
|---|---|
| Clock | GPIO42 |
| D0, D1, D2, D3 | GPIO41, 40, 39, 38 |
| CS | GPIO46 |
| Reset | Expander P0.6, active low |
| Supply | Expander P0.5 |
| Tearing effect | Not connected |
| D/C | None: commands are framed |

The controller is an **NV3031B**, native 240×320 portrait. No datasheet for it was
found. What follows comes from the LovyanGFX driver and from ports that report a
working display. Nearly every port uses the same initialization table, so their
agreement does not confirm individual values.

SPI mode 3. Each transaction starts with four bytes on one data line:

| Transaction | Bytes |
|---|---|
| Command | `02 00 <cmd> 00`, then parameters on one line |
| Pixels, four lines | `32 00 2C 00`, then data on four lines |
| Pixels, one line | `02 00 2C 00`, then data on one line |

- **Send each window in one chip-select assertion.** A new pixel transaction starts
  again at the window's first pixel.
- Pixels are RGB565, high byte first.
- Treat the panel as write-only. No one has demonstrated a register or memory
  read.

### 7.2 Clock

**Use 40 MHz.** Meshtastic, MeshCore, and others configure 75 MHz, but LovyanGFX's
divider calculation turns that request into 40 MHz on an ESP32-S3
**(analysis)**. So nothing shows that the panel works faster. At 40 MHz a full
frame takes 7.7 ms on the wire. There is no tearing signal to synchronize with.

### 7.3 Initialization

After the hardware reset, send command `00`, then:

| Command | Data |
|---|---|
| `FD` | `06 08` (unlock) |
| `60` | `0C` |
| `61` | `07 04` |
| `B4` | `01` |
| `B1` | `0F 02 03` |
| `B5` | `02 02 0A 14` |
| `B6` | `44 01 9F 00 02` |
| `DF` | `11` |
| `67` | `21` |
| `68` | `90 4F 27 21` |
| `E1` | `20 69` |
| `E4` | `69 20` |
| `E2` | `10 12 12 30 39 3F` |
| `E5` | `3F 33 2D 12 12 10` |
| `E0` | `06 06 0B 12 11 11 0E 19` |
| `E3` | `19 13 14 14 14 12 08 05` |
| `E6` | `00 FF` |
| `E7` | `01 04 03 03 00 12` |
| `E8` | `00 70 00` |
| `EC` | `54` |
| `FD` | `FA FC` (lock) |
| `3A` | `55` (RGB565) |
| `11` | None; sleep out, then wait 120 ms |
| `29` | `00` (display on; the dummy byte is in every driver) |
| `20` | None; inversion **off** |
| `36` | `A0` (landscape) |

The table is LovyanGFX's (`Panel_NV3031B.hpp`, FreeBSD license). It belongs to
this glass: drivers for other NV3031B panels use different values.

**Inversion is off.** Meshtastic sets `cfg.invert = true` with a comment that the
panel requires it, but LovyanGFX's NV3031B driver ignores that field and sends
`20`. spangap and Launcher both saw wrong colors with inversion on
**(reported)**.

`A0` (row order and row/column exchange) is upright landscape as cased, `60` is
the same turned 180°, and `C0` and `00` are the two portrait orientations. The
scan direction is reversed compared with an ST7789, so its values do not carry
over. The color order is RGB and there are no offsets.

### 7.4 Reset and sleep

- **Reset:** raise P0.5, wait 50 ms, hold P0.6 low for 10 ms, release, and wait
  120 ms. Meshtastic, MeshCore, and micropixel wait 500 ms, micropixel citing
  Seeed's board support code, but spangap and Tactility run with 120 ms
  **(reported)**. Try 500 ms if a panel fails to initialize.
- **Sleep:** command `10`.
- **Wake:** LovyanGFX's driver author found that a plain `11` leaves the image
  shifted, and that only a software reset (`01`), 120 ms, and full
  reinitialization cure it **(reported)**. Treat the frame memory as lost: redraw
  before turning the backlight on.
- The simplest way to blank the screen is to turn off the backlight and leave the
  panel running, as wadamesh and trail-mate do.

One MeshCore tester saw a bright green line along the right and bottom edges. The
port's author suspected a panel revision with a one-pixel offset. That user
interface does not paint the last row and column, so stale frame memory is a
simpler explanation **(analysis)**. No other port reports it. Clear the whole
panel after every initialization, and do not add an offset without evidence.

### 7.5 Backlight (LP5814)

A TI LP5814 four-channel current-sink driver at `0x2C`. Two register sets are in
use: Meshtastic's, which most ports copy, and micropixel's, which it describes as
the "same register sequence as the vendor BSP" (Seeed's board support code, not
public) and which ran on a pre-release unit **(reported)**.

| Register | Meaning in the datasheet | micropixel | Meshtastic |
|---|---|---|---|
| `0x00` | Chip enable | `01` | `01` |
| `0x01` | Full-scale range | `00`: 25.5 mA | `01`: 51 mA |
| `0x02` | Enable outputs 0–3 | `0F` | `0F` |
| `0x04` | Dimming modes | `F0`: all manual | `4E`; see below |
| `0x05` | Animation engine assignment | `F0` | `F0` |
| `0x14`–`0x17` | Channel current | `AF`: 17.5 mA | `C8`: 40 mA |
| `0x0F` | Apply registers `0x01`–`0x05` | `55` | `55` |
| `0x18`–`0x1B` | Brightness, effective at once | 0–255 | 0–255 |

**Use micropixel's values.** All four outputs follow the brightness registers, at
70 mA in all, with exponential dimming. For linear dimming write `00` to `0x04`.

**`4E` looks like a mistake copied from TI's color-animation example**
**(analysis)**. It puts outputs 1–3 under an animation engine that no port
starts, leaving only output 0 under direct control. The datasheet does not say
what the other three do then. **Do not correct `0x04` alone**: with Meshtastic's
currents, four manual outputs draw up to 160 mA, and the backlight's rating is not
published. Lower the range and channel currents too.

To turn it off, write 0 to `0x18`–`0x1B`, then 0 to `0x02`, `55` to `0x0F`, and 0
to `0x00`. That is standby, 22 µA typical.

- The driver keeps its state through an ESP32 reset. Zero the brightness early to
  avoid a flash of old content.
- Holding SCL low for 100 ms while SDA is high puts the chip in shutdown, and
  leaving shutdown resets its registers. Reinitialize it after recovering a stuck
  bus **(analysis)**.
- It is probably powered from P0.5. micropixel says so, citing Seeed's code, and
  spangap finds that it does not answer until the expander's supplies are on
  **(reported)**. Launcher initializes it before raising P0.5, but ignores I²C
  errors there. Raise P0.5 and wait 50 ms first, and reinitialize the chip
  whenever P0.5 has been off.

### 7.6 Power

In Seeed's figures the backlight is the largest steady load: 79 mA for the whole
board at 50% and 135 mA at 100%, against 88 to 124 mA while transmitting (§14.1).

### 7.7 E-paper option

Seeed's pin table lists an e-paper panel on the LCD's pins: clock 42, data 41,
**CS 40**, D/C 39, BUSY 38. It gives no reset or supply line. The block diagram
pictures a 2.13" panel without naming it. It is an alternative to the LCD, not an
addition.

## 8. Touch (GT911)

### 8.1 Address

| Signal | Connection |
|---|---|
| INT | Expander P0.3 |
| Reset | Expander P1.0, active low |

The GT911 takes its address from INT as reset is released: low for `0x5D`, high
for `0x14`. **Use `0x5D`.** The microphone ADC is at `0x14`, so a driver that falls
back to that address gets an answer from the codec, and dead touch. Check the
product ID, ASCII `911` at register `0x8140`.

Drive P0.3 and P1.0 low, wait 10 ms, raise P1.0, and wait 60 ms.

### 8.2 Interrupt or polling

Because INT goes to the expander, everyone polls. Two arrangements work
**(reported)**:

- **Hold P0.3 low permanently** (Meshtastic, MeshCore, spangap, meshpunk). The
  expander interrupt then stays quiet for the WAKE button. This departs from the
  GT911's documentation, which wants INT released after reset.
- **Make P0.3 an input** (Launcher, trail-mate, Tactility, micropixel). Expect
  GPIO45 activity on every touch. Zephyr's port notes that the expander can miss
  the short pulses.

Poll every 10–20 ms while a finger is down. spangap uses 50 ms and wadamesh 8 ms.

### 8.3 Coordinates

Read `0x814E`: bit 7 means data is ready and bits 3–0 give the number of points.
Points are 8 bytes each from `0x814F`. **Write 0 to `0x814E` afterward**, or the
same data repeats.

Raw coordinates are native portrait, 0–239 by 0–319. For the landscape
orientation in §7.3:

```text
x = 319 - raw_y
y = raw_x
```

Several ports arrive at this independently of their display library, and
micropixel's was checked in all four corners **(reported)**. No port writes the
controller's configuration.

[`lilygo-t-deck-hardware.md`](lilygo-t-deck-hardware.md) §7 covers the GT911's
registers and sleep behavior in more detail. If P0.3 is held low, touch cannot
wake the board.

## 9. Power

### 9.1 Power path

From Seeed's block diagram:

```text
USB-C 5 V ── PMOS switch ── diode ──┬── charger and power path ──┬── slide switch ── VIN
Solar ── reverse protection ─ diode ┘             │              │    (PMOS)
                                     Battery ── 2 A fuse,        └── status LED
                                                reverse protection

VIN ──┬── 3.3 V buck, 3 A max ── everything on 3.3 V
      ├── 5 V boost (P0.7) ── Grove
      └── diode ── 5 V boost (P1.3) ── USB-C VBUS
```

No charger, regulator, boost converter, or fuse part number is published, and none
can be read in the photographs found.

- USB and solar are joined through diodes, so both can be connected.
- Both 5 V outputs come after the slide switch.

### 9.2 Inputs

| Input | Published rating | Notes |
|---|---|---|
| USB-C | 5 V, "1.5 A" or "1 A" | Seeed's documents disagree. Charge current is not published |
| Solar | 5–13 V; the diagram says 5–12 V, and "<13.5 V" at the charger | JST-PH 2.0 mm, 2-pin |
| Battery | 3.7 V Li-ion, 4.2 V full, charge at 0–45 °C | 1.25 mm, **3-pin** |

- **Do not connect a nominal "12 V" solar panel.** Its open-circuit voltage can
  exceed 18 V.
- The Pro's case covers the solar connector.
- The wiki says the battery connector has 2 pins. The product datasheets and
  photographs show **3**.
- The connector's legends are printed sideways and are easy to misread. Starting
  from the USB-C end they appear to be `T`, `+`, `−`. In a reviewer's photo of a
  pre-production unit the wires are white, red, and black in that order
  **(analysis)**. `T` suggests a thermistor in the pack, but no document says so,
  or says how the charger behaves without one. **Confirm the polarity with a meter
  on a genuine pack before connecting another.**

### 9.3 Slide switch

Off removes 3.3 V, disconnects USB data, and resets the expander. Firmware gets no
warning and cannot read the switch. The charger is ahead of the switch, so
charging with the board off should work **(analysis)**, though nobody confirms
it.

### 9.4 Charge status

**None is available.** The charge LED hangs off the charger with no line to the
ESP32. Firmware can only see battery voltage and USB VBUS. Solar input is
invisible.

"USB present and voltage rising" is a workable estimate of charging. Meshtastic
reports charging whenever a USB supply is attached, including when full.

### 9.5 Battery voltage (ADS1115)

AIN0 through a 2:1 divider, enabled by P1.7.

1. Write `C3 83` to register `0x01`: single shot, AIN0 to ground, ±4.096 V, 128
   samples per second.
2. Wait 9 ms, then poll bit 15 of the register until it is set, with a time limit.
3. Read register `0x00` as a big-endian signed 16-bit value.
4. Millivolts at the battery = value ÷ 4.

**Use the ±4.096 V range.** Camillia and wadamesh select ±2.048 V, which clips at a
battery voltage of 4.096 V.

Many ports leave P1.7 on. wadamesh and Camillia raise it 10 ms before a read.
The divider's current is not known. spangap suggests that the converter itself
may also be on a switched supply, so set up the expander before probing `0x48`.

Meshtastic's discharge curve, from 100% down to 0% in steps of 10%:

```text
4180 4040 3864 3800 3745 3710 3687 3663 3623 3482 3300 mV
```

It is too generous at the top. In a full discharge logged by Cairn's author, it
showed 50% with 27% of the running time left, and 20% with 6% left
**(reported)**.

AIN1–AIN3 read 3285, 576, and 575 mV on one unit, and did not move between battery
and USB power **(reported)**. Their purpose is unknown.

### 9.6 USB-C controller (AW35615)

At `0x22`, with the register layout of an onsemi FUSB302. Charging from a USB-C
source needs no setup: the chip's reset state already presents itself as a sink.

**To detect USB power:** set register `0x0B` to `07`, then read bit 7 of register
`0x40`. **At the reset value of `0x0B` that bit stays 0 even with a cable
attached**, as MeshCore OM-lite's author found **(reported)**. MeshCore's proposed variant
reads the bit without that write, so it probably misses USB after a cold start
**(analysis)**.

Meshtastic instead enables CC toggling, and has to re-arm it after each
disconnection (PR 11801). For presence alone, polling the VBUS bit is simpler.

The bit reflects any supply on the port, including a charger without data lines.
It does not mean charging.

**Sourcing 5 V.** Raising P1.3 puts 5 V on the USB-C connector. The block diagram
shows the same signal disabling the USB input path, so **the board cannot charge
from USB in this state**. Never raise it with VBUS already present. A correct
implementation configures the AW35615 as a source, waits for a sink, confirms
VBUS is absent, and only then raises P1.3. meshpunk's `aw35615.cpp` and
`power_wio_l2.cpp` are the only working example found. The current limit is not
published.

The chip's interrupt output is unaccounted for. It may be what drives P0.1.

## 10. GNSS (Quectel L76K)

### 10.1 Interface

| Signal | Connection |
|---|---|
| Receiver TXD | GPIO18 (ESP32 RX) |
| Receiver RXD | GPIO17 (ESP32 TX) |
| Supply | Expander P1.5, high = on |
| Reset | Expander P1.1, **high = reset** |
| 1PPS, standby | Not documented |

9600 baud, 8N1. The module is marked `L76KB-A58` under the name L76K in Seeed's
photo. Meshtastic's "L76KB" refers to this.

**The naming trap.** Seeed's table calls GPIO18 `GNSS_RX`, meaning the ESP32's
receive pin. MeshCore calls the same pin `PIN_GPS_TX`, meaning the receiver's
output. The wiring is the same. wadamesh settled it by listening on both pins:
data appeared on GPIO18 only **(reported)**.

### 10.2 Reset and supply

- Preload P1.1 **low** unless you want reset asserted when the line becomes an
  output.
- Quectel specifies a reset pulse of at least 100 ms. Most ports use 10 ms, usually
  just after power-up, when the module resets itself anyway. MeshCore's author
  also uses 10 ms on a running receiver, but 100 ms is the documented figure.
- Test point TP23 carries the switched supply: 3.3 V on, 0 V off **(reported)**.
- The supply **stays on in deep sleep** unless firmware turns it off over I²C.
- Leave it off for a few hundred milliseconds before turning it on again, and do
  not drive GPIO17 high meanwhile.
- What feeds the module's backup supply is unknown. Assume that cutting power
  loses the time, ephemeris, and configuration, and send any configuration again.

The author of Meshtastic PR 12440 measured a fix in 41 seconds with 29 satellites
**(reported)**.

### 10.3 Commands

The L76K takes CASIC `$PCAS` sentences, not MediaTek `$PMTK`. It receives GPS,
QZSS, GLONASS, and BeiDou on L1 only. The "L5" on Seeed's block diagram describes
the antenna.

| Sentence | Effect |
|---|---|
| `$PCAS04,7*1E` | GPS, BeiDou, and GLONASS (default is GPS and BeiDou) |
| `$PCAS03,1,0,0,0,1,0,0,0,0,0,,,0,0*02` | GGA and RMC only |
| `$PCAS11,3*1E` | Vehicle dynamics |

- Give the UART a buffer of at least 1024 bytes if anything can stall the reader.
  MeshCore's author overflowed 256 during map drawing **(reported)**.
- The same author reports the receiver sometimes tracking strong satellites for
  minutes without a fix until it is reset. No one else has.
- A receiver with no backup supply can report an implausible date. Check it
  before setting a clock.

## 11. MicroSD

### 11.1 Interface

| Signal | Connection |
|---|---|
| CLK | GPIO2 |
| CMD | GPIO3 |
| D0 | GPIO1 |
| Supply | Expander P1.6, high = on |
| Card detect | Expander P0.2 |

**1-bit SDMMC only.** D1–D3 are not listed, so there is no chip select and SPI mode
is unavailable. In Arduino use `SD_MMC`, not `SD`. Mark D1–D3 as not connected so
the driver does not claim its default pins.

External pull-ups are not documented. Enable the internal ones
(`SDMMC_SLOT_FLAG_INTERNAL_PULLUP`).

### 11.2 Mounting

- Start at 20 MHz. Meshtastic uses 40 MHz without reported trouble; wadamesh chose
  20 MHz as a precaution.
- Wait 150 ms after turning the supply on. wadamesh found some cards not ready
  sooner. If mounting fails, it turns the supply off for 100 ms, on for 250 ms,
  and tries once more **(reported)**.
- Before turning the supply off, unmount and stop driving the three lines high.
- Seeed specifies 8–32 GB FAT32 cards. That is a firmware limit: Meshtastic
  patches ESP-IDF's FatFs to add exFAT.

### 11.3 Card detect

Low means a card is present, according to wadamesh and Zephyr's devicetree. That is
code, not a measurement, and most ports ignore the line.

## 12. Audio

### 12.1 Parts and wiring

| Function | Part | Address | Data pin |
|---|---|---|---:|
| Speaker DAC | ES8311 | `0x18` | GPIO16 |
| Microphone ADC | ES7243E | `0x14` | GPIO15 |
| Amplifier | NS4150B, according to micropixel | — | Enable: P1.4 |

Both codecs share MCLK 10, BCLK 11, and LRCK 12, with the ESP32 as I²S master, so
playback and recording must use the same sample rate. Use one full-duplex
controller, and MCLK at 256 × the sample rate. The ES8311's own ADC output is not
connected **(reported)**.

Seeed's diagrams draw one "CODEC" and do not name the ES7243E.

**The microphone is fitted**, despite "Pin Reserved" in the L2 Pro datasheet.
Seeed's photograph shows it, and spangap, Tactility, and meshpunk have recorded
from it **(reported)**.

The speaker is 6 Ω, 0.8 W, on a 2-pin connector. The amplifier can probably exceed
that, and its output is bridge-tied, so neither speaker pin may be grounded.

### 12.2 Microphone

- Raise P0.4 and allow 200 ms before the ES7243E answers.
- **The microphone is in the right I²S slot.** The left is silent. A mono capture
  normally takes the left.
- Use 32-bit slots with a 32-bit word select. ESP-IDF's Philips preset sets
  `ws_width` to the *data* width, which misaligns the right slot into loud noise
  when 16-bit data sits in 32-bit slots.
- Start MCLK first, then send this table, which spangap and meshpunk both use
  **(reported)**:

```text
01=3A 00=80 F9=00 04=02 04=01 F9=01 00=1E 01=00
02=00 03=20 04=01 0D=00 05=00 06=03 07=00 08=FF
09=CA 0A=85 0B=00 0E=BF 0F=80 14=0C 15=0C 17=02
18=26 19=77 1A=F4 1B=66 1C=44 1E=00 1F=0C
20=1A 21=1A
00=80 01=3A
16=3F 16=00
```

Registers `20` and `21` set the gain: `1A` is +30 dB, at 3 dB per step. Espressif's
`esp_codec_dev` follows the table with a step that puts the gain back to 0 dB, so
set it again afterward.

### 12.3 Speaker

- `esp_codec_dev` supports the ES8311 in DAC mode.
- Register `0x32` is the volume: `BF` is 0 dB and each step is 0.5 dB. Treat `BF`
  as the ceiling and scale samples in software. `arduino-audio-driver`'s "75%"
  comes to about +17 dB **(analysis)**.
- The ES8311 can refuse a write during setup **(reported)**. meshpunk and Ratspeak
  trace it to register `0x44`, which Espressif's driver writes twice, though they
  disagree on which write fails. spangap sees one refused write now and then and
  says the speaker works regardless. Do not treat it as a missing codec.
- Raise P1.4 and wait before playing: the amplifier needs 120 ms and Meshtastic
  allows 250 ms. Send silence meanwhile. Shorter waits lose the start of a tone.
- Turn P1.4 off when idle.
- Suspend both codecs explicitly to save power. They keep running through an ESP32
  reset.

## 13. Buttons and LEDs

| Control | Connection | Wakes from light sleep | Wakes from deep sleep |
|---|---|---|---|
| User/Boot | GPIO0, active low | Yes | Yes |
| WAKE (top edge) | Expander P0.0, active low | Yes, through GPIO45 | **No** |
| RST | Module reset | — | Resets |
| Power (slide) | Supply | — | — |

- GPIO45 is not an RTC GPIO, so nothing behind the expander can wake the chip from
  deep sleep: not WAKE, touch, or card insertion.
- User/Boot bounces. spangap waits 20 ms for it to settle **(reported)**.
- MeshCore compares WAKE with its level at boot, so holding it at power-on inverts
  it. It is active low.

| LED | Connection | Notes |
|---|---|---|
| Mesh, green (`MESH G`) | GPIO43, active high | |
| User, red (`USER R`) | Expander P1.2 | Polarity disputed |
| Charge | Charger | Not visible to firmware |

**The green LED lights by itself.** GPIO43 is UART0's TX, which idles high. Move the
console to USB and drive GPIO43 low **(reported)**. The ROM's boot messages still
make it flicker.

**P1.2 polarity.** MeshCore says active low, and that the line "doubles as GNSS
wakeup". Meshtastic, wadamesh, and Tactility hold it low as "off", and Zephyr
declares it active high. The second group is more convincing: with the line held
low, their users get GNSS fixes and do not report a lit LED **(analysis)**. A
Cairn user reported a red LED that stayed on constantly. That was closed as
resolved without explanation, so whether it was this LED or the charge LED is not
known.

**Do not copy `LED_POWER 46`** from Meshtastic's variant. GPIO46 is the LCD chip
select.

## 14. Consumption and sleep

### 14.1 Published figures

Seeed's spreadsheet, without supply voltage or firmware stated:

| State | Current |
|---|---:|
| Screen off | 16.3 mA |
| Screen on, 50% / 100% backlight | 79.3 / 135.1 mA |
| Transmitting, EU868 / US915 | 88.3 / 124.0 mA |
| GNSS | 32 mA |

The Wio-S3 module alone, at 3.3 V: 9.3 µA in deep sleep, 1.43 mA in light sleep
with the radio in standby, 5.5 mA receiving, and 125–127 mA transmitting at the
22 dBm setting.

**Do not plan around Seeed's battery life.** Its spreadsheet calculates 4.8–6.6 days
from the 3000 mAh battery with GNSS off. Users report:

| Running time | Conditions |
|---|---|
| About 28 h | Pre-release Meshtastic, screen off |
| About 23 h | Cairn, Bluetooth on, screen mostly off |
| Under 32 h | Cairn, Bluetooth on, GNSS and Wi-Fi off |

Those imply an average of roughly 95–130 mA, if the full 3000 mAh was delivered
**(analysis)**. Seeed's 16.3 mA presumably needs
light sleep. **No deep-sleep current for the whole board has been published.**

### 14.2 Light sleep

Wake on GPIO0 low, GPIO45 low, and GPIO9 high. Read the expander's inputs first,
and mask each pin's CPU interrupt while its level wake is armed (§5.4, §6.6).

### 14.3 Deep sleep, the only software "off"

Based on Meshtastic's `variant_shutdown()`:

1. Put the display, codecs, and SX1262 to sleep by command. Stop I²S, SD, and the
   GNSS UART, and stop driving their pins high.
2. Turn off the backlight (§7.5).
3. Set the AW35615's register `0x0B` to 0. Meshtastic omits this **(analysis)**.
4. As the **last** I²C transaction, write `03 00 00` to the expander: port 1 low,
   then port 0. P0.4 and P0.5 drop last, because the bus may not work afterward.
   It leaves P1.1 low, which is safe with the GNSS supply off.
5. Release SDA and SCL. Hold GPIO21 high with an RTC hold.
6. Wake on GPIO0 low (ext0) with its RTC pull-up enabled.

To wake on a received packet as well, leave the SX1262 receiving in step 1 and add
GPIO9 high (ext1). The radio then draws its receive current throughout.

The 3.3 V supply, expander, and radio stay powered. On waking, release the hold on
GPIO21 and set the expander up again.

## 15. Suggested startup sequence

This combines the ports' sequences with the points above. It has not been run as
written.

1. Drive GPIO21 (radio) and GPIO46 (LCD) high. Drive GPIO43 low once the console
   is on USB.
2. Start I²C at 100 kHz and find `0x21`, with a few retries.
3. Write `02 37 E2`: codec, LCD, GNSS, SD, and divider supplies on; LCD, touch, and
   GNSS in reset; Grove, LED, amplifier, and 5 V output off.
4. Write `04 00 00`, then `06 07 00` to make P0.0–P0.2 inputs and the rest outputs.
5. Wait 50 ms. Write `02 77 E3` to release the LCD and touch resets. Touch takes
   address `0x5D` because P0.3 is low.
6. Wait 120 ms. Write `02 77 E1` to release the GNSS reset.
7. Set the backlight to zero, initialize the panel, draw, then raise the
   backlight.
8. Check the touch controller's product ID.
9. Initialize the SX1262 with DIO3 at 3.0 V. This needs nothing from the expander
   and can run in parallel.
10. Set the AW35615's register `0x0B` to `07`. Read the battery.
11. Mount the SD card 150 ms or more after step 4; set up the codecs 200 ms or more
    after it.
12. Attach the GPIO45 falling-edge handler, read both input registers, and write a
    lone `02`.

Turn off supplies you do not use, except P0.4 and P0.5.

## 16. Connectors and layout

Seen from the rear, with the USB connector at the bottom:

| Edge | Items |
|---|---|
| Top | WAKE |
| Left, top to bottom | Power switch, User/Boot, microSD, RST, LEDs |
| Bottom, left to right | Grove, solar, USB-C |
| Right side of the main board | `SPK` (2-pin), `BAT` (3-pin) |

The main board screws to a larger plate that carries the screen. The Pro adds a
1/4" tripod thread on the bottom edge and an RP-SMA connector at the back, and
exposes Grove and USB-C but not solar.

### 16.1 Grove

| Silkscreen | Signal |
|---|---|
| `GND` | Ground |
| `5V` | 5 V boost, enabled by P0.7 |
| `D2` | GPIO13 |
| `D1` | GPIO14 |

Meshtastic, Tactility, and spangap all use **SDA = 13, SCL = 14**. The pins can
equally be a UART or plain GPIOs.

**The supply is 5 V and the ESP32-S3 is not 5 V tolerant.** Check that a module
does not pull its signals to its supply.

An older Seeed diagram, on the audio page, labels the Grove enable "GPIO07". That
is the radio's reset. It is expander P0.7.

## 17. Existing firmware

### 17.1 Meshtastic

Supported since 2026-08-29, in `variants/esp32s3/seeed_wio_tracker_L2`. Only the
`-tft` environment is released. As of December 2026 the board is in 2.8.x alpha
releases and not in a stable one.

| PR | Change |
|---|---|
| [10909](https://github.com/meshtastic/firmware/pull/10909) | Initial support |
| [11801](https://github.com/meshtastic/firmware/pull/11801) | USB detection |
| [11960](https://github.com/meshtastic/firmware/pull/11960) | DIO3 from 1.8 V to 3.0 V |
| [12131](https://github.com/meshtastic/firmware/pull/12131) | DIO1 interrupt storm |
| [12133](https://github.com/meshtastic/firmware/pull/12133) | WAKE button, shutdown, multi-touch |
| [12440](https://github.com/meshtastic/firmware/pull/12440), [12474](https://github.com/meshtastic/firmware/pull/12474) | GNSS supply control. The first has the measurements; the second was merged |

Do not use its early versions as a reference.

### 17.2 MeshCore

**Not merged as of 2026-12-24.** PR
[3381](https://github.com/meshcore-dev/MeshCore/pull/3381) adds
`variants/wio-tracker-l2` with companion, repeater, and room server builds, and is
open. PR [3529](https://github.com/meshcore-dev/MeshCore/pull/3529), a touch
interface, was closed. Both were developed on pre-release hardware.

### 17.3 Other useful references

| Project | License | Useful for |
|---|---|---|
| [spangap/hw-seeed-l2pro](https://github.com/spangap/hw-seeed-l2pro) | None stated: read, do not copy | The best single description. Says every peripheral it drives was run on a unit; leaves the AW35615, both LEDs, and Grove I²C unused |
| [Tactility](https://github.com/TactilityProject/Tactility) | GPL-3.0; drivers Apache-2.0 | ESP-IDF drivers for the panel, backlight, and codecs |
| [Zephyr PR 127349](https://github.com/zephyrproject-rtos/zephyr/pull/127349) | Apache-2.0 | Devicetree for most of the board, without the microphone or USB-C controller; open |
| [meshpunk](https://github.com/PhilMo6/meshpunk) | MIT | USB host with 5 V out, microphone, deep sleep |
| [micropixel](https://github.com/78/micropixel) | Apache-2.0 | Pin names and settings credited to Seeed's private code and board schematic |
| [Launcher](https://github.com/bmorcelli/Launcher) | MIT | Short and readable setup |
| [wadamesh](https://github.com/ALLFATHER-BV/wadamesh) | GPL-3.0 | SD and I²C failure handling |

A GitHub search found no Rust support for the board.

## 18. Known discrepancies

| Claim | Source | Assessment |
|---|---|---|
| DIO3 at 1.8 V | MeshCore PRs, wadamesh, Camillia, trail-mate | 3.0 V (§6.2) |
| P0.4 is the LCD chip select | Meshtastic, MeshCore | Codec supply; the chip select is GPIO46 (§5.3) |
| `LED_POWER 46` | Meshtastic | GPIO46 is the LCD chip select (§13) |
| `LORA_DIO2 8` | Meshtastic | GPIO8 is BUSY (§6.1) |
| Panel requires inversion | Meshtastic comment | Its driver sends inversion off (§7.3) |
| Panel runs at 75 MHz | Meshtastic, MeshCore | 40 MHz after the divider (§7.2) |
| 500 ms needed after LCD reset | Meshtastic, MeshCore, micropixel | 120 ms works (§7.4) |
| P1.2 is active low and wakes the GNSS receiver | MeshCore | Probably neither (§13) |
| Battery connector has 2 pins | Seeed's wiki | 3 (§9.2) |
| Microphone is "Pin Reserved" | L2 Pro datasheet | Fitted (§12.1) |
| Grove enable is GPIO07 | Seeed's audio page | Expander P0.7 (§16.1) |
| L2 Pro measures 87.5 × 69 × 26.6 **cm** | L2 Pro datasheet | Millimeters |
| GNSS antenna covers L5 | Seeed's block diagram | The L76K receives L1 only (§10.3) |
| Days of battery life | Seeed's spreadsheet | About one day reported (§14.1) |

## 19. Open questions for hardware

In rough order of consequence:

1. **GPIO45.** Run `espefuse.py summary` and record the `VDD_SPI` eFuses. Measure
   the pin while holding RST, just after switching on with no button pressed: a
   pending expander interrupt also holds it low.
2. **DIO3 voltage.** Compare conducted power and received signal strength at 1.8 V
   and 3.0 V.
3. **Backlight.** Compare brightness and current between micropixel's and
   Meshtastic's settings (§7.5) at the same PWM value.
4. **P0.4.** With it low, see whether the bus still works, and which of `0x14` and
   `0x18` answer.
5. **What P0.5 and P1.7 supply.** Turn each off and probe `0x2C`, `0x48`, and
   `0x5D`.
6. **P1.2.** Find which level lights the red LED, and whether it affects GNSS.
7. **P0.1.** Find what drives it. Try plugging in USB with the AW35615's interrupts
   unmasked.
8. **P0.2.** Confirm the card-detect polarity.
9. **Deep-sleep current** from the battery connector, following §14.3.
10. **GNSS backup.** Get a fix, turn P1.5 off for a minute, and time the next fix.
11. **Charging** with the slide switch off, the charge current, and the solar
    input's behavior.
12. **Battery connector** pin functions, from a genuine pack.
13. The `RX` and `TX` holes, and the ADS1115's spare inputs.
14. Markings on the expander, charger, regulators, and amplifier.
15. Whether a retail unit shows the green edge line.

A KiCad schematic of the board exists: micropixel's source says its pin map was
checked against one. Asking Seeed for it would settle most of these.

## 20. Sources

Seeed, Wio Tracker L2:

- Introduction, pin table, and block diagram:
  https://wiki.seeedstudio.com/meshtastic_wio_tracker_l2_intro/
- Block diagram ("Schematic Diagram") image:
  https://files.seeedstudio.com/wiki/SenseCAP/Wio_Tracker_L2/SchematicDiagram9.7(1).png
- Component locations:
  https://files.seeedstudio.com/wiki/SenseCAP/Wio_Tracker_L2/L2DeviceComponent9.7(1).png
- Getting started, with the recovery procedure:
  https://wiki.seeedstudio.com/get_started_with_meshtastic_wio_tracker_l2/
- Power spreadsheet:
  https://files.seeedstudio.com/wiki/SenseCAP/Wio_Tracker_L2/wio-tracker-l2%20power%20consumption%20.xlsx
- L2 datasheet: https://files.seeedstudio.com/Bazaar/product_pdf/100026809.pdf
- L2 Pro datasheet, with rear photographs:
  https://files.seeedstudio.com/Bazaar/product_pdf/100029766.pdf
- Product pages:
  https://www.seeedstudio.com/Wio-Tracker-L2-for-Meshtastic-p-7059.html,
  https://www.seeedstudio.com/Wio-Tracker-L2-Pro-for-Meshtastic-p-0000.html

Seeed, Wio-S3 module:

- Datasheet:
  https://files.seeedstudio.com/wiki/SenseCAP/Wio-S3/Wio-S3_Module_Datasheet_V1.0.pdf
- **KiCad schematic**, symbol, and footprint (CC BY-SA 4.0):
  https://files.seeedstudio.com/wiki/SenseCAP/Wio-S3/Wio-S3_Wireless_Module_Kicad_File.zip
- Wiki: https://wiki.seeedstudio.com/wio-s3_wireless_module_introduction/
- FCC grant:
  https://files.seeedstudio.com/Seeed_Certificate/documents_certificate/100020327-FCC.pdf

Components:

- ESP32-S3 datasheet: https://documentation.espressif.com/esp32-s3_datasheet_en.pdf
- ESP32-S3 technical reference manual:
  https://documentation.espressif.com/esp32-s3_technical_reference_manual_en.pdf
- SX1262: https://www.semtech.com/products/wireless-rf/lora-connect/sx1262
- SKY13453-385LF: https://akizukidenshi.com/goodsaffix/sky13453.pdf
- TCA9535: https://www.ti.com/lit/ds/symlink/tca9535.pdf
- PCA9535, with the interrupt erratum: https://www.ti.com/lit/ds/symlink/pca9535.pdf
- LP5814: https://www.ti.com/lit/ds/symlink/lp5814.pdf
- ADS1115: https://www.ti.com/lit/ds/symlink/ads1115.pdf
- L76K hardware design:
  https://files.waveshare.com/upload/d/db/Quectel_L76K_Hardware_Design_V1.0.pdf
- NV3031B: no datasheet found. LovyanGFX driver:
  https://github.com/lovyan03/LovyanGFX/blob/master/src/lgfx/v1/panel/Panel_NV3031B.hpp

Firmware, at the revisions read:

- Meshtastic:
  https://github.com/meshtastic/firmware/tree/566e23b5c997db745a2534d867a797f799ce9bc0/variants/esp32s3/seeed_wio_tracker_L2
- Meshtastic display library:
  https://github.com/meshtastic/device-ui/blob/ad2b649275c537927ba18ecd49b12d1247fbd406/include/graphics/LGFX/LGFX_WIO_TRACKER_L2.h
- MeshCore PR 3381:
  https://github.com/meshcore-dev/MeshCore/tree/339288996c59a08d74426bbda5e5cf329dc66a5f/variants/wio-tracker-l2
- spangap (`README.md`, `INTERNALS.md`):
  https://github.com/spangap/hw-seeed-l2pro/tree/7e4b51c4bd34a54d33d2f7742fdbdba5147f2130
- Tactility:
  https://github.com/TactilityProject/Tactility/tree/a5be128bca7dbe48d54b4a298f2126f9a123fb3b/Devices/seeed-wio-tracker-l2-pro
- wadamesh:
  https://github.com/ALLFATHER-BV/wadamesh/tree/9f365185b452bd05bb4b260bec3f9eedd7ef1f07/variants/wio_tracker_l2
- meshpunk: https://github.com/PhilMo6/meshpunk/tree/9e2b6f9836d07398decf1308f4876655feda27cd
- micropixel (`board_config.hpp`, `board_hardware.cpp`):
  https://github.com/78/micropixel/tree/2d0bf34e836c61d8042aa037a58d2726a867a405/firmware/espressif/main/platform/boards/wio_tracker_l2,
  added in https://github.com/78/micropixel/pull/50
- Launcher:
  https://github.com/bmorcelli/Launcher/tree/2a5426843e25e101d4f25240bb4df880b386bc95/boards/seeedstudio-wio-tracker-l2
- trail-mate:
  https://github.com/vicliu624/trail-mate/blob/5dd647925f884b909f9f0df919e690a0fabe7f0c/boards/wio_tracker_l2/BOARD.md
- Camillia:
  https://github.com/oumike/camillia-mt/blob/796c263565345f4fd2456b502f598b4687131e08/HANDOFF-wio-tracker-l2-port.md
- MeshCore OM-lite, with a detailed bench log (USB detection, spare ADC inputs):
  https://github.com/Slofi/Seeed-Studio-L2-PRO-Meshcore-OM-lite/blob/6b63eb15458d65a4f32b5832e01a0b099c154b4a/docs/PROGRESS.md

User reports:

- Battery curve and running time: https://github.com/cvhviz/CAIRN/issues/61
- Red LED: https://github.com/cvhviz/CAIRN/issues/49
- Green LED: https://github.com/ALLFATHER-BV/wadamesh/issues/808
- Review with internal photographs: https://myembeddedstuff.com/wio-tracker-l2-pro-review
- `esptool` behavior on a retail unit:
  https://github.com/ttroutman/wio-tracker-l2-pro-meshcore/blob/1580707e38a79e10a2e0c633fa60670bb5cc4da3/docs/port-notes.md

## 21. Machine-readable summary

```yaml
board:
  manufacturer: Seeed Studio
  model: Wio Tracker L2
  skus: { l2: 100026809, l2_pro: 100029766 }
  published_schematic: module_only

mcu:
  module: Wio-S3
  part: ESP32-S3R8
  flash_bytes: 16777216
  flash_mode: qio
  psram_bytes: 8388608
  psram_mode: octal
  rtc_crystal: false

usb:
  type: native_usb_serial_jtag
  vid_pid: "303a:1001"

i2c:
  sda: 47
  scl: 48
  frequency_hz: 100000
  devices:
    es7243e: 0x14
    es8311: 0x18
    expander: 0x21
    aw35615: 0x22
    lp5814: 0x2C
    lp5814_broadcast: 0x34
    ads1115: 0x48
    gt911: 0x5D

expander:
  type: PCA9535_compatible
  interrupt_gpio: 45
  lines: # linear index = 8 * port + bit
    wake_button: { index: 0, direction: in, active_level: low }
    i2c_interrupt: { index: 1, direction: in, active_level: unknown }
    sd_detect: { index: 2, direction: in, active_level: low, verified: false }
    touch_int: { index: 3, direction: out, idle_level: low }
    codec_supply: { index: 4, direction: out, active_level: high }
    lcd_touch_supply: { index: 5, direction: out, active_level: high }
    lcd_reset: { index: 6, direction: out, active_level: low }
    grove_5v: { index: 7, direction: out, active_level: high }
    touch_reset: { index: 8, direction: out, active_level: low }
    gnss_reset: { index: 9, direction: out, active_level: high }
    user_led: { index: 10, direction: out, active_level: high, verified: false }
    usb_5v_out: { index: 11, direction: out, active_level: high }
    speaker_amp: { index: 12, direction: out, active_level: high }
    gnss_supply: { index: 13, direction: out, active_level: high }
    sd_supply: { index: 14, direction: out, active_level: high }
    battery_divider: { index: 15, direction: out, active_level: high }

radio:
  part: SX1262
  band_mhz: [863, 928]
  spi: { nss: 21, sck: 4, mosi: 6, miso: 5 }
  reset: 7
  busy: 8
  dio1: 9
  dio2_function: rf_switch_control
  dio3_function: tcxo_and_rf_switch_supply
  tcxo_voltage: 3.0
  regulator: dcdc

display:
  controller: NV3031B
  native_width: 240
  native_height: 320
  bus: qspi
  spi_mode: 3
  max_verified_hz: 40000000
  pins: { clk: 42, d0: 41, d1: 40, d2: 39, d3: 38, cs: 46 }
  inversion: false
  madctl_landscape: 0xA0
  backlight: LP5814

touch:
  part: GT911
  landscape_transform: { x: "319 - raw_y", y: "raw_x" }

gnss:
  part: Quectel L76K
  baud: 9600
  mcu_rx: 18
  mcu_tx: 17

sd:
  bus: sdmmc_1bit
  pins: { clk: 2, cmd: 3, d0: 1 }

audio:
  i2s: { mclk: 10, bclk: 11, ws: 12, data_out: 16, data_in: 15 }
  dac: ES8311
  adc: ES7243E
  microphone_slot: right

battery_measurement:
  adc: ADS1115
  channel: 0
  range_v: 4.096
  multiplier: 2.0

user_io:
  user_button: { gpio: 0, active_level: low }
  mesh_led: { gpio: 43, active_level: high }

grove:
  supply_v: 5
  d1: 14
  d2: 13

strapping_gpio: [0, 3, 45, 46]
```
