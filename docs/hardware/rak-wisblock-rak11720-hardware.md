# RAKwireless RAK11720 / RAK11722 WisBlock Hardware Reference

This document describes the **RAK11722 WisBlock Core** (a RAK11720 module on a
WisBlock card) mounted on a **RAK19007 WisBlock Base Board**, at the level needed
to write firmware for it in any language or framework. It combines:

- RAK's published schematics for the RAK11722 card (rev VC, 2023-02-09) and the
  RAK19007 base (2022-02-17, two sheets)
- RAK's datasheets for the RAK11720 module, the RAK11722, and the RAK19007
- RAK's Arduino/RUI3 board support package, `RAK-APOLLO3-RUI`, including a
  disassembly of the serial bootloader it ships
- Zephyr's `rak11722` board and `rak11720.dtsi`
- Meshtastic's `Ambiq_Arduino` core, which has run on a RAK11722
- Ambiq's Apollo3 Blue datasheet (v1.4.0) and errata list (v4.3), and Semtech's
  SX1261/2 datasheet
- RAK forum threads, cited where they are the only source
- Photographs of one RAK11722 + RAK19007 + RAK1901 stack

Nothing here has been measured on that stack. Where sources disagree, the
disagreement is stated, and the schematic wins on wiring questions. Values marked
*calculated* are derived from schematic component values. Facts that need a
physical board are collected in §17.

> **Read these first**
>
> 1. **GP18 must be driven high for the radio to work properly.** Zephyr's board
>    files have the polarity backward (§5.3).
> 2. **The SoC has no hardware random number generator** (§3.7).
> 3. **USB cannot reset the board or force a bootloader.** Firmware that stops
>    answering `AT+BOOT` cannot be replaced over USB by the normal route, and the
>    BOOT-pin fallback does not work on every unit (§6).
> 4. **Back up flash before replacing the stock firmware.** The DevEUI and other
>    factory data live in ordinary flash pages (§6.7).
> 5. **Check battery polarity.** There is no reverse protection (§8.6).

---

## 1. Summary

- Ambiq **Apollo3 Blue** (AMA3B1KK-KBR-B0): Cortex-M4F at 48 MHz (96 MHz burst),
  1 MB flash, 384 KB SRAM, Bluetooth LE
- Semtech **SX1262** on its own SPI bus, with a TCXO on DIO3 and an RF switch
  that is steered by DIO2 and powered by a GPIO
- **CH340E** USB-to-UART bridge on the core card; the SoC has no USB peripheral
- One LoRa antenna connector (u.FL class) and a BLE chip antenna on the card
- Base board: USB-C, single-cell Li-ion charger (about 350 mA), solar input,
  3.3 V buck, one switched 3.3 V sensor rail, two user LEDs, a reset button
- One IO slot and four sensor slots (A and B on top, C and D underneath)
- **No PMIC, fuel gauge, user button, external flash, or charge-status signal**

## 2. Identification

### 2.1 Part names

RAK's numbering is easy to trip over:

| Part | What it is |
|---|---|
| **RAK11720** | The shielded stamp module: Apollo3 Blue + SX1262. This is what the label says |
| **RAK11722** | The WisBlock Core card that carries the module, the CH340E, the antenna parts, and the 40-pin connector |
| RAK11721 | A breakout board carrying the same module |
| **RAK19007** | WisBlock Base Board, 2nd generation: 30 × 60 mm, USB-C |
| RAK1901 | Temperature and humidity module (Sensirion SHTC3) |

A module marked "RAK11720" on a card with a 40-pin WisBlock connector is a
RAK11722. RAK's BSP and Zephyr releases through v4.5.1 call the board
`rak11720`; Zephyr's `main` branch calls it `rak11722`.

### 2.2 Module variants

| Marking or order code | Meaning |
|---|---|
| RAK11720 / RAK11720 (H) | High band: EU868, US915, AU915, KR920, AS923, IN865, RU864 |
| RAK11720 (L) / RAK11722L | Low band: EU433, CN470. Not currently listed in RAK's store |
| `-8-` / `-9-` in the order code | 8xx or 9xx MHz. RAK states that the hardware is identical and only the regional label differs |
| `-I` / `-NI` in the order code | With or without MHF4 antenna connectors on the module itself |
| **(P)** on the label | Not documented by RAK. Probably "RF pad", meaning no connectors on the module: the photographed "(P)" module has both connector footprints empty |

**Firmware cannot read the band variant.** RAK's datasheet says the firmware
detects it, but the published RAK11720 board code has no detection and defaults
to EU868. Make the band a build or provisioning setting.

### 2.3 Base board revisions

Revisions differ in how the sensor rail is switched (§8.4). "Ver.B" or "Ver.C" is
printed under the core card, where it cannot be seen with the core fitted. On the
underside, near Slot D:

- **Ver.B:** a SOT-23 P-FET (Q7), a digital transistor (Q8), and R20
- **Ver.C:** a tiny 4-ball load switch (U6, SGM2578) with R23 and R24

The published schematic is the Ver.B circuit. No complete Ver.C schematic or
official changelog was found.

## 3. MCU: Apollo3 Blue

### 3.1 Core and memory

| Region | Address | Size | Notes |
|---|---|---:|---|
| Flash | `0x00000000` | 1 MB | Two 512 KB instances. The bottom 48 KB belongs to Ambiq's boot loader |
| Boot ROM | `0x08000000` | 4 KB | Contains the flash erase/program helpers |
| TCM | `0x10000000` | 64 KB | Zero wait-state |
| SRAM | `0x10010000` | 320 KB | Contiguous with TCM; often linked as one 384 KB region |

- Cortex-M4F with single-precision FPU, 8-region MPU, 32 interrupts, and 3
  priority bits. Rust target: `thumbv7em-none-eabihf`.
- **RAM is at `0x10000000`, not `0x20000000`.**
- RAK's datasheets say "348 KB" of SRAM. That is a typo for 384 KB.
- There is a 16 KB flash cache. It is not coherent with DMA.
- The hardware watchdog counter is 8 bits wide. The older HAL accepts larger
  values and silently truncates them.

### 3.2 Flash

| Property | Value |
|---|---|
| Erase unit | 8 KB page, 15 ms typical, 20 ms maximum |
| Program unit | One 32-bit word; programming only clears bits |
| Endurance | 10,000 cycles minimum |
| Reprogramming limit | A word may be programmed **at most 4 times** between erases |
| Word-line limit | At most **160 word-programs per 512-byte line** between erases. A full 512-byte write in one transaction counts as 60 |

The last two limits matter for key-value stores and logs that append small
records. Many flash libraries do not know about them.

Flash cannot be read while it is being erased or programmed. The datasheet says that
fetches stall until the operation ends, but Ambiq's HAL warns of errors if an
interrupt handler runs from flash during it. Mask interrupts or
put the handlers in RAM. A page erase can therefore mask interrupts for up to
20 ms.

### 3.3 Clocks

| Source | Frequency | Notes |
|---|---|---|
| HFRC | 48 MHz | About −2.5 % / +3.5 %. UART baud rates inherit the error |
| XT | 32.768 kHz | Crystal inside the module, shown in RAK's block diagram |
| LFRC | About 1 kHz | Not a substitute for the crystal |

- The core has no high-frequency crystal. The 32 MHz crystal belongs to the BLE
  controller.
- HFRC can be trimmed against the 32.768 kHz crystal (HFADJ).
- SysTick stops in sleep, and runs at double speed in 96 MHz burst mode. Use
  STIMER or CTIMER for timekeeping. SysTick keeps running in sleep when a
  debugger is attached, so the bug hides under a probe.

### 3.4 GPIO

- Pads are 0–49, written `GP`*n* here. **They are not 5 V tolerant.**
- `PADREG` and `CFG` registers are locked: write `0x73` to `PADKEY` first.
- An input always reads 0 unless its input-enable bit (`PADnINPEN`) is set.
- Interrupts are edge-triggered only, and work from deep sleep. If a line is
  still asserted when its flag is cleared, no new interrupt arrives. After
  servicing a level-style signal such as DIO1, check the pin again.
- **Pull-ups:** every pad has a weak one (about 20 kΩ) except GP20.
  **There are no pull-downs** except on GP20 (SWDCK).
- **Pull-up trap:** on I²C-capable pads the HAL constant
  `AM_HAL_GPIO_PIN_PULLUP_WEAK` selects **1.5 kΩ**. On this board that affects
  GP1, 5, 6, 25, 27, 39, 40, 42, and 43. Use the 24 kΩ setting for a light
  pull-up.
- **Drive strength:** use 2 or 4 mA. Erratum ERR021 advises against the 8 and
  12 mA settings above 2 V on this silicon revision, although RAK's BSP uses
  12 mA widely.
- One user reported GP38 and GP44 high for about a second after power-up on a
  custom board. Fit an external pull-down to any load that must stay off.

### 3.5 ADC

- 14-bit SAR, about 10.5–10.9 effective bits typical.
- **Full scale is 2.0 V or 1.5 V**, the internal reference. There is no 3.3 V
  range.
- Usable pads: GP12 (SE9), GP13 (SE8), GP31 (SE3), GP32 (SE4), GP33 (SE5).
- The sample window is only 0.1–0.2 µs. Ambiq recommends at least 100 nF at the
  pin for high-impedance sources. Neither board has this capacitor on AIN0 or
  AIN1 (§8.7).
- Internal channels cover die temperature and VDD ÷ 3. The VDD channel measures
  the 3.3 V rail, not the battery.

### 3.6 Serial buses

- Six IO masters (IOM0–5), each either I²C or SPI. This board uses IOM0 (WisBlock
  SPI), IOM1 (radio), and IOM2 (I²C).
- **I²C address scans can report phantom devices.** An address-only write to a
  device that stretches the clock can return a false ACK. Normal transfers with
  data are fine. Probe with an address plus a dummy byte, or a register read.
- Ambiq revised its recommended I²C timing values in datasheet v1.3.0 (Table
  423). The HAL in RAK's BSP predates the change.
- A UART RX line held low has hung SparkFun's Arduino core permanently. Keep a
  pull-up on RX.

### 3.7 Randomness and cryptography

**There is no TRNG and no AES, SHA, or ECC accelerator on the application core.**
The only related block is a CRC-32 engine at `0x40030000`. The BLE controller has
an AES-128 engine, reachable only through HCI.

Entropy sources in use on this hardware:

| Source | Used by | Caveats |
|---|---|---|
| Oscillator jitter, HFRC against LFRC (`am_hal_entropy`) | AmbiqSuite | About 9.8 ms per byte; raw, unconditioned output; takes over SysTick and CTIMER A0 |
| ADC noise, 4096 samples hashed with SHA-256 per 32 bytes | Meshtastic | About 25 ms per block. Its authors measured about 5 bits of min-entropy per sample on one module |
| BLE controller `LE Rand` | Ambiq's Cordio port | Needs the BLE core running; construction undocumented |

Treat each of these as raw input for a conditioned, health-tested generator, not
as a TRNG. Two traps:

- RUI3's `udrv_system_random()` reaches an empty function with no return
  statement.
- Zephyr has no entropy driver for Apollo3.

The 64-bit chip ID at `0x40020004` and `0x40020008` is an identifier, not a
secret.

### 3.8 Sleep

Typical SoC-only figures at 3.3 V with the buck converters on:

| State | Current |
|---|---:|
| Deep sleep, 384 KB retained | 4.1 µA |
| Deep sleep, 8 KB retained | 2.3 µA |
| Sleep (WFI, HFRC on) | 69 µA |
| Running CoreMark at 48 MHz (*calculated*) | About 0.5 mA |

- **Do not enter deep sleep with a bare `WFI`.** Erratum ERR028 can brown out the
  core supply on wake in buck mode. `am_hal_sysctrl_sleep()` contains the
  workaround; other code must reproduce it.
- Deep sleep silently becomes normal sleep while SWO/TPIU is enabled.
- A peripheral left powered can keep HFRC running and hold the chip out of deep
  sleep.

Board-level figures are in §14.

### 3.9 Errata that affect firmware

From errata list v4.3 (September 2022). A v5.0 exists behind Ambiq's portal login
and was not read.

| ID | Problem | Response |
|---|---|---|
| ERR004 | CTIMER reads can return wrong values on an HFRC clock | Read three times (the HAL does) |
| ERR005 | Flash reads can be corrupted when leaving 96 MHz burst mode during DMA from flash | Avoid burst mode during such DMA, and leave it with `am_hal_burst_mode_disable()` |
| ERR006 | Changing the flash low-power mode while flash is active causes a timing violation | Change it from code outside flash, with no flash DMA running |
| ERR008 | A zero-length SPI read with CONT runs away | Use a zero-length write |
| ERR009 | False IOM FIFO-threshold interrupts | Check the FIFO level |
| ERR011 | IOM automatic power-off can leave the block on | Power it down explicitly |
| ERR014 | Writing an STIMER compare can race the clock | Critical section, read back, retry |
| ERR021 | Excess pad current at 8 and 12 mA drive | Use 2 or 4 mA |
| ERR026 | STIMER can skip a compare | Arm a second compare one count later |
| ERR027 | I²S is deprecated | Do not use it |
| ERR028 | Brownout when waking from deep sleep | See §3.8 |
| ERR029 | Some supply ramp times can corrupt flash at power-up | Hardware issue. Under 180 µs or over 100 ms is safe; 180 µs to 10 ms needs a specified capacitor; avoid 10–100 ms |

## 4. Pin map

### 4.1 Internal to the module

These pads are not brought out.

| Pad | Function |
|---|---|
| GP8 | SX1262 SCK (IOM1) |
| GP9 | SX1262 MISO (IOM1) |
| GP10 | SX1262 MOSI (IOM1) |
| GP11 | SX1262 NSS |
| GP14 | SX1262 DIO2, according to RAK's BSP only. **Leave unconfigured** (§5.2) |
| GP15 | SX1262 DIO1 |
| GP16 | SX1262 BUSY |
| GP17 | SX1262 NRESET, active low |
| GP18 | RF switch power (`ANT_SW`), **active high** |

### 4.2 Module pins and WisBlock signals

"Conn" is the 40-pin WisBlock connector pin. On the RAK19007 the core connector
and the IO slot share numbering, with the exceptions in §9.2.

| Pad | Module pin | WisBlock signal | Conn | ADC | PWM timer output | Notes |
|---|---:|---|---:|---|---|---|
| GP1 | 16 | SPI_CS | 25 | | — | Also NCE1, usable as IOM0 hardware CS |
| GP4 | 19 | **IO2** | 30 | | CT17 | **Enables the 3V3_S sensor rail** |
| GP5 | 15 | SPI_CLK | 26 | | CT8 | IOM0 |
| GP6 | 14 | SPI_MISO | 27 | | CT10 | IOM0 |
| GP7 | 13 | SPI_MOSI | 28 | | CT19 | IOM0 |
| GP12 | 3 | IO5 | 37 | SE9 | CT0 | |
| GP13 | 32 | AIN0 | 21 | SE8 | CT2 | Battery sense, through a divider (§8.7) |
| GP20 | 8 | — | — | | — | SWDCK, on J4 |
| GP21 | 7 | — | — | | — | SWDIO, on J4 |
| GP25 | 10 | I2C1_SDA | 19 | | CT1 | IOM2 |
| GP27 | 9 | I2C1_SCL | 20 | | CT5 | IOM2 |
| GP31 | 26 | IO4 | 32 | SE3 | CT13 | |
| GP32 | 25 | IO7 | 24 | SE4 | CT15 | |
| GP33 | 31 | AIN1 | 22 | SE5 | CT23 | Through a divider (§8.8) |
| GP36 | 20 | IO6 | 38 | | — | Has a high-side switch to 3.3 V |
| GP37 | 27 | IO3 | 31 | | CT29 | Has a low-side switch to ground |
| GP38 | 30 | IO1 | 29 | | — | |
| GP39 | 4 | TXD0 | 11 via R12, 0/NC | | CT25 | UART0 TX, to the CH340E |
| GP40 | 5 | RXD0 | 12 via R11, 0/NC | | — | UART0 RX, from the CH340E |
| GP41 | 21 | BOOT0 | 23 | | — | SWO; also the boot override (§6.4). Has a low-side switch to ground: **never enable it with the BOOT jumper fitted** |
| GP42 | 2 | TXD1 | 33 | | CT16 | UART1 TX |
| GP43 | 1 | RXD1 | 34 | | CT18 | UART1 RX |
| GP44 | 29 | LED1 | 14 | | CT20 | Green LED on the base, active high |
| GP45 | 6 | LED2 | 15 | | CT22 | Blue LED on the base, active high |

RAK's pin-mapper data lists connector pins 11, 12, 35, and 36 as not connected, so
the "0/NC" links are probably unfitted. No board has been checked (§17).

Other module pins: RST 22; VDD 24; GND 11, 17, 18, 23, 28, 34; LoRa RF 12; BLE
RF 33.

Connector signals with **no connection** on the RAK11722: VBAT (1, 2), VBUS (9),
SW1 (10), and IO8 (16). VDD (17, 18) is tied to 3V3 on the card.

### 4.3 Naming traps

- **WisBlock I2C1 is Apollo3 IOM2.** RAK's module pinout and Zephyr call the same
  pins "I2C2".
- **WisBlock I2C2 is effectively absent.** Connector pins 35 and 36 reach GP32 and
  GP36 only through links marked "0/NC" (R23, R22), and neither pad has an I²C
  function anyway.
- **IO6 and IO7 exist.** Zephyr's board page says the module does not route them.
  The schematic, RAK's `variant.h`, and RAK's pin-mapper data all show IO6 = GP36
  on pin 38 and IO7 = GP32 on pin 24.
- **SWD labels:** GP20 is SWDCK and GP21 is SWDIO. The comments in RAK's
  `variant.h` have them swapped.
- **RAK's RAK11722 module-pin table has errors.** It lists pin 26 as ADC5, 27 as
  GPIO7, 30 as GPIO8, and 31 as ADC6. The right values are GP31/ADC3, GP37, GP38,
  and GP33/ADC5. The RAK11720 module datasheet has them right.

### 4.4 Alternate functions

Function-select values for the exposed pads, from the Apollo3 datasheet (Table
590). Function 3 is always GPIO. A dash means unused, or a BLEIF or I²S function that
is left out here. The one BLEIF entry shown is on GP41, because that pad is also
BOOT0 (§6.4).

| Pad | 0 | 1 | 2 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|---|
| 1 | SLSDAWIR3 | SLMOSI | UART0TX | — | MSPI5 | — | NCE1 |
| 4 | UART0CTS | SLINT | NCE4 | — | UART1RX | CT17 | MSPI2 |
| 5 | M0SCL | M0SCK | UART0RTS | — | — | — | CT8 |
| 6 | M0SDAWIR3 | M0MISO | UART0CTS | — | CT10 | — | — |
| 7 | NCE7 | M0MOSI | CLKOUT | TRIG0 | UART0TX | — | CT19 |
| 12 | ADCSE9 | NCE12 | CT0 | SLnCE | PDMCLK | UART0CTS | UART1TX |
| 13 | ADCSE8 | NCE13 | CT2 | — | — | UART0RTS | UART1RX |
| 25 | UART1RX | NCE25 | CT1 | M2SDAWIR3 | M2MISO | — | — |
| 27 | UART0RX | NCE27 | CT5 | M2SCL | M2SCK | — | — |
| 31 | ADCSE3 | NCE31 | CT13 | UART0RX | SCCCLK | — | UART1RTS |
| 32 | ADCSE4 | NCE32 | CT15 | SCCIO | — | — | UART1CTS |
| 33 | ADCSE5 | NCE33 | 32KHzXT | — | UART0CTS | CT23 | SWO |
| 36 | TRIG1 | NCE36 | UART1RX | 32KHzXT | UART1CTS | UART0CTS | PDMDATA |
| 37 | TRIG2 | NCE37 | UART0RTS | SCCIO | UART1TX | PDMCLK | CT29 |
| 38 | TRIG3 | NCE38 | UART0CTS | — | M3MOSI | UART1RX | — |
| 39 | UART0TX | UART1TX | CT25 | M4SCL | M4SCK | — | — |
| 40 | UART0RX | UART1RX | TRIG0 | M4SDAWIR3 | M4MISO | — | — |
| 41 | NCE41 | BLEIF_IRQ | SWO | — | UART1RTS | UART0TX | UART0RTS |
| 42 | UART1TX | NCE42 | CT16 | M3SCL | M3SCK | — | — |
| 43 | UART1RX | NCE43 | CT18 | M3SDAWIR3 | M3MISO | — | — |
| 44 | UART1RTS | NCE44 | CT20 | — | M4MOSI | UART0TX | — |
| 45 | UART1CTS | NCE45 | CT22 | — | PDMDATA | UART0RX | SWO |

Because GP42 and GP43 are also a complete IOM3 I²C pair, a second I²C bus is
possible if UART1 is not needed.

## 5. LoRa radio

### 5.1 SPI

| Property | Value |
|---|---|
| Bus | IOM1, mode 0, MSB first, not shared with anything |
| Clock | 4 MHz in RUI3 and Meshtastic, 1 MHz in Zephyr. The SX1262 allows 16 MHz |
| NSS | GP11 as a plain GPIO in every known driver |
| DIO1 | GP15, input, no pull, rising edge |
| Reset | RUI3 holds GP17 low for 20 ms, then waits 10 ms |

Hardware chip select is electrically possible (GP11 function NCE11), but an
SX1262 command must stay inside one NSS-low window, and waking the chip needs a
bare NSS edge. A plain GPIO is simpler.

### 5.2 TCXO and DIO2

- **DIO3 powers a TCXO.** Issue `SetDIO3AsTCXOCtrl` before anything that needs the
  radio's 32 MHz clock, then clear device errors and run a full calibration.
- **DIO2 steers the RF switch.** `SetDIO2AsRfSwitchCtrl(1)` is mandatory.
- RAK's BSP comments say DIO2 also reaches GP14. Its datasheet does not mention
  this, and the module schematic is not public. DIO2 is an output, so never drive
  GP14.

| Firmware | TCXO voltage | Start-up time |
|---|---|---|
| RUI3 (vendor) | 1.7 V | 10 ms |
| Meshtastic | 1.7 V | 10 ms |
| Zephyr | 3.3 V setting | 5 ms |

**Use 1.7 V and 10 ms.** From a 3.3 V supply the 3.3 V setting can only reach about
3.1 V, because DIO3 needs 200 mV of headroom. The TCXO part number is not
published, so whether the higher setting does harm is unknown.

### 5.3 RF switch power (GP18)

**GP18 powers the RF switch and is active high.** Drive it high before
transmitting or receiving. It may be low while the radio sleeps.

- RUI3 drives it high. Release 4.3.0 also turns it off when the radio is idle.
- RAK's datasheet calls it "SX1262 RF switch power".
- **Zephyr has it backward.** It declares
  `antenna-enable-gpios = <&gpio0_31 18 GPIO_ACTIVE_LOW>`, so the pin is low while the
  radio is active. The line is in `dts/vendor/rakwireless/rak11720.dtsi` on `main` (as
  of 2026-12-24) and in `boards/rakwireless/rak11720/rak11720.dts` in releases v4.2.0
  through v4.5.1.
- Meshtastic's port records a measured 9 dB receive loss with the pin low.
- Zephyr's RAK4630 file also described this signal wrongly, as an active-low receive
  enable. RAK measured a receive loss of more than 20 dB with the pin low on that
  module and changed the file to an active-high antenna enable. The RAK11720 file was
  not changed.

The fault is easy to miss, because packets still pass at short range. In Zephyr,
fix it with an overlay:

```dts
&lora {
	antenna-enable-gpios = <&gpio0_31 18 GPIO_ACTIVE_HIGH>;
};
```

### 5.4 Transmit and receive settings

| Setting | Value |
|---|---|
| Regulator | DC-DC. RAK states that the module is wired for it. The chip defaults to LDO, so set it explicitly |
| PA config | `0x04, 0x07, 0x00, 0x01` (SX1262, +22 dBm) |
| Power range | −9 to +22 dBm |
| Current limit | 140 mA, set automatically by the PA config command |
| Supply for +22 dBm | At least 3.1 V at the radio, so the 3.3 V rail has little margin |

FCC test reports show about 20.1–21.4 dBm conducted, depending on modulation.

If you reuse RAK's `sx126x-board.c`, note that `SX126xGetDeviceId()` has an empty
body. Its undefined return value selects the PA configuration. Return `SX1262`
explicitly.

### 5.5 Radio current

Semtech's typical figures at 3.3 V with DC-DC:

| State | Current |
|---|---:|
| TX +22 dBm | 118 mA |
| TX +20 dBm, with the +22 dBm PA setting | 102 mA |
| RX, LoRa 125 kHz | 4.6 mA |
| RX, boosted gain | 5.3 mA |
| Standby after power-up | **0.6 mA** |
| Sleep, warm / cold | 0.6 µA / 0.16 µA |

RAK quotes 87 mA at 20 dBm. Firmware that never uses the radio must still send
`SetSleep`, or the board idles at 0.6 mA. In sleep, hold NSS and NRESET high and
do not let them float.

### 5.6 Antennas

- **LoRa:** the connector on the card is wired straight to the module's RF pin.
  RAK's accessory list pairs the RAK11722 with **MHF1** (u.FL-size) antennas. The
  smaller MHF4 applies only to bare modules that have their own connectors.
- **BLE:** a chip antenna at the card edge beside the solar connector. There is no
  BLE connector, although Zephyr's page mentions one. Keep the LoRa coax and
  battery leads away from that edge.
- RAK warns against operating either radio without its antenna.

FCC ID 2AF6B-RAK11720 is a single modular approval, limited to the antennas in
the filing.

## 6. Boot, flashing, and recovery

### 6.1 Boot chain

```text
Reset
  └─ Ambiq secure boot loader (SBL)      0x00000–0x0BFFF   never erase
       └─ image at 0x0C000
            ├─ stock: RAK serial bootloader   0x0C000–0x13FFF
            │     └─ application              0x14000
            └─ or your own image, linked at 0x0C000
```

**Never erase or write below `0xC000`.** RAK does not publish an SBL image, so it
cannot be restored from public material.

### 6.2 Flash map with the stock firmware

| Address | Contents |
|---|---|
| `0x00000` | Ambiq SBL |
| `0x0C000` | RAK bootloader |
| `0x14000` | Application |
| `0x84000` (4.3.0) or `0x74000` (`main`, 5.0.1) | OTA staging |
| `0xD0000` | LoRaWAN journal, two pages (4.3.0 only) |
| `0xD4000` | User data (`api.system.flash`) |
| `0xF4000` | **RUI3 configuration: DevEUI, keys, BLE address** |
| `0xF6000` | **Factory copy of the same** |
| `0xF8000` | OTA descriptor |
| `0xFA000` | BLE bonds |
| `0xFC000` | Bootloader version string |
| `0xFE000` | Bootloader flag |

The application window is 448 KB in release 4.3.0 and 384 KB on the repository's
`main` branch. The 896 KB in RAK's `boards.txt` ignores the staging and data
areas.

### 6.3 RAK serial bootloader

It runs on UART0 (the USB port) at 115200 8N1. Its source is not published; this
description comes from disassembly.

**RAK ships at least two builds that behave differently.** Identify a unit's build by
the reset vector, the word at `0xC004`:

| Word at `0xC004` | Where the build is found | Interrupted-upload protection |
|---|---|---|
| `0xE9B1` | `bootloader_apollo3_rak11720.hex` on the repository's `main` branch | Yes |
| `0xE8B1` | `bootloader_apollo3_ota.bin`, which **Burn Bootloader** installs. RAK's screenshots also show it inside `RAK11720_latest_final.hex` | **No** |

`AT+BOOTVER=?` does not settle it: it prints a string stored separately at `0xFC000`,
which Burn Bootloader does not update. The `.hex` in tag `v4.3.0_400` is a different
file again and has not been examined. The rest of this section describes the `0xE9B1`
build and notes known differences.

**Entry is by flash flag only.** The bootloader first processes pending updates: OTA
descriptors if bit 0 of `OTAPOINTER` (`0x40020264`) is set and, in the `0xE9B1` build,
an image staged at `0x74000` if the byte at `0xFE004` is `0xAA`. It then reads one byte
at `0xFE000`:

| Value | Meaning |
|---|---|
| `0xAA` | Stay in the bootloader. This is what `AT+BOOT` writes before resetting |
| `0xAB` | An update was interrupted. Stay in the bootloader (`0xE9B1` build only) |
| Anything else | Check the application and start it. If the check fails, stay in the bootloader, ready for an upload |

- No GPIO, timed window, or 1200-baud touch is involved. The 1200-baud option in
  `boards.txt` does nothing on this hardware.
- When setting the flag, write only the byte at `0xFE000` and leave the rest of the
  page erased.
- In the `0xE9B1` build the flag is sticky. `0xAA` survives reset and power loss until
  `AT+RUN` or a completed upload. `0xAB` is cleared only by a completed upload, and
  `AT+RUN` is refused while it is set.
- The `0xE8B1` build erases the flag as soon as it enters the bootloader, so the next
  reset tries the application again. **After an interrupted upload it may start a
  partial image**, so retry the upload before resetting.
- Commands: `AT+VERSION`, `AT+VER=?`, `AT+BOOTVER=?`, `AT+UPDATE`, `AT+RUN`,
  `AT+RESET`, and `AT+BOOTSTATUS`.
- The upload is Ambiq's AMOTA framing in 512-byte blocks. It is not YMODEM,
  despite the tool's name.

**What it requires of an application at `0x14000`:**

- The initial stack pointer must be **strictly below** `0x10060000`. The usual
  default, the end of RAM, is rejected. Use `0x1005FFF8` or lower. This affects
  `cortex-m-rt` and many linker scripts.
- The reset vector must be at or above `0x14000` and inside flash.
- No signature or checksum is checked at boot.
- **Keep the image clear of the data pages.** The bootloader accepts up to `0xEC000`
  bytes, which reaches the end of flash, and erases whatever is in the way. Stay below
  `0xC0000` bytes (768 KB) to preserve user data, and below `0xE0000` to preserve the
  DevEUI and keys.
- **The application starts with interrupts masked** (PRIMASK = 1), and possibly
  with NVIC enables left set. Clear them and enable interrupts yourself.
- The page at `0xFE000` is **erased on every normal boot**, so never store data
  there. A device that resets once a minute reaches the rated 10,000 cycles in
  about a week (*calculated*).

Third-party firmware can keep this bootloader and stay updatable over USB. Link at
`0x14000`, and on a command of your choice write `0xAA` to `0xFE000` and reset.
Answering `AT+BOOT` keeps RAK's uploader working. Meshtastic's port does exactly
this.

Packaging and uploading with RAK's scripts, from `security/apollo3_scripts/`:

```bash
python3 ota_binary_converter.py --load-address 0x14000 --appbin app.bin -o app_ota
```

```bash
python3 apollo3_uart_update_script.py -f app_ota.bin -p /dev/cu.usbserial-XXXX
```

The image CRC uses polynomial `0x1EDC6F41`, MSB first, with initial value 0. The
frame CRCs are ordinary CRC-32. Meshtastic's `rak_upload.py` is an independent,
openly licensed implementation.

### 6.4 The BOOT pin

BOOT0 is GP41, on RAK19007 header **J10 pin 1**. Holding it **high** through reset
asks the **Ambiq SBL** for its own wired updater on UART0. It does not start RAK's
bootloader, and neither board has a BOOT button.

On the RAK19007, J10 pin 1 (BOOT) and J12 pin 1 (3.3 V) are the two adjacent
square pads, so one 2.54 mm jumper joins them. Do not bridge J10 pin 1 to pin 2,
which is ground.

- The SBL also drives this pad as SWO at boot. Do not strap it hard to ground.
- Zephyr muxes a BLE interrupt output onto it whenever Bluetooth is enabled, and
  SWO tracing drives it too. **Remove the jumper before running such firmware.**
- RAK's procedure is **Burn Bootloader** in the Arduino IDE, with the programmer
  set to "Ambiq SBL" and BOOT held high. Press RESET as soon as
  `RESET RAK11720 BOARD!!!` appears: the script sends its greeting once, 2 s
  later.
- This installs the `0xE8B1` build of RAK's bootloader (§6.3) and overwrites the start
  of the application, so upload an application afterward.
- When running `uart_wired_update.py` by hand, pass `-o 0xF8000`. Its default
  descriptor page is the bootloader's flag page.

**It does not work on every unit.** The SBL takes its override pin and UART pins
from a configuration page called INFO0. In 2024 a user read an invalid INFO0
signature on all four of their modules. They booted normally but ignored the BOOT
pin until INFO0 was rewritten over J-Link.

| INFO0 signature at `0x50020000` | Words |
|---|---|
| Valid | `48EAAD88 C9705737 0A6B8458 E41A9D74` |
| Reported on affected modules | `4860A588 49100634 020A8458 A4080860` |

The bad words are the bitwise AND of the valid signature and Ambiq's "blank"
signature, which suggests that the page was programmed without being erased. RAK
staff confirmed that the module needs a custom INFO0 (BOOT on GP41, UART on GP39 and
GP40) but did not address the bad signature. **Read these four words over SWD before
relying on BOOT recovery.**

For repair, RAK staff posted an INFO0 image and a J-Link script
(`RAK11720-info0.zip`) in forum thread 10041, post 11. Ambiq's generic INFO0 images
are wrong for this module. Do not rewrite INFO0 casually: RAK staff warn that it can
brick the module, and some of its bits lock out the debugger.

### 6.5 No automatic reset

The CH340E's RTS# and CTS# pins are unconnected, so opening the serial port or
toggling its control lines does nothing. Uploading depends on the running firmware
answering `AT+BOOT`.

During development, keep a several-second window after boot in which the firmware
listens on UART0 before it does anything that might hang or sleep.

### 6.6 SWD

SWD is on the 5-hole header J4 on the core card (2.54 mm, not populated):

| J4 pin | Signal |
|---:|---|
| 1 | 3V3 (use as VTref) |
| 2 | SWDIO (GP21) |
| 3 | SWCLK (GP20) |
| 4 | GND |
| 5 | RESET |

The holes have no signal names on the silkscreen. Pin 1 should be the square, boxed
pad next to the corner screw, by convention. Confirm that hole 4 is ground before
connecting a probe. SWO is not on J4; it is GP41, on J10 pin 1.

| Tool | Status |
|---|---|
| **J-Link** | Device `AMA3B1KK-KBR`, SWD, 1000 kHz. RAK's recommended route. Three forum threads report failures with the EDU Mini, none resolved |
| **pyOCD** | Built-in target `ama3b1kk_kbr`. Forum users needed `-O reset_type=sw_emulated` |
| **probe-rs** | No support. PR #855 has been open since 2021 |
| **OpenOCD** | No Apollo3 flash support found |

Firmware that sleeps deeply can make attaching difficult. Holding RESET while
connecting may help.

### 6.7 Backing up and returning to stock

**Before installing other firmware, read out the whole 1 MB over SWD**, or at least
`0xF4000`–`0xF7FFF`. Zephyr's MCUboot layout and Meshtastic's file system both
overwrite that range. The DevEUI is also printed on the module label.

To return to RUI3 over SWD, program `RAK11720_latest_final.hex` from RAK's
download server. It includes the bootloader. A `.hex` built by the Arduino IDE
contains only the application and will not boot on a chip without RAK's bootloader.

### 6.8 Recovering an unresponsive unit

1. Open the port at 115200 and press RESET. If `<BOOT MODE>` appears, the
   bootloader is running: upload again. `AT+RUN` works only if a complete application
   is present and no upload was interrupted.
2. Reset, and send `AT+BOOT` repeatedly during startup.
3. Try the BOOT-pin procedure (§6.4), then upload an application.
4. Program `RAK11720_latest_final.hex` over SWD.
5. If step 3 never works, read the INFO0 signature.

## 7. USB serial

The CH340E is on the **core card**, not the base board as Zephyr's page says. The
RAK19007 only passes D+ and D− through.

- UART0: GP39 is TX from the MCU, and GP40 is RX to it. 115200 8N1 in all known
  firmware.
- There is no hardware flow control.
- Expected USB ID: `1A86:7523`. The `239A:8029` in RAK's `boards.txt` is left over
  from another board.
- CH340E parts have no unique serial number, so port names follow the USB socket.
- macOS and Linux include drivers. Windows may need WCH's CH341SER.
- **It is powered from the 3.3 V rail, not from USB**, so it draws current on
  battery and firmware cannot switch it off (§14).
- **There is no VBUS sense.** Firmware cannot tell whether USB is attached.
- On the WisBlock connector the UART0 pins are not connected by default. The
  links (R11, R12) are marked "0/NC".

## 8. Power (RAK19007)

### 8.1 Power path

```text
USB VBUS ──D2──┐
Solar P2 ──D4──┼── VBUS_D ──┬── TP4054 charger ── VBAT ── battery P1
IO slot  ──D7──┘            │                       │
                            └──D8──┐         Q3 (off while VBUS_D present)
                                   ├── VCC ─────────┘
                                   └── SGM6036 buck ── 3V3 ──┬── core card
                                                             ├── VDD (via the core)
                                                             └── switch, IO2 ── 3V3_S
```

- USB, solar, and the IO slot's VCC_IN are combined through Schottky diodes. Using
  more than one at a time is fine.
- External power feeds the buck directly as well as the charger. The datasheet
  text says it goes only to the charger, but the schematic shows otherwise.
- The buck's enable pin is not controllable, so **3V3 is always on**. There is no
  hard power switch or ship mode.
- **The schematic shows no low-battery cutoff.** The converter is step-down only, so
  3V3 sags once the battery falls to about 3.3 V, which is also RAK's stated minimum.
  Use a cell with its own protection circuit, and have firmware stop transmitting and
  sleep before that point.

### 8.2 Rails

| Rail | Source | State |
|---|---|---|
| VBAT | Battery | Also feeds the user LEDs and IO slot pins 1 and 2 |
| 3V3 | SGM6036 buck | Always on |
| VDD | Tied to 3V3 by the RAK11722 | Always on |
| **3V3_S** | Switched from 3V3 | **On when IO2 (GP4) is high** |

The buck is rated 600 mA by its maker. RAK's text says 750 mA; design to 600.

Because VDD is the same net as 3V3 here, feeding 3.3 V into J12 pin 1 back-feeds
the buck. RAK advises supplying the board through the battery or solar connector
instead.

### 8.3 Charger

- TP4054 linear charger with a fixed 4.2 V charge voltage. A 2.7 kΩ resistor (R2) sets
  the current, which RAK specifies as **350 mA**.
- **Li-ion or LiPo only.** LiFePO₄ cells are not supported.
- The red LED shows charge status. It is not wired to the MCU. A blinking red LED
  with power applied means no battery is detected.
- Input limits: 5.5 V on USB and on solar. RAK warns that a 12 V panel destroys the
  charger. A 5.6 V zener (D3) with no fuse clamps the input, and users have
  reported it burning out.

### 8.4 Sensor rail (3V3_S)

**Drive GP4 high before using any module powered from 3V3_S**, and allow the
module time to start. Drive it explicitly in both states, early in startup.

| | Ver.B | Ver.C |
|---|---|---|
| Switch | P-FET Q7, driven by Q8 | SGM2578 load switch |
| Cost of holding the rail on | **About 1.1–1.3 mA** | Under 1 µA |
| IO2 floating | Off on paper; RAK staff observed it on | Off |
| Discharge when off | None | About 280 Ω to ground |

On Ver.B, the pull-up R20 and the base drive of Q8 waste more than 1 mA while the
rail is on, so turn it off in sleep. A brief off period on Ver.B may not reset a
module, because nothing discharges the rail.

**Back-feeding:** turning the rail off does not isolate a module whose signals are
still held high. The I²C pull-ups go to always-on VDD, and an idle-high UART TX
does the same. One user measured about 1 mA of leakage this way, on a different
core. Put shared signals low or high-impedance before switching the rail off, and
expect the I²C pull-ups to keep feeding a module that has no isolation.

### 8.5 LEDs

| LED | Pad | Control |
|---|---|---|
| Green (LED1) | GP44 | Active high |
| Blue (LED2) | GP45 | Active high |
| Red | — | Charger only |

The user LEDs run from VBAT through transistors, so their brightness follows the
battery voltage. Each lit LED also costs about 0.56 mA of transistor base current
from its GPIO (*calculated*). RAK's connector table wrongly describes LED1 as a
charging indicator.

### 8.6 Connectors

| Connector | Type | Positive contact |
|---|---|---|
| **P1, battery** | JST PH, 2.0 mm (housing PHR-2) | The one nearest the USB-C connector |
| **P2, solar** | JST ZH, 1.5 mm (housing ZHR-2) | The one nearest the RESET button |

RAK's datasheet text swaps P1 and P2. Go by the BATTERY and SOLAR silkscreen and
the boxed "+" marks.

**There is no reverse-battery protection.** Many off-the-shelf JST-PH packs are
wired the other way around, and several forum users have destroyed boards with
them. Check with a meter before connecting a battery.

### 8.7 Battery voltage

AIN0 (GP13, ADC channel SE8) reads the battery through **two cascaded dividers**,
one on each board:

```text
VBAT ──1M──┬──────────300k──┬── GP13
           │                │
         1.5M              1M
           │                │
          GND              GND
      (RAK19007)       (RAK11722)
```

The second divider loads the first:

```text
lower leg = 1.5M ∥ (300k + 1M)   = 696.4k
ratio     = 696.4 / 1696.4 × 1/1.3 = 0.3158
VBAT      = 3.167 × V(GP13)
```

| VBAT | Ideal GP13 voltage |
|---:|---:|
| 4.2 V | 1.326 V |
| 3.7 V | 1.168 V |
| 3.0 V | 0.947 V |

Either ADC reference covers this range. **Expect readings below these values**: the
source impedance at the pin is about 474 kΩ, and there is no capacitor. RUI3's
formula, `V × 1.3 × 2.5/1.5 × 2.02 + 0.21`, is an empirical fit. It implies that
the ADC sees roughly 30 % less than the ideal voltage.

- Calibrate against a meter, with the sampling settings your firmware uses.
- 100 nF from GP13 to ground is the proper fix. A user with a similar divider
  reported that it corrected the readings. It then needs about 0.25 s to settle.
- Zephyr's RAK19007 shield accounts only for the base-board divider (a factor of
  1.667), so it will read far too low with this core.
- The dividers draw about 2.5 µA continuously and cannot be switched off.
- RUI3 drives AIN0 and AIN1 low while asleep. After waking, set the pin back to an
  input and wait a few milliseconds, or about 0.25 s if the 100 nF capacitor is
  fitted, because sleep discharges it.

### 8.8 AIN1

AIN1 (GP33) has its own 300 kΩ/1 MΩ divider on the core card. The pin sees the
input divided by 1.3, so full scale is 2.6 V with the 2.0 V reference. The series
300 kΩ makes it unsuitable as a digital output.

### 8.9 Reset

The RESET button shorts the reset line to ground. The line has a 10 kΩ pull-up and
200 nF in total, and also reaches J4 pin 5 and IO slot pin 13. Holding it low keeps
the MCU in reset. There is **no user button** on either board.

## 9. Slots and headers

### 9.1 Sensor slots

| Pin | Slot A (top) | Slot B (top) | Slot C (bottom) | Slot D (bottom) |
|---:|---|---|---|---|
| 1 | TXD1, GP42 | NC | NC | TXD1, GP42 |
| 24 | RXD1, GP43 | NC | NC | RXD1, GP43 |
| 10 | **IO2, GP4** | IO1, GP38 | IO4, GP31 | IO6, GP36 |
| 12 | IO1, GP38 | **IO2, GP4** | IO3, GP37 | IO5, GP12 |

Common to all four slots:

| Pins | Signal |
|---|---|
| 3, 4, 5, 6 | SPI CS, CLK, MISO, MOSI (GP1, GP5, GP6, GP7) |
| 7, 8 | I²C SCL, SDA (GP27, GP25) |
| 9, 16 | VDD (always on) |
| 11, 14 | 3V3_S (switched) |
| 2, 23 | GND |

- **All slots share one SPI chip select.** Only one SPI module can be used unless
  another GPIO serves as a chip select.
- **Avoid Slots A and B for modules that use both IO pins**, because one of them is
  IO2, the rail enable. A module with a pull-up or an output there can switch the
  sensor rail.
- Among the sensor slots, UART1 reaches only A and D. They share it with IO slot pins
  33 and 34 and header J10, so use only one UART1 device at a time.

### 9.2 IO slot

The IO slot follows the core connector numbering in §4.2, with these differences:

| Pin | IO slot | Core slot |
|---:|---|---|
| 6 | 3V3_S (switched) | 3V3 |
| 9 | VCC_IN, a power **input** to the board | VBUS |
| 23 | Not connected | BOOT0 |

AIN0 carries the battery divider, so an IO module cannot use it as a free analog
input. SW1 and IO8 are not available with this core. TXD0, RXD0, and I2C2 are not
available unless the 0/NC links are fitted.

### 9.3 Headers

All are unpopulated 2.54 mm holes. Pin 1 is the square pad.

| Pin | J10 | J11 | J12 |
|---:|---|---|---|
| 1 | BOOT0, GP41 | AIN1, GP33 (divided) | VDD, 3.3 V |
| 2 | GND | IO1, GP38 | GND |
| 3 | TXD1, GP42 | IO2, GP4 (rail enable) | SCL, GP27 |
| 4 | RXD1, GP43 | VBAT | SDA, GP25 |

The UART on J10 is UART1. It is not the USB console and cannot be used for RAK's
bootloader.

## 10. I²C bus

- SDA is GP25 and SCL is GP27, on IOM2.
- The base board has 4.7 kΩ pull-ups to VDD, so internal pull-ups are unnecessary.
  RUI3 enables the internal 1.5 kΩ ones as well.
- RUI3 supports 100, 250, and 400 kHz.
- The address-scan problem in §3.6 applies.

| Address | Device |
|---|---|
| `0x70` | SHTC3 on the RAK1901 |

There are no I²C devices on the core card or the base board.

## 11. RAK1901 temperature and humidity module

- Sensirion **SHTC3** at `0x70`, clocked at up to 1 MHz.
- **Powered from VDD, not 3V3_S.** GP4 does not affect it, and it works in any
  sensor slot.
- It uses neither IO pin, so in Slot A it leaves IO1 and IO2 free.
- It idles at about 45 µA after power-up. Send the sleep command (`0xB098`) to
  bring it to 0.3 µA, and the wake command (`0x3517`) before each measurement.
  Wake-up takes at most 240 µs.

## 12. Bluetooth LE

The BLE radio is a separate controller inside the Apollo3 package. The Cortex-M4
speaks HCI to it over an internal SPI-like interface (BLEIF, `0x5000C000`). There
are no radio registers for the application to program, unlike on an nRF52.

- The host must load a **vendor patch** into the controller at every start. The B0
  version is `am_hal_ble_patch_b0.c`, a BSD-3-Clause binary array.
- **Every chip starts with the same default address**, and an HCI Reset restores
  it. Set a unique address by vendor command after each reset.
- Four transmit levels: −10, −5, 0, and +3 dBm. The certified conducted power is
  2.8 dBm.
- Up to four simultaneous connections, by Ambiq's figure.
- RUI3 supports only the advertising, peripheral, and scanning roles.
- RUI3 compiles in one fixed identity key for every device, so its resolvable
  private addresses are not private.
- Zephyr releases through v4.5.1 mux unused BLE debug signals onto GP31, GP32, and
  GP33 (IO4, IO7, AIN1), which makes those pins unusable with Bluetooth on. This is
  fixed on `main`.

## 13. Module compatibility

These points come from the module schematics combined with the slot map. They have
not been bench-tested.

| Module | Notes with this core |
|---|---|
| RAK1901 temperature/humidity | Any sensor slot |
| RAK1921 OLED | SSD1306 at `0x3C`. Fits J12 pin for pin. Always powered |
| RAK12500 GNSS | `0x42` or UART1. Main power is from 3V3_S, so GP4 must stay high. Slot D avoids the IO2 conflict and has UART1. There, GP36 (IO6) drives the receiver's reset and EXTINT together, so leave it high-impedance or drive it high, and GP12 (IO5) is the 1PPS output. Set GP36, GP42, and GP43 low or high-impedance before cutting the rail |
| RAK15001 SPI flash | Powered from VDD. Prefer Slot C or D, because its WP# and HOLD# pull-ups land on IO2 in Slots A and B |
| RAK12002 RTC | `0x52`, powered from VDD. Prefer Slot C or D, for the same reason |

## 14. Power consumption

| Condition | Current | Source |
|---|---:|---|
| Module only, sleep | 2.37 µA | RAK datasheet. RAK staff call it theoretical |
| RAK11722 card, sleep, with the CH340E | 20 µA | RAK datasheet |
| RAK11722, patched Zephyr v4.2 | 7 µA | Forum measurement, accepted by RAK staff |
| RUI3 on WisBlock bases, sleep | 25–28 µA | RAK and forum measurements |
| RUI3 4.2.4, sleep | 170 µA to 1.4 mA | Forum. A regression, listed as fixed in 4.3.0 |

The 7 µA and 20 µA figures for the same card have not been reconciled.

A checklist for low sleep current:

1. Put the SX1262 to sleep, even if the firmware never uses it (about 0.6 mA).
2. Drive GP4 low, particularly on a Ver.B base (about 1.1–1.3 mA).
3. Turn off SWO/TPIU, and power down unused peripherals.
4. Use the ERR028-safe sleep sequence.
5. Send the SHTC3 its sleep command (about 45 µA).
6. Set shared signals so that they do not back-feed an unpowered module.
7. Suspend the UART. Zephyr v4.2.0's driver kept about 65 µA flowing, and RAK staff
   posted a patch. A power-management rework is on `main` but not in v4.5.1, so
   measure before assuming that a release is fixed.
8. If the firmware does not use Bluetooth, start the BLE controller once and put it
   into deep sleep. Ambiq says an untouched controller can leak at supplies of 3.3 V
   and above, or when cold. The SDK helper is `am_bsp_ble_3p3v_low_power_mode()`.
9. Measure at 3.6 V or more on the battery input. One user saw sleep current rise
   sharply below that, with a different core.

## 15. Software support

As of December 2026:

| Project | Status |
|---|---|
| **RUI3** (RAK Arduino) | The only environment RAK officially supports. Latest release 4.3.0. Its license restricts use to RAK products, so it cannot be combined with GPL code |
| **Zephyr** | Boards `rak11722` and `rak11721`, maintained by RAK. LoRa, BLE, SPI, I²C, ADC, and UART work. **Override the GP18 polarity (§5.3)** and consider the TCXO setting |
| **Meshtastic** | Not shipped. A draft PR (#12653) has been tested on a RAK11722 |
| **MeshCore** | No official support |
| **SparkFun Apollo3 Arduino core** | Can target the chip, but links at `0x10000` for SparkFun's bootloader |
| **RadioLib** | Works on this module through Meshtastic's `Ambiq_Arduino` core |
| **AmbiqSuite HAL** | BSD-3-Clause, most easily obtained through `hal_ambiq` |

**Rust:**

- `embassy-ambiq` is in the Embassy repository, with GPIO, a time driver, and I²C.
  It has no SPI, UART, ADC, flash, or BLE, and is validated only on a SparkFun
  board. Its `svl-vtor` feature is wrong here, because it sets the vector table to
  `0x10000`.
- `apollo3-pac` 0.2.0 is the current register crate.
- No `bt-hci` or TrouBLE transport for the Apollo3 controller was found. Apache
  NimBLE's `apollo3` transport is a permissively licensed reference.
- Flash with J-Link or pyOCD, because probe-rs lacks a target.

**Traps in RAK's BSP**, for anyone borrowing from it:

- `am_bsp_low_power_init()` and the LED and button helpers come from Ambiq's
  evaluation board. They drive GP10, 14, 15, and 17, which are **radio pins** here.
- SPI modes 1 and 2 are swapped.
- `INPUT_PULLDOWN` silently does nothing.
- The PWM frequency argument is ignored.
- The watchdog is a software timer and cannot recover from a real hang. Use the
  hardware watchdog directly.
- The bundled Cordio BLE stack includes files marked ARM-confidential.
- The repository's `main` branch is not the current release. Read the tag
  `v4.3.0_400` for that.

## 16. Mechanical

| Item | Value |
|---|---|
| RAK19007 | 60 × 30 mm, 1.0 mm PCB |
| Mounting holes | Four, 2.7 mm diameter |
| Module screws | M1.2 × 3 mm |
| Sensor modules | 10 × 10 mm in Slots A, B, and C; up to 23 mm long in Slot D |
| Board-to-board connectors | 0.4 mm pitch, 0.8 mm mated height, 0.3 A per contact |

Slots C and D are on the underside, so an enclosure needs clearance there.

## 17. Open questions for hardware

- Which base revision is fitted, and whether 3V3_S is on while GP4 is still
  floating after reset
- Whether the INFO0 signature is valid on a given unit, and so whether BOOT
  recovery works
- Which bootloader build is on the unit (read `0xC004`, §6.3)
- The real ADC reading against battery voltage, with and without a capacitor on
  GP13
- Whether the 0/NC links R11, R12, R22, and R23 are fitted
- Whether SX1262 DIO2 really reaches GP14
- The receive loss with GP18 low, which rests on one published measurement for
  this module
- Whether the SIMO buck is enabled on shipped modules. Read
  `PWRCTRL SUPPLYSTATUS`
- Whether the module meets the supply-ramp conditions of ERR029
- Sleep current of the complete stack
- The official meaning of "(P)" on the label

## 18. Sources

### Schematics

- RAK11722 core card, rev VC:
  <https://images.docs.rakwireless.com/wisblock/rak11722/datasheet/schematic.png>
- RAK19007 power sheet:
  <https://images.docs.rakwireless.com/wisblock/rak19007/datasheet/power-schematic.png>
- RAK19007 slots sheet:
  <https://images.docs.rakwireless.com/wisblock/rak19007/datasheet/slots-schematic.png>
- RAK1901:
  <https://res.rakwireless.com/ext/images.docs.rakwireless.com/wisblock/rak1901/datasheet/rak1901-schematic.png>
- MikroE RAK11720 Click, an independent design around the same module:
  <https://download.mikroe.com/documents/add-on-boards/click/rak11720-click/rak11720-click-schematic.pdf>
- RAK19007 Ver.C sensor-rail excerpt, posted by RAK staff:
  <https://forum.rakwireless.com/t/11464>
- The RAK11720 module schematic is **not public**. RAK calls it proprietary:
  <https://forum.rakwireless.com/t/rak11720-schematic/9508>

### Vendor documentation

- RAK11720 module datasheet:
  <https://docs.rakwireless.com/product-categories/wisduo/rak11720-module/datasheet/>
- RAK11720 firmware update and recovery guide:
  <https://docs.rakwireless.com/product-categories/wisduo/rak11720-module/dfu/>
- RAK11722 datasheet:
  <https://docs.rakwireless.com/product-categories/wisblock/rak11722/datasheet/>
- RAK19007 datasheet:
  <https://docs.rakwireless.com/product-categories/wisblock/rak19007/datasheet/>
- RAK1901 datasheet:
  <https://docs.rakwireless.com/product-categories/wisblock/rak1901/datasheet/>
- RAK WisBlock pin-mapper data: <https://github.com/RAKWireless/wismap>
- FCC filing: <https://fccid.io/2AF6B-RAK11720>

### Component datasheets

- Apollo3 Blue datasheet v1.4.0:
  <https://contentportal.ambiq.com/documents/20123/388385/Apollo3-Blue-SoC-Datasheet.pdf>
- Apollo3 Blue errata v4.3:
  <https://ambiq.com/wp-content/uploads/2022/01/Apollo3-Blue-Errata-List.pdf>
- SX1261/2 datasheet:
  <https://cdn.sparkfun.com/assets/6/b/5/1/4/SX1262_datasheet.pdf>
- TP4054:
  <https://mm.digikey.com/Volume0/opasdata/d220001/medias/docus/6128/TP4054-5272.pdf>
- SHTC3:
  <https://sensirion.com/media/documents/643F9C8E/63A5A436/Datasheet_SHTC3.pdf>

### Source code

- RAK Apollo3 RUI3 BSP: <https://github.com/RAKWireless/RAK-APOLLO3-RUI>
- Zephyr RAK11722 board:
  <https://github.com/zephyrproject-rtos/zephyr/tree/main/boards/rakwireless/rak11722>
- Zephyr module definition:
  <https://github.com/zephyrproject-rtos/zephyr/blob/main/dts/vendor/rakwireless/rak11720.dtsi>
- Zephyr's RAK4630 antenna-switch correction:
  <https://github.com/zephyrproject-rtos/zephyr/pull/121050>
- RAK examples and patches for Zephyr:
  <https://github.com/srcnert/wisblock-for-zephyr>
- Meshtastic Ambiq core: <https://github.com/meshtastic/Ambiq_Arduino>
- Meshtastic Ambiq platform and uploader:
  <https://github.com/meshtastic/platform-ambiq>
- Ambiq HAL packaged for Zephyr: <https://github.com/zephyrproject-rtos/hal_ambiq>
- Embassy for Ambiq:
  <https://github.com/embassy-rs/embassy/tree/main/embassy-ambiq>
- NimBLE Apollo3 transport:
  <https://github.com/apache/mynewt-nimble/tree/master/nimble/transport/apollo3>
- pyOCD target:
  <https://github.com/pyocd/pyOCD/blob/main/pyocd/target/builtin/target_AMA3B1KK.py>
- probe-rs Ambiq PR: <https://github.com/probe-rs/probe-rs/pull/855>

### Forum threads and issues

- Invalid INFO0 and BOOT recovery:
  <https://forum.rakwireless.com/t/ota-firmware-updates-via-lora-on-rak11720/12994>
- Failure to enter the bootloader:
  <https://forum.rakwireless.com/t/failed-to-enter-bootload-phase/10041>
- A working SBL recovery log:
  <https://forum.rakwireless.com/t/error-boot-recover-rak11720/14585>
- Flash map and INFO0 settings from RAK staff:
  <https://forum.rakwireless.com/t/how-to-verify-ota-image/14510>
- Sleep current under Zephyr:
  <https://forum.rakwireless.com/t/rak11720-power-management-in-zephyr-os/16053>
- Sleep current under RUI3:
  <https://forum.rakwireless.com/t/ultra-low-power-consumption-rak11720/15013>
- RUI3 4.2.4 sleep regression:
  <https://forum.rakwireless.com/t/power-consumption-of-rak11720-with-rui-4-2-1-vs-4-2-4/17268>
- High-impedance analog inputs:
  <https://forum.rakwireless.com/t/rak11720-analog-signals/12157>
- Analog inputs after sleep:
  <https://forum.rakwireless.com/t/analog-input-on-rak11720/17375>
- Pins high at power-up:
  <https://forum.rakwireless.com/t/rak11720-digital-pin-high-at-startup/13004>
- RAK19007 sensor-rail current: <https://forum.rakwireless.com/t/9551>
- RAK19007 leakage through pull-ups: <https://forum.rakwireless.com/t/12361>
- RAK19007 sleep current and battery voltage:
  <https://forum.rakwireless.com/t/14034>
- RAK19007 battery polarity: <https://forum.rakwireless.com/t/11486>
- RAK19007 input clamp failures: <https://forum.rakwireless.com/t/13896>
- Apollo3 I²C clock stretching:
  <https://github.com/sparkfun/Arduino_Apollo3/issues/400>
