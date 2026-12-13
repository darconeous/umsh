# UMSH firmware for the Seeed SenseCAP T1000-E

The shipping image for the T1000-E. It is a thin manifest over the shared
nRF52840 tracker sources in [`../nrf52-tracker/`](../nrf52-tracker/), selected
by the `board-t1000e` feature. Hardware notes are in
[`docs/hardware/t1000e-hardware.md`](../../docs/hardware/t1000e-hardware.md).

## Which edition to buy

Get the “for Meshtastic” or “for MeshCore” edition. Avoid the “for LoRaWAN”
edition if at all possible. UMSH runs on it, but it ships a different
bootloader (`INFO_UF2.TXT` reads `Model: Seeed T1000-E for LoRaWAN`), and it
gets in the way:

- It runs on every reset, waits about a second, then reads the button. A
  press still held at that point enters update mode instead of starting the
  firmware, so holding the button a moment too long when waking the device
  drops it into update mode.
- It has no serial DFU and ignores the software DFU request, so the web
  flasher can't update it. Only the UF2 drive works.
- It can't be replaced from the device. While an application runs, it
  write-protects its own region and the MBR parameter page, which rules out
  an application-driven bootloader update.

## Using the device

The T1000-E has one button, a green LED and a buzzer. It has no screen, so it
pairs with the UMSH phone app, and it says what it's doing with blinks and
chirps.

### The button

| Press | What it does |
|---|---|
| Tap | Sends a beacon: an advertisement of the device's identity, relayed up to five hops. A flash and a rising two-note chirp confirm the radio took it; no confirmation means it wasn't sent. |
| Double tap | Turns sounds off or back on. A low thump means silent; a bright beep means sounds are back. |
| Triple tap | Turns the GPS on or off. On: two quick pips, then a long glow and a high note. Off: a long glow and a high note, then two pips. |
| Hold 3 seconds | Goes to sleep, which is how you turn it off. A falling chirp and three flashes play while you're still holding; it turns off when you let go. |
| Hold while waking it | Opens Bluetooth pairing, even if a phone is already paired, and turns Bluetooth back on if the app turned it off. Press to wake and keep holding for a couple of seconds. |

A tap is a press shorter than half a second, and the taps of a double or
triple tap must follow each other within about 0.4 seconds. A press held
longer than a tap but released before 3 seconds does nothing.

Silent mode mutes every sound except the locate alert, and like sleep it is
remembered when the battery runs flat.

On the “for LoRaWAN” edition, holding while waking enters update mode instead
of opening pairing (see above).

### Sleep, waking and charging

- **Wake:** press the button. It plays a rising chirp unless it's silent.
- **Sleep:** hold the button for 3 seconds. Nothing else puts it to sleep:
  unplugging USB doesn't, and there is no idle timeout.
- **Charging while asleep:** plugging in doesn't wake it. The LED breathes
  slowly while it charges and goes dark when the battery is full. Press the
  button to wake it.
- **Low battery:** it shuts itself off after the battery has been critically
  low for 5 minutes, with the same chirp and flashes as going to sleep. After
  that the button won't wake it; plugging it in starts it again on its own
  once the battery has enough charge.

### Pairing with a phone

Whenever it starts with no phone paired, it is open for pairing for 5
minutes; if you miss the window, put it to sleep and wake it again. To pair
another phone later, hold the button while waking it; that opens pairing for
2 minutes. Pairing closes as soon as an already-paired phone reconnects, so
close the app on that phone first.

While pairing is open the LED blinks twice every 2 seconds, except while
charging or on a low battery, when the battery pattern shows instead.

### What the LED and buzzer mean

| You see or hear | It means |
|---|---|
| A brief tick every 4 seconds | Awake. |
| A slightly longer tick every 4 seconds | On USB with the battery full. |
| Slow breathing | Charging. |
| A quick double flash every 4 seconds | Battery low. |
| No light at all while awake | Battery critically low; it will turn itself off soon. |
| A soft swell every 4 seconds instead of the tick | Messages are waiting for the phone. It stops once the phone collects them. A rising four-note run marks a direct message; a falling two-note “kerplop” marks group traffic. |
| Two short blinks every 2 seconds | Open for Bluetooth pairing. |
| Three short blinks every 2 seconds | The app erased its Bluetooth pairings; open for pairing again. |
| A rapid triple blink and a repeating warble | The app asked it to make itself easy to find. It plays even when silent. Any tap stops it and does nothing else; holding 3 seconds still puts it to sleep. It also stops on its own after 5 minutes. |

The LED dims in the dark, except for the locate alert. Nothing on the device
shows whether a phone is connected or whether the GPS has a fix; the app
shows both.

## Building and flashing

Build from the repository root with the Makefile, which runs the build from
this directory so `.cargo/config.toml` applies, then converts the ELF to UF2:

```bash
make build-t1000e
```

To flash, put the board in update mode by holding the button while cycling
USB power twice, until the green LED stays lit, then:

```bash
make flash-t1000e
```

On the Meshtastic and MeshCore editions, a 1200-baud touch on the serial
port also enters update mode, and `make flash-t1000e-serial
DFU_SERIAL_PORT=/dev/cu.usbmodem<N>` flashes over serial DFU instead of the
UF2 drive.
