# Heltec WiFi LoRa 32 V4

The Heltec V4 is the [V3](heltec-lora32-v3.md) with a power amplifier, a GNSS
connector, and native USB. It is a display tracker with the same 128×64
emissive OLED on the switchable `Vext` rail, the same PRG button, and the same
white LED, and everything the V3's page says of the menu, display attention, the
LED, and the locate alert is true here. This page covers what differs.

One image runs on the V4.2 and the V4.3, which carry different front-end modules;
the firmware finds out which at boot. The V4-R8 is another board, with other
pins, and does not run it.

## Implemented behavior

The menu is the V3's, from
[Display Tracker Screens](../classes/display-tracker-screens.md), with the
Position card and the GNSS and WiFi submenus the V3 lacks. The receiver, location
sharing, and WiFi are switched from the panel along with the V3's settings. Home has a clock whenever the
device knows the time, from a GNSS fix or a host; nothing on the board keeps it
through power-off.

| Input | Meaning |
|---|---|
| Single PRG click | Move forward to the next visible item |
| Double click | Select the visible item |
| Release after a 1–4 second hold | Move backward |
| Continue holding for 4 seconds | Power off (deep sleep) |

### GNSS

The board ships with its GNSS connector empty. The receiver's power is off until
positioning is enabled, and nothing else depends on it: with no receiver fitted,
enabling positioning only means that there is never a fix. The connector has no
presence line and the device does not report a missing receiver: the panel shows
Searching, with no count of satellites in view.

### Transmit power

Transmit power is the power at the antenna connector, up to 29 dBm, on this board
as on every other. What the radio chip itself is asked for is 7 to 14 dB less: the
highest setting that stays within the set power on the measured curve of the
module that is fitted. A given board can be a few tenths of a dB over. Signal strengths are likewise those at the antenna, without
the receive amplifier's gain.

### Receive gain

| Setting | V4.3 | V4.2 |
|---|---|---|
| Amplifier and the radio chip's boosted mode | 26 dB | 20 dB |
| Amplifier alone (the default) | 23 dB | 17 dB |
| Boosted mode alone | 3 dB | — |
| Neither | 0 dB | — |

The default suits a quiet site. The boosted mode adds very little behind the
amplifier. Near strong transmitters the amplifier can overload the receiver, so
that 3 dB can hear more. It also saves the amplifier's 7 mA. To compare two settings,
leave each on for a while and look at the signal-to-noise ratio of a distant
neighbor and at how fast the count of bad CRCs grows.

### Power off

The sequence is the V3's: the radio finishes a frame it has begun and goes to
sleep. It ends by holding the front-end module's supply off
through deep sleep. Left alone, a pull-up turns it back on, and on a V4.3 the
receive amplifier with it.

Implemented in [`firmware-esp32/firmware/esp32-tracker/src/main.rs`][src]—the
sources every ESP32 board shares, with this board selected by its
`board-heltec-v4` feature and its pins in [`umsh-bsp-heltec-lora32-v4`][bsp].
Electrical detail lives in `docs/hardware/heltec-lora32-v4-hardware.md`.

## Notes and limitations

- No external-power signal reaches the MCU, so the battery indicator draws
  neither bolt nor plug, as on the V3. With no cell fitted it reads the charger's
  output, as a nearly full cell.
- A V4.2's receive amplifier cannot be bypassed. It draws about 1 mA whenever the
  radio is listening, and near strong transmitters it can overload the receiver.

[src]: https://github.com/darconeous/umsh/blob/main/firmware-esp32/firmware/esp32-tracker/src/main.rs
[bsp]: https://github.com/darconeous/umsh/tree/main/firmware-esp32/crates/umsh-bsp-heltec-lora32-v4
