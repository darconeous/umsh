# Heltec WiFi LoRa 32 V3

The Heltec V3 is a display tracker with a 128×64 emissive OLED, one PRG button,
and a single indicator LED. It has no buzzer and no second control. The panel is
powered from the switchable `Vext` rail, so turning the rail off removes OLED
power and the controller must be reset and re-initialized before it can be used
again.

It is a bench board rather than a field product, but it runs the same
interaction model as every other display tracker; nothing here is board-special
except the panel technology and what powering off means.

## Implemented behavior

The menu is the three-level tree in
[Display Tracker Screens](../classes/display-tracker-screens.md): the Home,
Identity, and Settings cards at the top, and Bluetooth and Radio behind
Settings. There is neither a Position card nor a GNSS submenu, because the
board has no receiver and an entry that cannot answer is not shown. Every frame
carries the status bar with the battery indicator, naming the device on Home
and Identity and the screen everywhere else, and the entry under the cursor is
drawn inverted across the whole row. Lists show four full rows under the title
bar and clip a fifth at the bottom edge when a level has more. As on the other
display trackers, Home shows only state that departs from nominal, the
Statistics page reports radio activity since boot, and the indicator follows
the shared [battery rules](../interaction-model/status-and-feedback.md).

Two settings are changeable from the panel: Bluetooth reachability
(`PROP_BLE_ENABLED`), a switch, and frame forwarding, which steps through off,
adaptive, and on. Each changes through the ULCP session rather than at the
subsystem, stays on its entry, and shows the new state there.

No external-power signal reaches the S3 on this board, which is a different
thing from knowing the pack is discharging: the indicator therefore draws
neither bolt nor plug, and the level it shows is a plain open-circuit-voltage
lookup that reads high while the board is plugged in. The boards that can at
least see VBUS withdraw their level while charging; this one has no signal to
withdraw it on.

| Input | Meaning |
|---|---|
| Single PRG click | Move forward to the next visible item |
| Double click | Select the visible item |
| Release after a 1–4 second hold | Move backward |
| Continue holding for 4 seconds | Power off (deep sleep) |

Clear bonds, in the Bluetooth submenu, opens a confirmation page defaulting to
Cancel, exactly as on the T-Echo. Pairing is a menu item rather than a bare button press: a board this
easy to lean on should not open a pairing window by accident, and the menu makes
the action visible before it happens.

### Display attention

The panel is emissive, so a lapse actually powers it down: it starts fading at
twenty seconds as a warning, and is dark at thirty. A pairing window holds it
awake for its whole duration, because the OLED is the only place the pairing PIN
is ever shown.

Battery samples and bond-count changes redraw the panel while it is lit but
never light it—the battery is sampled on a timer, so treating a sample as
attention would keep the display on forever. Button presses and BLE
connection-state changes do wake it.

A gesture that begins after the panel has started to fade only brings it back to
full and is otherwise consumed—a press is how the user answers the fade, and
answering it should not also move the menu. Waking happens on the press, and the
panel is redrawn before it is switched on, so a stale frame is never visible.
Waking always lands on Home.

### Status LED and locate alert

The white LED on GPIO35 flicks every four seconds as a heartbeat, blinks twice
every two seconds while the pairing window is open, flashes once when the MAC
accepts a beacon, and flashes three times on the power-off hold.

It also carries the locate alert (`PROP_ALERT`): a triple blink every 1.5
seconds, replacing the heartbeat and the pairing blink until it ends. The
panel shows nothing for it. A PRG press during an alert silences it and does
nothing else; the panel still wakes, and the four-second hold still powers
off.

### Power off

The four-second hold passes through regardless of display state—a dark board
still has to be switchable off. The sequence is ordered:

1. The radio enters chip sleep. It is powered from the board's main rail rather
   than from `Vext`, so it survives deep sleep and would otherwise sit in
   receive and dominate the sleeping current.
2. The display renders “Powering off / hold to wake”, blanks, and drops `Vext`,
   while the LED plays its three flashes.
3. The board waits for the button to be released before arming the wake source,
   feeding the watchdog throughout. Arming under a still-held button would wake
   the board from the very press that put it to sleep.
4. Deep sleep, waking on PRG.

Counter persistence needs no shutdown step: it is flushed as the MAC runs, so
nothing is buffered at power-off.

Implemented in [`firmware-esp32/firmware/esp32-tracker/src/main.rs`][v3-src]—
the sources every ESP32 board shares, with this board selected by its
`board-heltec-v3` feature—over the shared
[`umsh-ux-display-tracker`][ux-crate] menu, attention, and gate modules.

## Notes and limitations

- The 128×64 panel is too small for a scannable QR code, so Identity on this
  board is the address as text.
- Messages is not implemented on any board in the class: there is no
  device-side text store for the page to read.
- The locate alert is the LED alone. The board has no sounder, and the OLED
  lapses dark like any other time.
- `Vext` stays powered while the display is merely lapsed. Only power-off drops
  the rail, because bringing it back requires a full reset and controller
  re-init rather than a resumed draw.
- The display timeout is a compile-time constant carried in a runtime-mutable
  config, so exposing it as a device property later is plumbing rather than
  redesign.

[v3-src]: https://github.com/darconeous/umsh/blob/main/firmware-esp32/firmware/esp32-tracker/src/main.rs
[ux-crate]: https://github.com/darconeous/umsh/tree/main/crates/umsh-ux-display-tracker
