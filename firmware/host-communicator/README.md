# host-communicator

`host-communicator` is a UMSH communicator that runs on your computer. Its screen
is a window showing the interface of a LILYGO T-Deck or T-LoRa Pager, and its
keyboard and mouse are yours. Behind the window is a real UMSH device: the Pager's own ULCP
session driver, radio multiplexer, and device node from `umsh-ulcp-runtime`, the
same code the firmware runs. Its radio is an IP multicast group, the
[UMSH over IP Multicast](https://darconeous.github.io/umsh/docs/protocol/ip-multicast.html)
medium, so it is a node on the mesh like any other: it has its own identity,
answers Identity Requests, beacons and advertises, exchanges contacts, and sends
and receives encrypted chats with acknowledgments.

Run two of them and they talk to each other. Run one on a network where a radio
has its LAN bearer enabled and it talks to the LoRa mesh beyond it.

> [!CAUTION]
> Where a radio on your network carries the IP multicast group onto the air, so
> does everything the simulator sends: a post in a public group is a post on the
> real mesh. Use `--host-local` to keep a test to this computer.

## Prerequisites

- A Rust toolchain. The workspace builds from the repository root.
- SDL2, for the window: `brew install sdl2` on macOS, `libsdl2-dev` on Debian
  and Ubuntu.
- On macOS, the first run may ask whether your terminal may find devices on the
  local network. Allow it, or the IP multicast group cannot be joined.

## Quick start

From the repository root:

```sh
make run-simulator-communicator
```

That builds the binary with the `simulator` profile and runs the instance named `default`, a T-Deck.
The device boots locked, as the boards do: click it to unlock it.

To run two devices on one computer, give each a name:

```sh
make run-simulator-communicator NAME=alice
make run-simulator-communicator NAME=bob SIMULATOR_ARGS="--board pager"
```

The binary takes the same arguments directly:

```sh
target/simulator/host-communicator alice
target/simulator/host-communicator bob --board pager --host-local
```

`host-communicator --help` lists every option.

## Instances

Each instance is its own device, with its own identity, settings, and chats.
An instance is kept in `~/.config/umsh-host-communicator/NAME/` (under
`$XDG_CONFIG_HOME` when that is set), which is made on its first run. A new
instance is named after itself until you give it a name of your own.
`--data-dir DIR` keeps a device somewhere else instead.

| File | What it holds |
|---|---|
| `identity.key` | The device identity's secret key, readable only by you |
| `snapshot.bin` | The saved settings |
| `chats.flash` | The chat partition, as on the Pager: chats, peers, and the device's group and peer lists |
| `counters/` | Frame-counter boundaries, so a restarted device never reuses a counter its peers have seen |
| `lock` | Held while the instance runs |

An instance runs in one process at a time. Starting a second copy of one that
is already running fails and says so. Two copies sharing an identity would
send under one key with two frame counters, and each would see the other's
frames as replays.

To start an instance over from nothing, run it with `--reset`: it erases
everything the device keeps before it boots, so it comes up with a new
identity, no settings, and no chats, as a new device does. Files of anyone
else's in its folder are left alone. A factory reset does the same from
inside, whether chosen under Device › Factory reset or sent by an
administrator over the mesh: the device erases everything it keeps, then
restarts with a new identity. A reboot restarts the process in place.

## Network

The device's radio is its `PROP_LAN_BEARER_GROUP`, by default
`239.255.134.121:15056`, the protocol's own. It joins that IP multicast group
while its radio is switched on, which it is from the first boot. Switching the
radio off in Device settings leaves it.

| Option | Joins the IP multicast group |
|---|---|
| (none) | On the interface your routing table uses to reach the address, so every device on the network hears it |
| `--interface ADDRESS` | On the interface with this IPv4 address |
| `--host-local` | On the loopback interface, so only the other instances on this computer hear it |

A device hears the other instances on the same computer either way. Its own
frames coming back to it are recognized and dropped.

Receptions over IP multicast are not measured: there is no signal strength or
SNR to report, and the device reports none.

The device's repeater is off. Leave it off: a node whose only medium is IP
multicast should not repeat, because every node there already hears every
other.

## Controls

The window shows the board's front: its screen, its keyboard, and its wheel
and lock button or its trackball. Click a key, the wheel, or the trackball
to press it, or use your own keyboard and mouse as below. Your keyboard
types what it always does, with its own Shift, Caps Lock, and symbols, on
either board.

### T-Deck (`--board tdeck`, the default)

| Input | T-Deck control |
|---|---|
| Left mouse button on the screen | A finger on the touchscreen: click to tap, drag to scroll, hold to long-press; on the lock screen, the trackball press |
| Arrows, mouse wheel | Roll the trackball |
| Control, right mouse button | Press the trackball |
| Escape | A lock button, as the Pager's: lock, then darken, then light again |
| Return, Backspace, Space | The same keys |
| Alt (Option) | The T-Deck's alt: Alt+Space or Alt+C opens the character picker, Alt with the trackball sets brightness |

The touchscreen takes no touches while the device is locked, as on the T-Deck,
so there a click presses the trackball instead. The T-Deck has no lock button;
Escape stands in for one.

On the drawn keyboard, Shift, sym, and alt are held for the next key, as the
T-Deck's keyboard applies them to the key pressed with them: click sym, then
W, to type `1`. Where its modifier keys sit is approximate.

### T-LoRa Pager (`--board pager`)

| Key | Pager control |
|---|---|
| Up, Down, mouse wheel | Turn the wheel |
| Right, left click on the screen | Press the wheel; hold it to open a menu |
| Left | Back, as Backspace is, except while typing in a field |
| Escape | The lock button |
| Return, Backspace, Space | The same keys |
| Alt (Option) | The orange key: Alt+Space opens the character picker, Alt with the wheel sets brightness |

Sounds the device would play are printed on standard error, as `sound: …`.

### The screen

The window can be resized; the screen keeps its shape. As on the boards, the
screen dims, then goes dark and locks, after the time set under Device ›
Display › Auto-Lock passes without input. An input while it is dim or dark
only lights it.

## The demo

```sh
make run-simulator-communicator-demo
```

`--demo` shows made-up chats in place of a device: Juniper's, with a few
peers and groups and a conversation in progress. It is for looking at the
interface. Nothing in it is sent anywhere. Tab brings the demo's next message
in, as if it had arrived, and an identity asked for arrives two seconds later.
With `--long-history`, the Public group holds several hundred messages over
several days.

## Headless scripts

```sh
host-communicator --script steps.txt --out shots/
```

A script runs without a window and writes screenshots as PNG. It runs the demo
unless an instance or `--data-dir` is named. Then it runs that device without
ever joining its IP multicast group, so what the screenshots show is only what
the script did.

Each line is one step, and `#` starts a comment. Each input takes 50 ms of the
board's clock.

| Step | What it does |
|---|---|
| `turn N` | Turns the wheel N detents; negative is up |
| `move up\|down\|left\|right [N]` | Rolls the trackball, N times |
| `press` | Presses and releases the wheel or the ball |
| `hold` | Holds it long enough to open a menu |
| `tap X Y` | Touches the screen at X, Y and lifts, on the T-Deck |
| `drag X1 Y1 X2 Y2` | Touches the screen at X1, Y1, draws the finger to X2, Y2, and lifts |
| `enter`, `backspace`, `space` | The keys |
| `picker` | The T-Deck's Alt+C, which opens and closes the character picker |
| `type TEXT` | Types TEXT as it is |
| `keys TEXT` | Presses TEXT as Pager keys, so the modifiers and typing aids act on it |
| `shift`, `alt` | Taps the modifier |
| `alt-down`, `alt-up` | Holds or lets go of Alt |
| `lock` | The lock button |
| `dark`, `lit` | The panel goes dark, which locks it a second later, and lights again |
| `wait SECONDS` | The board's clock moves on, the interface's and the demo's with it |
| `battery PERCENT [charging]` | A battery reading |
| `limits off\|settings\|supervised [PIN]` | The device's limits, locked, under PIN, or with none (demo only) |
| `shutting-down` | The card shown as the board turns off as asked |
| `battery-empty [off]` | The empty battery's blink; `off` is its dark half |
| `airtime SECONDS` | Airtime spent that returns in that long; 0 for none |
| `first-run` | Starts first-run setup |
| `arrive` | The demo's next message arrives (demo only) |
| `identify` | The identity asked for arrives at once (demo only) |
| `say TEXT` | The other end of the open chat says TEXT (demo only) |
| `react EMOJI` | The other end of the open chat reacts to the newest message sent there (demo only) |
| `sink N` | Moves the open chat to place N of the chat list, counting from 0 (demo only) |
| `crowd N` | Adds N quiet direct chats, each with a message unread (demo only) |
| `meet asks\|asks-before-hello\|accepts\|declines\|busy\|times-out\|same\|different\|leaves` | The demo's other party in a contact exchange: `asks` asks from the first device listed, `asks-before-hello` from the device `meet hears 1` would list; `accepts`, `declines`, `busy`, `times-out` and `leaves` end or answer our ask, or the exchange once it began; `busy` and `leaves` drop the device asked, and an ask withdrawn or ended is not made again for 5 s, as on a node (demo only) |
| `meet asks ID` | The device listed as ID asks too; several can ask at once (demo only) |
| `meet gives-up ID` | The device listed as ID withdraws its ask (demo only) |
| `meet reveals` | The device whose ask we accepted goes on to the code (demo only) |
| `meet defers` | Add peer's session waits for `meet opened` to be set up each time it opens (demo only) |
| `meet opened` | Add peer's session, held back, is set up (demo only) |
| `meet fails` | Add peer's session cannot be set up when it next opens (demo only) |
| `meet hears N` | N devices are nearby besides the demo's two, up to eight, and no others (demo only) |
| `meet quiet` | Nobody is nearby, now or when Add peer next opens (demo only) |
| `shot NAME` | Writes `NAME.png` once everything has settled |
| `peek MS NAME` | Writes `NAME.png` MS milliseconds into what the last steps started |

The scripts in [`tours/`](tours/) walk through the whole interface, written
for the Pager's wheel and keys; those in [`tours/tdeck/`](tours/tdeck/) use the
T-Deck's touchscreen. Those in [`tours/tiles/`](tours/tiles/) and
[`tours/tdeck/tiles/`](tours/tdeck/tiles/) run with `--tiles card`. To run them
all into `target/tours/`, the shared ones on both boards:

```sh
make simulator-communicator-tours
```

To see what a change does to them, run them into `target/tours-before/` first
(`TOURS_OUT=target/tours-before`), then again after the change, and compare:
`make compare-simulator-communicator-tours` lists each shot whose pixels
changed, with how many.

## With umshctl and the iOS app

`umshctl --lan` runs a virtual radio of its own on the IP multicast group, so it
reaches a simulator that is on the network (not one with `--host-local`):

```sh
umshctl --lan discover            # every node that answers, the simulators among them
umshctl --lan send KEY hello      # a direct message, acknowledged by the device
umshctl --lan capture             # every frame on the medium, decoded
```

To administer a simulator over the mesh with `umshctl --lan manage`, its device
must first list your administrator key (`umshctl admin-key`) in its
`PROP_DEV_ADMINS`.

The iOS app reaches the IP multicast group the same way, through its LAN virtual
radio.

## Other options

- `--verbose` prints the device's debug log on standard error: the node's
  bring-up, every frame it processes, and what the session does.
- `--bench N` turns the wheel N times over the demo and reports the mean layout
  and paint time of a frame, for timing and for a profiler to watch.
- `--tiles DIR` reads map tiles from DIR laid out as the board's SD card is,
  `DIR/tiles/{z}/{x}/{y}.png`, through the loader a board runs: tiles arrive
  while the map is shown, a few rows at a time between frames.
  [`card/`](card/) holds a synthetic set for the demo's area, written by
  `scripts/map_tile_card.py`; it is no map, and leaves levels 14, 16, and 17
  out so that enlarged tiles and the grid show.

## Troubleshooting

- **Nothing is heard from other devices.** Check the radio is on (Device
  settings), and that macOS has allowed local-network access. Multicast often
  goes no further than one Wi-Fi network, and some access points drop it
  entirely. `--host-local` rules the network out.
- **"already running".** That instance is open in another window. Start a
  differently named one.
- **The window does not open.** The binary was built without SDL2, or SDL2 is
  not installed where the linker looks. Scripts still run.
