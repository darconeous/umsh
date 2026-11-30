# ADR 0009: Administrative sessions beside the companion link

- Status: Accepted; emulator-verified on API 31 and 36 against the staged air
  and two Bumble peripherals, Pixel and radios unverified
- Phase: 4

Device setup and **Change a device's settings** talk to a device over
Bluetooth that is not this phone's companion radio, while the companion stays
connected. iOS does this with `AdministrativeDeviceSession`; its session
driving is the core's `MobileRadioDriver` in administrative mode, and the
platform keeps the transport. Android does the same, and this record
says how its transport behaves and how it stays out of the companion's way.

## Decision

### A second GATT client

`AdministrativeBleSession` is a second `BleRadioLink` over its own
`AndroidGattPort`, with its own executor and its own
`MobileRadioDriver.administrative(link, lazy)`. The bridge that carries a
driver's link calls onto a transport's executor, `DriverLinkBridge`, is
shared by the companion and the administrative session.

The administrative session is deliberately less than the companion:

- It persists nothing, never claims the device, never turns its transmitter
  on, and never sets a host key (Android passes none).
- It is opened from the device scan's own `BluetoothDevice`, never through
  the scanned-device table the companion binds from, so a companion bind
  cannot take its device.
- Its management goes through the same engine as every other carrier
  (`manage_administered`), and setup through `set_up_device`, both with
  `usesBluetooth = true`. The core keeps the first call's value for the
  driver, so the two must agree.

### One session at a time, never the companion's device

`AdministeredNow` holds the address of the one open administrative session,
process-wide. While it is held:

- Choose a radio does not list that device, associated or in its pairing
  window.
- `HostRadioConnector` refuses to make it the companion. A second GATT client
  to the device would claim it mid-setup; Android's companion never sweeps
  GATT clients, so this guard stands where iOS's `AdminSessionRegistry` does.
- `AdministrativeConnector` refuses the companion's own device, and a second
  session.

### The inventory rule

An administrative attach gets its device a one-device CompanionDeviceManager
association of its own, as a companion does (ADR 0005). Associations are
therefore no longer all companions, and ADR 0005 is amended: **the
companion-used associations are the app's inventory**. `CompanionRadios`
records each association that has attached as the companion, written where
the companion writes its registry binding. Choose a radio offers those (read
against CDM's inventory, keyed as the inventory keys on API 31–32) plus radios
in their pairing window, minus `AdministeredNow`. A device set up from this
phone joins the set when it is chosen as the companion and attaches; nothing
moves between sets. The set lives in the app's preferences and Start over
clears it.

### Association, bonding and the pending set

1. `AdministrativeConnector.associate` asks CDM for the device's association
   unless it has one. Declining changes nothing.
2. An association made here is recorded as **pending** in the app's
   preferences, and committed when `attached()` resolves (the bond exists by
   then). The next start, headless starts included, undoes any entry still
   pending, so process death mid-pairing leaks no association.
3. `attach` runs in the caller's scope: connect directly, bond if the device
   is not bonded (the system's Just Works or passkey dialog), then await
   `attached()`.
4. An attach that fails or is called off releases what the attempt made: the
   association, and on API 36 its bond. When the device refused this phone's
   keys (`AttachmentRefused`), a pre-existing association goes too; what this
   phone kept for it is dead.
5. A device row's long press offers **Remove** for an association that is not
   the companion: it disassociates, and on API 36 removes the bond. On API
   31–35 the bond stays, as for a forgotten companion.

### Budget and retry

- **A 90 s attach budget** from the handoff to the session, canceled when the
  driver answers `attached()` or publishes ATTACHED. It covers the pairing
  dialog and a typed passkey (iOS's is 60 s). Past it, the attach faults
  `ConnectionIncomplete`.
- **One direct retry** after a loss before the session is ready (Android's
  first connect often ends with status 133), whether the device is bonded or
  not. Never when nothing answered at the address (147): a bonded device is
  off or out of range, and an unbonded one needs its pairing window. This is
  a connect attempt, not a recovery.
- **No reconnect once ready.** Every loss after ready is terminal, and the user
  retries. That is the whole recovery model.

### How a session ends

A session ends once, as one of two kinds:

- **`Ended(reason)`:** the device did what was asked and went on to do it.
  The reasons are a confirmed DFU entry, a confirmed restart, a factory reset,
  an applied change that turned its Bluetooth off, and cleared pairings. The
  expected end is set before the command is sent and withdrawn if the command
  throws, so a loss that outruns the confirmation still counts as `Ended`. The
  driver's own DFU entry and factory reset count too. Device setup shows no
  dialog for it: after DFU entry it shows "DFU entry confirmed" first; every
  reason returns to the goal chooser.
- **`Failed(problem)`:** anything else: a lost link, a fault, the phone's
  Bluetooth going off, Nearby devices withdrawn. Device setup says why, with
  `AdminFailure`'s words, then returns to the goal chooser. `AdminFailure`
  maps the core's problems and Android's own codes: a missing pairing (GATT 5
  or 15, 147, a refused attachment) is a setup step, not a protocol mismatch.

**After a factory reset or cleared pairings**, the device's association and
(on API 36) its bond are released: the device no longer knows this phone.

The core's administrative mode, accepted in A5c, decides what is a fault:

- **Zero fault budget:** any fault is terminal; nothing is retried in place.
- **The 8 s control deadline:** a control exchange silent for 8 s fails the
  link. The link a longer wait would keep is unusable: the session still
  expects the abandoned answer and refuses every later request.
- **A ULCP frame lost in reassembly** ends the session.

What does **not** end it, by the same rules: a refused property, a property
reported `Unreadable`, `NotAllApplied`, a refused DFU entry, a push batch
with `dropped > 0`, and a failed `refresh_positioning`. Each is shown where it
happened, and the session carries on.

### Teardown

The flow's holder is scoped to the setup flow's entry, so it survives
rotation and is cleared exactly once when the flow leaves. Teardown runs in
an application-scope coroutine (`onCleared` cannot suspend): every management
lease and setup handle is released, then closed; the update listener stops;
the link closes; then `driver.stop()`, since the administrative driver is
native-owned. A process-wide count of open administrative drivers is what the
tests hold teardown to.

While Set up writes, Back and Up are held. The device the flow holds is
published on the runtime, not saved: after process death the flow reopens at
the goal chooser with nothing connected, and any restored page that names the
held device closes itself. Manage device over the held device is pushed on
the app's stack above the flow and closes with it.

### The staged source

With staging on (debug builds), device setup lists the staging air's
administered devices instead of the Bluetooth scan. A staged session adopts
the staged device's driver exactly as a Bluetooth one does, so snapshots,
management and setup run the same code. The air never calls a link back, so
the end is read from the driver's state. One staged device can forward and
one cannot, which is how the refusal path is shown.

## Verification

On the arm64 AVDs `umsh-api31` and `umsh-api36`:

- **Staged air, both levels:** each setup goal; the non-forwarding device
  refused as a repeater; regions filled only under an existing location grant,
  with Undo; Set up → result → Save to Peers → Review all settings (Manage
  device over the same session) → Set up another device; Change a device's
  settings; Back held while Set up applies; "Check the device" from a faked
  outcome; Back, rotation during Connecting (one attempt) and process death,
  each leaving the open-driver count where it was.
- **Two Bumble peripherals on netsim (api36, gated):** with the Bumble
  companion attached, a second peripheral associated, bonded and attached
  lazily and fully while the companion stayed attached, a companion property
  read and a direct message round-tripped; a goal refusal came back from
  `set_up_device`; Choose a radio did not list the device under a session, and
  did after it closed; a dropped device ended the session `Failed` with no
  reconnect; a factory reset after `abandonBinding` ended it
  `Ended(FactoryReset)` and released the association; a forgotten bond then a
  retry ended `AttachmentRefused` and released it; the phone's Bluetooth off
  mid-attach faulted. Through the app: Change a device's settings reached
  Manage device over the device's own session, and Back stopped its driver.
- The JVM tests over fakes: the retry rules, the budget, each end and reason,
  the pending set, the inventory rule, and the connector's releases.

Not verified: a full Bluetooth setup (the peripherals' spare soft device
cannot forward and has no full configuration), DFU entry, two LE links and a
scan on a real controller, RPA addresses after bonding, and the 8 s deadline
with a busy companion. These are below.

## Consequences

- Associations made for setup accumulate until Remove. On API 31–35 their
  bonds stay even after it.
- A dropped administrative session is not resumed; the user starts again.
- Change a device's settings attaches lazily and so does not read the
  device's key: Save to Peers is not offered after it until the core's lazy
  attach reads it (G-356).

## Unverified

The Pixel checklist items for administrative sessions, device setup and
remote management, from the Phase 4 plan and its build reports, deduplicated:
an item that absorbed others lists them in brackets. The map, picker, region
and Settings items are in [ADR 0008](0008-map.md) "Unverified". None has been
run on hardware.

| # | Guess | How to check | If wrong |
|---|---|---|---|
| G-271 [G-358] | An administrative session runs beside the T1000-E companion: a Heltec V3 or Wio L1 attaches while DMs keep flowing over the companion, and Choose a radio never offers the device under setup. Most firmware stops advertising while its companion link is up, so the disabled companion row rarely appears | Set up a device while chatting; open Choose a radio mid-setup | Connection priority, retry; `AdministeredNow` |
| G-272 [G-296] | CDM's one-device association works for a device advertising an RPA; after bonding, Android reports it under the address the session holds, so `AdministeredNow` and the companion-used set match the inventory; it lists again out of its pairing window once bonded | Set up an RPA device; Choose a radio with the session open and closed; Change its settings a day later | Key both by association ID; ADR 0005 fallback |
| G-273 | A first connect that ends with status 133 succeeds on the one retry, bonded or not; a passkey device fits in 90 s | Set up a passkey radio | Budget |
| G-274 [G-360] | A full repeater setup over Bluetooth writes, reads back (a real mismatch shows "Check the device"), sets the clock and administrators, and fills regions from the phone, in seconds, with Back and Up held meanwhile | Set up a repeater | — (core) |
| G-275 | A tracker setup turns GNSS and location sharing on | Set up a tracker | — (core) |
| G-276 [G-320, G-321, G-322] | Over the mesh, a repeater this phone administers answers Refresh, applies with the strand warning, enters DFU (the dialog closes, "DFU entry confirmed", Refresh gone) and restarts and returns; one it does not administer reads "No answer…"; a powered-off one is Unreachable within the MAC's retry budget and Cancel clears the strip at once | Manage two repeaters; power one off | — (core) |
| G-277 [G-319] | Manage device over the BLE companion reads on open, lists Power, Statistics and GNSS, and shows Maintenance with DFU, Restart and Factory reset behaving as Radio Detail's | Open from Radio Detail | — |
| G-278 [G-338, G-340, G-341] | Wi-Fi scan, join, edit and forget work over the mesh on a Heltec V3 or T-Beam with a station: Join stores, turns on and selects, the link is up within seconds, a scan finishes inside the management timeout and matches the board's own, and Forget and Edit keep the other entries | Join a network | — (core) |
| G-279 [G-293, G-327, G-328] | Signed number fields show a minus on Gboard and Samsung Keyboard (Latitude, Longitude, Altitude, Transmit power, Minimum RSSI) and take the locale's decimal separator, in a comma-decimal locale too | Type −123,0868 in de-DE | P4-D30 fallback: a text keyboard with a digit filter |
| G-283 | Connecting and backing out of several devices within 30 s never leaves the scan silently throttled | Rapid back-outs | Restart rule |
| G-284 [G-362] | Remove disassociates a device and on API 36 also unbonds it, and the row leaves the list until its pairing window opens again; bonds made by setup accumulate on API 31–35 | Remove a device on each | — |
| G-290 | DFU entry on the BLE companion from Manage device and over an administrative session ends cleanly: the companion's reconnect policy does not fight a bootloader, and the session ends `Ended(Dfu)` | Enter DFU on the T1000-E and on a set-up device | — |
| G-292 | A one-time location grant expiring while the picker or region suggestion is open, and Nearby devices revoked mid-setup, end on the page or the goal chooser with nothing sent | "Only this time", background past expiry; revoke Nearby in Settings | — |
| G-294 | The administrative 8 s control deadline holds on a phone with two LE links while scanning (connection intervals stretch) | Set up a device while the companion is busy | Connection priority for both links |
| G-295 | After a factory reset over an administrative session, the same device sets up again from scratch (association and bond released) | Factory reset, then set up | Binding release |
| G-297 | A device that forgot this phone's keys is refused within the one pre-ready retry, and its association (and on API 36 its bond) is released | Forget the phone on a radio, then Change a device's settings | Treat a key-missing first loss as terminal |
| G-323 | Reset counters on a real repeater zeroes the tallies but not duty cycle or uptime | Statistics, Reset counters | — |
| G-324 | Find this device makes a real device beep or blink; Stop locating ends it | The card's button | — |
| G-325 | Temperatures read in °F with °C beside them in an en-US locale, on a board with sensors | Sensors | — |
| G-326 | The companion's Manage page closes when another radio is chosen through the radio control | Choose a radio with Manage open | — |
| G-330 | Use this phone's position with precise location writes an altitude where the fix states vertical accuracy, and none otherwise | Identity over the companion | — |
| G-331 | The time zone list on a Pixel groups cities as on the AVD, and "Denver" finds only Mountain Time | Time › Time zone, search | — |
| G-332 | A radio change applied to a real repeater over the mesh shows the warning, then the repeater drops off the mesh until changed back over its own link | Change a repeater's SF | — |
| G-333 | A real device holding an off-list bandwidth shows it, checked first, and keeps it across Refresh | Set an odd bandwidth with umshctl; open Radio | — |
| G-334 | Set from this phone on a device with no clock replaces "Not set", and Drift stays hidden under 2 s | Time on a device with no clock | — |
| G-335 | TalkBack reads the number boxes' units as symbols ("degree sign", "m") | TalkBack on Identity | Spoken unit strings |
| G-337 | In Hebrew, Arabic or Persian, a negative latitude or longitude shows its minus on the left, edits digit by digit, and Apply writes it | Set the language; Identity west of Greenwich | — |
| G-339 | A WPA3-only access point with a device that lacks SAE gives SecurityUnsupported; the picker steps down and Join succeeds | Join such a network | — |
| G-342 | Clear pairings over the mesh on a real nRF52 board clears its bonds, and a refresh reads 0 paired phones | Clear pairings | — |
| G-343 [G-361] | Turning a device's Bluetooth off over its own Bluetooth asks "End this session" and ends the session cleanly, with no reconnect loop; the phone's Bluetooth off mid-session ends it `Failed` with "Connection lost" and the Bluetooth sentence, then the goal chooser | Both, in device setup | — |
| G-344 | Copy device identity on a bridge-client board copies the address `umsh-bridge` needs to authorize | Copy, then authorize on the bridge | — |
| G-345 | Peer nodes added and removed over the mesh persist across a repeater's reboot | Add, reboot, Refresh | — |
| G-346 | A static IPv4 apply over the mesh leaves a Wi-Fi board reachable over the mesh | Apply static addressing | — |
| G-347 | Update based on location over the mesh finds Identity's advertised cell in the cache after Identity was opened; a board that never advertises a position offers only Enter coordinates (and This phone over its own link) | Repeater › Update based on location | — |
| G-348 | A real repeater accepts a full suggested list (7 regions) within its region limit; a refusal shows under Flood regions | Add 7, Apply | — |
| G-349 | A board with `CAP_REPEATER` and no `CAP_STATS` hides the Now row and nothing else | Open Repeater | — |
| G-350 | In Adaptive mode, `PROP_MAC_REPEATER_STATE` reads Standby, Engaged or Withheld, never 0 or 1 | Repeater on an adaptive board | — |
| G-351 | The MeshCore page on a `meshcore_forwarder` board reads and writes the policy and regions, and the toggle lock matches the board's identity rule | Open MeshCore | — |
| G-353 | Over the mesh, Enter DFU, Restart and Factory reset dim while a Refresh or another command waits, and come back when it ends or is canceled | Refresh a powered-off repeater, then try Restart | The second command would queue behind the first |
| G-356 | Change a device's settings over Bluetooth does not offer Save to Peers: the lazy attach does not read the device's key | Change a device's settings, then look for Save to Peers | Read the key in the core's lazy attach |
| G-357 | Tapping a new device in the setup list raises Android's companion-device confirmation and then a pairing prompt; a bonded, associated device skips both | Set up a new and a known device | — |
| G-364 | A restart and Clear pairings from Manage device over a setup session each end it as asked (`Ended(Restarted)`, `Ended(PairingsCleared)`) and return to the goal chooser with no dialog; after Clear pairings, CDM no longer holds the association and on API 36 there is no bond | Restart, then set up again and Clear pairings; check `cdm` and the bond list in `dumpsys` | Expected end; binding release |
