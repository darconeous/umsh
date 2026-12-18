# Communicators

Communicators are self-contained UMSH clients. A phone is never part of the
critical path for setup, reading, composing, sending, status, settings, or
recovery. Their default screen should answer:

- What conversation or activity needs attention?
- Is the radio/device connected and able to send?
- What is the battery state?
- What will the primary control do now?

## Proposed information architecture

1. **Home / Inbox**—conversations, unread state, delivery summary
2. **Conversation**—message history and compose entry
3. **Nodes / Contacts**—reachable identities and details
4. **Groups**—membership and group activity
5. **Device status**—radio, location, battery, storage, companion state
6. **Settings**—notifications, display, input, radio policy
7. **Maintenance**—pairing, diagnostics, firmware update, destructive resets

Maintenance actions should not compete visually with messaging.

## Composition

- Preserve drafts when leaving a conversation accidentally.
- Make recipient/group and Send state visible while composing.
- Distinguish queued, transmitted, acknowledged, delivered (if the protocol
  can prove it), and failed. Never invent a stronger delivery claim.
- Provide an explicit cancel path for queued work when technically possible.

The first transmission on `EMERGENCY` after each boot opens a warning
instead, whether it is a message, a reaction, a resend, a deletion, or a
request for a missing message: the group is for genuine emergencies only,
and its traffic is unencrypted and names the sender. The warning is drawn in
the group's red, unlike any other confirmation, and starts on **Cancel**.
Before a message, Cancel leaves the conversation with the draft kept; before
anything else, it drops the action. **Certify and Send** (or **Certify**) goes
ahead, and the group asks no more until the next boot. Nothing about it is
saved.

## Editing and deleting

A message of mine can be edited or deleted from its menu, as the
[editing and deleting mockups](../hardware/mockups/communicator-edit-delete.svg)
draw it. The rules match the phones.

- **Edit** is offered for four hours after the message was written. The
  conversation turns to the message, which wears a dotted outline, and the
  header reads **Editing**. Its words go into the composer, drawn as my
  bubble, so an edit never looks like a reply. Any draft is set aside until
  the edit ends. Enter sends the edit; leaving with changes asks to **Send
  edit**, **Discard edit**, or **Keep editing**. An edited message's caption
  reads **Edited** ahead of its delivery state.
- **Delete** is offered as long as the message stands, and takes it back for
  everyone after **Delete for everyone**. It leaves **You deleted a message**
  in its place. Enter on an emptied edit asks the same.
- **View original**, on any edited message, shows the words as first
  received.

## Missing parts

A long message arrives in parts, and some may never come. Its bubble is torn
where a part is missing, with **Part missing** at the tear, or three moving
dots while the part is still to come. A status message, with no bubble to
tear, has a jagged line there.

The message's menu offers **Ask for missing parts** after Reply while its
sender can be asked: their full address is known, the message is recent
enough for them to keep it, and some of what is missing may still be had
from them. The label is then in the accent color, with an arrow, at each
tear whose part can still be asked for; at one whose part the sender said is
gone, it stays gray. One press asks for every missing part, from the menu in
the [missing parts mockups](../hardware/mockups/communicator-repair.svg).
The dots show while the answers come; if none does, the label is back. On
EMERGENCY, asking waits on its warning.

## Adding peers

Every communicator adds peers without anyone typing an address. A board
without a feature, such as NFC, leaves out the parts that use it and nothing
else changes. The screens are in the
[Add peer mockups](../hardware/mockups/communicator-add-peer.svg).

**Add peer** heads the Peers list. It opens on a radar: this device in the
middle, in its color for this visit, and around it the devices that also
have Add peer open. Beside the radar, a caption says what to do, and below
it are the other ways, **My code** and **Enter address**.

- A device shows on the radar only while Add peer is open. Discover nearby
  is another matter: a device answers it with its identity unless an
  attached phone turned that off.
- **On the radar, nothing identifying is sent before both people agree.** A
  device on the radar shows only its model and a color, never a name, address, hint or
  avatar. The color comes from a session key made fresh each time Add peer
  opens, so it identifies nothing afterward. The header shows this device's
  own color beside **You**, so two people holding the same model can tell
  which is whose.
- Each device keeps its place around the radar for as long as it is listed;
  nearness only nudges how far out it sits. Turning walks the devices
  clockwise from the top, then the other ways, and wraps. The first device
  to appear takes focus unless the holder has turned; with nobody nearby,
  focus rests on My code.
- Past six devices, rows take the radar's place, and the radar comes back
  below four. Focus stays where it was.

**Asking.** The person is the identification: each holder picks the other's
color.

- Pressing a device asks it to exchange, and a turning arc around it shows
  the wait. Pressing it again withdraws the ask. Picking another device
  asks that one instead, so this device has one ask out at most.
- Any number of devices can ask at once. Each hops in place, one at a
  time, and in rows each glows. The caption shows the color of the one
  asking, or says to pick a hopping (in rows, glowing) color when several
  are; it outranks the wait for this device's own ask. A new asker chimes or buzzes, and
  focus jumps to it unless it is already on an asker; a press just after
  the jump is ignored.
- Pressing an asker accepts it, and the exchange begins: the other askers
  are told this device is busy, and the radar waits for the asker to go
  on to the code. Two devices that ask each other agree without another
  press.
- A device whose ask was withdrawn or ended is not asked again for a few
  seconds.
- Backspace declines the asker focused, else withdraws this device's ask,
  else backs out of an exchange just accepted, and stays. It leaves Add
  peer only when none of these is under way, so a double press never
  leaves by surprise. On the T-Deck, touching a device picks it, and the
  header's back arrow acts as Backspace.

**Comparing.** Once both agree and there is a code, both screens show it,
with both colors in the header. The codes match only if nobody is in the
middle, and both people must press **Same**.

- Each device sends its address and name when its holder presses Same.
  Once both have, each shows the other's page, unsaved: it opens on
  Message, and Save peer is one turn down. Nothing is saved until Save
  peer is pressed.
- **Different** on either side ends it for both, and a device whose holder
  presses Different drops whatever it received. Nothing is saved. Backing
  out of the code ends it the same way and returns to the radar.

![Exchanged](../hardware/mockups/tlora-pager-native/39-exchanged.png)

**Endings.** When this device's ask ends without an exchange, because it
was declined, the other device was busy or left, or nobody answered, a
notice over the radar names the device by its color and says why for
about three seconds. The radar goes on in the same color; a device that
was busy or left is no longer listed. When an exchange ends without
contacts, because it timed out, the codes differed or the other device
left, the notice says so and nothing is saved; then the radar is back,
and this device's new color grows in over the old one. A key or a touch
dismisses a notice early and does nothing else, except Backspace and the
T-Deck's back arrow: they first decline, withdraw or back out as above.
When Add peer cannot start at all, the caption says so and nothing
retries until it is opened again.

**Tap.** On boards with NFC, holding two devices back to back while both
have Add peer open exchanges contacts with no code: the touch is the
agreement. Both land on the same unsaved peer's page. A tag carrying a
group invitation opens Join group, naming the card in its warning. A
phone tapping the device reads its link only while My code is open; the
radar never serves it.

![Group card](../hardware/mockups/tlora-pager-native/30-group-card.png)

**Introductions.** A message whose whole body is a `umsh:n:` link is a
contact card, as an invitation is for a group. Pressing it opens that
peer's page, saved or not. A peer's page has **Share contact**, which sends
that contact to a chosen chat.

**Unsaved peers.** A peer who is not saved has the same page as one who
is, with **Save peer** under Message, and neither Automatic PFS nor Forget.
A Group Chat sender opens on what the group says of them instead; once
their address is known, **Open peer** there goes to their page.

**Names.** A peer goes by the name its latest identity gives, which
replaces whatever it was called before, the name it was saved by included.
**Alias** on a peer's page is what it is called here, edited where it
stands: it goes before the peer's own name everywhere, its chat and its
Group Chat messages included, and nothing the peer advertises replaces it.
Setting one on a peer not saved saves them.
While an alias hides a different name, **Advertised name** shows that one.
Emptied, the alias goes, and the peer's own name is back.

**Clear messages**, on a peer's page, saved or not, while their chat holds
any, empties that chat on this device, once confirmed. The chat and its draft
stay.

| | |
|---|---|
| ![Contact in a chat](../hardware/mockups/tlora-pager-native/43-contact-in-a-chat.png) | ![Contact opened](../hardware/mockups/tlora-pager-native/44-contact-opened.png) |

**Enter address** takes a 44-character address or a `umsh:n:` invitation,
for when nobody is nearby.

**Heard.** Below the saved peers, under a **Heard** label, are the nodes
heard in the past day that are not saved, most recently heard first, in the
same rows. A press opens the peer's page; holding the wheel, or a finger,
opens a menu with **Message**, **Save peer**, and **Show on map** for a node
that placed itself. Saving moves the node up among the saved peers.

**Discover nearby** heads the section. It asks All nodes, or one kind:
Repeaters, Chat devices, Trackers or Sensors. One Identity Request goes
out that no repeater carries, and the nodes in range answer over the next
half minute, each landing at the top of the section with its time in the
accent. The device then waits 40 seconds before it asks again; the row
dims and counts down meanwhile. With nothing heard, the section holds
Discover nearby and **Nothing heard yet**. The screens are in the
[Discover mockups](../hardware/mockups/communicator-discover.svg).

## Route and ping

A saved peer's **Route** row opens the route their next message takes, as the
[route and ping mockups](../hardware/mockups/communicator-route-ping.svg) draw
it: this device, each repeater, then the peer. A press on a repeater opens it,
or asks who it is when only its hint is known. A route doesn't say how each
hop was heard; only a direct one shows a reading. **Reset route** forgets it,
and the next message floods.

**Ping** opens a screen of its own and sends one. The answer shows the round
trip and the path it took, with how each hop was heard. **Ping again** keeps
the earlier results below.

### Two-way ping

The Ping screen shows the way out as well as the way back, as the phones do
and the
[two-way ping mockups](../hardware/mockups/communicator-two-way-ping.svg)
draw it. The way out runs down the left rail and the way back up the right. A
repeater both ways crossed is one row tied to both rails; any other sits
beside its own rail. Each hop is a numbered triangle pointing the way it was
sent, just before the stop that heard it, with that reading beside it. The
wheel walks the repeaters, and focus rings the name, since the rails run
through every row. An unmatched hint asks who it is by way of the repeaters
before it; one only a way out that lost its start names has no such way, so
it takes no focus, as on the phones. A node that answers with a plain ack
leaves the way out a dotted rail with a question mark.

### Manual route

**Edit route** turns the Route screen into an editor in place, as the
[manual route mockups](../hardware/mockups/communicator-manual-route.svg)
draw it. A press on a hop offers Move or Remove; a moved hop follows the wheel
until it is pressed down. **Then flood** sets how far a message floods past the
last repeater, and **Hold for** how long the route is held. **Ping along
route** tries the route as drawn without keeping it. **Save** holds it;
leaving with changes asks to Save, Discard changes, or Keep editing.

A held route is kept ahead of any the mesh learns, until its time runs out,
**Clear manual route**, or a restart. The Route screen shows how long it has
left, and the conversation's header reads **Manual**. A message the held
route missed and the flood carried reads **Delivered · flooded**; after two in
a row, the conversation offers the route the floods taught in its place:
**Use learned route** or **Keep manual route**.

**Add hop** lists the repeaters the previous hop hears, asked along the route
so far, then known repeaters. Typing filters the list; a few Base58
characters, or four hex digits, also offer the hints they could be. Choosing a
repeater adds it and lists what it hears in turn, until **Finish here** at the
peer.

### Neighbors

The **Neighbors** row of a node that forwards lists the repeaters it hears,
with how each was heard and when. A repeater unheard for hours fades, and one
reached over a bridge reads **Bridged**. A press opens a known repeater, or
asks who holds a bare hint. **Refresh** asks again, and **Load more** fetches
the rest of a long list.

## Map

The [map mockups](../hardware/mockups/communicator-map.svg) draw this
section.

**Map** is a fourth section on the rail, between Peers and Device. It draws
every node with a position: one that placed itself, or one a repeater's listing
placed. North is up, over ordinary light map tiles from the SD card, with a
scale bar.
Tiles follow MeshCore's layout, `/tiles/{zoom}/{x}/{y}.png`. Framing uses whole
tile zoom levels, so tiles the card holds draw pixel for pixel, and the map is
never shown wider than the card's shallowest level. Where the card lacks a tile,
the nearest tile up to two levels above it is enlarged. Beyond that, or with no
card, a faint grid stands in and nothing else changes. Markers wear their avatar's shape and color, and markers that
would touch merge into a count. A node that shared only a rough area draws
hollow and is left out of the overview's framing.

- Entering shows the overview: the device and every node heard in the past
  day, framed together. With neither, it shows where a node was last heard.
- Turning steps through the nodes nearest first, or by name without a fix.
  Each is framed with the device and shown in a card along the bottom, with
  how it is reached, when it was heard, and its distance and bearing.
- A press on a node opens it as Peers would; holding the wheel opens its menu.
  A press on the overview picks how recent a position must be, and whether to
  show only saved peers.
- **Move** is a stop between the overview and the nearest node. Pressing it
  enters movement mode, with a crosshair at the center: WASD pans, held keys
  keep panning, and the wheel zooms. When a marker is near the crosshair, the
  card is that node and a press focuses it; otherwise the card gives the
  crosshair's coordinates. Backspace leaves movement mode.
- Typing filters by name, outside movement mode.
- A peer with a position gets a **Location** row that opens the map on it.
- On the T-Deck, buttons for back, zoom in, zoom out and Move line the map's
  edges. The trackball steps on either axis, and pans in movement mode. A drag
  pans and enters movement mode, and two fingers pinch to zoom about the point
  between them. Tapping a marker focuses it, and tapping a cluster zooms in one
  level.

## Keyboard and auxiliary controls

Use hardware navigation controls for focus and scrolling; use the keyboard for
text. Rotary encoders, trackballs, or touch can accelerate navigation but must
not be the only path when the keyboard contains usable navigation keys.

A press acts when the wheel comes back up. Holding it down instead opens
what is focused's menu where it has one: a direct chat's offers Show peer
and Delete, which asks to confirm.

Haptic or key-click feedback should be short, optional, and rate-limited. A
speaker is for notifications and media-quality tones, not confirmation for
every keystroke by default.

Modifiers, typing aids, the character picker, and the keyboard light are in
[Communicator Keyboard](communicator-keyboard.md).

## Sounds

A communicator with a speaker sounds what happens to messages. Each event has
a shape of its own, so they can be told apart from a pocket:

| Event | Shape |
|---|---|
| A direct message arrives | Four notes running up |
| A Group Chat message arrives | Two notes falling |
| A message arrives in the conversation being read | One quiet pip |
| A message is sent | One quiet pip |
| A message is delivered | One soft, low thump |
| A message goes unconfirmed | Two low buzzes |

A muted chat's arrivals make no sound; what becomes of my own messages in it
still does. Of several events at once, only the one that matters most sounds:
a direct message, then an unconfirmed message, then a Group Chat message.

**Device → Sounds** turns them all off, and sets their volume; changing the
volume plays a direct message's sound at each level. While they are off, the
status strip shows a bell with a slash through it. Turning sounds off leaves the haptic
motor, the screen, and the locate alert as they were; a locate alert sounds
either way.

## Locking

A communicator locks when its screen times out and a second passes without
input, or at once on a short press of the lock button, which shows the lock
screen. A board without a lock button, the T-Deck, locks on Backspace from
the rail, where there is nowhere further back to go. A dark screen is always
a locked one. On the lock screen, the lock button darkens it; while dark, it
wakes to the lock screen. Holding it still shuts down.

- **The lock screen** shows the device name, the time and date when the clock
  is known, the unread count, and one card per chat heard from since locking.
- **Unlocking** is five wheel steps down, which fill a bar, then a press within
  2 s. Turning up empties the bar; keys do nothing. Unlocking returns to
  where the user was, or, on a device not yet set up, opens first run
  (`PROP_SETUP_COMPLETE`). A device always starts on the lock screen.
- **While locked**, the screen stays lit 15 s, then fades and goes dark. Every
  message that would alert lights it again, with its tick, and restarts the
  15 s.

## Limits

**Device › Limits** puts settings, and under Supervised the peers, behind a
PIN, for a radio handed to a child, lent out at an event, or issued to a
troop. The row comes after Battery, its value the level, as the [Limits
mockups](../hardware/mockups/communicator-limits.svg) draw it. The device
session enforces them (`PROP_LIMITS`, in ULCP's Device Domain), so a screen
that forgets a padlock still cannot write.

- **Off** limits nothing. **Settings** covers every setting except how the
  device looks, sounds and types: Display, Keyboard, Sounds, Trackball and
  12/24-hour stay free, and so do a group's Notifications, saving and
  forgetting peers, Shut down and Restart. Factory reset, joining and
  leaving groups, and Limits itself are covered. **Supervised** covers that
  and the peers too.
- **A covered row** keeps its value and wears a padlock before its chevron.
  Pressing it opens **Enter PIN**, named for where it leads, and then goes
  there. The PIN is 4 to 8 digits, drawn as dots, never shown.
- **Entering the PIN** lifts every limit, hidden rows included, until the
  device next locks; a green open padlock leads the status strip meanwhile.
  Every way of locking puts the limits back and closes covered pages.
- **A wrong PIN** empties the dots. Five go free; after that each one doubles
  a wait from 30 s up to an hour, shown as **Try again in m:ss**. The count
  survives a restart, and the wait for it starts over.
- **Choosing a level** with no PIN set asks for a new one first, typed twice.
  **Change PIN** asks the same way. A level an administrator set with no PIN
  can be lifted only by an administrator, and the PIN screen says so.
- **Administrators** lists the nodes that may manage the device over the
  mesh (`PROP_DEV_ADMINS`) by saved-peer name; **Add administrator** picks
  from saved peers. Limits never apply to them: a forgotten PIN is replaced
  remotely, from a phone's remote management or another administrator.

**Supervised** trusts saved peers and joined groups, the Public group and
`EMERGENCY` included:

- **Direct messages** from unsaved senders are refused, whatever **Refuse
  strangers** says. Turning Supervised off restores that setting's own effect.
  Chats with unsaved peers from before are hidden, not erased, and left out
  of unread counts and the lock screen.
- **Hidden:** the Heard section, Discover nearby, Enter address, Requests,
  and Message, Save peer and Request identity on an unsaved node's page,
  map pins included.
- **Padlocked:** contacts in chats and Forget peer. Group invitations, and
  adding or leaving a group, are padlocked from Settings up, since joining
  writes group keys.
- **Adding a peer in person** still works: a completed exchange admits that
  one key, once, and Save peer saves it. My code and Share contact stay
  free.

## Clock

**No time or date is shown anywhere until the clock is known.** Ages measured
since power-on are not read off the clock and may still show.

- **Time zones** are POSIX TZ rules the device keeps, so daylight saving needs
  no host. The list names zones ("Pacific Time"), not cities, west to east,
  with today's offset.
- **First run** asks for the zone after the radio profile, even with a GNSS
  fix: GNSS gives the time, not the zone.
- **Device › Clock** holds whether GNSS sets the time, the date and time set by
  hand, the zone, 12- or 24-hour time, and where the time last came from.
- **Every time shown** is in the offset its zone kept at that instant, so a
  message from before a daylight-saving change keeps its own hour.

## Wi-Fi

**Device › Wi-Fi**, on a board with a station, joins networks on the device
itself, as the [Wi-Fi mockups](../hardware/mockups/communicator-wifi.svg)
draw it. Saved networks join by themselves, as on a phone. A phone can do
the same over ULCP and is never needed. The Device row's value is the network
the device is on.

- **The switch** powers the station (`PROP_WIFI_ENABLED`). Off, the screen is
  only the switch and IP multicast; turning it off forgets nothing.
- **The network in use** is its own row under the switch, with the strip's fan
  and what the link is doing: Joining, Getting address, Connected, or why it
  is not on yet (Wrong password, Not in range, Refused). With no network,
  the row says **Searching** while the device looks for a saved one, or
  **Disconnected** after Disconnect. Once the device has an address, an
  **IP address** readout follows it.
- **Saved** lists the other saved networks, heard or not. **Nearby** lists what
  the last scan heard and is not saved, one row per name, strongest first,
  with a padlock on those that take a password. Opening the screen scans once;
  **Scan again** ends the list.
- **Joining** a nearby network asks for its password, typed in the clear, and
  saves it to join automatically. An open network joins on the press. **Other
  network** joins one that hides its name: name, security, and password.
- **A network's sheet** opens from its row. The one in use offers
  **Disconnect**, **Join automatically**, and **Change password**, then its
  signal, IPv4 address, channel, and security, and last **Forget**,
  confirmed. A saved one offers **Join** first. When the password is what
  failed, Change password comes first. No password is ever shown again.
- **Disconnect** leaves and joins nothing by itself until a network is
  joined from its sheet, Wi-Fi is turned off and on, or the device restarts.
- **IP multicast**, last, carries UMSH over IP multicast on whatever network
  is in use (`PROP_LAN_BEARER_ENABLED`). It shows only on a device that
  forwards over it.
- **The strip's fan** shows while the device is on, joining, or failing to
  join a network: full when joined, smaller while joining, crossed while it
  is failing. Searching and Disconnected show none. It says nothing about the
  Internet or a bridge.

## Identity and groups

**Device › Identity** is this device's own sheet, laid out as a saved peer's:
its avatar, name, and whole address, then **Name**, edited where it stands,
and **View QR code**, which opens its code alone. The code carries its
address and its signed contact (`PROP_IDENT_CONTACT`), which leaves out where
a mobile node is.

A joined group has a sheet of its own, from its row in **Device ›
Groups** or from **Show group** in its chat's menu (holding the wheel on its
row, as for a direct chat's **Show peer**):

- **Message** opens its conversation.
- **View QR code** shows its invitation, or its name for a public group.
- **Name** is what it is called here, edited where it stands. Emptied, it goes
  by its own name again.
- **Notifications** decides whether its messages interrupt with a banner.
- **Test Messages**, on `EMERGENCY` alone, decides whether its test messages
  (those starting `TEST:`) alert at all. Off, they wake nothing, sound
  nothing, and count as read.
- **Clear messages**, confirmed, empties its chat on this device.
- **Leave**, last and confirmed, lets go of its key and its chat. Rejoining a
  private group takes a new invitation.

## About

**Device › About** says what the device is and runs, a readout per row.

| | |
|---|---|
| ![About](../hardware/mockups/tlora-pager-native/72-about.png) | ![Credits](../hardware/mockups/tlora-pager-native/73-credits.png) |

- **Name** and **Model**, as the device and its board give them.
- **Firmware** is the release tag (`fw-YYYY.MM.NN`), or the commit for a
  development build. No build date: builds are reproducible.
- **Storage** is the chats' room used of all they may keep.
- **Credits** lists the firmware's parts with their licenses: UMSH, Twemoji
  (with its copyright, its license, and that the art is rasterized,
  color-reduced, and compressed), the M PLUS fonts, and Unicode's emoji data
  and character names. Then come the Rust crates the image links, grouped by
  license. `make crate-notices` writes that list from `cargo tree`, and CI
  checks it is current.
- Entries longer than the screen take turns to pass, as a long message does.

## Optional phone integration

A communicator may optionally pair with a phone for synchronization, backup,
maps, bulk configuration, or accessibility. That connection is an enhancement,
not the communicator's primary UI and not a prerequisite for UMSH messaging.

If phone integration exists, pairing and bond management are visible
Maintenance actions. A communicator with a screen must not require users to
memorize click counts to clear trust or enter pairing. Loss of the phone or its
bond must not impair standalone communicator operation.
