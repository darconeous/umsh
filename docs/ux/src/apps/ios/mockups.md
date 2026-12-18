# iOS Screen Mockups

These wireframes describe hierarchy, content, actions, and state. They are not
pixel specifications. Standard iOS controls, spacing, typography, safe areas,
keyboard behavior, and accessibility sizes should be used in visual prototypes
and implementation.

## Review legend

- Text in `[brackets]` is a tappable control.
- The tab strip drawn as `[Chats] [Network] [Settings]` predates the
  Peers/Groups split and is too narrow to redraw here. The shipping tab bar
  is **Chats · Peers · Groups · Settings**; see
  [product structure](product-structure.md).
- `(...)` is a status or secondary label.
- `⋯` opens a menu; it is never the only route to a primary action.
- Protocol evidence is written out in detail views even when the transcript
  uses a compact symbol.

Every screen puts the normal companion-radio control in the center group of the
top iOS toolbar. `[⌁ ◫]` represents compact connected-link and battery symbols;
its full VoiceOver label names the radio and exact battery value, and its native
44-by-44-point hit region opens Companion Radio. Page titles use the navigation or
large-title region instead of sharing a full-width radio row. When attention is
required, the symbols change and a concise banner appears below the toolbar but
above the page title/content. Full-screen system sheets may cover the underlying
toolbar when radio state is irrelevant to the decision. Onboarding screens
before the Radio step are the one exception (see mockup M): no radio exists
yet, so no radio control is shown.

## A. Conversation list

```text
┌─────────────────────────────────────┐
│              [⌁̸ ◫]            [＋] │
│ ┌ Radio disconnected ────────────┐  │
│ │ ◫ Last battery 78% · 3 min ago │  │
│ │ [Connect]            [Details] │  │
│ └───────────────────────────────┘  │
│ Chats                               │
│ [ Search conversations          ]   │
│ Pinned                              │
│ Bt/C5 Ridge Medic          9:42 AM │
│   Delivered to node                 │
│ Trail Crew                 8:15 AM │
│   Private group · Maya: Camp… (3)  │
│                                     │
│ Recent                              │
│ ▣ Eugene Room        Waiting for…  │
│   You: Checking in                  │
│ # Public                    Tue     │
│   K7ABC: Repeater online            │
│                                     │
│ [Chats] [Network] [Settings]        │
└─────────────────────────────────────┘
```

`＋` opens New Message, Join Group, and Join Room. The radio banner appears
only for an actionable degraded state. A row's status describes the last
logical message, not raw companion-link traffic.

## B. Direct conversation, connected and disconnected

```text
┌─────────────────────────────────────┐
│ ‹ Chats            [⌁̸ ◫]      [ⓘ] │
│ ┌ Radio disconnected ─────────────┐│
│ │ ◫ Last battery 78% · 3 min ago  ││
│ │ [Connect]             [Details] ││
│ └─────────────────────────────────┘│
│ Ridge Medic                         │
│ [Bt]  Direct · PFS active           │
│ [C5]  24 min remaining              │
│        ┌ Can you hear me? ───────┐  │
│        │                     9:40│  │
│        │          Delivered to node│ │
│ ┌ Yes—near the ridge. ───────────┐ │
│ │ 9:41                            │ │
│ └─────────────────────────────────┘ │
│        ┌ On my way. ─────────────┐  │
│        │ 9:42     Sent over radio│  │
│        │    Delivery unconfirmed │  │
│        └─────────────────────────┘  │
│        ┌ Copy that. ─────────────┐  │
│        │ 9:43 Not sent · [Retry] │  │
│        └─────────────────────────┘  │
│ [ Message…                    ] [⇧̸]│
└─────────────────────────────────────┘
```

The composer remains available for drafting. While the radio is disconnected,
Send has a visibly blocked treatment but remains an explanatory action, using
the same pattern as the duty-limited state below. There is no deferred outbox.
**On my way.** was transmitted before the disconnection and shows terminal
**Delivery unconfirmed** because its active send ended without the expected
acknowledgment. **Copy that.** failed mid-send and offers an explicit **Retry**
on the message itself. Retry sends the same logical chat Message Sequence ID in
fresh packets with fresh counters, so an already-received copy is reconciled
rather than shown twice. MAC retransmissions may have occurred before the
original active send reached this terminal result. Tapping a message status
opens evidence and retry details.
`Bt` / `C5` is the peer's deterministic NodeHint avatar. A thin solid
outer ring marks active PFS in the visual mockup, while the visible **PFS
active** text remains authoritative.

### Duty-limited composer state

```text
┌─────────────────────────────────────┐
│ ‹ Chats             [⌁ ◫]      [ⓘ] │
│ Ridge Medic                         │
│ Direct                              │
│                                     │
│                                     │
│ [ Meet at the trailhead.        ] [⇧̸]│
│ Airtime limit · Try after 4:32 PM   │
└─────────────────────────────────────┘

       ┌ Airtime limit ─────────────┐
       │ This radio cannot send the │
       │ message within its current │
       │ airtime limit.             │
       │                            │
       │ Try again after 4:32 PM.   │
       │                       [OK] │
       └────────────────────────────┘
```

The visually blocked Send control remains an explanatory activation target
rather than silently doing nothing. Its tint changes from the normal active
accent to a clearly blocked, lower-emphasis color while preserving adequate
contrast; color is reinforced by the slashed-send symbol and explanatory line.
Activating it sends no frame and opens the native alert. VoiceOver describes
**Cannot send, airtime limit, try after 4:32 PM**. The draft remains in place
and the app creates no application-level attempt to start later. The time is
shown as an estimate when it is not authoritative; if the radio cannot support
any reliable time, the alert says that and offers a later recheck instead of
inventing a timestamp. This composer state applies to direct, Group Chat, and
room conversations. The same blocked-Send pattern covers a disconnected radio, with
**Radio disconnected · Connect to send** as the
explanation; sending always requires a connected radio, and no message is ever
queued for later transmission.

## B2. Group Chat

```text
┌─────────────────────────────────────┐
│ ‹ Chats            [⌁ ◫]       [ⓘ] │
│ Trail Crew                          │
│            Private group · Multicast│
│       Everyone with the group key   │
│                                     │
│ (M) Maya                            │
│     ╭────────────────────────────╮  │
│     │ Camp is set near the creek.│  │
│     ╰────────────────────────────╯  │
│       8:13 AM                       │
│                                     │
│ (Bt/C5) Ridge Medic                 │
│     ╭───────────────────────────╮   │
│     │ I will bring extra water. │   │
│     ╰───────────────────────────╯   │
│       8:14 AM                       │
│                                     │
│                 ╭────────────────╮  │
│                 │ On my way.     │  │
│                 ╰────────────────╯  │
│            8:15 AM · Sent over radio│
│                                     │
│ [ Message Trail Crew…         ] [↑]│
└─────────────────────────────────────┘
```

Tapping the Trail Crew row opens this familiar conversation screen directly;
it does not open setup or Group Detail. The visible row type, persistent
**Private group · Multicast** subtitle, audience line, and destination-specific
composer make the Group Chat semantics clear without changing the basic chat
interaction. Send emits one multicast text message to the group; it does not
open a recipient picker or send separate copies to recently seen participants.
`[ⓘ]` opens Group Detail. **Sent over
radio** confirms local transmission only, because symmetric multicast provides
no receipt from every group member. Incoming participants share one neutral
bubble style; initials, names, grouping, and spacing distinguish them without a
rainbow of sender colors. The user's outgoing bubble uses the platform accent
and trailing alignment.

## B3. Replying to a message

[![Reply mockups: Reply in the message menu, the composer carrying a quote, replies in a direct chat and a Group Chat, tapping a quote, missing originals, swipe to reply, and the quotes enlarged](mockups/replies.svg)](mockups/replies.svg)

A reply is a text message with a Regarding option
(`docs/protocol-legacy/src/app-text-messages.md`), as the communicator devices send. Boards 1, 2 and 7 start one; boards 3–6 show
replies in the transcript. Board 8 shows the quote at a larger scale in each
kind of bubble.

## C. Peers list

```text
┌─────────────────────────────────────┐
│                  [⌁ ◫]    [scan] ⋯ │
│ Peers                               │
│ [ Search nodes               ]      │
│ [All] [People] [Sensors] [More ▾]   │
│                         [List | Map]│
│ Contacts                            │
│ Bt/C5 Ridge Medic                   │
│    Text · Seen 12 min ago           │
│                                     │
│ Recent                              │
│ ◈ Ridge Repeater                    │
│    Repeater · Regions OR-EUG        │
│    Observed 3 min ago               │
│ ◫ Creek Gauge                       │
│    Sensor · 2 resources · 18 min    │
│ ▣ Eugene Room                       │
│    Room · 7 of 20 active            │
│                                     │
│ [Chats] [Network] [Settings]        │
└─────────────────────────────────────┘
```

The filter row is horizontally adaptable and may become one filter menu at
large text sizes. Rows never call RSSI a distance. **Map** in the persistent
List/Map control opens the map without leaving the Peers tab.

## D. Peer page, Ping, and Route

[![Peer page mockups: the page before the redesign, a chat peer, a repeater, an unsaved node, Ping with a reply, waiting, and no reply, the Route screen viewing and editing, the address copied, and the Share sheet](mockups/peer-page.svg)](mockups/peer-page.svg)

Board 1 is the page as it was, for comparison. Boards 2 to 4 are the page:
the name, then the verbs as tiles, then a strip of Heard, Route, and Distance,
then a map of the reported cell. Notifications, About, and the destructive
actions follow. The quoted name under a renamed node is the one it
advertises.

Tiles follow advertised capabilities, never role. **Message** is offered
unless the capabilities leave out text messages, **Neighbors** unless they
leave out repeating, and **Ping** and **Manage** always. A node that has
advertised nothing leads with **Identify**. The companion radio's own
identity offers Ping and Manage alone.

Distance is measured from the phone when location access was already
granted, else from the radio's own fix; with neither, the cell shows a dash.
The page never asks for location access. Tapping the map opens the Map tab on
the node.

Boards 5 to 7 are the Ping sheet, which sends on open. A reply shows its
round trip and hops and then its path, with each leg's reading: the leg into
the phone is the phone's own reception, and each leg beyond is how the
repeater at its near end heard the next node. A ping with no reply draws an X
on the line. **Reset Route** sits under the path; **Earlier** keeps this
visit's pings.

Boards 8 and 9 are the Route screen, reached from the strip. **Edit** turns
the same screen into the manual path editor. Board 10 is the address row:
tapping it copies the address, without spaces, and shows **Address copied**
for about a second. Board 11 is the Share sheet: the QR code, the link,
**Copy Link**, and **Share…**.

## D2. Discover peers

```text
┌─────────────────────────────────────┐
│ Cancel           [⌁ ◫]        Stop  │
│ Discover peers                      │
│ Listening for identity traffic 0:42 │
│ ━━━━━━━━━━━━━━━━━━━╸                │
│ Silent nodes may not appear.        │
│                                     │
│ [Announce my identity…]             │
│                                     │
│ FOUND                               │
│ 👤 Maya             Text · just now │
│    Identity broadcast       [View]  │
│ ◈ Ridge Repeater      8 sec ago     │
│    Repeater · forwarded      [View] │
│ ◫ Creek Gauge        21 sec ago     │
│    Sensor · identity traffic [View] │
│                                     │
│                    [Stop discovery] │
└─────────────────────────────────────┘
```

Discovery is a bounded listening session. **Announce my identity** opens a
separate metadata-and-scope preview before transmission; it is not automatic.

## D3–D7. Manual path

[![Manual path override mockups: peer detail with a held path, the editor with repeaters and as a direct path, Add Hop, repeater hint entry, an ambiguous hint, and the learned-path prompt](mockups/manual-path.svg)](mockups/manual-path.svg)

The Route screen (boards 8 and 9 under D) replaces boards 1 and 2 here: the
held path shows there, and its **Edit** opens the editor in place rather than
as a sheet.

### D3. Route screen: manual path held

Hop glyphs are the avatar shapes: a triangle for a repeater, a circle for a
chat peer, a gray hexagon for a hop known only by its hint. A held path reads
**Manual** in the peer page's strip and on the Route screen's **Next send**,
with **Then flood** and **Held until** rows and **Clear Manual Path** in place
of **Reset Route**. A held direct path names no repeaters, and its path is
only the two endpoints.

### D4. Manual path editor

The editor is the Route screen in edit mode, with **Cancel** and **Save** in
the bar: the red control removes a hop,
the grip reorders it, and the endpoints are fixed. A new path starts from the
current learned route. **Then flood** is the flood allowance past the last
repeater, Off to 15 hops. **Ping Along Path** sends a traced ping down the
unsaved draft. **Hold for** is a menu: 30 minutes, 1 hour (the default), 4
hours, 12 hours, 1 day.

Board 3 is the same editor with every hop removed: the path is direct, the flood
row reads **Flood**, and **Save** stays enabled.

### D5. Add hop

Board 4. Choosing a row appends it and advances to the next hop with that
node's neighbors; **Done** returns to the editor. Signal figures are the
previous hop's reception of each neighbor. The footer names the path the
listing was asked through.

### D6. Repeater hint entry

Boards 5 and 6. When a Base58 prefix spans two repeater hints, the result section
lists both and **Add** waits for a choice. Both examples are real: `7Nq4` fixes
the hint `5EBD`, and `H12n` straddles `EDBC` and `EDBD`, which both render as
`H1*`.

### D7. Learned path beat the manual one

Board 7 is a half-height sheet over the conversation, whose sends read
**Delivered · flooded** while the manual path is failing.

## D8–D10. Add Peer

[![Add Peer mockups: the radar with nobody nearby, two devices nearby, a device asking, the same with Reduce Motion, this phone asking, no radio, Scan Code, My Code, and Enter Address](mockups/add-peer-redesign.svg)](mockups/add-peer-redesign.svg)

Add Peer opens on **Meet in Person**, with **Other ways** below it. The
exchange is specified in
[Exchanging contacts in person](../import-discovery-sharing.md#exchanging-contacts-in-person).

### D8. Meet in person

Boards 1 to 6. The radar puts this phone in the middle in its session color,
and each device with Add Peer open around it in its own. Distance from the
center is nearness. A device keeps its place for as long as it is listed.

Both holders tap the device they want. Tapping a device asks it; tapping the
device that is asking accepts; tapping the asked device again cancels.
Tapping any other device turns the current attempt down first.

- **Asking this phone** (board 3): the device hops two or three times, then
  pauses about 2 s, until the ask ends. A haptic plays on the first burst
  only, and VoiceOver announces it. There is no dialog and no Not Now; an
  ignored ask times out.
- **Reduce Motion** (board 4): a steady glow in the device's color replaces
  the hops.
- **This phone asking** (board 5): a spinning ring around the device, with
  **Waiting for iPhone.**
- **No radio** (board 6): a dashed gray radar with **Connect Radio**. The
  other ways stay available.

An ended attempt shows its reason over the radar for about 3 s, then the
radar reopens. More than six devices, or accessibility text sizes, switch the
radar to a list in the same card. The device outlines and session colors are
in board 3 of [nearby.svg](mockups/nearby.svg).

### D9. Other ways

Boards 7 to 9 are the three tiles under the radar.

- **Scan Code** (board 7): a full-screen scanner that accepts only `umsh:`
  codes. Anything else reads **Not a UMSH code** in the pill while scanning
  goes on. A saved node opens its peer page, any other node opens Enter
  Address with the preview, and a group code opens Join Group.
- **My Code** (board 8): the same sheet as Your Identity's QR Code tile.
- **Enter Address** (board 9): a link, address, or key previews as soon as
  it parses. The preview is the node's own advertised details, with no
  verified badge. **Save Peer** and **Message** are pinned to the bottom.

### D10. Comparing codes

[![Exchange mockups: waiting, comparing codes, after Same, the two ended states, and the unsaved peer page](mockups/exchange.svg)](mockups/exchange.svg)

Once both holders have tapped, the code screen is pushed onto Add Peer
(boards 2 and 3). Board 6 is the unsaved peer page that replaces the sheet's
stack once both identities have arrived. Waiting and endings stay on the
radar, so boards 1, 4, and 5 no longer apply.

## D11. Two-way Ping

[![Two-way Ping mockups: the same path both ways, different paths out and back, waiting, the way out not reported, answered on retry, a trace without signal with a bridged hop, and a truncated way out](mockups/two-way-ping.svg)](mockups/two-way-ping.svg)

Proposed: the Ping sheet of [D](#d-peer-page-ping-and-route) (boards 5 to 7),
showing the way out as well as the way back. Ping asks for a Route Report, so
a reply says how the ping went out; a node that sends a plain ack instead
leaves the way out a dotted rail with a question mark (board 4).

The way out runs down the left rail and the way back up the right, and the
rails never bend. Each stop is a dot. Hints both ways crossed in the same
order share a row, tied to both rails; any other hint gets a row of its own,
tied to one rail, its name beside that rail (board 2). The pairing is the longest common sequence of
hints, kept in order, so a row never holds two different hints. A shared row
may still be two repeaters that share a hint.

Each hop is a triangle pointing the way it was sent, numbered from its sender,
in the gap just before the stop that heard it, with that reading beside it.
The hop counts and **Earlier** use the same triangles. A hop with no signal is
a bare triangle, and a hop over a link that is not radio reads **Bridged**
(board 6). A stretch a truncated trace lost is dotted and counts its unnamed
repeaters (board 7). Answered only on retry, the retry arrows replace the
check, and the way out is the retry's (board 5).

A named repeater's row opens its page; the magnifier looks up an unmatched
hint. VoiceOver reads one element per hop.

## E. Scanned private group preview

```text
┌─────────────────────────────────────┐
│ Cancel     Private group invitation │
│                                     │
│                Trail Crew           │
│             Private group           │
│                                     │
│ This code contains a shared secret. │
│ Anyone with it can read and send in │
│ this group.                         │
│                                     │
│ DETAILS                             │
│ Name                 Trail Crew     │
│ Region               Eugene        │
│ Suggested max hops   6              │
│ Group key                           │
│ 5BFn8YGKJ6pZR4qV3tW7mNhD            │
│ rXsCxEaL9kUv2wAjT8bP                 │
│                                     │
│ Multicast authentication proves a  │
│ sender has the group key; it does   │
│ not uniquely authenticate a member.│
│                                     │
│              [Join group]           │
└─────────────────────────────────────┘
```

Scanning has not yet changed local state. Metadata is presented as proposed
local configuration, and the key disclosure cannot be hidden behind a generic
information icon. The screen does not add a decorative key glyph above the
group name; only the labeled **Group key** field represents key material.

## F. Your Identity

[![Your Identity mockups: the page in light, location shared in dark, just advertised, the QR Code sheet, and Edit Name](mockups/identity-redesign.svg)](mockups/identity-redesign.svg)

Board 1 is the page: the avatar, the name, and the address in monospace
groups, which copies when tapped. Four tiles follow: **QR Code**, **Share**,
**Advertise**, and **Edit Name**. The name moves into the navigation bar once
the header scrolls away.

**Announcements** holds Discoverable, the Beacon and Identity intervals, and
Share location, with Precision while location is shared (board 2). **Key**
reads **This iPhone**, then **Erase Identity…**; **Start Over…** sits in its
own section below.

Board 3 is Advertise after it sends: a check reading **Sent** for about 3 s,
with no toast. Board 4 is the code sheet, shared with Add Peer's My Code and
the peer page's Share: avatar, name, the code, the address, **Copy Link**, and
**Share**. Board 5 is Edit Name, a sheet with **Save**.

## G. Companion Radio

[![Companion Radio mockups: connected in light, the rest of the page in dark, connecting, waiting, failed, and no radio yet](mockups/radio-redesign.svg)](mockups/radio-redesign.svg)

The header card carries the board photo (or a generic radio glyph when the
model is unknown), the name, the model, and the status with battery. Its
buttons follow the state:

- **Connected** (boards 1 and 2): **Disconnect** and **Forget**.
- **Connecting** (board 3): a Connect, Sync, Ready step indicator, with
  **Cancel**.
- **Waiting** (board 4): **Stop Waiting** and **Forget**, over **Connects
  when the radio is on and nearby.**
- **Failed** (board 5): the reason, with **Reconnect** and **Forget**.
- **No radio** (board 6): **No Companion Radio** with **Find a Radio**.

While attached, the page adds **Manage Device**, **Mesh radio** (the profile
name over frequency, bandwidth, SF, CR, and power; the transmit limit; and
**Saved for restart**), **Offline assistance**, **Radio identity**, and the
Radio ID. These rows are hidden, not dimmed, in the other states.
**Maintenance** holds Choose Another Radio, Restart Radio…, and Factory Reset
Radio… in red.

The page shows no host state and no claim action. Binding a radio to this
phone's identity is automatic; a refused claim reads as Failed, and
Reconnect tries again.

Forget, factory reset, and erasing the phone identity stay separate actions.

## G2. Group page

[![Group page mockups: today's group page and Conversation info for reference, then the redesign for a private group, EMERGENCY opened from its chat, a renamed public group, the Routing screen, renaming, and the Invite sheet](mockups/group-page.svg)](mockups/group-page.svg)

Boards 1 and 2 are the group page and the Group Chat's Conversation info as
they were, for comparison. The redesign merges them into one page, built like
the peer page and opened from Groups and from the chat header alike: the
name, then the verbs as tiles, then a strip of Last message, Region, and Hops.
How This Group Works, Notifications, About, and the destructive actions
follow.

**Chat** returns to the chat when the page was opened from it. **Invite**
is offered for every group but the built-in ones, and opens a sheet with the
warning before the code. Region and Hops open the Routing screen; a hop limit
the protocol fixes shows no chevron. The title edits in place, and the quoted
name under a renamed group is its own.

About shows the short group ID, never its hint beside it.

Possession of the group key is membership. Unless managed groups are later
defined, the app cannot promise a complete roster or remove one participant
without rekeying everyone.

## I. Room preview and room transcript

```text
┌──────────────────┐  ┌──────────────────┐
│ ‹ Back   [⌁ ◫]   │  │ ‹ Back   [⌁ ◫]   │
│ Room preview     │  │ Conversation     │
│ Eugene Room      │  │ Eugene Room  [7] │
│ Community check- │  │ Joined as Darco  │
│ ins and notices. │  │                  │
│                  │  │ Maya joined      │
│ 7 of 20 active   │  │ ┌ Camp is set. ┐ │
│ History: 6 hours │  │ └──────────────┘ │
│ Password required│  │      ┌ On my way│ │
│                  │  │      │ Waiting… │ │
│ Handle [Darco  ] │  │      └──────────┘ │
│ Password [•••••] │  │ [Load earlier]   │
│                  │  │ [Message…    ][↑]│
│ [Join room]      │  │                  │
└──────────────────┘  └──────────────────┘
```

The waiting bubble is reconciled in place when the room returns the correlated
echo and canonical message ID.

## J. Sensor resource

```text
┌─────────────────────────────────────┐
│ ‹ Creek Gauge     [⌁ ◫]    [Refresh]│
│ Water level                         │
│                                     │
│             1.42 m                  │
│       Observed 18 minutes ago       │
│       Source: Creek Gauge           │
│                                     │
│ 1.8 ┤                               │
│ 1.6 ┤        ╭──╮                   │
│ 1.4 ┤──╮  ╭──╯  ╰──●                │
│ 1.2 ┤  ╰──╯                         │
│     └────────────────────────       │
│       06:00             12:00       │
│                                     │
│ RESOURCE                            │
│ coap-umsh://                        │
│ HJC9DJaaQEn88tAzbMM7BrYbsepNEB69   │
│ RK1gZiKEYCPp/water/level            │
│ Last request      Delivered to node │
│ Last response     18 min ago        │
│ [Request details]    [Raw value]    │
└─────────────────────────────────────┘
```

The chart is illustrative only; an actual resource view must use units and
history supplied or locally observed for that resource. Staleness remains
visible even when the value itself looks plausible.

## K. Peers map

```text
┌─────────────────────────────────────┐
│                  [⌁ ◫]    [scan] ⋯ │
│ Peers                               │
│ [ Search nodes               ]      │
│                    [List | MAP]     │
│ ┌─────────────────────────────────┐ │
│ │          Ridge Repeater ◈       │ │
│ │                                 │ │
│ │   ╭──────────────────────╮      │ │
│ │   │ Creek Gauge          │      │ │
│ │   │ reported area        │      │ │
│ │   │ ~10 × 5 km           │      │ │
│ │   ╰──────────────────────╯      │ │
│ │                        ◎ You    │ │
│ │                                 │ │
│ └─────────────────────────────────┘ │
│ Creek Gauge · Sensor                │
│ Reported 18 min ago · ~10 × 5 km    │
│                         [View node] │
│                                     │
│ [Chats] [Network] [Settings]        │
└─────────────────────────────────────┘
```

The map is the second presentation of Peers, reached by tapping **Map** in
the segmented control. It renders coarse reported locations as areas rather
than precise pins. Selecting an area shows one compact summary; **View node**
opens Node Detail. The control remains present when there are no locations so
the empty state and discovery action remain discoverable.

## L. Settings overview

[![Settings mockups: the overview in light, the radio out of reach in dark, Routing, and Storage](mockups/settings-redesign.svg)](mockups/settings-redesign.svg)

Board 1 is the overview. A profile card at the top (avatar, name, **Your
identity**) opens Your Identity (mockup F). The radio row shows the radio's
name over a status dot and **Connected · 78%**, and opens Companion Radio
(mockup G). Board 2 is the same row while the radio is out of reach.

**Set Up a Device** follows, then **Groups** with the joined count,
**Routing**, and **Region Database** with its version. **Diagnostics** and
**About UMSH** come last; About shows the version and a link to umsh.dev.

Board 3 is Routing: the hop limits for messages and requests and for beacons.
Board 4, Storage, is not built; Start Over stays on Your Identity.

Destructive actions stay inside their detail screens.

## M. Onboarding: welcome and identity

Onboarding screens before the Radio step omit the companion toolbar control;
there is no radio state to represent yet. The flow is resumable: leaving the
app never discards an already-created identity or completed step.

```text
┌─────────────────────────────────────┐
│                                     │
│                UMSH                 │
│    Off-grid messaging over LoRa     │
│                                     │
│  Messages travel through a nearby   │
│  UMSH radio, not cellular service.  │
│  Your identity is created on this   │
│  phone and belongs to you. The app  │
│  works without internet access.     │
│                                     │
│ [          Set Up UMSH           ]  │
│ [       Learn how it works       ]  │
└─────────────────────────────────────┘
```

**Learn how it works** opens read-only explanatory material without requesting
any permission.

## M2. Onboarding: identity choice

```text
┌─────────────────────────────────────┐
│ ‹ Welcome                           │
│ Your identity                       │
│                                     │
│ An identity is a cryptographic key  │
│ pair created on this phone. Other   │
│ people recognize you by its public  │
│ address, not by your name.          │
│                                     │
│ [ Create a new identity          › ]│
│                                     │
│ [ Restore an exported identity   › ]│
│   (Needs an identity export file    │
│    or QR set and its passphrase)    │
└─────────────────────────────────────┘
```

**Restore an exported identity** appears only when the protected identity
export format is implemented; it is hidden, not disabled, before then. There
is no third path: a radio never supplies the phone identity.

## M3. Onboarding: create identity

```text
┌─────────────────────────────────────┐
│ ‹ Identity                          │
│ Create your identity                │
│ DISPLAY NAME                        │
│ [ Darco                          ]  │
│ (Sent with your announcements.      │
│  Changeable later; not unique.)     │
│                                     │
│ [       Generate identity        ]  │
│                                     │
│ ┌ Your public address ────────────┐ │
│ │ [Dk]  Darco                     │ │
│ │ [4q]  Created just now          │ │
│ │ (complete 44-character Base58   │ │
│ │  address, wrapped)       [Copy] │ │
│ └─────────────────────────────────┘ │
│ The private key stays on this       │
│ phone. If it is lost, the mesh no   │
│ longer recognizes you as this       │
│ identity.                           │
│ [           Continue             ]  │
└─────────────────────────────────────┘
```

The address card and its explanation appear after generation. Generation is
local and immediate; no progress theater. The name may be left blank and set
later; the address, not the name, is the identity.

## M4. Onboarding: restore identity

```text
┌─────────────────────────────────────┐
│ ‹ Identity                          │
│ Restore an identity                 │
│ [ Choose export file…            ]  │
│ [ Scan export QR codes…          ]  │
│                                     │
│ EXPORT PASSPHRASE                   │
│ [ ••••••••••                     ]  │
│                                     │
│ ┌ Preview ────────────────────────┐ │
│ │ [Bt]  Ridge Medic               │ │
│ │ [C5]  Created May 2026          │ │
│ │ (complete 44-character Base58   │ │
│ │  address, wrapped)              │ │
│ └─────────────────────────────────┘ │
│ Restoring marks a fresh start for   │
│ this identity's message counters.   │
│ The exporting phone must stop       │
│ using this identity. This app       │
│ cannot verify that it was erased.   │
│ [        Restore identity        ]  │
└─────────────────────────────────────┘
```

The preview appears only after the export decrypts successfully and commits
nothing. **Restore identity** is the single named commit action. A wrong
passphrase reports failure without revealing whether the artifact was
otherwise valid. Restore never merges with an identity already on the phone;
replacing one is a separate, explicitly destructive action reached from
Identity settings, not from onboarding.

## N. iPad layout

[![iPad mockups: Chats with the sidebar shown, Chats with the peer inspector, portrait transcript and list, the radio popover, Peers with a repeater, the Map with a callout, Settings with Companion Radio, Add Peer as a form sheet, a conversation's context menu, the menu bar, and two windows in Stage Manager](mockups/ipad.svg)](mockups/ipad.svg)

The same screens, nouns, and order as iPhone, laid out for iPadOS 26. There is
no tab bar at regular width: it took a band across the top of the window. Every
section is a split view, the Map included, with its list as the sidebar, and a
segmented control of the four sections' glyphs leads that sidebar's bar where
the title would be, folding to a menu when the sidebar is too narrow for it.
Because it holds that control, the sidebar is never hidden. The mockups predate
this and still show the tab bar. Group
conversations stay in the Chats list. Picking a row replaces the detail instead
of pushing it. The peer
page opens beside a conversation as an inspector, and beside the map from a
node's callout, where it follows the selection; where there is no room beside
them, it opens as a form sheet instead. The radio item opens a
popover. Modal flows are form sheets, first-run setup included. The window
title names the open conversation or node, or else the section. Conversations
open in their own windows,
and every command is in the menu bar with a shortcut. At compact widths every
screen falls back to the iPhone layout.

## Navigation map

```text
Onboarding
  Welcome -> Identity (Create | Restore) -> Radio -> Preset -> Ready

Chats
  Conversation list -> Direct / Group Chat / Room
                    -> Message detail
                    -> Node / Group / Room detail
  New / Scan       -> Import preview -> Confirmed destination

Peers
  List <-> Map -> Node detail -> Messages / Data / Room / Management
                              -> Manual path -> Add hop -> Repeater hint
  Add Peer -> Meet in Person (tap to exchange) -> Compare codes -> Peer page
           -> Scan Code -> Peer page / Enter Address / Join Group
           -> My Code
           -> Enter Address -> Save Peer / Message

Groups
  Joined / Suggested / On the radio only
                   -> Group detail -> Share invitation / Leave
  Join / Create    -> Preview -> Joined

Settings
  Your identity    -> Code / Share / Advertise / Edit Name / Erase
  Companion Radio  -> Manage Device / Mesh radio / Radio identity / Maintenance
  Set Up a Device
  Groups / Routing / Region Database
  Diagnostics / About UMSH
```

## Prototype review checklist

For each visual prototype, review:

- Can a first-time user explain the difference between identity and radio?
- Can a user start a direct message from a scan in three decisions or fewer?
- Is a group secret visibly different from a public node identity?
- Does every delivery label say what evidence exists?
- Can a disconnected user preserve a draft and understand what will happen
  next?
- Are sensor, repeater, room, and person nodes distinguishable without color?
- Are map location precision and age honest?
- Can every destructive action name the exact state it changes?
- Does the screen remain understandable at large accessibility text sizes?
- Does the iPad layout preserve the same nouns and hierarchy as iPhone?
