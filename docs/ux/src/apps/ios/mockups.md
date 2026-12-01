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
44-by-44-point hit region opens Radio Detail. Page titles use the navigation or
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

## D8–D10. Exchanging contacts in person

The flow is specified in
[Exchanging contacts in person](../import-discovery-sharing.md#exchanging-contacts-in-person).

### D8. Nearby on Add Peer

[![Nearby mockups: Add Peer with nearby devices, the radio-not-ready row, and the glyph legend](mockups/nearby.svg)](mockups/nearby.svg)

Board 1 is Add Peer with four devices nearby, two of them iPhones told apart
by color. Board 2 is the same sheet while the radio is not ready. Board 3 is a
legend of device outlines, nearness levels, and sample session colors (OKLCH
L 0.75, C 0.12).

### D9. Asked to exchange

[![Asked to exchange: a small sheet over Add Peer naming a T-LoRa Pager](mockups/exchange-ask.svg)](mockups/exchange-ask.svg)

A fixed-height sheet over Add Peer. Its glyph and model match the asker's row.

### D10. The exchange

[![Exchange mockups: waiting, comparing codes, after Same, the two ended states, and the unsaved peer page](mockups/exchange.svg)](mockups/exchange.svg)

Boards 1–5 are the exchange screen pushed onto the Add Peer sheet. Board 6 is
the unsaved peer page that replaces the sheet's stack once both identities
have arrived.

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

## F. Share identity

```text
┌─────────────────────────────────────┐
│ Done          Share identity   [↗] │
│                                     │
│       ┌─────────────────────┐       │
│       │                     │       │
│       │       QR CODE       │       │
│       │                     │       │
│       └─────────────────────┘       │
│              Darco                  │
│ HJC9DJaaQEn88tAzbMM7BrYb            │
│ sepNEB69RK1gZiKEYCPp                 │
│       Public information only       │
│                                     │
│ INCLUDED                            │
│ ✓ Display name       ✓ Signature   │
│ ✓ Capabilities       ✓ Timestamp   │
│ ○ Location           [Change…]     │
│                                     │
│          [Copy URI]   [Share…]      │
└─────────────────────────────────────┘
```

Location defaults off. Enabling it opens a precision-and-audience explanation
before regenerating the signed identity bundle.

## G. Radio detail

```text
┌─────────────────────────────────────┐
│ ‹ Settings         [⌁ ◫]            │
│ T1000-E Radio                       │
│                                     │
│ CONNECTION                          │
│ Radio                 T1000-E       │
│ Companion link        Secure BLE    │
│ Host identity         Darco          │
│ [Show host address]                  │
│                                     │
│ MESH RADIO                          │
│ Preset                US 915 · Long │
│ Radio enabled         On            │
│ Duty use              2.1%          │
│ [View expert parameters]            │
│                                     │
│ OFFLINE ASSISTANCE                  │
│ Inbound buffering     On            │
│ Delegated acks        4 peers       │
│ Groups provisioned    3             │
│ [Review security and limits]        │
│                                     │
│ MAINTENANCE                         │
│ [Firmware and diagnostics]          │
│ [Forget BLE pairing]                │
│ [Clear host provisioning]           │
└─────────────────────────────────────┘
```

Forget, clear provisioning, reset radio identity, and delete the phone identity
must never be collapsed into one Reset action.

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

## H. Host identity takeover

```text
┌─────────────────────────────────────┐
│      Use this radio with your       │
│              identity?              │
│                                     │
│ The radio is configured for a       │
│ different phone identity.           │
│                                     │
│ REPLACED                            │
│ • queued incoming frames            │
│ • host receive filters              │
│ • delegated peer/group keys         │
│                                     │
│ KEPT                                │
│ • radio identity                    │
│ • BLE pairing                       │
│ • frequency and radio settings      │
│                                     │
│ [Cancel]     [Replace host identity]│
└─────────────────────────────────────┘
```

The action is shown only after the app has securely attached and compared the
radio's authoritative host key. The destructive action is not preselected.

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

```text
┌─────────────────────────────────────┐
│                 [⌁ ◫]               │
│ Settings                            │
│ IDENTITY                            │
│ [ Your identity                  › ]│
│   Darco · Stored on this device     │
│                                     │
│ RADIO                               │
│ [ T1000-E Radio                  › ]│
│   Connected · ◫ 78% · US 915 Long  │
│ [ Mesh and radio defaults        › ]│
│   Eugene · Standard routing         │
│                                     │
│ APP                                 │
│ [ Notifications                  › ]│
│ [ Privacy and permissions        › ]│
│ [ Data and diagnostics           › ]│
│ [ About UMSH                    › ]│
│                                     │
│ [Chats] [Network] [Settings]        │
└─────────────────────────────────────┘
```

Settings is a native grouped list. Identity and Radio are the first rows because
they answer “who am I?” and “how am I connected?” Selecting **Your identity**
opens the complete Base58 address and sharing/recovery controls. Selecting the
radio opens the detailed screen in mockup G. Destructive actions stay inside
their detail screens.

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

Groups
  Joined / Suggested / On the radio only
                   -> Group detail -> Share invitation / Leave
  Join / Create    -> Preview -> Joined

Settings
  Identity -> Share / Metadata / Recovery
  Radio    -> Connection / Preset / Assistance / Maintenance
  Privacy  -> Notifications / Permissions / Blocked nodes
  Data     -> Storage / Diagnostics / Versions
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
