# iOS Product Structure

This chapter applies the [mobile application guidelines](../mobile-guidelines.md)
to iPhone and iPad. It specifies product behavior and native interaction
patterns, not an implementation framework.

## Native iOS character

The app should use standard iOS navigation bars, tab bars, lists, search,
menus, sheets, alerts, share sheets, camera permission, context menus, swipe
actions, Dynamic Type, VoiceOver, and SF Symbols. Platform-default behavior is
preferred unless it conflicts with a UMSH safety or trust requirement.

Treat Apple's current [Human Interface
Guidelines](https://developer.apple.com/design/human-interface-guidelines) as a
living design dependency and recheck it when detailed visual design or
implementation begins. Use the current SDK's system navigation, toolbar, tab,
material, safe-area, and scroll-edge behaviors—including Liquid Glass where the
system supplies it—instead of freezing a custom imitation of one iOS release.
Keep top toolbars sparse, use familiar SF Symbols, preserve native Back and
Close behavior, and provide full accessible labels and system-sized hit regions
for compact symbol-only controls.

On iPhone, each top-level tab owns a navigation stack. On iPad and wide iPhone
layouts, the same hierarchy can adapt to a split view with a sidebar/list and a
detail pane. Resizing must not change the conceptual location of an item or
discard a draft.

The app supports light and dark appearances and must not rely on custom chat
bubble colors supplied by remote senders when they reduce contrast. Remote
color suggestions may be ignored or adapted.

## App-wide shell

The compact tab bar contains:

1. **Chats**—`message` symbol; badge is unread conversations, not
   raw packets.
2. **Peers**—`point.3.connected.trianglepath.dotted` or the closest current
   system symbol; no badge for routine discovery.
3. **Settings**—`gearshape`; a badge appears only for an actionable radio,
   identity, or migration problem.

Groups are not a tab. Membership is a handful of keys that change only when
the user says so, which does not earn a permanent place in the tab bar the way
conversations and peers do. They live in Settings, shown once an identity
exists, which is also where they belong: the keys are held by the identity, and a different identity
would have a different set.

Every app screen places a compact companion-status toolbar item in the center
group of the top navigation toolbar. In normal connected state it shows only an
appropriate SF Symbol for the companion link and a battery/power SF Symbol; it
does not repeat the radio name or the word **Connected**. Its VoiceOver label
states the complete value, for example **Companion radio T1000-E, connected,
battery 78 percent**. The visible glyphs remain compact, but the toolbar item
keeps a native 44-by-44-point hit region and opens Companion Radio.

The leading toolbar group retains Back or other navigation, and the trailing
group retains the screen's most important action. The page or conversation
title uses the native navigation/large-title region rather than competing with
the centered radio control. Keep toolbar groupings sparse and let system
components, safe areas, scroll-edge effects, and Liquid Glass appearance come
from iOS rather than drawing a custom status bar.

This is the stable position across Chats, Peers, Map, Settings,
conversation transcripts, and pushed details. The radio remains
app-level chrome and never appears to belong to the active conversation.

A disconnected or incompatible state changes the compact toolbar symbols and
adds a concise actionable banner immediately below the toolbar but above the
page title/content. The banner says what happened and offers **Connect** or
**Details**. It includes the last-known battery/power state with its age.
Recovery removes the banner and restores the icon-only toolbar control. The
companion status is not a fourth tab and does not replace message-specific
delivery state.

This treatment follows Apple's current [Human Interface
Guidelines](https://developer.apple.com/design/human-interface-guidelines),
including the guidance for [toolbars](https://developer.apple.com/design/human-interface-guidelines/toolbars),
[layout and safe areas](https://developer.apple.com/design/human-interface-guidelines/layout),
and [accessible control sizing](https://developer.apple.com/design/human-interface-guidelines/accessibility).

Global UMSH URI handling uses the same import sheet whether invoked by camera,
paste, document import, or an external link.

## First launch and onboarding

Onboarding is resumable and contains four conceptual steps. A user may explore
read-only explanatory material without granting Bluetooth or camera access,
but cannot send until Identity and Radio are ready.

### 1. Welcome

Explain in one screen:

- messages travel through a nearby UMSH radio, not through cellular service;
- the user's cryptographic identity belongs to this app/device; and
- the app is useful without internet access.

Primary action: **Set Up UMSH**. Secondary action: **Learn How It Works**.

### 2. Identity

Offer only recovery choices the product can safely support:

- **Create new identity**; and
- **Restore an exported identity**, shown only when the protected identity
  export format is implemented (hidden, not disabled, before then).

Creation asks for a display name first—explained as advertised, changeable,
and not unique—then generates the key pair locally, previews the exact
44-character Base58 public address, and explains that losing the private key
changes how the mesh recognizes the user. The name may be left blank; the
address, not the name, is the identity.

Restore accepts the export artifact (file or QR set; format specified in
`docs/protocol-legacy/src/identity-export.md`) and its passphrase, shows
a non-committing preview of the name and complete address, and commits only on
an explicit confirmation. Restore marks a fresh counter epoch and requires the
app to warn that the exporting device must stop using the identity. The app
does not ask the user to confirm an erasure it cannot verify. Restore never
merges with an identity already on the phone.

Do not promise iCloud synchronization until frame-counter, simultaneous-use,
conflict, and recovery behavior are specified. Onboarding creates the app's
first identity; screens should name the identity rather than calling it "your
account," because the product may later hold more than one (see Open
Decisions).

### 3. Radio

Request Bluetooth permission only when the user chooses **Find a radio**. The
scan lists devices advertising the ULCP GATT service and displays their
advertised device names without claiming ownership.

Selecting a radio starts the platform pairing flow. The app explains any
required physical-presence gesture or PIN before the system prompt appears.
After attachment, it reads capabilities and sets the radio up for the app
identity on its own. The app shows no host identity and no takeover choice: a
radio that refuses reads as a failed connection, and **Reconnect** tries
again.

### 4. Radio preset and readiness

Choose a region/regulatory profile and a compatible radio preset. Prefer named
presets over raw frequency, bandwidth, spreading factor, coding rate, sync
word, and power. Show expert values in a disclosure view.

The completion screen separately confirms:

- identity created;
- radio connected, with current battery/power state;
- radio preset active; and
- optional offline assistance configured.

Primary action: **Open Chats**. Secondary action: **Share my identity**.

## Chats tab {#conversations-tab}

### Conversation list

Navigation title: **Chats**. The toolbar carries a compose menu:
**New Message…** and **New Group Chat…**.

Direct chats and Group Chats share one list with no section headers.
Ordering is by most recent activity across both kinds, so a Group Chat with newer
traffic sits above a quiet direct chat; a conversation with no messages yet is
as recent as its creation, so a chat just opened sits at the top where the
user who opened it will look for it.

Not every joined group appears. Joining from Settings is membership
alone—the Group Chat is created when the user asks for one, either from
**New Group Chat…** or from **Enter Conversation** in Group Detail.
Joining a
group *through* the compose menu is a request to talk in it, so that path
creates and opens the conversation. The Public group is the exception: while
joined, its conversation always exists, because it is where an off-grid
conversation starts when the user holds nobody's key yet.

The search field is hidden until the list is dragged down, which is where a
reader looking for someone reaches for it. Results are grouped in the order
they are most likely wanted:

1. **Chats**—matching conversations of either kind, rendered exactly
   as they are in the list proper and in the same most-recent-activity order.
   Somewhere the user already talks is almost always what they were reaching
   for.
2. **Peers**—saved nodes with no conversation yet.
3. **Groups**—joined groups with no conversation yet.
4. **Discovered nodes**—the transient tier the Peers list hides, included on
   the reasoning that a node heard over the air is reachable, so it is
   findable.

Tapping anything below the first section opens the conversation with it,
creating it first. Searching a group out is a request to talk in it, so it
creates a Group Chat the way joining through the compose menu does. The phone's
own companion radio is never a result; it is hardware, not a correspondent.

Search matches a node's local mnemonic alias, advertised name, Base58 address,
and canonical rendered hint; and a group's alias, its own name, and its
group hint. Address and hint matching is by prefix—both are exact
encodings, so a hit in the middle of one carries no meaning. Message search is
not implemented. Searching does not require network access.

Each row includes:

- a deterministic NodeHint avatar for a peer, or the group's rounded-square
  badge, which is enough to tell the two kinds apart at a glance;
- resolved display label, emphasized while unread;
- last-message preview, or explicit empty-state text. A Group Chat preview is
  prefixed with the sender, since the body alone does not say who is talking;
- relative time of the last locally recorded activity;
- an unread dot; and
- a muted-bell marker for a group with notifications off.

Muting is about banners only. A muted group still receives, still records,
and still counts as unread.

Deleting a Group Chat removes the local transcript and leaves group membership
intact; a later message opens it again. Leaving the group removes its
conversation, since without the key there is nothing to send and nothing
further will arrive.

Pin, mute, and delete/archive actions use conventional context menus or swipe
actions. Destructive swipe behavior requires confirmation when it would delete
history or a group key.

Empty state: explain that a conversation begins with a peer or in a joined
group, and offer **New Message…** and **New Group Chat…**.

### Direct conversation

The navigation title uses the local mnemonic alias, falling back to advertised
name or **Unnamed node**. The peer's deterministic NodeHint avatar appears in
the header. The complete address or canonical rendered hint is available in
the peer page. A subtitle/status can say **Direct** or **Last seen 12 min ago**;
it must not claim presence from stale traffic, and radio connection state stays
in the app-level toolbar control rather than the conversation subtitle.

When PFS is establishing, active, ending, or failed, the avatar carries the
corresponding outer-ring treatment and visible text beside the title states the exact
condition, for example **PFS active · 24 min remaining**. The deterministic
avatar color never changes for security state.

Tapping the avatar/title opens a sheet. For a direct chat it is the peer's
own page, with the conversation's **Messages** switch and **Clear Messages…**
on it; **Message** there returns to the chat. For a Group Chat it is
the **conversation info sheet**: a row leading to Group Detail, what the
transcript holds, and the conversation-level actions. From a Group Chat,
Group Detail does not offer **Enter Conversation**—entering it is what got
the user there.

**Clear All Messages** erases the transcript while keeping the conversation:
the row, its draft, and its place in the wire stream all survive, so it is the
action for a conversation the user intends to keep using—as distinct from
deleting the conversation. It is local only; nothing is sent and everyone else
keeps their copy. Outbound stream checkpoints are retained for the same reason
deleting a conversation retains them: sequence continuity with the far end has
to outlive the transcript, or the next message would announce a Sequence Reset.
Archived outbound payloads go with the history, so a later resend request for a
cleared message is answered Unavailable.

The transcript uses standard readable
bubbles, date separators, reply previews, inline status/emote messages, and
bubbles torn where a part is missing. Long-press/context-menu actions include Reply,
React, Copy, Edit/Delete when permitted, Details, and Quote when a wire reply is
no longer representable.

The composer remains usable for drafting when the radio disconnects. Send takes
on a visibly blocked treatment; activating it sends nothing and explains that
a connected radio is required. There is no deferred application outbox. An
eligible logical send starts immediately, although the MAC may schedule and
retransmit while that active send is in progress. A terminal failure stays in
the transcript with an explicit Retry action. Retry sends the same logical chat
message and Message Sequence ID in fresh packets with fresh counters. If a send
ends without its expected acknowledgment, **delivery unconfirmed** is an
effectively terminal state rather than a promise to finish after reconnection.
Valid late evidence may still upgrade it without showing ongoing progress in
the meantime.

When current radio duty information proves the message cannot be transmitted,
the composer preserves the draft and gives Send a visibly blocked treatment.
Activating it explains the airtime limit and shows the earliest
reliable retry time or estimate. No new application-level attempt is queued to
start automatically. An unexpected `STATUS_DUTY_LIMIT` response becomes a
failed attempt with an explicit manual retry after the stated time.

### Group Chat

Selecting a Group Chat row in Chats opens its transcript, not Group Detail.
The transcript uses the same composer and message actions as other text
conversations. The user types once and presses **Send**; the app creates one
multicast text message addressed to the group. There is no recipient picker:
every listening node that possesses the group key is eligible to receive and
display the message.

The navigation title names the group and the header carries its badge, the
way a direct conversation carries the peer's avatar; tapping it opens the same
conversation info sheet, whose identity row leads on to Group Detail. The
composer placeholder names the destination, for example **Message Trail Crew**.

A Group Chat message is authenticated as coming from *a member*, not from a
particular person: the group MIC proves possession of the key, and the only
sender identity the wire must carry is a 3-byte hint. Each inbound bubble is
paired with its sender's deterministic hint avatar and a label, chosen in
descending order of authority:

1. the name this phone has for that peer—an alias it was given, or a name it
   advertised and signed;
2. the name the sender attached to the message itself;
3. their address; then
4. **Member a1b2c3**, the bare hint.

The message-borne name is the sender's own unverified claim—anyone holding
the group key can write anything there—so it is useful exactly when
nothing better is known, and never displaces a name this phone established. The
member sheet shows it separately as **Calls themselves** when the two differ.
Outgoing Group Chat messages carry this phone's advertised name for the same
reason; direct messages do not, because the recipient authenticated us by key.

A hint resolves to a full address on its own, since Group Chat sends carry the
full source address. When it does, earlier messages from that member are
relabeled retroactively rather than left inconsistent. Tapping a sender opens
what is known about them, and offers **Request Identity** for a member still
unidentified; that request goes out to the group itself, since a hint is
not an address anything can be unicast to.

Our own Group Chat message, relayed back by a repeater, is never shown a second
time. It names us as its sender because every Group Chat send carries our full
address, but it is the message already in the transcript. It is still recorded
under the hood: it is the only proof a multicast ever produces that something
out there received and forwarded it.

Incoming messages show the sender's resolved name above the bubble because a
group contains multiple speakers. The user's own messages align and style
consistently with direct messages. The composer remains available for drafting
while the radio is disconnected; Send requires a connected radio, exactly as in
direct conversations.

Use a neutral iOS-adaptive bubble for all incoming participants rather than a
different color per person. Pair the first bubble in each consecutive run from
one sender with a deterministic NodeHint avatar and sender label, use tighter
spacing within that run, and add a larger break when the sender changes.
Outgoing bubbles align to
the trailing edge and use the app's standard outgoing treatment. Timestamps and
**Sent over radio** remain below/outside the bubble so delivery evidence is not
mistaken for message content.

Multicast has no acknowledgment, so a Group Chat message's terminal success
state is **Sent** and never **Delivered**. The message-detail screen explains
that this is not a delivery receipt for the group. Invalid public/emergency
traffic never appears in the normal transcript.

**Details** on any received message—direct or Group Chat—reports what the radio
observed of the frame it arrived on: hop count (**Direct** when nothing
relayed it), signal strength, signal-to-noise, link quality, whether the source
was authenticated, and the route it took. Reachability in a mesh is not
obvious from the outside, so a message that arrived says how it got here.

Group Detail is a first-class destination, not a generic chat info screen. It
shows group type, concealed/revealable full group key, local display name,
member model, region/hop defaults, notification policy, share invitation, and
Leave Group. For a symmetric group it must not invent a reliable member list;
recent senders may be shown as **Recently seen participants**, which is
observation rather than authoritative membership.

### Room conversation

Before login, show Room Preview with **Join room**. A password field appears
only when requested by the room. After login, show the current handle and a
members action. **Load earlier messages** requests bounded history; it is not an
infinite-scroll illusion when the room cannot provide more.

The room's echo reconciles an optimistic outgoing bubble. Until the active send
ends, label it **Waiting for room**. If it ends without the echo, including
because the radio disconnects, **delivery unconfirmed** is effectively
terminal. Valid late evidence may still reconcile it. Logout and Delete Local
History are separate actions.

## Peers tab

### Peers list

Navigation title: **Peers**. A native search field and filter menu support:

- All;
- People/Text;
- Sensors;
- Repeaters and bridges; and
- Rooms.

The default list groups **Favorites**, then **Saved nodes**, then **Saved
radio** last, each when it contains items; a node the user starred is one they
want at the top, and there is no second tier of saved node below that. Nodes
heard on the air but not saved stay out of the list and surface through search
and the discovery session. Duplicate addresses appear once even if learned by
several paths. Rows follow [Peer list rows](../peer-identity-and-sessions.md#peer-list-rows):
the role as the second line, never the NodeHint. RSSI/SNR may appear in detail,
not as a fake distance.

Toolbar actions: a sort and filter menu, and **Add Peer**, which opens the Add
Peer sheet. **Discover peers** is the prominent empty-state action. A
persistent **List | Map** segmented
control sits below search. Tapping **Map** replaces the network list while
keeping the Peers tab selected; returning to **List** restores the prior
filters and scroll position.

### Add Peer sheet

The sheet opens on **Meet in Person**, with **Other ways** below it. Mockups
are D8–D10 in [mockups](mockups.md).

- **Meet in Person.** A radar with this phone in the middle in its session
  color and each nearby device with Add Peer open around it in its own;
  distance from the center is nearness. The exchange itself is specified in
  [Exchanging contacts in person](../import-discovery-sharing.md#exchanging-contacts-in-person).
- **Tap to exchange.** Both holders tap the device they want. Tapping a
  device asks it; tapping the device that is asking accepts; tapping the
  asked device again cancels; tapping any other device turns the current
  attempt down first. A device that is asking bounces (a steady glow with
  Reduce Motion), and the asked device carries a spinning ring. There is no
  dialog; an ignored ask times out.
- **Comparing codes** is the one screen pushed onto the sheet. Waiting and
  endings stay on the radar; an ended attempt shows its reason for about 3 s,
  then the radar reopens.
- **No radio.** A dashed radar with **Connect Radio**. The other ways need no
  radio.
- **Other ways.** **Scan Code** opens a full-screen scanner that accepts only
  `umsh:` codes: a saved node opens its peer page, any other node opens Enter
  Address with its preview, and a group code opens Join Group. **My Code**
  opens the same code sheet as Your Identity. **Enter Address** previews a
  link, address, or key as soon as it parses, shows the node's advertised
  details with no verified badge, and pins **Save Peer** and **Message** to
  the bottom.

### Discover peers sheet

The sheet starts a bounded listening session and streams identity-bearing
results into a list. Its header shows elapsed/remaining time and the selected
scope, not an indefinite spinner. Primary actions are:

- **Announce my identity**, which previews included metadata and flood scope;
- **Stop**; and
- a result action to View, Message, or Save Contact.

The first release must not label this **Scan the mesh** or imply that silent
nodes will be returned. A short explanation says that results appear when
nodes announce themselves or otherwise send identity-bearing traffic.

### Peers map

The map renders location regions according to advertised precision. A coarse
location is a cell or area, not a centered precision pin. Selecting a mark or
area opens a compact node summary and then Node Detail. The map shows when data
was generated or last observed and distinguishes reported location from phone
location.

The Map choice remains visible even when no mapped nodes exist. Its empty state
says **No reported node locations** and offers **Discover peers** and **Show
list**. On iPad, the List/Map choice stays in the Peers toolbar while the
selected node can occupy the detail column.

### Peer detail

The peer page is ordered by how often each part is wanted. Board-by-board
mockups are under D in [mockups](mockups.md).

- **Name.** The NodeHint avatar, the name as an editable field (emptied, it
  falls back to the advertised name), and under it the role, plus the
  advertised name in quotes when a local name hides it.
- **Tiles.** Verbs chosen from the node's advertised capabilities, never its
  role: **Message** unless the capabilities leave out text messages,
  **Neighbors** unless they leave out repeating, and **Ping** and **Manage**
  always. A node that has advertised nothing leads with **Identify**.
- **Add to Peers**, for a node this phone has heard of but not saved.
- **Strip.** **Heard**, **Route** (which opens the Route screen), and
  **Distance** with a north-up bearing arrow. Distance is measured from the
  phone when location access was already granted, else from the companion
  radio's fix; the page never asks for access. Unknown values show a dash.
- **Map** of the reported cell, with when and how precisely it was reported.
  Tapping it opens the Map tab on the node.
- **Notifications.** **Messages** (when a conversation exists) and **Next
  Time Heard**.
- **About.** The address, **Capabilities**, and **Advertised**, with a
  refresh control that asks the node again. A signature that is missing and
  unauthenticated, or that fails, is called out here.
- **Clear Messages…** and **Remove Peer…**.

The bar carries a favorite star and **Share**, which opens the QR code, the
link, **Copy Link**, and **Share…**. Tapping the address row copies the plain
address and shows **Address copied** briefly; the row shows the address in
groups of four.

**Ping** opens a sheet that sends at once and shows the elapsed time until a
reply. A reply shows the round trip, the hops, and the path, with a signal
reading on each leg: the phone's own reception for the leg into the phone,
and the Trace Signal readings for the rest. No reply draws an X across the
line and says **No reply** rather than **Offline**. The sheet offers **Ping
Again** and **Reset Route**, and lists this visit's earlier pings.

The peer page is reached from a peer row in Peers, the Map, or discovery, a
sender identity in a Group Chat transcript, a direct chat's header, and a link.
Returning to chat preserves the draft and transcript position.

When a saved companion radio exposes its own UMSH public identity, that
identity is also represented by exactly one `NodeRecord` and appears in the
Peers list as a peer, in its own section after every other saved peer. Its
page is titled **Companion radio**, offers Ping and Manage, and names the
radio. The record is system-managed: ordinary peer removal is
unavailable while the associated radio remains saved. This does not
make the radio identity the phone's identity or grant infrastructure-management
authority.

Forgetting the radio removes the association and its system-managed protection,
not message history. If the node is still referenced by a conversation or other
durable evidence, it remains as an ordinary peer record. A transparent radio
that does not expose a device identity does not create a synthetic peer.

### Manual path

A manual path is a source route the person chooses for one peer, held for a
chosen time ahead of anything the phone learns. Wireframes D3–D7 in
[mockups](mockups.md) show each screen.

**Route screen.** Reached from the peer page's strip. It shows the path the
next frame takes, **Next send**, **Confirmed** (when the route last carried an
acknowledgment), any regions, **Ask Near This Node**, and **Reset Route**.
While a manual path is held, **Next send** reads **Manual**, **Then flood**
and **Held until** appear, and **Clear Manual Path** replaces **Reset
Route**. The strip's Route cell reads **Manual** too. Clearing returns the
peer to its learned route, or to flooding when none is held, without a
confirmation, since nothing is lost that cannot be re-entered.

**Editor.** **Edit** in the Route screen's bar turns the screen into the
editor, in place, with **Cancel** and **Save**. The path runs between the
fixed endpoints **This phone** and the peer. A new path starts from the
current learned route; an empty one starts with only the endpoints. Hops are
removed with the delete control and reordered by dragging. **Add Hop…**
disappears at 15 repeaters, the most a source route carries. Each hop row uses
the Peer Repeaters row form: the node's name and avatar when this phone knows
it, otherwise **Repeater hint** and a gray hexagon. **Ping Along Path** sends a
traced ping down the unsaved draft and reports the reply. **Then
flood** sets how many hops the frame may flood past the last repeater, from
Off to 15; with no repeaters the row reads **Flood** and the path is direct.
A path with no repeaters saves as a direct path.

**Hold.** **Hold for** is a menu of 30 minutes, 1 hour, 4 hours, 12 hours, and
1 day, defaulting to 1 hour; there is no indefinite hold. **Until** shows the
resulting local time. Editing a
held path restarts the hold from the moment of saving. When the hold ends, the
path stays in place as an ordinary route that the next measured path replaces.
**Manual** and the **Held until** row disappear at that point.

**Add Hop.** A sheet titled for the hop being added, with the path so far as a
breadcrumb, a search field, and two sources:

- **Neighbors** lists what the previous hop reports through Peer Repeaters,
  in the Neighboring Repeaters row form, stale rows faded. For hop 1 the
  previous hop is the companion radio. Any other hop is asked along the path
  already built, and the footer names that path and the listing's age. Opening
  the sheet shows the cached listing and sends nothing; **Refresh** and
  **Load More** each send one request. When the previous hop is known only by its
  hint, there is no address to ask, and the sheet opens on **Known Repeaters**
  with the Neighbors segment disabled.
- **Known Repeaters** lists repeater- and bridge-role nodes this phone knows,
  most recently heard first.

Nodes already in the path are shown but disabled and marked **In path**. When
the peer itself appears among the neighbors, it pins to the top of the list
with **Finish Here**, which ends the path. Choosing any other row appends it
and advances to the next hop with that node's neighbors. **Done** returns to
the editor with every hop added so far.

**Repeater hint entry.** **Enter Repeater Hint…** pushes a field with a
**Base58 Prefix | Hex** segmented control. The control is explicit because a
string such as `a1b2` is valid in both alphabets. A Base58 prefix needs at
least four characters, since three cannot fix sixteen bits. A hex hint is
exactly four digits. A complete pasted address resolves to the node. Below the
field, the canonical **Repeater hint** rendering, the hex value, and any known
node that matches are shown, with **Add** in the navigation bar. When a
four-character prefix spans two repeater hints (about 2% of prefixes), both are
listed, each with its known node or **Unknown node**, and **Add** waits until
the person picks one or types another character.

**Delivery while held.** A held manual path is used for every send to the
peer. A miss does not discard it, and neither does a path learned from other
traffic. A send that misses its ack still falls back to one traced flood, and
the transcript's delivery label says **flooded** when the flood is what was
acknowledged. The next send uses the manual path again.

**Switch prompt.** Suppose two consecutive sends miss on the manual path while
their flood fallbacks are acknowledged and trace a path. Then the conversation
presents a half-height sheet, **Switch to the learned path?** A single such
miss is enough when the phone has moved significantly since the path was
saved. A learned path that wins only on score, while the manual path is still
acknowledged, never prompts. The sheet compares the
two paths, each with its hop count, its repeaters, and its recent ack record.
**Use Learned Path** clears the manual path and installs the learned one.
**Keep Manual Path** leaves it in place and suppresses the prompt until the
path is edited. The prompt appears at most once per saved path.

**Persistence.** A manual path and its hold are stored with the peer and are
reinstalled when a mesh session for the identity starts, since the routing
layer keeps routes only in memory. The override belongs to the phone's routing
layer alone; a companion radio sending on its own behalf does not honor it.

### General node detail

The header shows local mnemonic alias, advertised name, role, and capabilities. The
Identity section shows the complete fixed-width Base58 address. If only a hint
is available, it instead shows **Node hint** using the verified-prefix/`*`
algorithm. Primary actions are capability-driven:

- **Message** for text-capable nodes;
- **Open room** for chat-room nodes;
- **View data** for supported sensor/CoAP resources;
- **Manage** only when authorization and implemented management operations are
  known; and
- **Save Peer**, or rename and favorite one already saved.

When the node is a known directly addressable peer, this content is presented
through the peer page rather than as a second competing detail screen. Sensor,
repeater, bridge, and room-specific sections extend the same underlying node
record.

Sections include Identity, Activity, Location, Routing, Services, and Advanced.
Unknown values are omitted rather than shown as zeros. The complete address, URI, raw
identity metadata, signature status, and route diagnostics live under
Identity/Advanced.

### Sensor/resource detail

The first version should support a generic resource list and value/history
presentation rather than inventing a dashboard for every sensor. Each value
shows source node, observation time, units, and staleness. Control/write actions
name the target and require confirmation when consequential.

### Repeater/bridge detail

Show role, supported regions, last observed time, and route evidence. Avoid a
consumer-style signal-strength score. Administrative controls appear only after
the node and authorization scheme support them; ordinary observation does not
imply permission to manage infrastructure.

Configuring a repeater the user physically has is a different path with a
different basis for authority: device setup in Settings connects to it locally
over Bluetooth, gated by that device's own pairing. Nothing there extends to a
node observed only through the mesh, and this screen does not link to it.

## Groups

Reached from **Groups** in Settings, whose row carries the joined count. This screen is membership, not a directory: everything in it is a key
this phone holds, and nothing heard on the air can add to it.

### Group badge

A group's badge, and the title shown beside it, follow [Group Badges and
Titles](../group-badges.md).

### Group list

The list holds the groups this identity is in, with no section
header—everything listed is joined, which the screen title already says. Each
row shows the group's badge, its title, a type label (**Built-in**,
**Public**, **Private**), and the two-octet group hint in monospace. A muted
group carries a bell-slash glyph with a text equivalent for VoiceOver.
Swiping a row offers to leave, confirmed. The Public group and `EMERGENCY` come
first, in that order; every other group follows, oldest first.

The list is the phone's membership alone. The companion radio's own groups
are managed apart from it and never appear here.

Leaving a group removes its messages from this phone. A public group can be
joined again by its name; a private group's key is deleted, so joining it again
needs a new invitation.

The Public group and `EMERGENCY` are joined on first run with notifications
off. They are the groups a new user is expected to be reachable on, but neither
should announce itself before the user has a reason to care. A group the user
joins or creates starts with notifications on.

Either may be left, and the key survives so re-joining needs no
invitation—but a group the user has left never appears in this list again.
Leaving is a decision, and re-offering it here would make the tab an argument
rather than a
statement of what the user is in. The standing offer belongs in the join sheet,
where the user has already come looking.

The toolbar's add menu offers **Join Group…** and **New Private Group…**,
and its trailing position on a group's own screen is the standard system
share control.

### Join group

One entry point covers both ways in. The field accepts a public group name or
a pasted `umsh:gs:` / `umsh:gk:` invitation, and the same staged behavior
applies as every other URI import: parse locally, preview, confirm.

A **Suggested Groups** section lists any standard group the user has left,
as a one-tap re-join. This is the only place the app raises them again.

The preview names the kind—**Public Group** or **Private Group
Invitation**—and states the security meaning plainly: a public group's name is
not a password, and a private key makes its holder a full member who can also
send as any other member. Joining `EMERGENCY` additionally describes how its
traffic behaves.

The canonicalized name is never shown. It decides which group a name reaches,
but it is key-derivation machinery, and surfacing a lowercased form beside the
name the user wrote reads as a bug rather than a fact. Public group names are
shown the way they are written; capitalization simply does not matter,
invisibly.

A key the phone already holds turns the action into **Update Local Details**
rather than creating a second group. A different group already using the
same name is called out before the button becomes available; the two are
distinct groups and messages never cross between them.

### Group detail

Leads with the group itself—name as written, type, group hint, and join
date—then local details, and ends with **Leave Group**. The key is not shown: it is
not something to read, and the invitation is the way it leaves the phone. **Alias** is the local override; it takes display precedence
everywhere but never changes the group's own name, exactly as a peer alias
behaves, and it is what travels nowhere when the group is shared.

Where the protocol fixes a group's behavior, the screen states it instead of
offering a control the user could contradict. The Public group and `EMERGENCY`
show their hop ceiling as a value—five without a region code, seven with
one—rather than as a picker, and a **How This Group Works** section
describes what the group does.

That section is written as fact, not instruction. The app applies every one of
these rules itself, so the user has nothing to comply with and must never be
addressed as though a message could be sent the wrong way: "All traffic here is
unencrypted", not "Messages must be unencrypted". A hop recommendation arriving
in an invitation for one of these groups is ignored for the same reason, and
is not passed on when the group is shared again.

Sharing is the standard system share control in the trailing toolbar position,
not a row in the form. It opens a sheet with a QR code and URI. A public group shares only its name. A
private group's invitation is key material, and the sheet says so where the
invitation is, not only on the way in. The name travels written as it is
read—`umsh:gs:Trail%20Crew`—and canonicalization happens after
percent-decoding on the way in, so casing survives sharing without changing
which group is meant.

Leaving is confirmed. A built-in or public group can be re-joined from its
name at any time; a private group's key is deleted with it, and re-joining
needs a fresh invitation from someone still inside.

## Settings tab

Use a native grouped settings list with these sections:

### Identity

**Your identity** opens a page built like the peer page. Mockups are under F
in [mockups](mockups.md).

- **Header.** The avatar, the advertised name, and the complete Base58
  address in monospace groups; tapping the address copies it.
- **Tiles.** **QR Code** (the code sheet shared with Add Peer's My Code),
  **Share** (the system share sheet with the identity link), **Advertise**
  (a check reading **Sent** for a few seconds, no toast), and **Edit Name** (a
  sheet with **Save**).
- **Announcements.** **Discoverable**, the **Beacon** and **Identity**
  intervals, and **Share location** with **Precision** while it is on.
- **Key.** The private key reads **This iPhone**; **Erase Identity…** and
  **Start Over…** follow, each behind its own confirmation.

Private key bytes are never shown or copied.

### Radio

**Companion Radio** opens one page, pushed from Settings or presented from the
toolbar radio control. Mockups are under G in [mockups](mockups.md).

- **Header.** The board photo, or a generic radio glyph when the model is
  unknown; the name and model; the status with battery and its age when the
  reading is from an earlier link. Its buttons follow the state: **Disconnect**
  and **Forget** when connected; a Connect, Sync, Ready step indicator with
  **Cancel** while connecting; **Stop Waiting** and **Forget** while waiting;
  the reason with **Reconnect** and **Forget** after a failure.
- **Manage Device**, **Mesh radio** (the profile name, frequency and
  modulation, transmit limit, and **Saved for restart**), **Offline
  assistance**, **Radio identity**, and the **Radio ID** appear only while
  the radio is attached.
- **Maintenance.** **Choose Another Radio**, **Restart Radio…**, and
  **Factory Reset Radio…**, each a separate action.
- With no radio, **No Companion Radio** and **Find a Radio**.

The page shows no host identity and no claim action. A refused claim reads
as a failed connection.

### Devices

A single **Set Up a Device** row opens the device-setup sheet. It is the entry
point for configuring any nearby UMSH device over its local control
interface—a repeater or a tracker.

Device setup is a foreground session and is deliberately unlike the companion
binding:

- it runs on its own Bluetooth session, concurrent with the companion
  connection, and neither interrupts the other;
- it never claims the device for this phone, so the device's existing host
  identity, filters, and queued traffic are left alone;
- nothing is remembered between visits—no saved device list, no automatic
  reconnection, and a dropped link ends the session with **Connection lost**
  and a retry rather than a background wait; and
- the device's own Bluetooth pairing still gates every connection.

The sheet asks what the device is for before it looks for one: **Set up a
tracker**, **Set up a repeater**, or **Change a device's settings**. The goal
comes first because it decides the rest—which devices can serve it, which
settings a person should be asked about, and which the role itself answers.

The two setup goals present a short sheet rather than the full editor. The full
editor is reached from the sheet, but only after the write.

#### What each goal decides

A goal decides what it can from context and asks about the rest. Assumed values
are not recited back—a goal named "set up a tracker" already says the device
will not forward—with one exception, the radio profile below, whose failure
mode is silent.

| | Decided | Asked |
|---|---|---|
| **Tracker** | forwarding off · radio on · role Tracker · mobile · the phone's time zone · the clock, on apply | name · discoverability · positioning policy · announcements · radio profile |
| **Repeater** | forwarding on · radio on · role left derived · stationary · the phone's time zone · the clock, on apply | name · forwarding policy · discoverability · positioning policy · announcements · radio profile |
| **Change settings** | nothing | everything the device supports |

Setup is not monitoring: a setup sheet carries no live readouts, no
find-this-device, and no battery. Those belong to the editor reached afterwards.
The positioning **policy**—receiver, disclosure, precision, clock trust—is a
decision and appears; the fix, satellite count, and coordinates are readings and
do not.

#### Radio profile

Putting a node on a mesh means putting it on the mesh's profile, and the one
profile the phone can be sure of is the one its own radio is using. A setup
sheet copies it, reduced to what the target device accepts, and shows the result
as a single row naming the profile and its numbers—including transmit power,
so copying a handheld's power onto a mast-mounted repeater is visible and
correctable. The row pushes the preset picker and the manual PHY fields.

It sits at the foot of the sheet rather than the head. It is shown because its
failure mode is silent, not because it is the first thing to decide—the sheet
opens on the device's name, which is the question only the operator can answer.

With no companion radio attached, or one that reported no modem settings, the
row asks instead of guessing, and answering it is what releases Apply. When
there is also nothing safe to offer—the device would not report the modem
settings a profile has to set—the device is left on the profile it already
had, and the row says so.

#### Goals a device cannot serve

A goal is refused only when the device cannot do the thing being asked of it,
and the refusal happens as the device attaches, with the reason and a way back
to the list. A tracker needs its own node identity and a way to announce it. A
repeater needs to be able to forward, and to have reported what its forwarding
policy currently is—a policy that cannot be read is one a sheet must not
overwrite.

Everything else degrades and says so in a line at the top of the sheet: a device
with no receiver, one that cannot be told a role, or one that keeps no clock is
still set up in every other respect.

The scan list marks the phone's own companion radio and does not offer it for
setup, because the companion connection already holds it. Devices are listed in
the order they were first heard, and appear and disappear with an animation: a
list of things in the room should not rearrange itself, and a name arriving on a
later advertisement should not move the row it names.

The editor states whose device it is—**Not configured**, **This phone**, or
**Another host**—as information, not as a gate. A setup sheet reduces that to
the one case worth interrupting for: a device that is another phone's companion
radio. It groups device name, radio profile and PHY parameters, advertised
identity, and repeater policy. The whole editor is applied as one operation: the
radio is disabled first and re-enabled last, the device saves, and the app reads
the saved settings back before reporting success, so what is confirmed is what
the device will boot with. A field the device reports back differently is named
rather than quietly accepted.

A device accepts its configuration whole. Settings a device advertises a
capability for but will not report are still written, from this sheet's values,
because the write is all-or-nothing—the interface says so rather than
promising they are left alone.

#### Finishing a setup

Applying a setup sheet is two exchanges—the configuration, then the clock,
which is written live because a saved epoch comes back arbitrarily wrong—and
they are reported as one result. Apply raises a modal that says what it is doing
and cannot be dismissed while the write is in flight, then resolves in place:

- **success**—a congratulation naming what was set up, a **Save to Peers**
  row, **Review all settings**, and **Set up another device**;
- **success without the clock**—the same, plus a line saying the clock did not
  take, because the device is set up and the retry is one tap away in the
  editor;
- **reported differently**—not a congratulation. It names the field and says
  to read the device again before relying on it; and
- **the write did not land**—the modal goes away and the sheet behind it
  carries the reason, so the operator can correct and retry without dismissing
  anything first.

Save to Peers is offered here rather than before the write, because the device's
advertised role is only certain once it has been set. **Review all settings**
opens the full editor over the same draft. **Set up another device** returns to
the goal chooser, not the scan list, since the next device may be a different
kind of thing.

#### Device identity

A device that exposes its own UMSH identity offers it through the same node
identity screen every other node uses—complete Base58 address, canonical
hint, and shareable QR—not an abbreviated hint on the editor. A device that
exposes no identity says so rather than showing an empty row.

That screen offers **Save Peer**, which records the node locally so it can be
found in Peers afterwards. Saving is local only: nothing is transmitted to the
node, and it is not registered for messaging. This
is the one durable trace a setup session may leave, and only when the user asks
for it.

#### Advertised identity

Role and mobility are separate questions from forwarding. A role left as
**Derive from what it does** lets the device present itself honestly—a
forwarding node advertises as a repeater and anything else as a tracker—and
the editor states the resulting role in place rather than making the user infer
it. An explicit role is advertised verbatim, so a mobile repeater and a
stationary tracker both remain expressible.

The repeater goal chooses to leave the role derived, so what the device says it
is cannot drift from what it does. The tracker goal names the role, because a
tracker that stops moving is still a tracker.

#### Repeater policy

Repeater settings appear only for a device that can forward:

- whether the device forwards other nodes' traffic: never, always, or
  *adaptive*, only where no other forwarder is heard;
- the **routing regions** it relays for;
- which region, if any, is applied to traffic that arrives untagged; and
- minimum signal and quality thresholds below which nothing is relayed.

A routing region is a routing domain, not an RF band plan, and the interface
must never present the two as one choice: a region scopes how far a flood
travels, while frequency and modulation live in the radio profile. Regions are
entered as a short code, a region name the local mesh has agreed on, or a raw
code, and are always displayed with that code—`SJC (0x7853)`—because the code
is what appears in a capture or on another node. A short code is displayed
uppercase whatever case it was typed in; a name keeps the capitalization the
operator gave it. Case is not part of a region's identity, so a region typed
again in a different capitalization respells the entry it matches rather than
joining the list twice. An empty region list forwards traffic from every region, which
is a different statement from forwarding nothing; the interface says which one
is in effect.

The default-region choice includes an explicit **None—don't tag**, so tagging
untagged traffic is opt-in. Only a region already in the forwarding list can be
chosen, which keeps a device from advertising a region it does not relay.

Adopting a device as this phone's radio is not part of device setup. It belongs
to the companion radio screen, which is the one place that decision is made.

### Routing

The hop limits this phone puts on what it sends: **Messages and requests** and
**Beacons**.

### About

The app version and build, and a link to umsh.dev.

### Notifications and privacy

- message preview privacy;
- per-kind notification defaults;
- background/offline-assistance explanation;
- location and camera permission links; and
- blocked nodes.

### Data and diagnostics

- local storage summary;
- export diagnostics with a redaction preview;
- packet/radio log for expert troubleshooting;
- protocol and app versions; and
- feature/capability matrix.

Diagnostics should use exact protocol language and preserve evidence. Sharing a
diagnostic package must preview whether keys, message bodies, public addresses,
locations, or device identifiers are included and redact secrets by default.

### Settings overview layout

The Settings tab is a native grouped list, not a dashboard. Mockups are under
L in [mockups](mockups.md). The first two rows are the current identity and
current radio because they determine whether the app can participate:

1. **Profile card**—avatar, advertised name, and **Your identity**; opens Your
   Identity.
2. **Radio**—the radio's name over a status dot and **Connected · 78%** (or
   the truthful state); opens Companion Radio.
3. **Set Up a Device**—configuring any other nearby UMSH device, which is a
   separate activity from choosing the radio this phone uses.
4. **Groups** with the joined count, **Routing**, and **Region Database**
   with its version.
5. **Diagnostics** and **About UMSH**.

Destructive identity and radio actions appear only inside their respective
detail screens, never on the Settings overview.

## Import preview sheet

The sheet title reflects the decoded type: **Node identity**, **Private group
invitation**, **Public group**, or **UMSH resource**. It includes:

- human-readable target;
- complete Base58 address, canonical rendered hint, or concealed full group
  key where relevant;
- security meaning in plain language;
- signature and freshness state;
- metadata/routing recommendations; and
- conflict or duplicate information.

The confirmation button names the result: **Message**, **Save Peer**, **Join
group**, or **Open resource**. **Cancel** is always available. Scanning never
adds state before this sheet.

## Sharing on iOS

Use the system share sheet for public identity and URI sharing. A QR sheet adds
brightness-friendly presentation, a readable type label, complete Base58 address, and
Copy/Share actions. Private group invitations require a disclosure before the
share sheet. Identity sharing defaults to signed public metadata without
location.

Import previews do not place a decorative key glyph above the content. A key
icon can be mistaken for unlabeled key material or an action. The navigation
title states **Private group invitation**, while the actual shared key appears
only in the labeled invitation-details section using the protocol's canonical
key presentation.

## iPad behavior

Chats, Peers, and Groups use a two-column split when space permits: list or
sidebar on the leading side, selected detail on the trailing side. Settings may
use a grouped sidebar and detail. Preserve visible selection and support
keyboard navigation, context menus, drag-and-drop of UMSH URIs, and multiple
window widths.

Do not create iPad-only product concepts. An operation available on iPad must
remain reachable on iPhone through the corresponding navigation stack or
sheet.

## Platform references

The native structure should be reviewed against Apple's current Human Interface
Guidelines, especially [Designing for iOS](https://developer.apple.com/design/human-interface-guidelines/designing-for-ios/),
[Tab bars](https://developer.apple.com/design/human-interface-guidelines/tab-bars),
and [Split views](https://developer.apple.com/design/human-interface-guidelines/split-views).
