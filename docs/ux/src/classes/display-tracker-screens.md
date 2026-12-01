# Display Tracker Screens

A display tracker's screen exists so that the small set of things a user must
be able to do without a phone are visible while they do them. This page defines
the screens a display tracker presents, what each one shows, and where each
setting lives.

The navigation intents used here are defined in
[Actions and Navigation](../interaction-model/actions-and-navigation.md#display-tracker-navigation).
Display lapse, input gating, and power-off are in
[Power and Attention](../interaction-model/power-and-attention.md#display-attention).

## What the device owns locally

With no phone present, a display tracker should let its user:

- read the device's own node address, and show it as a QR code when the panel
  can carry one;
- turn Bluetooth on and off, and open a pairing window with its PIN visible;
- turn WiFi on and off, and select an already configured network where supported;
- turn the GNSS receiver on and off, and choose whether position is shared;
- choose whether the device forwards frames;
- check in on demand;
- read the current position and altitude;
- read what the radio has been doing;
- read the firmware version; and
- read recent Group Chat messages.

Everything else—maps, history, contacts, composing text, bulk
configuration—stays on the phone, per
[Put the richest available interface in charge](../principles.md#put-the-richest-available-interface-in-charge).

## Screen hierarchy

```text
Home                card; Select checks in
Position            card
Identity            card; Select alternates QR code and address text
Messages            card; Select enters the message list
Settings            card; Select enters
    Bluetooth       Select enters       >
        Bluetooth       toggle          switch
        Start pairing   action
        Clear bonds     action, confirmed   count >
    GNSS            Select enters       >
        GNSS            toggle          switch
        Share location  toggle          switch
    Radio           Select enters       >
        LoRa            toggle          switch
        Forwarding      value           OFF / ADAPTIVE / ON (ADAPT on OLED)
        Statistics      Select opens    >
    WiFi            Select enters       >
        WiFi            toggle          switch
        Saved networks  Select opens    >
    Motion wake         toggle          switch
    About               Select opens    >
```

The third column is what the row shows at its right edge; see
[The right-hand column](#the-right-hand-column). Each list's way out is its
title bar rather than a row; see [The title bar is the way out](#the-title-bar-is-the-way-out).

Each level wraps. Next and Previous walk it, and Select does whatever the
highlighted entry defines.

### Motion wake

Motion wake appears on the T-LoRa Pager and defaults on. A screen-up pickup can
wake a fully dark display; movement does not extend its active or dim timeout.
The wake range reaches 45° when the keyboard is lower than the screen, as when
reading in your hands. Sideways and opposite-direction tilts retain a 30° limit.
Small vibrations are filtered before waking; an exceptionally slow pickup may
not create enough movement to qualify.
Turning the setting off cancels pending automatic wakes. It uses the same local
toggle persistence rules as the other switches. Other boards omit this entry
until their sensor and mounting orientation are qualified.

### WiFi

WiFi appears only on boards with station support. The radio toggle changes
power without forgetting credentials; while on, the device joins a saved
network by itself. Saved networks lists only configured profiles, with a check
mark at the right edge of the network in use. Select joins that network and
stays on it; with WiFi off it does nothing. An empty list says
`No saved networks` under its title bar. Adding a network or changing its
password uses device management from a phone or computer.

The status bar's widgets occupy space from the right, ahead of the title.
Battery and charging retain their corner; WiFi appears beside them while
enabled. A full fan means associated, a small fan means joining or looking
for a network, and a crossed fan means on but joining nothing. Turning WiFi off removes its icon. The icon
describes the WiFi link, not Internet or bridge availability. Only visible
indicators consume width: an absent battery body or charging bolt leaves no
reserved slot, and the remaining icons shift right. Bluetooth sits to the left
of WiFi, or beside the power indicators when WiFi is off, and the position
glyph sits to the left of whichever of those is showing. Lower-priority
widgets are omitted if they cannot fit.

### The right-hand column

Every row in a list answers, at its right edge, the one question worth asking
before pressing Select. The answers are right-justified so that they line up
with each other down the panel: what a setting is set to, and where a press
would go, are each read by scanning one edge rather than by reading every row
to its end.

| Right edge | Meaning |
|---|---|
| `>` | Select opens another screen; nothing changes yet |
| Switch | A setting that is on or off, and which |
| Word | A setting with more than two values, and which one it holds |
| *nothing* | Select performs this now |

**`>` is a promise that nothing has happened yet.** Three different screens sit
behind it—a submenu's list, a reading page, a destructive action's
confirmation—and the difference between them does not matter at the moment of
the press. What matters is that there is another step in which to think better
of it. A row may say something just ahead of the mark when it changes the
decision: Clear bonds shows how many bonds there are.

Its absence is the other half of that promise: an action with no mark happens
on the press. That is the distinction this list actually has to carry, so it is
the line the mark is drawn along—not the shape of what comes next. Teaching a
second mark for "a page rather than a list" would spend the user's attention on
a difference they will see for themselves a moment later, and blur the one they
need in advance.

A setting shows its state instead, because it goes nowhere and the state is the
whole reason to walk to it. An on/off setting draws a switch: a filled pill with
its knob at the right is on, an outlined pill with its knob at the left is off.
The shape says *switch* before the state is read, which a bare `on` or `off`
does not. A setting with more values names the one it holds, in small capitals
on a filled chip the height of a switch: Forwarding reads `OFF`, `ADAPTIVE`, or
`ON`, with `ADAPT` where the chip is narrow. A board that cannot report a state draws nothing rather than guessing.

Where a row is too narrow for both, the **name** gives way. A truncated label is
still recognizable; a missing mark is simply absent, and its absence means
something specific.

**The top level is a set of cards; every level below it is a list.** At the top
there is nothing to compare an entry against, so each one takes the whole panel
while the cursor is on it: Home answers what the device is doing, Position
where it is, Identity gives its address, and Settings shows its own symbol,
named where the panel has room. Below the top an entry is one row among its neighbors, and reading one
takes a Select, which opens its page.

**A doorway shows nothing but where it goes.** Settings has no content of its
own, and a card that summarized what was behind it—rows of labels and their
states—read as the list one Select away rather than as the way to it.

**Every card ends in a footer.** At the left, page dots: one per card the board
shows, with the current one drawn wider or filled. They say how many cards there
are and which one is showing, so a user walking a wrapping row of whole-panel
screens knows when they have come round. At the right, the board's Select
gesture and what it does on this card—*Check in* on Home, *Open* on
Settings—and nothing at all on a card where Select does nothing. The gesture is
drawn for the controls the board has: two dots for a one-button board's double
press, a ring with a center dot for a center press. A footer that named a
gesture the device does not have would be worse than none. Lists carry no
footer: the right-hand column already says what Select would find, and the rows
are worth more as rows.

**Reading in place is a property of the level, not of the entry**, and the top
level is the exception rather than the rule. A submenu that answered a question
the moment the cursor crossed it would make walking the list a way of asking
questions—and would spend the whole panel on whichever entry the user happened
to be passing through on the way to another. Statistics is the case that makes
this concrete: it belongs to Radio, so it is a row there, and its counters are
one Select away.

Walking still never changes anything, which is what makes it safe to explore a
device whose entire input vocabulary is three gestures. Opening a reading page
changes nothing either; any press dismisses it, back onto the entry it was
opened from.

**Home is home.** It is where boot lands after the splash, where a completed
action returns, and where a display lapse sends the user back to. It is always
enabled.

**A board enables the subset it can perform**, and navigation skips the rest. A
board with no GNSS shows neither a Position card nor a GNSS submenu; a board
with no bond storage does not show Clear bonds. A submenu whose entries are all
disabled is not shown at all, rather than opening onto a title bar with nothing
under it.

### The title bar is the way out

On every list, the status bar at the top is the level's Back entry. It names
the level after a left chevron, and the cursor reaches it like any entry: one
Previous from the first row. Selecting it leaves the level. A way out drawn as
a row would spend one of a handful of rows on the same thing on every list;
drawn as the title, it costs nothing, and the chevron beside the name says
where a press on it goes.

Entering a list highlights its first row, so Next walks the list and one
Previous reaches the bar; highlighting the exit of a screen the user just asked
to enter would waste the press that got them there. On a board with a Back
control, the gesture does exactly what selecting the bar does—the bar is what
makes the way out discoverable, and the control is what makes it quick.

Reading pages and the confirmation carry the same chevron and title, but there
the bar is a label: any press leaves a reading page, and the confirmation's
choices are its own.

### Text

Text is set in proportional fonts, with a regular face for rows, a bold face for
titles and values, and large digits for the clock and the pairing PIN. A row's
budget is its width in pixels, not a count of characters: a narrow label fits
more letters than a wide one, and a label that would run into the right-hand
column ends with `...` instead. A character the panel's fonts cannot draw shows
as a placeholder mark rather than vanishing, so a name with one in it still
reads as having something there.

### Showing the highlight

The highlighted entry is drawn inverted: the panel's foreground and background
swap across the whole width of the row, including the space either side of the
label, so the highlight reads as a solid bar rather than as emphasized text.
A frame showing a list inverts exactly the entry the cursor is on—a row, or the
title bar when the cursor is on the way out—and the two choices on a
confirmation page use the same inversion. A frame showing a card or a page
inverts nothing at all. The full-width bar means one thing—the cursor is
here—and it is worth spending nothing else on, because a second meaning would
cost it that one. A switch, a value's chip, and a notice are filled shapes too,
but each has its own size and place: the first two sit at a row's right edge
and draw in reverse inside the cursor bar, and a notice appears only over Home,
which has no cursor.

Inversion is chosen because it survives everything these panels do badly. It
needs no color and takes no width from a row that is already narrow; it is
legible on a monochrome OLED at a glance and on a bistable panel with no
backlight. A caret or a leading marker asks the user to find a small mark, and
on a board showing one entry at a time it asks them to find it with nothing to
compare it against.

The highlight is also the contract for Select. It must be on the panel, and on
e-paper it must have finished refreshing, before a Select is accepted; see
[Respect latency and persistence](../principles.md#respect-latency-and-persistence).

### Showing that the list continues

A list longer than the panel must show that it continues. The panel
technology decides how:

- **An OLED clips the overflowing row.** It draws the row past the last
  complete one cut off by the panel edge, so a partial row of text hangs over
  the bottom.
- **E-paper and LCD panels draw a scroll bar.** A dotted track down the right
  edge with a solid thumb sized to the visible fraction and placed at the
  current position.

Every list on a board uses the same idiom, including the message history. Two
overflow idioms in one product teach the user to read neither.

The clipped row costs nothing horizontally, which is what recommends it on a
128-pixel panel already short of width; a scroll bar takes a column away from
every row on the screen to say something about the list as a whole. What the
bar buys is extent: it says how much list there is and how far through it you
are, which a clipped row cannot. The larger panels can spare the width, and the
OLEDs cannot.

Whichever is used, the highlight never lands on a partly drawn row. Moving onto
an entry scrolls the list far enough to draw that entry complete, because
[the displayed state must be the state the next input operates on](../principles.md#respect-latency-and-persistence)
and a Select against a row the user can only half read is a guess.

The top level shows one card at a time and has no list on screen to overflow.
Its page dots carry the extent instead.

### What Select does

| Entry kind | On Select |
|---|---|
| Card | The action its footer names, or nothing |
| Reading entry, below the top | Open its page; any press dismisses it |
| Submenu | Enter it |
| Toggle | Flip it and stay on the entry, showing the new state |
| Value | Step to the next value and stay on the entry, showing it |
| Action | Perform it, return home, and report the outcome |
| Destructive action | Open a confirmation that defaults to Cancel |
| Title bar of a list | Leave this level |

A setting stays put deliberately. Its whole result is a state the user is
looking at, and returning home would hide the evidence that the press worked.
An action has no such state, so it returns to Home and reports what happened
there as a transient notice.

## Boot splash and About

At startup, the first frame is the full-width UMSH logo with the firmware
version centered below it. The logo preserves its proportions: 128×30 pixels
on a 128×64 OLED, 200×47 pixels on a 200×200 e-paper display, and 480×112
pixels on the Pager's 480×222 LCD. The logo and
version form one vertically centered group. Long development versions wrap
over up to three lines; an unusually long version ends with `...` when needed.

The splash remains visible for approximately two seconds after the initial
display refresh completes, then gives way to Home. A navigation gesture
dismisses it early and is consumed, including when the gesture starts during
the splash and finishes after Home appears. Power-off remains available.
An in-progress e-paper refresh completes before the replacement frame is
drawn. Ordinary display wake does not replay the splash.

**Settings > About** opens the same logo and version frame. About has no
boot timer: any delivered navigation gesture dismisses it back to the
About entry, and normal display attention still applies. OLED dims and turns
off on lapse; e-paper returns to Home. The next wake starts at Home.
Existing wake-before-navigation behavior, pairing and alert holds, and
notice/alert/shutdown interruptions still apply.

The splash and About contain only the logo and version. They are exceptions
to the normal status bar and footer rules.

## The status bar

Except for the splash and About, every frame—card, list, page, message, and
confirmation alike—carries the same status bar across the top: at the left,
what the frame is, and at the right, glyphs for the states the user needs at a
glance.

On a card the left side is the card's icon and its title. Home and Identity
take the device name as their title, because on those two cards the name
answers the question the card is for: which device this is, and whose address
is showing. The other cards take their own names. On a list or a page it is a
left chevron and the title of the level or page. Spending the bar on where the
user is, rather than on the name everywhere, is what lets a list do without a
title row.

| Glyph | Shown when |
|---|---|
| Battery body | A charge level is known; see [battery rules](../interaction-model/status-and-feedback.md#battery-indication) |
| Bolt or plug | The pack is on external power |
| Bluetooth | Bluetooth is advertising or has a connected host |
| WiFi | WiFi is on |
| Position | The GNSS receiver is enabled |

The Bluetooth glyph is absent when disabled or suppressed by a wired host;
the position glyph is absent when the receiver is off. This looks like a contradiction of
[show only what departs from nominal](../principles.md#show-only-what-departs-from-nominal),
and is not: these are modes the user switches from this menu, and their off
states are precisely what explains a phone that cannot find the device or a
check-in with no coordinates in it. A glyph the user can turn off is not
chrome.

The position glyph is a crosshair in two forms: an open center while the
receiver is searching, a filled center once it holds a fix. That is an honest
distinction and the one a user waiting on a position actually wants. Its form
changes only when a fix is gained or lost, so an e-paper panel refreshes it no
more often than that.

The Bluetooth symbol gains side dots when a host is connected, including when
its session is attached. During an open pairing window, emissive panels blink
the symbol between normal and inverse colors every half second. E-paper holds
the inverse symbol steady to avoid repeated refreshes. Inversion keeps the
symbol legible and the surrounding bar stationary; the pairing PIN remains
steady. On a panel with rows to spare, Home also names the host's session state
in text.

## Home

It says which device this is, answers what it is doing right now, and stays
quiet when the answer is "the usual".

- The device name in the status bar and the node hint on the card, together.
  The name is what the user calls it and the hint is what the mesh calls it,
  and the pairing is what lets someone confirm that the device in their hand is
  the one on their phone screen. Render the hint canonically, `*` and all; see
  [Render addresses and hints canonically](../apps/mobile-guidelines.md#render-addresses-and-hints-canonically).
- The current time in large digits, when the device knows it, with the hint
  beside it. A device with no clock shows no clock at all rather than a
  placeholder, and gives the hint its place.
- The pairing PIN, in the same large digits, for as long as a pairing window
  is open. The PIN takes the whole card while the window lasts. A window opened without a PIN says so, and a
  locked-out pairing says that instead.
- Below a divider, what the device is doing: the number of repeaters heard in
  the last hour, the receiver's state while GNSS is on, and the count of
  queued frames when there are any. A panel with rows to spare gives each its
  own line and adds anything else that departs from nominal—a connected host,
  suppressed advertising, the battery. A 128×64 panel fits one line of counts,
  each behind a small icon, and leaves the link to the status bar's glyphs.

Select checks in: it sends an advertisement immediately and returns a notice
saying the request was accepted. It does not claim the advertisement was heard.
Giving the home screen's Select the device's frequent, non-destructive action
is [make the primary action easy and safe](../principles.md#make-the-primary-action-easy-and-safe)
applied directly. The cost of firing it by accident is one frame of airtime,
and a gesture begun against a lapsed display is consumed by the display anyway.

A notice is a bar across the foot of Home: a check mark and a few words for an
action that went through—"Check-in sent", "Pairing open", "Bonds
cleared"—and the words alone for one that did not. It covers the foot of the
card and leaves the clock and hint above it readable while it shows.

## Position

Where the device is, on boards with a receiver. The card says one of three
things:

- With the receiver off, that GNSS is off.
- With the receiver on and no fix, that it is searching, and how many
  satellites are in view when that is known.
- With a fix, latitude and longitude in decimal degrees to five places, each
  with its hemisphere letter, and under them the altitude, the number of
  satellites in use, and the estimated accuracy, each when known. A panel with
  room adds whether the fix is 2D or 3D.

No fix means no coordinates—never the last known position presented as the
current one.

## Identity

The device's address, for another device to take. The status bar names the
device, so the person reading the card knows whose address it is.

Where the panel can carry a scannable symbol, the card is a QR code of the
device's `umsh:n:` URI, filling as much of the panel as it can. The QR code is
then the point of the screen: it exists so another device can take the address
off it, and a phone camera is the only thing that needs to read the address in
full. Select alternates the symbol and the address text on a panel that can
render both but not at once.

Otherwise the card is the complete 44-character Base58 address as text, in
groups of four characters, centered over four lines. The node hint is never
shown beside it: the address already begins with the hint, and the same
characters printed twice invite comparing two things that cannot differ.

A `umsh:n:` URI carrying a bare address is around 51 characters, which fits a
29-module QR symbol; with its four-module quiet zone that is 37 modules across.
A phone camera wants roughly three device pixels per module, so offering the QR
code takes about 110 px square below the status bar. A 200×200 panel clears
this comfortably. A 128×64 panel does not, and those boards show the address as
text.

## Messages

The most recent text received in the device's groups, with its sender. That
is what the card reads in place, because the newest message is the one a
glance is usually looking for.

Select enters the history, a list of the messages the device has kept, newest
first. It is a list like any other: its title bar is the way out, Next and
Previous walk from newer to older, and Select opens a message to read in full.

A display tracker does not compose. It has no text entry, and the phone owns
replying. Do not offer a canned-reply ladder as a substitute unless the product
has a reason for one, and never present a read message as acknowledged to the
sender.

## Bluetooth

**Bluetooth** turns the radio on and off. Turning it off drops any attached
host, and needs no confirmation for that: nothing is destroyed, bonds survive,
and the host reconnects when the radio comes back on.

**Start pairing** opens a time-limited window and puts the PIN on Home for the
whole of it. The pairing window holds the display awake for its duration,
because an emissive panel that lapses mid-window takes the PIN with it. See
[Pairing, Privacy, and Recovery](../interaction-model/pairing-and-recovery.md).

**Clear bonds** is destructive and confirms. Its row shows the bond count ahead
of its `>`, and the confirmation asks with the same count—"Clear 3 bonds?"—which
is where that number changes a decision. It defaults to Cancel. It clears
companion trust and nothing else: not the UMSH identity, not messages.

The confirmation is the one frame below the top with a footer. Its two choices
are buttons, the highlighted one inverted, and the footer names what Select
would do—*Cancel* or *Clear*—beside the board's Select gesture. A one-button
board also shows its Next gesture at the left, because there the way to move
between the two buttons is not otherwise on the screen.

## GNSS

**GNSS** turns the receiver on and off. It is the largest power decision the
user can make from this menu on most tracker hardware, and the status-bar glyph
is what tells them which way it is set.

**Share location** governs whether position goes out in what the device
advertises. It is a separate decision from whether the device knows where it
is, and the two must not be collapsed into one switch: a user who wants a
position on their own screen without broadcasting it is asking for something
reasonable. Turning GNSS off makes Share location moot but does not silently
change it.

## Radio

**LoRa** enables or disables LoRa transmission and reception using the same
state as `PROP_PHY_ENABLED`. It preserves the frequency, modulation, transmit
power, and Forwarding setting. Local changes update an existing saved
configuration, like the other menu toggles.

**Forwarding** steps through *off*, *adaptive*, and *on*. A device with
forwarding on is acting as a repeater; with *adaptive* it relays only where it
hears nobody else relaying. The menu says what the device does, not what to
call it.

**Statistics** is a page reporting what the radio has done since boot: frames
transmitted and received, frames repeated onward, receptions that went nowhere,
the configured transmit power, and duty-cycle usage. Sample it when a frame is
drawn rather than pushing updates at it, so watching the page costs no extra
panel refreshes.
