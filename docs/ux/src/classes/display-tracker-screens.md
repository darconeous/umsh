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
- turn frame forwarding on and off;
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
Status              reads in place; Select checks in
Identity            reads in place; Select alternates QR code and address text
Messages            reads in place; Select enters the message list
Settings            names itself; Select enters
    Back                                <
    Bluetooth       Select enters       >
        Back                            <
        Bluetooth       toggle          on / off
        Start pairing   action
        Clear bonds     action, confirmed   >
    GNSS            Select enters       >
        Back                            <
        GNSS            toggle          on / off
        Share location  toggle          on / off
    Radio           Select enters       >
        Back                            <
        LoRa            toggle          on / off
        Forwarding      toggle          off / auto / on
        Statistics      Select opens    >
    WiFi            Select enters       >
        Back                            <
        WiFi            toggle          on / off
        Saved networks  Select opens    >
    Motion wake         toggle          on / off
    About               Select opens    >
```

The third column is what the row shows at its right edge; see
[The right-hand column](#the-right-hand-column).

Each level is a wrapping list. Next and Previous walk it, and Select does
whatever the highlighted entry defines.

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
network by itself. Saved networks lists only configured profiles, with `*`
marking the network in use. Select joins that network and stays on it; with
WiFi off it does nothing. An empty list says `No saved networks` and retains
Back. Adding a network or changing its password uses device management from a
phone or computer.

The header's status widgets occupy space from the right, ahead of the device
name. Battery and charging retain their corner; WiFi appears beside them while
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
with each other down the panel: what a switch is set to, and where a press
would go, are each read by scanning one edge rather than by reading every row
to its end.

| Right edge | Meaning |
|---|---|
| `>` | Select opens another screen; nothing changes yet |
| `<` | Select leaves this level |
| `on` / `off` | A switch, and what it is set to |
| *nothing* | Select performs this now |

**`>` is a promise that nothing has happened yet.** Three different screens sit
behind it—a submenu's list, a reading page, a destructive action's
confirmation—and the difference between them does not matter at the moment of
the press. What matters is that there is another step in which to think better
of it.

Its absence is the other half of that promise: an action with no mark happens
on the press. That is the distinction this list actually has to carry, so it is
the line the mark is drawn along—not the shape of what comes next. Teaching a
second mark for "a page rather than a list" would spend the user's attention on
a difference they will see for themselves a moment later, and blur the one they
need in advance.

A switch shows its state instead, because it goes nowhere and the state is the
whole reason to walk to it. A board that cannot report one draws nothing rather
than guessing `off`.

Where a row is too narrow for both, the **name** gives way. A truncated label is
still recognizable; a missing mark is simply absent, and its absence means
something specific.

**The top level is a set of pages; every level below it is a list.** At the top
there is nothing to compare an entry against, so each one takes the whole panel
while the cursor is on it: Status answers what the device is doing, Identity
gives its address, and Settings says only its own name. Below the top an entry
is one row among its neighbors, and reading one takes a Select, which opens its
page.

**A doorway shows nothing but where it goes.** Settings has no content of its
own, and a page that summarized what was behind it—rows of labels and their
states—read as the list one Select away rather than as the way to it.

**A page names itself in a centered, bold title.** Centering is what carries
the distinction: nothing else on any screen is centered, so a centered word at
the top of a panel is already unmistakably a title rather than a row. Weight
reinforces it where the panel can render weight; where the font has no bold
sibling, stamping the glyphs twice a pixel apart thickens every stroke without
costing a second font.

Titles are never inverted. A solid bar means the cursor, and on a page there is
no cursor for it to be on—a title bar with nothing under it reads as a list
whose first row has been picked out, which is exactly what a page is not.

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

**Status is home.** It is where boot lands after the splash, where a completed
action returns, and where a display lapse sends the user back to. It is always
enabled.

**Back is the first entry of every submenu.** Entering a submenu highlights the
entry *after* Back, so one Previous reaches the way out and Next walks the
list; highlighting the exit of a screen the user just asked to enter would
waste the press that got them there. On a board with a Back control, the
gesture does exactly what selecting the entry does—the entry is what makes
the way out discoverable, and the control is what makes it quick.

**Gesture hints name the controls the board has.** The rows at the foot of a
page say how to move and what Select would do from the entry under the cursor,
in the vocabulary of that hardware: a one-button board counts clicks, a board
with a pad names its directions, and neither ever shows the other's wording. A
hint that names a gesture the device does not have is worse than no hint, which
is also why the second row is built from the highlighted entry rather than
picked from a fixed pair—it says *open*, *toggle*, or *check in*, not *select*,
wherever the entry knows better.

**A board enables the subset it can perform**, and navigation skips the rest. A
board with no GNSS does not show a GNSS submenu; a board with no bond storage
does not show Clear bonds. A submenu whose entries are all disabled is not
shown at all, rather than opening onto a list containing only Back.

### Showing the highlight

The highlighted entry is drawn inverted: the panel's foreground and background
swap across the whole width of the row, including the space either side of the
label, so the highlight reads as a solid bar rather than as emphasized text.
A frame showing a list inverts exactly the row the cursor is on, and the two
choices on a confirmation page use the same inversion. A frame showing a page
inverts nothing at all. The bar means one thing—the cursor is here—and it is
worth spending nothing else on, because a second meaning would cost it that one.

Inversion is chosen because it survives everything these panels do badly. It
needs no color, no second font, and no glyph column stolen from a row that is
already narrow; it is legible on a monochrome OLED at a glance and on a
bistable panel with no backlight. A caret or a leading marker asks the user to
find a small mark, and on a board showing one entry at a time it asks them to
find it with nothing to compare it against.

The highlight is also the contract for Select. It must be on the panel, and on
e-paper it must have finished refreshing, before a Select is accepted; see
[Respect latency and persistence](../principles.md#respect-latency-and-persistence).

### Showing that the list continues

A board that draws several entries at once must show when there are more than
fit. Either rendering is acceptable:

- **Clip the overflowing row.** Draw the row past the last complete one cut off
  by the panel edge, so a half-height row of text hangs over the bottom.
- **Draw a scroll bar.** A track down the right edge with a thumb sized to the
  visible fraction and placed at the current position.

Pick one per board and use it on every list, including the message history.
Two overflow idioms in one product teach the user to read neither.

The clipped row costs nothing horizontally, which is what recommends it on a
panel already short of characters per line; a scroll bar takes a column away
from every row on the screen to say something about the list as a whole. What
the bar buys is extent: it says how much list there is and how far through it
you are, which a clipped row cannot. Prefer the bar where the panel can spare
the width, and the clip where it cannot.

Whichever is used, the highlight never lands on a partly drawn row. Moving onto
an entry scrolls the list far enough to draw that entry complete, because
[the displayed state must be the state the next input operates on](../principles.md#respect-latency-and-persistence)
and a Select against a row the user can only half read is a guess.

A board that shows one entry at a time has no list on screen to overflow, and
adds nothing: the wrapping list is the whole affordance, and a permanent marker
saying "there is more" on a screen that is always showing exactly one of
several entries is a row that never changes.

### What Select does

| Entry kind | On Select |
|---|---|
| Reading entry, top level | Nothing, or the one extra action that entry defines |
| Reading entry, below the top | Open its page; any press dismisses it |
| Submenu | Enter it |
| Toggle | Flip it and stay on the entry, showing the new state |
| Action | Perform it, return home, and report the outcome |
| Destructive action | Open a confirmation that defaults to Cancel |
| Back | Leave this level |

A toggle stays put deliberately. Its whole result is a state the user is
looking at, and returning home would hide the evidence that the press worked.
An action has no such state, so it returns to the home screen and reports what
happened there as a transient notice.

## Boot splash and About

At startup, the first frame is the full-width UMSH logo with the firmware
version centered below it. The logo preserves its proportions: 128×30 pixels
on a 128×64 OLED, 200×47 pixels on a 200×200 e-paper display, and 480×112
pixels on the Pager's 480×222 LCD. The logo and
version form one vertically centered group. Long development versions wrap
over up to three lines; an unusually long version ends with `...` when needed.

The splash remains visible for approximately two seconds after the initial
display refresh completes, then gives way to Status. A navigation gesture
dismisses it early and is consumed, including when the gesture starts during
the splash and finishes after Status appears. Power-off remains available.
An in-progress e-paper refresh completes before the replacement frame is
drawn. Ordinary display wake does not replay the splash.

**Settings > About** opens the same logo and version frame. About has no
boot timer: any delivered navigation gesture dismisses it back to the
About entry, and normal display attention still applies. OLED dims and turns
off on lapse; e-paper returns to Status. The next wake starts at Status.
Existing wake-before-navigation behavior, pairing and alert holds, and
notice/alert/shutdown interruptions still apply.

The splash and About contain only the logo and version. They are exceptions
to the normal header, page-title, and gesture-hint rules.

## The header

Except for the splash and About, every frame—menu, message, confirmation,
and transient notice alike—carries
the same header: the device name, and glyphs for the states the user needs at a
glance.

| Glyph | Shown when |
|---|---|
| Battery body | A charge level is known; see [battery rules](../interaction-model/status-and-feedback.md#battery-indication) |
| Bolt or plug | The pack is on external power |
| Bluetooth | Bluetooth is advertising or has a connected host |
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
symbol legible and the surrounding header stationary; the pairing PIN remains
steady. Status also reports the host's session state in text.

## Status

Home. It says which device this is, answers what it is doing right now, and
stays quiet when the answer is "the usual".

- The device name and the four-character rendering of its node hint, together.
  The name is what the user calls it and the hint is what the mesh calls it,
  and the pairing is what lets someone confirm that the device in their hand is
  the one on their phone screen. Render the hint canonically, `*` and all; see
  [Render addresses and hints canonically](../apps/mobile-guidelines.md#render-addresses-and-hints-canonically).
  The header already carries the name on every frame, so a panel short of rows
  may let the header's name stand and give Status the hint alone rather than
  printing the name twice.
- The current time, when the device knows it. A device with no clock shows no
  clock row at all rather than a placeholder.
- Position and altitude in standard coordinates, when there is a fix. No fix
  means no rows—never the last known position presented as the current one.
- The number of repeaters heard in the last hour.
- The pairing PIN, for as long as a pairing window is open.
- Anything else that departs from nominal: a connected host, suppressed
  advertising, a low pack, an error.

Select checks in: it sends an advertisement immediately and returns a notice
saying the request was accepted. It does not claim the advertisement was heard.
Giving the home screen's Select the device's frequent, non-destructive action
is [make the primary action easy and safe](../principles.md#make-the-primary-action-easy-and-safe)
applied directly. The cost of firing it by accident is one frame of airtime,
and a gesture begun against a lapsed display is consumed by the display anyway.

## Identity

A QR code of the device's `umsh:n:` URI, filling as much of the panel as it
can. The QR code is the point of the screen: it exists so another device can
take the address off it, and a phone camera is the only thing that needs to
read the address in full.

The device name belongs here too, so that the person holding the phone knows
whose code they just scanned. On a panel where the symbol takes everything
below the header, the header's name is that answer and nothing is repeated; a
panel with rows to spare names the device again beside or beneath the symbol.
A name that would have to shrink or truncate to fit is not worth the
space—the header still has it.

So the complete 44-character Base58 address is not shown alongside the symbol.
It is what the screen falls back to when there is no room for a QR code the
camera could resolve, and Select alternates the two on a panel that can render
both but not at once. Where the address is displaced by the symbol, the
four-character node hint may stay visible as the part a person can compare by
eye; the full 44 characters are for machines, and a machine is already reading
them.

A `umsh:n:` URI carrying a bare address is around 51 characters, which fits a
29-module QR symbol; with its four-module quiet zone that is 37 modules across.
A phone camera wants roughly three device pixels per module, so offering the QR
code takes about 110 px square below the header. A 200×200 panel clears this
comfortably, with room left for the name. A 128×64 panel does not, and those
boards fall back to the address as text.

## Messages

The most recent text received in the device's groups, with its sender. That
is what the entry reads in place, because the newest message is the one a
glance is usually looking for.

Select enters the history, a list of the messages the device has kept, newest
first. It is a submenu like any other: Back is its first entry, Next and
Previous walk from newer to older, and each message has the screen to itself
for as long as it is highlighted.

A display tracker does not compose. It has no text entry, and the phone owns
replying. Do not offer a canned-reply ladder as a substitute unless the product
has a reason for one, and never present a read message as acknowledged to the
sender.

## Bluetooth

**Bluetooth** turns the radio on and off. Turning it off drops any attached
host, and needs no confirmation for that: nothing is destroyed, bonds survive,
and the host reconnects when the radio comes back on.

**Start pairing** opens a time-limited window and puts the PIN on the Status
screen for the whole of it. The pairing window holds the display awake for its
duration, because an emissive panel that lapses mid-window takes the PIN with
it. See [Pairing, Privacy, and Recovery](../interaction-model/pairing-and-recovery.md).

**Clear bonds** is destructive and confirms. The confirmation names the count
it would destroy—"Clear 3 bonds?"—which is where that number changes a
decision, and it defaults to Cancel. It clears companion trust and nothing
else: not the UMSH identity, not messages.

## GNSS

**GNSS** turns the receiver on and off. It is the largest power decision the
user can make from this menu on most tracker hardware, and the header glyph is
what tells them which way it is set.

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

**Forwarding** steps through *off*, *auto*, and *on*. A device with forwarding
on is acting as a repeater; with *auto* it relays only where it hears nobody
else relaying. The menu says what the device does, not what to call it.

**Statistics** is a page reporting what the radio has done since boot: frames
transmitted and received, frames repeated onward, receptions that went nowhere,
the configured transmit power, and duty-cycle usage. Sample it when a frame is
drawn rather than pushing updates at it, so watching the page costs no extra
panel refreshes.
