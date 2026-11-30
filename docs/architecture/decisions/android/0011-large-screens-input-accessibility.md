# ADR 0011: Large screens, input and accessibility

- Status: Accepted; emulator-verified on API 36 (phone, `wm size` tablet,
  medium, fold and landscape windows) and on the `umsh-tablet` AVD, the
  touched classes on API 31; Pixel, tablet and foldable hardware unverified
- Phase: 5

Phases 1–4 built every screen for a phone held upright. This record says how
the same screens lay out on tablets, foldables, landscape phones and at large
font sizes, how a hardware keyboard and a mouse drive them, and how the
emulator runs check accessibility. The approved boards are batch 6
(`docs/ux/src/apps/android/mockups.md` AO, AP and AQ) and the rules are in
[product structure](../../../ux/src/apps/android/product-structure.md).

## Decision

### One pane directive

`paneDirective()` (`designsystem/Panes.kt`) is the only place that decides
how many panes a window gets. It is Material's
`calculatePaneScaffoldDirective` with two rules of the app's own:

- **Height:** two panes need an expanded width (840 dp) and a height of at
  least 480 dp. A phone in landscape is wide but short, so it gets the rail
  and one pane: a thread opened from the list is alone and has Back. The
  map's side sheet keeps the width rule alone (`isSideSheetMap()`), because
  the map reads better beside its list in landscape.
- **Hinge:** `HingePolicy.AlwaysAvoid`. On a foldable, flat or half open
  like a book, the hinge falls between the list and the detail, never across
  a pane, and there is no drag handle: the hinge sets the split.

Elsewhere in two panes a drag handle sits between them, with three anchors:
the list at 360 dp, half and half, and the detail at 360 dp. Its position
survives recreation. Tabletop posture and a hinge-aware map are deferred
(Tier 1, they need real folds).

The platform model the exchange advertises is decided once per process
(`PlatformModel`): a device with a hinge sensor is a phone, anything else
from 600 dp smallest width is a tablet, so folding mid-exchange never changes
it.

### Pane roles

A page does not know where it is drawn; the scene tells it. `PaneRole`
(`LocalPaneRole`) is set by a decorator on each list-detail entry: `Beside`
for a detail next to its list, or alone. `DetailPane` draws its card only
when the role is `Beside`, so the same page is carded in the Settings pane
and bare on the Map stack or beside the rail. Every list's empty placeholder
is `Beside` too, since the library draws it itself, never as an entry. Manage
pages and the time-zone list sit in `DetailPane` like every other detail
(D21).

Pages report their pane title through the `String` overload of the top bar
or `ReportPaneTitle`, so TalkBack names the page on arrival. The library's
own pane titles in list-detail stay "Primary pane" and "Secondary pane":
`AnimatedPane` sets its own `paneTitle`, and no public API
overrides it short of reimplementing `AnimatedPane`. This is an accepted
limitation; the page's own title is still read.

### Pages and dialogs beside the rail

From 600 dp the rail is always shown (D23). App-level pages (Radio Detail
from the radio control, linked peer pages and what they push, Device setup,
DFU, Manual path) draw in the content area beside the rail in a 600 dp
column, not over the whole window. Join channel, New channel, a device's
Wi-Fi network, Regions for this place and Choose a radio open in a dialog
surface (at most 640 dp wide and 90% of the window tall) over a scrim on the
content area, when the window is two-pane and no hinge separates it (D22
(c)). Narrower, shorter or folded windows show the full-screen form in the
content area. The place picker and the scanner take the whole content area.

**An in-window overlay, not a dialog window.** `AppStackSceneStrategy`
returns one `AppStackOverlayScene` over the shell from 600 dp, and nothing
below it, so phones are unchanged. Navigation 3's `DialogSceneStrategy` was
rejected in P5h's gate: a dialog is a separate window, so the rail could not
stay live beside it and a page could not sit beside the rail, and snackbars,
sheets, Back handlers and IME padding would move into another window. The
overlay draws from shared live state keyed by the app stack's first page,
because Navigation 3 keeps drawing the first overlay scene it
receives under a key.

**The accessibility trade-off.** A dialog window isolates what it covers for
free: TalkBack, focus and keys cannot reach the window beneath. The overlay
shares one window with the shell, so the app does that isolation itself,
through `Covered` (`designsystem/Covered.kt`), applied to the shell's content
area while a page covers it and to every layer beneath the topmost:

- the covered content is removed from the semantics tree and refuses focus;
- focus it held is cleared when it becomes covered, which puts the soft
  keyboard away (otherwise keys typed went into a hidden field); focus is
  not moved into the new layer, which would raise the keyboard on whatever
  field it opens with;
- its Back handlers sit in a disabled child `NavigationEventDispatcher`, so
  nothing beneath the topmost layer takes Back (the **Covered dispatcher**:
  otherwise a page under a surface, composed after the overlay's handler,
  outranks it).

The layer stays composed and only the flag changes, so a page that comes
back to the top keeps its state and its handlers. The cost is that the
isolation is ours to keep: a new kind of layer has to sit in `Covered`, and
TalkBack across the overlay is a Pixel item (G-367). The scrim takes no tap
and is not read; the rail stays live and its header's radio control is the
only one, so pages and the surface drop theirs.

There is no enter or exit motion for these layers. Predictive back shrinks
the top layer only when going back reveals what will show (the shell under
the only page, or the page under a surface); a page over another page goes
back without a preview.

### Leave guards

A rail selection closes the pages above the shell first, from the top, each
through its `LeaveGuard` (`designsystem/LeaveGuard.kt`): Manage with edits
asks with the same Leave dialog (Discard continues, Keep editing stops, Apply
and go back applies and stays on the destination), Manual path asks
to discard, DFU refuses while the device is asked, and Device setup refuses
while Set up writes. Each answer comes once; a guard that leaves composition
while it still owes an answer answers false, so a dialog moved by a window
change never leaves the rail dead. A tap on the destination already
shown closes the pages and leaves that destination as it was.
`ShellState.isShown` is false while any app page is open, so a covered thread
neither marks messages read nor counts as the visible conversation.

### Keyboard and mouse

- **Enter sends** in the composer only with a hardware keyboard
  (`hasHardwareKeyboard()`, overridable through `LocalHardwareKeyboard` for
  tests), never with Shift (a new line) and never during an IME composition.
  The soft keyboard's Enter inserts a newline as before. Every AVD reports a
  hardware keyboard, so the soft-keyboard case is a Pixel item.
- **Esc goes back.** Android's key maps give Escape no fallback to Back, and
  with `enableOnBackInvokedCallback` neither an activity nor a dialog turns
  it into Back, so `MainActivity` handles Esc as Back and
  `UmshBottomSheet` sends Esc to its own window's Back, refusals included.
  Menus and alert dialogs close on Esc through their own windows.
- **Right click** (`Modifier.secondaryClick`) opens what a long press opens,
  on release, without the primary action, on list rows and bubbles.
- Hover and focus use Material's state layers; the radio control takes
  keyboard focus.

### Large text: the reflow rule

Every list row is a `ReflowingRow`, a wrapper around Material's `ListItem`
(D16 (a), AQ). A row reflows when its own width in dp divided by the font
scale is under 250 (`REFLOW_TEXT_WIDTH`), so font scale, Display size, split
screen and a narrow pane all count. Reflowed, a title takes every line it
needs; a value moves under the text at the start and a switch under it at
the end; chevrons, checks and icon buttons stay beside. Below the threshold a
value takes at most half the row and wraps there. When rows reflow:

- a top bar whose title would be cut, or that has a subtitle, puts the title
  on rows of its own under the bar, which scroll away; threads keep one line;
- the problem banner shows its title and action only (at any size its action
  moves under the text when beside would leave the text less than half the
  row);
- segmented buttons whose labels would wrap stack one option per line, two
  paired buttons that do not fit stack with the main action on top, and
  dialog buttons stack at the end with the confirm on top (these three are
  keyed to their content, not to the 250 rule);
- the map's scale bar and attribution keep their 1.0 size;
- names align to the layout's start in any script; empty states scroll.

### Announcements

D18 (announcing inbound messages while a thread is open) was not built: it
depended on a TalkBack prototype the skipped TalkBack passes would have
heard. A new message in an open thread is silent, as on iOS.

### The accessibility test harness

- **`ShotRule`** takes screenshots by board and, with `-e a11y 1`, runs the
  Accessibility Test Framework (every check of the latest preset, from each
  window's root) and writes its results as JSON beside each shot.
  `DesignSystemTest` keeps ATF on and throwing on errors as a standing guard.
- **Bounded runs.** `scripts/android/bounded-run.sh` (and `make
  android-shots`) runs one instrumented invocation under a hard alarm, streams
  logcat, dumps threads when the alarm fires, and puts back font scale, the
  app's languages, display size and density, animation scales, high-contrast
  and bold text however the run ends.
- **Windows.** `-e window phone|tablet|medium|fold|landscape` sets the screen
  with `wm size`; `TestWindows.FoldFlat` and `FoldBook` stand in for a fold,
  since the installed images cannot run a fold AVD.
- **Suppressions** name a test tag, a view class, or a library's own label
  (its string resource, read in the window's language), with the checks they
  cover and a reason; never a position. ATF reads each Compose node's test
  tag itself (Compose hands it to accessibility as extra data), so a result
  is joined to the tags of the node it reports and of that node's ancestors
  in ATF's own hierarchy: no geometry, and a node in a sheet, dialog or menu
  has that window's ancestors only. Where a library wraps a slot in a node of
  its own (Material's sheet merges the drag handle into a node carrying the
  sheet's actions, and ATF reports that node), a tagged node inside that fills
  exactly the reported node's box names it too. A keyed tag's prefix matches
  the reported node's own tag, never an ancestor's, so the message row's
  suppression does not cover the retry button, the quote or a link inside
  the row. The suppressions (`A11yValidator.suppressions`):

  | Node | Checks | Reason |
  |---|---|---|
  | Map attribution | touch target, text contrast | Inline links, as the map data's terms ask, over the map's tiles |
  | Map scale bar | text contrast | Text over map tiles, which ATF reads as its background |
  | `MapView` (class) | all | MapLibre draws in GL with nothing for accessibility; the node list is the accessible form |
  | Reaction chips | touch target | 32 dp chips accepted (D17): WCAG 2.5.8 passes, and the message's actions reach them |
  | Channel member avatar | touch target | 28 dp avatar accepted (D17): the message's actions open the member too |
  | A message's row (`message/…`, the row's own node) | touch target | A message with one line is a 40–44 dp long-press target, accepted with batch 6b (D17) |
  | Navigation destinations | duplicate speakable text | A destination's label is also the title of the page it shows |
  | Banner action | duplicate speakable text | Two banners can both offer Details; each banner's title says which |
  | Sheet drag handle | touch target | Material's 32 dp handle; a swipe on the sheet and Back do what it does |
  | Sheet scrim ("Close sheet") | touch target | Material's scrim where it shows only behind the navigation bar; Back, Esc and a swipe close the sheet |

- **Warnings left unsuppressed, by kind.** Text contrast warnings on
  disabled controls (38% by Material's rule), on placeholders and supporting
  text where ATF's antialiasing estimate falls under the computed ratio
  (`ContrastTest` computes the real pairs at 4.5:1 or better), and where ATF
  takes a switch track or a selection as the text's color; duplicate
  speakable text between two controls whose labels are the same by design
  (two IP methods both "Off", per-row Look up, a list's action beside the
  same action on its open page); text the tablet's taskbar covers, which
  ATF reads against the taskbar; and a page's text under a dialog's scrim. Each was read on its shot; none is a
  defect.

### Known exceptions

- **Sender names in hint colors on received bubbles** are 3.65:1 in light
  mode (#1E7B45 on #D2D7DE), and the quote's "You" in the sent blue on a
  received bubble is 3.93:1 (ATF estimates 2.3:1 in dark mode). Hint colors are a shared canonical rule (Peer
  Identity), so an Android-only change would diverge from iOS. They stay
  until a shared-chapter change moves a name's tone, on both platforms, to
  4.5:1 on its bubble (batch 6b, question 7).
- **White initials on several hint colors** in avatars and badges
  (2.29–3.75:1) are large text by size; `ContrastTest` names them, and the
  star at 1.75:1 on light surfaces carries its meaning by its filled shape.
- **Android 16's outline text** (high-contrast text) turns avatar and badge
  initials into dark blobs. It is the platform's drawing; there is no
  workaround (G-374).

## Verification

On `umsh-api36` (Pixel 7 at 1080 × 2400, and `wm size` tablet, medium,
fold and landscape windows), the `umsh-tablet` AVD (Pixel Tablet, 1280 × 800
dp, real rotation and recreation), and `umsh-api31`:

- **Directive and roles:** `PaneDirectiveTest` (JVM); a landscape phone shows
  the rail and one pane; a fold stand-in puts list and detail either side of
  the hinge with no handle; a detail is a card beside its list and bare on the
  Map stack; the handle's split survives recreation.
- **Recreation and resizing:** a real recreation and an in-place resize
  across 840 dp keep the thread, its draft, its scroll position and each
  destination's stack.
- **Overlay:** `LargeDialogTest` and `MainActivityTest`: the surface is drawn
  in the app's own window beside the rail; the content beneath is not read
  and takes no keys; Back on a surface closes it, not the page beneath; a
  scrim tap keeps it; the typed name survives every window change and a real
  recreation; Esc closes it; a rail selection against Manage with an edit
  asks, and against Set up writing does nothing.
- **Input:** Enter, Shift+Enter, no hardware keyboard, a composition; right
  click on rows and bubbles; Esc on pages, menus and sheets; Back at each
  destination's root selects Chats on API 31 as on API 36.
- **Large text:** `LargeTextRowsTest` and `LargeTextDialogTest` at 2.0 and
  1.0, and shots at 200% on a 360 dp phone and at 150% on the tablet.
- **ATF:** phone passes in `ar-XB` and in `en-XA` at 200% with Display size
  Largest (P5d), and the final passes over everything changed after them
  (P5k): on the phone at 200% in light and in dark, on the tablet in light
  and dark, and on the tablet in `ar-XB` at 150%. `DesignSystemTest` opens a
  sheet on the phone with ATF throwing.

Not verified: a real fold (no fold image), a real soft keyboard on a tablet,
real mice and keyboards, and anything spoken: the TalkBack passes were
skipped, so every spoken check is below.

## Consequences

- A new kind of layer over the shell has to sit in `Covered`, or TalkBack,
  focus and Back reach what it covers.
- Pages beside the rail have no enter or exit motion, and the surface is a
  fixed size rather than wrapping a short form.
- The library's pane titles stay generic in list-detail.
- The map's view takes no keyboard focus, as it takes no TalkBack focus
  (ADR 0008): MapLibre makes it focusable as the map starts, a focused
  ancestor then hands it the focus, and before Android 13 the first Back only
  took focus out of the map. Arrow keys do not pan the map; the list reaches
  its nodes.
- Inbound messages in an open thread are not announced (D18 not built).
- Finding 14, the first glyph of a wrapped destructive button label drawn
  short under the `en-XA` pseudolocale, is not fixed; every layout
  test of it passes.

## Unverified

The Pixel checklist for Phase 5, from its plan (§11) and its build reports,
deduplicated: an item that absorbed others lists them in brackets. Earlier
items stay in their own records (ADRs 0006–0009); results are recorded per
pass in `verification/<date>-<device>.md`, citing these numbers, not by
editing these tables. None has been run on hardware.

### Spoken and assistive

| # | Guess | How to check | If wrong |
|---|---|---|---|
| G-365 [G-413] | The ordered TalkBack script reads every destination in a sensible order without duplicates, says each page's title once on arrival (in two panes a detail card is not announced as a pane), and the carried TalkBack items pass: G-113, G-114, G-117, the G-150 group, G-225, G-234, G-256, G-285, G-311, G-335, G-336 | Run the script with TalkBack | Fix semantics; structural fix for live regions |
| G-366 | Appearing live regions are spoken once on appearance and once per text change: Connecting, the problem banner, the management strip, Discover's countdown, the picker readout | TalkBack on each | Move the slot to `LiveStatus` |
| G-367 [G-436] | TalkBack on a tablet or Fold: list then detail; the page title spoken when the detail changes; the drag handle's actions; nothing under a page beside the rail or under the dialog surface is read, the dialog's title is spoken on arrival, and the rail stays reachable | TalkBack on a tablet | Adjust traversal groups; `Covered` |
| G-368 | Samsung's TalkBack build reaches the custom-actions menu and the links menu on a thread and the Map list | Samsung, TalkBack | Add the actions as visible menu items' twins |
| G-370 | Accessibility Scanner finds nothing on each root and on Manage device that the ATF passes did not | Install Scanner, run | Fix or record |
| G-372 | Switch Access (two switches) can send, react, reply, open a peer page and Manage device | Set up Switch Access | Add missing actions |
| G-400 | Voice Access: every row's visible label is in its accessible name (WCAG 2.5.3), including rows that use `clearAndSetSemantics` | Voice Access, "tap <label>" | Merge the visible label |
| G-401 | TalkBack on a phone set to another language reads the English-only app in English, and identifiers, hints and hex are intelligible | Phone in German, TalkBack | Locale spans on text |
| G-410 [G-415, G-417] | TalkBack reads units in words: each number box on Manage › Radio, Identity, Repeater and Network ("kilohertz", "decibel-milliwatts", "decibels", "feet" or "meters", "degrees", "bits"); Wi-Fi's Signal ("minus 67 decibel-milliwatts"), Message details' Signal and SNR, a path leg's reading and Device setup's Minimum signal menu; and, in American English words, "Altitude in meters" on a phone set to German and "Altitude in feet" on one set to British English. Passing also closes ADR 0009's G-335 | TalkBack on each | `FieldUnit`, `SignalPresentation` |
| G-416 | TalkBack's heading navigation in a thread lands on the conversation's name; on Peers it does not land on the search field | TalkBack headings | Heading semantics |

### Large text, contrast and motion

| # | Guess | How to check | If wrong |
|---|---|---|---|
| G-369 [G-442, G-444] | At the largest font with Display size Largest, on a Pixel and with Samsung's One UI fonts, conversation and settings rows reflow as AQ-1 and AQ-2 draw (titles whole, values under them), and the four roots, a thread, Manage device and Device setup stay usable; One UI's font-size steps reach the reflow threshold where the formula predicts | Set both, walk | Reflow threshold |
| G-371 [G-412] | With Remove animations on, choosing a node on the Map jumps the camera instead of flying, and nothing else animates that the setting should stop | Turn the setting on | — |
| G-373 | Settings › Contrast at High (Android 14+) changes the dynamic chrome; the fixed colors stay fixed | Change contrast | — (record) |
| G-374 [G-424] | Android 16's outline text on hardware turns avatar and badge initials into unreadable blobs as on the emulator; recorded as applying | Turn it on | Upstream; no workaround |
| G-422 | The banner's action moves under its text at the same point on a Pixel at the largest font, and Samsung's One UI fonts do not push it under at default size | Largest font; One UI default | Banner layout |
| G-425 | Display size Largest on a Pixel 7 is 540 dpi (smallest width 320 dp), the density the audits used | `wm density` after setting it | Re-audit at the real density |
| G-443 | With real map tiles at 200% font, the scale bar and attribution stay at their 1.0 size, in two lines at the sheet's edge, without overlapping (AQ-5) | Map at 200% | `UnscaledText` |
| G-445 | At the largest font, a fling on a Manage page carries the title rows away and back without jitter, and the bar's one-line title fades in only once they are gone (AQ-3) | Fling a Manage page | Nested scroll |
| G-446 | On a 412 dp Pixel at 200%, the peer page's English verbs stay on one row in thirds without breaking a word | Peer page at 200% | Flow rule |

### Language and units

| # | Guess | How to check | If wrong |
|---|---|---|---|
| G-375 | A per-app language switch with the radio service running renames the notification channels, the ongoing notification and message notifications already shown (debug builds only; release is English only). Confirmed on the emulator over a bridged radio; the Bluetooth-connected case remains | Settings › Apps › Language on a debug build, radio over Bluetooth | Channel rename path |
| G-411 | A US-English Pixel whose regional preference sets the measurement system to metric shows meters for altitude, cell sizes, distances and the map scale (depends on Android passing the `-u-ms-` keyword into the app's configuration) | Set the preference | Read the preference directly |
| G-419 | Per-app pseudolocales (`en-XA`, `ar-XB`) set through `LocaleManager` behave on a real phone as on the emulator, for a debug build whose LocaleConfig lists only en-US | Set them on a debug build | Test harness only |

### Large screens, folds and input

| # | Guess | How to check | If wrong |
|---|---|---|---|
| G-376 [G-433] | Fold and unfold with a thread open, and a desktop-windowing or split-screen window resized live across 840 dp, keep the draft, the scroll position and the selection with no crash; the IME does not pop | Pixel Fold or a Samsung Fold; a tablet's windowing | State holders |
| G-377 | Unfold with Peers › Manage › Radio open keeps the stack, and the pane layout follows | Fold device | Scene keys |
| G-378 [G-420, G-426] | Book posture and the flat fold both put the hinge between list and detail, with no drag handle; WindowManager reports the vertical, separating hinge that `TestWindows.FoldFlat` and `FoldBook` stand for | Half open, then flat | Directive policy |
| G-379 [G-434] | On a real Fold, New channel opens in the surface across the hinge when flat (AO-4), in the content-area form when half open like a book, and folding with it open turns it into the phone's full-screen dialog with the typed name kept | Fold device | Overlay scene state |
| G-380 [G-428] | Hardware keyboard (a Pixel Tablet dock, USB and Bluetooth keyboards): Enter sends, Shift+Enter inserts a newline, Enter commits a Gboard or CJK composition without sending, the soft keyboard's Enter still inserts a newline; Tab moves through panes with a visible focus | Tablet + keyboard | Key handling |
| G-381 [G-429, G-432] | Mouse and touchpad: a right click or two-finger click opens row and bubble menus at the pointer without opening the row; hover and focus on the radio control show Material's state layer; Ctrl+scroll zooms the map | Tablet + mouse | Pointer modifier |
| G-382 [G-430] | Esc closes menus, sheets, large dialogs and app pages, once each, on real keyboards | Keyboard | Back dispatch |
| G-383 [G-440] | Split screen at 1/3 and 2/3 in each destination keeps working and updates while unfocused; an open page or surface moves between its forms across 600 and 840 dp without a crash and keeps its text; the scanner gives up and retakes the camera | Tablet split screen | Window class handling |
| G-384 [G-427] | On a foldable the exchange advertises the phone model whether the process started folded or unfolded, and it stays the same across folding while it runs (D27) | Start folded, then unfolded | Rule |
| G-399 | Process death: Home, `am kill com.voria.umsh`, return through Recents with a two-pane stack, a moved drag handle and a large dialog with typed text; record which fields return (ViewModels without `SavedStateHandle` lose theirs) | Pixel and the tablet AVD | `SavedStateHandle` where it matters |
| G-431 | A landscape Pixel phone (height under 480 dp) shows the rail and one pane, and the rail's labels truncate as on the emulator | Landscape | Directive height rule |
| G-435 | On a Pixel Tablet, the back gesture on a page beside the rail, or on the surface, shrinks it while dragging, commits on release and restores it on cancel; a page over another page goes back without a preview | Back gesture | `PredictiveBackHandler` |
| G-437 [G-441] | On a tablet with a hardware keyboard, Tab never moves focus into content covered by a page or surface; with a field focused, opening a page or surface over it from the rail sends typed keys nowhere beneath, puts the soft keyboard away, and Tab enters the rail or the top layer | Keyboard and mouse | `Covered` |
| G-438 | With a real soft keyboard on a tablet, the surface shrinks above the IME and its bar with Join or Create stays in view (AO-2) | Join channel on a tablet | IME insets |
| G-439 | A rail tap from Manage with edits asks, Discard switches destination and Keep editing stays; while DFU waits or Set up writes, rail taps do nothing | Real device over the mesh and Bluetooth | Leave guards |

### Touch and gestures

| # | Guess | How to check | If wrong |
|---|---|---|---|
| G-394 | Predictive back previews, cancels and commits each `BackHandler` state; DFU's blocking dialog does not preview a back it refuses | Gesture on each | Back handling |
| G-395 | Insets: landscape with three-button navigation, the Samsung's cutout, the IME over the composer and number fields | Walk | Inset handling |
| G-418 | The 48 dp send button sits within the composer row on a Pixel 7 without pushing the field noticeably narrower | Type a long message | Composer layout |
| G-421 | ATF's touch bounds for a reaction chip on a real device are the ring's 40 dp, as on the emulator, so the chips' suppression is what keeps a run green | ATF on a device | Suppression |
| G-423 | A long press on a quote gives one haptic tick and opens the message menu, never the original | Long press a quote | Gesture order |

### Performance, power and data

| # | Guess | How to check | If wrong |
|---|---|---|---|
| G-385 | Cold and warm start (`am start -W`, Perfetto) report TTID and TTFD; warm TTFD under 1.5 s on the Pixel | Measure | Baseline profile (D35) |
| G-386 | Scrolling a 500-message thread, the Map list and Peers: janky frames under 5% (`dumpsys gfxinfo framestats`) | Measure | Keys, `contentType`, decoding |
| G-387 | Overnight attached, screen off: battery drain per hour recorded on the Pixel and the Samsung; Samsung's sleeping-app lists do not stop the service | `dumpsys batterystats`, overnight | Samsung guidance (no UI without a board) |
| G-388 | `bmgr backupnow com.voria.umsh` skips the app; a cable transfer to a second phone carries no app data | Run both | Rules file |
| G-392 | The app boots and opens the Map on a 16 KB page kernel (Pixel 8 or later developer option) | Toggle, boot, open | Alignment or page-size assumptions |
| G-393 | The themed icon in Material You, Samsung's icon mask, and the splash in dark mode and on a large screen look right | Look | Icon layers |

### Devices, radios and recovery

| # | Guess | How to check | If wrong |
|---|---|---|---|
| G-402 | Pair through Connect a radio, CDM's confirmation and bonding | Pixel and Samsung × T1000-E and Heltec V3 | — |
| G-403 | Automatic setup of whatever radio connects (no host takeover UI) | same | — |
| G-404 | Send and receive a DM and a channel message (never EMERGENCY or Public) | same | — |
| G-405 | Background with the screen off: messages arrive and notify | same | — |
| G-406 | Radio power-cycle reconnect, inside and after the reconnect window (CDM presence after address rotation, G-4) | same | — |
| G-407 | Doze: send timing and reconnect under deep Doze (G-8, G-16, G-82) | same | — |
| G-408 | Cross-platform: an iPhone and an Android phone exchange DMs and channel messages through radios, and each imports the other's QR identity (G-30, G-143, G-195, G-223) | iPhone + Pixel + two radios | — |
| G-409 | After the export plan lands: an export made on one platform imports on the other | iPhone + Pixel | — |
| G-447 | On a real device that has made its identity, Change a device's settings offers Save to Peers once Manage device shows; ADR 0009's G-356 was a fixture artifact | Change a device's settings | Core's lazy attach |
| G-448 | Restart and Clear pairings from Manage device over a setup session each return to the goal chooser with no "Connection lost" dialog (the same check as ADR 0009's G-364); Enter DFU and Factory reset still do | Run each over a setup session | Session endings |
| G-449 | After a real native crash (a Rust abort, a MapLibre crash), the next Diagnostics shows "native crash: signal …", the thread and frames; in a release build, frames in the stripped libraries carry a BuildId and offset but probably no function name | Force a crash | Tombstone summary |
| G-450 | A companion Manage page restored after process death waits on "Not read yet" while Bluetooth reconnects, then reads by itself, with no "No radio to send through" banner | Kill the process on Manage | `whenOpen` |

### For the release phase

Release and distribution are out of Phase 5's scope; these wait for that
phase and its record.

| # | Guess | How to check | If wrong |
|---|---|---|---|
| G-389 | The FGS declaration video can be recorded: pair, attach, ongoing notification with battery, disconnect | Record on the Pixel | — |
| G-390 | An AAB signed with the upload key, installed through Play internal testing (re-signed by Play), attaches, sends and receives; R8 without obfuscation keeps every reflective path | Internal track install | Keep rules |
| G-391 | Updating from one internal-test build to the next (higher `versionCode`, same signer) keeps the identity, channels, counters and the region copy | Two builds in a row | Region stamp, counters |
| G-396 | Play's pre-launch report shows no crash (a stall at onboarding is expected) | Console | Fix crash |
| G-397 | A GitHub universal APK signed offline with the app signing key installs over the Play build and the other way round | Install both ways | Signing topology |
| G-398 | The data safety form and the privacy policy match what a network capture shows (only OpenFreeMap tile requests over IP; none with the map closed) and what goes over the air | Capture with the map open and closed | Disclosure |
| G-414 | A release build on a phone set to German shows English in Material's and AndroidX's sheet and dialog accessibility labels (`localeFilters`) | Release build, German phone | Locale filters |
