# Android Screen Mockups

The approved mockups are the specification for every Android screen. No Compose
code is written for a screen until its section here is approved, and a built
screen that needs to depart from its approved drawing comes back for review
first, with the drawing updated to match.

Navigation, panes, and app-level chrome are specified in
[Android product structure](product-structure.md). Questions raised while
drawing are in [Android open decisions](open-decisions.md).

## Reading the drawings

- One SVG per feature, boards in a row: the title above each board, notes below.
- Boards are drawn at device size in dp: phones at 412 Ã 915, tablets at
  1280 Ã 800, an unfolded foldable at 841 Ã 701, and a medium-width window at
  701 Ã 841.
- App chrome uses the fallback color scheme. On a device it takes dynamic color
  from the wallpaper, so hues will differ; roles will not.
- Peer avatars, group badges, and hint colors are drawn by their canonical
  rules; the sample hints and names are made up, apart from the four canonical
  examples.
- A dashed box marks content that a later batch draws.
- Narrow windows and large text reflow the drawn layouts: navigation labels
  stay on one line and end in an ellipsis, Your identity's actions wrap to a
  second line, dialog buttons ride above the keyboard, and long dialogs and
  empty states scroll. Rows, top bars, banners, and paired buttons reflow as
  [AQ](#aq-large-text) draws.
- Message text follows the type scale's Body large (16/24), wherever a board
  draws bubble text smaller.
- Ages use Android's short relative form, such as "12 min. ago", wherever a
  board draws another form; TalkBack reads the long form.

Where Phase 1 ships less than a section draws, a **Phase 1** note says what is
left out. The drawing stays the target. A **Phase 5** note says where the
built app shows something its board does not draw.

## Review status

| Batch | Section | Status |
|---|---|---|
| 1 | [A. Design language](#a-design-language) | Approved 2026-11-17 |
| 1 | [B. Avatars and group badges](#b-avatars-and-group-badges) | Approved 2026-11-17 |
| 1 | [C. Navigation bar, rail, and back](#c-navigation-bar-rail-and-back) | Approved 2026-11-17 |
| 1 | [D. Radio control and problem banner](#d-radio-control-and-problem-banner) | Approved 2026-11-17 |
| 1 | [E. List-detail on tablets and foldables](#e-list-detail-on-tablets-and-foldables) | Approved 2026-11-17 |
| 1 | [F. Storage unavailable](#f-storage-unavailable) | Approved 2026-11-17 |
| 1 | [AM. Identity unavailable](#am-identity-unavailable) | Approved 2026-11-22 |
| 2 | [G. Conversation list](#g-conversation-list) | Approved 2026-11-18 |
| 2 | [H. Threads](#h-threads) | Approved 2026-11-18 |
| 2 | [I. Bubbles, delivery, and the message menu](#i-bubbles-delivery-and-the-message-menu) | Approved 2026-11-18 |
| 2 | [J. Replies and reactions](#j-replies-and-reactions) | Approved 2026-11-18 |
| 2 | [K. Composer](#k-composer) | Approved 2026-11-18 |
| 2 | [L. Conversation info](#l-conversation-info) | Approved 2026-11-18; changed and approved 2026-11-24 |
| 2 | [M. Notifications](#m-notifications) | Approved 2026-11-18 |
| 2 | [N. Chats on tablets](#n-conversations-on-tablets) | Approved 2026-11-18 |
| 3 | [O. Onboarding](#o-onboarding) | Approved 2026-11-18 |
| 3 | [P. Adding a radio](#p-adding-a-radio) | Approved 2026-11-18 |
| 3 | [Q. Permissions](#q-permissions) | Approved 2026-11-18; changed and approved 2026-11-24 |
| 3 | [R. Your identity](#r-your-identity) | Approved 2026-11-18 |
| 3 | [S. Manage space](#s-manage-space) | Approved 2026-11-18 |
| 4 | [T. Peers list](#t-peers-list) | Approved 2026-11-18 |
| 4 | [U. Peer page](#u-peer-page) | Approved 2026-11-18; changed and approved 2026-11-24 |
| 4 | [V. Ping and Route](#v-ping-and-route) | Approved 2026-11-18 |
| 4 | [AR. Two-way Ping](#ar-two-way-ping) | Proposed 2026-12-08 |
| 4 | [W. Manual path](#w-manual-path) | Approved 2026-11-18 |
| 4 | [X. Repeaters and Discover](#x-repeaters-and-discover) | Approved 2026-11-18 |
| 4 | [Y. Add peer and import](#y-add-peer-and-import) | Approved 2026-11-18; changed and approved 2026-11-24; boards 1 and 2 superseded by the radar |
| 4 | [Z. Exchanging contacts](#z-exchanging-contacts) | Approved 2026-11-18; boards 1, 2, 5, and 7 superseded by the radar |
| 4 | [AA. QR scanner](#aa-qr-scanner) | Approved 2026-11-18; changed and approved 2026-11-24; scanning from Add peer superseded by Other ways |
| 4 | [AB. Sharing](#ab-sharing) | Approved 2026-11-18 |
| 4 | [AC. Groups](#ac-groups) | Approved 2026-11-18 |
| 4 | [AN. New group chat](#an-new-group-chat) | Approved 2026-11-23 |
| 5 | [AD. Map](#ad-map) | Approved 2026-11-18 |
| 5 | [AE. Place picker](#ae-place-picker) | Approved 2026-11-18; changed and approved 2026-11-25 |
| 5 | [AF. Region suggestion](#af-region-suggestion) | Approved 2026-11-18; changed and approved 2026-11-25 |
| 5 | [AG. Radio Detail](#ag-radio-detail) | Approved 2026-11-18 |
| 5 | [AH. Choosing a radio](#ah-choosing-a-radio) | Approved 2026-11-18 |
| 5 | [AI. Setting up a device](#ai-setting-up-a-device) | Approved 2026-11-18; choosing administrators superseded by the node picker |
| 5 | [AJ. Remote management](#aj-remote-management) | Approved 2026-11-18; changed and approved 2026-11-25 |
| 5 | [AK. Remote management, continued](#ak-remote-management-continued) | Approved 2026-11-18; changed and approved 2026-11-25; Peer nodes and the node picker approved 2026-12-16 |
| 5 | [AL. Settings](#al-settings) | Approved 2026-11-18; changed and approved 2026-11-25 |
| 6a | [AO. Large-screen dialogs](#ao-large-screen-dialogs) | Approved 2026-11-29 |
| 6a | [AP. App-level pages on large screens](#ap-app-level-pages-on-large-screens) | Approved 2026-11-29 |
| 6a | Changed boards: [E](#e-list-detail-on-tablets-and-foldables) 1 and 3 notes, [AC](#ac-groups) 14, [AJ](#aj-remote-management) 10 note, [AK](#ak-remote-management-continued) 4 | Approved 2026-11-29 |
| 6b | [AQ. Large text](#aq-large-text) | Approved 2026-11-30 |

# Batch 1: Design language and shell

Batch 1 fixes the visual language every later batch uses, so it is reviewed and
approved before the others are drawn in detail.

## A. Design language

[![Design language mockups: color roles in light and dark, the fixed colors on both surfaces, the type scale, and the shape scale](mockups/design-language.svg)](mockups/design-language.svg)

- **Color:** Material 3 dynamic color for chrome. The fallback scheme comes from
  the communicator firmware's palette: its own colors in dark, the same hues
  extrapolated to light. No in-app theme picker.
- **Warning:** one role added to Material's set, the communicator's amber, for
  attention banners.
- **Fixed colors:** peer avatars, group badges, and sent bubbles never take
  theme color. Public and EMERGENCY follow iOS's light and dark pair. A sent
  bubble is blue, green, or violet by who can read it, the same in every theme.
- **Type:** the system sans at the Material 3 scale; the system monospace for
  addresses, hints, and hex.
- **Shape:** the Material 3 corner scale for containers; the canonical outlines
  for avatars and badges, outside that scale.

## B. Avatars and group badges

[![Avatar and badge mockups: the canonical peer avatar examples and sizes, the sent-bubble tints that show PFS instead, group badges with their titles, and conversation and peer rows in light and dark](mockups/avatars-and-badges.svg)](mockups/avatars-and-badges.svg)

- Drawn from [Peer Identity](../peer-identity-and-sessions.md) and
  [Group Badges](../group-badges.md) without restyling: fill, lettering,
  outline, and text color all follow the canonical rules.
- Sizes: 32 dp in a top app bar, 40 dp in a list, 56 dp on a card, 96 dp at the
  top of a page.
- Avatars carry no session state. In a conversation, PFS shows as the violet of
  a bubble sent under a PFS session, as on iOS and the communicator. The peer
  page states it with **Automatic PFS** and **PFS session**
  ([PFS on Peer Detail](../peer-identity-and-sessions.md#pfs-on-peer-detail)).

## C. Navigation bar, rail, and back

[![Navigation mockups: Chats and Peers roots with the bottom bar in light and dark, a pushed peer page keeping the bar, a thread hiding it, predictive back from a thread, and the wide rail at medium width](mockups/navigation.svg)](mockups/navigation.svg)

- Four destinations in the iOS order, as a bottom bar under 600 dp and a rail
  from 600 dp.
- The Chats item badges the count of conversations with unread
  messages.
- Roots carry **Search** and **Scan**; the radio control is always the last
  thing in the top app bar.
- Threads hide the bar; other pushed pages keep it.
- Back is predictive, and a destination's stack is kept when switching away.
- **Phase 1:** no **Scan** on either root; the scanner is Phase 3.

## D. Radio control and problem banner

[![Radio control and banner mockups: every radio control state in light and dark with its TalkBack label, every problem banner in light and dark, and the banner on a Chats root and in a thread](mockups/radio-control.svg)](mockups/radio-control.svg)

- The control is a fixed-width tonal pill holding the link glyph and the power
  glyph, centered as a group, so screen actions never shift as the radio's
  state changes.
- A cached battery reading is dimmed; its age is in the banner and the TalkBack
  label.
- The banner sits in the app-level slot under the top app bar, with one action.
  Bluetooth off and the Nearby devices permission are Android's own banners.
- **Phase 1:** the banner has no action and the control opens nothing; both
  keep their state descriptions for TalkBack. Radio Detail and the actions'
  targets arrive in Phase 2.

## E. List-detail on tablets and foldables

[![List-detail mockups: Chats on a tablet with a thread open, Peers on a tablet with nothing open and the radio banner, and Settings on an unfolded foldable](mockups/list-detail.svg)](mockups/list-detail.svg)

- `ListDetailPaneScaffold` for Chats, Peers, and Settings from 840 dp.
- On rail layouts the radio control lives in the rail's header and the banner
  spans the content area, so neither belongs to a pane.
- An empty detail pane shows the destination's icon and one line: "No
  conversation selected" or "No peer selected". Settings opens on Your
  identity instead.
- The handle between the panes settles at three points: the 360 dp list,
  half and half, and a 360 dp detail pane. On a foldable the split sits on the
  hinge, with no handle (batch 6a).
- **Phase 5:** the handle is Material's own drag handle, in its stock look.

## F. Storage unavailable

[![Storage unavailable mockups in light and dark](mockups/storage-unavailable.svg)](mockups/storage-unavailable.svg)

- Replaces the whole app: no navigation, radio control, or banner.
- The copy is adapted to Android, where uninstalling also erases the identity
  and an older build cannot be installed over a newer one.
- The detail is the error the core reports for the file it could not open.
  **Copy details** puts it on the clipboard.

## AM. Identity unavailable

[![Identity unavailable mockups in light and dark](mockups/identity-unavailable.svg)](mockups/identity-unavailable.svg)

[![Identity can't be opened mockups in light and dark](mockups/identity-lost.svg)](mockups/identity-lost.svg)

- Two states on Storage unavailable's layout, each replacing the whole app.
- **Identity unavailable:** Android's keystore failed in a way that can pass.
  Nothing is offered; the app tries again the next time it comes to the
  foreground.
- **Identity can't be opened:** the stored key can never be opened again. The
  detail is Android's error. **Erase identity** asks first, then makes this
  phone a new node and opens Welcome; messages and peers stay.

# Batch 2: Conversations

Drawn from the iOS app as built. Where Android departs from it, the board's
notes say so and [open decisions](open-decisions.md#conversations) explain why.

## G. Conversation list

[![Conversation list mockups: the list with every preview kind, empty and loading states, search with results and with none, the new-chat sheet, swipe to delete, and the two delete confirmations](mockups/conversation-list.svg)](mockups/conversation-list.svg)

- One list for direct chats and Group Chats, newest first, with iOS's
  previews: "You:", the Group Chat sender, "Draft:", "Message deleted", and
  "No messages yet".
- **New chat** is an extended FAB opening a sheet with iOS's two ways in.
- Search covers the list pane and its top app bar; on a phone the navigation
  bar stays below it. Results are grouped as on iOS. It finds conversations,
  peers, joined groups, and heard nodes, not message text.
- Swiping a row away shows a delete glyph and "Delete", or "Leave" for a
  Group Chat, then asks first with iOS's wording. A short swipe springs
  back.
- **Phase 1:** no **Scan** and no **New chat**. The empty state is its icon
  and "No conversations", without the body and buttons, which point at them.

## H. Threads

[![Thread mockups: a direct thread, a Group Chat thread with senders and a gap, jump to latest, an empty thread, and the EMERGENCY certification sheet](mockups/threads.svg)](mockups/threads.svg)

- The top app bar holds Back, the avatar and title, and the radio control.
  There is no subtitle, and tapping the title opens conversation info.
- Threads hide the navigation bar; the composer owns the bottom edge.
- A time line appears after an hour's gap, in the locale's date and time
  format; the day is bold only for Today and Yesterday. Group Chat runs are
  named above and carry the sender's avatar.
- A gap of missing messages is a tappable placeholder.
- EMERGENCY asks for certification before the first such action, and again
  once 24 hours pass with no send there or the app's core restarts.
- **Jump to latest** shows while newer messages exist beyond the loaded ones.
- An unnamed Group Chat sender is "Member" and the node hint, never an address
  prefix.
- A conversation is marked read only while its thread is the page shown, the
  app is in the foreground, and the newest message is on screen. A thread seen
  during predictive back marks nothing.
- **Phase 1:** the title and avatar open nothing and gaps are display-only;
  TalkBack reads a gap as "A missing message" or "N missing messages". There
  is no sending, so no certification sheet.

## I. Bubbles, delivery, and the message menu

[![Bubble mockups: delivery captions, message kinds in dark, the long-press reactions and menu, delete and resend confirmations, and message details for a sent and a received message](mockups/bubbles.svg)](mockups/bubbles.svg)

- Received bubbles use the surface container. Mine are the fixed blue, green,
  or violet.
- Runs join with tight corners instead of tails.
- Delivery is a caption in iOS's words, in sentence case. The two failures are
  red, with a retry button.
- Long press shows the reaction bar and a menu. Delete is "Delete for
  everyone".
- Resending a message first sent under PFS offers **Send without PFS**.
- Message details is a full page with iOS's sections.
- **Phase 1:** captions carry no retry button, and there is no long-press
  menu, delete, resend, or details.

## J. Replies and reactions

[![Reply and reaction mockups: swipe to reply, the composer while replying, quotes in bubbles, jumping to a quoted message, and reaction chips](mockups/replies-reactions.svg)](mockups/replies-reactions.svg)

- Swipe or Reply puts a quote strip in the composer. A sent reply carries its
  quote inside the bubble.
- Tapping a quote jumps to the original and highlights it briefly.
- Reaction chips sit across the bubble's bottom edge. Mine is filled with the
  conversation's color; one that failed is faded.
- Long press offers the six reactions on one row. Under them, ⊕ opens the
  platform's emoji picker in a sheet, with the emoji lately picked beside it.
  Common emoji fill the row until there are enough of those.
- Where the system font lacks 🩷, its chip and TalkBack label show ❤️; the
  stored reaction is unchanged.
- **Phase 1:** no swipe to reply and no reply composer.

## K. Composer

[![Composer mockups: empty, typing in each security color, while the radio reconnects, blocked with no radio, a long draft, editing, and the not-sent alert](mockups/composer.svg)](mockups/composer.svg)

- Send appears only when there is text, in the color the message will be
  sent in.
- While the link is transient, Send is dimmed and waits. A radio that is
  connected but not yet carrying this phone, or not yet read, counts as
  transient.
- With no radio, the draft stays editable and Send shows blocked. A line above
  the field gives the reason and the way out: Connect radio opens Choose a
  radio, or Radio Detail once one is set up. Nothing is queued.
- Editing happens in the composer under an "Editing message" strip.
- **Phase 1:** nothing is sent. Send appears with text but keeps Material's
  disabled look in every state; the cursor takes the security color. The
  blocked line has no Connect radio button, and there is no editing or
  not-sent alert.
- **Phase 5:** Send is a 48 dp target.

## L. Conversation info

[![Conversation info mockups: a Group Chat's page with its routing, the EMERGENCY variant, adding a region, the hop limit menu, the clear confirmation, and the group member sheet](mockups/conversation-info.svg)](mockups/conversation-info.svg)

- A Group Chat has its own page, as on iOS; a direct conversation's title
  opens the peer page (batch 4).
- **Routing** limits what this phone sends in the group: any number of
  regions, or none, and a maximum hop count. Public and EMERGENCY keep the
  protocol's fixed 10 hops. The section is gated on
  [several regions on a group](open-decisions.md#several-regions-on-a-group),
  a deferred protocol change; until it lands the page is built without it.
- **Clear all messages** erases only this phone's history and keeps the
  conversation. With nothing to clear it is dimmed, here and on the peer
  page, and the peer page shows it whenever there is a conversation. It is
  also dimmed until the messages are counted, a moment after the page opens.
- A Group Chat sender's avatar opens a member sheet with **Request identity**
  for someone not saved.

## M. Notifications

[![Notification mockups: message notifications in the system shade, inline reply, the states of the ongoing radio notification, the private lock screen, and failure notices](mockups/notifications.svg)](mockups/notifications.svg)

- The boards show Android's own shade and lock screen; the app has no
  notification list of its own.
- Messages use MessagingStyle conversations with the canonical avatar or
  group badge, and offer Reply and Mark as read.
- The radio's ongoing notification is silent. It always states the power
  state and opens Radio Detail.
- The lock screen version hides sender and content. iOS's failure notices are
  kept word for word.

## N. Chats on tablets {#n-conversations-on-tablets}

[![Tablet conversation mockups: the list and an open Group Chat thread in light, and the same with the radio disconnected in dark](mockups/conversations-tablet.svg)](mockups/conversations-tablet.svg)

- The batch 1 list-detail layout with a thread in the detail pane. Its top app
  bar has no Back; the overflow holds conversation info.
- The banner spans both panes, and the composer blocks Send as on a phone.

# Batch 3: Onboarding and identity

Drawn from the iOS app as built, with Android's own pairing, permissions, and
key storage. Where Android departs from it, the board's notes say so and
[open decisions](open-decisions.md#onboarding-and-identity) explain why.

## O. Onboarding

[![Onboarding mockups: the welcome page with its learn-more link and name field, with the keyboard, and with the save failure dialog; the connect-a-radio step searching, with radios and their board photos, connecting, failed, and without the Nearby devices permission; and the first conversation list with the notification prompt](mockups/onboarding.svg)](mockups/onboarding.svg)

- Two steps, as on iOS: Welcome, then Connect a radio. The identity exists
  before Welcome appears, and Welcome asks only for an optional name.
- **Learn more about UMSH** opens umsh.dev in the browser.
- A failure that won't fix itself, such as the name not saving, opens a dialog
  with what happened and why.
- Connect a radio lists radios in pairing mode with their board photos, as
  iOS's picker does. Tapping one adds it; **Set up later** skips.
- Onboarding ends on Chats with Public listed, joined and muted, as on
  iOS. EMERGENCY is joined and muted too, and found through search until it
  has a conversation. There is no preset or completion step.
- **Phase 1:** onboarding is Welcome alone. Connect a radio is built over a
  test source and reached only from the debug Developer section; its rows
  carry the radio glyph until the shared board list ships, and it asks for no
  permission.

## P. Adding a radio

[![Radio pairing mockups: the Nearby devices permission, the Bluetooth request, the system confirmation for the chosen radio, and the pairing dialog for a radio with a PIN](mockups/radio-pairing.svg)](mockups/radio-pairing.svg)

- Opening Connect a radio asks, only as needed, for Nearby devices and to turn
  on Bluetooth. Tapping a radio raises Android's confirmation for it, then the
  pairing dialog.
- A radio pairs with Just Works or, when a PIN is set, a fixed passkey. No radio
  shows a code to compare.
- The system dialogs are drawn for order and wording, not exact appearance.

## Q. Permissions

[![Permission mockups: when each permission is asked and what refusing it does, the camera prompt and the scanner after a refusal, the location prompt with its precise and approximate choice, the precision choices with approximate location only, and the identity page after a refusal](mockups/permissions.svg)](mockups/permissions.svg)

- Each permission is asked by the action that needs it: Nearby devices when
  Connect a radio opens, notifications after the first radio connects, the camera when
  the scanner first opens, precise location when sharing is turned on or a
  device is set to this phone's position.
- Refusing never blocks the rest of the app, and the same button opens
  system settings once Android stops asking.
- The scanner's refused page also stands for camera access turned off on
  the phone. Any other camera failure uses the same layout with **Camera
  unavailable** and **Try again** (a note on board 3, not drawn).

## R. Your identity

[![Identity mockups: the redesigned Your identity page at the top and with location shared, the QR code sheet, editing the name, advertising, the precision choices, the key protection values, the Erase identity confirmation, and the page on a tablet](mockups/identity.svg)](mockups/identity.svg)

- Re-imagined rather than ported; iOS follows later. The top shows the
  avatar, name, and address, with four actions: **QR code**, **Share**,
  **Advertise**, and **Edit name**.
- **Announcements** holds what nearby nodes learn; **Key** holds the key
  protection Android reported and **Erase identity**.
- Reach is under Settings âº Routing and Start over under Settings âº Storage.
- Beacon and Identity open a single-choice dialog of iOS's intervals: Off,
  20 min, 30 min, 1 h, or 4 h for the beacon; Off, 1 h, 4 h, 12 h, or 24 h for
  the identity. Choosing applies and closes it.
- Debug staging hides Erase identity and Start over everywhere, and never
  touches the live identity or group keys.
- **Phase 1:** no Share location or Precision.
- **Phase 5:** cell sizes follow the locale's measurement system, so a US or
  UK English phone shows feet and miles where the boards draw meters and
  kilometers.

## S. Manage space

[![Manage space mockups: the system storage page with Manage space in place of Clear storage, UMSH's storage screen, and Start over's two confirmations there](mockups/manage-space.svg)](mockups/manage-space.svg)

- UMSH declares a manage-space screen, so the system storage page offers
  **Manage space** instead of Clear storage.
- The screen offers Erase identity and Start over with their usual
  confirmations, then closes back to the system page. Start over asks twice.

# Batch 4: Peers and groups

Drawn from the iOS app as built, with the iOS peer-page redesign. Where Android
departs from it, the board's notes say so and
[open decisions](open-decisions.md#peers-and-groups) explain why.

## T. Peers list

[![Peers mockups: the list with its sort and filter chips, the sort menu, search with saved and discovered nodes, the long-press menu, the remove confirmation, and the empty state](mockups/peers-list.svg)](mockups/peers-list.svg)

- iOS's sections: Favorites, Saved, and the companion radio's own identity,
  then **Discover peers**.
- Sort and the role filters are chips under the top app bar, so the current
  choice is always visible. They stay on the search screen.
- Search finds every known node, saved first, then nodes heard but not saved.
- Long press offers Favorite, Share, and Remove peer. Remove keeps iOS's
  choices and wording.
- **Phase 1:** the sections and rows only. Chips, Search, Scan, Add peer, and
  Discover peers arrive with the peer page, and rows open nothing.

## U. Peer page

[![Peer page mockups: a chat peer at the top and scrolled to the end, a repeater, a node that never advertised, a node opened from a link, renaming, and the page in the Peers list-detail layout on a tablet](mockups/peer-page.svg)](mockups/peer-page.svg)

- The iOS redesign: name, verbs, the Heard / Route / Distance strip, the map
  card, Notifications, About, then Clear all messages and Remove peer.
- Verbs follow advertised capabilities, never role. A node that never
  advertised gets every verb, led by **Identify**.
- An unsaved node shows **Add to Peers**. A link opens the page above the
  shell, with Close.
- Tapping the name opens **Rename**; the line under the field is what the node
  calls itself.

## V. Ping and Route

[![Ping and Route mockups: the Ping sheet with a reply, waiting, and with no reply, and the Route page for a learned route and for a held manual path](mockups/ping-route.svg)](mockups/ping-route.svg)

- Ping is a bottom sheet that sends as it opens: round trip, hops, the reply's
  path with each leg's signal, **Reset route**, and this visit's earlier pings.
- Route is a page with the numbered path, what the next send will do, **Ask
  near this node**, and Reset route or **Clear manual path**.
- An unmatched repeater hint has the lookup button; a named repeater opens its
  page.

## AR. Two-way Ping

[![Two-way Ping mockups: the same path both ways, different paths out and back, waiting, the way out not reported, answered on retry, a trace without signal with a bridged hop, and a truncated way out](mockups/two-way-ping.svg)](mockups/two-way-ping.svg)

Proposed: the Ping sheet of [V](#v-ping-and-route), showing the way out as
well as the way back.

- Ping asks for a Route Report, so a reply says how the ping went out. A node
  that sends a plain ack instead leaves the way out a dotted rail with a
  question mark.
- The way out runs down the left rail and the way back up the right; the rails
  never bend. Each stop is a dot. Hints both ways crossed in the same order
  share a row, tied to both rails; any other hint gets a row of its own, tied
  to one rail, its name beside that rail. The pairing is the longest common sequence of hints, kept in
  order, so a row never holds two different hints. A shared row may still be
  two repeaters that share a hint.
- Each hop is a triangle pointing the way it was sent, numbered from its
  sender, in the gap just before the stop that heard it, with that reading
  beside it. The hop counts and earlier pings use the same triangles.
- A hop with no signal is a bare triangle; a hop over a link that is not radio
  reads **Bridged**; a stretch a truncated trace lost is dotted and counts its
  unnamed repeaters.
- Answered only on retry, the retry arrows replace the check, and the way out
  is the retry's.

## W. Manual path

[![Manual path mockups: the editor, a direct path, adding a hop from a repeater's neighbors, entering a repeater hint, two hints that fit, discarding changes, and the learned-path prompt in a thread](mockups/manual-path.svg)](mockups/manual-path.svg)

- Edit on Route opens the editor as a full-screen dialog: hops drag and are
  removed, **Then flood** runs Off to 15, **Ping along path** tests the
  unsaved path, and the hold runs 30 minutes to 1 day.
- **Add hop** offers the previous hop's neighbors or the known repeaters, and
  **Enter repeater hint** takes a Base58 prefix or 4 hex digits.
- Leaving with changes asks first. The learned-path prompt keeps iOS's rules
  and wording.

## X. Repeaters and Discover

[![Mockups for a repeater's neighbors, read and unanswered, and for Discover peers, listening, asking near a node, and the announce confirmation](mockups/repeaters-discover.svg)](mockups/repeaters-discover.svg)

- **Neighboring repeaters** reads one page per Refresh, with Load more;
  opening it sends nothing.
- **Discover peers** is a page on the stack that opened it: the Peers stack
  from the list, or the stack the Route is on from **Ask near this node**.
  Neighbors and Route follow the same rule. It holds the ask, a live list of
  nodes heard since it opened, and **Announce my identity** with a
  confirmation.

## Y. Add peer and import

[![Add peer mockups: the page with nearby devices, the identity field and your code, without a radio and with a link that does not parse, and the import preview signed and unsigned](mockups/add-peer.svg)](mockups/add-peer.svg)

- **Superseded:** boards 1 and 2. Add peer opens on **Meet in person**, the
  radar, with **Other ways** below it: **Scan code**, **My code**, and
  **Enter address**. The radar and tiles are specified in
  [Exchanging contacts in person](../import-discovery-sharing.md#exchanging-contacts-in-person);
  `ExchangeShots` and `AddPeerShots` are their visual record. The identity
  field and **Preview** move to the **Enter address** page.
- The Add peer FAB pushes a page on the Peers stack; **New message** in
  Chats pushes the same page on the Chats stack.
- A node link typed on Enter address, or scanned from the Scan code tile,
  goes through the import preview (boards 3 and 4): a bottom sheet over
  Enter address with the advertised details, their signature status, and a
  local name, ending in **Save peer** or **Message**. An opened node link
  goes straight to the peer page; only a link that does not parse opens the
  preview, to say what is wrong with it.
- That link opens Add peer as a sheet (board 5) over whatever was showing:
  the field holds the link with what is wrong under it, and **Preview**
  tries the corrected text. Dismissing it saves nothing.

## Z. Exchanging contacts

[![Contact exchange mockups: being asked, waiting, comparing codes, after Same, codes that differ, the unsaved peer afterward, and the nearby glyphs](mockups/nearby-exchange.svg)](mockups/nearby-exchange.svg)

- **Superseded:** boards 1, 2, and 5, and the nearness bars in board 7.
  Asking, being asked, and endings stay on Add peer's radar, as
  [Exchanging contacts in person](../import-discovery-sharing.md#exchanging-contacts-in-person)
  specifies; `ExchangeShots` is their visual record. There is no asking
  sheet.
- Comparing codes (boards 3 and 4) is the one page pushed in the Peers
  stack. Same and Different sit at the bottom. The new peer's page (board 6)
  replaces Add peer and the code page, so Back never returns to the code.

## AA. QR scanner

[![QR scanner mockups: scanning, a code that is not a UMSH code, a node code opening the import preview over Peers, and a group code opening the join preview over Chats](mockups/qr-scanner.svg)](mockups/qr-scanner.svg)

- One scanner, full screen above the shell, opened by **Scan** on the
  Chats and Peers roots, by Add peer's **Scan code** tile, and by the scan
  button in the Enter address and Join group fields.
- **Superseded:** a node code scanned from Add peer opens Enter address with
  its preview, not a sheet over the radar, as
  [Other ways](../import-discovery-sharing.md#other-ways) specifies.
- Only `umsh:` codes are accepted; anything else is reported as **Not a UMSH
  code** while scanning continues.
- Another app holding the camera for more than about 2 s puts **Camera in
  use by another app** in the same pill over the dark viewfinder (a note on
  board 2, not drawn); it goes when the camera opens.
- A recognized code opens its preview as a bottom sheet over the screen the
  scan began on.

## AB. Sharing

[![Sharing mockups: sharing a peer, the Android Sharesheet, the system's copy confirmation, and your own code from Add peer](mockups/share.svg)](mockups/share.svg)

- Sharing a peer reuses Your identity's QR sheet: code, address, **Copy
  link**, and **Share**, which opens the Android Sharesheet. The link is the
  peer's bare `umsh:n:` link, as on iOS.
- On Android 13 and later the system confirms a copy, so the app shows
  nothing of its own.

## AC. Groups

[![Group mockups: the groups list, the add menu, the empty state, creating a private group, joining by name or invitation with each preview, the group page, leaving, the invitation sheet, and the list-detail layout on a tablet](mockups/groups.svg)](mockups/groups.svg)

- **Settings › Groups** lists the groups this phone has joined. The FAB
  offers **Join group** and **New private group**.
- Join group takes a name or an invitation and previews it without joining.
  A key already held updates its details; a name already in use gets a
  suggestion to choose another, never a requirement.
- The group page holds the group's details, alias, Share, and Leave group.
  Routing stays in Conversation info.
- Nothing here concerns the radio's own groups, which will be managed
  separately.
- A private group's invitation shows its warning before the code.
- On a tablet, Groups opens in the Settings detail pane's card in a 600 dp
  column (board 14, redrawn in batch 6a).

## AN. New group chat

[![New group chat mockups: the sheet of joined groups without a conversation and Join a group, the sheet with only Join a group, and the sheet in dark](mockups/new-group-chat.svg)](mockups/new-group-chat.svg)

- **New group chat** on the New chat sheet opens a bottom sheet of the
  joined groups that have no conversation yet. Tapping one starts its
  Group Chat.
- **Join a group…** opens Join group. A group joined from here opens its
  Group Chat; joining from Settings does not.

# Batch 5: Map, radio, and management

Drawn from the iOS app as built. Where the built screen is weaker than the iOS
spec, as with Radio Detail and the Settings overview, the drawing follows the
spec instead. Where Android departs from iOS, the board's notes say so and
[open decisions](open-decisions.md#map-radio-and-management) explain why. No
screen in this batch shows or edits the radio's own group list.

## AD. Map

[![Map mockups: the map with its node list at the peek height, a selected node, the capability filter, a row's long-press menu, the two empty states, and the map on a tablet with the list as a side sheet](mockups/map.svg)](mockups/map.svg)

- MapLibre, with every node that reports a position as its avatar on a pin.
  The companion radio's own fix is **This radio**.
- A cell is drawn only when it is coarse, reported by a repeater, or selected.
  Repeater-reported and unverified positions carry iOS's badges.
- The node list is a standard bottom sheet on phones and a side sheet on
  tablets. Selecting a pin or a row flies to the node and lifts its row.
- iOS's filter menu becomes three chips: Show, Heard, and Capabilities. Each
  opens a menu and is filled while it differs from the default; with several
  capabilities chosen it reads "N capabilities". The sheet's header names the
  filters too.
- The attribution is the app's own line above the sheet, each name a link.
  **Open in maps app** is left out when no app on the phone takes a `geo:`
  link.
- On a tablet the side sheet is a pane of its own beside the map.

## AE. Place picker

[![Place picker mockups: choosing a place with its cell, after the phone could not find itself, and without a precision](mockups/place-picker.svg)](mockups/place-picker.svg)

- A full-screen dialog with a fixed crosshair over a panning map. **My
  location** centers on the phone.
- From a device's Identity it shows the cell at the chosen precision; from
  region suggestion it only fills in coordinates.
- Opening never asks for location. Without a starting place, the picker opens
  on the phone's fix when location is already allowed, and on the whole world
  otherwise. **My location** asks. The readout is in the locale's digits, to
  the cell's decimals.

## AF. Region suggestion

[![Region suggestion mockups: regions suggested from this phone's position, from typed coordinates, and when the position is too coarse](mockups/region-suggestion.svg)](mockups/region-suggestion.svg)

- **Update based on location** in a repeater's routing regions opens
  **Regions for this place**: the place's source, what covers it, and what
  each choice would change.
- **Add** keeps what is listed; **Replace all** drops what does not cover the
  place. Either fills in the editor, which is applied as usual.
- **Update based on location** reads the device's Identity and GNSS first, so
  iOS's **Read the node's position** is not offered. Typed coordinates accept
  the locale's minus and decimal separator.

## AG. Radio Detail

[![Radio Detail mockups: the companion radio connected, the rest of the page, waiting for the radio, a failed connection, the factory reset confirmation, and Radio Detail on a tablet](mockups/radio-detail.svg)](mockups/radio-detail.svg)

- The board photo, name, model, state, and battery lead, with **Disconnect**
  and **Forget** under them. **Manage device** opens Remote management.
- Then Mesh radio, Connection, Offline assistance, Radio identity, and
  Maintenance, with iOS's confirmations. Restart and Factory reset show only
  while connected to a radio that can restart.
- The app sets up whichever radio it connects to for this phone, without
  asking. Radio Detail shows no host and offers nothing to take over; a failed
  connection says why, with **Reconnect**. Manage device is never locked for
  the radio's host.

## AH. Choosing a radio

[![Mockups for choosing another companion radio: the scan list with board photos and the current radio checked, and the system confirmation for a new one](mockups/radio-picker.svg)](mockups/radio-picker.svg)

- **Choose another radio** opens the scan list from onboarding. A radio not
  yet associated raises Android's confirmation, then pairing.
- The previous radio is released before the new one connects, as on iOS. It
  stays associated, so choosing it again needs no confirmation.
- The list offers the radios this phone has used as its companion and radios
  in their pairing window. A device set up from this phone joins it only once
  chosen as the companion, and the device a setup session holds is never
  offered.

## AI. Setting up a device

[![Device setup mockups: choosing what the device is for, choosing the device, connecting, the repeater form at the top and further down, the result, and a readback that does not match](mockups/device-setup.svg)](mockups/device-setup.svg)

- **Set up a device** opens a full-screen flow: the goal, the scan list with
  board photos, connecting, then one form and **Set up**.
- Each device gets its own one-device association; this phone's radio stays
  connected and cannot be chosen.
- The result offers **Save to Peers**, **Review all settings**, and **Set up
  another device**. A failed or mismatched write gets the failure dialog.
- A device row's long press offers **Remove**, which stops this phone listing
  it. A repeater's regions are filled from the phone only when location is
  already allowed, with **Undo** beside a one-line note.
- **Add administrators** opens the [node picker](#ak-remote-management-continued),
  in place of the **Add a node** menu these boards draw.
- A session that ends on purpose (DFU, restart, factory reset, Bluetooth off,
  cleared pairings) returns to the goal; one that fails says why first.

## AJ. Remote management

[![Remote management mockups: Manage device for a repeater over the mesh, no answer from a device, the Radio category with edits, leaving with changes, the mesh warning before a radio change, the Identity category waiting with a rejected value, Repeater, Power, entering DFU mode, and Manage device for the companion radio on a tablet](mockups/manage-device.svg)](mockups/manage-device.svg)

- **Manage device** leads with the device card, then the categories the
  device reports, in iOS's order, then Maintenance.
- A category edits in place; **Refresh** becomes **Apply** once anything
  changes. Leaving with changes asks first.
- The strip under the top bar shows a spinner while asking and the problem
  when there is one. A rejected value is an error field with iOS's reason.
- Over the mesh, changes that can strand a device confirm first. **Use this
  phone's position** is not offered over the mesh, and with approximate
  location only it asks for precise instead of writing.
- How fresh the values are is said under the first section that was read.
- The companion's own peer page disables **Manage** while no radio is
  attached, as Radio Detail does.
- In a detail pane, Manage device and its pages draw the pane's card; beside
  the rail they draw without one (batch 6a).
- **Phase 5:** under the device card, **Companion radio for** names the node
  whose companion radio the device is, and says **Connected** or
  **Detached** when the device does. A tap opens that node's page; **This
  phone** has none. This phone's own radio has no such section.
- **Phase 5:** altitude follows the locale's measurement system: a US or UK
  English phone shows and takes feet. The time-zone list draws the
  pane's card like the rest of Manage.

## AK. Remote management, continued

[![More remote management mockups: Bluetooth, Wi-Fi, joining a network, Network, Bridge, Peer nodes with a row's menu, and Time](mockups/manage-connectivity.svg)](mockups/manage-connectivity.svg)

- Bluetooth, Wi-Fi, Network, Bridge, Peer nodes, and Time, each with iOS's
  rows and confirmations.
- Joining or editing a Wi-Fi network is a full-screen dialog.
- Peer nodes applies each change at once, so it has no Apply. Its rows and
  how nodes are added are as the next board draws them.
- Network's gateway is **Router**, the IP term. Bridge names a device that
  does not forward **Leaf**.
- Time names the zone by its rule and offset, gives the device time with its
  date, and says which clock is ahead ("3 sec ahead of this phone").

[![Peer nodes and node picker mockups: a device's administrators and peers across the mesh, choosing peers, three of them picked, a search reaching nodes not saved, a full administrator list, adding a node by its address, and a device's nodes over Bluetooth with this phone's menu](mockups/node-picker.svg)](mockups/node-picker.svg)

- **Administrators** come first, with how many of the eight places are
  taken. This phone heads a list it is on. Where it is missing it is dimmed,
  after the nodes the device holds, with **Add** beside it.
- A tap opens a node's page, a long press offers **Remove**. This phone
  can't be removed as administrator over the mesh, and the footer says so.
- An unknown node lists last. Its own page can ask it who it is.
- The **node picker** is a full-screen dialog that any list of nodes can
  open: Peer nodes and device setup do. It knows only the list's name, what
  the list holds, what it never takes, and its limit.
- It uses the Peers list's sort and filter chips. A search reaches every
  node heard, and a whole address, or a scanned code, names one node this
  phone may never have heard. Choosing a node doesn't save it.
- The nodes picked wait in a bar at the bottom, above the keyboard. Back
  clears the search first, then closes.

## AL. Settings

[![Settings mockups: the overview, Routing and its warning, Notifications, Storage, Diagnostics, About, and Settings on a tablet](mockups/settings.svg)](mockups/settings.svg)

- The overview: Identity, Radios, Mesh, and This app. Nothing destructive is
  on it.
- **Routing** holds Reach; **Storage** holds Start over, which also clears
  the map's cached tiles. Routing's "Groups can set their own." waits until a
  group can set its own hops.
- **Notifications** lists the notification channels and the lock-screen
  option. **Diagnostics** follows iOS's page: versions, this app's log, and
  **Share diagnostics**, with no share preview. **About** is new.
- **Phase 1:** the overview holds Identity alone, plus a Developer section in
  debug builds; the other rows arrive with their pages.

# Batch 6: Large screens and large text

Batch 6a places the approved screens on wide windows: tablets, unfolded
foldables, medium-width windows, and phones in landscape. Each screen's content
stays as its phone board draws it. Batch 6b draws the same screens at large
font sizes, from what the audits found. Both are built (Phase 5).
[Open decisions](open-decisions.md#large-screens) explain the choices, and
[product structure](product-structure.md#app-level-pages-and-dialogs-on-wide-windows)
states the rules.

## AO. Large-screen dialogs

[![Large-screen dialog mockups: New group in the dialog surface over Settings on a tablet, Join group with the keyboard up, a dialog open with the radio disconnected, the dialog on an unfolded foldable and the full-screen form on the folded one, and New group beside the rail at medium width](mockups/large-screen-dialogs.svg)](mockups/large-screen-dialogs.svg)

- From 840 dp wide and 480 dp tall, **Join group**, **New group**, a
  device's **Wi-Fi network**, **Regions for this place**, and **Choose a
  radio** open in a dialog surface: at most 640 dp wide, over a scrim on the
  content area only. The rail stays live.
- The surface's bar has no radio control; the rail header's is the one.
  Tapping the scrim does nothing; Back, Esc, and a rail selection close it
  through the usual guards.
- With the keyboard up the surface shrinks to the space above it and its
  bar stays in view. The banner stays under the scrim.
- Narrower or shorter windows, a phone in landscape included, show the
  full-screen form in the content area beside the rail. Folding keeps the
  entry and its text.
- **Phase 5:** the surface is a fixed size, 90% of the window or the space
  above the keyboard, rather than wrapping a short form. Choose a
  radio in the surface keeps its Back arrow.

## AP. App-level pages on large screens

[![App-level page mockups: Radio Detail beside the rail, a linked peer page, choosing a radio in the dialog surface, Manage device from a linked peer page, device setup's scan list, adding a manual path hop, and Radio Detail at medium width](mockups/large-screen-pages.svg)](mockups/large-screen-pages.svg)

- From 600 dp, Radio Detail from the radio control, linked peer pages and
  what they push, Device setup, DFU, and Manual path draw in the content area
  beside the rail, in a 600 dp column. The place picker and the QR scanner
  take the whole content area.
- The destination that was showing stays selected in the rail. A rail
  selection closes these pages first, through their guards.
- No host row and no **Replace host**, as on a phone.
- Beside the rail, pages draw without the detail pane's card.
- **Phase 5:** pages and the surface open and close without motion; the back
  gesture shrinks the top one only when going back reveals what is beneath
 . **Apply and go back**, chosen when a rail selection asks, applies
  and stays on the destination; a second tap switches.

## AQ. Large text

[![Large-text mockups at 200% font size: reflowed conversation and peer rows with a tablet list pane at 150%, settings and management rows with stacked segmented buttons, the top bar with the title on its own rows, dialogs in landscape and portrait, map, neighbor, and group rows, a thread with the reaction sheet, the problem banner at 200% and 130%, contact exchange with stacked buttons, and the peer page](mockups/large-text.svg)](mockups/large-text.svg)

- Boards are a 360 × 800 dp phone at 200%, unless a board says otherwise.
- A row reflows when its width divided by the font scale is under 250 dp.
  Reflowed, titles take every line they need; a value or a time moves under
  the text at the start, and a switch moves under it at the end. Below the
  threshold, a value takes at most half the row and wraps there.
- When rows reflow, a top bar whose title would be cut, or that has a
  subtitle, puts the title on its own rows under Back, the actions, and the
  radio control; they scroll away with the content. Threads keep one line.
- When rows reflow, the problem banner shows its title and action only. At
  any size its action moves under the text when beside it would leave the
  text less than half the row.
- Two buttons that do not fit side by side stack full width, the main action
  on top. Segmented buttons whose labels would wrap stack one option per
  line. Dialog buttons stack at the end, confirm on top.
- The map's scale bar and attribution keep their size at every font size.
- **Phase 5:**
  - Reflowed, the peer page's verbs keep one row in thirds only when each
    word fits its third; otherwise they stack one per line.
  - Diagnostics' filter, IP method, Reach, the hint form, and Add hop's tabs
    stack by AQ-2's rule, as Forwarding does.
  - The stored-data banner drops its detail line too.

