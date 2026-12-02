# iOS User Stories and Flows

These stories define observable product behavior. They intentionally avoid
implementation architecture.

## Identity and onboarding

### IOS-ID-01: Create an identity

**As a new user,** I want to create my UMSH identity before choosing a radio so
that my network identity belongs to me rather than to nearby hardware.

Acceptance criteria:

- The app creates the identity in platform secure storage.
- The app shows a display name and the exact 44-character Base58 public address.
- The app explains that the public identity is shareable and the private key is
  not.
- Leaving onboarding does not discard an already-created identity.
- The app does not claim the identity is backed up or synchronized unless that
  mechanism is active and verified.

### IOS-ID-02: Share public identity

**As a user meeting someone in person,** I want to show a QR code for my public
identity so they can message the correct node without typing a key.

Acceptance criteria:

- The default QR includes the public key, signed identity metadata, and no
  location.
- The screen labels the information **Public** and displays the complete
  fixed-width Base58 address.
- The user can change included metadata before regeneration.
- Copy and system Share produce the same logical URI as the QR code.
- No private key material is ever displayed or exported.

### IOS-ID-03: Protect an identity-changing action

**As a user,** I want identity deletion to describe its consequences so that I
do not mistake it for disconnecting a radio.

Acceptance criteria:

- The confirmation names the identity and exposes its complete Base58 address.
- It distinguishes phone identity, messages and saved nodes, BLE bonds, and
  radio settings.
- Cancel is the default action.
- A failed or unconfirmed message can never silently re-send under a
  replacement identity; retry re-validates the current identity first.

### IOS-ID-04: Export an identity for recovery

**As a user,** I want to export a protected copy of my identity so that losing
this phone does not mean losing who I am on the mesh.

Acceptance criteria:

- Export is an explicit action inside Identity settings, available only when
  the protected export format (`docs/protocol-legacy/src/identity-export.md`) is
  implemented.
- Export requires choosing a passphrase, with guidance that the export is
  only as strong as the passphrase.
- The result is clearly labeled as containing the private key and is visually
  and verbally distinct from sharing the public identity.
- The export artifact is unusable without the passphrase.
- Public identity sharing (QR, Copy, Share) never includes exported private
  material.

### IOS-ID-05: Restore an exported identity

**As a returning user with a new phone,** I want to restore my previously
exported identity during onboarding so that the mesh continues to recognize
me.

Acceptance criteria:

- The restore entry appears in onboarding and Identity settings only when the
  protected export format is implemented; it is hidden, not disabled, before
  then.
- Restore requires the export artifact and its passphrase, and commits
  nothing before an explicit confirmation.
- The preview shows the display name and complete 44-character Base58 address
  before commit.
- A restored identity advances its frame counters past any value the previous
  installation could have used before sending authenticated traffic.
- Restore never merges with an identity already on the phone; replacing one
  is a separate, explicitly destructive action.
- The flow warns that the exporting device must stop using the identity, that
  the app cannot verify remote erasure, and that simultaneous use is
  unsupported. It does not require a false erasure confirmation.

## Radio setup and recovery

### IOS-RAD-01: Pair a first radio

**As a new user,** I want the app to find compatible nearby radios and guide me
through physical-presence pairing.

Acceptance criteria:

- Bluetooth permission is requested in response to **Find a radio**.
- Only compatible service advertisements are shown by default.
- The app explains button/PIN/OOB requirements before invoking the system
  pairing step.
- Pairing progress distinguishes scanning, connecting, securing, and reading
  capabilities.
- Failure provides a specific retry or recovery suggestion.

### IOS-RAD-02: Reconnect a trusted radio

**As a returning user,** I want my trusted radio to reconnect without entering
pairing mode again.

Acceptance criteria:

- The app attempts reconnection to the selected trusted radio.
- A connection loss creates an actionable banner without deleting drafts and
  shows the last-known radio battery with its age.
- The app verifies the configured host identity after attachment.
- Queued inbound frames are drained only after session and identity checks.
- Every connected status control includes the current radio battery/power state
  or says that it is unavailable.
- In normal state, the companion-status control occupies the centered top
  toolbar group on every app screen and shows compact connection and battery
  symbols with a full accessible label.
- Its tap target remains at least 44 by 44 points even though the visible
  symbols are smaller.
- A connection problem expands in that slot rather than moving the radio state
  to a screen-specific location; the banner appears below the toolbar and above
  the page title/content.

### IOS-RAD-03: Take over a previously used radio

**As a user pairing a second-hand or shared radio,** I want to know what will be
erased before assigning it to my identity.

Acceptance criteria:

- The app stops before replacing a mismatched host identity.
- The sheet says old host-domain queue, filters, and delegated keys are erased.
- The sheet says radio identity, BLE pairing, and radio settings remain.
- Replace is deliberate and Cancel leaves the old host domain intact.

### IOS-RAD-04: Configure a radio safely

**As a non-expert user,** I want to select a regional preset instead of raw LoRa
parameters.

Acceptance criteria:

- Presets show region and a human-readable purpose.
- Regulatory and hardware constraints limit invalid combinations.
- Raw parameters are available in an Expert disclosure.
- Unsaved edits do not masquerade as active radio state.
- A failed apply leaves the last authoritative configuration visible.

### IOS-RAD-04A: Recognize the radio as a peer

**As a user with a radio-owned UMSH identity,** I want that identity to appear
consistently in the peer model without being removable like an ordinary peer.

Acceptance criteria:

- When a saved radio exposes a complete device public key, Network contains
  exactly one peer for that key.
- The peer is labeled **Companion radio identity** and links to Radio Detail.
- Ordinary peer removal is unavailable while the radio remains saved.
- The peer is distinct from the active phone identity and does not imply
  management authorization.
- Forgetting the radio removes the association and protection but does not
  silently erase conversations or protocol evidence involving the identity.
- A radio that exposes no device identity does not create a synthetic peer.

### IOS-RAD-05: Understand offline assistance

**As a battery-conscious user,** I want to know what my radio can do when the
app is not connected.

Acceptance criteria:

- The summary separately describes filtering, inbound buffering, group
  recognition, and delegated acknowledgments.
- The app names capability limitations of the current radio.
- Enabling key provisioning includes a concise security disclosure.
- The interface never claims the radio holds the user's private identity key.

### IOS-RAD-06: Set up a device that is not this phone's radio

**As a user with more than one UMSH device,** I want to configure a device from
my phone without giving up the radio my phone is already using.

Acceptance criteria:

- Device setup is reachable from Settings and runs as a foreground sheet.
- The sheet asks what the device is for before it scans for one.
- The companion radio stays connected and usable throughout, and setup never
  redirects the phone's traffic to the device being configured.
- The scan list marks the phone's own radio and does not offer it for setup.
- Devices are listed in the order they were first heard and are not reordered
  when a name arrives later; insertions and removals are animated.
- The device's host ownership—not configured, this phone, or another host—is
  stated as information; a device belonging to another phone remains editable
  and its host domain is untouched.
- The device's own UMSH identity is reachable from the editor through the same
  node identity screen used elsewhere, including its complete address and
  shareable code; a device that exposes no identity says so.
- Saving that node to Network is available and explicitly local: nothing is sent
  to the node and it does not become a messaging peer.
- The app claims nothing: after setup the device has no new relationship to this
  phone beyond the Bluetooth pairing it already required.
- Nothing about the device is remembered after the sheet closes unless the user
  saved it.
- A dropped link ends the session with a stated reason and a retry, and says
  that nothing was changed on the device.

### IOS-RAD-07: Commission a repeater

**As someone deploying a repeater,** I want to say which traffic it relays
without confusing that with its radio settings.

Acceptance criteria:

- Repeater settings appear only for a device that can forward.
- Forwarding is a single explicit choice, and the interface states what the
  device does in each state.
- Routing regions are labeled as a routing domain and are never presented as a
  frequency, band, or radio preset.
- A region is entered as a short code, a region name, or a raw code, and is
  displayed with its code in every list and picker.
- A region typed again in a different capitalization respells the entry it
  matches; it never appears twice.
- An empty region list is described as forwarding traffic from every region, not
  as forwarding nothing.
- Tagging untagged traffic is opt-in and offers an explicit "don't tag" choice;
  only a region the device relays can be selected.
- The role may be left for the device to derive, and the editor states the role
  the device will advertise as a result.
- Applying writes the whole policy as one operation, saves it on the device, and
  reads it back; a value the device reports differently is named.

### IOS-RAD-08: Set up a tracker without answering for the whole device

**As someone taking a new board out of its box,** I want to say what it is for
and be asked only about the things I am the one who knows.

Acceptance criteria:

- Choosing a setup goal presents a short sheet, not the full editor.
- Everything the role settles—forwarding, the radio switch, the advertised
  role, mobility, the time zone, the clock—is decided without being recited
  back.
- The radio profile is the exception and is shown, because a node on the wrong
  profile is not broken, it is alone. It is copied from the phone's own radio,
  and asked for when there is no radio to copy from.
- The sheet carries no live readings: no fix, no coordinates, no battery, no
  find-this-device.
- A device that cannot serve the goal is refused when it attaches, with the
  reason, rather than offered a sheet that would not work.
- A device that merely cannot do part of it is set up anyway, and the sheet
  says which part.
- Applying reports one result for the whole write, and offers to save the device
  to Peers, to review every setting, or to set up another device.

## Import, discovery, and saved nodes

### IOS-DIS-01: Scan another person's node URI

**As a user,** I want to scan a person's code and inspect it before starting a
conversation.

Acceptance criteria:

- The scan parses locally and opens Node Identity Preview.
- The preview shows the complete Base58 address or canonical rendered node hint,
  advertised metadata, signature, freshness,
  and conflicts.
- The user can Message, Save Contact, or Cancel.
- Scanning alone does not save or transmit anything.

### IOS-DIS-02: Open a UMSH URI from another app

**As a user receiving a UMSH link,** I want it to open the same safe import
preview as a scanned code.

Acceptance criteria:

- Node, group, and resource links route to type-specific previews.
- Malformed values remain visible enough to diagnose or copy, without partial
  import.
- Duplicate keys update/merge rather than create silent duplicates.
- Unknown supported-safe parameters are retained where practical.

### IOS-DIS-03: Review observed nodes

**As a user,** I want to see nodes learned from the mesh without having them all
land in my saved list.

Acceptance criteria:

- Network distinguishes Contacts from Recent/Observed nodes.
- Rows show source, role/capabilities, and last observation.
- RSSI is not labeled as distance.
- A node can be messaged when capable without first being saved.
- A local mnemonic alias is not overwritten by later advertisements.

### IOS-DIS-04: Inspect a location with honest precision

**As a user viewing a node on the map,** I want to understand how precise and
fresh its position is.

Acceptance criteria:

- Coarse location is rendered as an area, not an exact centered pin.
- Precision and timestamp/observation age are readable without color.
- Reported node location is distinguishable from the phone's location.
- No location is inferred when the node did not publish one.

### IOS-DIS-05: Run peer discovery

**As a user arriving in a new area,** I want a bounded discovery session so I
can see nodes that are currently announcing or communicating.

Acceptance criteria:

- The app says discovery listens for identity-bearing traffic and cannot find
  every silent node.
- Results stream in, deduplicate by public key, and remain known nodes rather
  than automatically saved ones.
- The session has a visible end and can be stopped.
- Announce My Identity previews audience, flood scope, and included location.
- Refreshing a known node may use a unicast Identity Request; discovering an
  unknown node does not pretend that request is possible without its address.

### IOS-PEER-01: Recognize a peer consistently

**As a user,** I want the same peer to have the same compact identity marker
throughout the app.

Acceptance criteria:

- The fallback avatar uses the peer's raw three NodeHint bytes as RGB.
- Avatar text is exactly `NodeHint::to_string()`, laid out as two characters
  over two, or two over one for a three-character form.
- Avatar text uses the system monospaced typeface and scales proportionally
  with the circle rather than retaining one fixed glyph size.
- Black or white text is selected by the greater WCAG contrast ratio.
- The accessible label includes the canonical rendered NodeHint.
- The avatar appears consistently in conversation rows, direct-chat headers,
  Group Chat sender labels, Network/discovery rows, and Peer Detail.
- The avatar is never treated as cryptographic verification or collision-free
  identity.

### IOS-PEER-02: Set a mnemonic alias

**As a user,** I want to assign a memorable local alias without changing what
the peer advertises.

Acceptance criteria:

- The name on Peer Detail is an editable field; emptying it removes the alias.
- The alias becomes the primary label throughout the app.
- The advertised name remains visible in Peer Detail, in quotes under the
  alias, and searchable.
- The alias is local-only unless the user explicitly includes it in shared
  metadata.
- Removing the alias restores the advertised-name or unnamed-node fallback.

### IOS-PEER-03: Inspect and share peer identity

**As a user,** I want one peer-detail screen for identity, communication, and
security actions.

Acceptance criteria:

- Tapping a direct-chat title/avatar or peer row opens the same Peer Detail.
- The screen shows the exact 44-character Base58 public key, in groups of
  four; tapping it copies the key without spaces and says so briefly.
- Share shows the QR code and the link, and offers Copy Link and the system
  share sheet. Each exposes public identity information only.
- Message, Neighbors, Ping, and Manage follow the node's advertised
  capabilities; PFS actions appear only when the peer is eligible.
- Returning to a direct chat preserves its draft and transcript position.

### IOS-PEER-04: Ping a peer

**As a user,** I want to test reachability without mistaking packet loss for an
offline verdict.

Acceptance criteria:

- Ping opens a sheet that sends one acknowledged No-Op and counts the time
  waiting.
- Its MAC ack reports round-trip time, hops, and the path, with a signal
  reading for each leg.
- Timeout reports **No reply**, not **Offline**, and crosses out the line.
- Opening Peer Detail does not automatically or repeatedly ping.

### IOS-PEER-05: Control and inspect PFS with a peer

**As a user,** I want to choose whether my messages to a peer use PFS, and see
whether a session is held now.

Acceptance criteria:

- Peer Detail shows an **Automatic PFS** switch and a **PFS session** row whose
  value is **None**, **Starting…**, or **Active**.
- The **PFS session** page shows the status, when an active session ends, who
  started it, the last session's or attempt's outcome, and any retired
  session, with one action: **Start session**, **Cancel**, or **End session**.
- **Start session** and **End session** act at once, with no confirmation, and
  leave the switch as it is.
- With **Automatic PFS** on, a message that cannot get a session fails to a
  resend choice offering **Send without PFS**; it is never sent without PFS
  silently.
- Avatars and the conversation header carry no PFS cue, and active traffic
  remains associated with the stable peer rather than an ephemeral address.
- Current PFS status does not retroactively label older messages as PFS
  protected.

## Direct and group messaging

### IOS-MSG-01: Send a direct message while connected

**As a user,** I want to send text and understand whether it reached the peer's
node.

Acceptance criteria:

- Pressing Send immediately creates one optimistic local message.
- Local radio acceptance and remote MAC acknowledgment are distinct states.
- **Delivered to node** appears only with valid end-to-end evidence.
- Failure offers Retry and Details without duplicating the logical message;
  retry is only ever a manual action on the failed message.
- Retry reuses the logical message's text-protocol Message Sequence ID while
  fresh packets receive fresh counters; a receiver that already accepted the
  message reconciles the resend instead of displaying another bubble.
- MAC scheduling, backoff, and retransmission may occur while the original
  user-initiated send is active and do not constitute a deferred UI send.

### IOS-MSG-02: Compose while disconnected

**As a user with a disconnected radio,** I want to keep writing without losing
my work and to understand that sending requires the radio.

Acceptance criteria:

- The draft survives navigation and app relaunch according to data settings.
- Send has a visibly blocked treatment while no radio is connected; activating
  it sends nothing and explains that a connected radio is required.
- No outbox item is created; nothing transmits automatically on reconnection,
  and reconnecting re-enables Send with the draft intact.
- If a send ends at disconnection without its expected acknowledgment, it
  shows terminal **Delivery unconfirmed** rather than waiting for reconnection.
- Valid late evidence may upgrade that result, but the UI does not show it as
  pending in the meantime.

### IOS-MSG-03: Send a fragmented message

**As a user writing a longer message,** I want to know it costs multiple frames
and whether every part completes.

Acceptance criteria:

- Before Send, the composer says **Will send as N parts**.
- Sending progress refers to the logical message, not N duplicate bubbles.
- Missing or failed fragments produce **Partially sent** or **Failed** details.
- Received incomplete messages display a missing-content marker.

### IOS-MSG-04: Reply or react

**As a user,** I want familiar reply and reaction actions without creating
invalid wire references.

Acceptance criteria:

- The action is offered only when the message can be referenced in context.
- Otherwise **Quote in new message** remains available.
- Replies show a compact source preview.
- Reactions/emotes remain accessible as text, not color or animation alone.

### IOS-MSG-05: Edit or delete my message

**As a sender,** I want to correct a recent message while retaining honest
history.

Acceptance criteria:

- Only locally eligible messages offer Edit/Delete.
- The transcript shows the latest version and an **Edited** marker.
- Delete sends the protocol's zero-length edit and renders a placeholder.
- Subsequent references use the original stable message reference.

### IOS-MSG-06: Understand a duty-limited send

**As a user,** I want the composer to stop me before the radio rejects a
message for exceeding its airtime limit and to tell me when I can try again.

Acceptance criteria:

- When current radio information proves the complete logical message would
  exceed the configured duty limit, Send has a visibly blocked treatment;
  activating it sends nothing and explains the limit.
- The draft remains in the composer; no deferred application-send item is
  created.
- The explanation shows the earliest reliable retry time or an explicitly
  labeled estimate. If the radio cannot provide enough information, it says
  that an exact time is unavailable.
- If the radio unexpectedly returns `STATUS_DUTY_LIMIT`, the attempt becomes
  **Failed**, retains a manual Retry action, and never starts a new
  application-level attempt automatically. This does not constrain MAC retries
  within the original active attempt.
- The same behavior applies to direct, Group Chat, and room composers and accounts
  for all fragments of a logical message when that estimate is available.

### IOS-GRP-01: Join a private group from a QR code

**As an invited user,** I want to understand that the scanned value is a shared
secret before joining.

Acceptance criteria:

- The preview labels it **Private group invitation**.
- It explains possession grants membership and multicast sender authentication
  is shared-key based.
- Name, region, and hops are shown as editable/reviewable local details.
- Confirm adds one group and opens its conversation; Cancel retains nothing.

### IOS-GRP-01A: Send a Group Chat message

**As a Group Chat participant,** I want a familiar chat transcript and composer
so I can talk to everyone listening to the group.

Acceptance criteria:

- Before selection, the conversation row visibly says **Private group** (or
  the applicable group type) and does not rely on its icon alone.
- Selecting the Group Chat in Chats opens its transcript, not the group's
  settings or a recipient picker.
- The open header persistently identifies the destination as a group and
  multicast; a private symmetric group says **Everyone with the group key**.
- The transcript identifies each incoming sender above the message bubble.
- Incoming speakers are separated by deterministic NodeHint avatar, name, bubble boundary, and
  spacing between senders; identification does not depend on unique colors.
- Consecutive messages from one sender form a tighter visual cluster.
- Outgoing messages align to the trailing edge and use the standard outgoing
  bubble treatment.
- The composer sends one multicast text message to the group; it does not ask
  the user to choose individual recipients.
- The composer names the destination group, such as **Message Trail Crew**.
- The optimistic outgoing message appears once in the transcript.
- Successful local transmission becomes **Sent over radio**, never
  **Delivered to everyone**.
- The group title or Info button opens Group Detail without losing the
  draft or transcript position.

### IOS-GRP-02: Create and share a private group

**As a group organizer,** I want to create a random private group and invite
others out of band.

Acceptance criteria:

- The app generates the key locally.
- The share disclosure explains forwarding grants membership and removal
  requires rekeying in the current protocol.
- QR, Copy, and Share represent the same invitation.
- Leaving and deleting the key are clearly distinguished from muting chat.

### IOS-GRP-03: Join a public group

**As a user,** I want to join a public group without mistaking its name for a
password.

Acceptance criteria:

- Entry is restricted to the protocol's accepted ASCII form.
- The canonical lowercase value is previewed when different.
- The app labels the result public and derivable by anyone who knows the name.
- The Public group and `EMERGENCY` receive their required validation behavior.

### IOS-GRP-04: Interpret Group Chat send status

**As a Group Chat participant,** I want status wording that does not claim the
group received a message.

Acceptance criteria:

- Successful local transmission says **Sent over radio** in details.
- No Delivered check appears without recipient-specific evidence.
- Sender identity links to Peer Detail without auto-saving the sender.

### IOS-GRP-05: Inspect group membership honestly

**As a Group Chat participant,** I want to understand who has recently spoken
without mistaking that list for an authoritative roster.

Acceptance criteria:

- Group Detail labels the key-based membership model.
- A private or public symmetric group does not claim to know all members.
- Observed senders appear only as **Recently seen participants**.
- Sharing the invitation and leaving/deleting the key are clear first-class
  actions.
- Managed-member controls remain absent until the managed-group protocol is
  defined.

## Chat rooms

### IOS-ROM-01: Preview and join a room

**As a user discovering a chat-room node,** I want to inspect its capacity and
description before logging in.

Acceptance criteria:

- Room info can be fetched without login.
- Preview shows name, description, user counts, history bounds, and password
  requirement when supplied.
- The user chooses a handle and password only when needed.
- Saving the room node and joining the room are separate decisions.

### IOS-ROM-02: Reconcile a room message

**As a room participant,** I want my optimistic bubble to become the room's
canonical message rather than appear twice.

Acceptance criteria:

- The outbound message carries a sender sequence.
- The matching room echo updates the existing bubble with canonical ID/time.
- Identical rapid messages remain distinguishable.
- No echo leaves the message **Waiting for room** or eventually Failed.

### IOS-ROM-03: Catch up on room history

**As a returning room participant,** I want recent history and an honest path to
older available messages.

Acceptance criteria:

- Login requests messages since the last room timestamp.
- At most the automatic room batch appears without a manual history request.
- **Load earlier messages** requests a bounded older batch.
- The UI stops offering more when the room reports or demonstrates exhaustion.

### IOS-ROM-04: Log out without erasing history

**As a user,** I want to stop room push membership while retaining my local
record.

Acceptance criteria:

- Logout changes membership state and preserves local messages.
- Delete Local History is a separate destructive action.
- Rejoin can request missed messages based on the last stored room timestamp.

## Sensors and infrastructure

### IOS-NOD-01: Read a sensor resource

**As a user,** I want to inspect an advertised sensor value with its provenance
and age.

Acceptance criteria:

- The app names the source node, resource, units, and observation time.
- Stale data is labeled in text.
- A request in progress distinguishes radio transmission from a resource
  response.
- Unsupported resource content can be inspected in an advanced raw view.

### IOS-NOD-02: Inspect a repeater

**As a mesh operator,** I want to view repeater identity, regions, and route
evidence without implying that I can administer it.

Acceptance criteria:

- Observation details and administrative actions are separated.
- Management appears only when supported and authorized.
- Signal measurements retain units and are not converted to a universal score.
- Bridge/flood limitations can be inspected in diagnostics.

## Failure and maintenance

### IOS-ERR-01: Recover from connection loss

**As a user in a conversation,** I want an obvious but non-destructive response
when Bluetooth disconnects.

Acceptance criteria:

- A banner says **Radio disconnected** and offers Connect/Details.
- The banner shows **Last battery N%, AGE** or **Battery unavailable**, never an
  unlabeled stale reading.
- The current draft remains intact, and Send takes on a visibly blocked
  treatment whose action explains the reason instead of queueing anything.
- An active send that ends at the loss without its expected acknowledgment
  shows terminal **Delivery unconfirmed** rather than waiting for reconnection.
- Incoming-queue uncertainty is reconciled after identity/session checks.
- Reconnection does not reopen pairing for a valid bond.

### IOS-ERR-02: Export useful diagnostics safely

**As a user seeking support,** I want to export logs after reviewing sensitive
content.

Acceptance criteria:

- The Diagnostics page is the export's preview: it shows every log line the
  export carries.
- Message bodies, addresses, locations, radio names, and key material should be
  logged as private values.
- Private values are redacted at the source, so the export has no per-class
  switches: a redacted value cannot be added back.
- The user can cancel in the system share sheet.
- The report includes app, protocol, radio firmware, and capability versions.
