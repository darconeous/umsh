# Text Messages

> ![NOTE]
> This section is an early work in progress and this protocol may change significantly.

The text message protocol carries human-readable text between nodes (unicast) or from a node to a group (multicast).

The payload consists of a CoAP-style option list terminated by a `0xFF` byte, followed by the message body. All options are non-critical—unrecognized options are ignored and the remainder of the message is displayed normally.

## Message Options

Every recognized option is a singleton unless a specification explicitly declares otherwise. How a receiver treats a duplicated recognized option depends on the option's role:

- An option that carries identity, sequencing, or reference semantics—Message Type, Message Sequence, Regarding, Editing, and extension options in the same role such as Sender Sequence—cannot be trusted when repeated, even if the repeated values are identical. The option is treated as undecodable.
- A presentation option—Sender Handle, Background Color, Text Color—keeps the first occurrence when repeated; later occurrences are ignored and MAY be reported diagnostically.
- Duplicates of a zero-length flag option—Sequence Reset, Group Resend—are idempotent.

Repeated unrecognized options remain ignorable.

A sender that sees a message delivered must be able to rely on its body being shown. A receiver MUST display a message that has a body, whatever it could not interpret about the message, unless the message is a reaction. It loses only the meaning of the option it could not interpret:

- An option a receiver cannot decode is otherwise ignored.
- A message whose Message Sequence cannot be decoded is displayed as an unsequenced message.
- A message whose Message Type is unrecognized or undecodable is displayed as a basic text message.
- A basic text message whose Regarding is undecodable, or of the wrong width for the conversation, is displayed as a reply to an unknown message.
- A message whose Editing is undecodable is displayed as a new message, marked as having been received as an edit of an unknown message. So is an edit whose original the receiver does not hold.
- A body that is not valid UTF-8 is displayed with each invalid sequence replaced by U+FFFD.

A reaction whose Regarding is undecodable or of the wrong width has nothing to attach to and is not displayed, nor is a message with no body whose Message Type or Editing could not be interpreted. Either way, its sequence position is accounted for as with [Message Unavailable](#message-type).

| Number | Name | Value |
|---:|---|---|
| 0 | Message Type | 0 or 1 bytes |
| 1 | Sender Handle | UTF-8 string |
| 2 | Message Sequence | 1 or 3 bytes (see below) |
| 3 | Sequence Reset | 0 bytes (flag) |
| 4 | Regarding | 1, 2, or 4 bytes (see below) |
| 5 | Editing | 1 byte |
| 6 | Background Color | 3 bytes, RGB |
| 7 | Text Color | 3 bytes, RGB |
| 8 | Group Resend | 0 bytes (flag) |
| 9 | Padding | Anything |
| 10 | Timestamp Sent | 4-byte unix timestamp |

### Message Type

| Value | Name | Rendering |
|---:|---|---|
| 0 | Basic text | Displayed in a text bubble |
| 1 | Status text | Displayed inline as "[HANDLE] [MESSAGE]" (similar to IRC `/me`) |
| 2 | Message Resend Request | Not displayed; see the body rules below |
| 3 | Message Unavailable | Not normally displayed; see below |

If absent or empty, the message type defaults to 0 (basic text).

A client MAY send status text when a user starts a new message with `/me `, removing that prefix from the body. Replies are not treated this way.

The presence of the `Regarding` option changes the semantics a bit: A **reply** is a type 0 message with a `Regarding` option specifying which message is being replied to. A **reaction** is a type 1 message with a `Regarding` option specifying which message is being reacted to; the body is a single Unicode emoji or a short text token such as `+1`, `-1`, `!`, or `?`. Implementations may differentiate reactions from plain status text by the presence of the Regarding option.

Reaction bodies SHOULD be short text tokens rather than emoji: `<3`, `+1`, `-1`, `ha`, `!`, and `?` cover the common reactions in one or two bytes. An emoji the user picks from the full set MAY be sent as that emoji. The tokens are not emoji: a receiver MAY display each as an emoji or as a symbol of its own. Receivers SHOULD accept the equivalent spellings—`♥` for `<3`, `haha` or `lol` for `ha`, `!!` for `!`, letter case being insignificant—as well as the emoji listed below, and SHOULD render a reaction as a single glyph, taking the first extended grapheme cluster ([UAX #29](https://www.unicode.org/reports/tr29/)) when a body carries more, so that a sequence such as 👍🏽 or 🇫🇷 stays whole.

There are six canonical reactions:

| Name | Equivalent Emoji | Acceptable ASCII Representations
|------|------------------|-------------------------------------
| Approve | 👍 | `+1`
| Disapprove | 👎 | `-1`
| Love | ❤️    | `<3`
| Haha | 🤣    | `ha`, `lol`, `haha`
| Surprise | ‼️ | `!!`, `!`
| Question | ❓ | `?`

A sender has at most one reaction in force per message. Sending another supersedes the previous one, and a reaction with a zero-length body withdraws it; a receiver displays the most recently received reaction from each sender (unless it was withdrawn).

Reactions reference the original message's ID even when the message has since been edited, as [Editing](#editing) requires of every reference. A receiver MAY additionally tolerate a reaction that names an edit's own ID by resolving it to the message that edit replaced.

A message resend request is itself not a message but a request to re-send a message that was inferred to exist but was not received. Such a request SHALL contain exactly one Message Type option with value 2 and exactly one Message Sequence option identifying the missing frame. A request with duplicate Message Type or Message Sequence options is invalid and MUST be ignored. It MAY also contain the Group Resend flag described below and SHOULD NOT contain any other options. After validating the required options and the Group Resend flag, receivers MUST ignore every other option and the entire body. Senders SHOULD use an empty body. The request MUST be received via unicast (for messages sent by unicast) or group unicast (for messages in a group, whether in its Group Chat or in a one-to-one conversation), and SHALL be dropped if received via broadcast or multicast.

A resend request identifies exactly one missing frame, and a successful response retransmits exactly one frame. The 1-byte Message Sequence form requests a message by ID without specifying a fragment; the sender responds with the unfragmented message or, if it was fragmented, with fragment zero. The fragment count carried in fragment zero lets the requester ask for any remaining fragments individually. The 3-byte form requests one specific fragment.

Responses to a message resend request are optional and MAY be ignored.

Not all messages are available to be resent; for example, a requested message may have been deleted or evicted. In that case, the original sender SHOULD respond with Message Unavailable. A sender producing Message Unavailable SHOULD include only a Message Type option with value 3 and one Message Sequence option exactly matching the requested message or fragment. Its body SHOULD be empty.

Message Unavailable follows the delivery path appropriate to the requested conversation, just like a successful resend of the original message: direct-conversation responses use unicast, responses in a one-to-one conversation by group unicast use group unicast, and Group Chat responses use multicast to the group.

Once a receiver has unambiguously recognized Message Unavailable and its single Message Sequence option, it MUST ignore all other options and the entire body. The indicated sequence position is treated as accounted for, so it no longer remains a gap in that sender's sequence history. The receiver is not required to render a whole-message unavailable response in the UI.

When the three-byte Message Sequence form identifies a fragment, only that requested fragment is reported unavailable, even if the sender no longer has any part of the message. Other fragments remain independently repairable. The receiver SHOULD render the unavailable portion of the partial message as unavailable rather than continuing to show it as pending.

A node answers a resend request, with the message or with Message Unavailable, only for a Message ID it assigned recently in that conversation. It MUST NOT answer a request for an ID it has not assigned, and SHOULD NOT answer one for an ID assigned more than 15 minutes earlier; such requests go unanswered. An ID assigned but never transmitted is answered with Message Unavailable, which closes the gap it left. A request that goes unanswered cannot be told from one that was lost, so a request for a message more than 15 minutes old, or for an ID its sender no longer remembers, is best effort.

### Group Resend

A zero-length flag used only on a Message Resend Request received by group unicast. Both a request for a message missed from a Group Chat and a request for a message missed from a one-to-one conversation by group unicast arrive by group unicast. The presence of this flag selects the sender's Group Chat archive. Its absence selects the sender's archive for the one-to-one group unicast conversation with the requester.

A receiver MUST drop a request containing this flag if the request was not received by group unicast or if the option has a non-zero length. The flag has no meaning on other message types and MUST be ignored there.

### Sender Handle

A UTF-8 string containing the name or pseudonym of the sender. If not supplied, a handle may be inferred from previously received node metadata for the sender's address.

### Message Sequence

Associates a packet with a monotonically increasing message identifier maintained independently for each sender within each conversation, and optionally carries fragmentation state. The option is encouraged on all messages but is not required. Messages without this option cannot be directly referenced in replies or reactions.

The option value is either 1 byte or 3 bytes:

**1-byte form** (message ID only):

| Byte | Field | Description |
|---:|---|---|
| 0 | Message ID | Per-sender message identifier (wraps at 255) |

**3-byte form** (fragment):

| Byte | Field | Description |
|---:|---|---|
| 0 | Message ID | Shared by all fragments of the same message |
| 1 | Fragment Index | Zero-based position of this fragment |
| 2 | Fragment Count | Total number of fragments (must be 2 or greater) |

Rules:

- Message IDs are monotonically increasing per sender within each conversation, wrapping at 255. A one-to-one conversation by group unicast and the Group Chat of the same group are distinct conversations with independent sequence streams, even though they share group key material.
- When an ID wraps and is reused, the older message with that ID in the same conversation-and-sender stream is retired: it is no longer a valid target for Regarding, Editing, or a resend request in that stream. Retirement does not affect any other stream or already-displayed history.
- Messages smaller than `MTU`-32 bytes SHOULD NOT be fragmented.
- A fragment body carries at most 160 bytes, and a message has at most 10 fragments; senders MUST NOT exceed either limit. Larger fragment bodies and larger fragment counts are nevertheless syntactically valid; a receiver that will not reassemble such a message drops the assembly and MAY account for the ID as unavailable rather than leaving a gap.
- Fragmentation splits the body at byte boundaries. An individual fragment body is not required to be valid UTF-8; the reassembled body is validated as UTF-8 only after every fragment is present.
- Options from the first fragment (Fragment Index 0) apply to the entire reassembled message. Subsequent fragments MUST NOT include options that would override those of the first fragment, and any such options MUST be ignored by the receiver.
- During reassembly, missing fragments SHOULD be rendered as `[FRAGMENT MISSING]`, or an appropriately-localized equivalent. When a fragment boundary splits a UTF-8 code point, rendering discards the incomplete code point on each side of the gap; the substituted marker is part of the rendered display, not the message body.
- Out-of-order reassembly SHOULD be supported for fragments received within a reasonable amount of time (thirty seconds to two minutes). A receiver MAY reassemble an incomplete message again later at the user's request (see [Repair at the User's Request](#repair-at-the-users-request)).
- Edits (see [Editing](#editing)) carry their own message IDs and MUST NOT be referenced by subsequent Editing or Regarding options. The original message ID is the stable reference.

### Ordering, Gaps, and Automatic Repair

Message IDs compare using serial-number arithmetic modulo 256. Relative to the most recent ID accepted from a sender in a conversation, a forward delta of 1 through 127 is newer; a delta of 128 through 255 is old or ambiguous.

A forward delta greater than 1 within one conversation-and-sender stream means messages are missing from that stream. A gap in one sender's stream says nothing about any other sender in the conversation. After a short reordering grace period, a receiver MAY request each missing message with a resend request using the 1-byte Message Sequence form, subject to the limits below:

- Automatic repair is bounded: a receiver SHOULD NOT automatically request more than 8 missing messages from a single observed gap, and SHOULD apply per-peer and overall rate limits to all generated resend requests.
- A forward delta greater than the receiver's automatic-repair bound, an ambiguous delta, the first message observed from a sender, and the first message after a Sequence Reset all establish a new baseline. Receivers MUST NOT generate automatic resend requests to backfill across a baseline. A request for the fragments of a message the receiver already displays is not backfill.
- Repair of a Group Chat requires addressing a group unicast to the original sender, which requires that sender's full public key. A member holding only the source hint MAY first learn the key by multicasting to the group an [Identity Request](mac-commands.md#identity-request-1) whose only hint filter is one 3-byte `FILTER_NODE_HINT` of that hint. It sends the Identity Request only when it could send the repair request itself, automatically or at [the user's request](#repair-at-the-users-request). The Identity Request takes that request's delay and counts as that request against its limits, and the repair request follows the answer without further delay. The member takes as an answer only a key whose source hint is the one it asked for. A member that hears more than one such answer, within a short wait after the first, cannot tell which node sent the message, and renders the loss, as does a member that cannot learn the key.
- In a Group Chat every member observes the same loss at nearly the same moment, and one repair answered by multicast serves them all. A receiver MUST NOT automatically request repair of a Group Chat unless it has itself sent a message in that conversation within the last 60 seconds. It MUST delay the first request by at least the time elapsed since that message plus an independently randomized interval, MUST cancel a pending request when the missing message—or a Message Unavailable naming it—arrives in the group before the request is sent, and SHOULD NOT send more than two automatic requests for any one missing message or fragment.
- A receiver that does not repair a Group Chat automatically SHOULD let the user ask for what is missing, as [Repair at the User's Request](#repair-at-the-users-request) describes.
- Room conversations are unicast; room repair requests are sent directly to the room without the Group Chat jitter, and responses repair only the requester.

A repaired message occupies its position in **sequence order** within the sender's stream, not the position at which it happened to arrive. A receiver MAY reserve that ordered position when the gap is first observed—rendering a pending-gap placeholder there while a repair is outstanding—and fill the same position in place when the message arrives, rather than appending it at the end of the transcript. A message that fills a reserved position after later messages are already displayed MAY be marked as having arrived late. A gap whose repair is ultimately exhausted, expired, or disclaimed by the sender MAY be presented as an unavailable position rather than silently removed.

When a message is delivered in fragments, a receiver SHOULD raise any user-facing notification once the final fragment is received, or once a bounded latency (on the order of thirty seconds) has elapsed since the first fragment—whichever comes first—so a stalled reassembly still notifies without waiting for the full reassembly lifetime.

### Repair at the User's Request

A receiver MAY let the user ask for a missing message from its placeholder, or for the missing fragments of an incomplete message it displays. These requests are sent only in response to that user action, and the Group Chat rules above that delay or withhold automatic requests do not apply to them.

- A missing message is requested with one resend request in the 1-byte form.
- An incomplete message is requested with one resend request in the 3-byte form for each fragment the receiver lacks, each sent once and paced by the per-peer rate limits. It needs no quiet period.
- A receiver that no longer holds the incomplete message for reassembly MAY reassemble it again, requesting each of its fragments. It MUST NOT then display less of the message than it already displays, and it SHOULD display the result only if it agrees with what is displayed.
- In a Group Chat, every response is multicast to the group. A receiver SHOULD have at most one incomplete message being requested in each Group Chat at a time.

### Sequence Reset

A 0-byte flag option that signals the sender has reset its message ID counter for the current conversation—for example, after losing that conversation's persistent sequence state. Receivers SHOULD discard cached message context for this sender in this conversation, including pending fragment reassembly state. State for the same sender in other conversations is unaffected.

The Sequence Reset option SHOULD accompany a Message Sequence option bearing the sender's new starting ID. In the absence of a Message Sequence option, receivers SHOULD treat the next message from that sender as starting a fresh sequence.

Reset announcement is lazy and scoped to the affected conversation: the sender includes the flag on the next message it actually sends in that conversation. Senders do not transmit standalone reset messages preemptively to conversations they are not otherwise sending to.

### Regarding

References a previously sent message for the purposes of replies and reactions.

The option length depends on the conversation, not on how the MAC packet is addressed:

- **One-to-one conversation** (unicast, or group unicast with a single logical destination): the two parties number their messages independently, so the form says whose message is meant.
    - 1 byte: the Message ID of a message sent by the recipient of this frame.
    - 2 bytes: the Message ID of a message sent by the sender of this frame, followed by `0x00`. Any other second byte is undecodable.
- **Group Chat** (delivered by multicast to the group): 4 bytes—the 1-byte Message ID followed by the first 3 bytes of the source public key of the original sender.

The source prefix is necessary in a Group Chat to disambiguate messages from different senders that may share the same Message ID. This means a message cannot be referenced if it is more than 255 messages old in that sender's sequence, or if the user has since reset their sequence ID.

A receiver MAY accept a 1-byte Regarding that matches none of its own messages as a reference to one of the sender's.

In chat rooms, the room assigns canonical Message IDs across all senders (see [Chat Rooms](app-chat-rooms.md#room-update)), so the 1-byte form is used and no source prefix is needed.

### Editing

Indicates that this message replaces a previously sent message in the same conversation and sender scope. The option value is 1 byte: the Message ID of the message being edited. No source prefix is needed because the source scope comes from the enclosing packet. For unicast and group unicast, pairwise authentication binds that source to a peer key. For multicast, the MIC proves only possession of the group key; the source is a claimed identity, and one group member can impersonate another. A multicast whose [frame signature](security.md#frame-signatures) verifies is the exception: the signature binds it to the signer's key.

An edit with a zero-length body signals deletion of the original message.

For as long as a client retains sequence history for an edited or deleted message, it SHOULD retain the stable original-message identity or a tombstone so that references can still be resolved. A client MAY retain prior revision content, including deleted content, for edit-history display; this is a local storage and privacy policy rather than a protocol requirement.

Edit messages carry their own Message IDs. References in subsequent Editing or Regarding options MUST use the original message's ID, not the edit's ID.

Once a message has been edited or deleted, its superseded content MUST NOT be retransmitted: a resend request naming the original Message ID is answered with the current content re-issued under that ID, or with Message Unavailable—never with the pre-edit bytes. This obligation is durable; it survives restarts of the sending node. Retaining superseded content locally for the sender's own review remains permitted, per the retention note above.

A receiver holding an unrepaired gap at an edited message's original ID MAY treat an arriving edit that references it as satisfying that gap—the edit already carries the position's current content—and cancel the pending repair rather than requesting content the sender is no longer willing to send.

How edits are presented to users is implementation-defined. Implementations typically display only the most recent edit, with some indication that edits exist, and an optional mechanism to view edit history.

### Background Color

Three bytes (red, green, blue) specifying a suggested background color for the text bubble. Receivers may ignore this option. If supported, implementations should ensure adequate contrast with the text color.

### Text Color

Three bytes (red, green, blue) specifying a suggested text color. Receivers may ignore this option. If supported, implementations should ensure adequate contrast with the background color.

### Padding

The padding option is used to add padding to a message to obfuscate the true
length of the message. All instances of this option and their values SHALL be
ignored by the receiver.

## Message Body

The message body is a UTF-8 string.

### Group Invitations

A basic text message whose entire body, ignoring leading and trailing whitespace, is a [group URI](uri-formats.md#group-uris) invites its recipients to that group. A receiver that recognizes the URI MAY present the message as an invitation to join; one that does not displays the body as text.

### Test Messages

A basic or status text message in the [`EMERGENCY`](groups.md#emergency) group is a *test message* when its body, ignoring leading whitespace, begins with `TEST:` in any ASCII letter case. For a fragmented message, the body of fragment zero decides.

Unless the user has opted in to test messages, a receiver SHOULD NOT raise any alert for a test message: no sound, vibration, notification, screen wake, or unread indication. The message is still stored and displayed.
