# Peer Identity, Avatars, and Secure Sessions

This chapter defines the shared peer presentation used by UMSH applications.
It applies to conversation lists, transcripts, discovery results, maps,
notifications, peer details, sharing previews, and accessibility descriptions.
Platform-specific applications adapt the controls but preserve the identity
and security meanings.

## Stable peer identity

A peer is keyed locally by its complete 32-byte public key, not by an
advertised name, alias, NodeHint, color, or PFS ephemeral address. Human labels
and deterministic avatars help recognition but are not cryptographic identity
proof.

When choosing the primary visible label, use this order:

1. the user's **local mnemonic alias**, when set;
2. the most recently accepted advertised name;
3. **Unnamed node**, accompanied by the canonical rendered NodeHint.

The alias is local metadata. Setting it does not transmit a rename, modify the
peer's advertisement, or alter cryptographic identity. Peer Detail preserves
the advertised name as a secondary field so the user can recognize changes or
mistakes. Search matches the alias, advertised name, complete public key, and
canonical NodeHint. Removing an alias immediately restores the advertised-name
fallback.

## Deterministic NodeHint avatar

Every peer has a deterministic fallback avatar derived from its
`umsh_core::NodeHint`. Use it wherever a peer icon appears unless the user has
explicitly chosen a local replacement icon in a future implementation. The
avatar must be reproducible across conforming applications.

### Construction

Given `NodeHint([r, g, b])`:

1. Obtain the avatar text from the standard Rust string representation,
   `NodeHint::to_string()`. Do not independently truncate Base58 text. This
   produces an exact four-character form such as `BtC5`, or a rare
   three-character star-terminated form such as `9v*`, according to the
   canonical addressing algorithm.
2. Fill the avatar outline (see [Avatar shape](#avatar-shape)) with the raw
   three-byte RGB value `#rrggbb`. The bytes are used directly; they are not
   derived from the rendered characters or passed through a palette.
3. For a four-character representation, place the first two characters on the
   top line and the final two on the bottom line. For a three-character
   representation, place the first two on top and the final character on the
   bottom. The `*`, when present, is displayed literally.
4. Use the platform's system monospaced font. Scale the glyph size with the
   avatar size so compact list/chat avatars do not reuse the larger detail
   avatar's type size.
5. Choose black or white text according to whichever produces the greater
   APCA lightness contrast (|Lc|, SAPC 0.0.98G) against the raw RGB
   background. Do not choose by a fixed brightness threshold or aesthetic
   preference. The WCAG 2 contrast ratio is not used here: it overrates black
   text on saturated mid-tones, so it picks black on purples and blues that
   read better in white.
6. Expose an accessible label such as **Node hint BtC5**. The color is never an
   identity label by itself.

Examples:

| Hint bytes | Standard text | Background | Text layout | Contrast text |
|---|---|---|---|---|
| `a1 b2 03` | `BtC5` | `#A1B203` | `Bt` / `C5` | black |
| `84 81 1b` | `9v*` | `#84811B` | `9v` / `*` | white |
| `5e a1 b2` | `7NQL` | `#5EA1B2` | `7N` / `QL` | white |
| `8b 60 f5` | `AP5R` | `#8B60F5` | `AP` / `5R` | white |

### Avatar shape

The outline tells what kind of node the avatar stands for. The first rule that
matches decides it:

1. **Circle**: the node advertises the Chat (TXT) capability or holds the
   Chat role.
2. **Rounded triangle**, pointing up: the node's role is Repeater or Bridge.
   The repeater capability bit alone does not qualify.
3. **Rounded hexagon**: every other node, including one whose role is unknown.

Only the outline changes. The text, its layout, and the fill are the same in
every shape, and the text sits at the shape's visual center: for the triangle,
its incenter rather than the middle of its bounding box. Anything drawn around
the avatar, such as a map marker's border, follows the
outline. The user's own identity is drawn as a circle.

Shape, like color, is never the only cue. The accessible label still names the
node hint, and a role that matters to a decision is stated in text.

The avatar does not resolve NodeHint collisions and must not be presented as a
verification mark. Peer Detail and trust-sensitive confirmation screens expose
the complete fixed-width 44-character Base58 public key.

### Custom replacement icons

A later release may let the user choose a local photo, symbol, or other icon for
a peer. Such a replacement is local-only by default and does not overwrite the
deterministic avatar for other users. The NodeHint avatar remains available in
Peer Detail and as the fallback if the replacement is removed or unavailable.

## Peer list rows

A peer row shows the avatar, the peer's label, and, as its second line, the
node's role (**Repeater**, **Chat**, **Tracker**, and so on). The avatar
already carries the NodeHint, so the second line never repeats it. When the
role is unknown, the row has no second line.

A saved companion radio's own identity is listed after every other saved
peer, favorites included.

## PFS on Peer Detail

PFS belongs only to a direct relationship with a saved peer. It does not apply
to a group. Avatars, conversation rows, and the direct-conversation header
carry no PFS cue; inside a conversation, the composer and bubble color is the
only one.

Peer Detail separates the standing preference from the live session with two
adjacent rows:

| Row | Kind | Shows |
|---|---|---|
| **Automatic PFS** | Switch | The per-peer preference, kept across restarts |
| **PFS session** | Value with disclosure | **None**, **Starting…**, or **Active** |

The switch shows only the preference, never whether a session is held. The
session row shows only the live state: never On or Off, never a failure, and
never a countdown. **Automatic PFS** off beside **PFS session** Active is a
valid pair: the peer started the session, or the user started it by hand.

Both rows appear only for a saved peer that can carry messages, and only where
the application can hold PFS sessions. They never appear for a group, an
unsaved node, or the companion radio's own identity.

### PFS session page

The **PFS session** row opens a page of the same name, pushed like Route and
Neighbors. It holds readouts and exactly one action. The **Automatic PFS**
switch is not repeated there.

| State | Status | Other readouts | Action |
|---|---|---|---|
| No session | None | Last session or Last attempt, when known | **Start session** |
| This device's request outstanding | Starting… | | **Cancel** |
| Peer's request answered, awaiting its confirmation | Starting… | | **End session** |
| Active | Active | **Ends in** the accepted lifetime; **Started by** You or the peer | **End session** |
| Application without a radio | Last known status | | Actions disabled |

**Last session** is one of **Expired**, **Ended by you**, **Ended by** the
peer, or **No response** (sends under the session went unacknowledged).
**Last attempt** is one of **No response**, **Too many sessions**,
**Couldn't send**, or **Failed**. At most one of the two is shown. Both are
held in memory only, replaced by the next outcome, and cleared on restart.
**No response** never says the peer declined or is offline: a silent decline,
the request rate limit, and an unreachable peer look the same.

The page counts down **Ends in** while it is open. Expiry is
minute-granular, and the two ends may disagree by the response's delivery
time.

A retired session (see [Retired sessions](#retired-sessions)) adds a
**Retired session** readout under a **None** status. Its value is **Ends in**
what remains of the session, or **Closing…** while an End PFS Session awaits
its acknowledgment. The action stays **Start session**; a retired session is
never offered an End.

While PFS is active, the application continues to show the peer's stable alias,
advertised name, long-term NodeHint avatar, and Peer Detail. The ephemeral
addresses are session machinery mapped back to that peer; they must not appear
as a new contact or replace the stable avatar, and the session page does not
show them.

## Peer Detail

Peer Detail is the authoritative user-facing view of one known peer. It is
reachable from a direct-conversation title/avatar, a discovery or Peers row,
the map, a Group Chat sender, and other peer references. It contains:

- deterministic NodeHint avatar and any local replacement;
- local alias, edited in place, with the advertised name shown beside it when
  the alias hides it;
- verbs chosen from the advertised capabilities, never the role: **Message**
  unless the capabilities leave out text messages, **Neighbors** unless they
  leave out repeating, and **Ping** and **Manage** always; a node that has
  advertised nothing offers **Identify** first;
- when the node was last heard, how it is reached, and how far away it is;
- reported location;
- complete 44-character Base58 public key, copied by tapping it;
- system **Share** for the peer's public identity URI, with its QR code;
- **Automatic PFS** and **PFS session** (see [PFS on Peer Detail](#pfs-on-peer-detail));
- capabilities, when the node last advertised, and services as applicable.

QR and sharing expose public identity information only. They never export a
private key, local alias unless explicitly selected as share metadata, or PFS
ephemeral private material.

## Ping behavior

**Ping** sends one MAC No-Op that requests an acknowledgment and measures
round-trip time only when its MAC ack returns. While waiting, show the time
elapsed; then the round trip, the hop count, and the path the ack took, with a
signal reading for each leg. A timeout says **No reply**; it does not say the
peer is offline, because the ping or its ack may have been lost.

Ping is a deliberate action, not continuous presence polling. Repeated or
automatic pings consume shared airtime and must not run merely because Peer
Detail is visible. When the radio is unavailable or the peer cannot be securely
addressed, retain the control only if an explanation can be shown; otherwise
omit it according to platform conventions.

## Automatic PFS and sessions

With **Automatic PFS** on, every direct message to the peer is sent under
PFS. When no session is held, sending a message requests one, and the message
waits for it. If none is established, the message fails and its resend choice
offers **Try again**, **Send without PFS**, and **Cancel**. A message is never
sent without PFS silently.

Turning **Automatic PFS** on starts nothing; the next message does. Turning it
off ends the session held with the peer, and any message waiting for a session
fails to its resend choice.

**Start session** requests a session only when pressed: never when the page
opens, when the switch changes, at startup, or as a retry. It asks for the
application's standard lifetime, with no duration choice and no confirmation,
whatever the switch says.

**End session** and **Cancel** end the session or request at once, with no
confirmation, and leave the switch as it is. A message waiting on a canceled
request fails to its resend choice. With **Automatic PFS** on, the next message
requests a new session.

Only this device's own requests produce a **Last attempt**. A failed renewal
while a session is held leaves it **Active**.

While active, direct traffic uses the ephemeral session identities. The UI
still presents the stable peer and must not imply that PFS verifies the human
behind an advertised name. Every state means the session as this device knows
it: a peer that restarts does not say so, and **Active** can outlast the
peer's half on a quiet conversation.

PFS state is session state, not durable contact state. Message details record
whether a message was sent under PFS (**PFS**: Yes or No), but no indicator
claims protection for messages sent before the session began.

### Retired sessions

A session's private key is never stored, but its peer, both ephemeral
addresses, and its expiry are. After a restart the device keeps each such
session as a retired session: it cannot read traffic under it, but it listens
on its address and answers that traffic with an End PFS Session to the peer's
long-term address. A retired session survives further restarts and ends only
when:

- its lifetime runs out;
- the peer requests a new session;
- this device establishes a new session with the peer;
- the peer acknowledges this device's End PFS Session; or
- the peer sends an End PFS Session.

A request from this device that fails leaves the retired session in place.
