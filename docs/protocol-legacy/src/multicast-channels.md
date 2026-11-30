# Channels

A **channel** is a named communication context defined by a shared symmetric key. Possession of the channel key grants membership and enables two distinct roles in UMSH:

- **Multicast**—any node that possesses the channel key can send and receive packets addressed to the channel, enabling group communication.
- **Blind unicast**—the channel key conceals both sender and destination addresses on the wire, while the payload itself is protected end-to-end using [combined keys](security.md#blind-unicast-payload-keys) that require both the channel key and the pairwise shared secret. The channel serves as a metadata-concealment layer; the payload is readable only by the intended recipient, not by all channel members. See [Blind Unicast Packet](packet-types.md#blind-unicast-packet) and [Blind Unicast Address Encryption](security.md#blind-unicast-address-encryption) for details.

In both cases, the channel key is the membership credential—possessing it is both necessary and sufficient to participate.

## Channel Keys

A channel key is a 32-byte symmetric key. It serves as the root secret from which encryption, authentication, and identification keys are derived (see [Multicast Packet Keys](security.md#multicast-packet-keys)).

How a node obtains a channel key depends on the type of channel—see [Joining a Channel](#joining-a-channel) below.

## Channel Identifier

Each channel is identified on the wire by the first 2 bytes of the 16-byte channel identifier [derived from the channel key](packet-types.md#channel-identifier-derivation). What travels on the wire is a compact hint that allows receivers to quickly identify candidate channels without attempting decryption with every configured key. Like destination hints, it is not cryptographically authoritative—collisions are possible and must be resolved by attempting cryptographic verification. The full identifier is where a collision cannot be tolerated: it names a channel to a management interface without disclosing the key.

## Encrypted and Unencrypted Modes

Channel-addressed packets (multicast and blind unicast) may be sent with or without encryption, controlled by the `E` flag in the Security Control Field.

- **Encrypted** (E=1): The source address is encrypted together with the payload, concealing the sender's identity from observers who do not possess the channel key. Only channel members can recover the source address and payload. See [Encrypted Multicast](packet-types.md#encrypted-multicast-e--1) for the packet layout.

- **Unencrypted** (E=0): The source address and payload appear in cleartext, but the packet is still authenticated with a MIC derived from the channel key. This mode is useful for amateur radio operation or other contexts where encryption is not permitted. See [Unencrypted Multicast](packet-types.md#unencrypted-multicast-e--0) for the packet layout.

## Multi-Hop Delivery

Channel-addressed packets are delivered via flood forwarding, bounded by the optional flood hop count field. Repeaters forward these packets according to the standard [forwarding procedure](repeater-operation.md#forwarding-procedure), including duplicate suppression, signal-quality filtering, and region-scoped flooding.

## Sender Authentication

Multicast authentication is based on the shared channel key, not on individual sender identity. The MIC proves that the sender possesses the channel key, but any channel member can construct a valid packet with any claimed source address. This is a fundamental property of symmetric-key multicast—see [Multicast Sender Authentication](limitations.md#multicast-sender-authentication) for further discussion.

A signed multicast (the SCF's `D` bit set) is the exception. Its [frame signature](security.md#frame-signatures) attributes the packet to the key that signed it, and is bound to the channel through the [channel commitment](security.md#channel-commitment), so it cannot be moved to another channel that shares its identifier. A multicast whose signature does not verify is no more attributable than an unsigned one.

Blind unicast payloads are additionally authenticated using pairwise keys derived from the sender and recipient's key agreement, so only the true sender can produce a valid payload and only the intended recipient can verify it.

## Joining a Channel

UMSH supports three models for channel membership, from simplest to most capable.

### Named Channels

Channel keys may be derived from human-readable channel names rather than distributed as raw keys. A named channel is identified by a `umsh:cs:` URI (see [URI Formats](uri-formats.md#channel-uris)):

```text
umsh:cs:Public
```

Named channels are effectively public—anyone who knows the name can derive the key and participate. Long, high-entropy names may provide practical obscurity, but this should not be treated as strong secrecy.

The channel key is derived from the channel name using HKDF-Extract:

```text
channel_key = HKDF-Extract-SHA256(salt = "UMSH-CHANNEL-V1", ikm = canonical_name)
```

Where `canonical_name` is the canonicalized name portion of the `umsh:cs:` URI (everything after `umsh:cs:`). Canonicalization is defined as follows:

1. Percent-decode the name portion of the URI.
2. The decoded name MUST consist only of ASCII characters (letters, digits, and symbols). Non-ASCII (multi-byte UTF-8) names are not currently supported and MUST be rejected. Any character that is not URI-safe is carried through percent-encoding in the URI and recovered by step 1.
3. Fold ASCII letters `A`–`Z` to lowercase `a`–`z`. No other characters are altered.
4. Encode the result as an ASCII byte string; this is `canonical_name`.

For example, given `umsh:cs:Public`, the input to canonicalization is `Public`, which folds to `public`, and the key is derived over the bytes of `public`. Because folding is applied before derivation, `umsh:cs:Public`, `umsh:cs:public`, and `umsh:cs:PUBLIC` all derive the **same** channel key. The output is a 32-byte pseudorandom key that serves as the channel key. This key then flows through the standard [Multicast Packet Keys](security.md#multicast-packet-keys) derivation to produce `K_enc` and `K_mic`.

> [!NOTE]
> Case-folding is restricted to ASCII deliberately. Correct case-folding of the full Unicode range is non-trivial (locale-dependent, with characters that fold to multiple code points), so UTF-8 channel names are deferred to a future revision. Note that percent-encoding does not provide a workaround: canonicalization operates on the *decoded* name, so a percent-encoded non-ASCII name still decodes to non-ASCII and is rejected. A group that wants a non-ASCII display name should use a private channel (`umsh:ck:`) with an explicit key and carry the display name as a URI parameter.

HKDF-Extract is appropriate here because named channels are not secrets—the name is public input keying material, not a password. Password-based KDFs (PBKDF2, Argon2) would add computational cost without meaningful security benefit, since the channel name is assumed to be known to all participants.

### Private Channels

For channels that require real secrecy, the channel key is distributed out-of-band—via QR codes, `umsh:ck:` URIs (see [URI Formats](uri-formats.md#channel-uris)), or any other secure channel (including in-band exchange over an existing authenticated unicast session). Anyone who possesses the key is a member; there is no central authority and no mechanism to revoke membership without changing the key for everyone.

### Managed Channels

A managed channel is administered by a designated managing node that controls membership. Unlike named and private channels, a managed channel supports adding and removing individual members without requiring all remaining members to re-join manually.

> **Note:** The specific wire formats and MAC commands for managed channel operations (join requests, key distribution, rotation signalling) are not yet defined. The MAC layer itself is unaffected—managed channels use the same multicast packet format and cryptographic processing as any other channel.

To join a managed channel, a node provides its public key to the managing node—either out-of-band or via an in-band join request that the manager can accept or deny. Once accepted, the new member receives the current channel key and channel metadata from the managing node.

The managing node periodically rotates the channel key. When a key rotation occurs, each current member receives the new key along with the time at which it becomes active, allowing a coordinated switchover. Because the [channel identifier](packet-types.md#channel-identifier-derivation) is derived from the channel key, a key rotation also changes the channel's on-wire identifier; the application layer masks this from the user so the channel appears to be the same.

To remove a member, the managing node distributes a new key to all members *except* the excluded node. The excluded node still holds the old key but cannot decrypt traffic encrypted under the new one.

Members that are offline during a key rotation can request the current key from the managing node when they reconnect.

## Default Channels

Implementations should recognize two well-known named channels with specific behavior requirements.

### `public`

The `public` channel (derived from `umsh:cs:public`) is the default flooded group chat channel. It provides a shared communication space analogous to an open town square—any node that knows the name can participate.

- Maximum flood hops: **10**.
- Traffic **may** be encrypted (E=1), but the key is known so this doesn't really offer privacy.
- Blind unicast on this channel carries only channel-group repair: a sender **MUST NOT** send any blind unicast on it other than a [resend request](app-text-messages.md#message-type) carrying the [Channel Group Resend](app-text-messages.md#channel-group-resend) flag. The channel key conceals nothing, so one-to-one traffic uses unicast.
- A member that holds only a sender's source hint can learn the sender's key, to message it directly or to [request repair](app-text-messages.md#ordering-gaps-and-automatic-repair), with an [Identity Request](mac-commands.md#identity-request-1) multicast to the channel. A key learned this way belongs to a node that answers to the hint, which need not be the node that sent the message.
- A node that sends chat messages on this channel with its source hint **SHOULD** answer an Identity Request multicast to this channel whose only hint filter is one 3-byte `FILTER_NODE_HINT` naming it, including one from an unknown source, subject to the rate bound on unauthenticated requests in [Identity Request](mac-commands.md#identity-request-1).

### `EMERGENCY`

The emergency channel (written `EMERGENCY` here for emphasis, but derived from `umsh:cs:emergency` after the ASCII case-folding described in [Named Channels](#named-channels), so `umsh:cs:EMERGENCY` and `umsh:cs:emergency` derive the same key) is reserved for emergency communications. Repeaters should prioritize forwarding packets on this channel.

- Maximum flood hops: **10**.
- Chat messages **must not** be encrypted—all emergency traffic must be readable by any node in range, including nodes that have not explicitly joined the channel.
- Chat messages **must** include the full source key (`S=1`).
- Every multicast carrying [text-message](app-text-messages.md) traffic on this channel **must** be signed (the SCF's `D` bit, see [Frame Signatures](security.md#frame-signatures)). This includes resend responses to the channel and Message Unavailable responses. Resend requests and one-to-one repairs travel by blind unicast, which already authenticates the sender pairwise, and are not signed.
- Messages that do not meet all three requirements (unencrypted, full source key, signed) **must not** be accepted or displayed by the user interface. A multicast whose signature does not verify does not meet them.
- A node **MUST NOT** participate in this channel unless its user has agreed to the emergency-use dialog—an explicit prompt affirming that the traffic concerns an emergency—and has taken part in the conversation. Every transmission a user initiates on the channel, including reactions, edits, deletions, resends, and repair requests, waits on that agreement. Traffic a node sends without a user action comes only from a node that has itself sent in the conversation: [automatic repair](app-text-messages.md#ordering-gaps-and-automatic-repair) requires a recent message of its own, and a [resend request](app-text-messages.md#message-type) is answered only for an ID the node assigned.

These requirements ensure that emergency traffic is universally readable, attributable to a specific node, and cryptographically authenticated against impersonation.

Text messages beginning with `TEST:` are [test messages](app-text-messages.md#test-messages), which raise no alert by default.

## Payload Reuse

Application-layer channel communication reuses the same payload types as unicast. For example, group chat uses the same [text message](app-text-messages.md) and [chat room](app-chat-rooms.md) payload formats as direct messaging. However, not all application types are valid over multicast—see [Payload Types](payload-format.md) for compatibility.
