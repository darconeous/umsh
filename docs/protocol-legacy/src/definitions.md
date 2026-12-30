# Definitions

The following terms are used throughout this specification. Definitions are given in the context of UMSH; terms with broader meanings in other fields are defined here as they apply to this protocol.

**Address**
: A node's 32-byte Ed25519 public key, used as its stable network identifier. UMSH addresses are not numeric values used for routing. Short *address hints* derived from the address are used on the wire to save space.

**Address Hint**
: A short prefix of a node's public key used as a cheap prefilter before full cryptographic processing. Source and destination hints are 3 bytes; repeater hints, as used in source routes and traces, are 2 bytes. See [Addressing](addressing.md).

**AES (Advanced Encryption Standard)**
: A symmetric block cipher standardized by NIST. UMSH uses AES-256: AES-CMAC-based S2V for message authentication and AES-CTR for payload encryption.

**AES-SIV (Synthetic Initialization Vector)**
: A misuse-resistant authenticated encryption scheme defined by RFC 5297. It uses S2V to compute a synthetic IV from the associated data and the plaintext, then encrypts with AES-CTR. UMSH secures packets with AES-SIV using AES-256, extended with MIC truncation and a SECINFO-padded CTR IV; with a full 16-byte MIC the construction is byte-for-byte AEAD_AES_SIV_CMAC_512. See [Encrypted Packets](security.md#encrypted-packets).

**ARNCE/HAM-64**
: A compact character encoding scheme for amateur radio callsigns, encoding up to 12 characters into 2, 4, 6, or 8 bytes. Used in UMSH's Operator Callsign and Station Callsign packet options.

**Beacon**
: A broadcast or multicast packet with an empty payload. Beacons advertise a node's presence and are used for path discovery and route learning. See [Beacons & Path Discovery](beacons.md).

**Bridge**
: An arrangement that carries UMSH packets between two different media or channels—for example, from a local LoRa radio to an internet backhaul and back to a distant LoRa radio. Bridges are protocol-transparent: a repeater at each end forwards the packet as it would any other, so a crossing consumes source-route hints, spends two flood hops, and records both repeaters in a trace. The inbound repeater's forwarding is observable on the medium the packet arrived from.

**Broadcast**
: A packet intended for all nodes in range. Broadcast packets carry no destination hint and are not encrypted or authenticated at the MAC layer. See [Frame Types](packet-types.md).

**CAD (Channel Activity Detection)**
: A LoRa physical-layer feature that listens briefly for preamble energy on the channel with minimal power draw. UMSH uses CAD to implement listen-before-talk channel access, reducing collisions without requiring continuous reception. See [Channel Access](channel-access.md).

**CoAP (Constrained Application Protocol)**
: A lightweight request/response protocol designed for constrained networks (RFC 7252). UMSH borrows CoAP's delta-length option encoding for packet options and application-layer payloads.

**Confidentiality**
: The property that payload content is accessible only to intended recipients. UMSH provides confidentiality via AES-256 encryption keyed with material derived from ECDH (unicast) or the group key (multicast).

**Duplicate Suppression**
: A mechanism by which repeaters track recently forwarded packets and decline to forward the same packet a second time. Each packet is identified by its MIC (for authenticated packets) or a locally computed hash (for unauthenticated packets). This prevents flood-routed packets from circulating indefinitely. See [Repeater Operation](repeater-operation.md#duplicate-suppression).

**ECDH (Elliptic Curve Diffie-Hellman)**
: A key agreement protocol that allows two parties to derive a shared secret using only their public keys and their own private keys. UMSH uses X25519 ECDH to derive pairwise shared secrets for unicast encryption and authentication.

**Ed25519**
: An elliptic curve digital signature algorithm using the Edwards25519 curve. UMSH uses Ed25519 keypairs as node identities. The same keypair is converted to X25519 form for key agreement.

**EdDSA (Edwards-curve Digital Signature Algorithm)**
: The family of signature algorithms that includes Ed25519. Used in UMSH for [frame signatures](security.md#frame-signatures), which attribute a frame to its sender's key, and for the optional signature that lets a [node identity](node-identity.md#signature-usage) stand on its own outside a frame.

**Ephemeral Key**
: A temporary Ed25519 keypair generated for a single PFS session. Unlike a long-term identity keypair, ephemeral keys are never written to persistent storage and are explicitly erased when the session ends, ensuring that compromise of long-term keys cannot retroactively decrypt traffic protected by them. See [Security & Cryptography](security.md#perfect-forward-secrecy-sessions).

**Flood Hop**
: A hop spent from `FHOPS_REM`: a transmission made with `FHOPS_REM > 0` and no source-route hint left to follow, which is what permits the repeaters that hear it to flood-forward the packet. The final transmission of a flood-routed packet is made with `FHOPS_REM = 0` and is a hop but not a flood hop, and a source-routed hop is not a flood hop either. A path's hop count is its source-routed hops plus its flood hops plus one, so it is one more than `FHOPS_ACC` if and only if no source route was involved. See [Flood Hop Count](packet-structure.md#flood-hop-count).

**Flood Routing**
: A routing strategy where a packet is forwarded by every eligible repeater within the flood radius, subject to duplicate suppression. Requires no topology state at repeaters. Bounded by the flood hop count field (`FHOPS`). See [Repeater Operation](repeater-operation.md).

**Frame**
: The unit of transmission at the LoRa PHY layer. A UMSH packet must fit within a single frame. The terms *frame* and *packet* are used interchangeably in this specification; *frame* emphasizes the physical transmission unit, *packet* emphasizes the logical protocol unit.

**Frame Counter**
: A monotonically increasing 4-byte value included in every authenticated packet. The receiver tracks recently seen counter values and rejects packets with counters it has already processed, providing replay protection without requiring synchronized clocks. The counter must be persisted across reboots to prevent reuse. See [Security & Cryptography](security.md#frame-counter).

**Group**
: A communication context defined by a shared symmetric key. A group serves two purposes: multicast and metadata concealment (group unicast). See [Groups](groups.md).

**Group Chat**
: The text conversation of a group, carried by multicast. See [Text Messages](app-text-messages.md).

**Group Unicast**
: A packet type that carries a unicast payload addressed to a specific destination while concealing both the sender and destination identities from observers who do not possess the group key. The destination hint and source address are encrypted using the group key; the payload is protected end-to-end using keys derived from both the group key and the pairwise shared secret. See [Frame Types](packet-types.md#group-unicast-packet).

**Hop**
: One leg of a packet's path through the network—the transmission from one node to an adjacent node within radio range. A packet that travels through two repeaters before reaching its destination has traversed three hops. A zero-hop message is a message sent to yourself that is never sent over the radio.
A hop taken by a repeater matching a source-route hint is a source-routed hop and spends no `FHOPS` budget; a hop spent from `FHOPS_REM` is a [flood hop](#flood-hop). Between them the two counts leave exactly one transmission uncounted, so a path always has one more hop than the two counts together.

**HKDF (HMAC-based Key Derivation Function)**
: A key derivation function standardized in RFC 5869, composed of two steps: Extract (combining a secret and optional salt into a pseudorandom key) and Expand (stretching that key to the required output length). UMSH uses HKDF-SHA256 with domain-separated labels to derive encryption keys, authentication keys, and group IDs from shared secrets and group keys.

**IoT (Internet of Things)**
: A broad term for networked embedded devices. UMSH is designed to be applicable to IoT use cases in addition to human communication, though it is optimized for the latter.

**Latency**
: The time elapsed between a packet being transmitted and its receipt or acknowledgment. LoRa's low data rate and mesh forwarding introduce significant latency compared to IP networks.

**LoRa (Long Range)**
: A proprietary wireless modulation technology using chirp spread spectrum, designed for long range and low power consumption at the cost of low data rate. LoRa payloads are typically limited to 200–250 bytes, and transmitting a single packet may take hundreds of milliseconds depending on spreading factor and bandwidth. UMSH is designed around these constraints.

**Long-Term Identity**
: A node's stable Ed25519 keypair, used as its persistent network identity. Contrast with ephemeral keypairs used in PFS sessions, which are discarded after use.

**MAC Layer (Medium Access Control)**
: The sublayer of the data link layer responsible for addressing, packet framing, and channel access. In UMSH, the MAC layer handles packet types, addressing, routing options, and cryptography. Application-layer protocols are carried in the payload and are defined separately.

**MAC Ack**
: A packet type generated by the final destination of a unicast packet (UNAR or GUAR) to confirm receipt. The MAC Ack carries an *ack MIC*—the first 4 bytes of the original packet's MIC, a public handle that lets the sender and any forwarding repeater correlate the ack with the original packet—and a 4-byte *ack tag*, a MIC over the ack's static options bound to the original packet, which allows the original sender to verify the acknowledgment. It carries no destination hint. Repeaters do not generate MAC Acks; they forward them like any other packet. See [Frame Types](packet-types.md#mac-ack-packet).

**Mesh**
: A network topology where nodes can relay packets on behalf of other nodes, enabling communication beyond direct radio range. UMSH is designed for LoRa mesh networks where repeaters and bridges are used to extend coverage.

**MIC (Message Integrity Code)**
: UMSH's authentication tag, the truncated S2V output (RFC 5297) computed over the packet's static fields and payload. Size is configurable from 4 to 16 bytes. The term MIC is used instead of the more common "MAC" (Message Authentication Code) to avoid confusion with Medium Access Control. See [Security & Cryptography](security.md).

**Multicast**
: A packet intended for all members of a group, identified by a 2-byte group hint derived from the group key. See [Frame Types](packet-types.md).

**Node**
: A logical participant in a UMSH network, defined by a unique Ed25519 keypair. A single physical device may host multiple nodes. A node may act as an endpoint (sending and receiving application data), a repeater (forwarding packets), or both.

**Packet**
: The logical unit of the UMSH protocol. Every packet must fit within a single LoRa frame. See *Frame* above.

**Pairwise Key**
: A symmetric key derived from X25519 ECDH between a specific sender and recipient. Each pair of nodes shares a unique set of pairwise keys (one for encryption, one for authentication) derived deterministically from their long-term key material. Pairwise keys are stable across sessions unless a PFS session is used. See [Security & Cryptography](security.md).

**PFS (Perfect Forward Secrecy)**
: A property ensuring that compromise of long-term keys does not allow retroactive decryption of past traffic. UMSH provides optional PFS via ephemeral keypair sessions. See [Security & Cryptography](security.md#perfect-forward-secrecy-sessions).

**PHY (Physical Layer)**
: The lowest layer of a network stack, responsible for modulation and transmission over the physical medium. In UMSH deployments, this is typically LoRa. The PHY layer is below the MAC layer and is not defined by this specification.

**Private Key**
: The secret half of an asymmetric keypair. In UMSH, a node's Ed25519 private key is used to derive its X25519 private key for ECDH and to sign payloads when required. Must never be transmitted or disclosed.

**Privacy**
: Broader than confidentiality: the protection of metadata and communication patterns in addition to payload content. UMSH provides confidentiality but does not fully protect against traffic analysis. See [Security Considerations](security-considerations.md#metadata-exposure).

**Public Key**
: The public half of an asymmetric keypair, which can be freely shared. In UMSH, a node's Ed25519 public key *is* its address. Address hints are derived from it.

**RSSI (Received Signal Strength Indicator)**
: The signal level measured at the receiver's antenna port, in dBm (negative values; higher is stronger). A packet's RSSI is the level measured while that packet was arriving.

**Repeater**
: A node that forwards packets to extend the effective range of the mesh. Repeaters participate in flood routing and source routing but do not generate or consume application payloads for the packets they forward. See [Repeater Operation](repeater-operation.md).

**SNR (Signal-to-Noise Ratio)**
: A measurement of the ratio between received signal power and background noise, expressed in dB. Unlike RSSI, SNR remains a reliable indicator of link quality even when the signal is below the noise floor, which is common in LoRa's spread-spectrum operating regime.

**Source Routing**
: A routing strategy where the sender specifies the explicit sequence of repeaters a packet must traverse. Requires the sender to have prior knowledge of a valid path. See [Packet Options](packet-options.md#source-route-option-3).

**Trace**
: A packet option that instructs each forwarding repeater to prepend a record of itself—its repeater hint and the signal it received the packet with—to the option value, building an ordered record of the path a packet has taken (most-recent repeater first). Used for route learning: a destination that receives a packet with a complete trace has enough information to construct a source route for the reply. See [Packet Options](packet-options.md#trace-option-7).

**Unicast**
: A packet addressed to a single destination node, identified by a 3-byte destination hint. Unicast packets are always authenticated end-to-end; encryption is optional and controlled by the `E` flag. See [Frame Types](packet-types.md).

**URI (Uniform Resource Identifier)**
: A compact string that identifies a resource or address. UMSH defines URI schemes for addressing nodes and groups. See [URI Formats](uri-formats.md).

**X25519**
: An elliptic curve Diffie-Hellman function over Curve25519. UMSH converts Ed25519 keypairs to X25519 form for key agreement. The conversion is deterministic and well-defined.
