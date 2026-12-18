+++
name = "draft-uep-rquattle-pair-secrets"
title = "Pair Secrets"
type = "standards"
status = "draft"
revision = 1
requires = [3, 4, 5, 6, 7, 9, 19]
see-also = [8, 12, 16, 22]
+++

This UEP defines a **pairwise secret ratchet**. At each step, two nodes mix
fresh secret material into the secret they share, confirm the result, and
erase the old secret. A step takes place when the nodes redeem a token
carried outside the mesh or complete a key encapsulation exchange over it.

The nodes mix the pair secret into their pairwise keys. An attacker who can
compute their X25519 shared secret from their addresses still needs the pair
secret to derive those keys.

## Pair Secrets {#pair-secrets}

A **pair secret** is a 32-byte value that two nodes hold for the pair of
their long-term [addresses](../uep-0004.md#addresses). Two nodes that hold none
hold the **empty secret**.

A **method** gives both nodes the same fresh input. Every method **extends**
the current secret, beginning with the empty secret on the first step.

| Method | Name | The input reaches both nodes |
|---:|---|---|
| 1 | [Token](#tokens) | Outside the mesh |
| 2 | [ML-KEM-768](#ml-kem) | By key encapsulation, over the mesh |

A node implements any subset of the methods.

### Pairwise Keys {#pairwise-keys}

Two nodes with addresses `PK_a` and `PK_b` that hold the pair secret `P`
derive their pairwise keys from it and from their X25519 shared secret:

```text
ss    = X25519(local X25519 private key, remote X25519 public key)
okm   = HKDF-SHA256(ikm = ss ‖ P,
                    salt = "UMSH-PAIRWISE-SALT",
                    info = "UMSH-UNICAST-P1" ‖ min(PK_a, PK_b) ‖ max(PK_a, PK_b),
                    L = 64)
K_mic = okm[0..32]
K_enc = okm[32..64]
```

`ss`, `min`, and `max` are those of
[UEP-0007](../uep-0007.md#pairwise-keys), and a node rejects an all-zero `ss` as
it does there.

These keys take the place of UEP-0007's pairwise keys wherever those are
used: to secure a unicast, as the pairwise half of
[group unicast keys](../uep-0007.md#group-unicast-keys), and to compute an
[ack tag](../uep-0007.md#ack-tag). The keys of the empty secret are UEP-0007's
pairwise keys, unchanged.

### Deriving a Secret {#derivation}

Every method derives a pair secret the same way:

```text
P_new = HKDF-SHA256(ikm = INPUT,
                    salt = P_old,
                    info = "UMSH-PAIR-V1" ‖ METHOD ‖ min(PK_a, PK_b) ‖ max(PK_a, PK_b) ‖ CONTEXT,
                    L = 32)
```

- `METHOD` is the method's number, in one byte.
- `P_old` is the current secret. The empty secret enters this derivation as
  32 zero bytes. A node MUST NOT try the empty secret in place of a
  nonempty current secret.
- `INPUT` and `CONTEXT` are the method's:

| Method | `INPUT` | `CONTEXT` |
|---|---|---|
| Token | The 32-byte token | Empty |
| ML-KEM-768 | The 32-byte shared secret `K` | `SHA-256(ek ‖ ct)` |

### Current and Pending {#switching}

For each peer a node holds a **current** secret, which may be empty, and at
most one **pending** secret. A pending secret is in one of two states.

| State | Held by | Waiting for |
|---|---|---|
| **Prepared** | The responder | The peer's Confirm |
| **Offered** | The initiator or token redeemer | Proof that the peer has switched |

An issuer derives a token's candidate secret as the Confirm arrives. It
can switch directly, without storing a prepared secret.

A node takes one step at a time with a peer. While exchanging or holding a
pending secret it neither starts nor accepts another exchange or redemption
with that peer. The exceptions are [crossed proposals](#crossed-proposals),
[crossed offers](#crossed-offers), and a [new attempt](#ending) after an
exchange ends.

**Traffic.** A node sends and receives unicast and group unicast under its
current secret. During [authentication](../uep-0007.md#receive-procedure)
it also tries the pending secret for each candidate address that has one.
It uses pending keys only as [Confirmation](#confirmation) allows. The only
other key trials are for [redemption](#redemption) and
[Secret Missing](#missing). A node defers traffic that requires the new
secret until it switches.

**Switching.** To switch, a node makes the new secret current, clears the
pending state, and erases the old secret and its derived keys. It stops
retransmitting packets secured under the old secret and ends any
[session](#sessions) with the peer. It accepts no further traffic under the
old secret. A switch leaves the addresses' [frame counters and replay
windows](../uep-0007.md#frame-counters) in place.

**Storage.** A node MUST keep its current and pending secrets in durable
storage, including the pending state, method, and carriage needed to resume
confirmation after a restart. A switch and the retirement of any token it
consumes MUST survive a restart together. A node MUST finish storing the
switch before sending under the new current secret. It MUST NOT write a
pair secret to a log or to any medium it does not control, and erases one
so that it cannot be recovered.

## Pair Payload {#payload}

A Pair payload is a payload of the Pair
[payload type](../uep-0005.md#payload):

```text
+--------------+------+------+
| PAYLOAD TYPE | KIND | BODY |
+--------------+------+------+
     1–3 B       1 B   variable
```

| Kind | Name | Body |
|---:|---|---|
| 0 | [Confirm](#confirmation) | None |
| 1 | [Propose](#propose) | `ID` (2 B), `METHOD` (1 B), then any fields the method defines |
| 2 | [Accept](#propose) | `ID` (2 B) |
| 3 | [Data](#data) | `ID` (2 B), `OFFSET` (2 B), then 1 or more bytes |
| 4 | [End](#ending) | `ID` (2 B), `REASON` (1 B) |
| 5 | [Secret Missing](#missing) | None |
| 6 | [Confirmed](#confirmation) | None |

`ID` names an [exchange](#exchanges). `OFFSET` is big-endian. Confirm and
Confirmed identify the secret by the keys that authenticate the packet.

A receiver ignores a kind it does not recognize and a payload shorter than
its kind's fields. It ignores any bytes after the fields of a kind other than
Data.

### Carriage {#carriage}

A Pair payload is carried by [unicast](../uep-0005.md#unicast) or
[group unicast](../uep-0005.md#group-unicast), and never by multicast or
broadcast ([UEP-0005](../uep-0005.md#compatibility)).

- A sender MUST encrypt the packet that carries a Pair payload. A receiver
  discards an unencrypted Pair payload.
- A Pair payload travels between long-term addresses. A node discards one
  that arrives under a [forward secrecy session](../uep-0009.md#session-traffic).
- Propose, Accept, Data, and End request an acknowledgment. Confirm,
  Confirmed, and Secret Missing request none.
- An exchange and its confirmation use the carriage of Propose throughout,
  including the same group for group unicast. A receiver ignores a message
  that changes carriage. A response follows
  [UEP-0005 §response-carriage](../uep-0005.md#response-carriage).

## Tokens {#tokens}

A **token** is 32 bytes that a node, the **issuer**, draws from a
cryptographically secure random source for one use. The issuer gives the
token and its own address to one other node, the **redeemer**, by a means
outside the mesh that only the redeemer's holder can read: a QR code shown in
person, an NFC tap, or a message on a channel the two already trust.

### Pairing URI {#pairing-uri}

A token is written as the `pt` parameter of the issuer's
[node URI](../uep-0019.md#node-uri):

```text
umsh:n:<address>[:<bundle>]?pt=<token>
```

`<token>` is the token in [base58](../uep-0003.md#base58): exactly 44 digits,
matched as written. A `pt` that is anything else is ignored, and the URI
then names the node and nothing more, as a
[malformed parameter](../uep-0019.md#parameters) leaves it. A reader that does
not implement this UEP reads the same URI as a node URI.

An issuer draws a new token for each URI it shows or sends, and MUST NOT
write a token into a URI meant for more than one reader.

### Outstanding Tokens {#outstanding-tokens}

A token is **outstanding** from when the issuer draws it until it is
redeemed, withdrawn, or expires. An issuer:

- forgets a token when it is redeemed or withdrawn, and never accepts it again,
- gives each token a lifetime and forgets the token when that passes, and
- bounds how many tokens are outstanding at once.

The suggested lifetime is 10 minutes for a token shown in person, and the
suggested bound is 4. An issuer MAY give a token it sends over a slower
channel a longer lifetime.

### Redemption {#redemption}

1. The redeemer [extends](#derivation) its current secret for the issuer
   with the token, stores the result as offered, and sends
   [Confirm](#confirmation). Every such Confirm is a unicast carrying the
   redeemer's full [source address](../uep-0005.md#source-address).
2. The issuer receives an encrypted unicast with a full source address, a
   16-byte MIC, and no acknowledgment requested. If no key it holds verifies
   the MIC, it tries each outstanding token in turn, extending its current
   secret for that source and trying the resulting keys.
3. A match admits only a Confirm or the [Echo Response](#probes) to a
   probe that Confirm prompted. The issuer checks for a
   [step in progress](#switching) and resolves any
   [crossed offers](#crossed-offers). If it accepts the offer, it consumes
   the token, switches, and answers with Confirmed.

The redeemer can erase the token once it has stored the offer. A further
Confirm after redemption verifies under the issuer's current secret and
needs no token.

## Exchanges {#exchanges}

An **exchange** supplies the input for a method that runs over the mesh.
The **initiator** proposes it, and the **responder** answers:

1. The initiator sends [Propose](#propose), naming a method.
2. The responder sends [Accept](#propose), or declines.
3. The two nodes send each other what the method requires, in
   [Data](#data) messages.
4. Each node extends the current secret that secured Propose and Accept.
   The responder prepares the result and the initiator offers it.
5. The initiator sends [Confirm](#confirmation) and the responder answers
   with Confirmed.

Propose, Accept, Data, and End all use the current secret. A node ignores
Accept, Data, and End unless the peer, ID, carriage, and stage of the
exchange admit them.

### Propose and Accept {#propose}

The initiator chooses `ID` at random. A Propose for a method that defines no
fields ends after `METHOD`. Token uses [redemption](#redemption) alone.

An initiator that holds the empty secret for the responder SHOULD send
Propose by group unicast on a group it knows the responder to belong to,
other than a [public group](../uep-0008.md#public-groups), when there is
one. The exchange is then [authenticated](#ml-kem-security) by that group's
key as well.

A responder MAY decline any Propose, and then sends nothing or sends
[End](#ending). It declines a Propose:

- for a method that has no exchange or that it does not implement, or
- while busy with another step for that peer, subject to the
  [exceptions](#switching).

A responder answers a repeat of the same Propose in an exchange in progress
with the same Accept. An initiator acts on the first Accept alone. Neither
node restarts a transfer or generates another key pair on a repeat.

### Data {#data}

An object too large for one packet is carried in Data messages. Each carries
a run of the object's bytes, and `OFFSET` is the position of the first of
them.

- A sender sends the object in order from offset 0, and sends each Data only
  after the one before it is acknowledged.
- A receiver takes a Data whose `OFFSET` equals the number of bytes it holds,
  and ignores one whose `OFFSET` is lower.
- A receiver ends the exchange with End (Failed) on a Data whose `OFFSET` is
  higher, or whose bytes run past the object's length.

The object is complete when the receiver holds its whole length, which the
method fixes.

### ML-KEM-768 {#ml-kem}

The method is a key encapsulation with ML-KEM-768
([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)):

1. On receiving Accept, the initiator generates a new key pair and sends its
   1184-byte encapsulation key `ek` in Data messages.
2. The responder checks `ek` as FIPS 203 §7.2 requires of an encapsulation
   key, and ends the exchange with End (Failed) if the check fails.
   Otherwise it encapsulates to `ek`, which yields the shared secret `K` and
   the 1088-byte ciphertext `ct`. It MUST derive the new secret and store
   it as prepared before sending `ct` in Data messages.
3. The initiator decapsulates `ct` to `K`, derives the new secret, and
   stores it as offered.

The initiator MUST generate a key pair for each exchange and erase its
decapsulation key on decapsulation or when the exchange ends, whichever
comes first. Each node erases `K` once it has derived the secret.

### Crossed Proposals {#crossed-proposals}

When two nodes each send a Propose to the other before either receives an
Accept, the Propose from the node whose address is lower, compared as a
big-endian unsigned integer, stands. That node ignores the other's Propose.
The other node abandons its own and answers.

### Ending an Exchange {#ending}

Either node ends an exchange in progress by sending End, which carries the
exchange's `ID`:

| Reason | Name | Meaning |
|---:|---|---|
| 0 | Declined | The responder does not take part |
| 1 | Busy | The sender has another exchange in progress |
| 2 | Unsupported | The sender does not implement the method |
| 3 | Failed | A message of the exchange did not check out |
| 4 | Timed out | A [limit](#limits) passed |

An End with a reason the receiver does not recognize acts as any other End. A
node that receives an End for an exchange in progress ends it and sends
nothing in reply. It ignores any other End.

A node ends an exchange when no message of it has arrived for 10 minutes, and
MAY send End (Timed out).

A switch completes the exchange locally. However the exchange ends, the
node releases its transfer buffers. End, timeout, and restart leave pending
secrets available for confirmation.

If the transfer failed before the initiator could derive the secret, it
may propose a new exchange with a fresh ID. After the old exchange ends,
a responder MAY discard its prepared secret on accepting a Propose from
the same peer with a different ID and a frame counter later than any it
received from that peer in the old exchange. A responder that allows this
keeps the old ID and counter with the prepared secret. An initiator with
an outstanding offer MUST retry confirmation instead.

## Confirmation {#confirmation}

The initiator or redeemer offers `Q`, the extension of `P`. The responder
or issuer switches first.

```text
Initiator or redeemer                     Responder or issuer

Current P, offered Q                      Current P
                      Confirm under Q
                   -------------------->
                                          Switch to Q
                     Confirmed under Q
                   <--------------------
Switch to Q
```

Both messages MUST be encrypted, carry a 16-byte MIC, and request no
acknowledgment. A receiver discards either message that fails these checks.
Only a new packet that passes the
[receive procedure](../uep-0007.md#receive-procedure), including replay
and admission checks, can consume a token or cause a switch. A node unable
to store the result declines the step without consuming a token or sending
Confirmed.

1. The sender MUST store `Q` as offered before sending **Confirm** under it.
2. On accepting Confirm under its prepared secret or accepting a token
   [redemption](#redemption), the receiver [switches](#switching) to `Q`
   and sends **Confirmed** under it. On accepting Confirm under its nonempty
   current secret, it sends Confirmed again and changes nothing.
3. On accepting Confirmed under its offered secret, the sender switches to
   it. The sender also switches if it accepts an encrypted unicast or group
   unicast from the peer's long-term address under that secret with a
   16-byte MIC and a payload other than Pair or a
   [MAC command](../uep-0006.md#encoding). The peer can send such traffic
   only after switching. The sender stores the switch before acknowledging
   or delivering that packet.

A MAC ack, an Ack MIC option, and counter resynchronization never establish
that the peer has switched. A node ignores Confirm and Confirmed in all
other states. Except for [counter probes](#probes), it discards any other
packet under a pending secret before recording its counter, acknowledging
it, or delivering it.

### Retrying {#retrying}

If either message is lost, the sender repeats Confirm under the same
offered secret with a fresh frame counter. It SHOULD allow time for the
reply to return, retry while a token is likely still outstanding, and
back off between attempts. It MAY suspend retries while idle and resume
when it next has traffic for the peer. The receiver answers each fresh
Confirm under its current secret even after the exchange ends or the
redeemed token's lifetime passes.

The peer may already have switched. A node MUST NOT expire or replace an
offer, even after a restart, except on confirmation, resolution of
[crossed offers](#crossed-offers), or its [holder's direction](#missing).

### Crossed Offers {#crossed-offers}

If two nodes redeem each other's tokens at once, each can receive a valid
Confirm extending its current secret while it holds a token offer of its
own. The offer **sent by the lower address** stands, using the comparison
of [Crossed Proposals](#crossed-proposals).

- The lower node withdraws the token that matched the incoming Confirm,
  keeps its own offer, and retries it. It sends no Confirmed for the losing
  offer.
- The higher node discards its offer as part of switching to the incoming
  one and answers with Confirmed.

After switching, a node can verify a retry of the winning Confirm under
its current secret. A delayed Confirm for the losing offer fails because
the issuer now extends a different secret.

### Counter Probes {#probes}

If replay detection calls for
[counter resynchronization](../uep-0007.md#counter-resynchronization) on
Confirm or Confirmed, the receiver discards the message and may send an
[Echo Request](../uep-0006.md#echo) with a fresh nonce. The request and
response use the same keys and carriage as the discarded message, encryption,
a 16-byte MIC, and no acknowledgment request. A node answers such a request
under its offered secret even while waiting for Confirmed. A redeemer uses
its full source address for these probes. When trying a token, an issuer
accepts an Echo Response only if it matches the outstanding probe under
that candidate secret.

The probe can restore a counter baseline. It neither consumes a token nor
switches a secret. The sender retries Confirm with a fresh counter.

## Forward Secrecy Sessions {#sessions}

The two ephemeral addresses of a [session](../uep-0009.md#sessions) hold no pair
secret of their own. They derive their
[pairwise keys](#pairwise-keys) with the pair secret whose keys secured the
[PFS Session Response](../uep-0009.md#pfs-session-response): `ss`, `PK_a`, and
`PK_b` are the ephemeral addresses', and `P` is that secret.

A session whose response was secured with the empty secret has the keys
UEP-0009 gives it. When a node switches or forgets the pair secret, it
abandons any session handshake with the peer, ends the session locally,
and [erases its ephemeral private key](../uep-0009.md#session-lifetime).
It need not send End PFS Session. A new session requires a new handshake.

## A Peer without the Secret {#missing}

A node that loses a pair secret its peer still holds sends under the empty
secret, and the peer does not accept what it sends. Neither node can repair
this on its own: a message that restored the empty secret would let anyone
who can compute the pair's X25519 shared secret do the same.

- A node MAY try the empty secret's keys for diagnosis on a unicast or
  group unicast that no secret it holds verifies. When they verify, and
  [replay detection](../uep-0007.md#replay-detection) would accept the packet's
  frame counter, the node discards the packet without acknowledging it or
  recording its counter. It MAY then send **Secret Missing** to the source.
- Secret Missing is secured with the empty secret's keys and requests no
  acknowledgment. A node SHOULD send a peer at most one per hour, and never
  sends one in answer to a Secret Missing.
- A node MAY tell its holder of a possible mismatch. It discards both the
  diagnostic packet and Secret Missing before recording a counter, acting
  on an Ack MIC option, or initiating counter resynchronization. Neither
  changes any secret or exchange.

If an offer is outstanding, the sender first [retries Confirm](#retrying).
If the two current secrets differ and no pending secret bridges them, the
same token will extend them to two different secrets.

If the holders establish that a token expired unused or was withdrawn
before redemption, the redeemer's holder may cancel the offer, leaving the
current secret in place. A missing reply alone cannot tell the redeemer
whether the token was used.

Only a node's holder may direct it to forget the pair's secrets. The node
ends any exchange and [session](#sessions) with the peer, erases the
current and pending secrets, and returns to the empty secret. Once both
nodes hold the empty secret, they can pair again with a fresh [token](#tokens).

## Limits {#limits}

An ML-KEM-768 exchange carries 2272 bytes of key and ciphertext: at least
eleven packets at the [LoRa MTU](../uep-0012.md#framing), beside its Propose,
Accept, Confirm, and Confirmed.

**A responder** SHOULD:

- accept a Propose only from a sender it accepts
  ([UEP-0007](../uep-0007.md#receive-procedure)),
- bound the exchanges it has in progress across all peers; the suggested
  bound is 2, and
- bound how often it accepts an ML-KEM-768 exchange from one peer; the
  suggested bound is once an hour.

A responder holds at most 1184 bytes of an object for each exchange in
progress. It neither encapsulates nor sends any ciphertext until it holds a
whole encapsulation key.

**An initiator** SHOULD NOT propose ML-KEM-768 to a peer it holds no
[route](../uep-0016.md#choosing-route) to, so that the exchange is not flooded.

**An issuer** tries tokens only on a packet no other key verifies, and only
as [Redemption](#redemption) describes.

## Registry Considerations {#registry-considerations}

This UEP allocates, in the [Payload Types](../registries/payload-types.md)
registry, the payload type Pair, carried by unicast and group unicast only.
Until it is allocated, the payload type is the
[experimental value](../uep-0001.md#experimental-values) 60001.

This UEP creates the **Pair Secret Methods** registry. Values 0 to 255 are
allocated by a standards UEP that defines how the nodes obtain the method's
`INPUT` and `CONTEXT` for [derivation](#derivation). Value 0 is reserved,
and values 240 to 255 are
[experimental](../uep-0001.md#experimental-values). This UEP allocates:

| Value | Method | Defined in |
|---:|---|---|
| 1 | Token | [Tokens](#tokens) |
| 2 | ML-KEM-768 | [ML-KEM-768](#ml-kem) |

This UEP defines the `pt` parameter of a node URI
([UEP-0019](../uep-0019.md#node-uri)).

## Security Considerations {#security-considerations}

### What a Pair Secret Protects {#protection}

Pairwise keys derived with a pair secret require both the X25519 shared
secret and the pair secret. They protect the unicast and group unicast
traffic between the two nodes, and the traffic of sessions opened under
them.

A pair secret does not protect:

- traffic sent before the pair held it, which stays as exposed as it was,
- [frame signatures](../uep-0007.md#frame-signatures), which are Ed25519, and
  with them the attribution of signed multicast and broadcast, or
- multicast, whose keys come from the group key alone.

### Tokens {#token-security}

A token is as secret as the path its URI took. Anyone who reads the URI
before redemption can redeem it first under an address of their own. The
intended redeemer's Confirm then goes unanswered.

For a pair extending the empty secret, anyone who learns the token and the
two addresses can derive the pair secret. Deriving the pairwise keys also
takes the X25519 shared secret. For an established pair, even someone who
knows both the token and the X25519 shared secret still needs the current
pair secret to produce a valid Confirm.

An attacker who records a token sent under keys that rest on X25519 alone
can read it on learning the X25519 shared secret. An issuer MUST NOT send
one under the empty secret's keys, nor between the
[session keys](../uep-0022.md#session-keys) of a Meet exchange.

A later ML-KEM-768 exchange protects subsequent traffic against a reader of
the URI who only records the exchange. Protection against an active attacker
depends on the keys that carry the exchange.

Redeeming a token gives the redeemer a pair secret with the issuer. Whether
the redeemer becomes a saved contact is for the issuer's holder to decide.

### ML-KEM-768 {#ml-kem-security}

An attacker who only records an exchange learns the new secret only by
breaking ML-KEM-768, whatever becomes of X25519.

An exchange is as authentic as the keys that carry it:

- **By unicast, over the empty secret**, those keys rest on X25519 alone. An
  attacker who can already compute the pair's X25519 shared secret when the
  exchange runs, and can intercept and replace the packets between the two
  nodes, can complete a separate exchange with each of them.
- **By group unicast, over the empty secret**, the
  [keys](../uep-0007.md#group-unicast-keys) require the group's as well, so
  that attacker must also hold the group key.
- **Over a nonempty secret**, an attacker who knows the X25519 shared secret
  still needs the pair secret to impersonate either node to the other.

A group key is only as secret as its own history. One that reached a member
in a packet secured under the empty secret is known to anyone who recorded
that packet and can compute that pair's X25519 shared secret, and a
[public group](../uep-0008.md#public-groups)'s is known to everyone.

An implementation follows the input checks of FIPS 203 and its guidance on
random bit generation. The randomness a responder encapsulates with is
recovered by the holder of the decapsulation key, so a weak generator
discloses its state to the peer.

### Extending {#extending-security}

Each step takes both the current secret and the method's input. Disclosure
of a later input alone does not reveal an earlier secret. If the current
secret leaks, a fresh input unknown to the attacker can protect subsequent
traffic once the nodes switch. An attacker who can still read either
node's storage can learn the new secret there.

Order matters. Extending a secret with two inputs in opposite orders gives
different results. The nodes resolve [crossed offers](#crossed-offers)
before taking another step.

### Refusing the Empty Secret {#downgrade}

From the moment a node switches, it refuses traffic secured with the empty
secret. Anyone who can compute the pair's X25519 shared secret can forge
a unicast Secret Missing. A holder who forgets the pair secret on that
evidence alone exposes the pair to impersonation. The holders should verify
the loss independently and exchange a fresh token in person before resuming
sensitive traffic.

### Forward Secrecy {#forward-secrecy}

A pair secret is kept in durable storage. Anyone who reads it there and can
compute the X25519 shared secrets involved can decrypt the traffic recorded
under it, including the traffic of sessions that took it. A session's
[forward secrecy](../uep-0009.md#forward-secrecy) therefore holds against an
attacker who obtains the long-term keys and the pair secret only while X25519
holds.

### What an Observer Sees {#metadata}

A Pair payload is encrypted, but an exchange is recognizable: a run of
full-size acknowledged packets in each direction, between two hints or, by
group unicast, within one group. A
redemption shows the redeemer's full address and the issuer's node hint, as
any unicast with a full source address does.

### Resource Use {#resource-use}

A responder receives the entire encapsulation key before sending any
ciphertext. Pending secrets can outlive exchanges. A node should account
for durable storage when admitting a new peer or accepting a Propose.

An issuer can reuse the same X25519 computation across all the key trials
for a packet. A packet eligible for [redemption](#redemption) that no key
verifies costs one extra derivation and MIC trial per outstanding token.

## References {#references}

- [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final), *Secure Hash Standard (SHS)*
- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), *Module-Lattice-Based Key-Encapsulation Mechanism Standard*
- [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869), *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*

## Appendix A: Test Vectors {#test-vectors}

Values are hexadecimal. Strings in HKDF inputs are ASCII. Node A, Node B,
and their X25519 shared secret `ss` are those of
[UEP-0007 Appendix A](../uep-0007.md#keys-vectors). Node B's address is the
lower of the two.

### Token {#token-vectors}

Node A and Node B extend the empty secret with a token.

```text
Token:  A0 A1 A2 A3 A4 A5 A6 A7 A8 A9 AA AB AC AD AE AF
        B0 B1 B2 B3 B4 B5 B6 B7 B8 B9 BA BB BC BD BE BF
P:      1A DF AC F4 22 D4 2D 74 2C BD 9B BC 9C A1 03 F5
        36 4F 78 CA 27 A7 F2 5F 2D 4F BA 33 12 2F 1C 7B
K_mic:  A5 33 52 DF 8B FD DC 18 E5 E1 1E D8 37 F5 82 5F
        D4 8B D7 B5 D9 27 B3 12 20 3A 6F 7C 71 06 49 CC
K_enc:  66 AA B1 EC 3E 5F CD A2 69 9F C9 E0 D5 30 66 88
        EC 10 1D 71 58 E0 61 E7 C9 AC D7 5B D8 6E A5 BE
```

Node A's pairing URI for that token:

```text
umsh:n:GySVDr1omr3GTodgWFH7qD1ZKav9C5NMPFjdpwb33LvU?pt=Bp3BbhbyBNoTt3LgewDgCf2ckx5pHoUyPxdEMC6KHgyL
```

### Redemption {#redemption-vectors}

Node B redeems the token. Its Confirm to Node A carries B's full address
and frame counter 1. Both packets use the keys above and request no
acknowledgment.

```text
Packet:  D4 ED 54 A5 6C 28 FD 05 8C 18 C8 8C 6C CE 2A F9
         81 D2 D1 1C 85 1B 12 3E D5 B6 9B 78 76 77 3E D0
         99 EA 3F 83 E0 00 00 00 01 FF E6 25 EE 48 CF E5
         FD 8F 2F 9F 9D 80 0E BD 95 4F 06 8E 27 D4
V, MIC:  CF E5 FD 8F 2F 9F 9D 80 0E BD 95 4F 06 8E 27 D4
```

Node A switches and sends Confirmed to Node B with A's node hint and
frame counter 1.

```text
Packet:  D0 6C 28 FD ED 54 A5 E0 00 00 00 01 FF F1 D1 33
         A2 6C ED 15 EF 05 9D B2 F7 03 86 F8 02 A3 A8 3D
         09
V, MIC:  6C ED 15 EF 05 9D B2 F7 03 86 F8 02 A3 A8 3D 09
```

### ML-KEM-768 {#ml-kem-vectors}

The key pair is the one FIPS 203's `ML-KEM.KeyGen_internal` gives for
`d = 00 01 … 1F` and `z = 20 21 … 3F`, and the ciphertext the one
`ML-KEM.Encaps_internal` gives for `m = 40 41 … 5F`:

```text
SHA-256(ek):  0B 79 34 C8 31 25 C7 88 99 5E 2B A6 BD 76 1E 33
              04 6B 3E 40 57 1B E5 3E 02 33 09 A2 9F 39 8C C9
SHA-256(ct):  DB F4 E9 AA 48 B0 78 AD 46 EC 1C 9C 47 BD A8 C2
              D2 FE C9 D0 E7 A2 1B D4 8D 22 38 A2 AB ED B8 56
K:            9C DD D0 89 FF E7 0E 39 96 E7 6F 7C 8D 06 74 6D
              F3 4D 07 E8 65 7B C0 FC F2 BB 0E 1C 30 84 AE A1
CONTEXT:      83 2B 9A 24 8E 7B BB E0 65 10 DA 49 88 F8 13 0A
              1B 61 9B E9 11 DF 57 E4 D0 33 F5 FC 9B D6 85 98
```

The secret of the [Token](#token-vectors) vector, extended with it:

```text
P:      AC D3 28 E1 C3 8E 88 EC 64 A0 52 F0 39 6C 98 25
        3F 27 BE 49 63 6E 1C 13 1D B0 3F 1C E9 70 15 F0
K_mic:  A7 0A B7 B6 0C 4A FF 45 FE FE B6 3D 4A A9 E1 F7
        4B D5 3A 1E F2 8E FE 85 7B 9D 37 FC ED CC C2 33
K_enc:  B5 CF E5 5F BE 2F 57 F2 82 14 22 0F F9 F6 CF 71
        E2 0C 7C 2B 6F 0D 5C E4 1C 86 D2 5D 05 4B DB 93
```

The empty secret, extended with it:

```text
P:      F2 9C 3B 69 62 D1 5E 14 C2 C9 18 21 77 76 08 25
        57 AE B5 96 70 12 E1 7B DF 26 86 C6 00 02 FC CF
```

### A Second Token {#second-token-vectors}

Starting with `P` from the [Token](#token-vectors) vector, both nodes extend
it directly with another token. The resulting `P` is shown below.

```text
Token:  C0 C1 C2 C3 C4 C5 C6 C7 C8 C9 CA CB CC CD CE CF
        D0 D1 D2 D3 D4 D5 D6 D7 D8 D9 DA DB DC DD DE DF
P:      EE 47 0B 27 12 AB F9 5B 7D 65 74 AD 6F F5 A8 79
        92 A7 54 C4 36 8F AE DC 2A 15 D4 11 84 F6 BF 1E
```

### Payloads {#payload-vectors}

Each is a payload, starting with the experimental payload type 60001
(`E1 D4 03`). The exchange's `ID` is `12 34`.

| Message | Payload |
|---|---|
| Confirm | `E1 D4 03 00` |
| Propose, ML-KEM-768 | `E1 D4 03 01 12 34 02` |
| Accept | `E1 D4 03 02 12 34` |
| Data at offset 226, its first four bytes | `E1 D4 03 03 12 34 00 E2 79 63 E4 37` |
| End (Busy) | `E1 D4 03 04 12 34 01` |
| Secret Missing | `E1 D4 03 05` |
| Confirmed | `E1 D4 03 06` |

The Data carries bytes of the encapsulation key above, from offset 226.

### Switching Examples {#switching-examples}

In each case A and B begin with the same current secret `P`. B offers
`Q`. B's address is lower than A's.

| Event | Result |
|---|---|
| Confirm is lost | Both keep `P`. B retries under `Q` with a new counter. |
| A probes B's counter under `Q` | B answers under `Q`. Neither node switches until confirmation resumes. |
| The exchange times out after B sends Confirm, before A receives it | A retains its prepared `Q` and B its offered `Q`. A can still accept Confirm. |
| A switches and Confirmed is lost | A holds only `Q`. B retains `P` and its offer of `Q` across a restart. A answers B's fresh Confirm under `Q` even after the token expires. |
| B receives a MAC ack or a packet under `P` carrying an Ack MIC | B keeps its offer. |
| B accepts a new encrypted text message from A under `Q` with a 16-byte MIC | B switches to `Q` and delivers the message. |
| A and B each redeem the other's token and send Confirm before receiving one | B keeps its offer. A drops its offer, installs `Q`, and returns Confirmed. B installs `Q`. |
| A receives a packet under `P` after switching | A neither delivers it nor advances B's counter. |
