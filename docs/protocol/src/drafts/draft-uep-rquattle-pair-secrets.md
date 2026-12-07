+++
name = "draft-uep-rquattle-pair-secrets"
title = "Pair Secrets"
type = "standards"
status = "draft"
revision = 0
requires = [3, 4, 5, 7, 9, 19]
see-also = [8, 12, 16, 22]
+++

This UEP defines pair secrets: a 32-byte secret that two nodes hold in common
and mix into their pairwise keys. Keys derived with a pair secret do not rest
on X25519 alone: an attacker who can compute two nodes' X25519 shared secret
from their addresses still cannot derive them.

The UEP defines how the keys are derived, the two ways two nodes come to
hold a pair secret (a token carried outside the mesh, and a key encapsulation
exchange), the Pair payload that carries them, and what a node does when its
peer no longer holds the secret.

## Pair Secrets {#pair-secrets}

A **pair secret** is a 32-byte value that two nodes hold for the pair of
their long-term [addresses](../uep-0004.md#addresses). Two nodes that hold none
hold the **empty secret**.

A **method** gives both nodes an input and derives a pair secret from it. A
method either **starts** a pair secret, replacing whatever the pair held, or
**extends** it, so that deriving the new secret takes both the old one and
the input:

| Method | Name | Effect | The input reaches both nodes |
|---:|---|---|---|
| 1 | [Token](#tokens) | Starts | Outside the mesh |
| 2 | [ML-KEM-768](#ml-kem) | Extends | By key encapsulation, over the mesh |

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
- `P_old` is the secret being extended. It is 32 zero bytes when that is the
  empty secret, and for a method that starts a secret.
- `INPUT` and `CONTEXT` are the method's:

| Method | `INPUT` | `CONTEXT` |
|---|---|---|
| Token | The 32-byte token | Empty |
| ML-KEM-768 | The 32-byte shared secret `K` | `SHA-256(ek ‖ ct)` |

### Current, Pending, and Previous {#switching}

For each peer, a node holds up to three secrets:

- **Current**: the secret it sends under. It may be the empty secret.
- **Pending**: a secret it has derived and has not yet seen its peer use.
- **Previous**: the secret the current one replaced.

**Sending.** A node secures every unicast and group unicast it sends a peer
with the keys of its current secret for that peer. The two exceptions are a
[Confirm](#confirmation), which is secured with the pending secret, and
[Secret Missing](#missing).

**Receiving.** In the authentication step of the
[receive procedure](../uep-0007.md#receive-procedure), the pairwise keys of a
candidate address are those of each secret the node holds for it: current,
pending, and previous. A node that holds no empty secret for an address does
not accept a packet from it under the empty secret's keys.

**Switching.** A node's pending secret for a peer becomes its current one
when either happens:

- the node accepts a packet from the peer that is secured with it, or
- a packet the node sent the peer under it is
  [acknowledged](../uep-0007.md#acknowledgments).

The secret that was current becomes the previous one, and any earlier
previous secret is erased. A node erases the previous secret 5 minutes after
the switch.

**Holding.** A node holds a pending secret until it becomes current or a
later derivation for the same peer replaces it. A node MAY erase a pending
secret that has stayed pending for a day.

**Storage.** A node MUST keep its current and pending secrets in durable
storage, and MUST store a pending secret before it sends the message that
lets its peer derive or use that secret, as each method states. It MUST NOT
write a pair secret to a log or to any medium it does not control, and erases
one so that it cannot be recovered.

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

`ID` names an [exchange](#exchanges) in every message of it. `OFFSET` is
big-endian.

A receiver ignores a kind it does not recognize and a payload shorter than
its kind's fields. It ignores any bytes after the fields of a kind other than
Data.

### Carriage {#carriage}

A Pair payload is carried by [unicast](../uep-0005.md#unicast) or
[group unicast](../uep-0005.md#group-unicast), and never by multicast or
broadcast ([UEP-0005](../uep-0005.md#compatibility)).

- A sender MUST encrypt the packet that carries a Pair payload.
- A Pair payload travels between long-term addresses. A node discards one
  that arrives under a [forward secrecy session](../uep-0009.md#session-traffic).
- Every kind but Secret Missing is sent with an acknowledgment requested.
- The messages of an exchange are carried the way its Propose was
  ([UEP-0005 §response-carriage](../uep-0005.md#response-carriage)).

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

A token is **outstanding** from when the issuer draws it until it is redeemed
or expires. An issuer:

- forgets a token when it is redeemed, and never accepts it again,
- gives each token a lifetime and forgets the token when that passes, and
- bounds how many tokens are outstanding at once.

The suggested lifetime is 10 minutes for a token shown in person, and the
suggested bound is 4. An issuer MAY give a token it sends over a slower
channel a longer lifetime.

### Redemption {#redemption}

1. The redeemer derives the secret the token [starts](#derivation) for its
   own address and the issuer's, stores it as its pending secret for the
   issuer, and sends the issuer a [Confirm](#confirmation) secured with it.
   That Confirm is a unicast that carries the redeemer's full
   [source address](../uep-0005.md#source-address).
2. The issuer receives a unicast with a full source address and a 16-byte
   MIC that no key it holds verifies. For each outstanding token, it derives
   the secret that token starts for the packet's source and tries that
   secret's keys.
3. If one verifies and the packet carries a Confirm, the issuer takes that
   secret as its current secret for the source, forgets the token, and
   accepts and acknowledges the packet. The secret that was current becomes
   the previous one, and any pending secret and any exchange in progress with
   that address are discarded. If the packet carries anything else, the
   issuer discards it and the token stays outstanding.
4. The redeemer's pending secret becomes current when its Confirm is
   acknowledged, as [switching](#switching) defines.

The issuer stores the new secret before it acknowledges the Confirm, or
before it sends anything else under it.

## Exchanges {#exchanges}

An **exchange** extends the secret two nodes hold. The **initiator** proposes
it, and the **responder** answers:

1. The initiator sends [Propose](#propose), naming a method.
2. The responder sends [Accept](#propose), or declines.
3. The two nodes send each other what the method requires, in
   [Data](#data) messages.
4. Each node derives the new secret and holds it as pending. The secret it
   extends is the one whose keys secured the Accept.
5. The initiator sends [Confirm](#confirmation).

A node has at most one exchange in progress with a peer. An exchange that
ends before a node has derived the new secret leaves that node's secrets as
they were.

### Propose and Accept {#propose}

The initiator chooses `ID` at random. A Propose for a method that defines no
fields ends after `METHOD`.

An initiator that holds the empty secret for the responder SHOULD send
Propose by group unicast on a group it knows the responder to belong to,
other than a [public group](../uep-0008.md#public-groups), when there is
one. The exchange is then [authenticated](#ml-kem-security) by that group's
key as well.

A responder MAY decline any Propose, and then sends nothing or sends
[End](#ending). It declines a Propose:

- for a method it does not implement, or
- that arrives while another exchange with the same peer is in progress.

A Propose that repeats the `ID` of the exchange in progress is answered with
the same Accept again, and begins nothing.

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
   the 1088-byte ciphertext `ct`. It derives the new secret, stores it as
   pending, and then sends `ct` in Data messages.
3. The initiator decapsulates `ct` to `K`, derives the new secret, and
   stores it as pending.

The initiator MUST generate a key pair for each exchange, and MUST erase its
decapsulation key when the exchange ends, however it ends. Each node erases
`K` once it has derived the secret.

### Confirmation {#confirmation}

A **Confirm** shows its receiver that the sender holds a secret the receiver
has not yet seen it use. A node sends one secured with its pending secret,
with a 16-byte MIC:

- an initiator, once it has derived an exchange's secret and stored it, and
- a [redeemer](#redemption), once it has stored a token's secret.

The receiver accepts the Confirm under its own pending secret, which makes
that secret current. Its acknowledgment does the same for the sender. From
then on, each node sends under the new secret.

A Confirm secured with a secret that is already the receiver's current one is
acknowledged and changes nothing.

A node whose Confirm was not acknowledged goes on sending under its current
secret. It SHOULD send Confirm again when a packet it sends the peer under
its current secret goes unacknowledged, and MAY at other times. It SHOULD NOT
send more than one Confirm to a peer every 10 minutes.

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

## Forward Secrecy Sessions {#sessions}

The two ephemeral addresses of a [session](../uep-0009.md#sessions) hold no pair
secret of their own. They derive their
[pairwise keys](#pairwise-keys) with the pair secret whose keys secured the
[PFS Session Response](../uep-0009.md#pfs-session-response): `ss`, `PK_a`, and
`PK_b` are the ephemeral addresses', and `P` is that secret.

That secret is the session's for as long as the session lasts. A later change
to the secret the two long-term addresses hold does not change it. A session
whose response was secured with the empty secret has the keys UEP-0009 gives
it.

## A Peer without the Secret {#missing}

A node that loses a pair secret its peer still holds sends under the empty
secret, and the peer does not accept what it sends. Neither node can repair
this on its own: a message that restored the empty secret would let anyone
who can compute the pair's X25519 shared secret do the same.

- A node MAY try the empty secret's keys on a unicast or group unicast that
  no secret it holds verifies. When they verify, and
  [replay detection](../uep-0007.md#replay-detection) would accept the packet's
  frame counter, the node discards the packet without acknowledging it or
  recording its counter. It MAY then send **Secret Missing** to the source.
- Secret Missing is secured with the empty secret's keys and requests no
  acknowledgment. A node SHOULD send a peer at most one per hour, and never
  sends one in answer to a Secret Missing.
- A node that accepts a Secret Missing from a peer learns that the peer holds
  a secret it does not. It changes nothing.

Each node MAY tell its holder. The pair holds a secret in common again once
one of them redeems a [token](#tokens) from the other.

A node's holder MAY also direct it to forget the secrets it holds for a peer,
which leaves the empty secret as its current one. A node never does so on its
own.

## Limits {#limits}

An ML-KEM-768 exchange carries 2272 bytes of key and ciphertext: at least
eleven packets at the [LoRa MTU](../uep-0012.md#framing), beside its Propose,
Accept, and Confirm.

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

This UEP creates the **Pair Secret Methods** registry: values 0 to 255,
allocated by a standards UEP that states whether the method starts or extends
a secret. Value 0 is reserved, and values 240 to 255 are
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
before the token is redeemed can redeem it first, under an address of their
own; the intended redeemer's Confirm then goes unanswered, which its holder
sees. Anyone who reads the URI at any time, and can also compute the pair's
X25519 shared secret, can derive the secret the token started.

A token sent over the mesh under keys that rest on X25519 alone is read the
same way. An issuer MUST NOT send one under the empty secret's keys, nor
between the [session keys](../uep-0022.md#session-keys) of a Meet exchange.

A later ML-KEM-768 exchange shuts out a reader of the URI who only records
traffic. It does not shut out one who alters it, as the next section
describes.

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
- **Over a secret that is not empty**, the exchange is as authentic as that
  secret. A pair that starts a secret from a token and then extends it with
  ML-KEM-768 relies on X25519 for neither secrecy nor authenticity.

A group key is only as secret as its own history. One that reached a member
in a packet secured under the empty secret is known to anyone who recorded
that packet and can compute that pair's X25519 shared secret, and a
[public group](../uep-0008.md#public-groups)'s is known to everyone.

An implementation follows the input checks of FIPS 203 and its guidance on
random bit generation. The randomness a responder encapsulates with is
recovered by the holder of the decapsulation key, so a weak generator
discloses its state to the peer.

### Extending {#extending-security}

Deriving an extended secret takes the secret it extends and the method's
input, so extending never makes a secret easier to derive. Starting a secret
from a token discards what the pair held, and rests on the token alone.

### Refusing the Empty Secret {#downgrade}

Once a node's previous secret is erased, it accepts nothing from its peer
under the empty secret. An attacker who can compute the pair's X25519 shared
secret therefore cannot send as the peer by claiming that the peer lost its
secret.

A Secret Missing is secured with the empty secret's keys, so such an attacker
can forge one. It moves no key. A holder who answers one by directing a node
to forget its secrets has done what the attacker wanted; redeeming a token in
person has not.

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

A Propose and its Accept are small, and a responder commits nothing until it
accepts. An ML-KEM-768 initiator sends its whole encapsulation key before the
responder sends any ciphertext, so a responder never sends more than it has
received. A node that cannot authenticate to a responder cannot start an
exchange with it.

Each unicast with a full source address and a 16-byte MIC that an issuer
cannot verify costs it one X25519 computation, as it does without this UEP,
and one trial for each outstanding token.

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

A token starts a secret for Node A and Node B:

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

Node B redeems the token. Its Confirm is an acknowledgment-requested unicast
to Node A carrying its full address, frame counter 1, secured with the keys
above:

```text
Packet:  DC ED 54 A5 6C 28 FD 05 8C 18 C8 8C 6C CE 2A F9
         81 D2 D1 1C 85 1B 12 3E D5 B6 9B 78 76 77 3E D0
         99 EA 3F 83 E0 00 00 00 01 FF 0E 83 35 6E 2F 42
         60 8C D3 80 80 BE AB 60 A1 16 FE EE AE D5
V, MIC:  2F 42 60 8C D3 80 80 BE AB 60 A1 16 FE EE AE D5
```

Node A's MAC ack:

```text
Packet:  C8 2F 42 60 8C 51 2A 56 B1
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

The Data carries bytes of the encapsulation key above, from offset 226.
