+++
name = "draft-uep-rquattle-pair-secrets"
title = "Pair Secrets"
type = "standards"
status = "draft"
revision = 2
requires = [3, 4, 5, 6, 7, 9, 19]
see-also = [22, "draft-uep-rquattle-meet-key-agreement"]
+++

This UEP defines a secret that two nodes share beside their addresses, and
mix into their pairwise keys. An attacker who can compute their X25519 shared
secret from their addresses still needs this secret to derive those keys.

Nodes set up the secret, and later extend it with fresh material, by redeeming
a token carried outside the mesh. Another UEP can define a further method:
[Contact Exchange with Key
Agreement](draft-uep-rquattle-meet-key-agreement.md) sets one up with
ML-KEM-768 when two people meet.

## Pair Secrets {#pair-secrets}

A **pair secret** is a 32-byte value that two nodes hold for the pair of
their long-term [addresses](../uep-0004.md#addresses). Two nodes that hold none
hold the **empty secret**.

A **method** gives both nodes the same fresh input, from which each derives a
new pair secret. This UEP defines one, [Token](#tokens), which **extends** the
current secret, beginning with the empty secret on the first step. A node
implements any subset of the methods.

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

`ss`, `min`, and `max` are those of [UEP-0007](../uep-0007.md#pairwise-keys),
and a node rejects an all-zero `ss` as it does there.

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

- `METHOD` is the method's [number](#registry-considerations), in one byte.
- `P_old` is the secret the method starts from: the current secret for a
  method that extends it, or the empty secret for a method that starts fresh.
  The empty secret enters this derivation as 32 zero bytes.
- `INPUT` and `CONTEXT` are the method's.

For Token, `P_old` is the current secret, `INPUT` is the 32-byte token, and
`CONTEXT` is empty.

### Current and Offered {#switching}

For each peer a node holds a **current** secret, which may be empty, and at
most one **offered** secret. The redeemer of a token holds the secret it
derived as offered until it has [proof](#confirmation) that the issuer has
switched to it.

An offer binds the node that holds it, the **offerer**. The peer may switch to
an offered secret at any moment, and then holds nothing else. A node that holds
an offer starts and accepts no other [redemption](#redemption) with that peer,
except as [Crossed Offers](#crossed-offers) defines. It keeps the offer, across
restarts, until it:

- switches to it ([Confirmation](#confirmation)),
- accepts the peer's Abandoned for it ([Abandoning an Offer](#abandoning)),
- switches to another secret for the peer, by accepting the peer's offer
  ([Crossed Offers](#crossed-offers)) or by another method, or
- is directed by its holder to [forget](#forgetting) the pair's secrets.

An issuer is not bound. It derives a token's secret as the Confirm arrives,
and MAY withdraw a token at any time.

**Traffic.** A node secures the unicast and group unicast it sends with
its current secret, and accepts what its peer sends under that secret.
During [authentication](../uep-0007.md#receive-procedure) it also tries the
offered secret for each candidate address that has one. It sends and
accepts under an offered secret only what [Confirmation](#confirmation) allows.
The only other key trials are for [redemption](#redemption) and for the
diagnosis that precedes [Secret Missing](#missing), which is itself sent
under the empty secret's keys.

**Switching.** To switch, a node makes the new secret current, and erases any
offer it holds for the peer and the old secret with its derived keys. It ends
any [session](#sessions) with the peer, and accepts no further traffic under
the old secret. A switch leaves the
addresses' [frame counters and replay
windows](../uep-0007.md#frame-counters) in place.

A node stops retransmitting a packet secured under the old secret. Such a
packet that still awaits its acknowledgment is unacknowledged, and the node
MAY send its payload again in a new packet under the new secret. The peer
then receives the payload twice if the first copy reached it.

**Storage.** A node MUST keep its current and offered secrets in durable
storage, with what it needs to resume confirmation after a restart. It MUST
finish storing a switch before it sends Confirmed or anything else that the new
current secret secures, other than the acknowledgment of the packet that
[caused the switch](#confirmation). It MUST NOT write a pair secret to a log or
to any medium it does not control, and erases one so that it cannot be
recovered.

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
| 1 | [Confirmed](#confirmation) | None |
| 2 | [Abandon](#abandoning) | `TAG` (16 B) |
| 3 | [Abandoned](#abandoning) | `TAG` (16 B) |
| 4 | [Secret Missing](#missing) | None |

Confirm and Confirmed identify the secret by the keys that authenticate the
packet, and Abandon and Abandoned by its [`TAG`](#abandoning).

A receiver ignores a kind it does not recognize and a payload shorter than
its kind's fields. It ignores any bytes after the fields.

### Carriage {#carriage}

A Pair payload is carried by [unicast](../uep-0005.md#unicast) alone, and never
by group unicast, multicast, or broadcast
([UEP-0005](../uep-0005.md#compatibility)).

- The packet MUST be encrypted, carry a 16-byte MIC, and request no
  acknowledgment. A receiver discards a Pair payload whose packet fails these
  checks.
- A Pair payload travels between long-term addresses. A node discards one
  that arrives under a [forward secrecy session](../uep-0009.md#session-traffic).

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
- gives each token a lifetime and forgets the token when that passes,
- holds tokens in volatile memory only, so that a restart withdraws them
  all, and
- bounds how many tokens are outstanding at once.

The suggested lifetime is 10 minutes for a token shown in person, and the
suggested bound is 4. An issuer MAY give a token it sends over a slower
channel a longer lifetime.

### Redemption {#redemption}

1. The redeemer [extends](#derivation) its current secret for the issuer
   with the token and stores the result as offered. It MUST then erase the
   token, and never writes one to durable storage. It sends
   [Confirm](#confirmation). Every Confirm and [Abandon](#abandoning) for
   the offer carries the redeemer's full
   [source address](../uep-0005.md#source-address).
2. The issuer receives an encrypted unicast with a full source address, a
   16-byte MIC, and no acknowledgment requested. If no key it holds verifies
   the MIC, it tries each outstanding token in turn, extending its current
   secret for that source and trying the resulting keys.
3. A match admits only a Confirm or the [Echo Response](#probes) to a
   probe that Confirm prompted. The issuer accepts the offer unless it
   holds an offer of its own that [Crossed Offers](#crossed-offers) has it
   keep, or it cannot store the result.
   - **Accepting**, it consumes the token, switches, and answers with
     Confirmed.
   - **Declining**, it leaves the token outstanding and sends nothing.

A further Confirm after redemption verifies under the issuer's current
secret and needs no token.

A redeemer that already holds an offer for the issuer first derives the secret
the token it has read would give. If that is its offered secret, it has read
the same token again: it sends Confirm once more and does nothing else.

Otherwise it cannot redeem until that offer ends. It sends
[Abandon](#abandoning) for the offer at once, begins the
[retry schedule](#retrying) again, and MAY hold the new token in volatile
memory meanwhile. When the offer ends, it redeems the token over whichever
secret is current.

## Confirmation {#confirmation}

The redeemer offers `Q`, the extension of `P`. The issuer switches first.

```text
Redeemer                                  Issuer

Current P, offered Q                      Current P
                      Confirm under Q
                   -------------------->
                                          Switch to Q
                     Confirmed under Q
                   <--------------------
Switch to Q
```

Only a packet that the
[receive procedure](../uep-0007.md#receive-procedure) accepts as new, replay
detection included, can consume a token or cause a switch. A node unable to
store the result declines the step without consuming a token or sending
Confirmed.

1. The offerer MUST store `Q` as offered before sending **Confirm** under it.
2. On accepting a [redemption](#redemption), the issuer
   [switches](#switching) to `Q` and sends **Confirmed** under it. A node
   that accepts Confirm under its nonempty current secret sends Confirmed
   again and changes nothing.
3. On accepting Confirmed under its offered secret, the offerer switches to
   it. The offerer also switches when it accepts any other encrypted unicast
   or group unicast from the peer's long-term address under that secret with
   a 16-byte MIC, unless the packet carries an
   [Echo Request or Echo Response](../uep-0006.md#echo). Those two are all
   that a peer sends under a secret before switching to it, as
   [counter probes](#probes). The offerer switches before it delivers the
   packet, and need not hold the packet's acknowledgment until the switch is
   stored.

An acknowledgment of the offerer's own packets, whether a MAC ack or an Ack MIC
option, never establishes that the peer has switched, and neither does counter
resynchronization. A node ignores Confirm and Confirmed in all other states.
Except for [counter probes](#probes), it discards any packet under an offered
secret that step 3 does not accept, before recording its counter, acknowledging
it, or delivering it.

### Retrying {#retrying}

Until its offer ends, the offerer repeats Confirm under the same offered
secret, each time with a fresh frame counter. The suggested schedule waits
5 seconds after the first Confirm, or longer where a reply over the route
to the peer takes longer, and doubles the wait after each Confirm to a
ceiling of 1 hour.

An offerer SHOULD send its next Confirm without waiting, and begin the
schedule again, when:

- a packet it sent the peer under its current secret is never
  acknowledged, or
- it discards a packet from the peer that verifies under its offered secret
  but does not show that the peer has switched, and whose frame counter is
  later than that of any packet that prompted it before.

Either can mean that the peer has switched and its Confirmed was lost. An
offerer leaves at least 5 seconds between Confirms.

From the fourth Confirm it has sent for an offer on, however the schedule has
since begun again, an offerer whose Confirm has gone unanswered for the first
wait of the schedule follows it with [Abandon](#abandoning). An offerer SHOULD
tell its holder when neither message is answered: the peer may hold a
[different secret](#repairing). An offerer MAY suspend retries while it hears
nothing from the peer, and resumes when it next hears from the peer or has
traffic for it.

The issuer answers each fresh Confirm under its current secret even after the
redeemed token's lifetime passes.

### Abandoning an Offer {#abandoning}

An offerer that hears nothing cannot tell whether its Confirm or the
peer's Confirmed was lost. **Abandon** asks the peer to give the offered
secret up. It is secured under the offerer's current secret, which the peer
still holds unless it has switched. Abandon and Abandoned name the offered
secret `Q` by a tag:

```text
TAG = HKDF-SHA256(ikm = Q,
                  salt = "UMSH-PAIR-TAG-SALT",
                  info = "UMSH-PAIR-TAG-V1",
                  L = 16)
```

Both messages are secured under the sender's current secret. A receiver
discards one that the [receive procedure](../uep-0007.md#receive-procedure)
does not accept as new.

1. The offerer sends **Abandon** with the `TAG` of its offered secret.
2. A node that accepts an Abandon compares its `TAG` with that of the secret
   each outstanding token gives for that peer, and withdraws a token that
   matches. It then answers with **Abandoned**, carrying the same `TAG`. It
   answers whether or not anything matched.
3. On accepting an Abandoned that carries the `TAG` of its offered secret,
   the offerer erases the offer. Its current secret stands. It ignores any
   other Abandoned.

A node MUST NOT switch to a secret after it has sent Abandoned for it. A
node that has already switched no longer holds the secret that secures
Abandon, so it cannot answer one, and answers the offerer's next Confirm
instead. An offer is thus answered by Confirmed or by Abandoned, and never
by both.

An offerer sends Abandon:

- when its holder cancels the step, or has it read another token from the
  peer,
- after an unanswered Confirm, as [Retrying](#retrying) describes, and
- when [Crossed Offers](#crossed-offers) calls for it.

In the first case it also begins the [retry schedule](#retrying) again, so
that a peer that has switched answers its next Confirm. It repeats Abandon,
with a fresh frame counter, as it repeats Confirm. A node MAY tell its
holder that a step was abandoned.

### Crossed Offers {#crossed-offers}

Two nodes can each hold an offer for the other. Each may have redeemed the
other's token at once, or one may hold an offer from an earlier step that
its peer never accepted. A node then receives a Confirm that it could
accept while it holds an offer of its own. The two compare addresses as
big-endian unsigned integers.

- The node with the **higher** address accepts the Confirm. It erases its
  own offer as part of switching, and answers with Confirmed.
- The node with the **lower** address does not accept it. It sends nothing
  in answer and leaves the matching token outstanding. It sends Confirm for
  its own offer at once and, if that goes unanswered for the first wait of
  the [retry schedule](#retrying), Abandon. Once its offer has ended, it
  treats a Confirm from the peer as any other.

The higher node can erase its offer because the lower node accepts no
Confirm while it holds an offer of its own, and cannot derive the erased
offer once it has switched: its tokens then extend a different secret.

After switching, a node can verify a retry of the winning Confirm under
its current secret. A delayed Confirm for the losing offer verifies under
nothing the higher node still holds.

### Counter Probes {#probes}

If replay detection calls for
[counter resynchronization](../uep-0007.md#counter-resynchronization) on
Confirm or Confirmed, the receiver discards the message and may send an
[Echo Request](../uep-0006.md#echo) with a fresh nonce. The request and
response use the same keys as the discarded message, and are unicasts with
encryption, a 16-byte MIC, and no acknowledgment request. A node answers such a
request under its offered secret even while waiting for Confirmed. A redeemer
uses its full source address for these probes. When trying a token, an issuer
accepts an Echo Response only if it matches the outstanding probe under that
candidate secret.

The probe can restore a counter baseline. It neither consumes a token nor
switches a secret. The offerer retries Confirm with a fresh counter.

Abandon and Abandoned travel under the current secret, and
[UEP-0007](../uep-0007.md#counter-resynchronization) resynchronizes a
counter for them as for any packet.

## Forward Secrecy Sessions {#sessions}

The two ephemeral addresses of a [session](../uep-0009.md#sessions) hold no
pair secret of their own. They derive their [pairwise keys](#pairwise-keys)
with the pair secret whose keys secured the
[PFS Session Response](../uep-0009.md#pfs-session-response): `ss`, `PK_a`, and
`PK_b` are the ephemeral addresses', and `P` is that secret.

A session whose response was secured with the empty secret has the keys
UEP-0009 gives it. When a node switches or forgets the pair secret, it
drops any session handshake with the peer, ends the session locally,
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
- A node that holds an offer for the source answers a Secret Missing by
  [retrying Confirm](#retrying). A node that holds a nonempty current
  secret for the source otherwise ignores one: it sends nothing under the
  empty secret's keys that a peer could be answering.
- A node MAY tell its holder of a possible mismatch. It discards both the
  diagnostic packet and Secret Missing before recording a counter, acting
  on an Ack MIC option, or initiating counter resynchronization. Neither
  changes any secret.

Two nodes that hold different nonempty secrets have no key in common, and
neither can signal the other. Each sees a peer that does not answer.

### Repairing a Pair {#repairing}

Once two nodes' current secrets differ, redeeming a token does not bring them
back together: the same token extends two different secrets to two different
results. The holders repair the pair in one of two ways:

- They meet, and use a method that starts from the empty secret, such as
  [ML-KEM-768](draft-uep-rquattle-meet-key-agreement.md#ml-kem) in a keyed
  exchange. Each node keeps its secret in use until it switches.
- They [forget](#forgetting) the secret on both nodes, and then redeem a new
  token.

### Forgetting {#forgetting}

Only a node's holder may direct it to forget the pair's secrets. The node ends
any [session](#sessions) with the peer, erases the current and offered
secrets, and returns to the empty secret. A peer that has not forgotten as
well does not accept what the node then sends.

Forgetting erases an offer without the peer's agreement. A peer that
accepts a Confirm the node sent earlier still switches, and must then forget
again.

## Limits {#limits}

An issuer tries tokens only on a packet no other key verifies, and only as
[Redemption](#redemption) describes.

A node MAY bound how often it answers [Abandon](#abandoning) from an address it
holds the empty secret for.

## Registry Considerations {#registry-considerations}

This UEP allocates, in the [Payload Types](../registries/payload-types.md)
registry, the payload type Pair, carried by unicast only.
Until it is allocated, the payload type is the
[experimental value](../uep-0001.md#experimental-values) 60001.

This UEP creates the **Pair Secret Methods** registry. Values 0 to 255 are
allocated by a standards UEP that states, for its method:

- how the nodes obtain its `INPUT` and `CONTEXT` for
  [derivation](#derivation),
- whether it extends the current secret or starts from the empty one, and
- when each node [switches](#switching).

Value 0 is reserved to mean that no secret is set up, and values 240 to 255 are
[experimental](../uep-0001.md#experimental-values). This UEP allocates:

| Value | Method | Defined in |
|---:|---|---|
| 1 | Token | [Tokens](#tokens) |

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
one under the empty secret's keys, in a
[forward secrecy session](#sessions) opened under them, or between the
[session keys](../uep-0022.md#session-keys) of a contact exchange whose keys
rest on X25519 alone.

Redeeming a token gives the redeemer a pair secret with the issuer. Whether
the redeemer becomes a saved contact is for the issuer's holder to decide.

### Extending {#extending-security}

A token step takes both the current secret and the token, so someone who
learns the token alone does not learn the secret it yields. If the current
secret leaks, a token unknown to the attacker protects subsequent traffic once
the nodes switch. An attacker who can still read either node's storage can
learn the new secret there.

A method that starts from the empty secret keeps nothing of the secret it
replaces, and what it yields is as strong as that method alone.

Order matters. Extending a secret with two inputs in opposite orders gives
different results. The nodes resolve [crossed offers](#crossed-offers)
before taking another step.

### Abandoning {#abandon-security}

Abandon and Abandoned are secured under the current secret and carry a
`TAG` that only a holder of the offered secret can compute. Someone who
holds the current secret, or who can compute the pair's X25519 shared
secret while it is empty, can read the `TAG` from an Abandon the offerer
has sent, and can then forge either message.

- **A forged Abandon** has an issuer withdraw what the offerer already
  asked it to. With any other `TAG` it withdraws nothing.
- **A forged Abandoned** makes the offerer erase its offer. If the issuer
  has in fact switched, and its Confirmed is kept from the offerer, the two
  nodes then hold different secrets until their holders
  [repair the pair](#repairing). So do two nodes with
  [crossed offers](#crossed-offers), when the node that kept its offer is
  made to erase it and then accepts its peer's.

Neither forgery discloses a secret or brings a node to a secret the forger
knows. A step meant to shut out someone who has learned the current secret can
be blocked by that person in this way, as it can by jamming.

### Refusing the Empty Secret {#downgrade}

From the moment a node switches, it refuses traffic secured with the empty
secret. Anyone who can compute the pair's X25519 shared secret can forge
a unicast Secret Missing, and a holder should verify a loss independently
before acting on one.

A node that [forgets](#forgetting) accepts traffic under those keys until it
next switches, so holders who forget in order to repair a pair expose it to
impersonation in the meantime. A method that replaces the secret when they
meet does not.

### Forward Secrecy {#forward-secrecy}

A pair secret is kept in durable storage. Anyone who reads it there and can
compute the X25519 shared secrets involved can decrypt the traffic recorded
under it, including the traffic of sessions that took it. A session's
[forward secrecy](../uep-0009.md#forward-secrecy) therefore holds against an
attacker who obtains the long-term keys and the pair secret only while X25519
holds.

A node erases the old secret at each switch, and a later secret does not
reveal an earlier one. Someone who reads a node's storage learns the
secrets it holds then. Traffic recorded under an earlier secret stays as
protected as that secret's own inputs were.

### What an Observer Sees {#metadata}

A redemption shows the redeemer's full address and the issuer's node hint, as
any unicast with a full source address does.

### Resource Use {#resource-use}

An issuer can reuse the same X25519 computation across all the key trials
for a packet. A packet eligible for [redemption](#redemption) that no key
verifies costs two derivations and a MIC trial per outstanding token: the
candidate secret, then its pairwise keys.

## References {#references}

- [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final), *Secure Hash Standard (SHS)*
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
Packet:  D0 6C 28 FD ED 54 A5 E0 00 00 00 01 FF 7B 85 6D
         F0 EA 66 FB 98 1E 62 F3 AB 57 2F D6 D4 FB AF E8
         21
V, MIC:  EA 66 FB 98 1E 62 F3 AB 57 2F D6 D4 FB AF E8 21
```

### A Second Token {#second-token-vectors}

Starting with `P` from the [Token](#token-vectors) vector, both nodes extend
it with another token to `Q`.

```text
Token:  C0 C1 C2 C3 C4 C5 C6 C7 C8 C9 CA CB CC CD CE CF
        D0 D1 D2 D3 D4 D5 D6 D7 D8 D9 DA DB DC DD DE DF
Q:      EE 47 0B 27 12 AB F9 5B 7D 65 74 AD 6F F5 A8 79
        92 A7 54 C4 36 8F AE DC 2A 15 D4 11 84 F6 BF 1E
TAG:    0A 99 60 57 96 C1 D4 86 89 A0 0B 96 77 B5 64 A4
```

### Abandoning {#abandon-vectors}

Node B holds `P` from the [Token](#token-vectors) vector as its current
secret and offers `Q` from the [second token](#second-token-vectors). Its
Abandon to Node A carries B's full address and frame counter 3. Both
packets use the keys of `P` and request no acknowledgment.

```text
Packet:  D4 ED 54 A5 6C 28 FD 05 8C 18 C8 8C 6C CE 2A F9
         81 D2 D1 1C 85 1B 12 3E D5 B6 9B 78 76 77 3E D0
         99 EA 3F 83 E0 00 00 00 03 FF 75 D4 20 4E A2 CA
         02 EA AC 42 F7 A6 6E A4 95 8E C5 DC D1 7E FE 03
         79 98 2C B0 77 93 FB 5E A6 58 E2 C4 18 06
V, MIC:  FE 03 79 98 2C B0 77 93 FB 5E A6 58 E2 C4 18 06
```

Node A answers with Abandoned, with A's node hint and frame counter 2.

```text
Packet:  D0 6C 28 FD ED 54 A5 E0 00 00 00 02 FF 3F F9 49
         49 36 DB 06 8E B9 E5 3F 3B 75 EB BD EF 96 CB 77
         7F 6A 5D 4F E0 0B 56 49 6A 33 25 CA 3A 10 33 33
         A2
V, MIC:  6A 5D 4F E0 0B 56 49 6A 33 25 CA 3A 10 33 33 A2
```

### Payloads {#payload-vectors}

Each is a payload, starting with the experimental payload type 60001
(`E1 D4 03`). The `TAG` is that of the [second
token](#second-token-vectors)'s `Q`.

| Message | Payload |
|---|---|
| Confirm | `E1 D4 03 00` |
| Confirmed | `E1 D4 03 01` |
| Abandon | `E1 D4 03 02 0A 99 60 57 96 C1 D4 86 89 A0 0B 96 77 B5 64 A4` |
| Abandoned | `E1 D4 03 03 0A 99 60 57 96 C1 D4 86 89 A0 0B 96 77 B5 64 A4` |
| Secret Missing | `E1 D4 03 04` |

## Appendix B: Switching Examples {#switching-examples}

Unless a row says otherwise, A and B begin with the same current secret
`P`, and B offers `Q`. B's address is lower than A's.

| Event | Result |
|---|---|
| Confirm is lost | Both keep `P`. B retries under `Q` with a new counter. |
| A probes B's counter under `Q` | B answers under `Q`. Neither node switches until confirmation resumes. |
| A switches and Confirmed is lost | A holds only `Q`. B retains `P` and its offer of `Q` across a restart. A answers B's fresh Confirm under `Q` even after the token expires. |
| A switches, Confirmed is lost, and B's next message to A under `P` is never acknowledged | B sends Confirm again at once. A answers Confirmed, and B switches. |
| A's token expires before any Confirm arrives | A cannot verify Confirm. B's Abandon reaches A under `P`, and A answers Abandoned. B erases the offer, and both keep `P`. |
| B's holder reads the same token again while B still offers `Q` | B sends Confirm again and keeps its offer. |
| B's holder reads a second token from A while B still offers `Q` | B sends Abandon for `Q`, then Confirm, and holds the token. On Abandoned it redeems the token over `P`, and on Confirmed over `Q`. |
| B receives a MAC ack or a packet under `P` carrying an Ack MIC | B keeps its offer. |
| B accepts an encrypted PFS Session Request from A under `Q` with a 16-byte MIC | B switches to `Q` and answers the request. |
| B discards a packet from A under `Q` with an 8-byte MIC | B keeps its offer and sends Confirm again at once. |
| A and B each redeem the other's token and send Confirm before receiving one | B keeps its offer and leaves its token outstanding. A erases its offer, switches to `Q`, and returns Confirmed. B switches to `Q`. |
| A redeems B's token while B still holds an offer A never accepted | B does not accept A's Confirm. A answers B's Abandon with Abandoned, B erases its offer, and B accepts A's next Confirm. |
| A receives a packet under `P` after switching | A neither delivers it nor advances B's counter. |
| B has lost `P` and redeems a token from A | A cannot verify B's Confirm or its Abandon. Both holders forget the secret and redeem a new token, or meet and use a method that starts from the empty secret. |
