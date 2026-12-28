+++
name = "draft-uep-rquattle-meet-key-agreement"
title = "Contact Exchange with Key Agreement"
type = "standards"
status = "draft"
revision = 0
requires = [3, 4, 5, 7, 11, 12, 22, "draft-uep-rquattle-pair-secrets"]
see-also = [6, 9]
+++

This UEP defines the **keyed exchange**: a contact exchange between two people
standing together that also agrees on a [pair
secret](draft-uep-rquattle-pair-secrets.md#pair-secrets) for their two nodes.
It carries an ML-KEM-768 key encapsulation, and the one code the two people
compare covers it.

A first pairing, adding a pair secret to an existing contact, and repairing
one that a node has lost are all the same exchange.

## Relation to Meet {#relation}

**Meet** is the exchange [UEP-0022](../uep-0022.md) defines. A keyed exchange
has a payload type of its own, and a node that speaks only Meet takes no part
in one. [Meeting a Device That Speaks Only Meet](#meet-only) states how a node
that implements this UEP exchanges contacts with one that does not.

The keyed exchange uses these parts of UEP-0022, with the messages of this UEP
in place of Meet's of the same name, except where this UEP says otherwise:

- [session keys](../uep-0022.md#session-keys) and their
  [colors](../uep-0022.md#color),
- [model identifiers](../uep-0022.md#model-identifiers) and the
  [Nearby](../uep-0022.md#nearby) list, with its Hello schedule,
- [Attempts](../uep-0022.md#attempts), [Requests](../uep-0022.md#requests),
  [Rules](../uep-0022.md#rules), and
  [Crossed Requests](../uep-0022.md#crossed-requests), and
- [Transmit Power](../uep-0022.md#transmit-power).

A keyed attempt ends with an End or when the device has [stored](#storing) the
result, not when the Identities have been exchanged. An End that arrives after
that changes nothing.

A session key serves at most one attempt, whether keyed or by Meet. As in
UEP-0022, A is the device whose holder asked, B the device asked, and `S_A`
and `S_B` are the public keys of their session keys.

## Payload {#payload}

A keyed exchange's messages are payloads of the Keyed Meet
[payload type](../uep-0005.md#payload):

```text
+--------------+---------+------+------+
| PAYLOAD TYPE | VERSION | KIND | BODY |
+--------------+---------+------+------+
     1–3 B        1 B      1 B   variable
```

- `VERSION`: 1.
- `KIND`: the message the payload carries.
- `BODY`: that message's fields.

| Kind | Name | Fields | Options |
|---:|---|---|---|
| 0 | Hello | `MODEL` (2 B) | Yes |
| 1 | [Request](#request) | `COMMITMENT` (32 B) | Yes |
| 2 | [Accept](#accept) | `NONCE` (16 B), `METHOD` (1 B) | Yes |
| 3 | [Data](#data) | `OFFSET` (2 B), then 1 or more bytes | No |
| 4 | [Reveal](#reveal) | `NONCE` (16 B) | Yes |
| 5 | [Identity](#identity) | `KEY` (32 B), then a node identity payload | No |
| 6 | [Done](#done) | `TAG` (16 B) | Yes |
| 7 | [End](#end) | `REASON` (1 B) | Yes |

Integers are big-endian. `MODEL` is the sender's
[model identifier](../uep-0022.md#model-identifiers).

### Options {#options}

The body of a kind that takes options ends in an options block in the
encoding of [UEP-0003](../uep-0003.md#options). The block follows the fields
and runs to the end of the payload. It is empty when the message has no
options.

| Number | Name | In | Value |
|---:|---|---|---|
| 1 | [Method](#method-option) | Request | `METHOD` (1 B), then the hash of A's object if the method has a [transfer](#data) |
| 2 | [Fast Link](#fast-link-option) | Request, Accept | A bandwidth code (1 B) |

A receiver ignores an option it does not recognize, unless the option is in a
Request and its number is odd. It answers a Request that carries such an
option with End (Unsupported). In a message other than Request, a sender MUST
NOT depend on the receiver recognizing an option unless the attempt's Request
and Accept established that it does.

### Carriage {#carriage}

[Carriage](../uep-0022.md#carriage) is as Meet's: Hello by broadcast, every
other kind by encrypted unicast between the two session keys, each with the
full source address and without `FHOPS`. The packet carries a 16-byte MIC. It
requests an acknowledgment, except that these request none:

- Data,
- an Accept that names a method with a transfer, and the Reveal that follows
  the transfer. Each is answered by the next message of the exchange.

A receiver drops, with accounting, a payload whose packet type, encryption,
source address, or MIC size is not as stated here. Such a payload never ends
an attempt.

A device whose Identity or Done is not acknowledged within
`2 s + 2 × T_frame` sends it again, up to four times in all. If the last copy
goes unacknowledged as long, it ends the attempt with End (Timed out).

Whatever this UEP has a device send again is the same payload in a new packet,
with a new frame counter. A receiver acknowledges a repeated Identity or Done
and otherwise ignores it.

### Unexpected Payloads {#malformed}

A receiver drops, with accounting, a payload of a version or kind it does not
recognize, whether or not it is in an attempt.

A payload is malformed if its body is shorter than its fields, if its options
block is [malformed](../uep-0003.md#malformed), if an option this UEP defines
has a value of another length, or if it is a malformed
[Identity](../uep-0022.md#identity). What a receiver does with one is as in
[UEP-0022](../uep-0022.md#malformed): one from the peer in the current attempt
ends the attempt with End (Failed), and any other is dropped. A well-formed
payload that does not fit the current state is dropped.

## Methods {#methods}

A **method** fixes what the two devices send each other in the
[transfer](#data) and the shared secret `K` they take from it. Methods are
numbered by the
[Pair Secret Methods](draft-uep-rquattle-pair-secrets.md#registry-considerations)
registry. This UEP uses two values:

| `METHOD` | Name | A's object | B's object |
|---:|---|---|---|
| 0 | Contact only | None | None |
| 2 | [ML-KEM-768](#ml-kem) | Encapsulation key `ek`, 1184 B | Ciphertext `ct`, 1088 B |

**Contact only** has no transfer and yields no `K`. The two devices exchange
identities and nothing else.

A node implements at least one method. One that implements ML-KEM-768 SHOULD
offer both, in that order.

### ML-KEM-768 {#ml-kem}

The method is a key encapsulation with ML-KEM-768
([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)):

1. A generates a key pair for its session key before its first Request under
   that key.
2. B checks `ek` against the hash in the Request and then as FIPS 203 §7.2
   requires of an encapsulation key. If either check fails, it ends the
   attempt with End (Failed). Otherwise it encapsulates to `ek`, which yields
   `K` and `ct`.
3. A decapsulates `ct` to `K`.

- B MUST encapsulate exactly once in an attempt. It sends that `ct` however
  often it sends it, and never accepts a second `ek`.
- A MUST accept one `ct` in an attempt, and decapsulate once.
- A MUST NOT use a key pair under a second session key. It erases the
  decapsulation key on decapsulation or when it erases the session key,
  whichever comes first.
- Neither device writes the decapsulation key or `K` to durable storage.
  Each erases `K` when the attempt ends.

An implementation follows the input checks of FIPS 203 and its guidance on
random bit generation.

## Exchange {#exchange}

```text
A                                              B

             Hello, by each device
Request: commitment, methods        -------->
                                               Holder accepts
                                    <--------  Accept: nonce, method
          - - - - fast link, if agreed - - - -
Data: ek                            -------->
                                    <--------  Data: ct
Reveal: nonce                       -------->
          - - - - - - - - - - - - - - - - - - -
Shows the code                                 Shows the code
Holder presses Same                            Holder presses Same
Identity                            <------->  Identity
Holder keeps                                   Holder keeps
Done                                <------->  Done
Stores                                         Stores
```

### Request (1) {#request}

```text
COMMITMENT = SHA-256("UMSH keyed meet commit" ‖ S_A ‖ S_B ‖ N_A)
```

`N_A` is 16 bytes, drawn and kept as in
[UEP-0022](../uep-0022.md#request). The quoted labels in this UEP are their
ASCII bytes, with no length or terminator.

#### Method Option {#method-option}

A Request carries one Method option for each method A offers, in A's order of
preference. For a method with a transfer, the value holds the SHA-256 hash of
the object A will send. A receiver skips a Method option whose method it does
not implement or [may not accept](#fast-link) now. It answers a Request that
leaves none with End (Unsupported), without asking its holder.

Every Request that A sends to `S_B` under `S_A` MUST be identical from
`VERSION` to its end, so that an Accept answering any of them gives both
devices the same [code](#code). A device that wants to offer something else
starts a new session key.

#### Fast Link Option {#fast-link-option}

In a Request, the option offers a [fast link](#fast-link) and names the widest
bandwidth A may use for it. In an Accept it agrees to one and names the
bandwidth to use. A Request without it offers no fast link, and an Accept
without it declines one.

The value is a bandwidth code, in order of width:

| Code | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |
|---|---|---|---|---|---|---|---|---|---|---|
| kHz | 125/16 | 125/12 | 125/8 | 125/6 | 125/4 | 125/3 | 62.5 | 125 | 250 | 500 |

A receiver takes a higher code in a Request as wider than any it knows.

### Accept (2) {#accept}

B sends Accept when its holder accepts the Request. `NONCE` is `N_B`, 16
random bytes. `METHOD` is the first the Request offers that B does not
[skip](#method-option).

An Accept carries Fast Link only if the Request did and the method has a
transfer. Its bandwidth is no wider than the Request's and no narrower than
the network's.

A ends the attempt with End (Failed) if the Accept breaks these rules.

### Data (3) {#data}

In a **transfer**, A sends its object and then B sends its own, each in Data
messages. `OFFSET` is the position in the object of the first byte the
message carries. A payload that runs past the object's length is malformed.

A sender sends the whole object in order from offset 0, one packet after
another, without waiting for an answer. Every packet but an object's last
carries as many of its bytes as the [MTU](../uep-0012.md#framing) allows. A
receiver keeps the pieces it holds when the sender sends the object again, and
the object is complete once it holds every byte.

Nothing acknowledges Data. The first packet of B's object tells A that B holds
all of A's, and Reveal tells B that A holds all of B's.
[Transfer Timing](#transfer-timing) states when a sender sends its object
again.

### Reveal (4) {#reveal}

`NONCE` is `N_A`. A sends Reveal on receiving Accept or, for a method with a
transfer, only once it holds the whole of B's object. It never reveals `N_A`
sooner.

B checks that the commitment it holds equals
`SHA-256("UMSH keyed meet commit" ‖ S_A ‖ S_B ‖ N_A)`, and ends the attempt with
End (Failed) if it does not. A shows the code when it has sent Reveal, and B
when it has checked it.

### Attempt Keys {#attempt-keys}

When the method yields a `K`, Reveal and every later packet of the attempt,
MAC acks included, use the **attempt keys**: the
[pairwise keys](draft-uep-rquattle-pair-secrets.md#pairwise-keys) of `S_A` and
`S_B` with `K` in place of the pair secret. Frame counters continue across the
change of keys. With Contact only, the keys do not change.

Once A has sent Reveal, and once B has accepted it, a device drops whatever
arrives under the earlier keys, malformed or not. The one exception is B's
Data, which tells A that its Reveal was lost.

An End can cross the change of keys. A device decides which keys to use by
what it holds:

- B sends an End under the attempt keys once it has sent any of `ct`, and
  accepts one only under them once it has accepted Reveal.
- A sends and accepts an End only under the attempt keys once it holds `K`.

### Code {#code}

```text
DIGEST = SHA-256("UMSH keyed meet code" ‖ S_A ‖ S_B ‖ SHA-256(REQUEST) ‖
                 SHA-256(ACCEPT) ‖ N_A [‖ SHA-256(object A) ‖ SHA-256(object B)])
CODE   = BE32(DIGEST[0..4]) mod 1000000
```

`REQUEST` and `ACCEPT` are those payloads from `VERSION` to their end, as the
device sent or received them. The hashes of the objects are present when the
method has a transfer. The code is shown as in
[UEP-0022](../uep-0022.md#code), and each holder compares it and presses Same
or Different.

### Identity (5) {#identity}

Same sends the device's Identity, whose body is
[Meet's](../uep-0022.md#identity). Different sends End (Different).

## Review {#review}

Once a device has both sent and received an Identity, its holder reviews the
peer and chooses to **keep** or **decline** it. The device shows the holder:

- the peer's identity, and whether the holder already has it as a contact, and
- whether keeping sets up a pair secret, replaces the one the two nodes hold,
  or leaves it as it is.

Declining sends End (Declined).

### Done (6) {#done}

Keeping sends Done, once the device's own Identity has been acknowledged.
`TAG` shows that the sender holds the private key of the address in its
Identity and derived the same secret:

```text
TAG = HKDF-SHA256(ikm = K_mic,
                  salt = "UMSH-MEET-DONE-SALT",
                  info = "UMSH-MEET-DONE-V1" ‖ PK_sender ‖ PK_receiver ‖ DIGEST,
                  L = 16)
```

`PK_sender` and `PK_receiver` are the long-term addresses from the two
Identities. `K_mic` is from the
[pairwise keys](draft-uep-rquattle-pair-secrets.md#pairwise-keys) of those
addresses with the [new pair secret](#new-secret) or, with Contact only, with
the empty secret.

A receiver whose holder has not yet decided acknowledges the Done and holds it
until then. It ends
the attempt with End (Failed) if the `TAG` is wrong.

### Storing {#storing}

A device stores the result once all three hold:

1. It has sent Done.
2. It has received the peer's Done with a correct `TAG`.
3. Its own Done has been acknowledged.

Until then it stores nothing from the attempt, and its secret for the peer
stands. Once a device has both sent its Done and received the peer's, the peer
may already have stored, and its holder can no longer back out. If the attempt
ends any other way, it discards the peer's Identity and every secret of the
attempt.

When the peer's Done is the last of the three to happen, the device finishes
storing before it acknowledges that packet.

A device that has stored keeps the attempt keys for `8 s + 8 × T_frame` more,
and acknowledges a repeated Done in that time. A device that has ended the
attempt any other way accepts nothing more in it and acknowledges nothing more,
whatever still arrives.

If a Done arrives and every acknowledgment of it is lost, or its sender
restarts before one arrives, one device stores and the other does not. The one
that does not tells its holder that the exchange did not finish. Two nodes that
shared a pair secret before then hold different ones and cannot exchange
messages until they meet again or
[forget](draft-uep-rquattle-pair-secrets.md#forgetting) the secret on both.

### The New Secret {#new-secret}

When the method yields a `K`, the new pair secret is the
[derivation](draft-uep-rquattle-pair-secrets.md#derivation) of the Pair Secrets
draft for the two long-term addresses, with:

- `METHOD`: the method's number,
- `P_old`: the empty secret, whatever secret either node holds,
- `INPUT`: `K`, and
- `CONTEXT`: the 32-byte `DIGEST`.

Storing it [switches](draft-uep-rquattle-pair-secrets.md#switching) the node to
it.

Contact only yields no pair secret. It leaves the secret a node holds for the
peer as it is, and repairs none that differ.

### End (7) {#end}

`REASON` is one of [Meet's](../uep-0022.md#end), 0 to 5, or:

| Reason | Name | Meaning |
|---:|---|---|
| 6 | Declined | The holder declined the peer at review |
| 7 | Unsupported | The Request offers no method the sender can accept, or carries an option it must recognize and does not |

An End with a reason the receiver does not recognize acts as any other End.

## Fast Link {#fast-link}

A transfer is 2272 bytes, more than most networks' settings can carry in a
reasonable time. On a **fast link**, both radios change to faster settings for
the transfer and change back when it ends. They change only after B has
accepted, so that a device leaves its network only for an exchange both holders
want, and only for seconds.

| Setting | On the fast link |
|---|---|
| Center frequency, sync word, coding rate | The network's |
| Spreading factor | 7, or the network's if that is lower |
| Bandwidth | The one Accept names |
| Transmit power | [Meet's](../uep-0022.md#transmit-power) |

Everything else is as [UEP-0012](../uep-0012.md) has it, with `T_frame` taken at
these settings.

At spreading factor 7 and coding rate 4/5, a transfer in which nothing is lost
keeps A on the air for about 0.7 s at 500 kHz, 1.5 s at 250 kHz, and 2.9 s at
125 kHz, and B for slightly less.

- A device MUST NOT offer or accept a bandwidth that local rules do not allow
  at the network's center frequency. One that does not know offers the
  network's own.
- A device's [duty-cycle limit](../uep-0012.md#duty-cycle) covers what it sends
  on the fast link. It does not offer or accept a method whose transfer its
  remaining allowance does not cover.
- While on the fast link, a device originates no packet but those of the
  attempt. It holds its other traffic, including the Ends it owes other
  devices, until it is back.
- When a device returns, it restores the settings it changed and no others. A
  device whose radio is run by a separate host MUST restore them even if the
  host restarts during the transfer, as soon as the host has the radio again.

A transfer without a fast link runs at the network's settings. A device SHOULD
NOT accept one there if its own share would take it more than 5 seconds to
send.

### Transfer Timing {#transfer-timing}

`T` is [`T_frame`](../uep-0012.md#t-frame) at the settings of the transfer. A
device waits `W = 2 s + 2·T` for a reply, counted from the end of its last
packet.

**Entering.**

- B changes settings as soon as it has transmitted Accept. If it does not hold
  the whole of A's object `6 s + 20·T` after that, it returns and sends the
  same Accept again, up to three times in all.
- A changes settings on receiving Accept, and sends its object. If no packet
  of B's object arrives within `W`, it sends its object once more. If none has
  arrived `5 s + 18·T` after the Accept, it returns and waits for B's next
  Accept, on which it starts again with the same object.

A is therefore back before B sends another Accept.

**Sending `ct` and Reveal.**

- B sends its object once it holds A's and A has finished sending. If the
  packet that completes A's object is not the object's last, B first waits for
  the last, or until `2·T` pass without a packet from A. If Reveal does not
  arrive within `W`, it sends its object again, up to three times in all.
- A sends Reveal once it holds the whole of B's object. It then stays for
  `W + 1 s + 8·T`. If another packet of B's object arrives in that time, it
  sends Reveal again when B has finished sending, and stays that long again. A
  that has received part of B's object gives up `6 s + 24·T` after the first
  packet of it.

**Leaving.**

- B returns on accepting Reveal. A returns at the end of its stay.
- After leaving, a device sends the other nothing for `4 s + 10·T`, so that
  both are back. This does not delay an Accept that B sends again.
- A device on which the transfer times out for good returns, waits as long,
  and then sends End (Timed out).
- Any other End goes where the peer is listening. A device that ends the
  attempt during the transfer, or that is in no other attempt and answers with
  an End an Accept that names a fast link, sends the End at the fast link's
  settings and then returns. If the peer misses it, the peer's own limits end
  the attempt.
- No device stays on the fast link longer than `20 s + 80·T` at a time.

These durations suit a radio run by a host over a slow link, and they are part
of the protocol: each device relies on the other's.

## Timeouts {#timeouts}

These take the place of [UEP-0022's](../uep-0022.md#timeouts):

| Waiting for | Limit |
|---|---|
| Accept, after sending Request | 60 s |
| The holder's answer to a pending Request | 55 s |
| Reveal, after sending an Accept with no transfer | 10 s |
| B's next Accept, after A left a transfer that brought it nothing | 10 s + 4 × `T_frame` at the network's settings |
| The holder's Same or Different, after the code is shown | 2 min |
| The peer's Identity, after sending one's own | 2 min |
| The holder's choice at review, after both Identities | 2 min |
| The peer's Done, after both Identities | 3 min |

A pending Request lapses with nothing sent. A device whose limit passes on any
other wait sends End (Timed out).

## Meeting a Device That Speaks Only Meet {#meet-only}

A node that implements this UEP SHOULD also be able to exchange contacts by
Meet with a device that does not. It then follows
[UEP-0022](../uep-0022.md), except as this section says.

**Listing.** The node sends keyed Hellos and lists devices from the Hellos of
both kinds. It marks a session key as **keyed** when it hears any Keyed Meet
payload from it, and the mark stays while the key is listed.

**Asking.** When its holder picks a key that is not marked keyed, the node asks
by Meet. It sends Meet's Request first. Once that is acknowledged, it also
broadcasts Meet's Hello, on Meet's schedule, until an attempt begins or its
Request ends. It sends Meet's Hello at no other time. The order matters: a
device whose color is [alike](../uep-0022.md#alike-colors) may answer a Hello
by starting a new session key, but not while it holds a Request.

If the key becomes keyed while the Request is outstanding, the node withdraws
it and sends a keyed Request instead, without asking its holder again.

**Being asked.** The node accepts Meet's Request only as a
[crossed request](../uep-0022.md#crossed-requests): from a key that is not
marked keyed and that its own Meet Request is outstanding to. It answers any
other with Meet's End (Not now), and does not count the key as declined.

**Telling the holder.** Before showing Meet's code, the node tells its holder
that the exchange sets up no pair secret.

**Pair secrets.** An exchange by Meet leaves the secret the node holds for the
peer as it is.

### Meet Marker {#marker}

A node that implements this UEP sets the last 4 bytes of every nonce it sends
in Meet, `N_A` or `N_B`, to `4B 45 59 44`. The other 12 are random. A node that
finds that value at the end of its peer's nonce in Meet ends the attempt with
Meet's End (Failed) and shows no code: both devices could have used a keyed
exchange, and something kept them from finding out.

### Session Keys {#session-key-use}

In a node that implements this UEP, a session key answers for Keyed Meet
payloads as well as Meet, and UEP-0022's rule that a node discards any other
payload addressed to one does not extend to them.

## Registry Considerations {#registry-considerations}

This UEP allocates, in the [Payload Types](../registries/payload-types.md)
registry, the payload type Keyed Meet, carried by broadcast and unicast only.
Until it is allocated, the payload type is the
[experimental value](../uep-0001.md#experimental-values) 60002.

This UEP allocates, in the Pair Secret Methods registry that
[Pair Secrets](draft-uep-rquattle-pair-secrets.md#registry-considerations)
creates:

| Value | Method | Defined in |
|---:|---|---|
| 2 | ML-KEM-768 | [ML-KEM-768](#ml-kem) |

A standards UEP that allocates a method for use in a keyed exchange defines the
object each device sends and the `K` they take from it.

This UEP creates the **Keyed Meet Options** registry. Values 0 to 65535 are
allocated by a standards UEP that states which kinds carry the option. An odd
value is allocated only to an option that a receiver of a Request must
recognize, and values from 65000 up are
[experimental](../uep-0001.md#experimental-values). This UEP allocates the
values of [Options](#options).

## Security Considerations {#security-considerations}

### What the Code Shows {#code-security}

The code is what authenticates the exchange. It covers the Request, the
Accept, both nonces, and both objects, as each device saw them, so changing a
key, a ciphertext, the methods offered, or any option in transit changes one
device's code. Nothing about it rests on X25519 or Ed25519.

An attacker between the two devices fixes everything it sends A before A
reveals `N_A`, and fixes its commitment and its object to B before B draws the
randomness of `ct`. If A revealed its nonce before holding `ct`, the attacker
could try ciphertexts until the codes agreed. Each attempt gives the attacker
one guess in a million, paid for with an attempt that fails.

A mismatch need not look like one. The attacker learns `N_A` before B does, can
tell that its guess failed, and can withhold Reveal so that B shows a timeout
instead of a different code. Holders should be wary of an exchange that keeps
failing.

A holder who presses Same without comparing gives the attacker that holder's
side of the exchange, whatever the other holder does.

### What Is Protected {#key-security}

With ML-KEM-768, every packet from Reveal on is secured with keys that need `K`.
An attacker who can compute X25519 shared secrets still cannot read or change
the Identities, forge a Done, an End, or an acknowledgment, or derive the new
pair secret. Before Reveal, the attacker can forge an End and end the attempt.

With Contact only, and with Meet, the session keys rest on X25519 alone. Such an
attacker can replace an Identity after the holders have compared the code. An
exchange of either kind therefore never changes a pair secret.

### Who the Peer Is {#identity-security}

The code shows that the two devices in the holders' hands are the two that are
talking. It does not show whose address an Identity names. `TAG` requires the
X25519 shared secret of the two long-term addresses, so a device cannot pass
off [another node's signed identity](../uep-0022.md#linking) as its own and
leave its receiver with a pair secret that the address's owner does not hold.

An attacker who can compute X25519 shared secrets can also compute `TAG`. When
such a person takes part in an exchange and presents someone else's address,
only the holder can notice, by the name the review shows. This is why the
review says when the peer is an existing contact.

### Starting Fresh {#fresh-security}

The new secret keeps nothing of the one it replaces. The exchange can
therefore repair two nodes whose secrets differ, and neither has to learn what
the other holds. A pair that had a secret from a token loses what the token
contributed: an attacker who guesses the code of a later exchange obtains the
pair's secret without knowing the earlier one.

### An Unfinished Exchange {#unfinished-security}

A device stores only when it knows that the peer has its Done, so a decline, a
lost Done, or a first holder who leaves before the second has kept leaves both
nodes as they were. An
attacker who lets the last Done through and jams every acknowledgment of it can
still leave the two with different secrets. No secret is disclosed, and
meeting again repairs it.

### Being Kept on Meet {#downgrade}

Hellos are unauthenticated. Someone who jams keyed Hellos and forges Meet's can
make two nodes that implement this UEP list each other as speaking only Meet. If
both holders then ask, their Requests cross and Meet begins. The
[marker](#marker) ends that attempt. Meet's code covers both nonces, so an
attacker who removes the marker faces the same one-in-a-million guess as one
who changes anything else.

A device that speaks only Meet cannot be told from an attacker who claims to
be one, and its exchange sets up no pair secret.

### The Fast Link {#link-security}

A device on the fast link does not hear its network and forwards nothing for
it. Accept is authenticated by session keys, which rest on X25519, so an
attacker who can compute their shared secret can forge one to a device that
has just asked, and hold it there for the time
[Transfer Timing](#transfer-timing) allows. A device whose host fails during
the transfer stays away until the host has the radio again.

### What an Observer Sees {#metadata}

A keyed Hello distinguishes a device that implements this UEP from one that
does not, and the transfer is recognizable by its settings and its shape.
Neither names a long-term address. With ML-KEM-768 the Identities stay
unreadable to an observer who later learns to compute X25519 shared secrets.

## References {#references}

- [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final), *Secure Hash
  Standard (SHS)*
- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), *Module-Lattice-Based
  Key-Encapsulation Mechanism Standard*
- [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869), *HMAC-based
  Extract-and-Expand Key Derivation Function (HKDF)*

## Appendix A: Test Vectors {#test-vectors}

Values are hexadecimal, and strings in hash and HKDF inputs are ASCII. `S_A` and
`S_B` are the addresses of Node A and Node B of
[UEP-0007 Appendix A](../uep-0007.md#keys-vectors), as in
[UEP-0022](../uep-0022.md#test-vectors). Payloads begin with the experimental
payload type 60002 (`E2 D4 03`).

### Request and Accept {#request-vectors}

`N_A` is `00 01 … 0F` and `N_B` is `10 11 … 1F`. A offers ML-KEM-768, then
Contact only, and a fast link of up to 500 kHz. B accepts ML-KEM-768 at
500 kHz.

```text
COMMITMENT:   E5 2B D0 7E 52 F5 82 19 26 7B 35 31 B5 04 11 CF
              1E 67 74 A3 C6 F3 72 41 0D 0D 58 95 0F 29 10 13
Request:      E2 D4 03 01 01 E5 2B D0 7E 52 F5 82 19 26 7B 35
              31 B5 04 11 CF 1E 67 74 A3 C6 F3 72 41 0D 0D 58
              95 0F 29 10 13 1D 14 02 0B 79 34 C8 31 25 C7 88
              99 5E 2B A6 BD 76 1E 33 04 6B 3E 40 57 1B E5 3E
              02 33 09 A2 9F 39 8C C9 01 00 11 09
Accept:       E2 D4 03 01 02 10 11 12 13 14 15 16 17 18 19 1A
              1B 1C 1D 1E 1F 02 21 09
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
```

A's first Data begins `E2 D4 03 01 03 00 00 29 8A A1 0D`.

### Code {#code-vectors}

```text
DIGEST:  A6 66 01 C2 36 AA 6A 81 F7 FA 26 D1 3F A8 85 5E
         24 43 CE 95 3F 3D C7 43 29 4D BB EE 4A 3E 85 2B
CODE:    702978
```

Had B accepted with Contact only, its Accept would be:

```text
Accept:  E2 D4 03 01 02 10 11 12 13 14 15 16 17 18 19 1A
         1B 1C 1D 1E 1F 00
DIGEST:  1E C9 65 7A 59 C0 5A AA C5 CF FA 75 5A C9 48 67
         E9 A5 15 A4 44 6D 8A 57 EA 1D 00 01 46 C0 34 36
CODE:    515194
```

### Attempt Keys {#attempt-vectors}

```text
K_mic:  5E F1 FB 9C 34 89 A1 8D 98 22 80 91 ED 24 E4 DD
        38 E9 B7 3E 75 E2 32 5C C8 F9 0B 7C A5 C0 50 1F
K_enc:  87 F8 72 E4 8F C7 D3 A9 90 2B 13 18 0A A1 B1 8A
        F7 3D 1A 67 2F EB 2C 40 2A F2 17 42 66 7F 97 C1
```

A's Reveal under those keys, with A's full address, frame counter 32, and no
acknowledgment requested:

```text
Payload:  E2 D4 03 01 04 00 01 02 03 04 05 06 07 08 09 0A
          0B 0C 0D 0E 0F
Packet:   D4 6C 28 FD ED 54 A5 9F B1 AC 3A 51 23 93 51 36
          29 41 B8 68 E8 5A 60 E3 D7 B2 48 5D 82 88 21 DC
          7A 69 C2 79 E0 00 00 00 20 FF DB A6 78 22 62 EF
          12 DA FE 90 DE B3 C3 D7 6C 9A 2B CC 55 FD C5 CC
          BB 63 FC 2A 59 BE EA C1 4E 6E 49 60 52 5A 64
```

### New Secret {#secret-vectors}

The long-term addresses in the Identities are those of two further nodes:

```text
A private key:  51 52 53 54 55 56 57 58 59 5A 5B 5C 5D 5E 5F 60
                61 62 63 64 65 66 67 68 69 6A 6B 6C 6D 6E 6F 70
A address:      14 C7 0C 7E 0C 4C 77 12 75 6E BB DF D3 33 17 BE
                8F DF 76 35 88 24 E6 36 09 89 12 CE D8 1C 1F B1
B private key:  71 72 73 74 75 76 77 78 79 7A 7B 7C 7D 7E 7F 80
                81 82 83 84 85 86 87 88 89 8A 8B 8C 8D 8E 8F 90
B address:      11 D6 24 E4 92 26 D4 3C 8C 28 E9 37 F3 62 64 0A
                AE C1 E0 02 15 FD 65 34 B4 61 11 80 59 22 0A 5B
ss:             FE 9B 76 87 B7 42 63 0F 79 D2 54 6A D8 FA 48 AF
                DD F5 60 2C 86 C0 0C 5A 7E E3 0F 9A C4 CF 2C 5A
```

The new pair secret and its pairwise keys:

```text
P:      7B A2 DA 48 27 45 08 95 7F 7D D5 4D 32 9E E4 73
        F6 79 59 07 3B 0B AB 00 8F F8 49 6C 1C 85 E4 88
K_mic:  65 BE 95 AC 83 82 EC 19 C4 C1 C9 1F BC 74 3B E1
        5B 14 0E 12 F3 45 2A 54 4B 19 1A C8 AB D0 9F E6
K_enc:  E6 12 36 94 87 BF 25 EB D3 A9 6D B2 1E 5F 7F 0F
        50 D2 C9 E3 8B 09 1F 73 5B CC D7 5D 98 AD FC E1
```

### Done {#done-vectors}

| Sender | `TAG`, ML-KEM-768 | `TAG`, Contact only |
|---|---|---|
| A | `5C 35 68 9F D4 E3 C9 C0 F2 E7 58 77 F5 48 A4 B4` | `63 05 8F 29 70 5C C4 F1 08 E7 DA B8 9A BB 84 95` |
| B | `A9 6B 48 A8 55 63 B6 C3 1F 08 FF 3F 06 86 BC 80` | `19 71 49 07 F8 11 17 84 29 98 9C 3A BC AF 0E C5` |

A's Done, with ML-KEM-768:

```text
E2 D4 03 01 06 5C 35 68 9F D4 E3 C9 C0 F2 E7 58
77 F5 48 A4 B4
```

### Other Payloads {#payload-vectors}

| Message | Payload |
|---|---|
| Hello from model identifier 9 | `E2 D4 03 01 00 00 09` |
| End (Declined) | `E2 D4 03 01 07 06` |
