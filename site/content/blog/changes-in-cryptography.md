+++
title = "Changes in Cryptography"
description = "Elliptic curve cryptography may be weaker than expected. Here is what that means for UMSH, and the approach I'm taking to deal with it."
date = 2026-12-27

[extra]
# The social card for this post. Path is relative to static/, no leading
# slash. 1200x630; without it the post falls back to the site card.
image = "images/blog/changes-in-cryptography.jpg"
+++

![A solar-powered UMSH repeater mounted on the trunk of an oak tree, overlooking a lake and a valley with mountains beyond](/images/blog/changes-in-cryptography.jpg)

As I have mentioned in [earlier writings](/blog/i-made-a-thing/), the primary impetus for me to write UMSH was having a close look at how cryptography was handled in [MeshCore](https://meshcore.io) and [Meshtastic](https://meshtastic.org) and finding them both to be sorely lacking. I'm quite proud to say with some confidence that what I have created is much more secure than either MeshCore or Meshtastic while also being easier to use.

However, unless you've been under a rock the past few weeks, you may have heard that the world of public-key cryptography has been reeling. It would appear that public key cryptosystems based on elliptic curve cryptography (ECC) [may be significantly weaker](https://words.filippo.io/nsa-advisory/) against classical attack than previously expected.

UMSH currently relies heavily on the security of [X25519](https://www.rfc-editor.org/rfc/rfc7748) and, to a lesser degree, [Ed25519](https://www.rfc-editor.org/rfc/rfc8032). Specifically, X25519 is used to derive the shared keys used to encrypt/decrypt messages sent between two peers. It is also used for ensuring perfect forward secrecy in the so-called [PFS sessions](/docs/protocol/security.html#perfect-forward-secrecy-sessions) in UMSH.

Some thought was given at the outset of UMSH's design about the threat of quantum computers to algorithms like X25519, but the quantum-hard algorithms like [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) and [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) are largely unsuitable for use in such a low-bitrate protocol with a max packet size of 255 bytes. So I put that idea on the back burner, since it seemed hard to imagine that a quantum attack against X25519 would be feasible at any point over the next 10 years.

Never did I imagine that the threat against X25519 would be classical!

To be clear, it does not appear to currently be the case that X25519 (or Ed25519) can be compromised with anything less than an extraordinary amount of computational effort. Nonetheless, future improvements are expected to continue to erode the security margin for all ECC-based cryptosystems.

Anything already sent using UMSH could have been recorded, and nothing we change now can fix that. What we can do is protect what gets sent from here on.

So... What are our options?

The [official NSA guidance](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) for implementers is unambiguous: move to ML-KEM and ML-DSA as quickly as possible. If that is not feasible, then it suggests using 3072-bit (or higher) RSA or 384-bit (or higher) elliptic curves.

ML-KEM and ML-DSA are non-starters for a low-bandwidth LoRa network. The problem is size. An Ed25519 signature is 64 bytes, but the smallest ML-DSA signature is 2,420 bytes. With a max packet size of 255 bytes, that's at least 10 packets just for the signature. On UMSH's default radio settings, that takes over six seconds to send, and every repeater along the way has to send it all again. Everyone in range is sharing the same channel, so nobody else can really use it while that is going on. And if any one of those packets gets lost, you can't check the signature until it's sent again.

ML-KEM isn't quite as bad, but it has an additional problem. With X25519, two peers who know each other's 32-byte public keys can calculate the same shared key without sending anything. ML-KEM can't do that: one side has to send a public key (at least 800 bytes) and the other has to send back a ciphertext (at least 768 bytes) before they have a shared key. The public key is also too big to use as an address, or to fit in a single packet.

And that only authenticates one side. With X25519, the shared key proves who both peers are, since you need one of the two private keys to calculate it. With ML-KEM, only the peer whose public key was used has to prove anything, because anyone can encapsulate to a public key. To authenticate both peers you have to do it twice, once in each direction, which brings the total to over 3,000 bytes. You could use ML-DSA signatures instead, but that's even worse. That is a lot to ask before you can send someone a short text message.

That's not to say that ML-KEM is useless here. Doing it once in a while between two nearby devices with a high-speed link is a lot more reasonable than relying on it for everyday traffic, and I'll come back to that below.

[Curve448](https://en.wikipedia.org/wiki/Curve448)-based primitives might seem like the logical next step. It is not officially listed as an approved stopgap by the NSA, but it is in the same general security level. It maintains most of the same components as X25519/Ed25519, but with 57-byte public keys and a 114-byte signature (compared to a 32-byte key and 64-byte signature for Curve25519-based primitives). If you squint, it just might work. It would be a breaking change, but UMSH is still small enough to make such a change feasible.

That being said, switching to Curve448 would largely be kicking the can down the road. It might be secure today, but we have zero assurance that it will remain strong against classical attack in the immediate future, and we already know that it can be attacked with a sufficiently powerful quantum computer.

Another option is to treat public keys as private information. Without the full public keys of both participants, there is nothing to break cryptographically. However, this does make it much more difficult to use UMSH if you must also keep your "public" key private. Also, if anyone gets compromised, their entire peer list is disclosed, so this is unlikely to be a good long-term solution.

With those options pushed aside, what do we do instead?

The approach I'm taking for UMSH has a few different mechanisms outlined below:

## Unicast

For normal unicast, our approach is to leverage the steps that users already take in order to exchange [additional key information that is mixed into](/docs/ueps/drafts/draft-uep-rquattle-pair-secrets.html) the X25519-derived pairwise keys before they are used. This can be done in a few different ways:

1. An extension to the [meet protocol](/docs/ueps/uep-0022.html) which changes the radio settings to allow for ML-KEM to take just a few seconds.
2. Exchanging a text token in a URI that is exchanged using some other secure mechanism, like an NFC tap, QR code, or a secure text message like Signal or iMessage.

This doesn't have to happen just once; it can be renewed over time to change the underlying key used between peers, providing some forward security.

PFS sessions remain available, albeit with weaker security guarantees. PFS sessions on UMSH don't expose the public keys in the clear, so someone would have to compromise one of the endpoints before they rotated keys in order to attack the underlying X25519 mechanism. In practice this seems unlikely. Of course, all of this assumes that the endpoints have already established additional key information out-of-band—otherwise an attacker could just compromise the pairwise key, decrypt the PFS establishment, and then compromise the PFS key from the decrypted public PFS keys.

This approach comes with a few drawbacks:

1. Existing users who upgrade to support this will not be protected against an attack on X25519 until they can exchange key data out-of-band, for example via the meet protocol. This can be communicated to the user by making chats that are secured only with X25519 keys appear as green bubbles, the color UMSH already uses for chats that others can read.
2. Users who restore their identity without their shared secrets, such as from an out-of-date backup, will be unable to communicate with those peers until they exchange key data again. We will need to handle this case carefully.
3. It doesn't solve the problem of using EdDSA signatures to prove identity in group chats and broadcasts. There is no good solution to be had here: ML-DSA is too big. Until we know more about the specifics of the attacks, the plan is to just keep Ed25519 signatures.

But in the grand scheme of things, it takes advantage of things that people are already doing (exchanging identity info out-of-band) and turns it into an additional source of key entropy, protecting against X25519 compromise and providing some quantum hardness in the process.

## Groups

Normal group chats (Group multicast) are not affected because they already use 256-bit symmetric keys. But if a group's key was ever sent over the air protected only by X25519, that group should switch to a new key, shared over something stronger, in case that exchange was recorded.

[Group Unicast](/docs/protocol/packet-types.html#group-unicast-packet) is an interesting case. On the face of it, the group key is already mixed into the keying material, so the group key itself protects the participants from direct attack. However, if that group key is compromised (or if an attacker is already a member of the group), then it is only X25519 that is protecting group unicast. We could address this the exact same way as normal unicast: pairwise secrets synchronized out-of-band could help ensure that unicast traffic remains secure. But in a group setting with many members this might be difficult to establish.

There is a mechanism for implementing non-interactive, quantum-hard key exchange in a group setting: [Blom's Scheme](https://en.wikipedia.org/wiki/Blom%27s_scheme). Assuming you trust the entity that created the keys, it allows you to create private/public key pairs that can be provisioned for each device. The Blom public keys could then be used in the protocol instead of X25519 keys. As long as the number of compromised devices in the group doesn't exceed the threshold level, it remains provably secure against eavesdropping.

Interestingly, we don't even need to pick different X25519 public keys: We could use our existing X25519 keys and the group coordinator would calculate everyone's private Blom keys based on the X25519 key. This allows us to still tie our X25519 identity into the pairwise key calculation, which is convenient.

The group coordinator would be able to calculate the private Blom key for everyone at any point in the future unless they destroyed the underlying matrices after provisioning the members of the group—so trusting the group coordinator is critical. Also, the provisioning of each member of the group must happen over a mechanism that is secured with something stronger than pure X25519 transmitted over the air.

This would only be supported for [managed groups](/docs/protocol/groups.html#managed-groups), which are still being defined. Normal groups would still use the extra keying data that is exchanged in person, as described above. And, of course, all the caveats of Blom's scheme apply: if enough devices are compromised, then the scheme loses all security guarantees (another reason to at least also keep doing X25519).

## Conclusion

We still don't know exactly what the attack is or how much it costs to carry out, so some of this may change as more details come out. But mixing in key material that doesn't depend on elliptic curves helps no matter how that turns out, and it fits into things people are already doing when they add each other as peers. Group chats and broadcasts will have to stick with Ed25519 signatures for now. If you see a problem with any of this, or have a better idea, [let me know](https://github.com/darconeous/umsh/discussions).
