# Importing, Discovery, and Sharing

UMSH does not have a central directory. Applications learn node public keys and
group credentials from mesh traffic or from information exchanged outside
the mesh. The interface must make all of these routes understandable without
pretending that discovery establishes human identity.

## Ways information enters the application

| Source | What it can add | Required user treatment |
|---|---|---|
| Signed or identity-bearing mesh traffic | Known node, metadata, route evidence | May appear automatically under Nearby/Recent; do not silently make it a contact |
| First-contact packet | Sender public key and authenticated interaction | Show in the relevant inbox/conversation; let the user save or block |
| Camera scan | Node, group, or CoAP resource URI | Parse locally, preview, then confirm |
| Paste or manual entry | URI or advanced public-key entry | Validate while preserving the original until confirmed |
| System link/open action | UMSH URI supplied by another app | Open the same preview flow; never commit on link activation alone |
| Share/import file | One or more future UMSH records | Preview each record and conflicts before commit |
| Meet in person | Signed identity of a person standing nearby, after both compare a code | Open the unsaved peer page; save only on Save Peer |

## Known nodes and contacts

A **known node** is an address the application can use. It may have been
observed, imported, or contacted. A **contact** is a known node deliberately
saved by the user.

Observed nodes should be grouped by recency and role. Each row may show:

- display name, or **Unnamed node** plus the canonical complete address or
  rendered node hint when no name is known;
- role and useful capabilities, such as Text, Sensor, Repeater, or Room;
- how it was learned: Nearby, Received message, Scanned, or Imported;
- last observed time and coarse link information where available; and
- a warning when metadata is unsigned, stale, conflicting, or incomplete.

Do not rank nodes by RSSI as though it were physical distance. Multi-hop
traffic, antenna differences, and forwarded frames make that inference unsafe.

Saving a contact lets the user assign a local mnemonic alias and notes. Preserve the
node-advertised name separately so later advertisements cannot overwrite the
user's label.

## Peer discovery

**Discover peers** is an explicit, bounded mode in the mobile product. It is
not a promise that the mesh contains a global directory.

During a discovery session, the application:

1. ensures the radio is connected and able to receive;
2. listens for identity-bearing broadcast or multicast traffic and first-contact
   packets;
3. shows newly learned nodes as they arrive, deduplicated by public key;
4. identifies whether each result was heard directly or arrived through a
   forwarded packet when that evidence is available; and
5. lets the user inspect, message, or save a result without automatically
   turning it into a contact.

The user may choose **Announce my identity** during discovery. This sends the
user's signed public node identity with an explicit audience and flood scope.
The confirmation shows the metadata included, especially location, and the
airtime scope. Announcing must never include private key material.

The current protocol provides identity payloads over broadcast, multicast, or
unicast and provides an Identity Request for an already-addressable
destination. It does not define a broadcast discovery request that requires
unknown peers to answer. Therefore the first product can reliably implement
**listen for peers**, **announce myself**, and **refresh this known node**. A
button promising to query all unknown nearby peers requires a new, rate-limited
discovery convention or protocol definition.

Discovery sessions must be time-bounded and should use conservative flood
defaults. They may continue to populate Recent/Observed after the visible sheet
closes only as part of ordinary receive behavior; the UI must not imply that a
background scan is still running.

## Exchanging contacts in person

Two people standing together can exchange contacts over LoRa with nothing
typed or scanned. A phone exchanges with another phone or with a
communicator, which does the same from its own Add peer screen (see
[Communicators: Adding peers](../classes/communicators.md#adding-peers)). The
protocol is UEP-0022, Meet. The screens are in the
[iOS mockups](ios/mockups.md#d8d10-add-peer) and in Android's `ExchangeShots`
and `AddPeerShots` screenshot suites.

Add Peer opens on **Meet in Person**, with **Other ways** below it.

### Meet in Person

**Meet in Person** is a radar. This phone sits in the middle, labeled
**You**, and the devices that also have Add Peer open sit around it.

- **Nothing identifying is sent before both people agree.** A device shows
  only a glyph and its model name—never a name, address, hint, or avatar.
- The glyph is a circle in the device's session color with an outline of the
  kind of device: a phone, a tablet, a computer, or a handheld radio for any
  board. The color comes from a session key made fresh each time the radar
  opens, so it identifies nothing afterward. **You** wears this phone's own
  color, so two people holding the same model can tell which device is whose.
- The model name comes from the device's model identifier: a board's name,
  such as **T-LoRa Pager**, or a platform's, such as **iPhone**. An unknown
  identifier reads **Device**.
- How far out a device sits shows its nearness, which is smoothed signal
  strength rather than distance, and is never put into words. A device keeps
  its angle for as long as it is listed.
- Screen readers read a device as its model and color name, such as
  **T-Deck, blue**, with **Wants to exchange** or **Waiting** as its state.
- Past six devices, or at the largest text sizes, a list of rows takes the
  radar's place, in the order the devices were heard. A row that asks is
  tinted in its color.

A caption under the radar says what to do next:

| State | Caption |
|---|---|
| Nobody nearby | **To add a nearby device, open Add Peer on that device.** |
| Devices listed | **Tap the color on their screen.** |
| This phone asking | **Waiting for {model}.** |
| One device asking | **Tap {model} to exchange.** |
| Several asking | **Tap a bouncing device to exchange.** (**glowing** under reduced motion) |

An asker outranks this phone's own wait. A model the app does not know reads
**the other device** or **the device**.

The session runs only while the radar can be seen: Add Peer open with
nothing over it, the app in the foreground, and the attached radio set up
for this phone. Covering the radar with the scanner, My Code, or Enter
Address, closing Add Peer, leaving the app, or losing the radio closes it,
and this phone drops off other devices' radars. Showing the radar again
opens it under a fresh session key, with a new color. Without a radio the
radar is drawn dashed and empty, with **Connect a radio to meet in person.**
and **Connect Radio**, which leads to the radio; the other ways still work.

### Tapping

Both holders tap the device they want. The person standing there is the
identification.

- Tapping a device asks it to exchange. A turning arc around it shows the
  wait, and Add Peer stays on the radar. Tapping it again withdraws the ask.
- Tapping another device asks that one instead, withdrawing the earlier ask:
  this phone has one ask out at most.
- Any number of devices can ask this phone at once. Each one bounces a few
  times, then pauses about 2 s, until its ask ends; under reduced motion it
  glows in its color instead. Each new asker plays a haptic and is announced
  to the screen reader.
- Tapping an asker accepts it, and the exchange begins. The other askers are
  told this phone is busy, and its own ask, if it went elsewhere, is
  withdrawn. Two devices that ask each other agree without another tap.
- Once this phone has accepted, taps do nothing until the codes show.
- There is no dialog and no **Not now**. An ask nobody answers lapses.
- Asking and being asked leave the session key, and so the color, as it
  is.

### Comparing codes

Comparing codes is the one page pushed onto Add Peer, on both phones at
once. Its title is the other device's glyph and model.

| State | Shows | Actions |
|---|---|---|
| Comparing | The six-digit code as `123 456` in large monospaced digits, and **Same code on the other screen?** | **Different**, **Same** |
| After Same | A checkmark, then **Waiting for {model}** with a spinner | Back |

- The codes match only if nobody is in the middle, and both people must press
  **Same**. This phone sends its identity only when its holder presses Same:
  the same signed public bundle the identity QR code shares, without
  location.
- **Different** on either side ends the exchange for both, and whatever
  arrived is dropped. **Back** leaves the same way at any point before the
  end, and the radar reopens under a fresh session key.

### Endings

An exchange that ends without contacts crossing returns to the radar, and an
ask of this phone's can end before any exchange begins. Either way the reason
shows as a brief notice over the radar for about 3 s.

| Reason | Notice |
|---|---|
| The other holder declined | **{model} declined.** |
| The other device was in another exchange | **{model} was busy.** |
| The other holder backed out or closed Add Peer | **{model} left.** |
| A holder pressed Different | **Codes differ. Nothing saved.** |
| A step took too long, or nobody answered | **Timed out. Nothing saved.** |
| Something did not check out | **Not exchanged. Nothing saved.** |

- After an exchange ends, the radar reopens under a fresh session key once
  the notice goes, so the glyph color changes.
- After an ask ends, nothing reopens: the session goes on under the same key.
- A model the app does not know reads **The other device**. A timeout never
  names a device.
- Each notice is announced to the screen reader. In the list layout, the
  notice takes the caption's place.

### The end: an unsaved peer

Once both people have pressed Same and both identities have arrived, Add Peer
is replaced by the peer page for the new peer, so Back does not lead to the
code. The page is the ordinary one for a known node that is not a contact:
**Message** is at the top and **Save Peer** adds it to Peers. Nothing is
saved until Save Peer.

The identity is checked as any imported bundle is, and the name is linked to
the address only when its signature verifies. There is no mark for having met
in person.

### Other ways

Three tiles sit under **Other ways**. None of them needs a radio.

- **Scan Code** opens the scanner, which accepts only `umsh:` codes. This
  phone's own code shows **That's your own code** and stays on Add Peer. A
  saved node opens its peer page. Any other node opens Enter Address with the
  code's preview, and a group code opens the group preview.
- **My Code** shows this phone's identity code, as Your Identity does. It is
  unavailable while there is no identity.
- **Enter Address** opens a page with a field for a link, address, or key.
  What it holds goes through the [URI import pipeline](#uri-import-pipeline):
  a preview of the node's advertised details, then **Save Peer** or
  **Message**.

## URI import pipeline

All URI entry points use the same staged behavior:

1. **Acquire**—scan, paste, open a link, or type.
2. **Parse locally**—identify the URI kind and reject malformed or unsupported
   values without network access.
3. **Preview**—show the intended result, security meaning, metadata, and any
   conflict with local data.
4. **Confirm**—the user chooses an action appropriate to the URI kind.
5. **Verify when possible**—validate embedded signatures and show the result.
6. **Commit**—add or update local state without silently starting a
   transmission.

Unknown URI parameters should not cause rejection unless the protocol marks
them critical. If the application later re-shares an imported record, it should
preserve parameters it does not understand where practical.

### Node URI

A `umsh:n:` URI contains a public key and may contain an identity bundle. The
preview shows:

- advertised name and role, if present;
- the complete fixed-width Base58 node address, or a canonical node hint with
  `*` when the complete key is not present;
- signature status: **Valid signature**, **No standalone signature**, or
  **Invalid identity data**;
- location precision and identity timestamp, when present; and
- any conflict with an already-known address or name.

Primary actions are **Message** when text is supported, **View node**, or
**Save contact**. Importing a node must not imply that its human identity has
been independently verified.

### Group key URI

A `umsh:gk:` URI contains the group membership secret. The preview must say
that anyone possessing this value can participate and impersonate a multicast
sender within the group's symmetric authentication model.

Show the proposed display name, region, and maximum flood hops as
recommendations rather than authoritative policy. The user may edit the local
display name and accept or override safe routing defaults before choosing
**Join group**.

### Public group URI

A `umsh:gs:` URI derives a key from a canonical ASCII name. The preview must
label it **Public Group**, explain that the name is not a password, and
show the canonical lowercase form when it differs from the input.

Joining the Public group or `EMERGENCY` should apply the protocol's fixed
behavior and clearly identify those groups. The application must reject or hide
messages that violate each group's source, encryption, or signature
requirements.

### CoAP-over-UMSH URI

A `coap-umsh:` URI identifies a resource on a node. It opens a resource preview
or node-service detail, not a chat composer. Before the first request, show the
destination node, method implied by the action, and expected airtime impact when
known. Write or control actions require a separate confirmation.

## Generating and sharing URIs

### Share your identity

The Identity detail screen generates a `umsh:n:` URI from the user's public
key. The user chooses what metadata to include:

- display name;
- role and capabilities;
- location, with an explicit precision choice;
- generation timestamp; and
- standalone signature.

The default shared identity includes the public key, display name, role,
capabilities, current timestamp, and a signature, but no location. The preview
must state **Public information only** and must never include private key
material.

The application can present the result as a QR code, system share item, or
copied URI. The QR view keeps the complete 44-character Base58 address visible
so two people can compare it without decoding the QR code.

### Create a private group

Creating a private group generates a new random 32-byte group key on the
phone. The creator supplies a local display name and optionally a region and
recommended hop count. The resulting `umsh:gk:` URI is a secret invitation.

The share sheet should be preceded by a disclosure: forwarding the invitation
grants full group membership, and removing a participant later requires a new
group key for everyone unless managed groups are defined and implemented.

### Create or join a public group

The user enters an ASCII name. The application previews the canonical form and
explains that anyone knowing the name can join. A public group can then be
shared as `umsh:gs:` without treating the URI as a secret.

## Conflicts and updates

Identity metadata is mutable while public keys are stable. When new metadata
conflicts with a saved record:

- never replace a user-assigned nickname;
- retain the newly observed advertised name as remote metadata;
- prefer a newer valid signed identity bundle over an older signed bundle;
- do not let unsigned metadata silently replace signed metadata; and
- provide a small history or diagnostic explanation when the conflict affects
  trust.

Importing a group URI whose key already exists should offer **Update local
details**, not create a duplicate group. Two groups with the same display
name but different keys must remain distinct and receive a visible conflict
warning.
