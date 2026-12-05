# UMSH Wireshark Dissector

A Lua plugin for [Wireshark](https://www.wireshark.org/) that dissects, annotates,
and (when keys are provided) decrypts UMSH mesh network packets.

Requires **Wireshark 4.x** or later (Lua 5.3+).

## Installation

Copy or symlink the `umsh/` directory into your Wireshark personal plugins folder:

| OS | Path |
|---|---|
| macOS | `~/.config/wireshark/plugins/` |
| Linux | `~/.local/lib/wireshark/plugins/` |
| Windows | `%APPDATA%\Wireshark\plugins\` |

For example, on macOS:

```sh
mkdir -p ~/.config/wireshark/plugins
ln -s "$(pwd)/dissectors/umsh" ~/.config/wireshark/plugins/umsh
```

Restart Wireshark (or **Analyze > Reload Lua Plugins**) to load the dissector.

From a checkout, `make install-dissector` does the same thing with the right
path for the platform.

## Live Capture from a Radio

`make install-extcap` installs `umshctl` as a Wireshark
[extcap](https://www.wireshark.org/docs/man-pages/extcap.html) interface, so a
radio appears in Wireshark's interface list and a capture is a double-click.
It also installs `umshctl` and the dissector, since a capture is useless
without both.

The interface's gear icon opens the capture options: which radio to attach to
(**Reload** scans for BLE radios), a serial port to use instead, and live-only
RF overrides. The RF override fields are empty by default and left empty mean
"capture on whatever the radio is already tuned to"—filling one in changes
the live PHY for the duration of the capture, and is never saved to the device.

Frames arrive as [LoRaTap](https://github.com/eriknl/LoRaTap) (`LINKTYPE` 270),
which carries the frequency, bandwidth, spreading factor, sync word, RSSI, and
SNR the radio reported, so the reception metadata survives into the capture.

> On macOS, Wireshark.app declares no Bluetooth usage description, so a BLE
> capture started from the Wireshark GUI may be denied by the OS with no
> prompt. Name a serial port in the capture options to sidestep it, or run
> `tshark -i umsh` from a terminal.

## Capturing UMSH over IP Multicast

[UMSH over IP multicast](../docs/protocol-legacy/src/ip-multicast.md) carries one raw UMSH
frame per UDP datagram, with no additional framing, to an IPv4 multicast group
(by default `239.255.134.121:15056`).

The extcap install adds a **UMSH LAN** interface (`tshark -i umsh-lan`) beside
**UMSH radio**. It joins the IP multicast group itself—which a plain interface
capture does not, so on a switched or Wi-Fi network it may see no multicast at
all—and records each datagram as raw IPv4 (`LINKTYPE` 228) with the sender's real
address and port. Its capture options pick the IP multicast group, empty for
the default, and the network interface to join on. It never sends.

A point-to-point link names a unicast peer instead of a multicast group, and
cannot be joined: capture the network interface it runs over, with
`udp.port == 15056`. The same applies to traffic you would rather see with its
link layer intact.

The desktop examples' `UdpMulticastRadio` uses the same datagram format on the
loopback interface, so the steps below apply to both.

### 1. Start a capture on the right interface

The `desktop_chat` example binds to `0.0.0.0` and joins an IP multicast group
on the loopback interface by default. To capture this traffic:

- Open Wireshark and start a capture on **Loopback** (macOS/Linux: `lo0` / `lo`).
- Alternatively, if your application is configured for a LAN interface, capture
  on that interface instead.

### 2. Apply a capture or display filter (optional)

If you know the UDP port your application uses, filter to just that traffic:

```
udp.port == 15056
```

Replace `15056` with whatever port you passed to `--udp`.

### 3. Let heuristic detection find UMSH packets

The dissector registers a **UDP heuristic** that automatically identifies UMSH
packets by inspecting the first byte (FCF version field = `0b11`, valid packet
type, and minimum length check). No manual configuration is needed for basic
dissection—UMSH packets in any UDP stream will be detected and decoded
automatically.

The dissector also claims UDP port 15056, the default for UMSH traffic, outright.
If your application uses another port and the heuristic isn't triggering (e.g.
another dissector claims the port first), point the dissector at it in the UMSH
preferences:

1. Go to **Edit > Preferences > Protocols > UMSH**
2. Set **UDP Port** to the port your application uses

### 4. Example: two-node desktop_chat session

In two terminals, start a chat pair over UDP multicast:

```sh
# Terminal 1—print public key, then run
cargo run --example desktop_chat --features tokio-support -- --print-public-key
cargo run --example desktop_chat --features tokio-support -- \
    --udp 239.255.134.121:15056 --peer <TERMINAL_2_PUBLIC_KEY>

# Terminal 2
cargo run --example desktop_chat --features tokio-support -- --print-public-key
cargo run --example desktop_chat --features tokio-support -- \
    --udp 239.255.134.121:15056 --peer <TERMINAL_1_PUBLIC_KEY>
```

In Wireshark, capture on loopback with filter `udp.port == 15056`. You should
see UMSH packets appear in real time with decoded FCF, packet type, addresses,
SECINFO, and MIC fields.

## Enabling Decryption

The Public and emergency groups need no configuration. Both derive their keys
from names the spec fixes, so the keys are public knowledge by construction and
the dissector carries them: emergency traffic has its MIC verified and traffic
in the Public group is decrypted out of the box. Adding either group by hand
still works and keeps whatever label you give it.

Everything else needs keys. Without them the dissector shows the raw wire
structure but cannot verify MICs or decrypt payloads. To enable full
decryption, go to **Edit > Preferences > Protocols > UMSH** and fill in the
key preferences, or point the **Key File** preference at a
[key file](#key-file).

### Key preferences

Three preferences hold keys. Each field takes one key, so use a
[key file](#key-file) for more than that:

| Preference | Format | Holds |
|---|---|---|
| **Public keys** | `<key>:<name>` | A 32-byte Ed25519 public key and a display name; annotates source and destination hints |
| **Private keys** | `<key>:<name>` | A 32-byte Ed25519 seed, for unicast and group unicast decryption |
| **Group keys** | `<key>:<name>` or `umsh:gs:<name>:<label>` | A 32-byte symmetric group key, for multicast and group unicast decryption |

The `umsh.channel_keys` preference, shown as **Group keys (legacy)**, is read
the same way as **Group keys** (`umsh.group_keys`). A key set in both takes its
name from **Group keys**.

A unicast or group unicast decrypts with either end's seed and the other
end's public key. The source key is the frame's own full SRC when it carries
one. Any other key comes from **Public keys**, from another seed in **Private
keys**, or from a full SRC seen elsewhere in the capture. Without one, the
frame is marked "Unknown peer key".

Keys learned from the capture are forgotten when dissection restarts, and they
never supply a display name. A frame sent before its source's first full SRC
decrypts only once it is dissected again, as when it is selected in Wireshark,
or under `tshark -2`. An encrypted SRC is learned once a group key reveals it.

The name is optional. A group may be given either of these ways, in
**Group keys** or a key file's `[groups]` section:

```text
5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A:TestGroup
umsh:gs:public:Public
```

#### Key formats

A key may be written any of these ways, in the preferences and key files
alike. Hex and base58 are told apart by length, the same rule
`PublicKey::FromStr` uses in the reference implementation, so an address
copied from `umshctl`, the phone app, or this dissector's own display pastes
straight in.

| Form | Example | Valid for |
|---|---|---|
| 64 hex characters | `ED54A59FB1AC3A51…` | all three |
| 44 base58 characters | `GySVDr1omr3GTodgWFH7qD1ZKav9C5NMPFjdpwb33LvU` | all three |
| `umsh:n:<44-base58>` | `umsh:n:GySVDr1omr3GTodg…` | public keys |
| `umsh:gk:<44-base58>` | `umsh:gk:75hbt6uvDqjPZ9Wg…` | group keys |
| `umsh:gs:<name>` | `umsh:gs:public` | group keys (derives the key from the name) |

URI `?k=v` parameters are ignored, so a scanned QR code works unedited. A URI
of the wrong kind is refused rather than read as the wrong sort of key.

### Extracting keys from desktop_chat

To decrypt traffic from the `desktop_chat` example, add the 32-byte Ed25519
seed (the raw contents of the `.umsh/desktop-chat.identity` file) to
**Private keys**. Convert the identity file to hex with:

```sh
xxd -p -c 32 .umsh/desktop-chat.identity
```

When keys are configured correctly, the dissector will:

- Show a **MIC: Valid** annotation (green) on authenticated packets
- Decrypt encrypted payloads and show the plaintext in the packet tree
- Resolve encrypted source addresses in E=1 multicast and group unicast
- Parse application-layer content (text messages, MAC commands, node identity)

## Key File

For convenience, keys can also be stored in a text file and loaded via the
**Key File** preference. Its keys are added to those in the preferences. The
file uses an INI-like format, with lines written the same way as in the
preferences:

```ini
[nodes]
ED54A59FB1AC3A512393513629...:<display-name>

[privkeys]
1112131415161718191A1B1C1D...:<display-name>

[groups]
5A5A5A5A5A5A5A5A5A5A5A5A...:<display-name>
```

A `[channels]` header is read the same as `[groups]`.

## Protocol Violations

Frames that break a prohibition the spec states as a sender MUST NOT, and that
a single frame is enough to prove, are reported three ways: as a
`umsh.violation` field carrying the text, as error-severity expert info, and as
a `[VIOLATION]` marker on the summary line. What is checked includes reserved
bits that must be zero, payload types carried by a packet type that may not
carry them (a broadcast echo request, say), the requirements the Public and
emergency groups attach to their names, and the flood-management rules for
a broadcast Identity Request.

A group hint is 2 bytes derived from a key and the spec permits collisions, so a
finding that rests on one says "group identified by hint only" until the MIC
verifies under that group's key and settles which group it really is.

To color those frames—red background, white text—install the coloring
rule:

```sh
make install-colorfilters
```

A Lua dissector cannot color a packet-list row on its own, which is why this
is a separate step; the `umsh.violation` field exists for the rule to match on.
The target seeds a personal rule set from Wireshark's stock rules if you have
none, puts the UMSH rule at the top (rules are first-match-wins), and does
nothing if it is already installed. To do it by hand instead, import
`dissectors/umsh/umsh-colorfilters` from **View > Coloring Rules > Import** and
drag it above the transport rules. `umsh.violation` also works as an ordinary
display filter for pulling every offending frame out of a capture.

## Test Vectors

The `test_vectors.pcap` file contains every protocol test-vector packet
(Examples 1–8 and 10–14) wrapped as UDP payloads on port 15056. Open it in Wireshark with the dissector
installed to verify the plugin is working. Every frame in it is valid, and the
bytes are the ones in `docs/protocol-legacy/src/test-vectors.md`. To regenerate it:

```sh
python3 dissectors/make_test_pcap.py dissectors/test_vectors.pcap
```

`violations.pcap` is the counterpart: deliberately non-conformant frames that
exercise the violation reporting and the application-layer summary lines.
Nothing in it is a reference for how to build a packet. Most of its frames are
broadcasts, which carry no MIC and so let the application dissectors run with
no key configured.

```sh
python3 dissectors/make_violation_pcap.py dissectors/violations.pcap
```

## ULCP Capture Files

The `umshctl capture` command can write classic pcap files directly from a serial or BLE ULCP
device. Its portable encoding uses synthetic Ethernet/IPv4/UDP records so one file can contain
both over-the-air LoRa packets and the underlying Spinel-inspired ULCP conversation:

```sh
cargo run -p umsh --bin umsh-capture --features ble-radio -- \
    --ble --pcap=techo.pcap --capture=both
```

Radio frames use UDP port 15056 and are handled by the main UMSH dissector. ULCP frames use
ports 15057 (host) and 15058 (device) and are handled by the included `UMSH ULCP`
dissector. Display filters include `umsh`, `umsh.ulcp`,
`umsh.ulcp.command`, and `umsh.ulcp.property`.
ULCP pcaps may expose sensitive property values and application traffic and should be
treated as diagnostic secrets when stored or shared.

`--pcap-raw --pcap-linktype=N` writes exact LoRa frame bytes under a caller-selected pcap
`LINKTYPE`; it requires `--capture=radio`. This is intended for private/experimental link types
whose Wireshark encapsulation is configured outside this plugin. For a raw capture that needs
no such configuration, prefer the extcap interface above: LoRaTap is a registered link type
this dissector already recognizes, and it carries the reception metadata a bare frame cannot.

## Running Unit Tests

Standalone Lua tests (no Wireshark required, Lua 5.3+):

```sh
lua dissectors/tests/run_tests.lua
```

If `luagcrypt` is installed, the tests also cover HKDF, AES-CMAC, AES-CTR,
key derivation, and full encrypt/decrypt round-trips against the protocol
test vectors. Without `luagcrypt`, crypto tests are skipped locally; CI
builds `luagcrypt` and fails if any assertion reports SKIP, so the crypto
vectors are always exercised there. To run them locally, build
[luagcrypt](https://github.com/Lekensteyn/luagcrypt) the way CI does (see
`.github/workflows/ci.yml`) and point `LUA_CPATH` at it:

```sh
LUA_CPATH="/path/to/luagcrypt/?.so;;" lua5.4 dissectors/tests/run_tests.lua
```

## Supported Packet Types

| Type | Name | Decryption |
|---|---|---|
| 0 | BCST (Broadcast/Beacon) | N/A (no crypto) |
| 1 | UACK (MAC Ack) | Tag verified when the acknowledged packet decrypted |
| 2 | UNIC (Unicast) | Private key required |
| 3 | UNAR (Unicast Ack-Req) | Private key required |
| 4 | MCST (Multicast) | Group key required |
| 6 | GUNI (Group Unicast) | Group key for the addresses; + private key for the payload |
| 7 | GUAR (Group Unicast Ack-Req) | Group key for the addresses; + private key for the payload |

## Supported Payload Types

Once a payload is readable, the protocol column names the application protocol
carried and the summary line gets a one-line précis of it.

| Type | Name | Protocol column |
|---:|---|---|
| 1 | Node Identity | `UMSH-ID` |
| 2 | MAC Command | `UMSH-MC` |
| 3 | Text Message | `UMSH-TC` |
| 5 | Chat-Room Message | `UMSH-CR` |
| 7 | CoAP-over-UMSH | `CoAP` (from the built-in CoAP dissector) |
| 8 | Node Management Request | `UMSH-NM` |
| 9 | Node Management Response | `UMSH-NM` |
| 10 | Meet | `UMSH-MEET` |

Node Management payloads carry one ULCP frame each, which is handed to the same
frame dissector the local-link ULCP capture uses. The payload type is the
direction, so the summary line reads the exchange as a request or a response
and pairs it with the token.

Meet payloads are a contact exchange between two session keys. Each kind is
named on the summary line, an Identity's node identity payload is decoded as
any other, and a Meet frame on the wrong carriage or of the wrong length is
flagged.

## MAC Options

The options in the spec's Defined Options table are decoded. Source Route
and Trace break out their repeater hints per hop. A Trace with signal also
shows the RSSI and SNR each hop heard, and labels a zero entry as a bridged
hop; its hints-only and truncated forms show the hops alone, and a malformed
Trace value is flagged. The Region option shows each listed region code, or
its intent, and a malformed value is flagged; the two callsign options are
ARNCE-decoded.

An unknown option is labeled with the classes its number carries,
forwarding-critical, delivery-critical, or both, and each class raises its
own expert info. An options block whose option numbers run past `0xFFFF` is
flagged as malformed.

An Ack MIC option (8) is a MAC ack piggy-backed onto a reply instead of sent
as its own packet, so it is resolved to the frame it acknowledges the same
way a standalone ack is—by the public four-byte MIC prefix, which needs no
keys. The acknowledged frame is linked in the tree and named on the summary
line.

## Transmitted By

`umsh.transmitted_by` names the node that put the frame on the air, from what
the frame says about its own forwarding:

| Value | Meaning |
|---|---|
| The source address | The sender transmitted it. A name is shown when one is configured, and `sender` when the source is encrypted and no key reveals it |
| A repeater hint | The most recent repeater in the trace |
| `-` | A repeater transmitted it, but the frame does not name which: a flood hop with no trace, a source route that has run out, or a trace cut to a lone `0xFF` |
| `?` | Hints remain on a source route and there is no trace, so the sender and a repeater that took its hint off the route look the same |

Traces and flood hop counts are dynamic fields no MIC covers, so this is what
the frame claims rather than something a key has proven.

A MAC ack's sender is the destination of the packet it answers, so an address
appears only for an ack matched to its request.

## Frame Signatures

A signed frame is marked "signed" on the summary line. With the SCF's `D`
bit set, the 64-byte signature that ends the protected region is shown
separately from the payload, decrypted first when the frame is encrypted. A
broadcast's Frame Signature option (0) breaks out its counter and signature.
The dissector has no Ed25519, so signatures are shown as not verified; the
MIC, which covers the signature, is still checked.

## MAC Ack Verification

A MAC ack is matched to the packet it acknowledges by its public `ACK MIC`.
When a configured key decrypted that packet, the ack's `ACK TAG` is verified
too, and `umsh.ack.verified` says whether it held. A tag that fails leaves
the ack linked as a correlation only, with the expected tag shown.

## Address Presentation

Addresses render in the canonical forms from the addressing chapter: a full
32-byte key as its 44 base58 digits, and a hint in the star-truncated form,
with the bytes it was read from alongside—`GySV (ED:54:A5)` for a node hint,
`Gy* (ED:54)` for a repeater hint. Characters before the star are ones every key
matching that hint would produce; the star marks where the hint stops proving
anything. `umsh.src_addr` and `umsh.dst_addr` carry the canonical text for
filtering, and the address columns use it whenever no keystore name is known.

A MAC ack carries no addresses, but the packet it acknowledges does. Once an
ack is matched to that packet, it takes the packet's endpoints reversed: the
ack's source is the acknowledged packet's destination. Its columns,
`umsh.src_addr`/`umsh.dst_addr`, and keystore names all follow, so filtering
on a node's address also finds the acks it sent. These fields are generated
rather than read from the ack's bytes, and they are left empty for an ack
that matches nothing, or whose tag a configured key proves wrong.
