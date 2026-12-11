# Node Management

> ![NOTE]
> This section is an early work in progress and this protocol may change significantly.

A node that supports node management can be configured and observed over the
mesh itself, using the same command grammar, property model, and numeric
registries that [ULCP](ulcp.md) defines for the local link. **Node
Management Request** (payload type 8) and **Node Management Response**
(payload type 9) payloads carry ordinary ULCP frames between an
**administrator**—a node listed in the device's
[administrator list](#prop-dev-admins)—and the **device**, in unicast
packets exchanged with the [device identity](ulcp-device.md#device-identity).
Support is optional and advertised through [`CAP_ADMIN`](#capabilities).

Administering a device over the mesh reaches the
[device domain](ulcp-core.md#device-domain) and nothing else. An
administrator is not a [tethered host](ulcp.md#attach-relationships): a
remote exchange is not an attach, touches no session state, and neither sees
nor disturbs the host domain or the assistance the device owes to whatever
host it serves. [Two Kinds of Attach](ulcp.md#attach-relationships) draws
the same boundary on the local link; over the mesh, only the administrative
kind exists.

## Transport Properties {#transport-properties}

The binding relies on exactly what the MAC layer guarantees for secure
unicast: the source of every accepted packet is authenticated, payloads are
confidential, and replay protection accepts a given frame at most once. It
assumes nothing more—not delivery, and not ordering. The payload format
adds what the ULCP grammar needs on such a transport:

- a **token** correlates responses with requests across long and variable
  round trips, in place of the TID of the local bindings;
- **retained responses** make retransmission safe: a repeated request
  that changes something is answered again, not executed again;
- **cursors** carry a response larger than one frame across as many
  exchanges as needed, every fragment cut from that one response.

Several operations per exchange need nothing from the envelope: the
[multi-property commands](ulcp-core.md#cmd-prop-multi-get) already carry
several reads, or several ordered writes, in a single frame.

Because wire-level duplicates are impossible, the binding has no
deduplication window of its own; the only duplicates that can exist are an
administrator's own retransmissions, which the token identifies.

## Payload Format {#payload-format}

Request and Response payloads share one format, consisting of, following
the payload type byte:

```text
+-------+---------+------+----------+
| TOKEN | OPTIONS | 0xFF |  FRAME   |
+-------+---------+------+----------+
  2 B    variable   1 B    variable
```

Direction lives entirely in the payload type. A device drops a Response
payload—it never solicits anything—and an administrator that receives
a Response matching no outstanding exchange of its own discards it, both
with accounting.

Node Management payloads travel only in unicast and group unicast packets:
Requests are addressed to the device identity, and Responses return to the
requesting node on the carriage the Request arrived on (see
[Response Carriage](payload-format.md#response-carriage)), using whatever
routing state the exchange has supplied (see
[Route Learning](beacons.md#route-learning)). A Response carries the
[Ack MIC option](packet-options.md#ack-mic-option-8) naming the Request
it answers, so it confirms the Request's delivery even when the MAC
acknowledgment is lost. A device drops a Node Management payload
arriving by multicast or broadcast, with accounting.

### Token

Two opaque octets chosen by the administrator and echoed verbatim in the
response. The token correlates a response with its request and identifies
retransmissions (see
[Retries and At-Most-Once Processing](#at-most-once)). An administrator
MUST choose a token different from its previous exchange's when beginning
a new exchange, and MUST reuse the token when retransmitting a request
unchanged.

### Options

Options use the CoAP-style delta-length encoding defined in
[Packet Options](packet-options.md#attribute-encoding). As in
[MAC command options](mac-commands.md#identity-request-options),
odd-numbered options are **critical** and even-numbered options are
**elective**. A device that receives a request carrying an unrecognized
critical option answers with `PROP_LAST_STATUS` of `STATUS_UNIMPLEMENTED`
and does not process the request; unrecognized elective options are
ignored. An administrator that receives a response carrying an
unrecognized critical option treats the exchange as failed.

| Number | Critical | Name | Value |
|---:|---|---|---|
| 1 | Yes | CURSOR | 1–8 octets, see [Reading Large Values](#cursors) |
| 2 | No | REMAINING | PUI, see [Reading Large Values](#cursors) |

The `0xFF` end-of-options marker is always present, since the frame
follows.

### Frame

Exactly one ULCP frame, extending to the end of the payload—the payload
bounds it, so it carries no length prefix. The embedded frame uses the
exact [frame format](ulcp-core.md#frame-format) of the local bindings, so
a device dispatches it through the same machinery that serves its local
link. Senders MUST set its TID bits to zero, and receivers ignore them:
correlation is by token. A request whose frame is absent or cannot be
parsed is answered with a `CMD_PROP_IS` of `PROP_LAST_STATUS` reporting
`STATUS_PARSE_ERROR`.

The payload, envelope included, must fit a single UMSH frame; there is no
fragmentation. The unassigned option numbers are this format's growth
space: a future need—carrying a request larger than one frame, say—is
met by assigning a critical option, and existing devices already reject
what they do not recognize.

## Exchanges {#exchanges}

Every interaction is an **exchange**: one request payload from an
administrator, one response payload from the device. The device sends
nothing over this binding except in response to a request—`CMD_PROP_IS`
in its unsolicited role, and `CMD_PROP_INSERTED` and `CMD_PROP_REMOVED` as
spontaneous notifications, do not occur here. State an administrator cares
about is read, not pushed.

The Response echoes the token and carries one frame: exactly
the frame the device would emit in reply on a local binding—a
`CMD_PROP_IS`, `CMD_PROP_INSERTED`, `CMD_PROP_REMOVED`, `CMD_PROP_ARE`,
or [`CMD_I2C_RESULT`](ulcp-i2c.md#cmd-i2c-result) on success, or a
`CMD_PROP_IS` of `PROP_LAST_STATUS` reporting the error.
A request frame carrying a Device→Host command is answered
`STATUS_INVALID_COMMAND`. Long-running operations report
`STATUS_IN_PROGRESS` as on any binding; the administrator observes
completion by reading state in a later exchange.

### Multi-Property Requests {#multi-property}

Several operations travel in one exchange through the multi-property
commands, whose semantics this binding leaves untouched:
[`CMD_PROP_MULTI_GET`](ulcp-core.md#cmd-prop-multi-get) reads several
properties, continuing past per-property failures, and
[`CMD_PROP_MULTI_SET`](ulcp-core.md#cmd-prop-multi-set) applies writes
strictly in order, stopping at the first failure—which is how an
administrator expresses writes whose effects depend on sequence.
`CAP_ADMIN` requires `CAP_CMD_MULTI`, so an administrator may rely on
both.

One rule is the binding's own: the device does not execute a
`CMD_PROP_MULTI_SET` entry whose reply entry would not fit the remaining
space in the response payload, and stops there exactly as an error would
stop it. An administrator that receives fewer reply entries than it sent
examines the last entry it did receive: an error means the sequence
stopped on that failure; a success means it stopped for space, and the
administrator reissues the remainder as a new exchange.

### Resets {#resets}

Commands that initiate a reset—`CMD_RST`, `CMD_RESTORE` in its reset
form, [`CMD_REBOOT`](ulcp-core.md#cmd-reboot), and `CMD_FACTORY_RESET`—
are answered by **no** response payload. Delivery of such a command is
confirmed by requesting a MAC acknowledgment, and its completion by a
later exchange reading [`PROP_RESET_REASON`](ulcp-core.md#prop-reset-reason)
and [`PROP_UPTIME`](ulcp-core.md#prop-uptime): the reset code, and an
uptime shorter than the time since the command was sent.
`PROP_LAST_STATUS` holds the reset code only until the device's first
operation after the reset, which another host may already have sent.

A device that restarts is unreachable for as long as it takes to come
back, and a repeater that restarts takes its stretch of the network with
it. `CMD_REBOOT` is nonetheless within an administrator's reach, because
the node it is most worth sending to is the one nobody can walk to.

### DFU Entry {#dfu}

[`CMD_DFU`](ulcp-core.md#cmd-dfu) uses an ordinary request/response
exchange with TID zero and the request token in the Node Management
Response. A MAC acknowledgment confirms delivery only; it does not confirm
DFU acceptance. The device finishes fallible preparation and persists
replay-counter state before emitting `STATUS_OK`, then enters the
bootloader after that specific response transmits. No additional wire
acknowledgment is requested for the response.

A pending handoff belongs to its retained reply. Retries cannot initiate
another handoff. If transmission fails, is canceled, or exceeds the
completion deadline, the device remains running and replaces the retained
success with a failure, so a later retry cannot falsely confirm entry.
Normal administrator authorization applies; DFU preserves saved settings
and credentials. The administrator stops operating on the target after
confirmed entry, while its companion-radio connection remains intact.

### Retries and At-Most-Once Processing {#at-most-once}

The MAC layer's replay protection means a device never receives the same
request frame twice; what it can receive twice is the same request *sent*
twice—an administrator retransmitting because no response arrived,
though the request may in fact have been executed. Executing a request
that changes something twice would be wrong, so for every request other
than a read the device retains, per administrator, the token and the
complete response of the most recent exchange. A request whose token
matches the retained token is answered by retransmitting the retained
response, without executing anything.

Only a read can be continued, so the response to any other request is
carried in one payload. When the response a request produces does not
fit—a `CMD_PROP_IS` echoing a value nearly a payload long, for
example—the device answers and retains a `CMD_PROP_IS` of
`PROP_LAST_STATUS` reporting `STATUS_OK` in its place. The request has
executed, once, and the administrator reads the value back if it needs
it.

A read (`CMD_PROP_GET` or `CMD_PROP_MULTI_GET`) changes nothing, so its
response is not retained: a retransmitted read is executed again and
answered with current values. The exception is a read whose response
does not fit one payload. Its whole response is retained, and each
fragment is cut from it (see [Reading Large Values](#cursors)).

Each new exchange ends the one before it. When an administrator begins an
exchange under a different token, the device discards that
administrator's retained entry, whether or not the new exchange is
retained in turn; only a continuation carries the read it continues
forward. A device MAY bound what it retains, in entries or in octets,
evicting the least recently active administrator's entry first, but
retains at least the entry for the most recently active administrator.

An administrator requests a MAC acknowledgment for every request, and
recovering a lost request is the MAC's work: its retransmissions and
[Route Retry](packet-options.md#route-retry-option-6). An administrator
MUST NOT retransmit a request whose delivery the MAC has not yet
resolved, since a retransmission is a new packet that repeaters forward
again. A request the MAC fails to deliver ends the exchange. A request
that is acknowledged but not answered is retransmitted, identical and
under the identical token, once its response is overdue for the path's
round-trip behavior. This is safe whether or not the device executed the
request: a retained response is repeated, and a read is answered afresh.
An administrator MUST NOT have more than one exchange outstanding with a
given device.

Retained entries do not survive a reset. A reset command retransmitted
after it has already acted is therefore executed again—with the same
result.

## Reading Large Values {#cursors}

A read whose response does not fit one payload is completed across
several exchanges. This applies to both read requests: a `CMD_PROP_GET`
whose value does not fit, and a `CMD_PROP_MULTI_GET` whose entry list
does not fit. The response frame is well-formed, but its trailing
content (the value of the `CMD_PROP_IS`, or the entry list of the
`CMD_PROP_ARE`) is a leading fragment, accompanied by a **CURSOR**
option: an opaque continuation handle, one to eight octets, chosen
entirely by the device. The administrator continues with a new
exchange, under a fresh token, whose request carries the returned cursor
verbatim alongside a repeat of the request being continued. Each
response carries the cursor to present in the *next* request; a
response without one ends the read, its fragment being the last.
Fragment sizes are the device's choice, made to fill each frame; there
is no fixed block size and no position numbering.

The request is executed once, by the exchange that begins the read. The
device retains that complete response and answers each continuation with
the next fragment cut from it, executing nothing. The reassembled value
or entry list is therefore exactly what one execution produced, however
the device's state changes between exchanges.

A request carrying a CURSOR option MUST be the read being continued—the
same `CMD_PROP_GET` or `CMD_PROP_MULTI_GET` that began it. A cursor on
any other request is answered `STATUS_INVALID_ARGUMENT`.

The contract:

- A cursor is meaningful only to the device that issued it, and only for
  the request it was issued for. The administrator returns it
  byte-for-byte and MUST NOT construct or modify one.
- Fragment boundaries are the device's choice and carry no meaning. The
  administrator reassembles the read by concatenating the fragments in
  order and parses the whole: a property value under the property's own
  rules, an entry list under `CMD_PROP_ARE`'s.
- Presenting the same cursor again yields a fragment cut from the same
  response at the same position; a retransmitted continuation is in any
  case answered from the retained response (see
  [Retries and At-Most-Once Processing](#at-most-once)).
- Cursors are untrusted input. The device validates every cursor it
  receives and answers one it cannot honor (it does not parse, it was
  issued for a different request, or the response it continues is no
  longer retained) with `STATUS_CURSOR_INVALID` (see
  [Status Codes](ulcp-core.md#status-codes)); the administrator restarts
  from a cursor-less request.
- A cursor is honored only while the response it continues is retained.
  Any other exchange from the same administrator ends the read, a fresh
  start of the same read included, and eviction or a reset discards it.
- A response MAY carry a **REMAINING** option: the approximate number of
  octets not yet returned, as a packed unsigned integer. It is advisory,
  for progress reporting.
- Between exchanges, the position lives entirely in the cursor the
  administrator holds; the device keeps nothing for the read beyond the
  retained response.

## Authorization {#authorization}

A device executes a Node Management request only when the packet arrived
by unicast or group unicast, its source is authenticated by the MAC layer,
and the source's public key is listed in
[`PROP_DEV_ADMINS`](#prop-dev-admins), with one exception below for the
host. Everything else it drops, with accounting and without a response:
an unlisted sender learns nothing about whether the device is manageable.

Administrators read everything: `CMD_PROP_GET` is never refused for lack
of standing, and a property the device does not serve fails exactly as it
would on the local link. `PROP_CAPS` in particular is readable, so
capability discovery works exactly as on the local link.

Writes are narrower. A device answers `STATUS_NOT_PERMITTED`—the
operation exists, and the binding is what refused it—to:

- `CMD_PROP_SET`, `CMD_PROP_INSERT`, and `CMD_PROP_REMOVE` naming
  **session state** or the **host domain**
  (see [State Classes](ulcp-core.md#state-classes)): that state belongs
  to the tethered host, and an administrator is not one. The exception is
  [`PROP_MAC_BACKHAUL`](ulcp-host.md#prop-mac-backhaul): which side of the
  radio multiplexer the tethered host sits on is worth flipping from
  across the mesh, so an administrator may write it, though the host's
  next attach still resets it;
- `CMD_STR_SEND` and `CMD_QUEUE_DRAIN`: the raw PHY stream and the
  receive queue are likewise the tethered host's, and
  [node messaging](ulcp-node-messaging.md) belongs to the local links;
- `CMD_SESSION_START`: an administrator has no session;
- writes to
  [`PROP_DEV_PRIVATE_KEY`](ulcp-device.md#prop-dev-private-key): a device
  identity cannot be installed over the mesh.

[Limits](ulcp-device.md#limits) never apply to an administrator, who may
write `PROP_LIMITS` and `PROP_LIMITS_PIN` at any level.

A request authenticated as the identity in
[`PROP_HOST_KEY`](ulcp-host.md#prop-host-key) is executed whether or not
that identity is listed, for one operation: setting `PROP_HOST_KEY` to
empty, which releases the device (see [Host
Replacement](ulcp-host.md#host-replacement)). This lets a host free a
radio it left holding its identity once the local link to it is gone.
It grants nothing else: the device answers every other operation in the
request with `STATUS_NOT_PERMITTED` unless that identity is also listed
in `PROP_DEV_ADMINS`.

For everything else this binding meets the transport requirement of
[Provisioning Security](ulcp-core.md#provisioning-security): every
executed request already arrives authenticated and encrypted from a listed
administrator, so device-domain key material—group keys, peer entries
—may be provisioned remotely. The read-back rules are unchanged:
key-bearing properties report their digest forms, never secrets.

### PROP 4865: `PROP_DEV_ADMINS` {#prop-dev-admins}

* Type: Multiple-Value
* Has Item Length Prefix: No
* Asynchronous Updates: No
* Required: `CAP_ADMIN`
* Item Type: 32 octets
* Post-Reset Value: Empty

Each item is the Ed25519 public key of a node authorized as an
administrator of this device. Items are public keys: they carry no secret
material and are reported verbatim.

An empty list admits no administrator, leaving only the tethered host's
release, and is the post-reset default. The property is device-domain
state: it participates in the
[saved snapshot](ulcp-saved-state.md#saved-state) like any other
device-domain property, which is how a commissioned repeater stays
manageable across a power cycle. It is writable over the local bindings
and over this one—a listed administrator may add or remove
administrators, itself included.

## Capabilities {#capabilities}

Code | Name        | Requires                            | Grants
-----|-------------|-------------------------------------|--------
43   | `CAP_ADMIN` | `CAP_DEV_IDENTITY`, `CAP_CMD_MULTI` | Node management: processing of Node Management Request payloads addressed to the device identity, and `PROP_DEV_ADMINS`

A device that does not advertise `CAP_ADMIN` drops Node Management
payloads, with accounting.
