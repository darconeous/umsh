# ULCP: Frame Transport

Frame transport is the data plane: the host transmits and receives raw,
complete UMSH frames through the device. On `STR_PHY_RAW`, frames cross
the link untouched—the stream carries UMSH frames, not re-encoded UMSH
semantics—so the host runs the entire UMSH MAC and the device moves
frames on its behalf. A link that would rather leave the MAC to the
device uses [Node Messaging](ulcp-node-messaging.md) instead, which
shares this chapter's two commands.

One practical consequence is that a host can address the device's own
[device identity](ulcp-device.md#device-identity) with ordinary UMSH
frames over this stream, rather than needing a separate bespoke message
path for such traffic.

There is no outbound queueing. A transmit either happens or fails while
the host is attached to observe the result. Inbound frames may be queued
while no host is attached, which is a
[tethered host service](ulcp-host.md#inbound-queueing) rather than a
property of the stream.

## Capabilities

Code | Name                      | Grants
-----|---------------------------|--------
8    | `CAP_WRITABLE_RAW_STREAM` | `STR_PHY_RAW` accepts host-originated transmission through `CMD_STR_SEND`

Reception needs no capability, and `CMD_STR_SEND` support is required of
every device (see [Minimum Requirements](ulcp-conformance.md)). The
capability is an affirmative advertisement that transmission is
available, not a gate on the command.

## Commands

Id | Mnemonic       | Dir          | Description
---|----------------|--------------|-------------
9  | `CMD_STR_SEND` | Host->Device | Send data to a stream
10 | `CMD_STR_RECV` | Device->Host | Receive data from a stream

### CMD 9: (Host -> Device) `CMD_STR_SEND` {#cmd-str-send}

~~~
  0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|1 0| RES | TID |      CMD      | STREAM_KEY (PUI, 1-3 bytes) ...
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   DATA_LEN (Little endian)    | DATA ...
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   METADATA ...
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
~~~
Figure: Structure of `CMD_STR_SEND`

Command for sending data (such as a packet) to a stream.

The format of the metadata is defined by the stream, and may be absent. Since
the framing layer provides the total frame length, `DATA_LEN` is sufficient to
determine the length of both the data and any trailing metadata.

If a non-zero TID is used, the command completes only once the frame has either
been transmitted on air or definitively failed. Success is reported by emitting
`CMD_PROP_IS` for `PROP_LAST_STATUS` with `STATUS_OK` and a matching TID.

The device only attempts one confirmed transmit at a time. If a `CMD_STR_SEND`
with a non-zero TID arrives while another confirmed transmit is in progress,
the new command fails with `STATUS_BUSY`.

The device will never wait for duty-cycle allowance. If transmission would
exceed the currently configured duty-cycle limit and the `NODUTY` flag is not
set, the command fails immediately with `STATUS_DUTY_LIMIT`.

Commands sent with TID zero are fire-and-forget and do not receive a correlated
completion response.

If an error occurs, the value of the emitted `PROP_LAST_STATUS` will be set
accordingly to the status code for the error.

### CMD 10: (Device -> Host) `CMD_STR_RECV` {#cmd-str-recv}

~~~
  0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|1 0| RES |0 0 0|      CMD      | STREAM_KEY (PUI, 1-3 bytes)...
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   DATA_LEN (Little endian)    | DATA ...
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   METADATA ...
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
~~~
Figure: Structure of `CMD_STR_RECV`

Notification of incoming data received on the given stream. Because this
command is only ever sent asynchronously, the TID is always zero.

The format of the metadata is defined by the stream, and may be absent. Since
the framing layer provides the total frame length, `DATA_LEN` is sufficient to
determine the length of both the data and any trailing metadata.

## Streams

Id  | Mnemonic      | Commands   | Description
----|---------------|------------|-------------
113 | `STR_PHY_RAW` | Send, Recv | Raw radio frame stream

### STREAM 113: `STR_PHY_RAW` {#str-radio-raw}

* Type: Packet-Stream, Input/Output
* Required: **REQUIRED**
* Supported Commands: Send, Recv
* Scope: NLI
* Value Type: Structure

~~~
  0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   PACKET_LEN (Little endian)  | PACKET_DATA ...
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   PACKET_METADATA ...
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
~~~

This stream provides the capability of sending and receiving raw packets to and
from the radio.

The packet metadata is optional, but if present will be after the packet data
and will have the following format:

#### Metadata for Send

The `Send` metadata is the following fields in order:

* `TX_POWER` (`i8`): Transmit power override (`0x7F` indicates to use the radio
  default, `0x7E` indicates to transmit at maximum power). A power the radio
  cannot reach is clamped to its range, as for
  [`PROP_PHY_TX_POWER`](ulcp-radio.md#prop-phy-tx-power).
* `TX_FLAGS` (`u8`): Transmit flags
  * `TX_FLAG_NOCCA` Bit 0: If set, do not use CCA (or the equivalent LoRa
    mechanism)
  * `TX_FLAG_NODUTY` Bit 1: If set, send the packet even if it would push us
    over the duty-cycle limit
  * `TX_FLAG_NOCCA_UNTIL` Bit 2: If set, `TX_FLAG_NOCCA` applies only to a
    transmission that begins before `TX_NOCCA_UNTIL`; a transmission that
    would begin later uses CCA. Without `TX_FLAG_NOCCA` this bit has no
    effect
  * All other bits: *RESERVED*
* `TX_NOCCA_UNTIL` (`u32`, little-endian): Present only when
  `TX_FLAG_NOCCA_UNTIL` is set. A time on the device's
  [reception clock](#buffered-metadata), which a host derives from an
  `RX_END` the same device delivered, and from nothing else.

The device compares `TX_NOCCA_UNTIL` with its reception clock in
wrapping arithmetic: the time has passed when the clock has reached it,
and also when it lies further ahead of the clock than the airtime of a
maximum-size frame at the current settings, since no reception the host
can have heard of ends that far in the future. When `TX_FLAG_NOCCA_UNTIL`
is set and `TX_NOCCA_UNTIL` is absent, the device uses CCA.

During an [ACK quiet period](channel-access.md#ack-quiet-period) started by
a packet that the device received on the radio channel, or that its own node
transmitted, the device does not begin a transmission that uses CCA. It
refuses the packet with `STATUS_CCA_FAILURE`, as it does when CCA finds the
channel busy, whatever the packet contains. A packet whose `TX_NOCCA_UNTIL`
passes while it waits for the radio MAY instead be transmitted, using CCA,
once the quiet period ends. A packet that the host sends starts no quiet
period at the device: the host observes the quiet periods of its own packets.

#### Metadata for Recv

The `Recv` metadata is the following fields in order:

* `RX_RSSI` (`u8`): This is the negative RSSI that this packet was received
  with, at the antenna port whatever the receive gain. So if the RSSI was -91,
  the value of this field would be 91.
  * If `0xFF`, no RSSI is supported.
* `RX_LQI` (`u8`): This is the link-quality indicator, which is a metric of
  link quality between 1 and 255 with 1 being the worst possible quality that
  still decodes and 255 is perfect reception.
  * If `0x00`, LQI is not supported.
* `RX_SNR` (`i16`): Signal-to-noise ratio in centibels, or 1/10 of a decibel.
  * If `0x8000` (`i16::MIN`), SNR is not supported. This sentinel is chosen
    because it is `-3276.8 dB`, a value no real link can report, so it never
    collides with a genuine measurement (unlike `0xFFFF`, which is `-0.1 dB`).

#### Extended Recv Metadata {#buffered-metadata}

The `Recv` metadata may carry three further trailing fields:

* `RX_FLAGS` (`u8`): Delivery flags
  * `RX_FLAG_BUFFERED` Bit 0: The frame was held in the inbound queue and
    is being delivered by `CMD_QUEUE_DRAIN`.
  * `RX_FLAG_ACKED` Bit 1: The device already transmitted a MAC ack for this
    frame on the host's behalf. The host **MUST NOT** send another ack for
    it.
  * `RX_FLAG_SELF_TX` Bit 2: The device transmitted this frame itself and
    is delivering a copy of it. `RX_RSSI` and `RX_SNR` **MUST** carry their
    unsupported sentinels: a transmitter measures nothing.
  * All other bits: *RESERVED*, transmitted as zero
* `RX_AGE` (`u32`, little-endian): Seconds elapsed between reception of the
  frame and its delivery to the host. Zero for live delivery.
* `RX_END` (`u32`, little-endian): When the frame finished
  arriving, in milliseconds on the device's **reception clock**: a
  monotonic clock that is never adjusted, wraps at 2^32, may restart when
  the device resets, and is the one the device reads `TX_NOCCA_UNTIL`
  against. Present only on a live delivery of a frame the
  device received off the air and measured; never with `RX_FLAG_BUFFERED`
  or `RX_FLAG_SELF_TX`.

As with the existing metadata fields, the metadata may be truncated at any
field boundary; absent fields are treated as zero, except `RX_END`, whose
absence means the device gives no reception time. A live delivery with
nothing to flag and no reception time MAY therefore omit these fields
entirely, which keeps the encoding byte-compatible with a device that does
not queue at all.

`RX_END` is meaningful only on the link it arrived on: a host uses it only
to compute a `TX_NOCCA_UNTIL` for the same device, and anything that relays
a frame's metadata elsewhere drops it. Since the reception clock may restart,
a host sends no `TX_NOCCA_UNTIL` computed from an `RX_END` delivered before
the link to the device was last lost or the device last reset; it sends that
frame with CCA.
