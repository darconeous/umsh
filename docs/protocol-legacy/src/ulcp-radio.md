# ULCP: Radio Control

Radio control is the subsystem the host uses to configure and observe the
physical transceiver: frequency, modulation, transmit power, and the
transmit duty-cycle budget. Every ULCP device implements it.

The interface is deliberately not LoRa-specific in shape where that can be
avoided. The properties that any radio has—enable, frequency, transmit
power, RSSI, MTU—are unconditional; the LoRa modulation parameters are
gated behind `CAP_PHY_LORA`, and duty-cycle accounting behind
`CAP_PHY_DUTY_LIMIT`. Traffic counters are exposed by `CAP_STATS`.

The RF configuration is [device-domain](ulcp-core.md#device-domain) state:
it belongs to the radio rather than to whichever host is attached, it is
part of a [saved snapshot](ulcp-saved-state.md#saved-state), and it
survives a change of host.

## Capabilities

Code | Name                 | Grants
-----|----------------------|--------
16   | `CAP_PHY_DUTY_LIMIT` | Duty-cycle accounting and enforcement: `PROP_PHY_DUTY_NOW`, `PROP_PHY_DUTY_LIMIT`, and `STATUS_DUTY_LIMIT`
52   | `CAP_STATS`          | Radio and forwarding traffic counters: `PROP_STAT_*`
515  | `CAP_PHY_LORA`       | The LoRa modulation parameters: `PROP_PHY_LORA_BW`, `PROP_PHY_LORA_SF`, `PROP_PHY_LORA_CR`, `PROP_PHY_LORA_SW`

## Properties

Id   | Mnemonic              | Commands | Description
-----|-----------------------|----------|-------------
32   | `PROP_PHY_ENABLED`    | Get, Set | PHY enabled
35   | `PROP_PHY_FREQ`       | Get, Set | Frequency in kHz
37   | `PROP_PHY_TX_POWER`   | Get, Set | TX power in dBm
38   | `PROP_PHY_RSSI`       | Get      | Current RSSI
39   | `PROP_PHY_LORA_BW`    | Get, Set | LoRa bandwidth
40   | `PROP_PHY_LORA_SF`    | Get, Set | LoRa spreading factor
41   | `PROP_PHY_LORA_CR`    | Get, Set | LoRa coding rate
42   | `PROP_PHY_MTU`        | Get      | Max size of a frame
43   | `PROP_PHY_LORA_SW`    | Get, Set | LoRa sync word (16-bit style)
44   | `PROP_PHY_T_FRAME`    | Get      | Maximum frame airtime in milliseconds
45   | `PROP_PHY_DUTY_CYCLED_RX` | Get, Set | Sleep between listening windows
46   | `PROP_PHY_RX_GAIN`    | Get, Set | Receive gain in dB
4820 | `PROP_PHY_DUTY_NOW`   | Get      | Current duty usage
4821 | `PROP_PHY_RX_DUTY`    | Get      | Share of the past five minutes others occupied the channel
4822 | `PROP_PHY_DUTY_LIMIT` | Get, Set | Duty-cycle limit
4823 | `PROP_PHY_RX_GAINS`   | Get      | Receive-gain settings the device has
4832 | `PROP_STAT_TX_PACKETS` | Get, Set | Packets transmitted over the air
4833 | `PROP_STAT_TX_CHANNEL_BUSY` | Get, Set | Transmissions deferred because the channel was busy
4834 | `PROP_STAT_RX_PACKETS` | Get, Set | Received packets with a UMSH first-octet pattern
4835 | `PROP_STAT_RX_BAD_CRC` | Get, Set | Receptions rejected because of a bad CRC
4836 | `PROP_STAT_RX_NON_UMSH` | Get, Set | Received packets without a UMSH first-octet pattern
4837 | `PROP_STAT_RX_ACCEPTED` | Get, Set | Received packets accepted by this device's node
4838 | `PROP_STAT_FORWARDED` | Get, Set | Packets this device chose to forward
4839 | `PROP_STAT_FORWARD_DROPPED` | Get, Set | Forwarding candidates rejected by policy
4840 | `PROP_STAT_FORWARD_CANCELLED` | Get, Set | Queued forwards cut short by an overheard acknowledgment
4841 | `PROP_STAT_MESHCORE_SEEN` | Get, Set | MeshCore packets received
4842 | `PROP_STAT_MESHCORE_FORWARDED_ROUTED` | Get, Set | MeshCore packets forwarded along their source route
4843 | `PROP_STAT_MESHCORE_FORWARDED_FLOOD` | Get, Set | MeshCore packets flooded
4844 | `PROP_STAT_MESHCORE_DECLINED` | Get, Set | MeshCore packets neither forwarded nor duplicates
4850 | `PROP_STAT_RX_OWN_HINT` | Get, Set | Received packets whose trace names this device as the last hop
4851 | `PROP_STAT_RADIO_RESETS` | Get, Set | Times the radio chip was reset after it stopped responding
4852 | `PROP_STAT_HOST_RX_DROPPED` | Get, Set | Received packets not delivered live because the host was not reading
4853 | `PROP_STAT_HOST_OUT_DROPPED` | Get, Set | Other frames for the host discarded after it stopped reading
4854 | `PROP_MAC_REPEATERS_HEARD` | Get | Forwarders heard in the past hour

### PROP 32: `PROP_PHY_ENABLED` {#prop-phy-enabled}

* Type: Single-Value, Read/Write
* Asynchronous Updates: No
* Required:
  * `CMD_PROP_GET`: **REQUIRED**
  * `CMD_PROP_SET`: **REQUIRED**
* Scope: NLI
* Value Type: BOOL
* Post-Reset Value: 0 (false)

Set to 1 if the PHY is enabled, set to 0 otherwise. Enabling the PHY bypasses
nothing: a device with a node of its own brings up whatever that node is
configured to do, forwarding included.

### PROP 35: `PROP_PHY_FREQ` {#prop-phy-freq}

* Type: Single-Value, Read-Write
* Asynchronous Updates: No
* Required: **REQUIRED**
* Scope: NLI
* Value Type: UINT32_LE
* Units: kHz
* Post-Reset Value: Unspecified

Value is the radio frequency (in kilohertz) of the current channel.

### PROP 37: `PROP_PHY_TX_POWER` {#prop-phy-tx-power}

* Type: Single-Value, Read-Write
* Asynchronous Updates: No
* Required: **REQUIRED**
* Scope: NLI
* Value Type: INT8
* Units: dBm
* Post-Reset Value: Implementation-Specific

Value is the transmit power, in dBm, at the antenna port.

A device **MUST** clamp a written value to the range its radio can reach
rather than rejecting it, and the emitted `CMD_PROP_IS` carries the
clamped value. Nothing else publishes that range, so this is how a host
discovers it: a host that needs to know what a device will actually
transmit at reads the value it gets back rather than the one it wrote.

### PROP 38: `PROP_PHY_RSSI` {#prop-phy-rssi}

* Type: Single-Value, Read-Only
* Asynchronous Updates: No
* Required: **REQUIRED**
* Value Type: INT8
* Unit: dBm (RF Power)
* Post-Reset Value: Unspecified

Value is the signal level the radio currently reports, in dBm, at the antenna
port.
This value can be used in energy scans and for determining the ambient noise
floor for the operating environment.

Zero dBm represents one milliwatt of power.

Sampling ambient RSSI requires the radio to be actively receiving. If
`PROP_PHY_ENABLED` is false, getting this property fails with
`STATUS_INVALID_STATE`. A get may also fail with `STATUS_FAILURE` if the
radio cannot service the read (for example, mid-reconfiguration).

### PROP 39: `PROP_PHY_LORA_BW` {#prop-phy-lora-bw}

* Type: Single-Value, Read-Write
* Asynchronous Updates: No
* Required: `CAP_PHY_LORA`
* Scope: NLI
* Value Type: UINT32_LE
* Units: Hz
* Post-Reset Value: Implementation-Specific

Value is the configured LoRa bandwidth.

### PROP 40: `PROP_PHY_LORA_SF` {#prop-phy-lora-sf}

* Type: Single-Value, Read-Write
* Asynchronous Updates: No
* Required: `CAP_PHY_LORA`
* Scope: NLI
* Value Type: UINT8
* Post-Reset Value: Implementation-Specific

Value is the configured LoRa spreading factor.

### PROP 41: `PROP_PHY_LORA_CR` {#prop-phy-lora-cr}

* Type: Single-Value, Read-Write
* Asynchronous Updates: No
* Required: `CAP_PHY_LORA`
* Scope: NLI
* Value Type: UINT8
* Post-Reset Value: Implementation-Specific

Value is the configured LoRa coding rate.

### PROP 42: `PROP_PHY_MTU` {#prop-phy-mtu}

* Type: Single-Value, Read-Only
* Asynchronous Updates: No
* Required: **REQUIRED**
* Scope: NLI
* Value Type: UINT16_LE
* Units: octets
* Post-Reset Value: Implementation-Specific

Maximum size of the `DATA` field that may be supplied to `STR_PHY_RAW`.

### PROP 43: `PROP_PHY_LORA_SW` {#prop-phy-lora-sw}

* Type: Single-Value, Read-Write
* Asynchronous Updates: No
* Required: `CAP_PHY_LORA`
* Scope: NLI
* Value Type: UINT16
* Post-Reset Value: Implementation-Specific, but 0x1424 is a good suggestion.

Value is the 16-bit (SX126x-style) LoRa sync-word.

### PROP 44: `PROP_PHY_T_FRAME` {#prop-phy-t-frame}

* Type: Single-Value, Read-Only
* Asynchronous Updates: No
* Required: **REQUIRED** for new implementations; older devices may return `STATUS_PROP_NOT_FOUND`
* Scope: NLI
* Value Type: UINT32_LE
* Units: milliseconds
* Post-Reset Value: Derived from the post-reset PHY configuration

An upper bound on the on-air duration of a frame with `PROP_PHY_MTU` data
octets at the current PHY settings, rounded up to a whole millisecond.
Implementations MAY round conservatively upward. The positive,
nonzero value includes the transmit preamble, PHY header, coding overhead,
and PHY CRC. It excludes channel-access waiting, retry delays, duty-cycle
deferral, queueing, and host transport latency. It remains readable while
the PHY is disabled and is recomputed from the current configuration.

This is the PHY-independent `T_frame` used by [channel-access timing](channel-access.md).
Hosts can use it without interpreting modulation-specific properties. A host
SHOULD refresh it after PHY configuration changes and before choosing a
transmit response deadline; `max(3000 ms, 2 × T_frame)` is a suggested budget.
An explicit failure response, including `STATUS_CCA_FAILURE`, completes the
request immediately rather than waiting for this deadline.

Older LoRa devices can be supported by deriving an estimate from their live
PHY parameters, with an implementation-specific assumption about the preamble
when it is not exposed. Hosts MUST NOT substitute their desired or default
configuration for the device's current configuration.

### PROP 45: `PROP_PHY_DUTY_CYCLED_RX` {#prop-phy-duty-cycled-rx}

* Type: Single-Value, Read-Write
* Asynchronous Updates: No
* Required: Optional; a device without it returns `STATUS_PROP_NOT_FOUND`
* Scope: NLI
* Value Type: BOOL
* Post-Reset Value: `true` if the radio supports it, otherwise `false`

When `true`, the radio saves power by sleeping between short listening
windows. The windows are timed so that at least one of them catches the
32-symbol preamble of a UMSH frame. A frame with a shorter preamble, such as
MeshCore sends at some spreading factors, can be missed. When `false`, the
radio listens continuously.

The value is a setting, not a report of the radio's activity. A device MAY
listen continuously while it is `true`, as it does when the current modulation
leaves no time to sleep.

On a device whose radio does not support it, the value is always `false`, and
setting it to `true` fails with `STATUS_INVALID_ARGUMENT`.

This property is unrelated to `PROP_PHY_DUTY_LIMIT`, which bounds
transmission, and `PROP_PHY_RX_DUTY`, which measures how busy the channel is.

### PROP 46: `PROP_PHY_RX_GAIN` {#prop-phy-rx-gain}

* Type: Single-Value, Read-Write
* Asynchronous Updates: No
* Required: Optional; a device without it returns `STATUS_PROP_NOT_FOUND`
* Scope: NLI
* Value Type: INT8
* Units: dB
* Post-Reset Value: Implementation-Specific

Value is the receive gain in use, relative to the radio chip alone in its
normal receive mode. The gain can come from an amplifier ahead of the chip,
from a boosted mode of the chip's own, or from both.

A device has the settings [`PROP_PHY_RX_GAINS`](#prop-phy-rx-gains) lists. It
**MUST NOT** refuse a written value for not being one of them: it selects the
highest setting that does not exceed the value, or the lowest setting if they
all do. The emitted `CMD_PROP_IS` carries the setting selected.

A write of an empty value returns it to the device's default; a read always
reports the setting in use.

The figures are nominal. They order the settings and identify them; the
difference between two is not the difference in the weakest signal the device
can receive. More gain uses more power, and can make reception worse near
strong transmitters.

The setting applies whenever the radio receives, including when it senses the
channel before transmitting.

### PROP 4820: `PROP_PHY_DUTY_NOW` {#prop-phy-duty-now}

* Type: Single-Value, Read-Only
* Value Type: `u16`
* Units: Percent, `0-65535 -> 0-100%`
* Post-Reset Value: 0%
* Required Capability: `CAP_PHY_DUTY_LIMIT`

The radio transmit duty cycle over the past hour, updated in 4-minute
intervals.

Under the hood, this is represented as 15 16-bit bins, one for each 4-minute
interval. An increment of 1 represents 5ms. For each 5ms of transmission time,
the current bin is incremented by 1. So a 20ms transmission would increment
the current bin by 4, but a 22ms transmission would increment the bin by 5. At
the transition between intervals, the new current bin is reset to zero.

To calculate the current duty cycle, all of the bins are added together,
multiplied by 65535, and then divided by 720000.

### PROP 4821: `PROP_PHY_RX_DUTY` {#prop-phy-rx-duty}

* Type: Single-Value, Read-Only
* Value Type: `u16`
* Units: Percent, `0-65535 -> 0-100%`
* Post-Reset Value: 0%
* Required Capability: `CAP_STATS`, `CAP_REPEATER`

The share of the past five minutes that frames received off the air
occupied the channel, on the same scale as
[`PROP_PHY_DUTY_NOW`](#prop-phy-duty-now). Each received frame is priced
at its airtime under the device's current modulation. The window is
shorter than the transmit hour because it describes the channel as it is
now.

It counts the frames the radio decoded, whatever protocol they carried
and whoever they were for. A frame lost to a collision is not counted, so
the value reads low on a channel busy enough that collisions are what
fills it. It bounds nothing: `PROP_PHY_DUTY_LIMIT` applies to the
device's own transmissions.

### PROP 4822: `PROP_PHY_DUTY_LIMIT` {#prop-phy-duty-limit}

* Type: Single-Value, Read-Write
* Value Type: `u16`
* Units: Percent, `0-65535 -> 0-100%`
* Post-Reset Value: Settings-dependent
* Required Capability: `CAP_PHY_DUTY_LIMIT`

The value for `PROP_PHY_DUTY_NOW` above which sending additional packets will
be prevented. Packets that are prevented from being sent will be dropped with
`STATUS_DUTY_LIMIT`.

Set to 0xFFFF to disable duty-cycle limiting. Note that `PROP_PHY_DUTY_NOW` will continue to be updated even if duty-cycle limiting is disabled.

Values for common duty cycles:

Value | Percentage
------|------------
13107 | 20%
6553  | 10%
655   | 1%
65    | 0.1%

### PROP 4823: `PROP_PHY_RX_GAINS` {#prop-phy-rx-gains}

* Type: Single-Value, Read-Only
* Asynchronous Updates: No
* Required: With [`PROP_PHY_RX_GAIN`](#prop-phy-rx-gain)
* Value Type: Ordered array of INT8
* Units: dB
* Post-Reset Value: Fixed by the device

The gain settings the device has, in strictly ascending order, with no count or
per-setting prefix. The list is never empty. The value of `PROP_PHY_RX_GAIN` is
always one of them, and the radio can receive at every one.

A device **SHOULD** keep a setting's figure the same from one firmware version
to the next, since saved values name settings by it.

## Statistics

A device advertising `CAP_STATS` exposes cumulative `UINT32_LE` traffic
counters. Values count since boot or the most recent reset of that counter and
wrap modulo 2^32. Writing four zero octets resets a counter. A device **MUST**
reject every other value or length with `STATUS_INVALID_ARGUMENT`.

Statistics are live hardware history rather than configuration. They are not
part of a saved snapshot, and `CMD_RST` **MUST NOT** clear them. A host can reset
several counters with `CMD_PROP_MULTI_SET`, but the individual resets do not
occur simultaneously: traffic arriving during the write sweep can fall on
different sides of different counter resets.

`PROP_PHY_DUTY_NOW` is commonly displayed alongside these counters, but it is a
rolling regulatory measurement and is not resettable.

### PROP 4832: `PROP_STAT_TX_PACKETS` {#prop-stat-tx-packets}

Packets whose transmission completed successfully over the physical radio.
Requires `CAP_STATS`.

### PROP 4833: `PROP_STAT_TX_CHANNEL_BUSY` {#prop-stat-tx-channel-busy}

Transmission attempts deferred because channel assessment reported the channel
busy. Such an attempt does not also increment `PROP_STAT_TX_PACKETS`. Requires
`CAP_STATS`.

### PROP 4834: `PROP_STAT_RX_PACKETS` {#prop-stat-rx-packets}

Off-air receptions whose first octet carries the UMSH version and valid reserved
bits. This classification does not require the rest of the packet to parse.
Requires `CAP_STATS`.

### PROP 4835: `PROP_STAT_RX_BAD_CRC` {#prop-stat-rx-bad-crc}

Receptions the physical radio rejected because their payload CRC was invalid.
Requires `CAP_STATS`.

### PROP 4836: `PROP_STAT_RX_NON_UMSH` {#prop-stat-rx-non-umsh}

Off-air receptions whose first octet does not carry the UMSH version and valid
reserved bits. Requires `CAP_STATS`.

### PROP 4837: `PROP_STAT_RX_ACCEPTED` {#prop-stat-rx-accepted}

Receptions on which this device's own node acted. Frames addressed to an
attached host's identity are not included. Requires `CAP_STATS` and
`CAP_REPEATER`.

### PROP 4838: `PROP_STAT_FORWARDED` {#prop-stat-forwarded}

Receptions this device's own node chose to repeat. The counter records the
forwarding decision; successful physical transmissions are counted separately
by `PROP_STAT_TX_PACKETS`. Requires `CAP_STATS` and `CAP_REPEATER`.

### PROP 4839: `PROP_STAT_FORWARD_DROPPED` {#prop-stat-forward-dropped}

Packets that were eligible for forwarding but were rejected by this repeater's
configured minimum RSSI, minimum SNR, or region policy. Exhausted flood budgets
and packet-imposed signal thresholds are normal packet behavior, not
administrator policy, and are not included. Duplicates, self-addressed packets,
and packets received while forwarding is disabled are also excluded. Requires
`CAP_STATS` and `CAP_REPEATER`.

### PROP 4840: `PROP_STAT_FORWARD_CANCELLED` {#prop-stat-forward-cancelled}

Overheard acknowledgments that [cut the channel-access
budget](repeater-operation.md#ack-cancellation) of a queued forward before
transmission. Requires `CAP_STATS` and `CAP_REPEATER`.

### PROP 4841: `PROP_STAT_MESHCORE_SEEN` {#prop-stat-meshcore-seen}

MeshCore packets received while [MeshCore
forwarding](ulcp-device.md#meshcore-forwarding) is running. Every one is also
counted in exactly one of `PROP_STAT_MESHCORE_FORWARDED_ROUTED`,
`PROP_STAT_MESHCORE_FORWARDED_FLOOD`, or `PROP_STAT_MESHCORE_DECLINED`, or is a
duplicate. Copies of this device's own transmissions are not received packets.
Requires `CAP_STATS` and `CAP_MESHCORE_FORWARDER`.

### PROP 4842: `PROP_STAT_MESHCORE_FORWARDED_ROUTED` {#prop-stat-meshcore-forwarded-routed}

MeshCore packets this device chose to forward along their source route. The
counter records the forwarding decision; successful physical transmissions are
counted by `PROP_STAT_TX_PACKETS`. Requires `CAP_STATS` and
`CAP_MESHCORE_FORWARDER`.

### PROP 4843: `PROP_STAT_MESHCORE_FORWARDED_FLOOD` {#prop-stat-meshcore-forwarded-flood}

MeshCore packets this device chose to flood, counted at the decision as above.
Requires `CAP_STATS` and `CAP_MESHCORE_FORWARDER`.

### PROP 4844: `PROP_STAT_MESHCORE_DECLINED` {#prop-stat-meshcore-declined}

MeshCore packets this device neither forwarded nor recognized as duplicates:
declined by MeshCore's own forwarding rules or by the region policy, below
the configured signal thresholds, malformed, or dropped for want of queue
space. Requires `CAP_STATS` and `CAP_MESHCORE_FORWARDER`.

### PROP 4850: `PROP_STAT_RX_OWN_HINT` {#prop-stat-rx-own-hint}

Packets received over the air whose [trace](packet-options.md#trace-option-7)
begins with this device's own repeater hint. A radio cannot receive its own
transmission, so each is a copy of one of this device's repeats retransmitted
without a hop being added, or a packet repeated by another node sharing this
device's repeater hint. Packets received over a point-to-point link or a shared
IP bearer are not counted. None of these names a neighbor, and a device does
not list itself in a [Peer Repeaters
Response](mac-commands.md#peer-repeaters-response-11). Requires `CAP_STATS` and
`CAP_REPEATER`.

### PROP 4851: `PROP_STAT_RADIO_RESETS` {#prop-stat-radio-resets}

Times the device reset its radio chip because the chip stopped doing what it
was told: a transmission that did not complete within its time limit, or any
other radio operation that did not finish. A transmission abandoned this way
increments neither `PROP_STAT_TX_PACKETS` nor `PROP_STAT_TX_CHANNEL_BUSY`.
Requires `CAP_STATS`.

### PROP 4852: `PROP_STAT_HOST_RX_DROPPED` {#prop-stat-host-rx-dropped}

Packets received over the air that the device discarded instead of delivering
live as `CMD_STR_RECV`, because the attached host's transport could not take
the frame at once (see [A Host That Stops
Reading](ulcp-core.md#stalled-host)). Requires `CAP_STATS`.

### PROP 4853: `PROP_STAT_HOST_OUT_DROPPED` {#prop-stat-host-out-dropped}

Frames for the attached host other than live receptions—answers,
publications, frames of a queue drain—that the device discarded after the
host had stopped reading (see [A Host That Stops
Reading](ulcp-core.md#stalled-host)). Requires `CAP_STATS`.

### PROP 4854: `PROP_MAC_REPEATERS_HEARD` {#prop-mac-repeaters-heard}

* Type: Single-Value, Read-Only
* Value Type: UINT8
* Required Capability: `CAP_STATS`, `CAP_REPEATER`

How many distinct forwarders the device's node has heard in the past hour:
the transmitters named by the first hop of a [trace](packet-options.md#trace-option-7)
on any packet received, repeaters and [adaptive
forwarders](repeater-operation.md#adaptive-forwarding) alike. A device remembers a bounded number of them, so the value does
not exceed 16.

It is what is so now, not a tally: nothing clears it, and a write is
refused with `STATUS_INVALID_ARGUMENT`. A repeater hint in a trace is not
authenticated, so the value can be inflated by anyone on the channel.
