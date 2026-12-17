# Channel Access

This chapter describes how UMSH nodes contend for channel access before transmitting. These procedures apply to all transmissions—original packets, forwarded packets, and acknowledgments—unless otherwise specified.

## Frame Duration

**T_frame** is the maximum on-air duration of a LoRa frame at the configured channel settings (spreading factor, bandwidth, coding rate, and maximum payload size). T_frame is not a fixed protocol constant; implementations derive it from the channel configuration. All timing parameters in this chapter are expressed as multiples of T_frame.

ULCP hosts can read [`PROP_PHY_T_FRAME`](ulcp-radio.md#prop-phy-t-frame) from
the device instead of calculating it from modulation-specific parameters.

For reference, typical T_frame values for a maximum-length (255-byte) packet using common MeshCore-style channel settings:

| Region | Settings | T_frame |
|---|---|---|
| USA (915 MHz) | BW 62.5 kHz, SF7, CR 4/5 | ~0.8 s |
| Europe (868 MHz) | BW 62.5 kHz, SF8, CR 4/8 | ~2.2 s |

## Channel Sensing

In general, before transmitting any packet, a node SHOULD perform Channel Activity Detection (CAD),
or whatever the appropriate analogous mechanism is for the given physical layer.
CAD is a LoRa hardware primitive that detects preamble energy on the channel with minimal power draw.

- If CAD indicates the channel is idle, proceed to transmit.
- If CAD indicates the channel is busy, enter the backoff procedure.

## Backoff Procedure

When CAD indicates the channel is busy:

1. Wait a random duration uniformly sampled from [T_frame/40, T_frame/4].
2. Perform CAD again.
3. Repeat up to 15 more times (16 CAD attempts total).
4. If the channel remains busy after all attempts, drop the packet silently.

## Flood Forwarding Contention Window

When a repeater is eligible to flood-forward a packet, it SHOULD NOT just transmit like it would any other packet. Instead, it waits a contention delay proportional to the power of the received signal yet also inversely proportional to the quality of the received signal. Nodes that heard the packet cleanly but faintly transmit first; nodes that heard it very strongly wait longer; and nodes that heard it near the limit of demodulation wait until the others have had their chance. When a well-positioned repeater transmits, others overhear it, recognize the packet via duplicate suppression, and usually defer or abandon their own pending forwarding.

> [!NOTE]
> This guidance is still provisional and should be treated as a starting point until it is validated with real-world measurements.

Although the contention parameters below are configurable in principle, nodes in the same mesh SHOULD use the same values so that forwarding behavior remains predictable. Unless a deployment intentionally overrides them, implementations SHOULD use the defaults in this section.

For the first forwarding decision after reception, compute the contention window as:

```text
SNR_low = SNR_floor + 6 dB
SNR_high = SNR_floor + 18 dB
RSSI_low = -100 dBm
RSSI_high = -70 dBm

W_min = 0
W_max = T_frame/2
W_jitter = T_frame/10

quality = clamp((received_SNR − SNR_low) / (SNR_high − SNR_low), 0, 1)
signal = clamp((received_RSSI − RSSI_low) / (RSSI_high − RSSI_low), 0, 1)

if received_SNR < SNR_low:
    W   = W_max + W_jitter
else:
    W   = W_min + (W_max − W_min) × max((1 − quality), signal)
delay   = D_ack + W + uniform_random(0, W_jitter)
```

Where:

- When flood-forwarding, the effective minimum SNR threshold is the higher of the Minimum SNR packet option (if present) and any locally configured minimum SNR. A repeater MUST NOT flood-forward if the received SNR is below that effective threshold. (Signal-quality thresholds do not apply to source-routed hops.)
- `SNR_floor` is the lowest SNR at which LoRa demodulates at the spreading factor in use: −7.5 dB at SF7, and 2.5 dB lower for each step up, to −20 dB at SF12. The same reading is a comfortable margin at one spreading factor and a failing link at another, so the band is measured from the floor. Bandwidth moves the receiver's sensitivity in dBm, not the SNR it needs.
- `SNR_low`/`SNR_high` and `RSSI_low`/`RSSI_high` define the clamp ranges that normalize the two measurements for the contention heuristic.
- A reception below `SNR_low` waits out the whole window and one jitter range before drawing its own jitter. Any repeater that heard the packet within the band transmits first, and this one forwards only if none did.
- `W_min` is the minimum contention window for strong receptions.
- `W_max` is the maximum intentional forwarding-delay window.
- `W_jitter` bounds the random tie-breaking delay added after the deterministic window, so that nodes whose measurements agree do not transmit in the same instant.
- `received_SNR` and `received_RSSI` are the SNR and RSSI measured during reception of the packet being forwarded.
- `D_ack` is the [ACK protection interval](#ack-protection-interval): a guard delay that applies when the forwarded packet may elicit an immediate ACK from its destination, and zero otherwise.

After computing the delay, the repeater waits. Other packets SHOULD continue to be forwarded while waiting, assuming the channel is clear.

If the repeater overhears the same packet forwarded by another node (identified by MIC in the duplicate cache) before the delay expires, it SHOULD defer rather than transmit. A safe default is to recalculate a new delay using the same `W_min`/`W_max` limits—including `D_ack` when it applies, since the overheard copy may itself elicit an immediate ACK from the destination—and restart the waiting period. The first two overheard copies each defer the pending forward this way; on overhearing a third copy, the repeater SHOULD abandon the pending forward.

Only a copy received over the radio defers. A packet received from an [IP multicast group](ip-multicast.md#channel-access), heard by every bridge in the group at once, contends with a window drawn uniformly from `[W_min, W_max]`.

If the repeater instead overhears a MAC ack whose `ack_mic` matches the pending packet's MIC prefix, it SHOULD [let the pending forward give way to a busy channel](repeater-operation.md#ack-cancellation) rather than defer: the destination probably has the packet, though no repeater can verify the ack.

This deferral behavior is intended only for the first local forwarding decision after reception. Once a repeater has actually transmitted its own copy, any later retransmission behavior is governed by [Repeater Operation](repeater-operation.md#forwarding-confirmation).

Nodes waiting for implicit forwarding confirmation MUST size their confirmation timeout to include this full forwarding-delay window. A safe default is to allow:

- up to `D_ack` of ACK protection delay, when it applies
- up to `W_max + 2 × W_jitter` of intentional forwarding delay
- up to `T_frame` for the forwarded transmission itself
- an additional guard margin of up to `T_frame`

### Adaptive Forwarders

An [adaptive forwarder](repeater-operation.md#adaptive-forwarding) contends in a window of its own, which opens when every repeater's has closed:

```text
delay_adaptive = (W_max + 2 × W_jitter) + delay
```

where `delay` is computed as above, `D_ack` included, from the forwarder's own reception. The offset is the latest moment a repeater that heard the packet may still be waiting, so every repeater in range transmits first, and adaptive forwarders are ranked among themselves as repeaters are.

For an adaptive forwarder only a copy that another node forwarded counts, and only one at least as far along as the copy it received: a copy with no source-route hints left, at least one flood hop spent, and no fewer than the received copy had. That is another forwarder's copy of the same reception, or a carry from further on, and either shows a forwarder in range serving the neighborhood. A copy nobody has forwarded—the originator transmitting again because it heard nobody carry the packet—shows the opposite, and neither defers the pending forward nor counts toward abandoning it.

An adaptive forwarder abandons its pending forward on the first copy that counts. While it is engaged, a forward of a flood that reached it already forwarded is instead deferred and abandoned on the counts a repeater uses, with `delay_adaptive` recalculated each time.

With the suggested defaults an adaptive forward begins no later than `D_ack + 1.4 × T_frame` after the reception, which is `1.65 × T_frame`. A sender's `confirm_timeout` of `2.95 × T_frame` therefore covers it for any frame whose airtime is at most `1.3 × T_frame`, which every frame is.

## ACK Protection Interval

The final destination of an ack-requested packet transmits its acknowledgment as soon as the packet ends, without performing CAD (see [Immediate ACK Transmission](#immediate-ack-transmission)). CAD alone cannot protect that acknowledgment from flood forwarders triggered by the end of the same reception: the contention delay `W + uniform_random(0, W_jitter)` may be arbitrarily small, CAD detects preamble energy and may miss an acknowledgment already past its preamble, and a forwarder may not be able to hear the destination at all.

`D_ack` therefore provides deterministic separation. When the packet being flood-forwarded requests an ACK (UNAR or GUAR) and was received with no remaining source-route hops—the conditions under which its destination transmits an immediate acknowledgment—the forwarder MUST delay by at least `D_ack` before transmitting, in addition to the computed contention delay. The **acknowledgment deadline** is the latest an immediate acknowledgment may begin. Both are measured from the end of the packet acknowledged:

```text
D_ack    = 0.25 × T_frame
deadline = D_ack − 16 × T_sym
```

`T_sym` is the LoRa symbol duration, `2^SF / BW`. Both use `T_frame` with a 32-symbol preamble, whatever preamble the node transmits, and are not rounded. A forwarder MAY hold back longer than `D_ack`. An acknowledgment that begins by the deadline is still in its preamble when `D_ack` ends, so a forwarder that hears the acknowledging node finds the channel busy when its hold-back ends, however long the acknowledgment lasts. An acknowledgment that outlasts `D_ack` is not protected from nodes that do not hear the acknowledging node.

A packet received with source-route hops still pending does not elicit an immediate ACK from its destination, so `D_ack` does not apply when forwarding it.

## ACK Quiet Period

The transmission of an ack-requested packet (UNAR or GUAR) starts an **ACK quiet period** if the packet, as transmitted, has no remaining source-route hops, and has no `FHOPS` or one whose `FHOPS_REM + FHOPS_ACC` is at most 1. A node that transmits the packet, or receives it on the LoRa channel, MUST NOT begin another transmission until `D_ack` after the packet ends, or until it transmits or receives an acknowledgment carrying the packet's `ack_mic`, whichever is first. This applies whatever the node would transmit, whether it originated the packet, forwarded it, or only received it, and whether or not it can authenticate it. The one exception is the acknowledgment itself, which the packet's destination transmits.

A packet sent to a direct neighbor, or along a source route, normally starts a quiet period when it reaches its destination. A packet flooded further starts none.

## Immediate ACK Transmission

When a node is the final destination of an ack-requested packet (UNAR or GUAR) and the packet has no remaining source route hops, the node SHOULD transmit its acknowledgment immediately—without performing CAD—provided the radio is available for transmission. The acknowledgment is a MAC ack, or a packet carrying an [Ack MIC option](packet-options.md#ack-mic-option-8) sent in answer to the packet, such as a [Route Report](mac-commands.md#route-report-15). This is warranted because the channel is known to have been clear at the moment the received packet ended, and flood forwarders, with every node in an [ACK quiet period](#ack-quiet-period), hold their transmissions back by the [ACK protection interval](#ack-protection-interval) so the acknowledgment gets first use of the channel.

An immediate acknowledgment MUST begin before the [acknowledgment deadline](#ack-protection-interval). A node that cannot begin by then performs normal CAD and backoff before transmitting it, as it does when the radio is not immediately available.

An immediate acknowledgment other than a MAC ack MUST be sent with a preamble of at least 32 symbols. A node sends at most one such acknowledgment per `10 × T_frame`, whatever packets it answers. Past that limit it performs CAD, or answers with a MAC ack.
