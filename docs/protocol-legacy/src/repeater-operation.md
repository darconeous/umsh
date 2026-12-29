# Repeater Operation

Forwarding logic is intentionally conservative. A repeater should evaluate packets in the following order.

## Routing Invariants

The routing model is governed by a few simple rules:

- Every currently defined on-mesh packet type is routable.
  - In the current protocol this includes broadcast, MAC ack, unicast, multicast, and group unicast packets.
  - Reserved or opaque packet types are not routable until the protocol defines their forwarding semantics (there is only one at the moment, type 5).
- A repeater forwards other nodes' traffic, never its own and never traffic that has arrived.
  - A repeater MUST NOT forward a packet it transmitted itself. Re-flooding its own transmission wastes airtime, and prepending its record to the trace would fabricate a hop that never happened. A full-key source address that is one of its own keys identifies such a packet. A [node hint](addressing.md#node-hint) does not, because another node's key can share it; a repeater recognizes its own packets sent by hint by entering each into its [duplicate cache](#duplicate-suppression) as it transmits it.
  - A repeater MUST NOT forward a unicast or group unicast that one of its own identities has opened. Such a packet has reached its destination, and so has any later copy of it, whether or not the replay rules accept that copy. A destination hint that matches one of its identities is not enough: the packet may be for another node sharing the hint, and is forwarded like any other unless a key of the repeater's opens it.
- A packet is forwarded as either a source-routed hop or a flood hop, never both.
  - A hop named in the source route is a source-routed hop, including the hop that consumes the final hint.
  - Every other forwarded hop is a flood hop.
  - Rules written for flood forwarding—[flood hop accounting](packet-structure.md#flood-hop-count), signal-quality thresholds, [region policy](#forwarding-procedure), and forwarding contention—apply to flood hops only.
- Repeaters MUST mutate specific dynamic routing metadata while forwarding ([source route](packet-options.md#source-route-option-3), [trace](packet-options.md#trace-option-7), [hop count](packet-structure.md#flood-hop-count), etc)
  - Typical examples are flood hop counts, traces, source routes.
  - A repeater SHALL NOT simply repeat a packet verbatim under any circumstances.
  - The Route Retry option MUST NOT be added to a packet by anyone other than the original sender, and a forwarder MUST NOT change its retry count.
  - These mutations do **not** create a new logical packet.
- A packet's logical delivery identity and its repeater forwarding identity are related but distinct.
  - The final destination decides whether a packet is new by its normal replay and destination-processing rules.
  - Repeaters suppress duplicates using a forwarding identity that remains stable across legal forwarding rewrites.
- Forwarding confirmation uses the same identity as repeater duplicate suppression.
  - This ensures a sender or repeater recognizes "the same packet, forwarded onward" even if the next hop mutates dynamic routing metadata.

## Duplicate Suppression

Each repeater maintains a fixed-size cache of recently seen **cache keys** used to detect duplicate packets.

Parameters:

- cache size = implementation configurable (see [sizing guidance](#cache-sizing) below)
- eviction policy = oldest entry removed when full
- entry lifetime = bounded (see [entry expiry](#entry-expiry) below)

The cache key is derived from the packet as follows:

- **Authenticated packets** (unicast, multicast, group unicast): the cache key is normally the packet's MIC. Because the MIC covers all static fields and is unaffected by repeater modifications to dynamic options or the flood hop count, it remains stable across forwarding hops.
  - If the packet carries the [Route Retry option](packet-options.md#route-retry-option-6), the cache key must distinguish each retry attempt from the same packet with another retry count or without the option. The cache key is `(MIC, retry count)`, with a count of zero for a packet without the option.
  - This gives a packet at most four bounded forwarding identities: the original forwarding attempt and up to three explicit re-attempts.
- **MAC acks and broadcasts**: these packet types do not carry a MIC. The cache key is a locally-computed hash of the packet content, excluding the flood hop count and dynamic options—the same fields that would be excluded from a MIC—together with the retry count of any Route Retry option the packet carries, so that a re-acknowledgment of a Route Retry is not suppressed as a copy of the first acknowledgment. The hash does not need to be cryptographic; CRC-32 is suggested, but any hash with comparable distribution is acceptable. The choice of hash algorithm is a local implementation detail.

Before forwarding a packet, the repeater checks the cache:

- if the cache key is already present, do not forward
- if the cache key is not present, continue processing
- once the repeater decides the packet is eligible, insert the cache key into the cache

To avoid racy reforward behavior, the repeater should insert the cache key into the cache as soon as it accepts the packet for forwarding, not after transmission completes.

A forward the repeater gives up without transmitting—its channel-access budget spent, or the queue unable to hold it—SHOULD release its cache key, so that a retransmission of the packet is forwarded. Left in place, the key would suppress every copy of a packet this repeater never carried. A forward abandoned because [other repeaters were overheard carrying the packet](channel-access.md#flood-forwarding-contention-window) keeps its key: the packet went onward without it.

Shorter cache keys increase the probability of false-positive collisions. Deployments that use 4-byte or 8-byte MICs should account for this when sizing the duplicate cache.

### Entry Expiry

Cache entries MUST also age out. Capacity alone does not bound how long a key is suppressed, and a MIC-less packet's cache key is derived from its content: a node that repeats an identical packet—a beacon, whose body is empty and whose non-dynamic options do not change—produces the same key every time. On a quiet mesh, capacity-only eviction would suppress that node's packets for as long as the repeater runs.

An entry SHOULD be discarded once it is older than a **cache lifetime** measured from when the key was first inserted. One hour is a reasonable default: long enough that every retransmission of a single packet still collapses to one forward, short enough that a node re-announcing itself is heard again well within the time anyone would wait for it.

MAC-ack entries are the exception: their lifetime SHOULD be on the order of tens of seconds—the scale of a sender's retry ladder—not an hour. An identical re-acknowledgment is the one duplicate a correct node emits deliberately (see the [duplicate acknowledgment window](security.md#duplicate-acknowledgment-window)), and it recovers a lost ack only if repeaters carry it; under a lifetime longer than the sender's recovery horizon, the first forward of an ack absorbs every later one and the recovery path dies at the first hop. A short lifetime still collapses the copies of any single exchange, which play out within a few confirmation windows.

A repeat of a key already held MUST NOT extend that entry's lifetime. Refreshing the timestamp on each sighting would let a node repeating itself inside the window hold its own suppression open indefinitely, which is the behavior expiry exists to prevent.

### Cache Sizing

Each cache entry is small (equal to the cache key size—typically 4 to 16 bytes), so generous sizing is inexpensive. The recommended minimum is **32 entries**; the suggested default is **64 entries**. High-traffic deployments or networks with large diameters may benefit from 128 or more entries.

## Forwarding Procedure

1. **Duplicate suppression**
   - If this packet was forwarded recently, do not forward.

2. **Local origin and local destination**
   - If this repeater's own radio already transmitted this packet, do not forward. A repeater that shares its radio with another stack—an attached host, most commonly—receives a copy of what that stack transmits. Forwarding it would put a packet back on the air that this antenna already sent, and the source address belongs to the other stack, so the check below cannot catch it. The repeater MUST insert the cache key as if it had forwarded the packet: a neighbor's repeat arrives shortly after, and it is the same packet, already carried.
   - If the packet's source address identifies one of this repeater's own identities, do not forward.
   - If the packet's destination address identifies one of this repeater's own identities, do not forward.

3. **Locally-handled unicast**
   - If this packet was a unicast or group unicast packet that was fully handled and processed according to [Packet Processing](packet-processing.md), do not forward. This covers the group unicast case, where the destination address is encrypted and step 2 cannot see it.

4. **Unknown forwarding-critical options**
   - If the packet contains any [forwarding-critical](packet-options.md#forwarding-and-delivery-criticality) option the repeater does not understand, or whose value it cannot interpret, do not forward. Delivery-critical options do not affect forwarding.

5. **Policy checks**
   - If the packet does not satisfy local repeater policy, do not forward.

6. **Source-route match**
   - If the packet contains a non-empty source-route option:
     - If this repeater does not match the next source-route hint, do not forward.
     - Otherwise, remove the repeater's own hint from the source-route option.
   - If the repeater mutates a source-route option, it MUST preserve the option on the forwarded packet even when no hints remain.
     - In that case, the forwarded packet carries a source-route option with zero remaining hops.
     - This preserves provenance: downstream nodes can still determine that the packet arrived via explicit source routing rather than by pure flooding.
   - If this repeater matched a source-route hint, it is forwarding a source-routed hop. Skip directly to step 10 (trace processing), **including when the hint just removed was the last one**. Steps 7 through 9 describe flood forwarding and MUST NOT be applied to a source-routed hop.

7. **Region policy** *(flood forwarding only!)*
   - If the repeater has no region configuration at all, skip this section. A repeater with no configured regions applies no regional restriction and forwards a tagged packet whatever its region.
   - If none of the region codes in the packet match those configured on the repeater, do not forward.
   - If the packet has no region code option, the repeater SHOULD insert its configured default region before flood-forwarding. A repeater with no default region configured forwards the packet untagged; the default region is not implied by the configured region list.
     - If one or more region codes are already present, the repeater MUST preserve them unchanged.
     - A repeater MUST NOT add a second region code to a packet that already carries at least one region code.

8. **Flood hop accounting** *(flood forwarding only!)*
   - If the packet has a flood hop count field with `FHOPS_REM > 0`, decrement `FHOPS_REM` and increment `FHOPS_ACC`.
   - Otherwise, do not forward.

9. **Signal-quality thresholds** *(flood forwarding only!)*
   - If either the packet or repeater imposes a minimum RSSI, the effective threshold is the higher of the two. If the received RSSI is below the effective threshold, do not forward.
   - If either the packet or repeater imposes a minimum SNR, the effective threshold is the higher of the two. If the received SNR is below the effective threshold, do not forward.
   - These thresholds ask how well the packet was heard. A packet handed to the repeater over a point-to-point link rather than a radio was not heard at all, and carries no measurement to compare; the thresholds do not apply to it.

10. **Trace processing**
   - If the packet contains a [Trace option](packet-options.md#trace-option-7), add this repeater's own entry, degrading the trace's form as needed to fit the outgoing link ([Trace Option Value](packet-options.md#trace-option-value)). If even a lone `0xFF` does not fit, do not forward the packet on that link, and count the drop.

11. **Retransmit**
   - If this is a flood forward, implement the [flood forwarding contention window](channel-access.md#flood-forwarding-contention-window)
     - The contention window staggers the repeaters that all heard one transmission. A packet that arrived over a point-to-point link was heard by this repeater alone, so there is no contention to resolve and no window to wait out.
   - Forward the modified packet according to normal [channel access rules](channel-access.md).

A packet that arrives carrying an **empty** source-route option matched no hint at this repeater, so it takes the flood path: steps 7 through 9 apply in full. This is how a hybrid route transitions to flooding—the transition is observed by the repeater *after* the one that emptied the route, not performed by it.

A [bridge](internet-bridging.md) rewrites nothing of its own: a repeater at each end of it forwards the packet by this procedure, so a crossing applies these rules twice.

A bridge in an [IP multicast group](ip-multicast.md#nodes-with-a-lora-radio) applies this procedure once to a packet received from the group, as to one heard on its radio.

## Forwarding Confirmation

Repeaters do not generate MAC acks—acks are generated only by the [final destination](packet-types.md#mac-ack-packet). Instead, a node can passively confirm that a transmitted or forwarded packet was received by listening for a subsequent retransmission of the same packet (or it's ack).

This applies to:

- **Source-routed packets**: Each forwarding hop listens for the next hop—the node matching the next source-route hint—to retransmit. The hop that consumes the final hint has no such node. It listens only for a packet that requests an ACK, which the destination's ACK confirms, as does any repeater heard flooding the packet onward; any other packet it transmits once.
- **Flood originators**: The originating node listens for any node to retransmit.
- **Flood repeaters**: Intermediate flood-forwarding nodes MUST NOT retry. Multiple nodes may forward the same flood packet, and a repeater has no designated next hop to listen for; retrying would increase congestion without improving reliability.
- **Routed MAC acks**: An ack that carries a source route or flood budget is a routed send like any other; the destination that produced it listens for the first hop to carry it onward and retries on silence. Retrying the ack first is what spares the sender a full data retransmission when only the ack's first hop failed. Once the destination sends a packet carrying an [Ack MIC option](packet-options.md#ack-mic-option-8) for the same packet, it stops retrying an ack that has already been transmitted: repeaters [let their forwards of that ack give way](#ack-cancellation) on hearing the option, and the packet carrying it is confirmed and retried in its own right. A [Route Report](mac-commands.md#route-report-15) sent in place of a MAC ack is retried by the destination at most once, as such an ack is; repeaters cannot tell it from any other unicast, and confirm and retry it as they do any.

Confirmation, and the retry ladder below, apply whether or not the packet requests an ACK. An ack-requested sender goes on to await the ACK once forwarding is confirmed; a sender that requested no ACK is finished the moment it hears the packet carried onward, and if the retry budget runs out without that, the send simply ends—there is no failure signal to wait for. A point-to-point packet with no flood budget and no source route travels straight to its destination and confirms nothing. If it requests no ACK, it MUST be transmitted exactly once.

If such a packet does request an ACK, the sender MAY transmit it once more, byte for byte, while it awaits the ACK. One lost frame on a single hop is weak evidence against the route. The retransmission MUST NOT begin sooner than `confirm_timeout` (below) after the packet's transmission ended, because a destination does not acknowledge the same packet again before then, and SHOULD be delayed further by a random time between 0 and `2 × T_frame`. It is not a [Route Retry](#route-failure-recovery), and the packet's own ACK timeout covers it.

After transmitting, the node listens for the same packet—identified by its [cache key](#duplicate-suppression)—to be retransmitted. This confirmation timeout MUST be large enough to cover the worst-case forwarding delay allowed by [Channel Access](channel-access.md#flood-forwarding-contention-window), plus the airtime of the forwarded frame itself, plus a guard margin. A safe default is:

```text
confirm_timeout = 2 × T_frame + W_max + 2 × W_jitter + D_ack
```

where `W_max + 2 × W_jitter` bounds the intentional forwarding delay permitted for the path, including the wait of a repeater that heard the packet below the contention band, and `D_ack` is the [ACK protection interval](channel-access.md#ack-protection-interval) when it applies. An [adaptive forwarder](#adaptive-forwarding) waits up to twice that bound; the guard margin in the timeout [covers the difference](channel-access.md#adaptive-forwarders). With the suggested defaults `W_max = T_frame/2`, `W_jitter = T_frame/10`, and `D_ack = 0.25 × T_frame`, this yields `confirm_timeout = 2.95 × T_frame`.

If the packet is heard before `confirm_timeout` expires, forwarding is confirmed. A copy received from an [IP multicast group](ip-multicast.md#channel-access) confirms as one heard on the air does.

If `confirm_timeout` expires without a retransmission, the node SHOULD schedule a retry after a jittered delay:

```text
retry_delay = uniform_random(0, T_frame)
```

The delay does not grow with the retry number. Its only job is to decorrelate retries between nodes, and one frame time is enough for that; every additional window would be time the payload spends undelivered. After this delay expires, the retry is transmitted using normal CAD and backoff as described in [Channel Access](channel-access.md#backoff-procedure).

A node MUST NOT retry more than 3 times.

### Overheard Acknowledgments {#ack-cancellation}

A MAC ack echoes the acknowledged packet's `ack_mic`—the first four bytes of its on-wire MIC—which any forwarder can read without keys, and which survives the mutations repeaters perform. A repeater that overhears a MAC ack (or an [Ack MIC option](packet-options.md#ack-mic-option-8)) whose `ack_mic` matches the MIC prefix of a queued, not-yet-transmitted forward of an ack-eliciting packet (UNAR or GUAR) has good reason to think the destination has the packet. The [ACK protection interval](channel-access.md#ack-protection-interval) has the destination's immediate acknowledgment under way when the hold-back of pending forwards ends, so that repeaters that hear it can make this observation before their forwards air.

It is a hint, not proof. A repeater holds no key to verify the `ack_tag` half of the trailer, and anyone who heard the packet can send its `ack_mic`. A repeater therefore does not remove the forward. It SHOULD instead cut the forward's [channel-access budget](channel-access.md#backoff-procedure) to a single CAD attempt, leaving its place in the queue and its delay as they were. On a clear channel the forward airs as it would have; on a busy one it gives way at once instead of contending for airtime the destination probably does not need. A forward given up this way never aired, so it no longer suppresses its packet, and a later copy is forwarded. A [forged ack](security.md#ack-tag-construction) thus costs the sender at most one retry, and only on a busy channel.

An overheard Ack MIC option also SHOULD cut the budget of a queued, not-yet-transmitted forward of a MAC ack carrying the same `ack_mic`. The packet carrying the option delivers that acknowledgment to the same node, so the standalone ack probably has nothing left to deliver. An overheard MAC ack never cuts another ack's forward: an ack's trailer opens with the four bytes it echoes, so a second copy would cut the first.

This acts on the queue, not on the future. It cuts whatever matching forward is queued at that moment—a [Route Retry](packet-options.md#route-retry-option-6) copy included—and records nothing. A Route Retry copy received *after* is a separate forwarding identity under [duplicate suppression](#duplicate-suppression) and is queued with the full budget: the origin resorts to it precisely because the ack never reached it, and carrying the copy prompts the destination to acknowledge again. Another overheard ack cuts that copy in turn.

### Route Failure Recovery

When a node sends an ack-requested unicast or group unicast packet against a cached route and that attempt fails, it needs a way to re-attempt delivery without causing duplicate application delivery at the final destination.

Two kinds of cached route can fail this way, and they fail identically from the sender's point of view:

- an explicit **source route**, carried in the packet as a [source-route option](packet-options.md#source-route-option-3)
- a cached **distance**—the destination believed to be directly reachable, or reachable within a known number of flood hops—which narrows `FHOPS` and leaves no trace in the options

A practical recovery rule is:

1. if the sender exhausts the retry budget for a packet sent against a cached route, it SHOULD treat that cached route as failed
2. the failed route SHOULD be discarded or marked unusable for immediate reuse
3. if the sender wishes to re-attempt delivery of the **same logical packet**, it SHOULD:
   - preserve the same frame counter, payload, and MIC
   - remove the stale source-route option, if one was present
   - add or refresh flood hops
   - include a Trace option if route rediscovery is desired
   - set the [Route Retry option](packet-options.md#route-retry-option-6), with its retry count

These edits touch only fields the [associated data](security.md#associated-data) excludes, which is what lets the MIC carry over. Adding `FHOPS` where the original had none also sets the FCF's `H` bit, and the AAD clears that bit for this reason.

The restored flood radius SHOULD be the one the sending application asked for. A radius the application chose for itself is not a failed cache entry, and recovery MUST NOT widen it: a sender that was told to reach no further than one hop has not made a stale assumption, it has been given an instruction.

A sender that assumed nothing—it held no route and flooded at the whole budget it was allowed—has no cached route to discard, but its timeout is no more specific about which leg failed. The destination may hold a route back that no longer works, and its acknowledgment may have died on it. A MAC ack is never itself acknowledged, so the destination cannot discover this on its own. Such a sender SHOULD send a Route Retry of the packet when it has heard from the destination recently—within 10 minutes is a reasonable window—at the same flood budget and with a trace. A sender that has not heard from the destination recently SHOULD NOT: a destination that is unreachable answers a second full flood no more than the first. A packet sent to test whether the destination can be reached, such as an acknowledgment-requested [No-Op](mac-commands.md#no-op-9) or [Route Report Request](mac-commands.md#route-report-request-14), is the exception. Its sender SHOULD send the Route Retry whether or not it has heard from the destination: an acknowledgment lost on the way back would otherwise report a reachable destination as unreachable.

A packet whose flood budget the application set to zero gets no Route Retry of either kind.

A sender MAY send further Route Retries of a packet, counted 2 and then 3, each once the previous retry's acknowledgment timeout has run out, as long as the packet was eligible for its first retry and less than 5 minutes have passed since it was first transmitted. A logical packet gets at most three Route Retries. Every Route Retry, the first included, follows a [candidate route](beacons.md#route-reports) when one qualifies: within its lifetime, not suppressed for the peer, different from every route the packet has followed, and not beginning with a first hop whose forwarding confirmation an earlier attempt never heard. A sender sends at most one Route Retry along a candidate route per peer per suppression period. Otherwise the retry floods, and a logical packet gets at most one flooded Route Retry. A retry along a candidate route replaces the source route with the candidate, sets `FHOPS` to the one-hop margin past the route's end (never past the flood budget), and carries a trace; one that does not fit the frame is sent as the flooded retry if the packet has not had one, and is otherwise not sent. Each attempt costs a whole acknowledgment timeout.

#### Lost Acknowledgments {#lost-acknowledgments}

A Route Retry that arrives at the destination as a duplicate of a packet it has already acknowledged, after the [duplicate acknowledgment holdoff](security.md#duplicate-acknowledgment-window), suggests that the acknowledgment did not reach the sender: the sender sends a Route Retry only once its whole acknowledgment timeout has run out. The destination SHOULD then re-acknowledge by a scoped flood rather than along any cached route, a fixed one included: `FHOPS_REM` set to the retry's path hop count (or, when that is unknown, the destination's flood budget and at least the retry's `FHOPS_ACC` plus one), at most 15; the retry's region codes; a [trace](packet-options.md#trace-option-7), so that the sender learns a path back; and the Route Retry option with the retry's count. When the retry carries a [Route Report Request](mac-commands.md#route-report-request-14), the re-acknowledgment is a Route Report routed the same way, without the Route Retry option.

The retry does not prove the acknowledgment lost. Route Retry is a dynamic option on a copy of a packet already accepted, and anyone who heard the packet can send that copy again with the option added. The destination therefore SHOULD NOT retire a route on a Route Retry alone, nor [learn a route](beacons.md#route-learning) from the copy. It SHOULD instead hold the route in doubt until the next packet it accepts from the sender, which settles it: a packet that arrived the way the route goes ends the doubt, and one that arrived any other way replaces the route, however the two compare. An acknowledgment for a send along the route ends the doubt as well. A forged retry can thereby do no more than let the sender's own next packet choose the route. A route back that has failed also shows itself when the destination's own sends along it go unacknowledged, but a destination that sends that sender nothing of its own never sees that. A Route Retry that is the first copy of its packet the destination accepts is an ordinary authenticated packet, and the path it traced MAY replace the route held.

Only an acknowledged original makes the retry a sign of a lost acknowledgment. A destination may have accepted the original without acknowledging it—overheard before its source route was consumed, for instance—and then the retry is the first copy it acknowledges, along its route as usual. A late duplicate without the Route Retry option may have crossed an acknowledgment still in transit, so it is re-acknowledged along the route.

This recovery transmission is intentionally the same logical packet, not a new application message. The destination therefore still accepts it at most once according to the normal replay rules. The Route Retry option exists only to let repeaters forward the re-attempted packet even if they already suppressed the original as a duplicate.

This preserves a useful separation of responsibilities:

- **routing recovery** remains a MAC concern
- **duplicate application delivery** remains prevented by the end-to-end replay rules
- **repeaters** remain largely stateless and do not need to understand application semantics

For flood-forwarding repeaters that have accepted a packet for forwarding but have not yet transmitted it, overhearing another forwarding of the same packet SHOULD normally cause a bounded deferral rather than an immediate transmission. A safe default is:

1. on each of the first two overheard copies, recalculate a forwarding delay using the contention-window procedure in [Channel Access](channel-access.md#flood-forwarding-contention-window)
2. restart the waiting period
3. on overhearing a third copy, abandon the pending forward

This behavior is still provisional and should be validated empirically. The intent is to reduce near-simultaneous forwarding while still allowing a second or third repeater to contribute if an earlier forward was not widely heard.

## Adaptive Forwarding

An **adaptive forwarder** is a node that forwards where it hears no other forwarder and is otherwise quiet. Beside repeaters it adds nothing to the channel; where there are none, adaptive forwarders are the mesh.

It follows the [forwarding procedure](#forwarding-procedure) as a repeater does, except as this section says. Nothing on the air distinguishes its copy of a packet from a repeater's.

### Source-Routed Hops

A source-routed hop is forwarded as a repeater forwards it, without delay. A route that names the forwarder was chosen by its owner. Only a [low battery](#battery) stops it.

### Flood Hops

An adaptive forwarder decides what to do with a flood it has not seen before in this order:

1. **Low battery.** It forwards nothing ([Battery](#battery)).
2. **Heard from beside it.** It does not forward a flood whose transmitter stands beside it ([Transmitters Beside It](#transmitters-beside-it)).
3. **In a group.** With several nodes beside it, it forwards only if a draw of its own says so ([Groups](#groups)).
4. **Otherwise** it schedules the forward in a later window than a repeater's, and gives it up when it hears another forwarder send the packet ([Giving Way](#giving-way)).

A flood left alone at step 2 or 3 is recorded for [duplicate suppression](#duplicate-suppression) as a forwarded one is. A copy of it that arrives later, from a forwarder further off, is the same flood and is not considered again.

### Transmitters Beside It

A transmitter heard very strongly stands beside the forwarder: it hears what the forwarder hears and reaches what the forwarder reaches. Forwarding its flood would cover the same ground.

An adaptive forwarder does not forward a flood it received at or above a signal strength that marks such a transmitter; −65 dBm is a reasonable default. Nodes in one room then forward nothing among themselves, and nodes spread over a wide area, which hear each other weakly, are unaffected.

The rule needs a measured signal strength, so it does not apply to a frame that arrived over a wire or a bearer.

### Groups

A flood that reaches a group standing together from elsewhere is heard by all of them at once, and any of them would carry it to the same ground. A few of them forwarding it is as good as all.

An adaptive forwarder counts the distinct nodes beside it: those it has heard, within the past ten minutes, send a frame nobody had forwarded, at or above the signal strength of [Transmitters Beside It](#transmitters-beside-it). The group is those nodes and the forwarder itself.

In a group of more than three, it forwards the flood with a probability of three in the size of the group, drawn for itself, so that about three of the group forward. In a group of three or fewer it forwards as it otherwise would.

The draw is each node's own because giving way to the first copy heard fails in a crowd: forwarders that start within one [channel check](channel-access.md#channel-sensing) of each other collide, and none hears a copy to give way to.

### Giving Way

A flood forward contends in a window that opens once every repeater's has closed ([Adaptive Forwarders](channel-access.md#adaptive-forwarders)). A repeater in range always transmits first, and its record is the one a trace carries.

While the forward waits, the first copy of the packet overheard from another forwarder ends it. A repeater defers twice and abandons on the third copy. Another forwarder's copy of the same reception counts as a copy from further on does: among repeaters a flood arrives from several of them and none carries it further, each holding it already, so the second repeater's copy is the evidence that the neighborhood is served.

A copy nobody has forwarded does not end it. That is the originator sending again because it heard nobody carry the packet.

### Engaged

An adaptive forwarder is **engaged** for a hold period after it forwards a flood heard from its originator: one with no flood hops spent and no source-route option. Five minutes is a reasonable default.

That forward aired because nobody else carried the packet, so the originator depends on this node. The traffic returning to the originator may reach this node as several repeaters' copies, the first of which would end the forward.

While engaged, a forward of a flood that arrived already forwarded is deferred and abandoned on the counts a repeater uses. A flood heard from its originator still ends on the first copy: another forwarder's copy of it is all that was wanted.

Each forward of a flood heard from its originator renews the hold. Forwarding any other flood does not, nor does a source-routed hop: neither says anything about the neighbor.

### Battery

An adaptive forwarder whose battery is running down SHOULD stop forwarding, source-routed hops included, at a level it resumes above: 10% of capacity to stop and 15% to resume are reasonable defaults. Its battery is its owner's first. A sender routed through it hears no confirmation and [finds another way](#forwarding-confirmation).

A forwarder on external power, or one that cannot measure its battery, is not held back.

### States

An adaptive forwarder is in one of three states. They are local.

| State | When | Forwarding |
|---|---|---|
| Standby | Otherwise | Source-routed hops; floods as [Flood Hops](#flood-hops) describes |
| Engaged | Within the hold period after forwarding a flood heard from its originator | As standby, tolerating overheard copies of a flood that arrived already forwarded |
| Withheld | The battery is low | None |

### Identity

An adaptive forwarder does not set the `REP` [capability bit](node-identity.md#capability-bitmap) and does not advertise supported regions. `REP` names a repeater its neighbors can plan on, and lists it among theirs; an adaptive forwarder is recorded by its neighbors only as any forwarder is, when it is [heard forwarding](mac-commands.md).

## Routing Implications

This forwarding model allows hybrid routing behavior.

For example, a packet can be source-routed to a specific repeater and also carry a flood hop count. The routed hops cost nothing against `FHOPS_REM`, so the whole budget is available to the flood that begins where the route ends. This permits "delivery-to-region, then flood" behavior, which is useful when searching for a node in a known geographic area without flooding the entire mesh, and it is why the flood radius limit of 15 bounds the flood rather than the total path length.

A sender sizing `FHOPS_REM` for a source-routed packet is therefore budgeting the flood *beyond* the route's last hop, not the route itself.
