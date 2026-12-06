# Beacons & Path Discovery

## Beacons

A **Beacon** is defined as either:

- a broadcast packet with no payload, or
- a multicast packet with no payload

Beacons are used to announce the presence of a node on the network without carrying additional data. Because beacons have no payload, they omit the `0xFF` end-of-options marker; the options block is parsed until the end of the packet. The minimum beacon size is unchanged.

A beacon with a [Trace option](packet-options.md#trace-option-7) can inform listeners of both:

- the node's presence
- a repeater path that may be usable to reach it

This is particularly useful when a receiver already knows the node's identity information.

A trace that carries signal reports the quality of each hop as well as its
identity, which is what distinguishes a path that merely works from one worth using.

## Advertisements

An **advertisement** is a broadcast or multicast packet whose payload is a
[node identity](node-identity.md) payload—a beacon that additionally
identifies and describes its sender. Advertisements are sent unsolicited,
announcing presence, name, role, and capabilities. An advertisement carries
a [frame signature](security.md#frame-signatures), which is what
authenticates the identity it carries (see [Signature
Usage](node-identity.md#signature-usage)). To obtain a specific
node's identity, use the [Identity Request](mac-commands.md#identity-request-1)
MAC command, which is answered with a targeted unicast identity response
rather than a broadcast advertisement.

## Announcing on a Schedule

A node MAY emit beacons and advertisements on periods of its own. The two
are configured separately because they announce different things at very
different costs: a beacon publishes a path for a handful of bytes, while
an advertisement carries an identity in a signed frame and is the largest
frame a node originates unprompted. A mesh is normally best served by refreshing the
path often and restating the identity rarely.

A scheduled advertisement SHOULD be sent without flood hops. What it
carries is a standing statement rather than news, so flooding it across
the mesh on every period spends airtime out of proportion to what a
distant listener learns; a node that wants to be findable further away
publishes a path with a beacon instead.

A configured period is a minimum rather than an exact cadence. A node
SHOULD scatter each period by a random fraction of it—a quarter is a
reasonable choice—and that scatter MUST only delay an announcement,
never bring it forward, so the configured value remains a floor on how
often the node transmits unasked. Nodes commissioned alike and powered on
together otherwise stay in step for as long as they run, colliding every
period and colliding again on each retry, since a shared schedule makes
them contend from the same instant every time. Carrier sensing resolves
the individual collision; the scatter is what keeps the mesh from having
to resolve one on every period.

A node that has just restarted is the node whose neighbors hold the
stalest paths to it, so emitting one beacon at bring-up is RECOMMENDED.
That beacon is not delayed: nodes do not restart in unison, so bring-up
is already scattered by whatever staggered it.

On a device managed over [ULCP](ulcp-device.md#prop-advert-interval),
these periods are the advertisement-policy properties.

## Path Discovery

UMSH does not define a dedicated path-discovery packet type. Instead, path discovery is performed using existing primitives:

1. **Outbound discovery**: Node A sends a unicast packet to Node B with the Trace option present and an appropriate flood hop count. The packet floods through the mesh; repeaters prepend their records to the Trace option as they forward.

2. **Path learning**: When Node B receives the packet, the Trace option contains the sequence of repeaters traversed, ordered most-recent first. If the trace is complete, Node B can use its repeater hints directly as a candidate source route back to Node A.

3. **Return path**: Node B can now send unicast packets to Node A using the learned source route. If the packet was ack-requested, Node B's MAC ack also traverses the mesh, allowing Node A to confirm reachability.

4. **Bidirectional establishment**: The trace Node A sent taught Node B a path back, and nothing else. Node B's response—MAC ack, beacon, or application payload—teaches Node A a path only if it carries a trace of its own. Where the response is a MAC ack, that ack is the whole of what Node A receives. A [Route Report](#route-reports) that answers Node A's packet in place of the ack returns the trace that packet arrived with: the path Node A's packets take to Node B, and how each hop on it heard the one before.

### When to Include a Trace

A beacon or advertisement that permits flooding SHOULD always carry a trace: publishing a path back to its sender is much of what it is for, and every listener it reaches may lack one.

A trace gives the destination a path back to the sender, so a sender spends one when the destination may not hold a working path back. A sender SHOULD include a trace on a unicast or group unicast when any of the following holds:

- it holds no route to the destination
- the packet answers one from the destination that arrived with `FHOPS_ACC` greater than zero; a MAC ack is such an answer
- no packet from the destination has arrived with `FHOPS_ACC` of zero in the last 5 minutes; a MAC ack correlated to the destination counts as a packet from it
- it is a [Route Retry](repeater-operation.md#route-failure-recovery) resend
- it carries a [Route Report Request](mac-commands.md#route-report-request-14)

A packet that arrives with `FHOPS_ACC` of zero, off the sender's own transmitter or along a source route, shows that its sender holds a working path to the receiver. That is what a trace would otherwise give it. A packet that had to flood to arrive shows the opposite. The 5-minute window bounds how long the evidence is trusted, since a path that worked can stop working.

A response to a packet that carried a trace MAY carry one. Any other packet MAY carry one, but a sender SHOULD otherwise prefer the smaller frame.

A packet carrying neither flood hops nor a source route SHOULD NOT carry a trace at all, whatever the sender knows. No repeater may forward such a packet, so the option can only arrive as empty as it left, and its arrival already proves what an empty trace would have said.

Because repeater hints are only two bytes, different repeaters may share the same hint, which may result in redundant (but harmless) forwarding along a source route.

## Route Learning

A destination may overhear a frame while source-route hints remain unconsumed. The way back is then the remaining hints in reverse, followed by the trace: the whole path the sender chose, through the repeaters still to forward it. The trace alone would describe a shortcut past those repeaters, and a repeater being audible at the destination does not establish that it hears the destination. Historical buffered frames do not establish current reachability.

Only an authenticated packet teaches a route to its sender: a unicast or group unicast that opens under the sender's pairwise keys, a frame whose [signature](security.md#frame-signatures) verifies against the sender's key, or a MAC ack whose `ack_tag` completes an outstanding request. A multicast's MIC proves only that its sender holds the group key, so an unsigned multicast teaches nothing about the source it names.

Only the first copy teaches. A duplicate of a packet already accepted, or a later copy of a MAC ack that already completed its request, is authenticated as a packet but not as a copy: no MIC covers the options repeaters rewrite, so anyone who heard the packet can send it again with a path of their choosing.

When a node accepts such a packet live, it can update its routing state for the sender:

- **Trace**: if the packet contains a complete [trace](packet-options.md#trace-option-7), with signal or hints only, the node caches its repeater hints as a source route for future packets back to the sender. Because the trace is accumulated most-recent first, it already describes the return path from the receiver back toward the original sender. This is the primary mechanism for learning precise multi-hop paths. A truncated trace is not a complete path, and no route is learned from it.
- **Flood hop count**: if the packet contains a flood hop count, the node caches the sender's `FHOPS_ACC` value together with any region-code options that arrived on the packet. When no source route is available, these cached flood parameters can be reused for flood responses—scoping the flood to approximately the right radius and regional domain rather than flooding the entire network.

- **Neither**: a packet that arrives carrying no flood hop count and no source route was one that no repeater had permission to forward, so it reached the receiver off the sender's own transmitter. The node SHOULD cache the sender as a direct neighbor. This is the same conclusion an empty trace supports, drawn from the packet's structure rather than from an option, which is what lets an unforwardable packet leave the trace off.

A MAC ack can also supply routing evidence. It names no source, but its [ack trailer](security.md#ack-tag-construction) correlates it to an outstanding request and so to the peer that sent it. Its trace can establish a route or replace a provisional direct observation with a repeater path. An ACK confirms that the exchange succeeded; its return path may differ from the outbound path, so it need not replace a working source route. A [Route Report](#route-reports) describes the outbound path. Route selection and retention are local policy.

A packet that arrives carrying a source-route option—including one whose hints are all consumed—spends flood hops only after the route runs out, so its `FHOPS_ACC` counts the tail of the path rather than its length. Such a packet SHOULD NOT be used to derive a flood-distance estimate.

This routing state applies to all subsequent communication with the sender—replies, acknowledgments, and new messages alike. A node MAY replace a cached route when a newer packet provides a fresher trace, and SHOULD discard cached routes that have proven unreachable.

An ACK timeout is evidence that the exchange failed, not proof that the outbound leg alone failed. When an ACK-requested packet exhausts its retry budget on a cached route, the sender can return to route discovery:

- discard or demote the cached source route
- send the same logical packet again using flood hops instead of the stale source route
- include a Trace option so that a fresh source route can be learned from the peer's reply
- set the [Route Retry option](packet-options.md#route-retry-option-6), with its retry count, so intermediate repeaters treat the rerouted attempt as a new forwarding opportunity even though the packet's MIC and frame counter are unchanged

Trading a source route for flood hops rewrites only fields the [associated data](security.md#associated-data) excludes. Adding `FHOPS` sets the FCF's `H` bit, which the AAD clears, so the MIC carries over unchanged.

Recovery stays within the sender's original flood ceiling; disabled flooding does not authorize a flooded retry. Once a replacement route is learned, normal routed transmission can resume. An ACK following Route Retry confirms delivery of the logical packet but does not identify which attempt delivered it, unless it is a Route Report with `A` set, whose echo carries the retry count of the copy the destination accepted.

A sender that held no route and flooded at its whole budget has no route to discard, yet the timeout may still be the destination's fault: a route back to the sender that no longer works, on which the ACK died. When it has heard from the destination recently, or sent the packet to test whether the destination can be reached, the sender sends a Route Retry anyway, at the same budget and with a trace. A logical packet gets at most three Route Retries, of which at most one floods; the others follow [candidate routes](#trusting-a-report) ([Route Failure Recovery](repeater-operation.md#route-failure-recovery)).

A Route Retry duplicating a packet the destination already acknowledged suggests the ACK was lost, so the destination re-acknowledges by a flood scoped to the retry's path hop count (or, when that is unknown, its own flood budget and at least the retry's `FHOPS_ACC` plus one), at most 15, within the retry's regions, carrying a trace and the retry's count. Being a duplicate, the retry neither teaches a route nor retires one; it leaves the route in doubt for the sender's next packet to confirm or replace. See [Lost Acknowledgments](repeater-operation.md#lost-acknowledgments).

## Route Reports

A node learns its route to a peer from the trace on the peer's traffic, which records the way from the peer, not the way to it. The [Route Report Request (14)](mac-commands.md#route-report-request-14) and [Route Report (15)](mac-commands.md#route-report-15) commands close that gap: a node that receives a packet tells its sender how the packet arrived, with the trace it carried and the signal at each hop. Below, A is the node whose packet is reported, and B the node that received it and reports.

### Unsolicited Reports

An unsolicited report acknowledges nothing and MUST NOT carry an Ack MIC option. It is best effort: A does not await it, and reads it only for what it shows of how B hears A's packets. B sends one only about a unicast or group unicast addressed to it; under the keys, group, and PFS session that carried the packet (none once that session is gone); under normal channel access, never as an immediate acknowledgment; routed as any unicast B sends A. It MAY request an acknowledgment.

- **A Request carried by UNIC or GUNI** asks for one unsolicited report about the copy B accepted, with `A` set.
- **A better copy.** B MAY report, with `A` clear, an authenticated duplicate of a packet it accepted when the duplicate is eligible for acknowledgment by its counter, arrived within 5 minutes of the packet's acceptance, has an empty or absent source route and a complete trace of at most 15 hints, and has a path strictly better, by B's own judgment, than the copy B accepted and every copy it has since reported. A suggested judgment compares only complete traces: fewer path hops, or as many and a weakest measured hop with an SNR at least 3 dB higher.

B MUST limit unsolicited reports: suggested, at most 2 about one packet, at most 2 to one peer per 10 minutes, and reports of a better copy only to a peer from which B has accepted, as new, a Route Report Request or Route Report within the last 24 hours. B may forget a packet at any time, and then reports nothing more about it.

### Fitting the Frame

B builds a report with its routing options (source route, `FHOPS`, region codes, and on a solicited report the Ack MIC option), its own trace where one is called for, with the headroom a trace needs, and the fixed fields; the echo takes what room is left. If the report does not fit, B takes these steps in order until it does:

1. Leave out echoed options it does not recognize, and set `P`.
2. Shorten the echoed trace through the forms of the [trace forwarding edit](packet-options.md#trace-option-7), adding no entry of its own: hints only, then truncated, then `0xFF` alone.
3. Leave out every echoed option other than Trace, Source Route, Region Code, and Route Retry, set `P`, and give the echoed trace the longest of the forms in step 2 that now fits.
4. Omit the report's own trace.
5. Answer with a MAC ack instead, or send no unsolicited report.

A report SHOULD NOT carry a frame signature.

### Reading a Report

A reads a report only on the copy its replay detection accepts. A solicited report is matched to its packet by its Ack MIC option and completes that send. Let the echoed trace be `[t_k … t_1]`, most recent first, where `t_i` records how repeater `R_i` heard `R_(i−1)` and `R_0` is A, and let `S_B` be the report's RSSI and SNR. The first case that applies gives the forward result:

| The echo holds | Forward result |
|---|---|
| A complete trace | The trace's hints in reverse, `RH_1 … RH_k`, are a source route from A to B (none: B heard A directly; more than 15: no route). `sig_1` is how R_1 heard A, `sig_i` how `R_i` heard `R_(i−1)`, and `S_B` how B heard `R_k`; a hints-only trace gives only `S_B`. |
| A truncated trace | No route. `S_B` measures the hop into B. |
| An empty source route and no trace | The route A chose. With `FHOPS_ACC` zero, the report confirms it and `S_B` measures its last hop; otherwise it gives only the path hop count. |
| `FHOPS` only | A flood distance from A to B, with the echoed region codes. |
| Neither | B heard A directly, and `S_B` measures that hop. |

An echoed Route Retry option names the attempt the copy belongs to.

### Trusting a Report

A report's echo was written by the carriers of the copy it describes. A **teaching report**—solicited, with `A` set, acknowledging a packet no attempt of which followed a provisional route or a candidate route—teaches A a route to B as a first copy's trace teaches. A teaching report that shows B heard A directly teaches B as a direct neighbor for A's sends to B only. A node SHOULD NOT replace a working route with a reported one only because the reported route's hops were measured in the direction it sends.

Any other report whose echo holds a complete trace of at most 15 hints—a report about a duplicate, every unsolicited report, and a report about a packet an attempt of which followed a provisional or candidate route—offers a **candidate route**. A candidate route is not a learned route: it puts no route in doubt, refreshes nothing, bears on no margin, and is used only as the route of a Route Retry. It expires after a candidate lifetime (10 minutes is suggested), and a send along it that is acknowledged does not promote it. When a send along a candidate route times out, the node drops every candidate it holds for that peer and takes none for the suppression period.

## Scoping Flood Hops to a Known Route

A wide flood hop count is a first-contact cost. Once routing state exists for a destination, the sender SHOULD scope `FHOPS_REM` to what the known path actually costs, plus a margin where the far end of the path is in doubt:

- **Source route**: named repeaters consume hints without spending flood budget; the margin is available only after all hints are consumed.
- **Flood distance**: the cached `FHOPS_ACC` is the radius at which the destination was last heard.
- **Direct observation**: no repeater carried the observed packet.

The margin is one flood hop. It keeps delivery self-healing when the destination has moved since the path was learned, without paying for a mesh-wide flood on every packet. What decides it is the path's *last hop*: the link between the destination and the first node that heard it. For a direct observation that node is the sender itself; for a traced path it is the earliest repeater in the trace, whose [trace](packet-options.md#trace-option-7) record holds how it heard the destination, when the trace still carries signal. A cached flood distance names no last hop. The sender SHOULD include the margin when:

- the destination advertises itself as mobile (the `MOB` bit of its [capabilities](node-identity.md#capability-bitmap)), unless it was observed directly and strongly;
- the last hop was never measured; or
- the last hop was measured weak.

The sender MAY omit the margin when the destination was observed directly and strongly or across a point-to-point link, when the last hop was measured without being weak, or when the application chose the path rather than learned it. Stronger than −75 dBm is a reasonable bar for a strong direct observation, and −96 dBm or weaker a reasonable bar for a weak last hop. A later packet whose path ends at the same last hop refreshes its measurement, whether or not that path replaces the one in use. A [teaching report](#trusting-a-report) measures the last hop in the direction the sender's packets travel, and of route reports only a teaching report refreshes the measurement or bears on the margin. A route that has failed outright is repaired through the route-retry behavior above, which floods at the sender's full budget rather than the narrowed one.

A weak direct observation keeps the margin partly because the reverse direction may need a repeater the observed packet did not. ACKs, and the Route Reports that stand in for them, can use the same margin, judged from the path the request taught, retaining the request's region codes to scope any flooding even when the ACK also follows a source route. A strong link can still be one-way, so an ACK for a retransmission of a packet already acknowledged SHOULD carry the margin whatever its path: the retransmission shows the earlier ACK did not arrive. A consumed source route without a usable return trace supplies no total distance; a direct observation alone is insufficient to bound that ACK's return path. The request's flood ceiling governs the request, not the ACK's independently selected return path.

An optional hop does not imply that a repeater is present. Not hearing a repeat is therefore insufficient reason to retransmit a directly addressed packet that requests no ACK, or an ACK sent directly with that allowance. A successful exchange with the margin does not show it was unnecessary.

## Potential Improvement: Proactive Route Refresh

The recovery behavior above is reactive: a node continues using a cached source route until that route appears to have failed. In mobile scenarios, this may mean the sender does not attempt to discover a fresher route until after packets have already stopped flowing end-to-end.

One possible future improvement would be to allow a sender to occasionally perform a low-rate exploratory route refresh even when there is no strong indication of failure. This behavior is **not part of the current specified protocol behavior** and has **not been validated with real-world measurements**. It is described here only as a possible future optimization.

A conservative version of this idea would look like:

- only perform exploratory refresh when the sender is believed to be mobile or moving
- use a normal cached source route, but also include a Trace option
- allow only a small flood budget, capped at one flood hop more than the source route has hints
- perform this no more than occasionally, for example no more than once every `N` successful transmissions and no more than once every `T` minutes, whichever is longer

The intent would be to probe for a slightly better or fresher route without incurring the cost of a full rediscovery flood. A small tail flood could help discover alternate final hops or nearby replacement repeaters when the old route is only partially stale.

This approach has important limitations:

- if the cached source route breaks early, a small tail flood will not help, because forwarding remains constrained by the explicit source route until that route is exhausted
- excessive probing would waste airtime and increase contention, especially on busy meshes
- a newly observed route is not necessarily better and may require local policy before replacing the old route

If this idea is ever standardized, meshes should converge on the same probing policy and parameter values so that behavior remains predictable across implementations. Any such policy should be treated as provisional until it has been evaluated on real radios in mobile conditions.
