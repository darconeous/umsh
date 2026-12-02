# Packet Processing

This chapter describes how a receiving node processes an incoming packet. This procedure applies to all nodes, not just repeaters. Repeater-specific forwarding logic is described separately in [Repeater Operation](repeater-operation.md).

A packet enters this procedure however it reached the node. Most arrive off the air, but a node whose radio is shared with another stack also receives what that stack transmits, and a node reachable over a point-to-point link—a [backhauled host](ulcp-host.md#prop-mac-backhaul), for instance—receives what arrives across it. A node with a LoRa radio that is also in an [IP multicast group](ip-multicast.md#nodes-with-a-lora-radio) receives what other nodes send to the group. Such a packet is processed exactly as a received one, with one difference: it carries no signal measurements, so anything defined in terms of how well the packet was heard does not apply to it.

## Receive Procedure

1. **Well-formedness check**
   - If the packet is malformed (invalid FCF, truncated fields, non-zero reserved bits in the SCF), drop.

2. **MAC Ack handling**
   - If the packet is a MAC Ack:
     - If this node was not expecting the ack, stop.
     - Otherwise, handle the ack and stop.

3. **Address matching**
   - If the packet is a broadcast, continue.
   - If the packet carries a destination hint that matches this node, continue.
   - If the packet carries a group hint matching a configured group, continue.
   - Otherwise, stop.

   A node always attempts to handle a packet that matches its destination hint, even if the packet has remaining source-route hops. This differs from systems like MeshCore and allows two nodes that are suddenly in direct range of each other to recover quickly without waiting for the packet to traverse the full source route. A node acting as a repeater does not also forward such a packet: it is the destination, and the packet has arrived (see [Routing Invariants](repeater-operation.md#routing-invariants)).

4. **Group processing** (multicast and group unicast)

   4.1. If the packet is a group unicast:
      - Decrypt the source address using the group's derived encryption key `K_enc`.
      - If the source address is a hint (`S=0`), look up candidate public keys matching the hint. If no candidates exist, stop.

   4.2. Attempt decryption and MIC verification for each candidate group key.
      - For group unicast, this may require re-decrypting the source address for each candidate group from step 4.1.
      - If no candidate group succeeds, stop.

5. **Unicast processing**

   5.1. If the source address is a hint (`S=0`), look up candidate public keys matching the hint. If no candidates exist, stop.

   5.2. Attempt MIC verification (and decryption if encrypted) for each candidate source address.
      - If no candidate succeeds, stop.

   5.3. If the source address is blacklisted, drop.

6. **Payload type and option validation**
   - If the payload type is not allowed for this packet type (see [Payload and Packet Type Compatibility](payload-format.md#payload-and-packet-type-compatibility)), drop.
   - If the packet carries a [delivery-critical](packet-options.md#forwarding-and-delivery-criticality) option this node does not recognize, or whose value it cannot interpret, drop it and count the drop. The packet is not accepted, delivered, or acknowledged.
   - If the packet requests an ACK and the node has no room to hold its payload for whatever will consume it, it MAY decline the packet: drop it without acknowledging it and without touching replay state, so that a retransmission is judged as new once there is room. It MAY likewise decline a packet that requests an ACK from a sender it does not accept. A duplicate of a packet already accepted is still handled as step 7 describes. An acknowledgment therefore never stands for a payload the node had to discard.

7. **Replay and Ack Processing**
   - If the packet carries a [frame signature](security.md#frame-signatures), verify it. A packet whose signature verifies is judged by the [signed-frame counter rules](security.md#signed-frame-counters); one whose signature does not verify continues as an unsigned packet.
   - Apply the [replay-detection rules](security.md#replay-detection).
   - If the packet is accepted as new and requests an ACK, the receiving node (i.e., the final destination) computes the [ack MIC and ack tag](security.md#ack-tag-construction)—the first 4 bytes of the original packet's MIC and a 4-byte MIC under the pairwise `K_mic` over the ack's own static options, bound to the original packet's full 16-byte S2V output—prepares a MAC Ack packet, and adds it to the outbound queue. Repeaters do not generate acks—see [MAC Ack Packet](packet-types.md#mac-ack-packet).
   - If the authenticated packet is a previously received packet within the bounded [duplicate-acknowledgment window](security.md#duplicate-acknowledgment-window), the receiver MAY prepare and queue its ACK again. This does not make the packet new or advance its replay state. Unless duplicate suppression is delegated to a host MAC, stop after queueing the ACK and do not process the application payload again.
   - A [Verify Frame](mac-commands.md#verify-frame-12), [Frame Verified](mac-commands.md#frame-verified-13), or [Echo Request](mac-commands.md#echo-request-4) whose counter falls outside the window is processed as [Counter Resynchronization](security.md#counter-resynchronization) describes rather than dropped.
   - Otherwise, if replay detection rejects the packet, drop it without acknowledging it.

8. **Application processing**
   - Continue processing the application payload.
