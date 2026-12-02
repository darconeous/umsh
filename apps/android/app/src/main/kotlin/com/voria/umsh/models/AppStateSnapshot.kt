package com.voria.umsh.models

/** Where the wrapping key of this phone's secrets is held. */
enum class KeyProtection { StrongBox, TrustedEnvironment, Software, Unknown }

/** This phone's identity, as the screens show it. */
data class LocalIdentity(
    /** The canonical address, which is also the store's owner ID. */
    val address: String,
    val hint: NodeHint,
    /** The stored advertised name; empty when it has none. */
    val advertisedName: String,
    val protection: KeyProtection,
)

/** The lists one state read produced. */
data class AppStateSnapshot(
    val peers: List<PeerSummary>,
    /** Oldest first. */
    val groups: List<GroupSummary>,
    /** Most recent first. */
    val directConversations: List<DirectConversationSummary>,
    /** Most recent first; joined groups only. */
    val groupConversations: List<GroupConversationSummary>,
    val neighborReports: List<NeighborReport>,
    val advertisedName: String?,
    /** Every node with somewhere to be drawn, filters aside, joined to [peers] (P4-D1). */
    val mapNodes: List<MapNode> = emptyList(),
    /** Message requests, most recent first: kept out of [conversations]. */
    val requests: List<MessageRequest> = emptyList(),
) {
    val conversations: List<ConversationSummary>
        get() = directConversations + groupConversations
}
