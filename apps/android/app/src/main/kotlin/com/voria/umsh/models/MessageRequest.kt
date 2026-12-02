package com.voria.umsh.models

/**
 * What a sender the user has not accepted sent, kept apart from the
 * conversations until the user accepts or deletes it. [address] is where
 * its messages are kept: the sender's address, or a `chd:` group-unicast
 * address when it came over a group ([viaGroup]), to this phone alone.
 */
data class MessageRequest(
    val address: String,
    val senderAddress: String,
    /** The sender's hint, as its address carries it; null if the address does not parse. */
    val senderHint: NodeHint?,
    val viaGroup: Boolean,
    /** The name the sender last attached: unverified. */
    val senderHandle: String?,
    val lastMessage: ConversationPreview?,
    val unreadCount: Long,
) {
    /** It came straight to this phone, so accepting it opens a conversation. */
    val acceptable: Boolean get() = !viaGroup
}
