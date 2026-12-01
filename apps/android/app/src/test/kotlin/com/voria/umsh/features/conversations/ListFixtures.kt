package com.voria.umsh.features.conversations

import com.voria.umsh.models.AppStateSnapshot
import com.voria.umsh.models.GroupConversationSummary
import com.voria.umsh.models.GroupKind
import com.voria.umsh.models.GroupSummary
import com.voria.umsh.models.ConversationPreview
import com.voria.umsh.models.DirectConversationSummary
import com.voria.umsh.models.DisplayNames
import com.voria.umsh.models.NodeHint
import com.voria.umsh.models.Octets
import com.voria.umsh.models.PeerRole
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.services.format.Collation
import java.text.Collator
import java.util.Locale

/** `java.text`'s collator at secondary strength: the JVM stand-in for ICU's. */
class JvmCollation(locale: Locale = Locale.US) : Collation {
    private val collator = Collator.getInstance(locale).apply { strength = Collator.SECONDARY }

    override fun compare(a: String, b: String): Int = synchronized(collator) { collator.compare(a, b) }
}

/** Hand-built models for the list's rules. */
object ListFixtures {
    val names = DisplayNames(
        unnamedNode = "Unnamed node",
        companionRadio = "Companion radio",
        privateGroup = "Private group",
        publicGroup = "Public",
        emergencyGroup = "EMERGENCY",
    )

    private var nextId = 1L

    fun peer(
        hint: String,
        advertisedName: String? = null,
        alias: String? = null,
        address: String = "${hint}Addr",
        saved: Boolean = true,
        favorite: Boolean = false,
        companion: Boolean = false,
        role: PeerRole = PeerRole.Chat,
    ) = PeerSummary(
        id = nextId++,
        address = address,
        hint = NodeHint(Octets(byteArrayOf(1, 2, 3)), hint),
        alias = alias,
        advertisedName = advertisedName,
        isCompanionRadio = companion,
        storedRole = role,
        advertised = null,
        advertisementAuthenticated = false,
        advertisementReceivedAtMs = null,
        lastHeardAtMs = null,
        isSaved = saved,
        isFavorite = favorite,
        isOnDeviceIdentity = false,
        notifyWhenHeard = false,
    )

    fun group(
        name: String?,
        id: String = "ID-${name ?: "none"}",
        canonical: String? = null,
        hex: String = "3f9a",
        joined: Boolean = true,
        notifications: Boolean = true,
        kind: GroupKind = if (canonical != null) GroupKind.Builtin else GroupKind.Public,
    ) = GroupSummary(
        id = id,
        kind = kind,
        canonicalName = canonical,
        name = name,
        alias = null,
        groupHintHex = hex,
        tint = Octets(byteArrayOf(0x3f, 0x9a.toByte(), 0x10)),
        regionCode = null,
        maxFloodHops = null,
        joinedPhone = joined,
        notificationsEnabled = notifications,
        joinedAtMs = null,
        conversationAddress = null,
    )

    fun preview(
        at: Long,
        body: String = "hello",
        outbound: Boolean = false,
        deleted: Boolean = false,
        status: Boolean = false,
        senderAddress: String? = null,
        senderHint: String? = null,
    ) = ConversationPreview(
        createdAtMs = at,
        body = body,
        isOutbound = outbound,
        isDeleted = deleted,
        senderAddress = senderAddress,
        senderHint = senderHint?.let { Octets(byteArrayOf(9, 9, 9)) },
        isStatus = status,
        senderNodeHint = senderHint?.let { NodeHint(Octets(byteArrayOf(9, 9, 9)), it) },
    )

    fun direct(
        peer: PeerSummary,
        last: ConversationPreview? = null,
        created: Long = 0,
        unread: Long = 0,
        draft: String = "",
        notifications: Boolean = true,
    ) = DirectConversationSummary(
        id = nextId++,
        peer = peer,
        draftText = draft,
        lastReadAtMs = 0,
        createdAtMs = created,
        notificationsEnabled = notifications,
        lastMessage = last,
        unreadCount = unread,
        revision = 0,
    )

    fun groupChat(
        group: GroupSummary,
        last: ConversationPreview? = null,
        created: Long = 0,
        unread: Long = 0,
        draft: String = "",
    ) = GroupConversationSummary(
        id = nextId++,
        group = group,
        address = "ch:${group.id}",
        draftText = draft,
        lastReadAtMs = 0,
        createdAtMs = created,
        lastMessage = last,
        unreadCount = unread,
        revision = 0,
    )

    fun state(
        peers: List<PeerSummary> = emptyList(),
        groups: List<GroupSummary> = emptyList(),
        direct: List<DirectConversationSummary> = emptyList(),
        groupChats: List<GroupConversationSummary> = emptyList(),
    ) = AppStateSnapshot(
        peers = peers,
        groups = groups,
        directConversations = direct,
        groupConversations = groupChats,
        neighborReports = emptyList(),
        advertisedName = null,
    )
}
