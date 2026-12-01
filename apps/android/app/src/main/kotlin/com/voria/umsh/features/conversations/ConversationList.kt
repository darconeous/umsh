package com.voria.umsh.features.conversations

import com.voria.umsh.models.AppStateSnapshot
import com.voria.umsh.models.GroupConversationSummary
import com.voria.umsh.models.GroupKind
import com.voria.umsh.models.GroupSummary
import com.voria.umsh.models.ConversationSummary
import com.voria.umsh.models.DirectConversationSummary
import com.voria.umsh.models.DisplayNames
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.models.PreviewText
import com.voria.umsh.services.format.Collation
import com.voria.umsh.services.format.SearchFolding
import com.voria.umsh.services.format.SearchQuery

/** One row of the conversation list, everything it draws already decided. */
data class ConversationRow(
    val address: String,
    val title: String,
    val avatar: RowAvatar,
    val preview: PreviewText,
    /** The last message's time; null with no messages yet. */
    val timeMs: Long?,
    val unreadCount: Long,
    val muted: Boolean,
    /** What removing the row means: deleting a direct conversation, or leaving a group's chat. */
    val removal: Removal,
    val lastActivityMs: Long,
)

sealed interface RowAvatar {
    data class Peer(val peer: PeerSummary) : RowAvatar
    data class Group(val group: GroupSummary) : RowAvatar
}

sealed interface Removal {
    val address: String

    /** "Delete this conversation?"; the peer, by name, keeps their copy. */
    data class Delete(override val address: String, val peerName: String) : Removal

    /** “Leave “hike-club” chat?”: the phone stays in the group. */
    data class Leave(override val address: String, val groupTitle: String) : Removal
}

/** What a search found (`conversation-list.svg` boards 4–5), grouped as iOS groups it. */
data class SearchResults(
    /** Conversations that exist, ordered as the list orders itself. */
    val conversations: List<ConversationRow>,
    /** Saved peers with no conversation yet. */
    val peers: List<PeerSummary>,
    /** Joined groups with no conversation yet. */
    val groups: List<GroupSummary>,
    /** Nodes heard but not saved. */
    val discovered: List<PeerSummary>,
) {
    val isEmpty: Boolean get() = conversations.isEmpty() && peers.isEmpty() && groups.isEmpty() && discovered.isEmpty()
}

/**
 * The conversation list's rules, pure: rows, their order, and search.
 * Names and sorting come in ([DisplayNames], [Collation]) so the JVM tests
 * run them over a real store.
 */
object ConversationList {
    /**
     * Every conversation, direct and group alike, newest activity first
     * (a group with newer traffic sits above a quiet direct chat); ties
     * by title.
     */
    fun rows(state: AppStateSnapshot, names: DisplayNames, collation: Collation, ownName: String?): List<ConversationRow> {
        val peers = state.peers.associateBy { it.address }
        return state.conversations
            .map { row(it, peers, names, ownName) }
            .sortedWith(
                compareByDescending<ConversationRow> { it.lastActivityMs }
                    .thenBy(collation) { it.title }
                    .thenBy { it.address },
            )
    }

    fun row(
        conversation: ConversationSummary,
        peers: Map<String, PeerSummary>,
        names: DisplayNames,
        ownName: String?,
    ): ConversationRow {
        val title: String
        val avatar: RowAvatar
        val muted: Boolean
        val removal: Removal
        when (conversation) {
            is DirectConversationSummary -> {
                title = names.peer(conversation.peer)
                avatar = RowAvatar.Peer(conversation.peer)
                muted = !conversation.notificationsEnabled
                removal = Removal.Delete(conversation.address, title)
            }
            is GroupConversationSummary -> {
                title = names.group(conversation.group)
                avatar = RowAvatar.Group(conversation.group)
                muted = !conversation.group.notificationsEnabled
                removal = Removal.Leave(conversation.address, title)
            }
        }
        return ConversationRow(
            address = conversation.address,
            title = title,
            avatar = avatar,
            preview = PreviewText.of(conversation, peers, names, ownName),
            timeMs = conversation.lastMessage?.createdAtMs?.takeIf { it > 0 },
            unreadCount = conversation.unreadCount,
            muted = muted,
            removal = removal,
            lastActivityMs = conversation.lastActivityMs,
        )
    }

    /**
     * What [query] finds, or null when it is blank (the list shows
     * instead). Names, aliases and titles match anywhere, folded for case
     * and accents; addresses on a prefix only (a match inside one means
     * nothing); node hints and group hints ignoring case. Messages are
     * not searched. The companion radio is hardware, not a correspondent,
     * and is left out.
     */
    fun search(
        state: AppStateSnapshot,
        rows: List<ConversationRow>,
        query: String,
        names: DisplayNames,
        collation: Collation,
    ): SearchResults? {
        val needle = SearchQuery(query.trim())
        if (needle.text.isEmpty()) return null
        val direct = state.directConversations.associateBy { it.address }
        val groupConversations = state.groupConversations.associateBy { it.address }
        val conversations = rows.filter { row ->
            direct[row.address]?.let { return@filter matches(it.peer, needle) }
            groupConversations[row.address]?.let { return@filter matches(it.group, needle, names) }
            false
        }
        val withConversation = state.directConversations.mapTo(HashSet()) { it.peer.address }
        val byName = compareBy<PeerSummary, String>(collation) { names.peer(it) }.thenBy { it.id }
        val startable = state.peers
            .filter { !it.isCompanionRadio && it.address !in withConversation && matches(it, needle) }
            .sortedWith(byName)
        val openGroups = state.groupConversations.mapTo(HashSet()) { it.group.id }
        val groups = state.groups
            .filter { it.joinedPhone && it.id !in openGroups && matches(it, needle, names) }
            .sortedWith(compareBy<GroupSummary, String>(collation) { names.group(it) }.thenBy { it.id })
        return SearchResults(
            conversations = conversations,
            peers = startable.filter { it.isSaved },
            groups = groups,
            discovered = startable.filter { !it.isSaved },
        )
    }

    fun matches(peer: PeerSummary, query: SearchQuery): Boolean =
        SearchFolding.contains(peer.alias, query) ||
            SearchFolding.contains(peer.advertisedName, query) ||
            peer.address.startsWith(query.text) ||
            peer.hint.text.contains(query.text, ignoreCase = true)

    fun matches(group: GroupSummary, query: SearchQuery, names: DisplayNames): Boolean =
        SearchFolding.contains(names.group(group), query) ||
            SearchFolding.contains(group.alias, query) ||
            SearchFolding.contains(group.name, query) ||
            group.groupHintHex.startsWith(query.text, ignoreCase = true)

    /** The kind a group search row names under its title. */
    enum class KindLabel { Builtin, Public, Private }

    fun kindLabel(group: GroupSummary): KindLabel = when (group.kind) {
        GroupKind.Builtin -> KindLabel.Builtin
        GroupKind.Public -> KindLabel.Public
        GroupKind.PrivateKey -> KindLabel.Private
    }
}
