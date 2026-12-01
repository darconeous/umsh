package com.voria.umsh.models

import com.voria.umsh.designsystem.GroupNaming
import com.voria.umsh.designsystem.GroupTitle

/**
 * What peers and groups are called, with the fallback words already in
 * the reader's language. Pure: the screens resolve the words once from
 * resources ([com.voria.umsh.designsystem.rememberDisplayNames]) and pass
 * this to code that sorts and searches by name.
 */
data class DisplayNames(
    val unnamedNode: String,
    val companionRadio: String,
    val privateGroup: String,
    val publicGroup: String,
    val emergencyGroup: String,
) {
    /** A peer's title: the alias the user gave it, else the name it advertised, else a fallback. */
    fun peer(peer: PeerSummary): String =
        given(peer) ?: if (peer.isCompanionRadio) companionRadio else unnamedNode

    /** A group's title beside its badge (`group-badges.md`). */
    fun group(group: GroupSummary): String = when (val title = GroupNaming.title(group)) {
        is GroupTitle.Text -> title.text
        GroupTitle.Public -> publicGroup
        GroupTitle.Emergency -> emergencyGroup
        GroupTitle.Private -> privateGroup
    }

    companion object {
        /** The name someone gave a peer, the user or the node itself; null when neither did. */
        fun given(peer: PeerSummary): String? =
            peer.alias?.takeIf { it.isNotBlank() } ?: peer.advertisedName?.takeIf { it.isNotBlank() }
    }
}
