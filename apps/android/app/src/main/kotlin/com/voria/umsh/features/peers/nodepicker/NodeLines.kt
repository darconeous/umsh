package com.voria.umsh.features.peers.nodepicker

import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import com.voria.umsh.R
import com.voria.umsh.designsystem.ageText
import com.voria.umsh.designsystem.isolated
import com.voria.umsh.designsystem.peerRoleLine
import com.voria.umsh.models.DisplayNames
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.models.isUnknown
import java.time.Instant

/** What a list that can hold strangers calls [peer]. */
@Composable
fun nodeTitle(peer: PeerSummary, names: DisplayNames): String =
    if (peer.isUnknown) stringResource(R.string.unknown_node) else names.peer(peer)

/** [peer]'s role, then when it was last heard, as a row's second line; whichever is known. With neither, a stranger has its hint. */
@Composable
fun nodeDetail(peer: PeerSummary, now: Instant): String? {
    val role = peerRoleLine(peer)
    val heard = peer.lastHeardAtMs?.let {
        val at = Instant.ofEpochMilli(it)
        ageText(at, maxOf(now, at))
    }
    return when {
        role != null && heard != null -> stringResource(R.string.node_role_heard, role, heard)
        heard != null -> stringResource(R.string.peer_heard_age, heard)
        role == null && peer.isUnknown -> isolated(peer.hint.text)
        else -> role
    }
}
