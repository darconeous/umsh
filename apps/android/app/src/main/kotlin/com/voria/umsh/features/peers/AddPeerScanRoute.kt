package com.voria.umsh.features.peers

import com.voria.umsh.models.PeerSummary

/**
 * Where a code scanned from Add peer's Scan code tile leads (iOS
 * `AddPeerScanRoute`). Add peer itself never shows a sheet, so nothing
 * covers a live radar: what would need one opens Enter address first.
 */
sealed interface AddPeerScanRoute {
    /** This phone's own code, which is not a peer: a notice, and Add peer stays. */
    data object OwnCode : AddPeerScanRoute

    /** A node already saved, or the companion radio: its page, as Add peer's exits leave for it. */
    data class Page(val address: String) : AddPeerScanRoute

    /**
     * Any other node, or a group: Enter address, prefilled with [link] and
     * previewing it at once, so its import or join sheet sits over that
     * page. A code that names neither shows there what is wrong with it.
     */
    data class EnterAddress(val link: String) : AddPeerScanRoute

    companion object {
        /** Where [text], scanned, leads, for this phone at [ownAddress] and the nodes [stored] knows. */
        fun of(
            text: String,
            ownAddress: String,
            stored: (String) -> PeerSummary?,
            check: (String) -> ImportCheck = PeerImport::check,
        ): AddPeerScanRoute {
            val link = text.trim()
            val node = check(link) as? ImportCheck.Node ?: return EnterAddress(link)
            val address = node.preview.address
            val peer = stored(address)
            return when {
                address == ownAddress -> OwnCode
                peer != null && (peer.isSaved || peer.isCompanionRadio) -> Page(address)
                else -> EnterAddress(link)
            }
        }
    }
}
