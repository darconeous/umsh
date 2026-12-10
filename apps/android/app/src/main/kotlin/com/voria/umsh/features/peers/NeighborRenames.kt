package com.voria.umsh.features.peers

import com.voria.umsh.models.RepeaterListing
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

/**
 * Keeps a shown neighbor listing named by the peers as they stand. The core
 * names each neighbor by the peers stored when the listing is read, and
 * every answer is folded into the store, so the store read again after the
 * peers change is the same listing with today's names.
 *
 * Nothing is read while an ask is out: its answer may have been named
 * before the change, so the read waits for it to settle. A read that a
 * listing overtook is read again, since the store then holds that listing
 * too. Main thread only.
 */
internal class NeighborRenames(
    private val scope: CoroutineScope,
    /** The listing as stored now; null when there is none to show. */
    private val read: suspend () -> RepeaterListing?,
    private val show: (RepeaterListing) -> Unit,
) {
    /** Bumped for each listing shown other than by this. */
    private var shown = 0
    private var asksOut = 0
    private var wanted = false
    private var reading = false

    /** The stored peers changed. */
    fun peersChanged() {
        wanted = true
        resume()
    }

    /** A listing was shown other than by this. */
    fun replaced() {
        shown++
    }

    /** An ask went out. */
    fun asked() {
        asksOut++
    }

    /** An ask came back, however it ended. */
    fun settled() {
        asksOut--
        resume()
    }

    private fun resume() {
        if (reading || asksOut > 0 || !wanted) return
        reading = true
        scope.launch {
            try {
                while (wanted && asksOut == 0) {
                    wanted = false
                    val at = shown
                    val listing = read()
                    when {
                        at != shown || asksOut > 0 -> wanted = true
                        listing != null -> show(listing)
                    }
                }
            } finally {
                reading = false
            }
        }
    }
}
