package com.voria.umsh.services.radio

import com.voria.umsh.services.mobilecore.AppLog

/**
 * Which associations Choose a radio offers out of their pairing window
 * (P4-D8): the radios this phone has used as its companion, as the
 * association inventory still holds them, never the device an
 * administrative session holds. Associations made to set a device up are
 * left out until that device is chosen as the companion and attaches,
 * when it joins; nothing moves between sets.
 */
object CompanionRadios {
    /**
     * [used] (the companion-used set, any case) intersected with
     * [inventory] (the association inventory's addresses, uppercase; on
     * API 31–32 these are the association IDs too), less [administered].
     */
    fun offered(used: Set<String>, inventory: Set<String>, administered: String?): Set<String> {
        val held = administered?.uppercase()
        return used.mapTo(HashSet()) { it.uppercase() }.apply {
            retainAll(inventory)
            held?.let(::remove)
        }
    }
}

/** Associations an administrative attach made and has not settled yet (P4-D10); the app's preferences keep them. */
interface PendingAdminAssociations {
    /** [associationId] was made for an attach now under way. */
    suspend fun add(associationId: String)

    /** The attach came to an end (attached, or let go): nothing is left to undo. */
    suspend fun settle(associationId: String)

    suspend fun pending(): Set<String>

    companion object {
        /**
         * At a process start, before anything else: each association an
         * attach cut off by the process ending made is undone (its bond
         * too on API 36+), as the attempt would have undone it.
         */
        suspend fun undoCutOff(pending: PendingAdminAssociations, bindings: RadioBindings) {
            for (id in pending.pending()) {
                AppLog.i("umsh.radio", "admin: an association still pending when the app last ended; letting it go")
                bindings.release(id)
                pending.settle(id)
            }
        }
    }
}
