package com.voria.umsh.features.remotemanagement

import com.voria.umsh.core.MobileRadioPhase
import com.voria.umsh.services.radio.RadioSnapshot
import kotlinx.serialization.Serializable

/**
 * The device a Manage device page is about, as its back-stack key holds
 * it (§2.3): strings only, so a page restored after process death opens
 * its device again and shows what was last read.
 */
@Serializable
sealed interface ManageTarget {
    /**
     * A node, by its address: across the mesh, or over the companion's own
     * link when it is the companion's identity (the core decides).
     */
    @Serializable
    data class Peer(val address: String) : ManageTarget

    /**
     * The companion radio over its own link, as held when the page opened.
     * The page closes once another radio is held ([linkId] differs): the
     * core's companion engine is bound to the driver it opened with.
     */
    @Serializable
    data class Radio(val linkId: String) : ManageTarget {
        /**
         * [radio] is this page's radio and can be managed now: what offers
         * the page, so a restored page reads once it would be offered again.
         */
        fun isOfferedBy(radio: RadioSnapshot?): Boolean = radio.offersManagement && radio?.linkId == linkId
    }

    /**
     * The device the open device setup flow holds an administrative
     * session to (§2.3). Nothing about it is restored: with no flow open
     * (after process death, or once its session ended) a page naming it
     * closes ([com.voria.umsh.app.ShellState.closeSetupPages]).
     */
    @Serializable
    data object Setup : ManageTarget
}

/**
 * Whether the companion radio can be managed now: attached and
 * provisioned, on a link this page can name. Configuring counts as not
 * attached. Host state never decides it (§3.5).
 */
val RadioSnapshot?.offersManagement: Boolean
    get() = this != null && phase == MobileRadioPhase.ATTACHED && provisioning != null && linkId != null
