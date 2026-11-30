package com.voria.umsh.features.devicesetup

import com.voria.umsh.core.MobileManagedDevice
import com.voria.umsh.core.inspectPublicIdentityBytes
import com.voria.umsh.features.remotemanagement.ValueFormats
import com.voria.umsh.services.mobilecore.AppLog
import com.voria.umsh.services.radio.AdministeredPushes
import com.voria.umsh.services.radio.AdministeredSession
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map

/**
 * The device device setup holds an administrative session to, while it
 * holds one: what [com.voria.umsh.features.remotemanagement.ManageTarget.Setup]
 * names (§2.3). The flow publishes it on the runtime once the device
 * attaches and withdraws it as the session ends, so a page naming it with
 * no flow open (after process death, or once the session ended) finds
 * nothing and closes.
 *
 * Every management lease opened on it shares the core's one engine for the
 * driver; the device's pushes go to the newest one still open.
 */
class SetupDevice(
    val session: AdministeredSession,
    /** This phone's node key, as the setup and every lease were given it (null when it is unknown). */
    val phoneNodeKey: ByteArray?,
    /**
     * Manage device offers Save to Peers over it: only for Change a
     * device's settings (§3.8, board 3). A device set up under a goal is
     * saved from the result page, under the role it advertises.
     */
    val offersSaveToPeers: Boolean = false,
) {
    /**
     * The device's node address, from the key its session reports now;
     * null for a device with none, or one attached lazily that has not
     * reported it yet.
     */
    val address: String? get() = addressOf(session.device.value.deviceKeyHex)

    /** [address] as it changes. */
    val addresses: Flow<String?> = session.device.map { addressOf(it.deviceKeyHex) }.distinctUntilChanged()

    private val receivers = CopyOnWriteArrayList<MobileManagedDevice>()

    /**
     * Whether a Manage device page over this device is on the app's stack:
     * the shell says so, and the flow lets a Change a device's settings
     * device go once it leaves.
     */
    val managementShown = MutableStateFlow(false)

    init {
        session.forwardPushes(
            AdministeredPushes { pushes, dropped ->
                val receiver = receivers.lastOrNull() ?: return@AdministeredPushes
                try {
                    receiver.receivePushes(pushes, dropped)
                } catch (error: IllegalStateException) {
                    // Released between the read and the call.
                    AppLog.d(TAG, "setup: pushes dropped on a released lease")
                }
            },
        )
    }

    /** A lease opened on the device: it takes the device's pushes until [stopped]. */
    fun started(device: MobileManagedDevice) {
        receivers += device
    }

    /** The lease on [device] is released. */
    fun stopped(device: MobileManagedDevice) {
        receivers.remove(device)
    }

    private companion object {
        const val TAG = "umsh.setup"

        fun addressOf(keyHex: String?): String? = keyHex?.let { hex ->
            runCatching { inspectPublicIdentityBytes(ValueFormats.octets(hex.lowercase())).canonicalAddress }.getOrNull()
        }
    }
}
