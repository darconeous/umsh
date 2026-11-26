package com.voria.umsh.services.radio

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * The device the one open administrative session holds, by address
 * (uppercase), process-wide. While it is held, nothing makes it the
 * companion: Choose a radio leaves it out (associated and pairing-window
 * rows alike), and [HostRadioConnector] refuses it. A second GATT client
 * to it would claim the device mid-setup. Android's companion never sweeps
 * GATT clients, so this guard stands where iOS's `AdminSessionRegistry`
 * does.
 */
class AdministeredNow {
    private val held = MutableStateFlow<String?>(null)

    val address: StateFlow<String?> = held.asStateFlow()

    fun holds(address: String): Boolean = held.value == address.uppercase()

    /** Hold [address] for a session; false while another session holds one. */
    fun claim(address: String): Boolean = held.compareAndSet(null, address.uppercase())

    /** Let [address] go, if it is the one held. */
    fun release(address: String) {
        held.compareAndSet(address.uppercase(), null)
    }
}
