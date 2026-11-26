package com.voria.umsh.features.remotemanagement

import androidx.annotation.StringRes
import com.voria.umsh.R
import com.voria.umsh.core.MobileApplyWarning
import com.voria.umsh.core.MobileManagementLink
import com.voria.umsh.core.MobileWifiEntryProblem
import com.voria.umsh.core.MobileWifiRefusal
import com.voria.umsh.core.MobileWifiStep
import com.voria.umsh.core.wifiOfferedModes
import com.voria.umsh.services.mobilecore.ReasonText
import com.voria.umsh.services.radio.UlcpStatusText

/**
 * The connectivity pages' words for what a device reports in codes
 * (iOS `RemoteWifiScreen`, `RemoteNetworkScreen`, `RemoteBridgeScreen`,
 * `WifiRefusalText`, `WifiEntryProblemText`): Wi-Fi security modes, link
 * states and reasons, the join and edit refusals, IP and bridge states.
 * Every function here returns a resource and its arguments, so the JVM
 * tests check each one has words.
 */
object ConnectivityText {
    // --- Wi-Fi --------------------------------------------------------------

    /** What one `WIFI_SEC_*` code is called; "Mode 9" for one this app does not know. */
    fun security(code: Int): ReasonText = when (code) {
        0 -> ReasonText(R.string.manage_wifi_security_open)
        1 -> ReasonText(R.string.manage_wifi_security_enhanced_open)
        2 -> ReasonText(R.string.manage_wifi_security_wpa2)
        3 -> ReasonText(R.string.manage_wifi_security_wpa3)
        4 -> ReasonText(R.string.manage_wifi_security_wpa)
        5 -> ReasonText(R.string.manage_wifi_security_wep)
        6 -> ReasonText(R.string.manage_wifi_security_wpa2_enterprise)
        7 -> ReasonText(R.string.manage_wifi_security_wpa3_enterprise)
        8 -> ReasonText(R.string.manage_wifi_security_wpa3_enterprise_192)
        else -> ReasonText(R.string.manage_wifi_security_mode, listOf(code))
    }

    /**
     * A scan result's offered modes in one name: the strongest on offer,
     * the one the device would use. A device that could not tell says so
     * rather than reading as open (iOS `wifiOfferedSecurityName`).
     */
    fun offeredSecurity(modes: Int, strongest: (Int) -> Int? = ::strongestOffered): ReasonText =
        strongest(modes)?.let(::security) ?: ReasonText(R.string.manage_wifi_security_unknown)

    private fun strongestOffered(modes: Int): Int? = wifiOfferedModes(modes.toUShort()).firstOrNull()?.let { it.toInt() and 0xFF }

    /** A station's `WIFI_LINK_*` state. */
    @StringRes
    fun linkState(state: Int): Int = when (state) {
        0 -> R.string.manage_wifi_link_down
        1 -> R.string.manage_wifi_link_connecting
        2 -> R.string.manage_wifi_link_up
        else -> R.string.manage_wifi_link_unknown
    }

    /** Why the station is where it is (`WIFI_REASON_*`); null where there is nothing to say. */
    @StringRes
    fun linkReason(reason: Int): Int? = when (reason) {
        1 -> R.string.manage_wifi_reason_not_found
        2 -> R.string.manage_wifi_reason_wrong_password
        3 -> R.string.manage_wifi_reason_rejected
        4 -> R.string.manage_wifi_reason_lost
        5 -> R.string.manage_wifi_reason_unspecified
        else -> null
    }

    /** Why a network entry cannot be sent yet. */
    fun entryProblem(problem: MobileWifiEntryProblem): ReasonText = when (problem) {
        MobileWifiEntryProblem.SSID_EMPTY -> ReasonText(R.string.manage_wifi_entry_ssid_empty)
        MobileWifiEntryProblem.SSID_TOO_LONG -> ReasonText(R.string.manage_wifi_entry_ssid_too_long)
        MobileWifiEntryProblem.CREDENTIAL_REQUIRED -> ReasonText(R.string.manage_wifi_entry_credential_required)
        MobileWifiEntryProblem.CREDENTIAL_INVALID -> ReasonText(R.string.manage_wifi_entry_credential_invalid)
    }

    /**
     * Whether a problem is said while the operator types: the ones about
     * what was typed, not about what is still to come (iOS
     * `showsWhileTyping`). The others only keep Join from being tapped.
     */
    fun showsWhileTyping(problem: MobileWifiEntryProblem): Boolean = when (problem) {
        MobileWifiEntryProblem.SSID_TOO_LONG, MobileWifiEntryProblem.CREDENTIAL_INVALID -> true
        MobileWifiEntryProblem.SSID_EMPTY, MobileWifiEntryProblem.CREDENTIAL_REQUIRED -> false
    }

    /** Join network's sentence for a refusal. A step down names both modes. */
    fun joinRefusal(refusal: MobileWifiRefusal): ReasonText = when (refusal) {
        MobileWifiRefusal.NoRoom -> ReasonText(R.string.manage_wifi_refused_no_room)
        MobileWifiRefusal.CredentialRejected -> ReasonText(R.string.manage_wifi_refused_credential)
        is MobileWifiRefusal.SecurityUnsupported -> {
            val weaker = refusal.weaker
            if (weaker != null) {
                ReasonText(R.string.manage_wifi_refused_security_weaker, listOf(security(refusal.tried.toInt()), security(weaker.toInt())))
            } else {
                ReasonText(R.string.manage_wifi_refused_security, listOf(security(refusal.tried.toInt())))
            }
        }
        is MobileWifiRefusal.Other -> {
            val status = refusal.refusal.status
            when (refusal.step) {
                MobileWifiStep.STORE -> status?.let { ReasonText(R.string.manage_wifi_refused_store_status, listOf(UlcpStatusText.of(it))) }
                    ?: ReasonText(R.string.manage_wifi_refused_store)
                MobileWifiStep.TURN_ON -> status?.let { ReasonText(R.string.manage_wifi_refused_turn_on_status, listOf(UlcpStatusText.of(it))) }
                    ?: ReasonText(R.string.manage_wifi_refused_turn_on)
                MobileWifiStep.SELECT -> status?.let { ReasonText(R.string.manage_wifi_refused_select_status, listOf(UlcpStatusText.of(it))) }
                    ?: ReasonText(R.string.manage_wifi_refused_select)
            }
        }
    }

    /** Edit network's sentence for a refusal. */
    fun updateRefusal(refusal: MobileWifiRefusal): ReasonText = when (refusal) {
        MobileWifiRefusal.CredentialRejected -> ReasonText(R.string.manage_wifi_refused_credential)
        is MobileWifiRefusal.SecurityUnsupported -> ReasonText(R.string.manage_wifi_refused_security, listOf(security(refusal.tried.toInt())))
        is MobileWifiRefusal.Other -> refusal.refusal.status
            ?.let { ReasonText(R.string.manage_wifi_refused_change_status, listOf(UlcpStatusText.of(it))) }
            ?: ReasonText(R.string.manage_wifi_refused_change)
        MobileWifiRefusal.NoRoom -> ReasonText(R.string.manage_wifi_refused_change)
    }

    // --- IP and the local network --------------------------------------------

    /** What one `IP_*` family state is called (iOS `ipStateText`). */
    @StringRes
    fun ipState(code: Int?): Int = when (code) {
        null -> R.string.manage_value_not_read
        0 -> R.string.manage_ip_state_off
        1 -> R.string.manage_ip_state_no_link
        2 -> R.string.manage_ip_state_waiting
        3 -> R.string.manage_ip_state_ready
        4 -> R.string.manage_ip_state_conflict
        else -> R.string.manage_ip_state_unknown
    }

    /** The `IP_STATE` code for an address another device on the network already holds. */
    const val IP_STATE_CONFLICT = 4

    /** What `PROP_LAN_BEARER_STATE` is called (iOS `lanStateText`). */
    @StringRes
    fun lanState(code: Int?): Int = when (code) {
        0 -> R.string.manage_lan_state_off
        1 -> R.string.manage_lan_state_connected
        2 -> R.string.manage_lan_state_no_network
        else -> R.string.manage_value_not_read
    }

    // --- Bridge ---------------------------------------------------------------

    /** The bridge link's state (`PROP_BRIDGE_LINK`). */
    @StringRes
    fun bridgeState(code: Int?): Int = when (code) {
        0 -> R.string.manage_bridge_state_disabled
        1 -> R.string.manage_bridge_state_unconfigured
        2 -> R.string.manage_bridge_state_waiting
        3 -> R.string.manage_bridge_state_connecting
        4 -> R.string.manage_bridge_state_connected
        5 -> R.string.manage_bridge_state_retrying
        else -> R.string.manage_value_not_read
    }

    /** The bridge link's state code for a connection that is up. */
    const val BRIDGE_CONNECTED = 4

    /** Why the bridge link last failed; null when it gives none. */
    @StringRes
    fun bridgeReason(code: Int?): Int? = when (code) {
        1 -> R.string.manage_bridge_reason_resolve
        2 -> R.string.manage_bridge_reason_connect
        3 -> R.string.manage_bridge_reason_tls
        4 -> R.string.manage_bridge_reason_auth
        5 -> R.string.manage_bridge_reason_silent
        6 -> R.string.manage_bridge_reason_identity
        else -> null
    }

    // --- Apply warnings -------------------------------------------------------

    /**
     * The confirmation a review asks for before Apply (iOS's per-screen
     * `applyWarning`), as title and message resources; the title is also
     * the confirming button. Turning Bluetooth off is put in the terms of
     * the link it would strand: a session being set up over it, or the
     * radio this phone is using. Null for no warning.
     */
    fun warning(warning: MobileApplyWarning?, link: MobileManagementLink): Pair<Int, Int>? = when (warning) {
        null -> null
        MobileApplyWarning.STRANDS_RADIO -> R.string.manage_radio_warning_title to R.string.manage_radio_warning_body
        MobileApplyWarning.DISABLES_BLUETOOTH -> if (link == MobileManagementLink.ADMINISTRATIVE) {
            R.string.manage_bluetooth_end_session_title to R.string.manage_bluetooth_end_session_body
        } else {
            R.string.manage_bluetooth_disconnect_title to R.string.manage_bluetooth_disconnect_body
        }
        MobileApplyWarning.OPENS_PAIRING -> R.string.manage_bluetooth_pairing_title to R.string.manage_bluetooth_pairing_body
        MobileApplyWarning.DISABLES_WIFI -> R.string.manage_wifi_off_title to R.string.manage_wifi_off_body
        MobileApplyWarning.CHANGES_STATIC_ADDRESSING -> R.string.manage_network_static_title to R.string.manage_network_static_body
    }
}
