package com.voria.umsh.features.devicesetup

import androidx.annotation.StringRes
import com.voria.umsh.R
import com.voria.umsh.core.MobileManagementProblem
import com.voria.umsh.core.MobileSetupProfile
import com.voria.umsh.core.MobileSetupProfileGap
import com.voria.umsh.core.MobileSetupRefusal
import com.voria.umsh.core.MobileSetupResult
import com.voria.umsh.core.MobileSetupSetting
import com.voria.umsh.services.radio.AdminFailure

/**
 * Device setup's words for what the core decides (iOS `DeviceSetupWords`),
 * as string resources: never display text from the core.
 */
object SetupWords {
    /** Why a device cannot serve the goal, under the list (board 2). */
    @StringRes
    fun refusal(refusal: MobileSetupRefusal): Int = when (refusal) {
        MobileSetupRefusal.NOT_REPORTED -> R.string.setup_refusal_not_reported
        MobileSetupRefusal.NO_DEVICE_IDENTITY -> R.string.setup_refusal_no_identity
        MobileSetupRefusal.NO_ADVERT_SCHEDULE -> R.string.setup_refusal_no_advert
        MobileSetupRefusal.CANNOT_FORWARD -> R.string.setup_refusal_cannot_forward
        MobileSetupRefusal.FORWARDING_UNREPORTED -> R.string.setup_refusal_forwarding_unreported
    }

    /** Why connecting to a device failed, or why its session did. */
    @StringRes
    fun failure(failure: AdminFailure): Int = when (failure) {
        AdminFailure.PairingRequired -> R.string.pairing_removed
        AdminFailure.BluetoothUnavailable -> R.string.bluetooth_unavailable
        AdminFailure.IsCompanion -> R.string.setup_failure_companion
        AdminFailure.OperationInProgress -> R.string.setup_failure_in_progress
        AdminFailure.UnrecognizedAnswer -> R.string.radio_problem_unrecognized_answer
        AdminFailure.IncompatibleProtocol -> R.string.setup_failure_incompatible
        AdminFailure.RadioNotFound, AdminFailure.TimedOut, is AdminFailure.Rejected, is AdminFailure.Refused -> R.string.connect_failed
    }

    /** The device saved, then reported [setting] back differently (board 7). */
    @StringRes
    fun reportedDifferently(setting: MobileSetupSetting): Int = when (setting) {
        MobileSetupSetting.RADIO_SWITCH -> R.string.setup_differs_radio_switch
        MobileSetupSetting.FREQUENCY -> R.string.setup_differs_frequency
        MobileSetupSetting.BANDWIDTH -> R.string.setup_differs_bandwidth
        MobileSetupSetting.SPREADING_FACTOR -> R.string.setup_differs_spreading_factor
        MobileSetupSetting.CODING_RATE -> R.string.setup_differs_coding_rate
        MobileSetupSetting.TRANSMIT_LIMIT -> R.string.setup_differs_transmit_limit
        MobileSetupSetting.ADVERTISED_ROLE -> R.string.setup_differs_role
        MobileSetupSetting.MOBILITY -> R.string.setup_differs_mobility
        MobileSetupSetting.DISCOVERABILITY -> R.string.setup_differs_discoverability
        MobileSetupSetting.FORWARDING_POLICY -> R.string.setup_differs_forwarding
        MobileSetupSetting.MESH_CORE_FORWARDING -> R.string.setup_differs_meshcore
        MobileSetupSetting.TIME_ZONE -> R.string.setup_differs_time_zone
        MobileSetupSetting.CLOCK_FORMAT -> R.string.setup_differs_clock_format
        MobileSetupSetting.POSITIONING -> R.string.setup_differs_positioning
        MobileSetupSetting.ANNOUNCEMENTS -> R.string.setup_differs_announcements
    }

    /** A value the form would write that the device cannot take, for a setting with no row of its own to show it under. */
    @StringRes
    fun cannotBeSet(setting: MobileSetupSetting): Int = when (setting) {
        MobileSetupSetting.RADIO_SWITCH -> R.string.setup_cannot_radio_switch
        MobileSetupSetting.FREQUENCY -> R.string.setup_cannot_frequency
        MobileSetupSetting.BANDWIDTH -> R.string.setup_cannot_bandwidth
        MobileSetupSetting.SPREADING_FACTOR -> R.string.setup_cannot_spreading_factor
        MobileSetupSetting.CODING_RATE -> R.string.setup_cannot_coding_rate
        MobileSetupSetting.TRANSMIT_LIMIT -> R.string.setup_cannot_transmit_limit
        MobileSetupSetting.ADVERTISED_ROLE -> R.string.setup_cannot_role
        MobileSetupSetting.MOBILITY -> R.string.setup_cannot_mobility
        MobileSetupSetting.DISCOVERABILITY -> R.string.setup_cannot_discoverability
        MobileSetupSetting.FORWARDING_POLICY -> R.string.setup_cannot_forwarding
        MobileSetupSetting.MESH_CORE_FORWARDING -> R.string.setup_cannot_meshcore
        MobileSetupSetting.TIME_ZONE -> R.string.setup_cannot_time_zone
        MobileSetupSetting.CLOCK_FORMAT -> R.string.setup_cannot_clock_format
        MobileSetupSetting.POSITIONING -> R.string.setup_cannot_positioning
        MobileSetupSetting.ANNOUNCEMENTS -> R.string.setup_cannot_announcements
    }

    /**
     * The dialog body for an apply that did not land as asked ("Check the
     * device"): the setting read back differently, or how the write went.
     * Null for an outcome with nothing to say (success has its own page).
     */
    @StringRes
    fun status(outcome: SetupOutcome): Int? = when (outcome) {
        is SetupOutcome.Done -> null
        is SetupOutcome.ReportedDifferently -> reportedDifferently(outcome.setting)
        is SetupOutcome.Failed -> status(outcome.result)
    }

    @StringRes
    fun status(result: MobileSetupResult): Int? = when (result) {
        is MobileSetupResult.NotApplied -> notApplied(result.problem)
        is MobileSetupResult.NotVerified -> R.string.setup_status_not_verified
        is MobileSetupResult.AdministratorsNotApplied -> R.string.setup_status_administrators
        is MobileSetupResult.ReportedDifferently -> reportedDifferently(result.setting)
        is MobileSetupResult.Interrupted ->
            if (result.configured) R.string.setup_status_interrupted_configured else R.string.setup_status_interrupted
        is MobileSetupResult.Configured, MobileSetupResult.Invalid, MobileSetupResult.Cancelled, MobileSetupResult.Skipped -> null
    }

    /** Why the configuration did not land, without accusing the device of something it did not do. */
    @StringRes
    private fun notApplied(problem: MobileManagementProblem): Int = when (problem) {
        MobileManagementProblem.NoAnswer -> R.string.setup_status_no_answer
        MobileManagementProblem.RadioBusy -> R.string.setup_status_busy
        MobileManagementProblem.Unreadable -> R.string.setup_status_unreadable
        MobileManagementProblem.NoRadio, MobileManagementProblem.Unreachable -> R.string.setup_status_unreachable
        is MobileManagementProblem.Refused -> R.string.setup_status_refused
        MobileManagementProblem.NotBuilt, MobileManagementProblem.InvalidRequest -> R.string.setup_status_not_built
        MobileManagementProblem.Unsupported -> R.string.setup_status_unsupported
        else -> R.string.setup_status_other
    }

    /** The radio profile row's subtitle: where the profile came from, or the choice still owed. */
    fun profileLine(profile: MobileSetupProfile?, chosen: Boolean): ProfileLine? = when (profile) {
        null -> null
        is MobileSetupProfile.Copied -> profile.companionName?.let { ProfileLine(R.string.setup_radio_copied_from, it) }
            ?: ProfileLine(R.string.setup_radio_copied)
        is MobileSetupProfile.MustChoose -> if (chosen) {
            ProfileLine(R.string.setup_radio_chosen)
        } else {
            ProfileLine(
                when (profile.gap) {
                    MobileSetupProfileGap.NO_COMPANION -> R.string.setup_radio_choose_no_companion
                    MobileSetupProfileGap.COMPANION_HAS_NO_MODEM_PROFILE -> R.string.setup_radio_choose_companion_unreported
                    MobileSetupProfileGap.DEVICE_MODEM_UNREPORTED -> R.string.setup_radio_choose_device_unreported
                },
                problem = true,
            )
        }
        is MobileSetupProfile.LeftAsFound -> ProfileLine(
            when (profile.gap) {
                MobileSetupProfileGap.NO_COMPANION -> R.string.setup_radio_kept_no_companion
                MobileSetupProfileGap.COMPANION_HAS_NO_MODEM_PROFILE -> R.string.setup_radio_kept_companion_unreported
                MobileSetupProfileGap.DEVICE_MODEM_UNREPORTED -> R.string.setup_radio_kept_device_unreported
            },
        )
    }

    /** A profile line: [id] with [arg] filled in, in the error color when a choice is owed. */
    data class ProfileLine(@StringRes val id: Int, val arg: String? = null, val problem: Boolean = false)
}
