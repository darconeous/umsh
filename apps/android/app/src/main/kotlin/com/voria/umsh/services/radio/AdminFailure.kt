package com.voria.umsh.services.radio

import com.voria.umsh.core.MobileException
import com.voria.umsh.core.MobileRadioException
import com.voria.umsh.core.MobileRadioProblem

/**
 * Why an administrative session did not attach, or failed once attached,
 * in the terms device setup acts on (iOS
 * `AdministrativeDeviceSession.connectionFailure` and `attachError`). A
 * missing pairing is a setup step, not a protocol incompatibility, and the
 * two lead the user somewhere different. Worded where it is shown.
 */
sealed interface AdminFailure {
    /**
     * The device and this phone have no usable pairing: it refused this
     * phone's keys or the bond, Android's access to it was removed, or
     * nothing answered at the address its pairing window advertised. Its
     * pairing window has to be opened.
     */
    data object PairingRequired : AdminFailure

    /** The phone's Bluetooth is off, unauthorized or missing. */
    data object BluetoothUnavailable : AdminFailure

    /** The device went or never answered: lost, out of range, or over its budget. */
    data object RadioNotFound : AdminFailure

    /** The device answered, but not as a UMSH device this app can manage. */
    data object IncompatibleProtocol : AdminFailure

    /** The device is this phone's companion radio, never administered over a second link. */
    data object IsCompanion : AdminFailure

    /** The driver is busy with another exchange, or another session is open. */
    data object OperationInProgress : AdminFailure

    /** The device stopped answering partway through: whether it acted is unknown. */
    data object TimedOut : AdminFailure

    /** The device answered in a form this app does not understand. */
    data object UnrecognizedAnswer : AdminFailure

    /** The device refused what the attach asked: [problem] is a `MobileRadioProblem.OperationRejected`. */
    data class Rejected(val problem: MobileRadioProblem) : AdminFailure

    /** The core refused the request before the device saw it. */
    data class Refused(val error: MobileException) : AdminFailure

    companion object {
        /** A failed link: what the driver's state or `LinkFailed` reports. */
        fun of(problem: MobileRadioProblem?): AdminFailure {
            problem ?: return RadioNotFound
            return when (problem) {
                is MobileRadioProblem.Transport -> transport(problem)
                MobileRadioProblem.SynchronizationStalled, MobileRadioProblem.Disconnected -> RadioNotFound
                else -> IncompatibleProtocol
            }
        }

        /** Why `attached()` (or another call on the driver) threw. */
        fun of(error: MobileRadioException): AdminFailure = when (error) {
            is MobileRadioException.LinkFailed -> of(error.problem)
            is MobileRadioException.Stopped, is MobileRadioException.RadioUnavailable -> RadioNotFound
            is MobileRadioException.OperationInProgress -> OperationInProgress
            is MobileRadioException.OperationRejected ->
                Rejected(MobileRadioProblem.OperationRejected(error.operation, error.statusCode, error.statusName))
            is MobileRadioException.UnrecognizedAnswer -> UnrecognizedAnswer
            is MobileRadioException.TimedOut -> TimedOut
            is MobileRadioException.Refused -> Refused(error.error)
            // An administrative session never claims, so identity and
            // takeover refusals cannot arise; with the rest, the device is
            // not one this app can manage.
            is MobileRadioException.IdentityUnavailable,
            is MobileRadioException.TakeoverNotAllowed,
            is MobileRadioException.IncompatibleProtocol,
            is MobileRadioException.Unsupported,
            is MobileRadioException.DeviceFull,
            is MobileRadioException.InvalidArgument,
            -> IncompatibleProtocol
        }

        private fun transport(problem: MobileRadioProblem.Transport): AdminFailure = when (problem.domain) {
            RadioTransportProblem.DOMAIN -> when (RadioTransportProblem.of(problem)) {
                // Android's own pairing failures: the keys or the bond
                // refused, and nothing at the pairing window's address.
                RadioTransportProblem.AccessRemoved,
                RadioTransportProblem.AttachmentRefused,
                RadioTransportProblem.NoRadioFound,
                -> PairingRequired
                RadioTransportProblem.BluetoothUnauthorized,
                RadioTransportProblem.BluetoothUnsupported,
                RadioTransportProblem.BluetoothOff,
                RadioTransportProblem.BluetoothResetting,
                RadioTransportProblem.BluetoothStarting,
                RadioTransportProblem.BluetoothUnavailable,
                -> BluetoothUnavailable
                RadioTransportProblem.LinkLost,
                RadioTransportProblem.ConnectionFailed,
                RadioTransportProblem.ConnectionIncomplete,
                null,
                -> RadioNotFound
                else -> IncompatibleProtocol
            }
            RadioGatt.GATT_DOMAIN -> when (problem.code.toInt()) {
                RadioGatt.GATT_INSUFFICIENT_AUTHENTICATION, RadioGatt.GATT_INSUFFICIENT_ENCRYPTION -> PairingRequired
                in BleRadioLink.INVALIDATING -> RadioNotFound
                else -> IncompatibleProtocol
            }
            else -> IncompatibleProtocol
        }
    }
}

/** An [AdminFailure], thrown where a suspending call cannot return one. */
class AdminFailureException(val failure: AdminFailure) : Exception(failure.toString())
