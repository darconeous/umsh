package com.voria.umsh.services.radio

import com.voria.umsh.core.MobileRadioException
import com.voria.umsh.core.MobileRadioProblem
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * An administered link fails with the error its setup step needs (iOS
 * `anAdministeredLinkFailsWithTheErrorItsSetupStepNeeds`): a missing
 * pairing is a setup step, not a protocol incompatibility.
 */
class AdminFailureTest {
    @Test
    fun anAdministeredLinkFailsWithTheErrorItsSetupStepNeeds() {
        val unpaired = MobileRadioProblem.Transport(RadioGatt.GATT_DOMAIN, RadioGatt.GATT_INSUFFICIENT_ENCRYPTION.toLong())
        assertEquals("A missing pairing is a setup step", AdminFailure.PairingRequired, AdminFailure.of(unpaired))
        assertEquals(
            "Access removed in Settings is a setup step",
            AdminFailure.PairingRequired,
            AdminFailure.of(RadioTransportProblem.AccessRemoved.problem),
        )
        assertEquals(AdminFailure.BluetoothUnavailable, AdminFailure.of(RadioTransportProblem.BluetoothOff.problem))
        for (gone in listOf(
            null,
            RadioTransportProblem.LinkLost.problem,
            RadioTransportProblem.ConnectionIncomplete.problem,
            MobileRadioProblem.SynchronizationStalled,
        )) {
            assertEquals("radio not found for $gone", AdminFailure.RadioNotFound, AdminFailure.of(gone))
        }
        for (broken in listOf(MobileRadioProblem.InvalidFrame, RadioTransportProblem.ServiceMissing.problem)) {
            assertEquals("incompatible for $broken", AdminFailure.IncompatibleProtocol, AdminFailure.of(broken))
        }
    }

    /** Android's own pairing failures: keys or bond refused, and nothing at the window's address. */
    @Test
    fun androidsPairingFailuresAreASetupStep() {
        assertEquals(AdminFailure.PairingRequired, AdminFailure.of(RadioTransportProblem.AttachmentRefused.problem))
        assertEquals(AdminFailure.PairingRequired, AdminFailure.of(RadioTransportProblem.NoRadioFound.problem))
        assertEquals(AdminFailure.RadioNotFound, AdminFailure.of(RadioTransportProblem.ConnectionFailed.problem))
        assertEquals(AdminFailure.RadioNotFound, AdminFailure.of(BleRadioLink.gattProblem(133)))
        assertEquals(
            AdminFailure.BluetoothUnavailable,
            AdminFailure.of(RadioTransportProblem.BluetoothUnauthorized.problem),
        )
    }

    /** What `attached()` throws, in the same terms. */
    @Test
    fun anAttachErrorIsMappedThroughItsProblem() {
        assertEquals(
            AdminFailure.BluetoothUnavailable,
            AdminFailure.of(MobileRadioException.LinkFailed(RadioTransportProblem.BluetoothOff.problem)),
        )
        assertEquals(AdminFailure.RadioNotFound, AdminFailure.of(MobileRadioException.LinkFailed(null)))
        assertEquals(AdminFailure.RadioNotFound, AdminFailure.of(MobileRadioException.Stopped()))
        assertEquals(AdminFailure.TimedOut, AdminFailure.of(MobileRadioException.TimedOut()))
        assertEquals(AdminFailure.IncompatibleProtocol, AdminFailure.of(MobileRadioException.Unsupported()))
        assertEquals(
            AdminFailure.Rejected(MobileRadioProblem.OperationRejected("attach", 3u, "UNIMPLEMENTED")),
            AdminFailure.of(MobileRadioException.OperationRejected("attach", 3u, "UNIMPLEMENTED")),
        )
    }
}
