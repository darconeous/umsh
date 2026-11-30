package com.voria.umsh.features.remotemanagement

import com.voria.umsh.core.MobileRadioPhase
import com.voria.umsh.core.SavedSnapshotRecord
import com.voria.umsh.core.UlcpHostOwnership
import com.voria.umsh.services.radio.RadioProvisioning
import com.voria.umsh.services.radio.RadioSnapshot
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A companion page waits, before its first read, for what offers it
 * (D-4): never for host state, which a radio that refuses or withholds
 * its host key never settles as this phone's (§3.5).
 */
class ManageTargetTest {
    private val target = ManageTarget.Radio("link")

    private val provisioning = RadioProvisioning(
        deviceModel = "SenseCAP T1000-E",
        frequencyKhz = 910_525,
        transmitPowerDbm = 22,
        bandwidthHz = 62_500,
        spreadingFactor = 7,
        codingRateDenominator = 5,
        dutyCycleNow = 0,
        dutyCycleLimit = 6_553,
        saved = SavedSnapshotRecord.CURRENT,
        hasHostFiltering = true,
        filterCount = 0,
        hostChannelCount = 0,
        hostPeerCount = 0,
        queuedFrames = 0,
        droppedFrames = 0,
        autoAck = true,
        supportsDeviceIdentity = true,
        supportsReboot = true,
    )

    private fun radio(
        phase: MobileRadioPhase = MobileRadioPhase.ATTACHED,
        host: UlcpHostOwnership = UlcpHostOwnership.OURS,
        linkId: String? = "link",
        provisioning: RadioProvisioning? = this.provisioning,
    ) = RadioSnapshot(
        phase = phase,
        name = "T1000-E 4F2A",
        linkId = linkId,
        host = host,
        batteryPercent = null,
        batteryMillivolts = null,
        charge = null,
        batteryReadAtMs = null,
        problem = null,
        carriesThisPhone = phase == MobileRadioPhase.ATTACHED && host == UlcpHostOwnership.OURS,
        provisioning = provisioning,
    )

    @Test
    fun anAttachedRadioIsManagedWhoeverHostsIt() {
        for (host in UlcpHostOwnership.entries) {
            assertTrue("host $host", target.isOfferedBy(radio(host = host)))
        }
    }

    @Test
    fun aRadioNotYetManageableIsWaitedFor() {
        assertFalse(target.isOfferedBy(null))
        assertFalse(target.isOfferedBy(radio(phase = MobileRadioPhase.CONFIGURING)))
        assertFalse(target.isOfferedBy(radio(provisioning = null)))
        assertFalse(target.isOfferedBy(radio(linkId = "another")))
    }
}
