package com.voria.umsh.features.remotemanagement

import com.voria.umsh.core.MobileRefusal
import com.voria.umsh.core.MobileRefusalReason
import com.voria.umsh.core.MobileWifiRefusal
import com.voria.umsh.core.MobileWifiStep
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class WifiSecurityChoiceTest {
    /** Only a SecurityUnsupported that names a weaker mode steps the picker down. */
    @Test
    fun aRefusalStepsDownOnlyToTheWeakerModeItNames() {
        assertEquals(2, WifiSecurityChoice.stepDown(MobileWifiRefusal.SecurityUnsupported(3u, 2u)))
        assertNull(WifiSecurityChoice.stepDown(MobileWifiRefusal.SecurityUnsupported(3u, null)))
        assertNull(WifiSecurityChoice.stepDown(MobileWifiRefusal.CredentialRejected))
        assertNull(WifiSecurityChoice.stepDown(MobileWifiRefusal.NoRoom))
        assertNull(WifiSecurityChoice.stepDown(MobileWifiRefusal.Other(MobileWifiStep.STORE, MobileRefusal(MobileRefusalReason.BUSY, 6u))))
    }

    /** A step-down stands over the operator's earlier pick; their next pick clears it (the ViewModel's part). */
    @Test
    fun theStepDownComesFirstThenThePickThenTheStoredModeThenThePlan() {
        assertEquals(2, WifiSecurityChoice.chosen(steppedDown = 2, picked = 3, stored = 3, initial = 3))
        assertEquals(3, WifiSecurityChoice.chosen(steppedDown = null, picked = 3, stored = 1, initial = 2))
        assertEquals(1, WifiSecurityChoice.chosen(steppedDown = null, picked = null, stored = 1, initial = 3))
        assertEquals(3, WifiSecurityChoice.chosen(steppedDown = null, picked = null, stored = null, initial = 3))
        assertEquals(2, WifiSecurityChoice.chosen(steppedDown = null, picked = null, stored = null, initial = null))
    }
}
