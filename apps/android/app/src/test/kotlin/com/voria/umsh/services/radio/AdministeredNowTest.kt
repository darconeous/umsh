package com.voria.umsh.services.radio

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The one device an administrative session holds (P4c). Its uses are
 * tested where they act: Choose a radio's list in [BleScanSourceTest],
 * [HostRadioConnector]'s refusal and the connector's one-at-a-time in
 * [AdministrativeConnectorTest].
 */
class AdministeredNowTest {
    @Test
    fun oneDeviceIsHeldAtATimeWhateverTheCase() {
        val now = AdministeredNow()
        assertTrue(now.claim("c0:ff:ee:00:00:09"))
        assertEquals("C0:FF:EE:00:00:09", now.address.value)
        assertTrue(now.holds("C0:FF:EE:00:00:09"))
        assertFalse(now.claim("C0:FF:EE:00:00:0A"))
        // Letting go of another address changes nothing.
        now.release("C0:FF:EE:00:00:0A")
        assertTrue(now.holds("c0:ff:ee:00:00:09"))
        now.release("C0:FF:EE:00:00:09")
        assertNull(now.address.value)
        assertFalse(now.holds("C0:FF:EE:00:00:09"))
        assertTrue(now.claim("C0:FF:EE:00:00:0A"))
    }
}
