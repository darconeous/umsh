package com.voria.umsh.features.remotemanagement

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** An SSID shows as text only where every octet of it is text (iOS `WifiNameLabel.readableText`). */
class SsidTextTest {
    @Test
    fun textReadsAsText() {
        assertEquals("Field Office", SsidText.readable("Field Office".toByteArray()))
        assertEquals("Café ☕", SsidText.readable("Café ☕".toByteArray()))
    }

    @Test
    fun anythingElseIsNotText() {
        assertNull("empty", SsidText.readable(ByteArray(0)))
        assertNull("invalid UTF-8", SsidText.readable(byteArrayOf(0x41, 0xC3.toByte())))
        assertNull("a line break", SsidText.readable("Barn\nGuest".toByteArray()))
        assertNull("a NUL", SsidText.readable(byteArrayOf(0x41, 0)))
        // A direction override renders as something other than what it says.
        assertNull("a direction override", SsidText.readable("Barn‮tseug".toByteArray()))
    }
}
