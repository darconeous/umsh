package com.voria.umsh.models

import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Test

/** The app's one hex writer: ASCII digits whatever the locale (P5b). */
class OctetsTest {
    private val bytes = byteArrayOf(0x02, 0x55, 0x4d, 0x00, 0xab.toByte(), 0xff.toByte())

    @Test
    fun hexIsTwoDigitsAByteInEitherCaseWithAnOptionalSeparator() {
        assertEquals("02554d00abff", hex(bytes))
        assertEquals("02554D00ABFF", hex(bytes, uppercase = true))
        assertEquals("02:55:4d:00:ab:ff", hex(bytes, separator = ":"))
        assertEquals("", hex(ByteArray(0)))
        assertEquals("02554d00abff", Octets(bytes).hex())
    }

    /** What `"%02x".format` wrote before: stored file names (the vault's) must not change. */
    @Test
    fun hexMatchesTheRootLocaleFormatEveryByte() {
        val every = ByteArray(256) { it.toByte() }
        assertEquals(every.joinToString("") { "%02x".format(Locale.ROOT, it) }, hex(every))
    }

    /** Under a locale with its own digits, hex stays ASCII. */
    @Test
    fun hexIgnoresTheDefaultLocale() {
        val saved = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("ar-EG-u-nu-arab"))
            assertEquals("02554d00abff", hex(bytes))
        } finally {
            Locale.setDefault(saved)
        }
    }
}
