package com.voria.umsh.services.regions

import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class RegionDatabaseCopyTest {
    @get:Rule val temp = TemporaryFolder()

    /** A bundled database whose bytes and stamp a test sets, counting how often it is read. */
    private class Bundled(var stamp: String?, var bytes: ByteArray) : RegionDatabaseSource {
        var reads = 0

        /** Fail partway through the next read, as a process killed mid-copy would leave it. */
        var cutOff = false

        override fun stamp(): String? = stamp

        override fun open(): InputStream {
            reads++
            if (!cutOff) return ByteArrayInputStream(bytes)
            cutOff = false
            return object : InputStream() {
                private var given = 0

                override fun read(): Int {
                    if (given >= bytes.size / 2) throw IOException("cut off")
                    return bytes[given++].toInt() and 0xFF
                }
            }
        }
    }

    private fun directory() = File(temp.root, "regions")

    @Test
    fun copiesOnceAndAgainOnlyWhenTheStampChanges() {
        val bundled = Bundled("aaaa", ByteArray(4_096) { it.toByte() })
        val copy = RegionDatabaseCopy(bundled, directory())

        val file = copy.ensure()!!
        assertArrayEquals(bundled.bytes, file.readBytes())
        assertEquals("aaaa", File(directory(), RegionDatabaseCopy.STAMP).readText())
        assertEquals(1, bundled.reads)

        // Another start of the same build reads nothing.
        assertEquals(file, RegionDatabaseCopy(bundled, directory()).ensure())
        assertEquals(1, bundled.reads)

        // An update that carries a new database replaces the copy.
        bundled.stamp = "bbbb"
        bundled.bytes = ByteArray(2_048) { (it * 3).toByte() }
        assertArrayEquals(bundled.bytes, RegionDatabaseCopy(bundled, directory()).ensure()!!.readBytes())
        assertEquals(2, bundled.reads)
        assertEquals("bbbb", File(directory(), RegionDatabaseCopy.STAMP).readText())
    }

    @Test
    fun aCopyCutOffIsMadeAgainNotOpened() {
        val bundled = Bundled("aaaa", ByteArray(4_096) { it.toByte() })
        RegionDatabaseCopy(bundled, directory()).ensure()
        bundled.stamp = "bbbb"
        bundled.bytes = ByteArray(4_096) { (255 - it).toByte() }
        bundled.cutOff = true
        try {
            RegionDatabaseCopy(bundled, directory()).ensure()
            fail("a copy that was cut off succeeded")
        } catch (_: IOException) {
        }
        assertFalse("no stamp says the old copy is current", File(directory(), RegionDatabaseCopy.STAMP).exists())

        val file = RegionDatabaseCopy(bundled, directory()).ensure()!!
        assertArrayEquals(bundled.bytes, file.readBytes())
        assertEquals("bbbb", File(directory(), RegionDatabaseCopy.STAMP).readText())
        assertEquals(listOf(RegionDatabaseCopy.DATABASE, RegionDatabaseCopy.STAMP).sorted(), directory().list()!!.filterNot { it.endsWith(".partial") }.sorted())
    }

    @Test
    fun aBuildWithNoDatabaseHasNoCopy() {
        val bundled = Bundled(null, ByteArray(0))
        assertNull(RegionDatabaseCopy(bundled, directory()).ensure())
        assertEquals(0, bundled.reads)
    }
}
