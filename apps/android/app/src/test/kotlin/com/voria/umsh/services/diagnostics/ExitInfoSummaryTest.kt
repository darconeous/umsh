package com.voria.umsh.services.diagnostics

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The native crash summary (P5-D39) from a real tombstone: an api36 AVD's,
 * the app sent SIGSEGV, trimmed to its leading fields and the crashing
 * thread's id, name and first 40 frames (`tombstone-sigsegv.pb`).
 */
class ExitInfoSummaryTest {
    private val tombstone: ByteArray =
        checkNotNull(javaClass.classLoader!!.getResourceAsStream("tombstone-sigsegv.pb")).use { it.readBytes() }

    @Test
    fun aTombstoneGivesTheSignalTheThreadAndItsFrames() {
        val crash = checkNotNull(NativeCrash.parse(tombstone, pid = 7809, timeMs = 1_000L))
        assertEquals("signal 11 (SIGSEGV), code 0 (SI_USER)", crash.signal)
        assertNull(crash.abortMessage)
        assertEquals("thread 7809 (com.voria.umsh)", crash.thread)
        assertEquals(NativeCrash.MAX_FRAMES, crash.frames.size)
        assertEquals(
            "#00 pc 00000000000d5188 /apex/com.android.runtime/lib64/bionic/libc.so (__epoll_pwait+8) " +
                "BuildId: 2445fc73ede03b9536eef49355aff375",
            crash.frames[0],
        )
    }

    @Test
    fun theSummaryIsLogLinesOfItsOwnTag() {
        val entries = checkNotNull(NativeCrash.parse(tombstone, pid = 7809, timeMs = 1_000L)).entries()
        assertEquals(2 + NativeCrash.MAX_FRAMES, entries.size)
        assertEquals("native crash: signal 11 (SIGSEGV), code 0 (SI_USER)", entries[0].message)
        assertTrue(entries.all { it.tag == NativeCrash.TAG && it.pid == 7809 && it.timeMs == 1_000L && it.level.isError })
    }

    /** A field appended to a message merges into it: an abort message, as `abort()` with one leaves. */
    @Test
    fun anAbortMessageIsKeptAndBounded() {
        val message = "assertion failed: ".repeat(60)
        val crash = checkNotNull(NativeCrash.parse(tombstone + field(14, message.toByteArray()), 1, 0))
        val kept = checkNotNull(crash.abortMessage)
        assertEquals(NativeCrash.MAX_TEXT, kept.length)
        assertTrue(kept.endsWith("…"))
    }

    @Test
    fun aTruncatedTombstoneStillGivesItsFirstFields() {
        // Cut inside the threads: the signal, before it, survives.
        val crash = checkNotNull(NativeCrash.parse(tombstone.copyOf(tombstone.size - 100), 1, 0))
        assertEquals("signal 11 (SIGSEGV), code 0 (SI_USER)", crash.signal)
        assertNull(crash.thread)
    }

    /** Another thread is never shown as the crash's, when the crashing thread's entry was lost. */
    @Test
    fun onlyTheCrashingThreadIsShown() {
        // `threads` entry: key 7810, a thread of id 7810 named "other".
        val other = field(2, varint((1 shl 3).toLong()) + varint(7810) + field(2, "other".toByteArray()))
        val entry = field(16, varint((1 shl 3).toLong()) + varint(7810) + other)
        // Tid 7809 crashed with SIGSEGV; its own entry is missing.
        val lost = varint((6 shl 3).toLong()) + varint(7809) + field(10, varint((1 shl 3).toLong()) + varint(11)) + entry
        val crash = checkNotNull(NativeCrash.parse(lost, 1, 0))
        assertTrue(crash.signal!!.startsWith("signal 11"))
        assertNull(crash.thread)
        assertTrue(crash.frames.isEmpty())
        // With the crashing thread's entry whole, that thread is still the one shown.
        assertEquals("thread 7809 (com.voria.umsh)", NativeCrash.parse(tombstone + entry, 1, 0)?.thread)
    }

    @Test
    fun whatIsNoTombstoneGivesNothing() {
        assertNull(NativeCrash.parse(ByteArray(0), 1, 0))
        assertNull(NativeCrash.parse("not a tombstone at all".toByteArray(), 1, 0))
    }

    private fun field(number: Int, value: ByteArray): ByteArray = varint((number shl 3 or 2).toLong()) + varint(value.size.toLong()) + value

    private fun varint(value: Long): ByteArray {
        val out = mutableListOf<Byte>()
        var rest = value
        while (true) {
            val low = (rest and 0x7F).toInt()
            rest = rest ushr 7
            if (rest == 0L) {
                out += low.toByte()
                return out.toByteArray()
            }
            out += (low or 0x80).toByte()
        }
    }
}
