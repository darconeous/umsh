package com.voria.umsh.services.diagnostics

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * `logcat -B`'s binary entries, from fixed bytes: the fields, the tag filter
 * and the cap (P4-D15); and a `logcat` that hangs or fails is a failure,
 * never a cancellation, so Diagnostics shows the log as unreadable.
 */
class SystemLogReaderTest {
    /** The bytes `logcat -B` writes for one entry: a [headerSize]-byte header, then priority, tag and message. */
    private fun entry(
        timeMs: Long,
        pid: Int,
        priority: Int,
        tag: String,
        message: String,
        headerSize: Int = 28,
    ): ByteArray {
        val payload = ByteArrayOutputStream().apply {
            write(priority)
            write(tag.toByteArray(Charsets.UTF_8))
            write(0)
            write(message.toByteArray(Charsets.UTF_8))
            write(0)
        }.toByteArray()
        val header = ByteBuffer.allocate(maxOf(headerSize, 20)).order(ByteOrder.LITTLE_ENDIAN)
            .putShort(payload.size.toShort())
            .putShort(if (headerSize == 20) 0 else headerSize.toShort())
            .putInt(pid)
            .putInt(pid + 1)
            .putInt((timeMs / 1_000).toInt())
            .putInt(((timeMs % 1_000) * 1_000_000 + 999).toInt())
        if (headerSize >= 28) header.putInt(4).putInt(10_123)
        return header.array() + payload
    }

    private fun parse(vararg entries: ByteArray, limit: Int = SystemLogReader.entryLimit) =
        SystemLogReader.parse(entries.fold(ByteArray(0)) { all, one -> all + one }.inputStream(), limit)

    @Test
    fun eachEntryKeepsItsTimePidLevelTagAndMessage() {
        val read = parse(
            entry(1_795_558_271_123, 4_211, 4, "umsh.radio", "attached"),
            entry(1_795_558_300_000, 4_211, 6, "umsh.core", "umsh_mobile_core::radio_driver: the link dropped"),
            entry(1_795_558_301_000, 3_990, 7, "AndroidRuntime", "FATAL EXCEPTION: main\nProcess: com.voria.umsh, PID: 3990\n"),
        )
        assertEquals(
            listOf(
                LogEntry(0, 1_795_558_271_123, 4_211, LogEntry.Level.Info, "umsh.radio", "attached"),
                LogEntry(1, 1_795_558_300_000, 4_211, LogEntry.Level.Error, "umsh.core", "umsh_mobile_core::radio_driver: the link dropped"),
                LogEntry(2, 1_795_558_301_000, 3_990, LogEntry.Level.Fatal, "AndroidRuntime", "FATAL EXCEPTION: main\nProcess: com.voria.umsh, PID: 3990"),
            ),
            read,
        )
    }

    @Test
    fun onlyTheAppsTagsAndTheRuntimesAreRead() {
        val read = parse(
            entry(1_000, 1, 4, "umsh.map", "kept"),
            entry(2_000, 1, 4, "BluetoothGatt", "connect() - device: 4F:2A:…"),
            entry(3_000, 1, 5, "StrictMode", "policy violation"),
            entry(4_000, 1, 3, "umsh", "no dot: not ours"),
            entry(5_000, 1, 6, "AndroidRuntime", "kept too"),
        )
        assertEquals(listOf("umsh.map", "AndroidRuntime"), read.map { it.tag })
        assertEquals(listOf(0, 1), read.map { it.id })
        assertTrue(SystemLogReader.isRead("umsh.core"))
        assertFalse(SystemLogReader.isRead("bt_btif"))
    }

    @Test
    fun theCapKeepsTheNewestNumberedOldestFirst() {
        val entries = (0 until 10).map { entry(it * 1_000L, 1, 4, "umsh.test", "line $it") }.toTypedArray()
        assertEquals((7 until 10).map { "line $it" }, parse(*entries, limit = 3).map { it.message })
        assertEquals(listOf(0, 1, 2), parse(*entries, limit = 3).map { it.id })
        assertEquals(10, parse(*entries, limit = 20).size)
        assertTrue(parse(*entries, limit = 0).isEmpty())
        assertEquals(2_000, SystemLogReader.entryLimit)
    }

    @Test
    fun theHeaderSizeIsWhatTheEntrySays() {
        // Version 3's 24-byte header and version 1's 20 (no size, padding there) read as version 4's.
        val read = parse(
            entry(1_000, 7, 4, "umsh.a", "v4"),
            entry(2_000, 7, 4, "umsh.b", "v3", headerSize = 24),
            entry(3_000, 7, 4, "umsh.c", "v1", headerSize = 20),
        )
        assertEquals(listOf("v4", "v3", "v1"), read.map { it.message })
        assertEquals(listOf(1_000L, 2_000L, 3_000L), read.map { it.timeMs })
    }

    @Test
    fun aTruncatedLastEntryIsDropped() {
        val whole = entry(1_000, 1, 4, "umsh.a", "whole")
        val cut = entry(2_000, 1, 4, "umsh.b", "cut short").let { it.copyOf(it.size - 4) }
        assertEquals(listOf("whole"), parse(whole, cut).map { it.message })
        assertTrue(parse(ByteArray(5)).isEmpty())
    }

    @Test
    fun levelsAreAndroidsPriorities() {
        assertEquals(
            listOf("verbose", "debug", "info", "warn", "error", "fatal"),
            (2..7).map { LogEntry.Level.of(it).word },
        )
        assertTrue(LogEntry.Level.Error.isError)
        assertTrue(LogEntry.Level.Fatal.isError)
        assertFalse(LogEntry.Level.Warn.isError)
        assertFalse(LogEntry.Level.Info.isError)
    }

    /** What [SystemLogReader.read] threw running [command], or null when it returned. */
    private fun failure(command: List<String>, timeoutMs: Long = 5_000): Throwable? = runBlocking {
        try {
            SystemLogReader(command, timeoutMs).read()
            null
        } catch (thrown: Throwable) {
            thrown
        }
    }

    @Test
    fun aLogcatThatDoesNotAnswerInTimeFailsWithoutCanceling() {
        val started = System.nanoTime()
        val thrown = failure(listOf("sleep", "30"), timeoutMs = 200)
        assertTrue("$thrown", thrown is IOException)
        assertFalse(thrown is CancellationException)
        // The process was ended, not waited out.
        assertTrue((System.nanoTime() - started) / 1_000_000 < 10_000)
    }

    @Test
    fun aLogcatThatFailsHavingWrittenNothingFails() {
        val thrown = failure(listOf("sh", "-c", "exit 1"))
        assertTrue("$thrown", thrown is IOException)
    }

    @Test
    fun aLogcatThatExitsCleanlyWithNothingIsAnEmptyLog() = runBlocking {
        assertEquals(emptyList<LogEntry>(), SystemLogReader(listOf("true")).read())
    }

    @Test
    fun aCommandThatWillNotRunFails() {
        val thrown = failure(listOf("/nonexistent/logcat"))
        if (thrown !is IOException) fail("$thrown")
    }
}
