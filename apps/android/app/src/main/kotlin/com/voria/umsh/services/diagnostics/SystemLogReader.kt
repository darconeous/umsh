package com.voria.umsh.services.diagnostics

import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Reads this app's lines from the system log (P4-D15): everything of this
 * app's uid the system lets it read, including an earlier process's (so the
 * crash a user wants to share is there), limited to the app's and the
 * core's `umsh.*` tags and `AndroidRuntime`. Framework Bluetooth tags stay
 * out: they carry addresses.
 *
 * `logcat` writes binary entries (`-B`), so a message with newlines stays
 * one entry; it runs with `-t` [entryLimit], under a timeout, and is
 * destroyed if the read is canceled.
 */
class SystemLogReader(
    private val command: List<String> = COMMAND,
    private val timeoutMs: Long = TIMEOUT_MS,
) {
    /**
     * The lines, oldest first. Throws an [IOException] when `logcat` will
     * not run, does not answer within the timeout, or exits with a failure
     * having written nothing: a failure, never a cancellation, so a caller
     * shows the log as unreadable.
     */
    suspend fun read(limit: Int = entryLimit): List<LogEntry> = withContext(Dispatchers.IO) {
        val process = ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.to(File("/dev/null"))).start()
        try {
            val bytes = withTimeoutOrNull(timeoutMs) {
                val output = async { process.inputStream.use { it.readBytes() } }
                try {
                    output.await()
                } catch (canceled: CancellationException) {
                    // The read blocks on the pipe, deaf to cancellation: ending the process ends it.
                    process.destroy()
                    throw canceled
                }
            } ?: throw IOException("logcat did not answer in $timeoutMs ms")
            // Its output has ended, so it is exiting: an argument or buffer refused leaves nothing and a failure status.
            val exited = process.waitFor(EXIT_WAIT_MS, TimeUnit.MILLISECONDS)
            if (exited && process.exitValue() != 0 && bytes.isEmpty()) {
                throw IOException("logcat exited ${process.exitValue()}")
            }
            parse(bytes.inputStream(), limit)
        } finally {
            process.destroy()
        }
    }

    companion object {
        /** The most lines held, newest kept (iOS's limit). */
        const val entryLimit = 2_000

        const val TIMEOUT_MS = 10_000L

        /** How long a `logcat` whose output has ended is given to report its exit status. */
        private const val EXIT_WAIT_MS = 1_000L

        /** Main and crash buffers (an uncaught exception's lines are in crash), binary, the newest [entryLimit]. */
        val COMMAND = listOf("logcat", "-B", "-b", "main,crash", "-t", entryLimit.toString())

        /** The tags read: the app's and the core's, and the runtime's crash lines. */
        fun isRead(tag: String): Boolean = tag.startsWith("umsh.") || tag == "AndroidRuntime"

        /**
         * Entries from `logcat -B`'s output: each a `logger_entry` header
         * (payload length, header size, pid, tid, seconds, nanoseconds, then
         * fields the header size covers), little-endian, then a payload of
         * priority, tag and message, each string NUL-ended. Only [isRead]
         * tags are kept, the newest [limit], numbered oldest first. A
         * truncated last entry is dropped.
         */
        fun parse(stream: InputStream, limit: Int = entryLimit): List<LogEntry> {
            val kept = ArrayDeque<Raw>()
            val prefix = ByteArray(HEADER_PREFIX)
            while (true) {
                if (!stream.readFully(prefix)) break
                val header = ByteBuffer.wrap(prefix).order(ByteOrder.LITTLE_ENDIAN)
                val length = header.short.toInt() and 0xFFFF
                val headerSize = (header.short.toInt() and 0xFFFF).let { if (it == 0) LEGACY_HEADER else it }
                if (headerSize < HEADER_PREFIX) throw IOException("log entry header of $headerSize bytes")
                val pid = header.int
                header.int // tid
                val seconds = header.int.toLong() and 0xFFFF_FFFFL
                val nanos = header.int.toLong() and 0xFFFF_FFFFL
                if (stream.skipFully(headerSize - HEADER_PREFIX).not()) break
                val payload = ByteArray(length)
                if (!stream.readFully(payload)) break
                val entry = payload(payload) ?: continue
                if (!isRead(entry.tag)) continue
                kept.addLast(Raw(seconds * 1_000 + nanos / 1_000_000, pid, entry.level, entry.tag, entry.message))
                if (kept.size > limit.coerceAtLeast(0)) kept.removeFirst()
            }
            return kept.mapIndexed { index, raw -> LogEntry(index, raw.timeMs, raw.pid, raw.level, raw.tag, raw.message) }
        }

        private fun payload(bytes: ByteArray): Payload? {
            if (bytes.isEmpty()) return null
            val tagEnd = bytes.indexOf(0, from = 1) ?: return null
            val tag = String(bytes, 1, tagEnd - 1, Charsets.UTF_8)
            val messageEnd = bytes.indexOf(0, from = tagEnd + 1) ?: bytes.size
            val message = String(bytes, tagEnd + 1, messageEnd - tagEnd - 1, Charsets.UTF_8).trimEnd('\n')
            return Payload(LogEntry.Level.of(bytes[0].toInt()), tag, message)
        }

        private fun ByteArray.indexOf(value: Byte, from: Int): Int? {
            for (index in from until size) if (this[index] == value) return index
            return null
        }

        private fun InputStream.readFully(into: ByteArray): Boolean {
            var read = 0
            while (read < into.size) {
                val count = read(into, read, into.size - read)
                if (count < 0) return false
                read += count
            }
            return true
        }

        private fun InputStream.skipFully(count: Int): Boolean = count == 0 || readFully(ByteArray(count))

        /** Length, header size, pid, tid, seconds, nanoseconds. */
        private const val HEADER_PREFIX = 20

        /** A version 1 entry has padding where the header size is: its header is the prefix alone. */
        private const val LEGACY_HEADER = 20

        private class Raw(val timeMs: Long, val pid: Int, val level: LogEntry.Level, val tag: String, val message: String)

        private class Payload(val level: LogEntry.Level, val tag: String, val message: String)
    }
}
