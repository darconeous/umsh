package com.voria.umsh.services.diagnostics

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import java.io.IOException
import java.util.Locale

/**
 * What a native crash of this app left (P5-D39): the tombstone Android keeps
 * with the exit (`ApplicationExitInfo.getTraceInputStream`, protobuf, API 31+)
 * read down to the signal, the abort message and the crashing thread's
 * frames. A Rust abort or a MapLibre crash otherwise leaves only a reason
 * word. Fixed English for support, never display text; every field bounded.
 */
data class NativeCrash(
    val pid: Int,
    val timeMs: Long,
    /** `signal 6 (SIGABRT), code -1 (SI_QUEUE)`, with the fault address when there is one. */
    val signal: String?,
    val abortMessage: String?,
    /** `thread 1234 (umsh-radio)`. */
    val thread: String?,
    /** `#00 pc 000000000004d8e4 /apex/…/libc.so (abort+164)`, the crashing thread's, innermost first. */
    val frames: List<String>,
) {
    /** The crash as log lines in the Diagnostics list and export, oldest first. */
    fun entries(): List<LogEntry> {
        val messages = buildList {
            add("native crash" + (signal?.let { ": $it" } ?: ""))
            abortMessage?.let { add("abort message: $it") }
            thread?.let { add(it) }
            addAll(frames)
        }
        return messages.map { LogEntry(0, timeMs, pid, LogEntry.Level.Error, TAG, it) }
    }

    companion object {
        const val TAG = "umsh.crash"

        const val HISTORY = 8
        const val MAX_FRAMES = 32
        const val MAX_TEXT = 512

        /**
         * The newest native crash among the last [HISTORY] exits Android kept
         * for this app, whose tombstone can be read; null otherwise, never a
         * throw. Not only the last exit: a process the system starts again
         * after the crash (to run a service) and stops later is newer.
         */
        fun last(context: Context): NativeCrash? = runCatching {
            val exit = context.getSystemService(ActivityManager::class.java)
                .getHistoricalProcessExitReasons(context.packageName, 0, HISTORY)
                .firstOrNull { it.reason == ApplicationExitInfo.REASON_CRASH_NATIVE }
                ?: return null
            val bytes = exit.traceInputStream?.use { it.readAtMost(MAX_TOMBSTONE) } ?: return null
            parse(bytes, exit.pid, exit.timestamp)
        }.getOrNull()

        /** A tombstone's summary; null when [bytes] is no tombstone this can read. */
        fun parse(bytes: ByteArray, pid: Int, timeMs: Long): NativeCrash? = try {
            // A tombstone cut at the read's bound still has its first fields.
            summary(Proto(bytes).fields(partial = true), pid, timeMs)
        } catch (_: IOException) {
            null
        }

        private fun summary(tombstone: List<Proto.Field>, pid: Int, timeMs: Long): NativeCrash? {
            val signalInfo = tombstone.message(TOMBSTONE_SIGNAL)
            val crashedTid = tombstone.varint(TOMBSTONE_TID)?.toInt()
            // `map<uint32, Thread> threads`: entries of key 1, value 2.
            val threads = tombstone.filter { it.number == TOMBSTONE_THREADS }.mapNotNull { entry ->
                val pair = entry.message() ?: return@mapNotNull null
                pair.message(2)?.let { pair.varint(1)?.toInt() to it }
            }
            // Only the crashing thread: a tombstone cut before its entry shows
            // no thread rather than another thread's frames as the crash's.
            val crashed = threads.firstOrNull { it.first == crashedTid }?.second
            if (signalInfo == null && crashed == null) return null
            return NativeCrash(
                pid = pid,
                timeMs = timeMs,
                signal = signalInfo?.let(::signal),
                abortMessage = tombstone.string(TOMBSTONE_ABORT_MESSAGE)?.takeIf(String::isNotBlank)?.let(::bounded),
                thread = crashed?.let { thread ->
                    val id = thread.varint(THREAD_ID)?.toInt()
                    val name = thread.string(THREAD_NAME)?.takeIf(String::isNotEmpty)
                    bounded("thread ${id ?: "?"}" + (name?.let { " ($it)" } ?: ""))
                },
                frames = crashed?.filter { it.number == THREAD_BACKTRACE }
                    ?.mapNotNull { it.message() }
                    ?.take(MAX_FRAMES)
                    ?.mapIndexed(::frame)
                    .orEmpty(),
            )
        }

        private fun signal(signal: List<Proto.Field>): String {
            // proto3 leaves a zero out: a missing number or code is 0 (SI_USER's is).
            val number = signal.varint(SIGNAL_NUMBER)?.toInt() ?: 0
            val name = signal.string(SIGNAL_NAME)
            val code = signal.varint(SIGNAL_CODE)?.toInt() ?: 0
            val codeName = signal.string(SIGNAL_CODE_NAME)
            val fault = signal.varint(SIGNAL_FAULT_ADDRESS)?.takeIf { signal.varint(SIGNAL_HAS_FAULT_ADDRESS) == 1L }
            return bounded(
                buildString {
                    append("signal ").append(number)
                    name?.let { append(" (").append(it).append(')') }
                    append(", code ").append(code)
                    codeName?.let { append(" (").append(it).append(')') }
                    fault?.let { append(", fault addr 0x").append(java.lang.Long.toHexString(it)) }
                },
            )
        }

        /** As the system's text tombstone writes a frame. */
        private fun frame(index: Int, frame: List<Proto.Field>): String {
            val pc = frame.varint(FRAME_REL_PC) ?: 0L
            val file = frame.string(FRAME_FILE_NAME)?.takeIf(String::isNotEmpty) ?: "<unknown>"
            val function = frame.string(FRAME_FUNCTION_NAME)?.takeIf(String::isNotEmpty)
            val offset = frame.varint(FRAME_FUNCTION_OFFSET) ?: 0L
            val buildId = frame.string(FRAME_BUILD_ID)?.takeIf(String::isNotEmpty)
            return bounded(
                buildString {
                    append(String.format(Locale.ROOT, "#%02d pc %016x %s", index, pc, file))
                    function?.let { append(" (").append(it).append('+').append(offset).append(')') }
                    buildId?.let { append(" BuildId: ").append(it) }
                },
            )
        }

        private fun java.io.InputStream.readAtMost(limit: Int): ByteArray {
            val out = java.io.ByteArrayOutputStream()
            val buffer = ByteArray(8 * 1024)
            while (out.size() < limit) {
                val count = read(buffer, 0, minOf(buffer.size, limit - out.size()))
                if (count < 0) break
                out.write(buffer, 0, count)
            }
            return out.toByteArray()
        }

        private fun bounded(text: String): String = if (text.length <= MAX_TEXT) text else text.take(MAX_TEXT - 1) + "…"

        /** The most of a tombstone read: the fields used come before the memory and log dumps. */
        private const val MAX_TOMBSTONE = 4 * 1024 * 1024

        // `system/core/debuggerd/proto/tombstone.proto`.
        private const val TOMBSTONE_TID = 6
        private const val TOMBSTONE_SIGNAL = 10
        private const val TOMBSTONE_ABORT_MESSAGE = 14
        private const val TOMBSTONE_THREADS = 16
        private const val SIGNAL_NUMBER = 1
        private const val SIGNAL_NAME = 2
        private const val SIGNAL_CODE = 3
        private const val SIGNAL_CODE_NAME = 4
        private const val SIGNAL_HAS_FAULT_ADDRESS = 8
        private const val SIGNAL_FAULT_ADDRESS = 9
        private const val THREAD_ID = 1
        private const val THREAD_NAME = 2
        private const val THREAD_BACKTRACE = 4
        private const val FRAME_REL_PC = 1
        private const val FRAME_FUNCTION_NAME = 4
        private const val FRAME_FUNCTION_OFFSET = 5
        private const val FRAME_FILE_NAME = 6
        private const val FRAME_BUILD_ID = 8

        private fun List<Proto.Field>.varint(number: Int): Long? = lastOrNull { it.number == number && it.wire == Proto.VARINT }?.value

        private fun List<Proto.Field>.string(number: Int): String? =
            lastOrNull { it.number == number && it.wire == Proto.LENGTH }?.bytes?.toString(Charsets.UTF_8)

        private fun List<Proto.Field>.message(number: Int): List<Proto.Field>? = lastOrNull { it.number == number }?.message()
    }
}

/**
 * The protobuf wire format, as far as a tombstone needs it: one message's
 * fields, each varint or length-delimited value kept, fixed-width ones
 * skipped. No dependency for a few fields of one message type.
 */
internal class Proto(private val bytes: ByteArray, private var at: Int = 0, private val end: Int = bytes.size) {
    class Field(val number: Int, val wire: Int, val value: Long, val bytes: ByteArray?) {
        /** This length-delimited field read as a message; null when it is not one. */
        fun message(): List<Field>? = bytes?.let {
            try {
                Proto(it).fields()
            } catch (_: IOException) {
                null
            }
        }
    }

    /** Every field; with [partial], those before a truncation rather than none. */
    fun fields(partial: Boolean = false): List<Field> {
        val fields = mutableListOf<Field>()
        try {
            read(fields)
        } catch (error: IOException) {
            if (!partial) throw error
        }
        return fields
    }

    private fun read(fields: MutableList<Field>) {
        while (at < end) {
            val key = varint()
            val number = (key ushr 3).toInt()
            if (number <= 0) throw IOException("field number $number")
            when (val wire = (key and 7).toInt()) {
                VARINT -> fields += Field(number, wire, varint(), null)
                FIXED64 -> skip(8)
                LENGTH -> {
                    val length = varint()
                    if (length < 0 || length > end - at) throw IOException("length $length")
                    fields += Field(number, wire, length, bytes.copyOfRange(at, at + length.toInt()))
                    at += length.toInt()
                }
                FIXED32 -> skip(4)
                else -> throw IOException("wire type $wire")
            }
        }
    }

    private fun varint(): Long {
        var result = 0L
        var shift = 0
        while (shift < 64) {
            if (at >= end) throw IOException("truncated varint")
            val byte = bytes[at++].toInt()
            result = result or ((byte and 0x7F).toLong() shl shift)
            if (byte and 0x80 == 0) return result
            shift += 7
        }
        throw IOException("varint too long")
    }

    private fun skip(count: Int) {
        if (count > end - at) throw IOException("truncated")
        at += count
    }

    companion object {
        const val VARINT = 0
        const val FIXED64 = 1
        const val LENGTH = 2
        const val FIXED32 = 5
    }
}
