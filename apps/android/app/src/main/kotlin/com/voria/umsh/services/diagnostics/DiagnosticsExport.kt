package com.voria.umsh.services.diagnostics

import com.voria.umsh.core.MobileRadioPhase
import com.voria.umsh.core.UlcpProtocolVersionRecord
import com.voria.umsh.services.radio.RadioSnapshot
import java.io.File
import java.io.IOException
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale

/**
 * What an export says about the app and its radio above the log lines.
 * Every field is a fact for support, in fixed English, never display text,
 * and never the radio's name.
 */
data class DiagnosticsHeader(
    /** The app's version and build, such as `0.1 (1)`. */
    val app: String,
    /** The system's release, API level and build, such as `16 (API 36, BP22.250325.006)`. */
    val android: String,
    /** The phone, such as `Google Pixel 9 (tokay)`. */
    val device: String,
    val coreApi: UShort,
    val launchedMs: Long,
    val exportedMs: Long,
    /** How the app's last process ended; null when Android kept no record. */
    val lastExit: LastExit?,
    /** The radio link's phase; `idle` with no radio. */
    val radioLink: String,
    val radioFirmware: String? = null,
    val radioModel: String? = null,
    val ulcp: UlcpProtocolVersionRecord? = null,
    /** Capability codes, or null when the radio has not been read. */
    val capabilities: List<UInt>? = null,
    val phy: Phy? = null,
) {
    data class Phy(
        val frequencyKhz: Long,
        val bandwidthHz: Long?,
        val spreadingFactor: Int?,
        val codingRateDenominator: Int?,
        val transmitPowerDbm: Int,
    )

    companion object {
        /** The header for this app, process and [radio] (null: none), exported at [exportedMs]. */
        fun of(
            app: String,
            android: String,
            device: String,
            coreApi: UShort,
            launchedMs: Long,
            exportedMs: Long,
            lastExit: LastExit?,
            radio: RadioSnapshot?,
        ): DiagnosticsHeader {
            val provisioning = radio?.provisioning
            return DiagnosticsHeader(
                app = app,
                android = android,
                device = device,
                coreApi = coreApi,
                launchedMs = launchedMs,
                exportedMs = exportedMs,
                lastExit = lastExit,
                radioLink = linkWord(radio?.phase ?: MobileRadioPhase.IDLE),
                radioFirmware = provisioning?.deviceVersion,
                radioModel = provisioning?.deviceModel,
                ulcp = provisioning?.protocolVersion,
                capabilities = provisioning?.capabilities,
                phy = provisioning?.let {
                    Phy(it.frequencyKhz, it.bandwidthHz, it.spreadingFactor, it.codingRateDenominator, it.transmitPowerDbm)
                },
            )
        }

        /** The phase as iOS writes its link state: `WAITING_FOR_RADIO` is `waitingForRadio`. */
        fun linkWord(phase: MobileRadioPhase): String =
            phase.name.lowercase(Locale.ROOT).split('_').mapIndexed { index, word ->
                if (index == 0) word else word.replaceFirstChar { it.titlecase(Locale.ROOT) }
            }.joinToString("")
    }
}

/**
 * The export (iOS's `DiagnosticsLog` format, with `android:` for `ios:`,
 * a `last-exit:` line, and each line's process): the header, a blank line,
 * then one line per entry in the order given.
 */
object DiagnosticsExport {
    fun text(header: DiagnosticsHeader, entries: List<LogEntry>): String {
        val lines = mutableListOf(
            "UMSH diagnostics",
            "app: ${header.app}",
            "android: ${header.android}",
            "device: ${escaped(header.device)}",
            "core-api: ${header.coreApi}",
            "launched: ${timestamp(header.launchedMs)}",
            "exported: ${timestamp(header.exportedMs)}",
        )
        header.lastExit?.let { exit ->
            lines += "last-exit: ${exit.reason} ${timestamp(exit.timeMs)}" + (exit.description?.let { " ${escaped(it)}" } ?: "")
        }
        lines += "radio-link: ${header.radioLink}"
        header.radioFirmware?.let { lines += "radio-firmware: ${escaped(it)}" }
        header.radioModel?.let { lines += "radio-model: ${escaped(it)}" }
        header.ulcp?.let { lines += "ulcp: ${it.major}.${it.minor}" }
        header.capabilities?.let { codes ->
            lines += "capabilities: " + (codes.sorted().joinToString(",").ifEmpty { "none" })
        }
        header.phy?.let { phy ->
            val fields = buildList {
                add("freq=${phy.frequencyKhz}kHz")
                phy.bandwidthHz?.let { add("bw=${it}Hz") }
                phy.spreadingFactor?.let { add("sf=$it") }
                phy.codingRateDenominator?.let { add("cr=4/$it") }
                add("tx=${phy.transmitPowerDbm}dBm")
            }
            lines += "phy: ${fields.joinToString(" ")}"
        }
        lines += "entries: ${entries.size}"
        lines += ""
        entries.forEach { entry ->
            lines += "${timestamp(entry.timeMs)} ${entry.level.word} ${entry.tag}[${entry.pid}] ${escaped(entry.message)}"
        }
        return lines.joinToString("\n") + "\n"
    }

    /**
     * Writes [text] as `<name>.txt` into [folder], emptied first, so at most
     * one export stays on disk.
     */
    fun write(text: String, name: String, folder: File): File {
        folder.deleteRecursively()
        if (!folder.mkdirs()) throw IOException("$folder not made")
        val file = File(folder, "$name.txt")
        val partial = File(folder, "$name.txt.partial")
        partial.writeText(text, Charsets.UTF_8)
        if (!partial.renameTo(file)) throw IOException("$file not written")
        return file
    }

    /** The file name's date and minute, such as `2026-11-21 1404`, in [zone]. */
    fun fileStamp(timeMs: Long, zone: ZoneId): String = FILE_STAMP.format(Instant.ofEpochMilli(timeMs).atZone(zone))

    /** ISO 8601 in UTC, to the millisecond. */
    fun timestamp(timeMs: Long): String = TIMESTAMP.format(Instant.ofEpochMilli(timeMs))

    /** One line per entry: backslashes, newlines and carriage returns are written as escapes. */
    fun escaped(text: String): String =
        text.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r")

    private val FILE_STAMP = DateTimeFormatter.ofPattern("uuuu-MM-dd HHmm", Locale.ROOT)
    private val TIMESTAMP = DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.ROOT).withZone(ZoneOffset.UTC)
}
