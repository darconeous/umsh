package com.voria.umsh.services.diagnostics

import com.voria.umsh.core.MobileRadioPhase
import com.voria.umsh.core.SavedSnapshotRecord
import com.voria.umsh.core.UlcpHostOwnership
import com.voria.umsh.core.UlcpProtocolVersionRecord
import com.voria.umsh.core.mobileApiVersion
import com.voria.umsh.services.radio.RadioProvisioning
import com.voria.umsh.services.radio.RadioSnapshot
import java.io.File
import java.nio.file.Files
import java.time.Instant
import java.time.ZoneId
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The export's text, ported from iOS's `DiagnosticsTests.swift` with `android:`, `last-exit:` and each line's process. */
class DiagnosticsExportTest {
    private fun utc(text: String) = Instant.parse(text).toEpochMilli()

    private fun line(id: Int, at: String, message: String, level: LogEntry.Level = LogEntry.Level.Info, tag: String = "umsh.radio") =
        LogEntry(id, utc(at), 4_211, level, tag, message)

    private fun fullHeader() = DiagnosticsHeader(
        app = "0.1 (1)",
        android = "16 (API 36, BP22.250325.006)",
        device = "Google Pixel 9 (tokay)",
        coreApi = 100u,
        launchedMs = utc("2026-11-21T22:04:31.123Z"),
        exportedMs = utc("2026-11-21T22:31:02.004Z"),
        lastExit = LastExit("crash", utc("2026-11-21T22:04:20.500Z"), "crash"),
        radioLink = "attached",
        radioFirmware = "fw-2026.11.02",
        radioModel = "T-Echo",
        ulcp = UlcpProtocolVersionRecord(6u, 1u),
        capabilities = listOf(9u, 1u, 5u, 2u),
        phy = DiagnosticsHeader.Phy(906_875, 250_000, 11, 5, 22),
    )

    @Test
    fun theExportIsTheHeaderThenOneLinePerEntry() {
        val entries = listOf(
            line(0, "2026-11-21T22:04:31.123Z", "attached"),
            line(1, "2026-11-21T22:05:00.000Z", "umsh_mobile_core::radio_driver: the link dropped", LogEntry.Level.Error, "umsh.core"),
        )
        assertEquals(
            """
            UMSH diagnostics
            app: 0.1 (1)
            android: 16 (API 36, BP22.250325.006)
            device: Google Pixel 9 (tokay)
            core-api: 100
            launched: 2026-11-21T22:04:31.123Z
            exported: 2026-11-21T22:31:02.004Z
            last-exit: crash 2026-11-21T22:04:20.500Z crash
            radio-link: attached
            radio-firmware: fw-2026.11.02
            radio-model: T-Echo
            ulcp: 6.1
            capabilities: 1,2,5,9
            phy: freq=906875kHz bw=250000Hz sf=11 cr=4/5 tx=22dBm
            entries: 2

            2026-11-21T22:04:31.123Z info umsh.radio[4211] attached
            2026-11-21T22:05:00.000Z error umsh.core[4211] umsh_mobile_core::radio_driver: the link dropped

            """.trimIndent(),
            DiagnosticsExport.text(fullHeader(), entries),
        )
    }

    @Test
    fun unknownFactsAreLeftOut() {
        val header = fullHeader().copy(
            lastExit = null,
            radioLink = "idle",
            radioFirmware = null,
            radioModel = null,
            ulcp = null,
            capabilities = null,
            phy = null,
        )
        assertEquals(
            """
            UMSH diagnostics
            app: 0.1 (1)
            android: 16 (API 36, BP22.250325.006)
            device: Google Pixel 9 (tokay)
            core-api: 100
            launched: 2026-11-21T22:04:31.123Z
            exported: 2026-11-21T22:31:02.004Z
            radio-link: idle
            entries: 0


            """.trimIndent(),
            DiagnosticsExport.text(header, emptyList()),
        )
    }

    @Test
    fun aPartlyKnownPhyNoCapabilitiesAndAnExitWithoutDescriptionReadAsSuch() {
        val header = fullHeader().copy(
            capabilities = emptyList(),
            phy = DiagnosticsHeader.Phy(915_000, null, null, null, -4),
            lastExit = LastExit("low-memory", utc("2026-11-21T20:00:00.000Z"), null),
        )
        val text = DiagnosticsExport.text(header, emptyList())
        assertTrue(text.contains("\ncapabilities: none\n"))
        assertTrue(text.contains("\nphy: freq=915000kHz tx=-4dBm\n"))
        assertTrue(text.contains("\nlast-exit: low-memory 2026-11-21T20:00:00.000Z\n"))
    }

    @Test
    fun eachEntryStaysOnOneLine() {
        val text = DiagnosticsExport.text(
            fullHeader().copy(lastExit = LastExit("crash", 0, "two\nlines")),
            listOf(line(0, "2026-11-21T22:04:31.123Z", "first\nsecond\r\nthird \\n literal")),
        )
        assertEquals(
            """2026-11-21T22:04:31.123Z info umsh.radio[4211] first\nsecond\r\nthird \\n literal""",
            text.trimEnd('\n').lines().last(),
        )
        assertTrue(text.contains("\nlast-exit: crash 1970-01-01T00:00:00.000Z two\\nlines\n"))
    }

    @Test
    fun theFileNameCarriesTheLocalDateAndMinute() {
        assertEquals(
            "2026-11-21 1404",
            DiagnosticsExport.fileStamp(utc("2026-11-21T22:04:31.123Z"), ZoneId.of("America/Los_Angeles")),
        )
    }

    @Test
    fun theHeaderTakesTheRadiosFactsButNotItsName() {
        val provisioning = RadioProvisioning(
            deviceModel = "T-Echo",
            frequencyKhz = 915_000,
            transmitPowerDbm = 22,
            bandwidthHz = 250_000,
            spreadingFactor = 11,
            codingRateDenominator = 5,
            dutyCycleNow = null,
            dutyCycleLimit = null,
            saved = SavedSnapshotRecord.CURRENT,
            hasHostFiltering = true,
            filterCount = null,
            hostChannelCount = null,
            hostPeerCount = null,
            queuedFrames = null,
            droppedFrames = null,
            autoAck = null,
            supportsDeviceIdentity = true,
            supportsReboot = true,
            deviceVersion = "fw-2026.11.02",
            protocolVersion = UlcpProtocolVersionRecord(6u, 1u),
            capabilities = listOf(3u, 1u),
        )
        val radio = RadioSnapshot(
            phase = MobileRadioPhase.WAITING_FOR_RADIO,
            name = "Kitchen Radio",
            linkId = "link",
            host = UlcpHostOwnership.OURS,
            batteryPercent = null,
            batteryMillivolts = null,
            charge = null,
            batteryReadAtMs = null,
            problem = null,
            carriesThisPhone = false,
            deviceKeyHex = "F2A1073A" + "00".repeat(28),
            provisioning = provisioning,
        )
        fun header(radio: RadioSnapshot?) = DiagnosticsHeader.of("0.1 (1)", "16", "Google Pixel 9", mobileApiVersion(), 0, 1, null, radio)

        val read = header(radio)
        assertEquals(mobileApiVersion(), read.coreApi)
        assertEquals("waitingForRadio", read.radioLink)
        assertEquals("fw-2026.11.02", read.radioFirmware)
        assertEquals("T-Echo", read.radioModel)
        assertEquals(UlcpProtocolVersionRecord(6u, 1u), read.ulcp)
        assertEquals(listOf(3u, 1u), read.capabilities)
        assertEquals(915_000L, read.phy?.frequencyKhz)
        val text = DiagnosticsExport.text(read, emptyList())
        assertTrue(text.contains("\ncapabilities: 1,3\n"))
        assertFalse(text.contains("Kitchen Radio"))
        assertFalse(text.contains("F2A1073A"))

        val none = header(null)
        assertEquals("idle", none.radioLink)
        assertNull(none.radioFirmware)
        assertNull(none.capabilities)
        assertNull(none.phy)
        assertEquals("attached", DiagnosticsHeader.linkWord(MobileRadioPhase.ATTACHED))
        assertEquals("awaitingHost", DiagnosticsHeader.linkWord(MobileRadioPhase.AWAITING_HOST))
    }

    @Test
    fun aWriteLeavesOnlyTheNewestExport() {
        val folder = File(Files.createTempDirectory("DiagnosticsExportTest").toFile(), "diagnostics")
        try {
            val header = fullHeader()
            val entries = listOf(line(0, "2026-11-21T22:04:31.123Z", "attached"))
            val first = DiagnosticsExport.write(DiagnosticsExport.text(header, entries), "UMSH Diagnostics 2026-11-21 1404", folder)
            val later = header.copy(exportedMs = utc("2026-11-21T23:15:00.000Z"))
            val second = DiagnosticsExport.write(DiagnosticsExport.text(later, entries), "UMSH Diagnostics 2026-11-21 1515", folder)

            assertEquals("UMSH Diagnostics 2026-11-21 1515.txt", second.name)
            assertFalse(first.exists())
            assertEquals(listOf(second.name), folder.list()!!.toList())
            assertEquals(DiagnosticsExport.text(later, entries), second.readText())
            assertTrue(second.readText().contains("\nexported: 2026-11-21T23:15:00.000Z\n"))
        } finally {
            folder.parentFile!!.deleteRecursively()
        }
    }

    @Test
    fun exitReasonsHaveFixedWords() {
        assertEquals("crash", ExitReasons.word(4))
        assertEquals("crash-native", ExitReasons.word(5))
        assertEquals("anr", ExitReasons.word(6))
        assertEquals("low-memory", ExitReasons.word(3))
        assertEquals("user-requested", ExitReasons.word(10))
        assertEquals("package-updated", ExitReasons.word(16))
        assertEquals("reason-99", ExitReasons.word(99))
    }
}
