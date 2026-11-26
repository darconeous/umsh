package com.voria.umsh.features.remotemanagement

import com.voria.umsh.R
import com.voria.umsh.core.MobileApplyWarning
import com.voria.umsh.core.MobileFieldProblem
import com.voria.umsh.core.MobileManagementLink
import com.voria.umsh.core.MobileManagementProblem
import com.voria.umsh.core.MobilePropertyState
import com.voria.umsh.core.MobileRefusal
import com.voria.umsh.core.MobileRefusalReason
import com.voria.umsh.core.MobileWifiEntryProblem
import com.voria.umsh.core.MobileWifiRefusal
import com.voria.umsh.core.MobileWifiStep
import com.voria.umsh.services.mobilecore.ReasonText
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

/**
 * Every problem, refusal, field problem and unreadable value a managed
 * device can report has words (§4.1): a string in the app's resources,
 * given exactly the arguments its placeholders take.
 */
class ManagementTextTest {
    /** The English strings, by resource name, as the build packages them. */
    private val strings: Map<String, String> by lazy {
        val document = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(File("src/main/res/values/strings.xml"))
        val nodes = document.getElementsByTagName("string")
        (0 until nodes.length).associate { index ->
            val node = nodes.item(index) as Element
            node.getAttribute("name") to node.textContent
        }
    }

    /** Resource ids back to their names. */
    private val names: Map<Int, String> by lazy {
        R.string::class.java.fields.associate { it.getInt(null) to it.name }
    }

    private fun assertWords(text: ReasonText, what: Any) {
        val name = names[text.id]
        assertNotNull("$what: no string resource", name)
        val words = strings[name]
        assertNotNull("$what: $name is not in strings.xml", words)
        assertTrue("$what: $name is empty", words!!.isNotBlank())
        val placeholders = PLACEHOLDER.findAll(words).count()
        assertEquals("$what: $name takes $placeholders arguments", placeholders, text.args.size)
    }

    private val problems: List<MobileManagementProblem> = listOf(
        MobileManagementProblem.NoAnswer,
        MobileManagementProblem.Unreachable,
        MobileManagementProblem.Refused(MobileRefusal(MobileRefusalReason.OUT_OF_RANGE, 3u)),
        MobileManagementProblem.Unreadable,
        MobileManagementProblem.NoRadio,
        MobileManagementProblem.RadioBusy,
        MobileManagementProblem.TableFull,
        MobileManagementProblem.Unsupported,
        MobileManagementProblem.DfuUnsupported,
        MobileManagementProblem.DfuRefused(5u),
        MobileManagementProblem.DfuUnconfirmed,
        MobileManagementProblem.NotAllApplied(saving = true),
        MobileManagementProblem.NotAllApplied(saving = false),
        MobileManagementProblem.NotBuilt,
        MobileManagementProblem.NotRunning,
        MobileManagementProblem.NoOwner,
        MobileManagementProblem.NotThisPhone,
        MobileManagementProblem.NotFound,
        MobileManagementProblem.InvalidRequest,
        MobileManagementProblem.SendFailed,
        MobileManagementProblem.Busy,
        MobileManagementProblem.Stopped,
        MobileManagementProblem.Other,
    )

    @Test
    fun everyProblemHasWords() {
        // A variant missing here would still fail the build in ManagementText's `when`.
        val listed = problems.map { it.javaClass }.toSet()
        val declared = MobileManagementProblem::class.java.declaredClasses.filter { MobileManagementProblem::class.java.isAssignableFrom(it) }.toSet()
        assertEquals("every variant listed", declared, listed)
        problems.forEach { assertWords(ManagementText.problem(it), it) }
    }

    @Test
    fun everyRefusalHasWordsUnderARowAndInTheStrip() {
        MobileRefusalReason.entries.forEach { reason ->
            listOf(null, 7u).forEach { status ->
                val refusal = MobileRefusal(reason, status)
                assertWords(ManagementText.refusalRow(refusal), refusal)
                assertWords(ManagementText.refusalGeneral(refusal), refusal)
            }
        }
        // A device that has no such property reads as one that does not implement it.
        val missing = MobileRefusal(MobileRefusalReason.NO_SUCH_PROPERTY, 1u)
        assertEquals(ReasonText(R.string.manage_rejected_not_implemented), ManagementText.refusalRow(missing))
    }

    @Test
    fun everyFieldProblemHasWords() {
        MobileFieldProblem.entries.forEach { assertWords(ManagementText.field(it), it) }
        assertEquals(listOf<Any>(1, 65_535), ManagementText.field(MobileFieldProblem.PORT_INVALID).args)
    }

    @Test
    fun everyUnreadableValueHasWords() {
        val states = listOf(
            MobilePropertyState.NotRead,
            MobilePropertyState.Empty,
            MobilePropertyState.Invalid,
            MobilePropertyState.Refused(MobileRefusal(MobileRefusalReason.BUSY, 6u)),
            MobilePropertyState.Refused(MobileRefusal(MobileRefusalReason.NO_STATUS, null)),
            MobilePropertyState.NoResponse,
            MobilePropertyState.Failed(MobileManagementProblem.NoAnswer),
        )
        states.forEach { state -> assertWords(ManagementText.propertyState(state)!!, state) }
        assertNull("a value that is there needs no words", ManagementText.propertyState(MobilePropertyState.Present))
        assertEquals(ReasonText(R.string.manage_value_read_failed), ManagementText.readFailed(null))
        assertEquals(R.string.manage_value_read_failed_status, ManagementText.readFailed(6u).id)
    }

    @Test
    fun everyWifiEntryProblemAndRefusalHasWords() {
        MobileWifiEntryProblem.entries.forEach { assertWords(ConnectivityText.entryProblem(it), it) }
        // Only what was typed is said while typing; the rest keeps Join from being tapped.
        assertEquals(
            setOf(MobileWifiEntryProblem.SSID_TOO_LONG, MobileWifiEntryProblem.CREDENTIAL_INVALID),
            MobileWifiEntryProblem.entries.filter(ConnectivityText::showsWhileTyping).toSet(),
        )
        val refusals = listOf(
            MobileWifiRefusal.NoRoom,
            MobileWifiRefusal.CredentialRejected,
            MobileWifiRefusal.SecurityUnsupported(3u, 2u),
            MobileWifiRefusal.SecurityUnsupported(3u, null),
        ) + MobileWifiStep.entries.flatMap { step ->
            listOf(MobileWifiRefusal.Other(step, MobileRefusal(MobileRefusalReason.BUSY, 6u)), MobileWifiRefusal.Other(step, MobileRefusal(MobileRefusalReason.NO_STATUS, null)))
        }
        val declared = MobileWifiRefusal::class.java.declaredClasses.filter { MobileWifiRefusal::class.java.isAssignableFrom(it) }.toSet()
        assertEquals("every variant listed", declared, refusals.map { it.javaClass }.toSet())
        refusals.forEach { refusal ->
            assertWords(ConnectivityText.joinRefusal(refusal), refusal)
            assertWords(ConnectivityText.updateRefusal(refusal), refusal)
        }
        // A step down names both modes, each in words of its own.
        val stepDown = ConnectivityText.joinRefusal(MobileWifiRefusal.SecurityUnsupported(3u, 2u))
        assertEquals(listOf<Any>(ReasonText(R.string.manage_wifi_security_wpa3), ReasonText(R.string.manage_wifi_security_wpa2)), stepDown.args)
        // Every store, turn-on and select refusal has its own words, with and without a status.
        assertEquals(6, MobileWifiStep.entries.flatMap { step -> listOf(6u, null).map { ConnectivityText.joinRefusal(MobileWifiRefusal.Other(step, MobileRefusal(MobileRefusalReason.BUSY, it))).id } }.toSet().size)
    }

    @Test
    fun everySecurityModeHasAName() {
        (0..8).forEach { assertWords(ConnectivityText.security(it), "mode $it") }
        assertEquals(ReasonText(R.string.manage_wifi_security_mode, listOf(9)), ConnectivityText.security(9))
        // The strongest offered names a scan result; none known reads as unknown, never as open.
        assertEquals(ReasonText(R.string.manage_wifi_security_wpa3), ConnectivityText.offeredSecurity(0b1100) { 3 })
        assertEquals(ReasonText(R.string.manage_wifi_security_unknown), ConnectivityText.offeredSecurity(0) { null })
    }

    @Test
    fun everyStateAndReasonHasWords() {
        val ids = (0..6).flatMap { code ->
            listOfNotNull(
                ConnectivityText.linkState(code),
                ConnectivityText.linkReason(code),
                ConnectivityText.ipState(code),
                ConnectivityText.lanState(code),
                ConnectivityText.bridgeState(code),
                ConnectivityText.bridgeReason(code),
            )
        } + ConnectivityText.ipState(null)
        ids.forEach { assertWords(ReasonText(it), names[it] ?: it) }
        assertNull("no reason while up", ConnectivityText.linkReason(0))
        assertNull("no reason given", ConnectivityText.bridgeReason(0))
    }

    @Test
    fun everyApplyWarningHasWordsPerLink() {
        MobileApplyWarning.entries.forEach { warning ->
            MobileManagementLink.entries.forEach { link ->
                val (title, body) = checkNotNull(ConnectivityText.warning(warning, link)) { "$warning on $link" }
                assertWords(ReasonText(title), "$warning title")
                assertWords(ReasonText(body), "$warning body")
            }
        }
        assertNull(ConnectivityText.warning(null, MobileManagementLink.MESH))
        // Turning Bluetooth off is put in the terms of the link it would strand.
        assertEquals(R.string.manage_bluetooth_end_session_title, ConnectivityText.warning(MobileApplyWarning.DISABLES_BLUETOOTH, MobileManagementLink.ADMINISTRATIVE)!!.first)
        assertEquals(R.string.manage_bluetooth_disconnect_title, ConnectivityText.warning(MobileApplyWarning.DISABLES_BLUETOOTH, MobileManagementLink.COMPANION)!!.first)
        assertEquals(R.string.manage_bluetooth_pairing_title, ConnectivityText.warning(MobileApplyWarning.OPENS_PAIRING, MobileManagementLink.MESH)!!.first)
    }

    private companion object {
        /** A format placeholder: `%s`, `%1$s`, `%2$d`. */
        val PLACEHOLDER = Regex("%(\\d+\\$)?[sd]")
    }
}
