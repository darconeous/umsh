package com.voria.umsh.features.remotemanagement

import com.voria.umsh.R
import com.voria.umsh.core.MobileFieldProblem
import com.voria.umsh.core.MobileManagementProblem
import com.voria.umsh.core.MobilePropertyState
import com.voria.umsh.core.MobileRefusal
import com.voria.umsh.core.MobileRefusalReason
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

    private companion object {
        /** A format placeholder: `%s`, `%1$s`, `%2$d`. */
        val PLACEHOLDER = Regex("%(\\d+\\$)?[sd]")
    }
}
