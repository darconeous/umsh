package com.voria.umsh.designsystem

import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performScrollToNode
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.app.Tags
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.ExternalResource
import org.junit.rules.RuleChain

/**
 * Every form of [UmshAlertDialog] at 200% text. A dialog is a window of
 * its own, which takes its density and font scale from the activity, not
 * from the composition around it, so the system's font scale is set for
 * the whole class and the activity is started under it. On the small
 * phone (umsh-api31, 320×640 dp) that is the 200%-on-a-small-phone case.
 */
class LargeTextDialogTest {
    private val compose = createComposeRule()

    @get:Rule val rules: RuleChain = RuleChain.outerRule(FontScaleRule(LARGE)).around(compose)

    /** The buttons stay inside the dialog and the window; the body scrolls under them to its end. */
    @Test
    fun everyDialogFormKeepsItsButtonsAndScrollsItsBodyAtLargeText() {
        var form by mutableStateOf(0)
        var dialogScale = 0f
        val long = List(12) { "A long line of body text, number ${it + 1}, that wraps at large sizes." }.joinToString("\n")
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                val body: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit = {
                    dialogScale = LocalDensity.current.fontScale
                    Text(long)
                    Text("End", Modifier.testTag(END))
                }
                when (form) {
                    0 -> UmshAlertDialog(
                        onDismissRequest = {},
                        title = "Remove this node from the list of saved nodes?",
                        confirmButton = { TextButton({}, Modifier.testTag(Tags.CONFIRM_ACTION)) { Text("Remove") } },
                        dismissButton = { TextButton({}, Modifier.testTag(Tags.CONFIRM_CANCEL)) { Text("Cancel") } },
                        body = body,
                    )
                    1 -> FailureDialog("Couldn’t share diagnostics", long, "Android reported: a disk read or write failed.", "DETAILS", onDismiss = {})
                    2 -> UmshAlertDialog(
                        onDismissRequest = {},
                        title = "Leave without applying?",
                        confirmButton = {
                            Column {
                                TextButton({}, Modifier.testTag(Tags.CONFIRM_ACTION)) { Text("Apply and go back") }
                                TextButton({}) { Text("Discard changes") }
                                TextButton({}, Modifier.testTag(Tags.CONFIRM_CANCEL)) { Text("Keep editing") }
                            }
                        },
                        body = body,
                    )
                    else -> UmshAlertDialog(
                        onDismissRequest = {},
                        title = "Rename",
                        field = { OutlinedTextField("Spencer Butte", {}, Modifier.testTag(FIELD)) },
                        confirmButton = { TextButton({}, Modifier.testTag(Tags.CONFIRM_ACTION)) { Text("Save") } },
                        dismissButton = { TextButton({}, Modifier.testTag(Tags.CONFIRM_CANCEL)) { Text("Cancel") } },
                        body = body,
                    )
                }
            }
        }
        for (shown in 0..3) {
            compose.runOnIdle { form = shown }
            compose.waitForIdle()
            if (shown != 1) assertEquals("the dialog's own window is at 200%", LARGE, dialogScale, 0.01f)
            val confirm = if (shown == 1) Tags.FAILURE_OK else Tags.CONFIRM_ACTION
            compose.onNodeWithTag(Tags.DIALOG_BODY).assert(hasScrollAction())
            if (shown != 3) {
                // The body scrolls under the title and buttons, which stay inside the dialog.
                assertInsideTheDialog(confirm)
                compose.onNodeWithTag(Tags.DIALOG_BODY).performScrollToNode(if (shown == 1) hasText("Android reported", substring = true) else hasTestTag(END))
                assertInsideTheDialog(confirm)
            } else {
                // With a field the whole dialog scrolls, so the buttons are reached under the field.
                assertInsideTheDialog(FIELD)
                compose.onNodeWithTag(Tags.DIALOG_BODY).performScrollToNode(hasTestTag(confirm))
                assertInsideTheDialog(confirm)
            }
        }
    }

    /** [tag]'s node lies wholly within the dialog's window and the screen. */
    private fun assertInsideTheDialog(tag: String) {
        val node = compose.onNodeWithTag(tag).fetchSemanticsNode().boundsInWindow
        val dialog = compose.onNode(isDialog()).fetchSemanticsNode().boundsInWindow
        val metrics = InstrumentationRegistry.getInstrumentation().targetContext.resources.displayMetrics
        val screen = Rect(0f, 0f, metrics.widthPixels.toFloat(), metrics.heightPixels.toFloat())
        assertTrue("$tag $node inside the dialog $dialog", dialog.contains(node))
        assertTrue("$tag $node on the screen $screen", screen.contains(node))
    }

    private fun Rect.contains(other: Rect): Boolean =
        other.left >= left - SLACK && other.top >= top - SLACK && other.right <= right + SLACK && other.bottom <= bottom + SLACK

    /**
     * The system font scale at [scale] while the activity runs, restored
     * after (Settings › Display › Font size); waits until the app sees it.
     */
    private class FontScaleRule(private val scale: Float) : ExternalResource() {
        private var before: String = ""

        override fun before() {
            before = shell("settings get system font_scale").trim()
            shell("settings put system font_scale $scale")
            awaitScale(scale)
        }

        override fun after() {
            if (before.isEmpty() || before == "null") shell("settings delete system font_scale") else shell("settings put system font_scale $before")
            awaitScale(before.toFloatOrNull() ?: 1f)
        }

        private fun awaitScale(wanted: Float) {
            val context = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext
            val deadline = SystemClock.uptimeMillis() + SETTLE_MS
            while (SystemClock.uptimeMillis() < deadline) {
                if (kotlin.math.abs(context.resources.configuration.fontScale - wanted) < 0.01f) return
                Thread.sleep(POLL_MS)
            }
        }

        private fun shell(command: String): String {
            val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
            return ParcelFileDescriptor.AutoCloseInputStream(automation.executeShellCommand(command)).use { it.readBytes().decodeToString() }
        }
    }

    private companion object {
        const val LARGE = 2f
        const val END = "end"
        const val FIELD = "field"
        const val SLACK = 1f
        const val SETTLE_MS = 5_000L
        const val POLL_MS = 100L
    }
}
