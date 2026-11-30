package com.voria.umsh.features

import android.content.Intent
import android.net.Uri
import android.os.Process
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeDown
import androidx.core.content.IntentCompat
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.R
import com.voria.umsh.app.AppRoot
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.Tags
import com.voria.umsh.app.TestUmshApplication
import com.voria.umsh.app.scrollToRow
import com.voria.umsh.core.mobileApiVersion
import com.voria.umsh.services.diagnostics.LogEntry
import com.voria.umsh.services.diagnostics.SystemLogReader
import com.voria.umsh.services.mobilecore.AppLog
import com.voria.umsh.services.preferences.OnboardingStep
import java.io.File
import java.util.UUID
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Diagnostics (`settings.svg` 7 as redrawn, P4-D14): the versions, this
 * app's lines from the system log with All and Errors, a line from another
 * process of this app (P4-D15), and Share diagnostics through a content URI.
 */
class DiagnosticsTest {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val context get() = instrumentation.targetContext
    private val application get() = context.applicationContext as TestUmshApplication

    @Before
    fun clearLaunches() = application.launches.clear()

    private fun start(staging: Boolean = false) {
        runBlocking {
            fresh.host.preferences.setFallbackScheme(true)
            fresh.host.ensureRuntime(staging)
            val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
            ready.runtime.setOnboarding(OnboardingStep.Done).await()
            if (staging) withTimeout(TIMEOUT) { ready.runtime.radio.first { it?.provisioning != null } }
        }
        compose.setContent { AppRoot(fresh.host) }
        waitFor(Tags.NAV_SETTINGS)
        compose.onAllNodesWithTag(Tags.NAV_SETTINGS)[0].performClick()
        waitFor(Tags.SETTINGS_LIST)
        compose.scrollToRow(Tags.SETTINGS_LIST, Tags.SETTINGS_DIAGNOSTICS).performClick()
        waitFor(Tags.DIAGNOSTICS_LIST)
    }

    private fun waitFor(tag: String) = compose.waitUntil("$tag shown", TIMEOUT) {
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty()
    }

    private fun shown(text: String): Boolean = compose.onAllNodes(hasText(text, substring = true)).fetchSemanticsNodes().isNotEmpty()

    /** Scrolls the log to [text] once a read has it, pulling to refresh until one does. */
    private fun awaitLine(text: String) {
        compose.waitUntil("$text read", TIMEOUT) {
            if (compose.onAllNodesWithTag(Tags.DIAGNOSTICS_READING).fetchSemanticsNodes().isNotEmpty()) return@waitUntil false
            val found = runCatching {
                compose.onNodeWithTag(Tags.DIAGNOSTICS_LIST).performScrollToNode(hasText(text, substring = true))
            }.isSuccess
            if (!found) pull()
            found
        }
    }

    private fun pull() {
        compose.onNodeWithTag(Tags.DIAGNOSTICS_LIST).performScrollToNode(hasTestTag(Tags.DIAGNOSTICS_APP))
        compose.onNodeWithTag(Tags.DIAGNOSTICS_LIST).performTouchInput { swipeDown() }
        compose.waitForIdle()
    }

    /**
     * The versions, then an `AppLog.i` marker under All that Errors hides,
     * and an `AppLog.e` marker Errors shows.
     */
    @Test
    fun theLogShowsTheAppsLinesAndErrorsShowsOnlyErrors() {
        val marker = UUID.randomUUID().toString()
        AppLog.i(TAG, "diagnostics info $marker")
        AppLog.e(TAG, "diagnostics error $marker")
        start()

        compose.onNodeWithTag(Tags.DIAGNOSTICS_APP).assertTextContains("0.1 (1)")
        compose.onNodeWithTag(Tags.DIAGNOSTICS_ANDROID).assertTextContains(android.os.Build.VERSION.RELEASE)
        compose.onNodeWithTag(Tags.DIAGNOSTICS_DEVICE).assertTextContains(android.os.Build.MODEL, substring = true)
        compose.onNodeWithTag(Tags.DIAGNOSTICS_CORE_API).assertTextContains(mobileApiVersion().toString())
        // No radio has been read: its rows are left out.
        compose.onNodeWithTag(Tags.DIAGNOSTICS_CAPABILITIES).assertDoesNotExist()
        compose.onNodeWithTag(Tags.DIAGNOSTICS_FILTER_ALL).assertIsSelected()

        awaitLine("diagnostics info $marker")
        awaitLine("diagnostics error $marker")

        compose.scrollToRow(Tags.DIAGNOSTICS_LIST, Tags.DIAGNOSTICS_FILTER_ERRORS).performClick()
        compose.onNodeWithTag(Tags.DIAGNOSTICS_FILTER_ERRORS).assertIsSelected()
        compose.waitForIdle()
        // The info line was logged just before the error line, so unfiltered it would be composed right below it.
        compose.onNodeWithTag(Tags.DIAGNOSTICS_LIST).performScrollToNode(hasText("diagnostics error $marker", substring = true))
        assertFalse(shown("diagnostics info $marker"))
        // And it is nowhere in the list: scrolling to it finds nothing.
        assertTrue(
            runCatching {
                compose.onNodeWithTag(Tags.DIAGNOSTICS_LIST).performScrollToNode(hasText("diagnostics info $marker", substring = true))
            }.isFailure,
        )

        compose.scrollToRow(Tags.DIAGNOSTICS_LIST, Tags.DIAGNOSTICS_FILTER_ALL).performClick()
        awaitLine("diagnostics info $marker")
    }

    /**
     * The rows' Refresh action (TalkBack's way to do what a pull does) reads
     * the log again: a line logged after the first read appears, unpulled.
     */
    @Test
    fun theRefreshActionReadsTheLogAgain() {
        start()
        val first = UUID.randomUUID().toString()
        AppLog.i(TAG, "diagnostics first $first")
        awaitLine("diagnostics first $first")

        val marker = UUID.randomUUID().toString()
        AppLog.i(TAG, "diagnostics refreshed $marker")
        val label = context.getString(R.string.diagnostics_refresh)
        val refresh = compose.onAllNodesWithTag(Tags.DIAGNOSTICS_ENTRY).onFirst().fetchSemanticsNode()
            .config[SemanticsActions.CustomActions].single { it.label == label }
        compose.runOnIdle { refresh.action() }
        compose.waitUntil("refreshed", TIMEOUT) {
            runCatching {
                compose.onNodeWithTag(Tags.DIAGNOSTICS_LIST).performScrollToNode(hasText("diagnostics refreshed $marker", substring = true))
            }.isSuccess
        }
    }

    /**
     * A line another process of this app's uid logged is read (P4-D15):
     * `log`, run as the app (`run-as`), is a process the test is not. When
     * the run staged a crash of the app first (`-e diagnostics_crash
     * <pid>`), that process's AndroidRuntime lines are read too.
     */
    @Test
    fun anotherProcessOfThisAppIsRead() {
        val marker = UUID.randomUUID().toString()
        shell("run-as ${context.packageName} log -p i -t umsh.previous previous $marker")
        val lines = runBlocking { SystemLogReader().read() }
        val line = lines.single { it.message == "previous $marker" }
        assertEquals("umsh.previous", line.tag)
        assertEquals(LogEntry.Level.Info, line.level)
        assertNotEquals(Process.myPid(), line.pid)

        InstrumentationRegistry.getArguments().getString("diagnostics_crash")?.toIntOrNull()?.let { crashed ->
            val crash = lines.filter { it.pid == crashed && it.tag == "AndroidRuntime" }
            assertTrue("the crashed process's AndroidRuntime lines", crash.any { it.level == LogEntry.Level.Error && it.message.contains("FATAL EXCEPTION") })
        }

        start()
        awaitLine("previous $marker")
    }

    /**
     * Share diagnostics hands the Sharesheet a chooser over a send whose
     * content URI reads back the export; the cache holds that one file.
     */
    @Test
    fun shareHandsTheSharesheetTheExport() {
        val marker = UUID.randomUUID().toString()
        AppLog.i(TAG, "diagnostics share $marker")
        start(staging = true)
        compose.onNodeWithTag(Tags.DIAGNOSTICS_CAPABILITIES).assertExists()
        awaitLine("diagnostics share $marker")
        compose.onNodeWithTag(Tags.DIAGNOSTICS_SHARE).assertIsEnabled().performClick()
        compose.waitUntil("shared", TIMEOUT) { application.launches.shares.isNotEmpty() }

        val chooser = application.launches.shares.single()
        assertEquals(Intent.ACTION_CHOOSER, chooser.action)
        val send = IntentCompat.getParcelableExtra(chooser, Intent.EXTRA_INTENT, Intent::class.java)!!
        assertEquals(Intent.ACTION_SEND, send.action)
        assertEquals("text/plain", send.type)
        assertTrue(send.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION != 0)
        val uri = IntentCompat.getParcelableExtra(send, Intent.EXTRA_STREAM, Uri::class.java)!!
        assertEquals("content", uri.scheme)
        assertEquals("${context.packageName}.diagnostics", uri.authority)
        assertEquals(uri, send.clipData!!.getItemAt(0).uri)

        val text = context.contentResolver.openInputStream(uri)!!.use { it.readBytes().toString(Charsets.UTF_8) }
        assertTrue(text.startsWith("UMSH diagnostics\napp: 0.1 (1)\nandroid: "))
        assertTrue(text.contains("\ncore-api: ${mobileApiVersion()}\n"))
        assertTrue(text.contains("\nradio-firmware: "))
        assertTrue(text.contains("\nulcp: "))
        assertTrue(text.contains(" info umsh.diagnostics-test[${Process.myPid()}] diagnostics share $marker\n"))
        val name = context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)!!.use {
            it.moveToFirst()
            it.getString(0)
        }
        assertTrue(name, Regex("""UMSH Diagnostics \d{4}-\d{2}-\d{2} \d{4}\.txt""").matches(name))
        assertEquals(listOf(name), File(context.cacheDir, "diagnostics").list()!!.toList())
    }

    /**
     * An export that cannot be written opens the shared failure dialog (D-8):
     * "Couldn’t share diagnostics", the reason Android gave, Copy details and
     * OK; nothing reaches the Sharesheet. The write is made to fail for real:
     * a file the export cannot delete keeps its folder from being made anew.
     */
    @Test
    fun anExportThatCannotBeWrittenSaysWhy() {
        val folder = File(context.cacheDir, "diagnostics")
        val locked = File(folder, "locked")
        try {
            check(locked.mkdirs() || locked.isDirectory)
            File(locked, "kept").writeText("kept")
            check(locked.setWritable(false))
            start()
            // Share is enabled once the log has been read.
            compose.waitUntil("log read", TIMEOUT) {
                runCatching { compose.onNodeWithTag(Tags.DIAGNOSTICS_SHARE).assertIsEnabled() }.isSuccess
            }
            compose.onNodeWithTag(Tags.DIAGNOSTICS_SHARE).performClick()
            waitFor(Tags.FAILURE_DIALOG)
            assertTrue(shown(context.getString(R.string.diagnostics_share_failed_title)))
            val reason = context.getString(R.string.failure_reason_android, context.getString(R.string.android_reason_io))
            assertTrue(reason, shown(reason))
            compose.onNodeWithTag(Tags.FAILURE_COPY_DETAILS).assertExists()
            compose.onNodeWithTag(Tags.FAILURE_OK).performClick()
            compose.waitUntil("dismissed", TIMEOUT) { compose.onAllNodesWithTag(Tags.FAILURE_DIALOG).fetchSemanticsNodes().isEmpty() }
            assertTrue(application.launches.shares.isEmpty())
            compose.onNodeWithTag(Tags.DIAGNOSTICS_SHARE).assertIsEnabled()
        } finally {
            locked.setWritable(true)
            folder.deleteRecursively()
        }
    }

    private fun shell(command: String): String =
        instrumentation.uiAutomation.executeShellCommand(command).let { descriptor ->
            android.os.ParcelFileDescriptor.AutoCloseInputStream(descriptor).use { it.readBytes().toString(Charsets.UTF_8) }
        }

    private companion object {
        const val TIMEOUT = 30_000L
        const val TAG = "umsh.diagnostics-test"
    }
}
