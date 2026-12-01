package com.voria.umsh.features

import android.Manifest
import android.os.Build
import android.view.inputmethod.InputMethodManager
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextReplacement
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import com.voria.umsh.app.AppRoot
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.ShotRule
import com.voria.umsh.app.Tags
import com.voria.umsh.features.scanner.CameraPresence
import com.voria.umsh.features.scanner.LocalCameraPresence
import com.voria.umsh.features.scanner.LocalFrameSource
import com.voria.umsh.services.preferences.OnboardingStep
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Screenshots of `groups.svg` 1–13, `new-group-chat.svg` 1–3 and
 * `qr-scanner.svg` 4 for the build report, in the real app root over the
 * staged air. Off unless the run passes `-e shots <suffix>`; they land in
 * the app's external files, under `shots/`. Nothing is sent.
 */
class GroupsShots {
    @get:Rule(order = 0) val shots = ShotRule()

    @get:Rule(order = 1) val fresh = FreshHostRule()

    @get:Rule(order = 2) val compose = createAndroidComposeRule<ComponentActivity>()

    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val context get() = instrumentation.targetContext
    private val camera = FakeFrameSource()

    @Before
    fun onlyWhenAsked() = assumeTrue(shots.enabled)

    private fun shot(name: String) = shots.take(name, compose, SETTLE_MS)

    private fun start(): AppRuntime {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            instrumentation.uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
        }
        instrumentation.uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.CAMERA)
        runBlocking {
            fresh.host.preferences.setFallbackScheme(true)
            fresh.host.preferences.setNotificationsAsked()
        }
        fresh.host.ensureRuntime(staging = true)
        val runtime = runBlocking {
            val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
            ready.runtime.setOnboarding(OnboardingStep.Done).await()
            withTimeout(TIMEOUT) { ready.runtime.radio.first { it?.carriesThisPhone == true } }
            withTimeout(TIMEOUT) { ready.runtime.appState.first { state -> state?.groups?.any { it.name == "Crew Leads" } == true } }
            ready.runtime
        }
        compose.setContent {
            CompositionLocalProvider(LocalFrameSource provides camera, LocalCameraPresence provides CameraPresence { true }) {
                AppRoot(fresh.host)
            }
        }
        return runtime
    }

    private fun present(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun waitFor(tag: String) = compose.waitUntil(TIMEOUT) { present(tag) }

    private fun waitGone(tag: String) = compose.waitUntil(TIMEOUT) { !present(tag) }

    private fun back() = UiDevice.getInstance(instrumentation).pressBack()

    private fun hideKeyboard() = compose.runOnUiThread {
        val view = compose.activity.window.decorView
        view.context.getSystemService(InputMethodManager::class.java).hideSoftInputFromWindow(view.windowToken, 0)
    }

    private fun AppRuntime.id(name: String) = appState.value!!.groups.first { it.name == name }.id

    private fun openGroups() {
        waitFor(Tags.NAV_SETTINGS)
        compose.onAllNodesWithTag(Tags.NAV_SETTINGS)[0].performClick()
        waitFor(Tags.SETTINGS_GROUPS)
        compose.onNodeWithTag(Tags.SETTINGS_GROUPS).performClick()
        waitFor(Tags.GROUPS)
    }

    private fun lookUp(input: String) {
        compose.onNodeWithTag(Tags.GROUP_JOIN_FIELD).performTextReplacement(input)
        compose.onNodeWithTag(Tags.GROUP_LOOK_UP).performClick()
        hideKeyboard()
        waitFor(Tags.GROUP_PREVIEW)
    }

    /** "Fire"'s invitation, for a group this phone no longer holds; with [keepAnother], another "Fire" held. */
    private fun fireInvitation(runtime: AppRuntime, keepAnother: Boolean): String = runBlocking {
        val fire = runtime.createPrivateGroup("Fire").await()
        val invitation = runtime.groupInvitation(fire).await()
        runtime.leaveGroup(fire).await()
        if (keepAnother) runtime.createPrivateGroup("Fire").await()
        invitation
    }

    /** Boards 1–2 and 10–13: the list, Add group, a private page, its Leave and its invitation; Public's statements and link. */
    @Test
    fun listAndPages() {
        val runtime = start()
        runBlocking {
            runtime.joinGroup("hike-club", null, openConversation = false).await()
            runtime.createPrivateGroup("Fire").await()
            runtime.createPrivateGroup("Hot Topic").await()
        }
        openGroups()
        waitFor(Tags.groupRow(runtime.id("Hot Topic")))
        shot("groups-1")
        compose.onNodeWithTag(Tags.GROUPS_ADD).performClick()
        waitFor(Tags.GROUPS_MENU_JOIN)
        shot("groups-2")
        compose.onNodeWithTag(Tags.GROUPS_ADD).performClick()
        waitGone(Tags.GROUPS_MENU_JOIN)

        compose.onNodeWithTag(Tags.GROUPS_LIST).performScrollToNode(hasTestTag(Tags.groupRow(runtime.id("Fire"))))
        compose.onNodeWithTag(Tags.groupRow(runtime.id("Fire"))).performClick()
        waitFor(Tags.GROUP_PAGE)
        shot("groups-10")
        compose.onNodeWithTag(Tags.GROUP_PAGE_LEAVE).performScrollTo().performClick()
        waitFor(Tags.CONFIRM_DIALOG)
        shot("groups-12")
        compose.onNodeWithTag(Tags.CONFIRM_CANCEL).performClick()
        waitGone(Tags.CONFIRM_DIALOG)
        compose.onNodeWithTag(Tags.GROUP_VERB_SHARE).performScrollTo().performClick()
        waitFor(Tags.GROUP_SHARE_WARNING)
        waitFor(Tags.QR_IMAGE)
        shot("groups-13")
        back()
        waitGone(Tags.QR_SHEET)
        back()
        waitFor(Tags.GROUPS_LIST)

        compose.onNodeWithTag(Tags.groupRow(runtime.id("Public"))).performClick()
        waitFor(Tags.GROUP_PAGE_STATEMENTS)
        compose.onNodeWithTag(Tags.GROUP_PAGE_STATEMENTS).performScrollTo()
        shot("groups-11")
        compose.onNodeWithTag(Tags.GROUP_PAGE_LEAVE).performScrollTo().performClick()
        waitFor(Tags.CONFIRM_DIALOG)
        shot("groups-12-public")
        compose.onNodeWithTag(Tags.CONFIRM_CANCEL).performClick()
        waitGone(Tags.CONFIRM_DIALOG)
        compose.onNodeWithTag(Tags.GROUP_VERB_SHARE).performScrollTo().performClick()
        waitFor(Tags.QR_IMAGE)
        shot("groups-13-public")
    }

    /** Boards 4–9: New group, Join with suggestions, then the previews: public, private (and its key shown), already joined, a conflict. */
    @Test
    fun createAndJoin() {
        val runtime = start()
        val invitation = fireInvitation(runtime, keepAnother = false)
        runBlocking {
            runtime.leaveGroup(runtime.id("Public")).await()
            runtime.joinGroup("hike-club", null, openConversation = false).await()
        }
        openGroups()
        compose.onNodeWithTag(Tags.GROUPS_ADD).performClick()
        waitFor(Tags.GROUPS_MENU_CREATE)
        compose.onNodeWithTag(Tags.GROUPS_MENU_CREATE).performClick()
        waitFor(Tags.GROUP_CREATE_NAME)
        compose.onNodeWithTag(Tags.GROUP_CREATE_NAME).performTextReplacement("Fire")
        hideKeyboard()
        shot("groups-4")
        back()
        waitGone(Tags.GROUP_CREATE)

        compose.onNodeWithTag(Tags.GROUPS_ADD).performClick()
        waitFor(Tags.GROUPS_MENU_JOIN)
        compose.onNodeWithTag(Tags.GROUPS_MENU_JOIN).performClick()
        waitFor(Tags.GROUP_JOIN_FIELD)
        hideKeyboard()
        shot("groups-5")
        lookUp("ridge-runners")
        shot("groups-6")
        lookUp(invitation)
        shot("groups-7")
        compose.onNodeWithTag(Tags.GROUP_KEY_EYE).performClick()
        waitFor(Tags.GROUP_KEY_VALUE)
        shot("groups-7-key")
        lookUp("hike-club")
        waitFor(Tags.GROUP_PREVIEW_JOINED)
        shot("groups-8")
        runBlocking { runtime.createPrivateGroup("Fire").await() }
        lookUp(invitation)
        waitFor(Tags.GROUP_PREVIEW_CONFLICT)
        shot("groups-9")
    }

    /** Board 3: no groups joined. */
    @Test
    fun empty() {
        val runtime = start()
        runBlocking {
            for (group in runtime.appState.value!!.groups.filter { it.joinedPhone }) runtime.leaveGroup(group.id).await()
        }
        openGroups()
        waitFor(Tags.GROUPS_EMPTY)
        shot("groups-3")
    }

    /** `new-group-chat.svg` 1–2 (3 is 1 in the dark run), then `qr-scanner.svg` 4 over Conversations. */
    @Test
    fun newGroupChatAndScannedCode() {
        val runtime = start()
        runBlocking {
            runtime.createPrivateGroup("Hot Topic").await()
            runtime.createPrivateGroup("Ridge SAR").await()
            runtime.joinGroup("trail-ops", null, openConversation = false).await()
        }
        waitFor(Tags.CONVERSATIONS_NEW_CHAT)
        compose.onNodeWithTag(Tags.CONVERSATIONS_NEW_CHAT).performClick()
        waitFor(Tags.NEW_CHAT_GROUP)
        compose.onNodeWithTag(Tags.NEW_CHAT_GROUP).performClick()
        waitFor(Tags.GROUP_CHOOSER)
        waitFor(Tags.chooserGroup(runtime.id("trail-ops")))
        shot("new-group-chat-1")
        back()
        waitGone(Tags.GROUP_CHOOSER)
        runBlocking {
            for (group in runtime.appState.value!!.groups.filter { it.joinedPhone && it.conversationAddress == null }) {
                runtime.openGroupConversation(group.id).await()
            }
        }
        compose.onNodeWithTag(Tags.CONVERSATIONS_NEW_CHAT).performClick()
        waitFor(Tags.NEW_CHAT_GROUP)
        compose.onNodeWithTag(Tags.NEW_CHAT_GROUP).performClick()
        waitFor(Tags.GROUP_CHOOSER_NONE)
        shot("new-group-chat-2")
        back()
        waitGone(Tags.GROUP_CHOOSER)

        camera.feeding = true
        camera.show("umsh:gs:ridge-runners")
        compose.onNodeWithTag(Tags.CONVERSATIONS_SCAN).performClick()
        waitFor(Tags.GROUP_SHEET)
        waitFor(Tags.GROUP_PREVIEW_NAME)
        shot("qr-scanner-4")
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val SETTLE_MS = 800L
    }
}
