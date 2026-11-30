package com.voria.umsh.features

import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.Destination
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.LinkOrigin
import com.voria.umsh.app.LocalAppCoreHost
import com.voria.umsh.app.LocalAppRuntime
import com.voria.umsh.app.ShellState
import com.voria.umsh.app.ShotRule
import com.voria.umsh.app.ShotWindow
import com.voria.umsh.app.Tags
import com.voria.umsh.app.UmshKey
import com.voria.umsh.app.UmshShell
import com.voria.umsh.app.rememberShellState
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.features.remotemanagement.ManageTarget
import com.voria.umsh.services.preferences.OnboardingStep
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Screenshots of P5g's large-screen layouts on the run's real screen
 * (`-e window tablet` or `-e window landscape`), for the build report:
 * a page alone on Map's stack (no card), Manage device in the Settings
 * card, the capped pages, the drag handle, and a phone on its side; and
 * P5h's pages and dialogs above the shell.
 */
class LargeScreenShots {
    @get:Rule(order = 0) val shots = ShotRule()

    @get:Rule(order = 1) val fresh = FreshHostRule()

    @get:Rule(order = 2) val compose = createAndroidComposeRule<ComponentActivity>()

    private lateinit var shell: ShellState

    @Before
    fun onlyWhenAsked() = assumeTrue(shots.enabled)

    private fun shot(name: String) = shots.take(name, compose, SETTLE_MS)

    private fun present(tag: String) = compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty()

    private fun waitFor(tag: String) = compose.waitUntil(TIMEOUT) { present(tag) }

    private fun start(): AppRuntime {
        runBlocking { fresh.host.preferences.setFallbackScheme(true) }
        fresh.host.ensureRuntime(staging = true)
        val runtime = runBlocking {
            val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
            ready.runtime.setOnboarding(OnboardingStep.Done).await()
            withTimeout(TIMEOUT) { ready.runtime.radio.first { it?.provisioning != null && it.linkId != null } }
            withTimeout(TIMEOUT) { ready.runtime.appState.first { state -> state?.directConversations?.isNotEmpty() == true } }
            ready.runtime
        }
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                CompositionLocalProvider(LocalAppRuntime provides runtime, LocalAppCoreHost provides fresh.host) {
                    val state = rememberShellState()
                    shell = state
                    UmshShell(state)
                }
            }
        }
        waitFor(Tags.CONVERSATIONS_ROOT)
        return runtime
    }

    private fun node(runtime: AppRuntime): String = runtime.appState.value!!.peers.first { it.advertisedName == "Maya Ortiz" }.address

    /** On a tablet: the handle, pages alone on Map's stack, Manage in a card, and the capped pages. */
    @Test
    fun tablet() {
        shots.assumeWindow(ShotWindow.Tablet)
        val runtime = start()
        val thread = runtime.appState.value!!.directConversations.first().address
        compose.runOnUiThread { shell.openDetail(Destination.Conversations, UmshKey.Thread(thread)) }
        waitFor(Tags.PANE_DRAG_HANDLE)
        shot("large-thread-handle")

        val maya = node(runtime)
        compose.runOnUiThread {
            shell.select(Destination.Map)
            shell.push(Destination.Map, UmshKey.PeerPage(maya, Destination.Map))
        }
        waitFor(Tags.PEER_PAGE)
        shot("large-map-peer-page")

        val radio = ManageTarget.Radio(runtime.radio.value!!.linkId!!)
        compose.runOnUiThread {
            shell.select(Destination.Settings)
            shell.openDetail(Destination.Settings, UmshKey.RadioDetail)
            shell.openManageDevice(radio, Destination.Settings)
        }
        waitFor(Tags.MANAGE_DEVICE)
        shot("large-manage-in-settings")

        compose.runOnUiThread { shell.openChannels() }
        waitFor(Tags.CHANNELS_LIST)
        shot("large-channels")

        compose.runOnUiThread {
            shell.select(Destination.Peers)
            shell.openAddPeer(Destination.Peers)
        }
        waitFor(Tags.ADD_PEER)
        shot("large-add-peer")

        compose.runOnUiThread { shell.openRadioPicker() }
        waitFor(Tags.CHOOSE_RADIO)
        shot("large-radio-picker")
    }

    /**
     * P5h, on the run's screen (`-e window tablet|medium|fold`): pages above
     * the shell beside the rail and the dialog surface, against
     * `large-screen-dialogs.svg` (AO) and `large-screen-pages.svg` (AP).
     */
    @Test
    fun pagesAndDialogs() {
        shots.assumeWindow(ShotWindow.Tablet, ShotWindow.Medium, ShotWindow.Fold)
        val runtime = start()
        val maya = node(runtime)

        // AO-1, AO-4, AO-5: New channel over Settings › Channels.
        compose.runOnUiThread {
            shell.select(Destination.Settings)
            shell.openChannels()
            shell.openChannelCreate()
        }
        waitFor(Tags.CHANNEL_CREATE_NAME)
        compose.onNodeWithTag(Tags.CHANNEL_CREATE_NAME).performTextInput("Trail Crew")
        shot("large-ao-new-channel")
        compose.runOnUiThread { shell.popAppPage() }

        // AO-2: Join channel over Conversations, from New channel chat.
        compose.runOnUiThread {
            shell.select(Destination.Conversations)
            shell.openChannelJoin(forChat = true)
        }
        waitFor(Tags.CHANNEL_JOIN)
        shot("large-ao-join-channel")
        compose.runOnUiThread { shell.popAppPage() }

        // AP-1, AP-7: Radio Detail from the rail header; AP-3: Choose a radio over it.
        compose.onAllNodes(hasTestTag(Tags.RADIO_CONTROL) and hasAnyAncestor(hasTestTag(Tags.RAIL_HEADER)))[0].performClick()
        waitFor(Tags.RADIO_DETAIL)
        shot("large-ap-radio-detail")
        compose.runOnUiThread { shell.openRadioPicker() }
        waitFor(Tags.CHOOSE_RADIO)
        shot("large-ap-radio-picker")
        compose.runOnUiThread { while (shell.popAppPage()) Unit }

        // AP-2 and AP-4: a linked peer page, and Manage device pushed from it.
        compose.runOnUiThread { shell.openLinkedPeer(maya, LinkOrigin.InApp) }
        waitFor(Tags.PEER_PAGE)
        shot("large-ap-linked-peer")
        compose.runOnUiThread { shell.openManageDevice(ManageTarget.Peer(maya), null) }
        waitFor(Tags.MANAGE_DEVICE)
        shot("large-ap-manage-from-peer")
        compose.runOnUiThread { while (shell.popAppPage()) Unit }

        // AP-5: Device setup's scan list.
        compose.runOnUiThread { shell.openDeviceSetup() }
        waitFor(Tags.SETUP_GOAL_REPEATER)
        compose.onNodeWithTag(Tags.SETUP_GOAL_REPEATER).performClick()
        waitFor(Tags.SETUP_LIST)
        shot("large-ap-setup-list")
        compose.runOnUiThread { while (shell.popAppPage()) Unit }

        // AP-6: Manual path, then Add hop inside it.
        compose.runOnUiThread { shell.openManualPath(maya) }
        waitFor(Tags.MANUAL_PATH_PAGE)
        shot("large-ap-manual-path")
        if (present(Tags.MANUAL_PATH_ADD_HOP)) {
            compose.onNodeWithTag(Tags.MANUAL_PATH_ADD_HOP).performScrollTo().performClick()
            waitFor(Tags.ADD_HOP_PAGE)
            shot("large-ap-add-hop")
        }
        compose.runOnUiThread { while (shell.popAppPage()) Unit }

        // AC-14: Settings › Channels.
        compose.runOnUiThread { shell.select(Destination.Settings) }
        waitFor(Tags.CHANNELS_LIST)
        shot("large-ac14-channels")
    }

    /** A phone on its side (D24): the rail and one pane, the thread alone with Back, the map's side sheet. */
    @Test
    fun landscape() {
        shots.assumeWindow(ShotWindow.Landscape)
        val runtime = start()
        shot("large-landscape-conversations")
        val thread = runtime.appState.value!!.directConversations.first().address
        compose.onNodeWithTag(Tags.conversationRow(thread)).performClick()
        waitFor(Tags.THREAD)
        shot("large-landscape-thread")
        compose.runOnUiThread { shell.select(Destination.Settings) }
        waitFor(Tags.SETTINGS_ROOT)
        shot("large-landscape-settings")
        compose.runOnUiThread { shell.select(Destination.Map) }
        waitFor(Tags.MAP_SIDE_SHEET)
        shot("large-landscape-map")
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val SETTLE_MS = 1_500L
    }
}
