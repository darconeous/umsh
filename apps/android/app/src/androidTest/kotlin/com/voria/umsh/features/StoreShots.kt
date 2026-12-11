package com.voria.umsh.features

import android.os.ParcelFileDescriptor
import android.view.KeyEvent
import androidx.activity.ComponentActivity
import androidx.activity.enableEdgeToEdge
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.core.app.NotificationManagerCompat
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.app.AppRoot
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.ShotRule
import com.voria.umsh.app.Tags
import com.voria.umsh.app.stagedAir
import com.voria.umsh.core.MobileAppLifecycle
import com.voria.umsh.core.MobileStagingAirException
import com.voria.umsh.features.map.MapDebug
import com.voria.umsh.models.MeetExchange
import com.voria.umsh.services.preferences.OnboardingStep
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * The Play Store listing's phone screenshots: the whole app over the staged
 * trail-crew mesh, with the status bar in demo mode. Off unless the run
 * passes `-e shots <suffix>`; pass `-e realMap 1` too, so the map draws its
 * real tiles. Run it on a 1080 × 1920 screen (Play's 9:16):
 *
 *   adb shell wm size 1080x1920
 *   make android-shots CLASS=StoreShots SHOTS_OUT=build/store-shots
 *
 * `bounded-run.sh` puts the screen size back after.
 */
class StoreShots {
    @get:Rule(order = 0) val shots = ShotRule()

    @get:Rule(order = 1) val fresh = FreshHostRule()

    @get:Rule(order = 2) val compose = createAndroidComposeRule<ComponentActivity>()

    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()

    @Before
    fun onlyWhenAsked() = assumeTrue(shots.enabled)

    @Before
    fun cleanStatusBar() {
        shell("settings put global sysui_demo_allowed 1")
        demo("enter")
        demo("clock -e hhmm 0941")
        demo("battery -e level 100 -e plugged false")
        demo("network -e wifi show -e level 4 -e fully true")
        demo("network -e mobile hide")
        demo("notifications -e visible false")
    }

    @After
    fun restoreStatusBar() = demo("exit")

    private fun demo(command: String) {
        val parts = command.split(" ", limit = 2)
        shell("am broadcast -a com.android.systemui.demo -e command ${parts[0]}${parts.getOrNull(1)?.let { " $it" }.orEmpty()}")
    }

    private fun shell(command: String): String =
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command))
            .use { it.readBytes().decodeToString() }

    private fun shot(name: String) {
        // Arrivals' notifications would sit over the page's top as heads-ups.
        NotificationManagerCompat.from(instrumentation.targetContext).cancelAll()
        shots.take(name, compose, SETTLE_MS)
    }

    private fun start(): AppRuntime {
        val runtime = runBlocking {
            fresh.host.preferences.setFallbackScheme(true)
            fresh.host.ensureRuntime(staging = true)
            val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
            val runtime = ready.runtime
            runtime.setOnboarding(OnboardingStep.Done).await()
            withTimeout(TIMEOUT) { runtime.lifecycle.first { it is MobileAppLifecycle.Running } }
            withTimeout(TIMEOUT) { runtime.radio.first { it?.carriesThisPhone == true && it.position != null } }
            withTimeout(TIMEOUT) { runtime.appState.first { state -> state?.groupConversations?.isNotEmpty() == true } }
            withTimeout(TIMEOUT) { runtime.mapNodes.first { it != null && it.size >= STAGED_PINS } }
            runtime
        }
        // As MainActivity does, so the status bar draws dark on a light page.
        compose.runOnUiThread { compose.activity.enableEdgeToEdge() }
        compose.setContent { AppRoot(fresh.host) }
        waitFor(Tags.CONVERSATION_LIST)
        return runtime
    }

    private fun present(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun waitFor(tag: String) = compose.waitUntil(TIMEOUT) { present(tag) }

    private fun tab(tag: String) = compose.onAllNodesWithTag(tag)[0].performClick()

    private fun back() {
        instrumentation.sendKeyDownUpSync(KeyEvent.KEYCODE_BACK)
        compose.waitForIdle()
    }

    private fun peerAddress(runtime: AppRuntime, name: String): String =
        runtime.appState.value!!.peers.first { it.advertisedName == name || it.alias == name }.address

    @Test
    fun store() {
        val runtime = start()
        val maya = peerAddress(runtime, "Maya Ortiz")
        waitFor(Tags.conversationRow(maya))
        shot("store-1-conversations")

        compose.onNodeWithTag(Tags.conversationRow(maya)).performClick()
        waitFor(Tags.TRANSCRIPT)
        shot("store-2-thread")
        back()
        waitFor(Tags.CONVERSATION_LIST)

        val crew = runtime.appState.value!!.groupConversations.first { it.group.name == GROUP }
        compose.onNodeWithTag(Tags.conversationRow(crew.address)).performClick()
        waitFor(Tags.TRANSCRIPT)
        shot("store-3-group")
        back()
        waitFor(Tags.CONVERSATION_LIST)

        tab(Tags.NAV_MAP)
        waitFor(Tags.MAP_SHEET)
        compose.waitUntil(TIMEOUT) {
            var pins: Int? = null
            compose.runOnUiThread { pins = MapDebug.probe?.installed()?.pins }
            pins == STAGED_PINS
        }
        // Tiles arrive over the network after the pins.
        Thread.sleep(TILES_MS)
        shot("store-4-map")

        tab(Tags.NAV_PEERS)
        waitFor(Tags.PEERS_LIST)
        shot("store-5-peers")

        compose.onNodeWithTag(Tags.peerRow(maya)).performClick()
        waitFor(Tags.PEER_PAGE)
        compose.waitUntil(TIMEOUT) { MapDebug.cardSnapshots > 0 }
        Thread.sleep(TILES_MS)
        shot("store-6-peer")
        back()
        waitFor(Tags.PEERS_LIST)

        compose.onNodeWithTag(Tags.PEERS_ADD).performClick()
        waitFor(Tags.ADD_PEER)
        runBlocking { withTimeout(TIMEOUT) { runtime.meet.first { it?.exchange == MeetExchange.Idle } } }
        peerOpensAddPeer(second = false)
        peerOpensAddPeer(second = true)
        runBlocking {
            withTimeout(TIMEOUT) {
                runtime.meet.first { it != null && it.exchange == MeetExchange.Idle && it.devices.count { device -> device.asks } == 2 }
            }
        }
        shot("store-7-meet")
    }

    /** A staged peer opens Add peer and asks, once its session hears this phone's. */
    private fun peerOpensAddPeer(second: Boolean) = runBlocking {
        withTimeout(TIMEOUT) {
            while (true) {
                try {
                    if (second) fresh.stagedAir.air.secondPeerOpensAddPeer(true) else fresh.stagedAir.air.peerOpensAddPeer(true)
                    break
                } catch (_: MobileStagingAirException.NoPhone) {
                    delay(POLL_MS)
                }
            }
        }
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val SETTLE_MS = 1_200L
        const val TILES_MS = 6_000L
        const val POLL_MS = 200L
        const val STAGED_PINS = 7
        const val GROUP = "Trail Crew"
    }
}
