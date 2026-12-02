package com.voria.umsh.features

import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsConfiguration
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.Density
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.R
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.Destination
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.LocalAppCoreHost
import com.voria.umsh.app.LocalAppRuntime
import com.voria.umsh.app.MeetDeviceId
import com.voria.umsh.app.ShellState
import com.voria.umsh.app.Tags
import com.voria.umsh.app.TestWindows
import com.voria.umsh.app.UmshKey
import com.voria.umsh.app.UmshShell
import com.voria.umsh.app.rememberShellState
import com.voria.umsh.core.MobileAppLifecycle
import com.voria.umsh.designsystem.LocalReducedMotion
import com.voria.umsh.designsystem.LocalWindowOverride
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.features.peers.LocalExchangeHost
import com.voria.umsh.models.MeetEnd
import com.voria.umsh.models.MeetExchange
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

/**
 * Add peer's radar and the code page (`docs/ux/src/apps/import-discovery-sharing.md`,
 * Meet in person) drawn from an exchange moved by hand ([FakeExchangeHost]),
 * each state held still: the ones the staged air passes in an instant
 * (this phone's ask, After Same), several devices asking at once, and the
 * endings it cannot reach; and what each tap makes of the exchange.
 */
class ExchangeDrawnTest {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private lateinit var shell: ShellState
    private val exchange = FakeExchangeHost()

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    private fun runtime(): AppRuntime = runBlocking {
        fresh.host.preferences.setFallbackScheme(true)
        fresh.host.ensureRuntime(staging = true)
        val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
        withTimeout(TIMEOUT) { ready.runtime.lifecycle.first { it is MobileAppLifecycle.Running } }
        withTimeout(TIMEOUT) { ready.runtime.appState.first { it != null } }
        ready.runtime
    }

    /** Add peer from the Peers list, drawn at [fontScale], with motion reduced or not as [reducedMotion] says. */
    private fun show(fontScale: Float? = null, reducedMotion: Boolean? = null) {
        val runtime = runtime()
        compose.setContent {
            val density = LocalDensity.current
            UmshTheme(fallbackScheme = true) {
                CompositionLocalProvider(
                    LocalAppRuntime provides runtime,
                    LocalAppCoreHost provides fresh.host,
                    LocalWindowOverride provides TestWindows.Phone,
                    LocalExchangeHost provides exchange,
                    LocalReducedMotion provides reducedMotion,
                    LocalDensity provides Density(density.density, fontScale ?: density.fontScale),
                ) {
                    val state = rememberShellState()
                    shell = state
                    UmshShell(state)
                }
            }
        }
        compose.waitUntil(TIMEOUT) { present(Tags.CONVERSATIONS_ROOT) }
        compose.onAllNodesWithTag(Tags.NAV_PEERS)[0].performClick()
        waitForTag(Tags.PEERS_ADD)
        compose.onNodeWithTag(Tags.PEERS_ADD).performClick()
        waitForTag(Tags.ADD_PEER)
        // Add peer on top wants the exchange open.
        compose.waitUntil(TIMEOUT) { "wanted true" in exchange.calls }
    }

    private fun present(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun count(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().size

    private fun waitForTag(tag: String) = compose.waitUntil(TIMEOUT) { present(tag) }

    private fun waitGone(tag: String) = compose.waitUntil(TIMEOUT) { !present(tag) }

    private fun text(tag: String): String = compose.onNodeWithTag(tag, useUnmergedTree = true).fetchSemanticsNode().config
        .getOrNull(SemanticsProperties.Text)?.joinToString("") { it.text }.orEmpty().filterNot { it in ISOLATES }

    private fun string(id: Int, vararg args: Any) = context.getString(id, *args)

    private fun stack() = shell.stacks.getValue(Destination.Peers).toList()

    /** The device [id] on the radar or its list. */
    private fun device(id: Long): SemanticsNodeInteraction =
        compose.onNode(hasTestTag(Tags.MEET_DEVICE) and SemanticsMatcher.expectValue(MeetDeviceId, id), useUnmergedTree = true)

    private fun config(id: Long): SemanticsConfiguration = device(id).fetchSemanticsNode().config

    private fun state(id: Long): String? = config(id).getOrNull(SemanticsProperties.StateDescription)

    private fun action(id: Long): String? = config(id).getOrNull(SemanticsActions.OnClick)?.label

    private fun disabled(id: Long) = SemanticsProperties.Disabled in config(id)

    @Test
    fun everyStateInTurn() {
        show()

        // Opening: nothing heard yet; You in the middle.
        exchange.meet.value = FakeExchangeHost.open(devices = emptyList())
        waitForTag(Tags.MEET_RADAR)
        waitForTag(Tags.MEET_YOU)
        compose.waitUntil(TIMEOUT) { text(Tags.MEET_CAPTION) == context.getText(R.string.meet_caption_empty).toString() }

        // Four devices, none asking: each asks its device.
        exchange.meet.value = FakeExchangeHost.open()
        compose.waitUntil(TIMEOUT) { count(Tags.MEET_DEVICE) == 4 }
        assertEquals(string(R.string.meet_caption_pick), text(Tags.MEET_CAPTION))
        assertEquals(string(R.string.meet_ask_action), action(FakeExchangeHost.pager.id))
        device(FakeExchangeHost.pager.id).performClick()
        compose.waitUntil(TIMEOUT) { "ask 2" in exchange.calls }

        // This phone asks the pager: it waits, on the radar.
        exchange.move(MeetExchange.Asking(FakeExchangeHost.pager), FakeExchangeHost.pager)
        compose.waitUntil(TIMEOUT) { state(FakeExchangeHost.pager.id) == string(R.string.meet_state_waiting) }
        assertEquals(string(R.string.meet_caption_waiting, "T-LoRa Pager"), text(Tags.MEET_CAPTION))
        assertEquals(string(R.string.meet_withdraw_action), action(FakeExchangeHost.pager.id))
        assertEquals(string(R.string.meet_ask_action), action(FakeExchangeHost.tdeck.id))
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.AddPeer(Destination.Peers)), stack())
        // Tapped again, the ask is withdrawn; another device is asked instead.
        device(FakeExchangeHost.pager.id).performClick()
        compose.waitUntil(TIMEOUT) { "withdraw" in exchange.calls }
        device(FakeExchangeHost.tdeck.id).performClick()
        compose.waitUntil(TIMEOUT) { "ask 4" in exchange.calls }

        // Two devices ask at once: both read as asking, and either is taken by a tap.
        exchange.move(MeetExchange.Idle, null)
        exchange.asked(FakeExchangeHost.pager.id, FakeExchangeHost.tdeck.id)
        compose.waitUntil(TIMEOUT) { text(Tags.MEET_CAPTION) == string(R.string.meet_caption_several) }
        for (id in listOf(FakeExchangeHost.pager.id, FakeExchangeHost.tdeck.id)) {
            assertEquals(string(R.string.meet_state_asking), state(id))
            assertEquals(string(R.string.meet_accept_action), action(id))
        }
        assertEquals(null, state(1))
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.AddPeer(Destination.Peers)), stack())
        exchange.calls.clear()
        device(FakeExchangeHost.tdeck.id).performClick()
        compose.waitUntil(TIMEOUT) { "ask 4" in exchange.calls }

        // Accepted: still the radar, and no tap does anything until the attempt begins.
        exchange.asked()
        exchange.move(MeetExchange.Accepted(FakeExchangeHost.tdeck), FakeExchangeHost.tdeck)
        compose.waitUntil(TIMEOUT) { disabled(FakeExchangeHost.tdeck.id) }
        assertTrue(disabled(FakeExchangeHost.pager.id))
        assertEquals(null, action(FakeExchangeHost.pager.id))
        assertEquals(string(R.string.meet_caption_waiting, "T-Deck"), text(Tags.MEET_CAPTION))
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.AddPeer(Destination.Peers)), stack())
        exchange.calls.clear()
        device(FakeExchangeHost.pager.id).performClick()
        compose.waitForIdle()
        assertTrue(exchange.calls.toString(), exchange.calls.none { it.startsWith("ask") || it == "withdraw" })

        // Comparing: the code page is pushed over Add peer.
        exchange.move(MeetExchange.Comparing(FakeExchangeHost.pager, 123_456, sent = false), FakeExchangeHost.pager)
        waitForTag(Tags.EXCHANGE_SAME)
        assertEquals(UmshKey.Exchange(Destination.Peers), stack().last())
        assertEquals("123 456", text(Tags.EXCHANGE_CODE))
        assertEquals(string(R.string.exchange_same), compose.onNodeWithTag(Tags.EXCHANGE_SAME).fetchSemanticsNode().config.getOrNull(SemanticsProperties.Text)!!.joinToString())
        compose.onNodeWithTag(Tags.EXCHANGE_SAME).performClick()
        compose.waitUntil(TIMEOUT) { "confirm true" in exchange.calls }
        compose.onNodeWithTag(Tags.EXCHANGE_DIFFERENT).performClick()
        compose.waitUntil(TIMEOUT) { "confirm false" in exchange.calls }

        // After Same: this side's check and the wait for the other.
        exchange.move(MeetExchange.Comparing(FakeExchangeHost.pager, 123_456, sent = true))
        waitForTag(Tags.EXCHANGE_SAME_PRESSED)
        waitGone(Tags.EXCHANGE_SAME)
        assertEquals(string(R.string.exchange_waiting, "T-LoRa Pager"), text(Tags.EXCHANGE_WAITING))
        compose.onNodeWithTag(Tags.EXCHANGE_WAITING_SPINNER).assertExists()

        // Codes that differ: back to the radar, why it ended over it, then the radar opens again.
        exchange.calls.clear()
        exchange.move(MeetExchange.Ended(MeetEnd.Different))
        waitGone(Tags.EXCHANGE)
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.AddPeer(Destination.Peers)), stack())
        compose.waitUntil(TIMEOUT) { present(Tags.MEET_NOTICE) && text(Tags.MEET_STATUS) == string(R.string.meet_notice_codes_differ) }
        compose.waitUntil(TIMEOUT) { "open again" in exchange.calls }
        waitGone(Tags.MEET_NOTICE)
        assertEquals(MeetExchange.Idle, exchange.meet.value!!.exchange)
        assertTrue("the leave is the core's, not the page's", "leave comparison" !in exchange.calls)

        // This phone's ask ended: why, over the radar, and the meet goes on without reopening.
        exchange.calls.clear()
        exchange.askEnded(FakeExchangeHost.pager, MeetEnd.Busy)
        compose.waitUntil(TIMEOUT) { present(Tags.MEET_NOTICE) && text(Tags.MEET_STATUS) == string(R.string.meet_notice_busy, "T-LoRa Pager") }
        waitGone(Tags.MEET_NOTICE)
        assertTrue(exchange.calls.toString(), "open again" !in exchange.calls)

        // The same ending in a meet opened again is new, and shows again.
        exchange.meet.value = FakeExchangeHost.open()
        compose.waitUntil(TIMEOUT) { count(Tags.MEET_DEVICE) == 4 }
        exchange.askEnded(FakeExchangeHost.pager, MeetEnd.Busy)
        waitForTag(Tags.MEET_NOTICE)
        waitGone(Tags.MEET_NOTICE)

        // An ending the core lets go of while it shows (the meet opened again) goes with it.
        exchange.askEnded(FakeExchangeHost.pager, MeetEnd.Busy)
        waitForTag(Tags.MEET_NOTICE)
        exchange.meet.value = FakeExchangeHost.open()
        waitGone(Tags.MEET_NOTICE)
    }

    @Test
    fun backFromTheCodesLeavesTheAttempt() {
        show()
        exchange.meet.value = FakeExchangeHost.open()
        exchange.move(MeetExchange.Comparing(FakeExchangeHost.pager, 42, sent = false), FakeExchangeHost.pager)
        waitForTag(Tags.EXCHANGE_CODE)
        assertEquals("000 042", text(Tags.EXCHANGE_CODE))
        exchange.calls.clear()
        compose.waitForIdle()
        InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK)
        waitGone(Tags.EXCHANGE)
        compose.waitUntil(TIMEOUT) { "leave comparison" in exchange.calls }
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.AddPeer(Destination.Peers)), stack())
        // The radar again under a fresh key; the page stays down.
        compose.waitUntil(TIMEOUT) { count(Tags.MEET_DEVICE) == 4 }
        assertTrue(!present(Tags.EXCHANGE))
    }

    @Test
    fun withNoRadioTheRingsAreDashedAndEmpty() {
        show()
        exchange.meet.value = FakeExchangeHost.open()
        compose.waitUntil(TIMEOUT) { count(Tags.MEET_DEVICE) == 4 }
        exchange.carries.value = false
        compose.waitUntil(TIMEOUT) { count(Tags.MEET_DEVICE) == 0 }
        waitForTag(Tags.MEET_RADAR)
        assertEquals(string(R.string.meet_no_radio), text(Tags.MEET_CAPTION))
        // The staging host holds a radio, so there is somewhere to connect.
        waitForTag(Tags.MEET_CONNECT_RADIO)
        exchange.carries.value = true
        compose.waitUntil(TIMEOUT) { count(Tags.MEET_DEVICE) == 4 }
        assertTrue(!present(Tags.MEET_CONNECT_RADIO))
    }

    /** Past six devices the radar gives way to a list, read and tapped as the radar is. */
    @Test
    fun aCrowdIsAList() {
        show()
        exchange.meet.value = FakeExchangeHost.open(FakeExchangeHost.crowd)
        waitForTag(Tags.MEET_LIST)
        assertTrue(!present(Tags.MEET_RADAR))
        assertEquals(7, count(Tags.MEET_DEVICE))
        exchange.asked(6)
        compose.waitUntil(TIMEOUT) { state(6) == string(R.string.meet_state_asking) }
        device(6).performScrollTo().performClick()
        compose.waitUntil(TIMEOUT) { "ask 6" in exchange.calls }
        // Back to four: the radar.
        exchange.meet.value = FakeExchangeHost.open()
        waitForTag(Tags.MEET_RADAR)
        assertTrue(!present(Tags.MEET_LIST))
    }

    /** At large text the radar is a list too, whatever the count; the caption carries a notice. */
    @Test
    fun largeTextIsAList() {
        show(fontScale = 1.5f)
        exchange.meet.value = FakeExchangeHost.open()
        waitForTag(Tags.MEET_LIST)
        assertTrue(!present(Tags.MEET_RADAR))
        assertEquals(4, count(Tags.MEET_DEVICE))
        exchange.askEnded(FakeExchangeHost.tdeck, MeetEnd.NotNow)
        compose.waitUntil(TIMEOUT) { text(Tags.MEET_CAPTION) == string(R.string.meet_notice_declined, "T-Deck") }
        compose.waitUntil(TIMEOUT) { text(Tags.MEET_CAPTION) == string(R.string.meet_caption_pick) }
    }

    /** With motion reduced, devices asking glow, and the caption says so. */
    @Test
    fun reducedMotionGlows() {
        show(reducedMotion = true)
        exchange.meet.value = FakeExchangeHost.open()
        exchange.asked(FakeExchangeHost.pager.id, FakeExchangeHost.tdeck.id)
        compose.waitUntil(TIMEOUT) { present(Tags.MEET_CAPTION) && text(Tags.MEET_CAPTION) == string(R.string.meet_caption_several_reduced) }
    }

    private companion object {
        const val TIMEOUT = 30_000L
        val ISOLATES = setOf('⁦', '⁧', '⁨', '⁩')
    }
}
