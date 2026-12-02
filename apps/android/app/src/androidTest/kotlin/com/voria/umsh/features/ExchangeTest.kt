package com.voria.umsh.features

import androidx.activity.ComponentActivity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsConfiguration
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.text.VerbatimTtsAnnotation
import androidx.lifecycle.Lifecycle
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
import com.voria.umsh.app.stagedAir
import com.voria.umsh.core.MobileAppLifecycle
import com.voria.umsh.core.MobileStagingAirException
import com.voria.umsh.designsystem.LocalWindowOverride
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.features.peers.ExchangeCode
import com.voria.umsh.features.peers.LocalExchangeHost
import com.voria.umsh.models.MeetExchange
import com.voria.umsh.models.MeetState
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

/**
 * Contact exchange on Add peer's radar (`docs/ux/src/apps/import-discovery-sharing.md`,
 * Meet in person) over the staged air, whose T-LoRa Pager and T-Deck open
 * Add peer, ask or agree, and press Same a moment after the code shows.
 * This phone's ask and After Same pass in an instant there; the
 * staged-host half of [ExchangeDrawnTest] holds them still.
 */
class ExchangeTest {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private lateinit var shell: ShellState

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    private fun runtime(): AppRuntime = runBlocking {
        fresh.host.preferences.setFallbackScheme(true)
        fresh.host.ensureRuntime(staging = true)
        val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
        val runtime = ready.runtime
        withTimeout(TIMEOUT) { runtime.lifecycle.first { it is MobileAppLifecycle.Running } }
        withTimeout(TIMEOUT) { runtime.radio.first { it?.carriesThisPhone == true } }
        withTimeout(TIMEOUT) { runtime.appState.first { it != null } }
        runtime
    }

    private fun show(runtime: AppRuntime, content: @Composable () -> Unit = {}) {
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                CompositionLocalProvider(
                    LocalAppRuntime provides runtime,
                    LocalAppCoreHost provides fresh.host,
                    LocalWindowOverride provides TestWindows.Phone,
                ) {
                    val state = rememberShellState()
                    shell = state
                    UmshShell(state)
                    content()
                }
            }
        }
        waitForTag(Tags.CONVERSATIONS_ROOT)
    }

    private fun present(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun waitForTag(tag: String) = compose.waitUntil(TIMEOUT) { present(tag) }

    private fun waitGone(tag: String) = compose.waitUntil(TIMEOUT) { !present(tag) }

    private fun text(tag: String): String = compose.onNodeWithTag(tag, useUnmergedTree = true).fetchSemanticsNode().config
        .getOrNull(SemanticsProperties.Text)?.joinToString("") { it.text }.orEmpty()

    private fun mergedText(tag: String): String = compose.onNodeWithTag(tag).fetchSemanticsNode().config
        .getOrNull(SemanticsProperties.Text)?.joinToString("") { it.text }.orEmpty()

    private fun string(id: Int, vararg args: Any) = context.getString(id, *args)

    private fun stack(destination: Destination) = shell.stacks.getValue(destination).toList()

    private fun openFromPeers() {
        compose.onAllNodesWithTag(Tags.NAV_PEERS)[0].performClick()
        waitForTag(Tags.PEERS_ADD)
        compose.onNodeWithTag(Tags.PEERS_ADD).performClick()
        waitForTag(Tags.ADD_PEER)
    }

    private fun openFromConversations() {
        waitForTag(Tags.CONVERSATIONS_NEW_CHAT)
        compose.onNodeWithTag(Tags.CONVERSATIONS_NEW_CHAT).performClick()
        waitForTag(Tags.NEW_CHAT_MESSAGE)
        compose.onNodeWithTag(Tags.NEW_CHAT_MESSAGE).performClick()
        waitForTag(Tags.ADD_PEER)
    }

    private fun meetWhere(runtime: AppRuntime, what: String, predicate: (MeetState?) -> Boolean): MeetState? = runBlocking {
        try {
            withTimeout(TIMEOUT) { runtime.meet.first(predicate) }
        } catch (error: Exception) {
            throw AssertionError("never: $what (last ${runtime.meet.value})", error)
        }
    }

    /** The staged T-LoRa Pager opens Add peer ([asking], it asks), once its session hears this phone's. */
    private fun peerOpensAddPeer(asking: Boolean) = runBlocking {
        withTimeout(TIMEOUT) {
            while (true) {
                try {
                    fresh.stagedAir.air.peerOpensAddPeer(asking)
                    break
                } catch (_: MobileStagingAirException.NoPhone) {
                    delay(POLL_MS)
                }
            }
        }
    }

    /** The second staged peer, a T-Deck, opens Add peer ([asking], it asks), once its session hears this phone's. */
    private fun secondPeerOpensAddPeer(asking: Boolean) = runBlocking {
        withTimeout(TIMEOUT) {
            while (true) {
                try {
                    fresh.stagedAir.air.secondPeerOpensAddPeer(asking)
                    break
                } catch (_: MobileStagingAirException.NoPhone) {
                    delay(POLL_MS)
                }
            }
        }
    }

    /** The device [id] on the radar or its list. */
    private fun device(id: Long): SemanticsNodeInteraction =
        compose.onNode(hasTestTag(Tags.MEET_DEVICE) and SemanticsMatcher.expectValue(MeetDeviceId, id), useUnmergedTree = true)

    private fun config(id: Long): SemanticsConfiguration = device(id).fetchSemanticsNode().config

    private fun listed(id: Long) = compose.onAllNodes(hasTestTag(Tags.MEET_DEVICE) and SemanticsMatcher.expectValue(MeetDeviceId, id), useUnmergedTree = true)
        .fetchSemanticsNodes().isNotEmpty()

    /** The radar lists the pager; tapping it asks it, and the pager agrees. */
    private fun askThePager(runtime: AppRuntime) {
        meetWhere(runtime, "open") { it?.exchange == MeetExchange.Idle }
        peerOpensAddPeer(asking = false)
        val pager = meetWhere(runtime, "the pager listed") { it?.devices?.any { device -> device.model == PAGER } == true }!!
            .devices.first { it.model == PAGER }
        compose.waitUntil(TIMEOUT) { listed(pager.id) }
        device(pager.id).performClick()
    }

    /** Waits for [count] devices asking, and gives their ids, oldest ask first. */
    private fun askers(runtime: AppRuntime, count: Int): List<Long> {
        val ids = meetWhere(runtime, "$count asking") { it != null && it.exchange == MeetExchange.Idle && it.devices.count { device -> device.asks } == count }!!.askers
        compose.waitUntil(TIMEOUT) { ids.all { id -> listed(id) && config(id).getOrNull(SemanticsProperties.StateDescription) == string(R.string.meet_state_asking) } }
        return ids
    }

    // --- Being asked, comparing, exchanged -------------------------------------

    @Test
    fun beingAskedThenSameOnBothLandsOnTheNewPeersPage() {
        val runtime = runtime()
        show(runtime)
        openFromPeers()
        // Open: this phone in the middle; nothing heard yet.
        waitForTag(Tags.MEET_YOU)
        meetWhere(runtime, "open") { it?.exchange == MeetExchange.Idle }

        // The pager asks: it bounces on the radar, with no dialog; tapping it accepts.
        peerOpensAddPeer(asking = true)
        val asker = askers(runtime, 1).single()
        assertEquals(PAGER, runtime.meet.value!!.devices.first { it.id == asker }.model)
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.AddPeer(Destination.Peers)), stack(Destination.Peers))
        device(asker).performClick()

        // The code page is pushed over Add peer; the meet stays open under it.
        waitForTag(Tags.EXCHANGE_CODE)
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.AddPeer(Destination.Peers), UmshKey.Exchange(Destination.Peers)), stack(Destination.Peers))
        val comparing = runtime.meet.value!!.exchange as MeetExchange.Comparing
        assertEquals(ExchangeCode.grouped(comparing.code), text(Tags.EXCHANGE_CODE).filter { it.isDigit() || it == ' ' })
        // Its title: the other device's glyph and model.
        assertEquals("T-LoRa Pager", mergedText(Tags.EXCHANGE_TITLE))

        // Same before the pager's, so this side waits with its check.
        compose.onNodeWithTag(Tags.EXCHANGE_SAME).performClick()
        compose.waitUntil(TIMEOUT) { present(Tags.EXCHANGE_SAME_PRESSED) || present(Tags.PEER_PAGE) }

        // The new peer's page replaces Add peer and the exchange.
        val exchanged = meetWhere(runtime, "exchanged") { it?.exchange is MeetExchange.Exchanged }!!.exchange as MeetExchange.Exchanged
        waitForTag(Tags.PEER_PAGE)
        compose.waitUntil(TIMEOUT) { stack(Destination.Peers) == listOf(UmshKey.PeersRoot, UmshKey.PeerPage(exchanged.peerAddress, Destination.Peers)) }
        // The page is not a meet page: the meet closes behind it.
        meetWhere(runtime, "closed behind the page") { it == null || it.exchange == MeetExchange.Closed }
        compose.onNodeWithTag(Tags.TOP_BAR_BACK).performClick()
        compose.waitUntil(TIMEOUT) { stack(Destination.Peers) == listOf(UmshKey.PeersRoot) }
    }

    /** D11: from New message, the exchange and the new peer's page stay on Conversations. */
    @Test
    fun fromConversationsTheExchangeStaysThere() {
        val runtime = runtime()
        show(runtime)
        openFromConversations()
        meetWhere(runtime, "open") { it?.exchange == MeetExchange.Idle }
        peerOpensAddPeer(asking = true)
        device(askers(runtime, 1).single()).performClick()
        waitForTag(Tags.EXCHANGE_SAME)
        assertEquals(UmshKey.Exchange(Destination.Conversations), stack(Destination.Conversations).last())
        compose.onNodeWithTag(Tags.EXCHANGE_SAME).performClick()
        val exchanged = meetWhere(runtime, "exchanged") { it?.exchange is MeetExchange.Exchanged }!!.exchange as MeetExchange.Exchanged
        compose.waitUntil(TIMEOUT) {
            stack(Destination.Conversations) == listOf(UmshKey.ConversationsRoot, UmshKey.PeerPage(exchanged.peerAddress, Destination.Conversations))
        }
        assertEquals(Destination.Conversations, shell.selected)
    }

    /** Two devices ask at once: both bounce, and the one tapped is the one compared with. */
    @Test
    fun twoPeersAskAtOnceAndEitherCanBeTaken() {
        val runtime = runtime()
        show(runtime)
        openFromPeers()
        meetWhere(runtime, "open") { it?.exchange == MeetExchange.Idle }
        peerOpensAddPeer(asking = true)
        secondPeerOpensAddPeer(asking = true)
        val both = askers(runtime, 2)
        compose.waitUntil(TIMEOUT) { text(Tags.MEET_CAPTION) == string(R.string.meet_caption_several) }
        val tdeck = runtime.meet.value!!.devices.first { it.model == TDECK }
        assertTrue(tdeck.id in both)
        device(tdeck.id).performClick()
        waitForTag(Tags.EXCHANGE_CODE)
        assertEquals(tdeck.id, (runtime.meet.value!!.exchange as MeetExchange.Comparing).device.id)
        assertEquals("T-Deck", mergedText(Tags.EXCHANGE_TITLE))
    }

    // --- Asking from the radar; codes that differ ------------------------------

    @Test
    fun askingThenDifferentShowsWhyAndOpensAgain() {
        val runtime = runtime()
        show(runtime)
        openFromPeers()
        val peersBefore = runtime.appState.value!!.peers.map { it.address }.toSet()
        val colorBefore = meetWhere(runtime, "a color") { it?.ownColorRgb != null }!!.ownColorRgb
        askThePager(runtime)
        // This phone's ask passes as soon as the pager agrees; the page is up through it.
        waitForTag(Tags.EXCHANGE)
        waitForTag(Tags.EXCHANGE_DIFFERENT)
        compose.onNodeWithTag(Tags.EXCHANGE_DIFFERENT).performClick()

        // Back on the radar, why it ended over it.
        waitGone(Tags.EXCHANGE)
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.AddPeer(Destination.Peers)), stack(Destination.Peers))
        compose.waitUntil(TIMEOUT) { present(Tags.MEET_NOTICE) && text(Tags.MEET_STATUS) == string(R.string.meet_notice_codes_differ) }
        // Nothing saved.
        assertEquals(peersBefore, runtime.appState.value!!.peers.map { it.address }.toSet())

        // Then the radar opens again, under a fresh key and color.
        waitGone(Tags.MEET_NOTICE)
        val after = meetWhere(runtime, "open again") { it?.exchange == MeetExchange.Idle && it.ownColorRgb != null }!!
        assertNotEquals(colorBefore, after.ownColorRgb)
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.AddPeer(Destination.Peers)), stack(Destination.Peers))
    }

    @Test
    fun backLeavesTheAttemptForBothAndThePageStaysClosed() {
        val runtime = runtime()
        show(runtime)
        openFromPeers()
        askThePager(runtime)
        waitForTag(Tags.EXCHANGE_SAME)
        compose.onNodeWithTag(Tags.TOP_BAR_BACK).performClick()
        waitGone(Tags.EXCHANGE)
        meetWhere(runtime, "backed out") { it != null && !it.exchange.showsCodes }
        // It does not come back for the attempt it left.
        Thread.sleep(SETTLE_MS)
        compose.waitForIdle()
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.AddPeer(Destination.Peers)), stack(Destination.Peers))
        assertTrue(!present(Tags.EXCHANGE))
    }

    // --- Rotate, background ------------------------------------------------------

    /** Leaving the app closes the meet (the one deliberate close); coming back opens it afresh, on Add peer. */
    @Test
    fun backgroundClosesTheMeetAndReturningOpensItAgain() {
        val runtime = runtime()
        show(runtime)
        openFromPeers()
        askThePager(runtime)
        waitForTag(Tags.EXCHANGE_SAME)

        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        meetWhere(runtime, "closed in the background") { it == null || it.exchange == MeetExchange.Closed }
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        waitGone(Tags.EXCHANGE)
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.AddPeer(Destination.Peers)), stack(Destination.Peers))
        meetWhere(runtime, "open again") { it?.exchange == MeetExchange.Idle }
    }

    /** With no radio carrying this phone, the rings are dashed and empty, and the line says so. */
    @Test
    fun withoutTheRadioTheRadarIsEmpty() {
        val runtime = runtime()
        show(runtime)
        openFromPeers()
        waitForTag(Tags.MEET_CAPTION)
        compose.waitUntil(TIMEOUT) { text(Tags.MEET_CAPTION) == context.getText(R.string.meet_caption_empty).toString() }
        fresh.stagedAir.setLinkUp(false)
        compose.waitUntil(TIMEOUT) { text(Tags.MEET_CAPTION) == string(R.string.meet_no_radio) }
        assertTrue(!present(Tags.MEET_DEVICE))
        assertTrue(present(Tags.MEET_RADAR))
        fresh.stagedAir.setLinkUp(true)
        compose.waitUntil(TIMEOUT) { text(Tags.MEET_CAPTION) != string(R.string.meet_no_radio) }
    }

    // --- TalkBack (§3.10) ------------------------------------------------------

    @Test
    fun whatTalkBackReads() {
        val runtime = runtime()
        show(runtime)
        openFromPeers()
        meetWhere(runtime, "open") { it?.exchange == MeetExchange.Idle }
        // The title is a heading; the radar is read as one group: You, then those asking, then the rest.
        compose.onNode(hasText(string(R.string.meet_title)), useUnmergedTree = true).assert(SemanticsMatcher.keyIsDefined(SemanticsProperties.Heading))
        compose.onNodeWithTag(Tags.MEET_RADAR, useUnmergedTree = true).assert(SemanticsMatcher.expectValue(SemanticsProperties.IsTraversalGroup, true))
        val you = compose.onNodeWithTag(Tags.MEET_YOU, useUnmergedTree = true).fetchSemanticsNode().config
        assertEquals(-1f, you.getOrNull(SemanticsProperties.TraversalIndex))
        val colors = listOf(
            R.string.meet_color_red, R.string.meet_color_orange, R.string.meet_color_yellow, R.string.meet_color_green, R.string.meet_color_teal,
            R.string.meet_color_blue, R.string.meet_color_purple, R.string.meet_color_pink, R.string.meet_color_gray,
        ).map { string(it) }
        compose.waitUntil(TIMEOUT) { runtime.meet.value?.ownColorRgb != null && compose.onNodeWithTag(Tags.MEET_YOU, useUnmergedTree = true).fetchSemanticsNode().config.getOrNull(SemanticsProperties.ContentDescription)?.joinToString() != string(R.string.meet_you) }
        val youSaid = compose.onNodeWithTag(Tags.MEET_YOU, useUnmergedTree = true).fetchSemanticsNode().config.getOrNull(SemanticsProperties.ContentDescription)!!.joinToString()
        assertTrue(youSaid, colors.any { youSaid == string(R.string.meet_you_description, it) })

        // The pager listed; the T-Deck asking, and announced as it starts.
        peerOpensAddPeer(asking = false)
        secondPeerOpensAddPeer(asking = true)
        val tdeck = askers(runtime, 1).single()
        val pager = runtime.meet.value!!.devices.first { it.model == PAGER }.id
        compose.waitUntil(TIMEOUT) { listed(pager) }
        // The model's name is isolated from the sentence around it.
        compose.waitUntil(TIMEOUT) { text(Tags.MEET_STATUS).filterNot { it in ISOLATES } == string(R.string.meet_announce_asker, "T-Deck") }
        assertEquals(LiveRegionMode.Polite, compose.onNodeWithTag(Tags.MEET_STATUS, useUnmergedTree = true).fetchSemanticsNode().config.getOrNull(SemanticsProperties.LiveRegion))

        // Each device: its model and color in words, what it is doing, and what a tap does.
        val asking = config(tdeck)
        val askingSaid = asking.getOrNull(SemanticsProperties.ContentDescription)!!.joinToString()
        assertTrue(askingSaid, colors.any { askingSaid == string(R.string.meet_device_description, "T-Deck", it) })
        assertEquals(string(R.string.meet_state_asking), asking.getOrNull(SemanticsProperties.StateDescription))
        assertEquals(string(R.string.meet_accept_action), asking.getOrNull(SemanticsActions.OnClick)?.label)
        assertEquals(0f, asking.getOrNull(SemanticsProperties.TraversalIndex))
        val listedOnly = config(pager)
        assertTrue(listedOnly.getOrNull(SemanticsProperties.ContentDescription)!!.joinToString().startsWith("T-LoRa Pager, "))
        assertEquals(null, listedOnly.getOrNull(SemanticsProperties.StateDescription))
        assertEquals(string(R.string.meet_ask_action), listedOnly.getOrNull(SemanticsActions.OnClick)?.label)
        assertEquals(1f, listedOnly.getOrNull(SemanticsProperties.TraversalIndex))
        assertEquals(Role.Button, listedOnly.getOrNull(SemanticsProperties.Role))

        device(pager).performClick()
        waitForTag(Tags.EXCHANGE_CODE)
        // The code is read digit by digit.
        val code = compose.onNodeWithTag(Tags.EXCHANGE_CODE, useUnmergedTree = true).fetchSemanticsNode().config
            .getOrNull(SemanticsProperties.Text)!!.single()
        val tts = code.getTtsAnnotations(0, code.length).map { it.item }
        assertTrue("verbatim: $tts", tts.any { it is VerbatimTtsAnnotation })
        // Comparing is announced: the question is a polite live region.
        assertEquals(
            LiveRegionMode.Polite,
            compose.onNodeWithTag(Tags.EXCHANGE_COMPARE, useUnmergedTree = true).fetchSemanticsNode().config.getOrNull(SemanticsProperties.LiveRegion),
        )
        compose.onNodeWithTag(Tags.EXCHANGE_DIFFERENT).performClick()
        // The ending is announced through the section's status; the capsule itself is only seen.
        compose.waitUntil(TIMEOUT) { present(Tags.MEET_STATUS) && text(Tags.MEET_STATUS) == string(R.string.meet_notice_codes_differ) }
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val POLL_MS = 50L
        const val SETTLE_MS = 2_000L
        const val PAGER = 9
        val ISOLATES = setOf('⁦', '⁧', '⁨', '⁩')
        const val TDECK = 11
    }
}
