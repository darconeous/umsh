package com.voria.umsh.features

import android.view.inputmethod.InputMethodManager
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.app.AppRoot
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.ShotRule
import com.voria.umsh.app.Tags
import com.voria.umsh.app.setRemoteDeviceReachable
import com.voria.umsh.app.stagedAir
import com.voria.umsh.core.MobileIdentity
import com.voria.umsh.core.MobileMeshPingLegRecord
import com.voria.umsh.core.MobileTraceSignalRecord
import com.voria.umsh.core.pingPath
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.designsystem.rememberDisplayNames
import com.voria.umsh.features.peers.NamedHops
import com.voria.umsh.features.peers.PingRecord
import com.voria.umsh.features.peers.PingSheetBody
import com.voria.umsh.features.peers.PingSheetState
import com.voria.umsh.features.peers.TwoWayLayout
import com.voria.umsh.models.LegSignal
import com.voria.umsh.models.Octets
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.models.PingOutcome
import com.voria.umsh.models.PingReply
import com.voria.umsh.services.mobilecore.RecordMapping
import com.voria.umsh.services.preferences.OnboardingStep
import java.time.Instant
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Screenshots of `two-way-ping.svg` 1–7 for the build report. Boards 1 and
 * 3 are the real app root over the staged air: Sam Ihara answering through
 * Glen Alpine Relay, and Tallac Ridge, made unreachable, waited on. The
 * rest are the sheet's content alone, each path laid out by the core's own
 * `pingPath` from the board's legs, with the board's names. Off unless the
 * run passes `-e shots <suffix>`.
 */
class TwoWayPingShots {
    @get:Rule(order = 0) val shots = ShotRule()

    @get:Rule(order = 1) val fresh = FreshHostRule()

    @get:Rule(order = 2) val compose = createAndroidComposeRule<ComponentActivity>()

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Before
    fun onlyWhenAsked() = assumeTrue(shots.enabled)

    private fun shot(name: String) = shots.take(name, compose, SETTLE_MS)

    private fun start(root: Boolean = true): AppRuntime {
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            InstrumentationRegistry.getInstrumentation().uiAutomation.grantRuntimePermission(context.packageName, android.Manifest.permission.POST_NOTIFICATIONS)
        }
        runBlocking {
            fresh.host.preferences.setFallbackScheme(true)
            fresh.host.preferences.setNotificationsAsked()
        }
        fresh.host.ensureRuntime(staging = true)
        val runtime = runBlocking {
            val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
            ready.runtime.setOnboarding(OnboardingStep.Done).await()
            withTimeout(TIMEOUT) { ready.runtime.radio.first { it?.carriesThisPhone == true } }
            withTimeout(TIMEOUT) { ready.runtime.appState.first { state -> state?.peers?.any { it.address == SAM } == true } }
            ready.runtime
        }
        if (root) compose.setContent { AppRoot(fresh.host) }
        return runtime
    }

    private fun waitFor(tag: String, timeout: Long = TIMEOUT) =
        compose.waitUntil(timeout) { compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty() }

    private fun waitForUnmerged(tag: String) =
        compose.waitUntil(TIMEOUT) { compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }

    private fun hideKeyboard() = compose.runOnUiThread {
        val view = compose.activity.window.decorView
        view.context.getSystemService(InputMethodManager::class.java).hideSoftInputFromWindow(view.windowToken, 0)
    }

    /** Board 1: Sam through the relay both ways, after an earlier ping (the first, which a quiet peer answers with a plain ack). */
    @Test
    fun samePathBothWays() {
        start()
        waitFor(Tags.NAV_PEERS)
        compose.onAllNodesWithTag(Tags.NAV_PEERS)[0].performClick()
        waitFor(Tags.PEERS_SEARCH)
        compose.onNodeWithTag(Tags.PEERS_SEARCH).performClick()
        compose.onNodeWithTag(Tags.PEERS_SEARCH_FIELD).performTextInput("Sam")
        waitFor(Tags.peerRow(SAM))
        hideKeyboard()
        compose.onNodeWithTag(Tags.peerRow(SAM)).performClick()
        waitFor(Tags.PEER_PAGE)
        compose.onNodeWithTag(Tags.PEER_VERB_PING).performClick()
        // By tag, not by the words read: the run's language may be a pseudolocale.
        waitForUnmerged(Tags.PING_HOPS_BACK)
        compose.onNodeWithTag(Tags.PING_AGAIN).performClick()
        waitFor(Tags.PING_EARLIER_ROW)
        waitForUnmerged(Tags.PING_HOPS_OUT)
        shot("two-way-ping-1")
    }

    /** Board 3: Tallac Ridge, unreachable, waited on. */
    @Test
    fun waiting() {
        start()
        fresh.stagedAir.setRemoteDeviceReachable(false)
        waitFor(Tags.NAV_PEERS)
        compose.onAllNodesWithTag(Tags.NAV_PEERS)[0].performClick()
        waitFor(Tags.PEERS_LIST)
        compose.onNodeWithTag(Tags.PEERS_LIST).performScrollToNode(hasTestTag(Tags.peerRow(TALLAC)))
        compose.onNodeWithTag(Tags.peerRow(TALLAC)).performClick()
        waitFor(Tags.PEER_VERB_PING)
        compose.onNodeWithTag(Tags.PEER_VERB_PING).performClick()
        waitForUnmerged(Tags.PING_ELAPSED)
        Thread.sleep(1_000)
        shot("two-way-ping-3")
    }

    /** Boards 2 and 4–7: the sheet's content for each board's legs, laid out by the core. */
    @Test
    fun drawnBoards() {
        val runtime = start(root = false)
        val sam = checkNotNull(runtime.appState.value).peers.first { it.address == SAM }
        val peer = sam.copy(alias = "Ridge Medic")
        val named = mapOf(
            Octets(SB) to sam.copy(id = -1, address = "sb", alias = "Spencer Butte"),
            Octets(GB) to sam.copy(id = -2, address = "gb", alias = "Gillespie Butte"),
            Octets(MP) to sam.copy(id = -3, address = "mp", alias = "Mt Pisgah"),
            Octets(BH) to sam.copy(id = -4, address = "bh", alias = "Bald Hill"),
        )
        val now = Instant.now()
        val earlier = listOf(
            PingRecord(1, now.minusSeconds(60), PingOutcome.Reply(reply(1_310, back(3, listOf(SB, N7), BACK3), out(3, listOf(SB, N7), OUT3)))),
            PingRecord(0, now.minusSeconds(180), PingOutcome.TimedOut),
        )
        var board by mutableStateOf<Board?>(null)
        compose.setContent {
            board?.let { shown ->
                UmshTheme(darkTheme = shown.dark, fallbackScheme = true) {
                    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.surfaceContainerLow) {
                        val layout = TwoWayLayout.of(shown.reply.path)
                        val hints = layout.hints.map { it.octets }
                        PingSheetBody(
                            PingSheetState(
                                outstanding = null,
                                latest = PingRecord(2, now, PingOutcome.Reply(shown.reply)),
                                history = listOf(PingRecord(2, now, PingOutcome.Reply(shown.reply))) + earlier,
                                canPingAgain = true,
                                resetting = false,
                                replyNames = NamedHops(hints, hints.map { named[it] }),
                            ),
                            peer = peer,
                            names = rememberDisplayNames(),
                            now = now,
                            onPingAgain = {},
                            onResetRoute = {},
                            onOpenPeer = {},
                            lookUp = { _, _ -> CompletableDeferred(Unit) },
                            modifier = Modifier.safeDrawingPadding().padding(top = 16.dp),
                        )
                    }
                }
            }
        }
        for ((name, shown) in boards()) {
            board = shown
            waitFor(Tags.PING_PATH)
            shot(name)
        }
    }

    private class Board(val reply: PingReply, val dark: Boolean = false)

    private fun boards() = listOf(
        "two-way-ping-2" to Board(
            reply(1_900, back(5, listOf(SB, MP, BH, N7), listOf(-103 to 20, -95 to 95, -109 to -30, -101 to 80)), out(4, listOf(SB, GB, N7), OUT4)),
            dark = true,
        ),
        "two-way-ping-4" to Board(reply(1_300, back(3, listOf(SB, N7), BACK3), null)),
        "two-way-ping-5" to Board(
            reply(6_800, back(3, listOf(SB, N7), BACK3), out(4, listOf(SB, BH, N7), listOf(-104 to 35, -111 to -50, -100 to 40)), retry = true),
        ),
        "two-way-ping-6" to Board(
            reply(1_600, back(3, listOf(SB, N7), listOf(BRIDGED, -101 to 80)), out(3, listOf(SB, N7), emptyList())),
            dark = true,
        ),
        "two-way-ping-7" to Board(
            reply(2_200, back(4, listOf(SB, MP, N7), listOf(-103 to 20, -98 to 55, -101 to 80)), out(4, listOf(N7), emptyList(), truncated = true)),
        ),
    )

    /** A reply whose path the core lays out from [back] and [out]. */
    private fun reply(roundTripMs: Long, back: MobileMeshPingLegRecord, out: MobileMeshPingLegRecord?, retry: Boolean = false) = PingReply(
        roundTripMs = roundTripMs,
        hopCount = back.hopCount?.toInt(),
        routeHints = emptyList(),
        traceSignal = emptyList(),
        ownSignal = LegSignal(back.rssiDbm?.toInt(), back.snrCentibels?.toInt()),
        viaRouteRetry = retry,
        unnamedHops = null,
        path = RecordMapping.pingRoute(pingPath(back, out)),
    )

    /**
     * A leg as the core reports it: its repeaters nearest this phone first
     * (the way out's in send order), each with how it heard the hop into it,
     * and how the final hop was heard: this phone's reading on the way back,
     * the peer's on the way out.
     */
    private fun leg(hops: Int, hints: List<ByteArray>, readings: List<Pair<Int, Int>?>, last: Pair<Int, Int>, truncated: Boolean = false) =
        MobileMeshPingLegRecord(
            hopCount = hops.toUByte(),
            routeHints = hints,
            traceSignal = readings.map { reading -> MobileTraceSignalRecord(reading?.first?.toShort(), reading?.second?.toShort()) },
            truncated = truncated,
            rssiDbm = last.first.toShort(),
            snrCentibels = last.second.toShort(),
        )

    private fun back(hops: Int, hints: List<ByteArray>, readings: List<Pair<Int, Int>?>, truncated: Boolean = false) =
        leg(hops, hints, readings, PHONE_HEARD, truncated)

    private fun out(hops: Int, hints: List<ByteArray>, readings: List<Pair<Int, Int>?>, truncated: Boolean = false) =
        leg(hops, hints, readings, PEER_HEARD, truncated)

    private companion object {
        const val TIMEOUT = 30_000L
        const val SETTLE_MS = 800L

        fun address(seed: Int) = MobileIdentity.unlock(ByteArray(32) { seed.toByte() }).use { it.publicIdentity().canonicalAddress }

        val SAM = address(0x66)
        val TALLAC = address(0x22)

        val SB = byteArrayOf(0x5e.toByte(), 0x2b)
        val GB = byteArrayOf(0x3c, 0x71)
        val MP = byteArrayOf(0x4a, 0x19)
        val BH = byteArrayOf(0x2d, 0x55)
        val N7 = byteArrayOf(0x1f, 0x60)

        /** How this phone heard the way back's last hop, and the peer the way out's. */
        val PHONE_HEARD = -97 to 65
        val PEER_HEARD = -99 to 70

        /** A hop over a link that is not radio: no reading at all. */
        val BRIDGED: Pair<Int, Int>? = null

        val BACK3 = listOf(-108 to -25, -101 to 80)
        val OUT3 = listOf(-104 to 35, -110 to -40)
        val OUT4 = listOf(-104 to 35, -112 to -60, -106 to 15)
    }
}
