package com.voria.umsh.features

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.app.AppRoot
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.MeetDeviceId
import com.voria.umsh.app.ShotRule
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.LocalReducedMotion
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.features.peers.LocalExchangeHost
import com.voria.umsh.features.peers.MeetGlyph
import com.voria.umsh.features.peers.MeetGlyphKind
import com.voria.umsh.features.peers.MeetNearness
import com.voria.umsh.features.peers.meetModelName
import com.voria.umsh.models.MeetEnd
import com.voria.umsh.models.MeetExchange
import com.voria.umsh.services.preferences.OnboardingStep
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Screenshots of Add peer's radar (`docs/ux/src/apps/import-discovery-sharing.md`,
 * Meet in person) and of `nearby-exchange.svg`'s code page and glyphs,
 * for the build report: the real app root over the staged core, its
 * exchange held in each state by hand ([FakeExchangeHost]) with four
 * devices and a code. Off unless the run passes `-e shots <suffix>`; they
 * land in the app's external files, under `shots/`.
 */
class ExchangeShots {
    @get:Rule(order = 0) val shots = ShotRule()

    @get:Rule(order = 1) val fresh = FreshHostRule()

    @get:Rule(order = 2) val compose = createAndroidComposeRule<ComponentActivity>()

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    private val exchange = FakeExchangeHost()

    /** Motion reduced for a shot, or null to follow the system. */
    private var reducedMotion by mutableStateOf<Boolean?>(null)

    /** The font scale for a shot, or null for the device's own. */
    private var fontScale by mutableStateOf<Float?>(null)

    @Before
    fun onlyWhenAsked() = assumeTrue(shots.enabled)

    private fun shot(name: String) = shots.take(name, compose, SETTLE_MS)

    private fun start(): AppRuntime {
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
            withTimeout(TIMEOUT) { ready.runtime.appState.first { state -> state != null && state.peers.any { !it.isSaved && !it.isCompanionRadio } } }
            ready.runtime
        }
        compose.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(
                LocalExchangeHost provides exchange,
                LocalReducedMotion provides reducedMotion,
                LocalDensity provides Density(density.density, fontScale ?: density.fontScale),
            ) {
                AppRoot(fresh.host)
            }
        }
        return runtime
    }

    private fun present(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun waitFor(tag: String) = compose.waitUntil(TIMEOUT) { present(tag) }

    private fun count(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().size

    /** What the device [id] on the radar is doing, as TalkBack reads it. */
    private fun stateOf(id: Long): String? =
        compose.onAllNodes(hasTestTag(Tags.MEET_DEVICE) and SemanticsMatcher.expectValue(MeetDeviceId, id), useUnmergedTree = true)
            .fetchSemanticsNodes().firstOrNull()?.config?.getOrNull(SemanticsProperties.StateDescription)

    private fun openAddPeer() {
        waitFor(Tags.NAV_PEERS)
        compose.onAllNodesWithTag(Tags.NAV_PEERS)[0].performClick()
        waitFor(Tags.PEERS_ADD)
        compose.onNodeWithTag(Tags.PEERS_ADD).performClick()
        waitFor(Tags.ADD_PEER)
    }

    /**
     * The radar in each state, `meet-1` to `meet-9`, then the code page's
     * boards 3, 4 and 6. Looping motion stands still under test, so each
     * asking device is drawn at rest and the awaited arc at the top.
     */
    @Test
    fun exchange() {
        val runtime = start()
        exchange.meet.value = FakeExchangeHost.open(devices = emptyList())
        openAddPeer()
        waitFor(Tags.MEET_YOU)
        shot("meet-1-empty")

        exchange.meet.value = FakeExchangeHost.open()
        compose.waitUntil(TIMEOUT) { count(Tags.MEET_DEVICE) == 4 }
        shot("meet-2-devices")

        exchange.asked(FakeExchangeHost.pager.id)
        compose.waitUntil(TIMEOUT) { stateOf(FakeExchangeHost.pager.id) != null }
        shot("meet-3-one-asking")
        reducedMotion = true
        shot("meet-4-reduced")
        reducedMotion = null

        exchange.asked(FakeExchangeHost.pager.id, FakeExchangeHost.tdeck.id)
        compose.waitUntil(TIMEOUT) { stateOf(FakeExchangeHost.tdeck.id) != null }
        shot("meet-5-two-asking")

        exchange.asked()
        exchange.move(MeetExchange.Asking(FakeExchangeHost.pager), FakeExchangeHost.pager)
        compose.waitUntil(TIMEOUT) { stateOf(FakeExchangeHost.pager.id) != null && stateOf(FakeExchangeHost.tdeck.id) == null }
        shot("meet-6-this-phone-asking")

        exchange.carries.value = false
        compose.waitUntil(TIMEOUT) { count(Tags.MEET_DEVICE) == 0 }
        shot("meet-7-no-radio")
        exchange.carries.value = true

        exchange.askEnded(FakeExchangeHost.pager, MeetEnd.Busy)
        waitFor(Tags.MEET_NOTICE)
        shots.take("meet-8-notice", compose, NOTICE_SETTLE_MS)
        compose.waitUntil(TIMEOUT) { !present(Tags.MEET_NOTICE) }

        fontScale = LARGE_TEXT
        waitFor(Tags.MEET_LIST)
        shot("meet-9-list-large")
        fontScale = null
        waitFor(Tags.MEET_RADAR)

        exchange.move(MeetExchange.Comparing(FakeExchangeHost.pager, 123_456, sent = false), FakeExchangeHost.pager)
        waitFor(Tags.EXCHANGE_SAME)
        shot("nearby-exchange-3")

        exchange.move(MeetExchange.Comparing(FakeExchangeHost.pager, 123_456, sent = true))
        waitFor(Tags.EXCHANGE_SAME_PRESSED)
        shot("nearby-exchange-4")

        // Board 6: an unsaved node, as an exchanged one is, on its own page in Add peer's place.
        val unsaved = runtime.appState.value!!.peers.first { !it.isSaved && !it.isCompanionRadio }
        exchange.move(MeetExchange.Exchanged(unsaved.address, signed = true))
        waitFor(Tags.PEER_PAGE)
        shot("nearby-exchange-6")
    }

    /** Board 7: each kind of device, nearness 0–3, and colors as sessions draw them. */
    @Test
    fun glyphs() {
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                Surface(Modifier.fillMaxSize()) {
                    Column(Modifier.safeDrawingPadding().padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                        listOf(
                            MeetGlyphKind.Phone to FakeExchangeHost.ANDROID_PHONE,
                            MeetGlyphKind.Tablet to 0xFE03,
                            MeetGlyphKind.Computer to 0xFE05,
                            MeetGlyphKind.Board to FakeExchangeHost.PAGER,
                        ).forEachIndexed { index, (kind, model) ->
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                                MeetGlyph(COLORS[index + 1], kind)
                                Text(meetModelName(model), style = MaterialTheme.typography.bodyLarge)
                            }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(32.dp)) { for (nearness in 0..3) MeetNearness(nearness) }
                        Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) { for (color in COLORS) MeetGlyph(color, MeetGlyphKind.Phone, diameter = 32.dp) }
                    }
                }
            }
        }
        shot("nearby-exchange-7")
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val SETTLE_MS = 800L

        /** Long enough for the notice to fade in, well inside the three seconds it shows. */
        const val NOTICE_SETTLE_MS = 400L

        /** Large enough for the radar to give way to its list. */
        const val LARGE_TEXT = 1.5f

        /** As the board draws session colors. */
        val COLORS = listOf(0xEC8FA8, 0xC9A84A, 0x3CC6B4, 0x8EA6F5, 0xB39AF0)
    }
}
