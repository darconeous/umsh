package com.voria.umsh.app

import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.voria.umsh.core.MobileStagingAirException
import com.voria.umsh.features.peers.ExchangeHost
import com.voria.umsh.features.peers.RuntimeExchangeHost
import com.voria.umsh.models.MeetExchange
import com.voria.umsh.models.MeetState
import java.util.concurrent.Executors
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * The shell's half of the exchange over the real core and the staged air:
 * Add peer on top opens the meet, comparing codes is the code page's step
 * and nothing else is, leaving that page backs out for both and the page
 * does not come back for the comparison it left, an ending stays on the
 * radar, and leaving the app closes the meet.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class ShellMeetTest {
    @get:Rule val temp = TemporaryFolder()

    private val main = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
    private lateinit var staged: StagedHost
    private val models = ViewModelStore()
    private val started = MutableStateFlow(true)

    @Before
    fun setUp() = Dispatchers.setMain(main)

    @After
    fun tearDown() = runBlocking {
        withContext(main) { models.clear() }
        staged.close()
        Dispatchers.resetMain()
        main.close()
    }

    /** The runtime's host, noting each time the shell leaves a comparison. */
    private class RecordingHost(private val host: ExchangeHost) : ExchangeHost by host {
        val left = mutableListOf<String>()

        override fun leaveComparison(): Deferred<Unit> {
            left += "leave comparison"
            return host.leaveComparison()
        }
    }

    private lateinit var host: RecordingHost

    private suspend fun shell(runtime: AppRuntime): ShellViewModel = withContext(main) {
        val exchange = RecordingHost(RuntimeExchangeHost(runtime)).also { host = it }
        ViewModelProvider.create(
            models,
            viewModelFactory { initializer { ShellViewModel(runtime, processStarted = started, exchange = exchange) } },
        )[ShellViewModel::class]
    }

    private suspend fun AppRuntime.meetWhere(what: String, predicate: (MeetState?) -> Boolean): MeetState? =
        try {
            withTimeout(StagedHost.TIMEOUT) { meet.first(predicate) }
        } catch (error: Exception) {
            throw AssertionError("never: $what (last ${meet.value})", error)
        }

    private suspend fun ShellViewModel.stepWhere(what: String, predicate: (MeetStep) -> Boolean): MeetStep =
        try {
            withTimeout(StagedHost.TIMEOUT) { meetStep.first(predicate) }
        } catch (error: Exception) {
            throw AssertionError("never: $what (last ${currentMeetStep()})", error)
        }

    /** The staged T-LoRa Pager opens Add peer, once its session hears the phone's. */
    private suspend fun peerOpensAddPeer(asking: Boolean) = untilHeard { staged.air.air.peerOpensAddPeer(asking) }

    /** The second staged peer, a T-Deck, opens Add peer, once its session hears the phone's. */
    private suspend fun secondPeerOpensAddPeer(asking: Boolean) = untilHeard { staged.air.air.secondPeerOpensAddPeer(asking) }

    private suspend fun untilHeard(order: suspend () -> Unit) = withTimeout(StagedHost.TIMEOUT) {
        while (true) {
            try {
                order()
                break
            } catch (_: MobileStagingAirException.NoPhone) {
                delay(StagedHost.POLL_MS)
            }
        }
    }

    @Test
    fun leavingTheExchangePageBacksOutForBothAndItStaysClosed() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val shell = shell(runtime)
        assertEquals(MeetStep.None, shell.currentMeetStep())

        // Add peer on top: the meet opens.
        withContext(main) { shell.topPageChanged(UmshKey.AddPeer(Destination.Peers)) }
        runtime.meetWhere("open") { it?.exchange == MeetExchange.Idle }
        peerOpensAddPeer(asking = false)
        val listed = runtime.meetWhere("the pager listed") { it?.devices?.isNotEmpty() == true }!!

        // Asking is still the radar; the pager agrees at once, and the codes are the code page's step.
        host.tap(listed.devices.first().id).await()
        shell.stepWhere("comparing") { it == MeetStep.Comparing }
        withContext(main) { shell.topPageChanged(UmshKey.Exchange(Destination.Peers)) }
        runtime.meetWhere("comparing") { it?.exchange is MeetExchange.Comparing }

        // Back to Add peer: the step drops at once and stays down, and the core backs out.
        val step = withContext(main) {
            shell.topPageChanged(UmshKey.AddPeer(Destination.Peers))
            shell.currentMeetStep()
        }
        assertEquals(MeetStep.None, step)
        val after = runtime.meetWhere("a fresh meet") { it?.exchange == MeetExchange.Idle }
        assertTrue("open again, not closed: ${after?.exchange}", after?.exchange != MeetExchange.Closed)
        assertEquals(MeetStep.None, shell.currentMeetStep())
        assertEquals(listOf("leave comparison"), host.left)
    }

    /**
     * Codes that differ end the attempt on the radar: no page for the
     * ending, and the code page closing under it leaves nothing, since the
     * notice's own reopening is the radar's.
     */
    @Test
    fun anEndingIsTheRadarsAndLeavesNothing() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val shell = shell(runtime)
        withContext(main) { shell.topPageChanged(UmshKey.AddPeer(Destination.Peers)) }
        runtime.meetWhere("open") { it?.exchange == MeetExchange.Idle }
        peerOpensAddPeer(asking = false)
        val listed = runtime.meetWhere("the pager listed") { it?.devices?.isNotEmpty() == true }!!
        host.tap(listed.devices.first().id).await()
        shell.stepWhere("comparing") { it == MeetStep.Comparing }
        withContext(main) { shell.topPageChanged(UmshKey.Exchange(Destination.Peers)) }
        runtime.meetWhere("comparing") { it?.exchange is MeetExchange.Comparing }

        runtime.confirmCode(false).await()
        runtime.meetWhere("ended") { it?.exchange is MeetExchange.Ended }
        shell.stepWhere("the radar") { it == MeetStep.None }
        // followMeet pops the code page: nothing is left on the way back.
        withContext(main) { shell.topPageChanged(UmshKey.AddPeer(Destination.Peers)) }
        assertEquals(MeetStep.None, shell.currentMeetStep())
        assertTrue(runtime.meet.value?.exchange is MeetExchange.Ended)
        assertEquals(emptyList<String>(), host.left)
    }

    @Test
    fun contactsCrossedIsTheNewPeersStep() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val shell = shell(runtime)
        withContext(main) { shell.topPageChanged(UmshKey.AddPeer(Destination.Conversations)) }
        runtime.meetWhere("open") { it?.exchange == MeetExchange.Idle }
        peerOpensAddPeer(asking = true)
        val asked = runtime.meetWhere("asked") { it?.devices?.any { device -> device.asks } == true }!!
        assertEquals("being asked is the radar, not a page", MeetStep.None, shell.currentMeetStep())
        // Tapping the asker accepts it.
        host.tap(asked.devices.single { it.asks }.id).await()
        shell.stepWhere("comparing") { it == MeetStep.Comparing }
        runtime.meetWhere("comparing") { it?.exchange is MeetExchange.Comparing }
        runtime.confirmCode(true).await()
        val step = shell.stepWhere("exchanged") { it is MeetStep.Exchanged } as MeetStep.Exchanged
        assertTrue(runtime.appState.value!!.peers.any { it.address == step.peerAddress })
    }

    @Test
    fun leavingTheAppClosesTheMeetAndReturningOpensItAgain() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val shell = shell(runtime)
        withContext(main) { shell.topPageChanged(UmshKey.AddPeer(Destination.Peers)) }
        val colors = mutableListOf(runtime.meetWhere("open") { it?.exchange == MeetExchange.Idle }!!.ownColorRgb)
        repeat(2) {
            started.value = false
            runtime.meetWhere("closed") { it == null || it.exchange == MeetExchange.Closed }
            started.value = true
            colors += runtime.meetWhere("open again") { it?.exchange == MeetExchange.Idle }!!.ownColorRgb
        }
        assertFreshKeys(colors)
    }

    /**
     * Being asked spends nothing and holds nothing up: the asker stays
     * listed and asking while this phone is idle, under the same key, and a
     * tap on a device that is not listed does nothing.
     */
    @Test
    fun anAskerStaysListedAndAskingUnderTheSameKey() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val shell = shell(runtime)
        withContext(main) { shell.topPageChanged(UmshKey.AddPeer(Destination.Peers)) }
        val color = runtime.meetWhere("open") { it?.exchange == MeetExchange.Idle }!!.ownColorRgb
        peerOpensAddPeer(asking = true)
        val asked = runtime.meetWhere("asked") { it?.devices?.any { device -> device.asks } == true }!!
        val asker = asked.devices.single { it.asks }
        assertEquals(MeetExchange.Idle, asked.exchange)
        assertEquals(listOf(asker.id), asked.askers)
        assertEquals("the same key", color, asked.ownColorRgb)

        host.tap(UNLISTED).await()
        val after = runtime.meet.value!!
        assertEquals(MeetExchange.Idle, after.exchange)
        assertTrue(after.devices.single { it.id == asker.id }.asks)
        assertEquals("the same key", color, after.ownColorRgb)
        assertEquals(MeetStep.None, shell.currentMeetStep())
    }

    /** Two devices ask at once: both are listed asking, and either can be taken. */
    @Test
    fun twoAskersAreBothListedAsking() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val shell = shell(runtime)
        withContext(main) { shell.topPageChanged(UmshKey.AddPeer(Destination.Peers)) }
        runtime.meetWhere("open") { it?.exchange == MeetExchange.Idle }
        peerOpensAddPeer(asking = true)
        secondPeerOpensAddPeer(asking = true)
        val asked = runtime.meetWhere("two asking") { it?.devices?.count { device -> device.asks } == 2 }!!
        assertEquals(MeetExchange.Idle, asked.exchange)
        assertEquals(asked.devices.filter { it.asks }.map { it.id }.toSet(), asked.askers.toSet())
        assertEquals(MeetStep.None, shell.currentMeetStep())

        host.tap(asked.askers.last()).await()
        val comparing = runtime.meetWhere("comparing") { it?.exchange is MeetExchange.Comparing }!!
        assertEquals(asked.askers.last(), (comparing.exchange as MeetExchange.Comparing).device.id)
        shell.stepWhere("comparing") { it == MeetStep.Comparing }
    }

    @Test
    fun anAppPageOverAddPeerClosesTheMeetAndBackOpensIt() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val shell = shell(runtime)
        withContext(main) { shell.topPageChanged(UmshKey.AddPeer(Destination.Peers)) }
        runtime.meetWhere("open") { it?.exchange == MeetExchange.Idle }
        // Radio Detail from the radio control, over Add peer: nothing can be asked unseen.
        withContext(main) { shell.topPageChanged(UmshKey.RadioDetail) }
        runtime.meetWhere("closed") { it == null || it.exchange == MeetExchange.Closed }
        withContext(main) { shell.topPageChanged(UmshKey.AddPeer(Destination.Peers)) }
        runtime.meetWhere("open again") { it?.exchange == MeetExchange.Idle }
    }

    /**
     * Enter address over Add peer closes the meet, as any page that does
     * not meet does; My code's sheet over it closes it too, through the
     * covered mark, and its going opens it again.
     */
    @Test
    fun enterAddressOrACoveredAddPeerClosesTheMeet() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val shell = shell(runtime)
        val addPeer = UmshKey.AddPeer(Destination.Peers)
        withContext(main) { shell.topPageChanged(addPeer) }
        runtime.meetWhere("open") { it?.exchange == MeetExchange.Idle }

        withContext(main) { shell.topPageChanged(UmshKey.EnterAddress(Destination.Peers)) }
        runtime.meetWhere("closed under Enter address") { it == null || it.exchange == MeetExchange.Closed }
        withContext(main) { shell.topPageChanged(addPeer) }
        runtime.meetWhere("open again") { it?.exchange == MeetExchange.Idle }

        withContext(main) { shell.meetPageCovered(addPeer, true) }
        runtime.meetWhere("closed under My code") { it == null || it.exchange == MeetExchange.Closed }
        withContext(main) { shell.meetPageCovered(addPeer, false) }
        runtime.meetWhere("open once uncovered") { it?.exchange == MeetExchange.Idle }
    }

    private companion object {
        /** An id no device on the staged air has. */
        const val UNLISTED = 0xFFFF_FFFFL
    }

    /**
     * Each reopening is under a new key. A color is one of 256, so two keys
     * share one now and then; three in a row never do in practice.
     */
    private fun assertFreshKeys(colors: List<Int?>) {
        assertTrue("every visit has a color: $colors", colors.all { it != null })
        assertTrue("a fresh key each time: $colors", colors.toSet().size > 1)
    }
}
