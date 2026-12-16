package com.voria.umsh.features.peers.nodepicker

import androidx.lifecycle.viewModelScope
import com.voria.umsh.designsystem.ListEnvironment
import com.voria.umsh.features.conversations.JvmCollation
import com.voria.umsh.features.conversations.ListFixtures
import com.voria.umsh.features.peers.ImportFixtures
import com.voria.umsh.features.peers.PeerFilter
import com.voria.umsh.features.peers.PeerSort
import com.voria.umsh.models.AppStateSnapshot
import com.voria.umsh.models.PeerRole
import com.voria.umsh.models.PeerSummary
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** What a node picker keeps: the nodes chosen, its limit, and the filter and order it opens on. */
@OptIn(ExperimentalCoroutinesApi::class)
class NodePickerViewModelTest {
    private val alex = ListFixtures.peer("Alex", alias = "Alex")
    private val bea = ListFixtures.peer("Bea", alias = "Bea")
    private val ridge = ListFixtures.peer("Ridge", alias = "Ridge", role = PeerRole.Repeater)
    private val state = MutableStateFlow<AppStateSnapshot?>(null)
    private val sort = MutableStateFlow<String?>(null)

    @Before
    fun setUp() = Dispatchers.setMain(UnconfinedTestDispatcher())

    @After
    fun tearDown() {
        // Nothing may come back to Main once it is gone.
        runBlocking { models.forEach { it.viewModelScope.coroutineContext.job.cancelAndJoin() } }
        Dispatchers.resetMain()
    }

    private val models = mutableListOf<NodePickerViewModel>()

    private fun model(request: NodePickerRequest = NodePickerRequest(), restored: NodePickerChoice? = null) =
        NodePickerViewModel(state, request, ListEnvironment(ListFixtures.names, JvmCollation()), sort, { sort.value = it }, restored)
            .also(models::add)

    private fun peers(vararg peers: PeerSummary) {
        state.value = ListFixtures.state(peers = peers.toList())
    }

    private fun NodePickerViewModel.listed(until: (NodePickerListing) -> Boolean = { true }) =
        runBlocking { withTimeout(BUDGET_MS) { listing.filterNotNull().first(until) } }

    @Test
    fun choosingAgainLetsANodeGo() {
        peers(alex, bea)
        val model = model()
        model.toggle(bea)
        model.toggle(alex)
        assertEquals(listOf(bea, alex), model.picks.value)
        model.toggle(bea)
        assertEquals(listOf(alex), model.picks.value)
    }

    /** What the list holds counts toward its limit, and is not chosen again. */
    @Test
    fun aFullListTakesNoMore() {
        peers(alex, bea, ridge)
        val model = model(NodePickerRequest(chosen = setOf(ridge.address), limit = 2))
        model.toggle(ridge)
        assertTrue(model.picks.value.isEmpty())
        assertFalse(model.isFull(0))
        model.toggle(alex)
        assertTrue(model.isFull(1))
        model.toggle(bea)
        assertEquals(listOf(alex), model.picks.value)
        // One let go makes room.
        model.toggle(alex)
        model.toggle(bea)
        assertEquals(listOf(bea), model.picks.value)
    }

    @Test
    fun anExcludedNodeIsNeverChosen() {
        peers(alex)
        val model = model(NodePickerRequest(excluded = setOf(alex.address)))
        model.toggle(alex)
        assertTrue(model.picks.value.isEmpty())
        assertTrue(model.listed().isEmpty)
    }

    @Test
    fun itOpensOnTheFilterAskedForUnlessThatIsEmpty() {
        peers(alex, ridge)
        val people = model(NodePickerRequest(startingFilter = PeerFilter.People))
        assertEquals(listOf(alex), people.listed().saved)
        assertEquals(PeerFilter.People, people.filter.value)

        val sensors = model(NodePickerRequest(startingFilter = PeerFilter.Sensors))
        assertEquals(listOf(alex, ridge), sensors.listed().saved)
        assertNull(sensors.filter.value)
    }

    @Test
    fun nothingIsListedBeforeThePeersAreRead() {
        val model = model()
        assertNull(model.listing.value)
        peers(alex)
        assertEquals(listOf(alex), model.listed().saved)
    }

    /** A node chosen by address takes the name it is heard under while the picker is open. */
    @Test
    fun aChosenNodeFollowsTheStore() {
        peers(alex)
        val model = model()
        val unheard = ListFixtures.peer("Cy", address = "CyAddr", saved = false)
        model.toggle(unheard)
        val heard = unheard.copy(advertisedName = "Cy")
        peers(alex, heard)
        assertEquals(listOf(heard), model.picks.value)
    }

    /** The chip's close takes a node out and never puts one in, however often it is tapped. */
    @Test
    fun removingNeverChooses() {
        peers(alex)
        val model = model()
        model.toggle(alex)
        model.remove(alex)
        model.remove(alex)
        assertTrue(model.picks.value.isEmpty())
    }

    /** After process death: the search, the filter and the nodes chosen, a stranger among them. */
    @Test
    fun aRestoredPickerKeepsWhatWasDone() {
        peers(alex, bea, ridge)
        val stranger = ImportFixtures.address(9)
        val choice = NodePickerChoice("be", PeerFilter.Repeaters, listOf(stranger, bea.address))
        val model = model(NodePickerRequest(startingFilter = PeerFilter.People), restored = choice)
        assertTrue(model.listed().hiddenByFilter)
        assertEquals("be", model.query.value)
        assertEquals(PeerFilter.Repeaters, model.filter.value)
        assertEquals(listOf(stranger, bea.address), model.picks.value.map { it.address })
        assertEquals(choice, runBlocking { withTimeout(BUDGET_MS) { model.choice.filterNotNull().first() } })
    }

    @Test
    fun theOrderIsKeptAndOneThePickerDoesNotOfferIsNot() {
        peers(alex)
        val model = model()
        model.setSort(PeerSort.RecentlyHeard)
        assertEquals("RecentlyHeard", sort.value)
        assertEquals(PeerSort.RecentlyHeard, model.sort.value)
        sort.value = "LatestMessage"
        assertEquals(PeerSort.Alphabetical, model.sort.value)
    }

    private companion object {
        const val BUDGET_MS = 10_000L
    }
}
