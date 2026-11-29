package com.voria.umsh.features.devicesetup

import com.voria.umsh.R
import com.voria.umsh.app.StagedHost
import com.voria.umsh.core.MobileManagementProblem
import com.voria.umsh.core.MobileRadioProblem
import com.voria.umsh.core.MobileRadioTransportPhase
import com.voria.umsh.core.MobileRadioTransportStateRecord
import com.voria.umsh.core.MobileSetupApplyOutcome
import com.voria.umsh.core.MobileSetupDraft
import com.voria.umsh.core.MobileSetupRefusal
import com.voria.umsh.core.MobileSetupResult
import com.voria.umsh.core.MobileSetupSetting
import com.voria.umsh.services.radio.AdministeredNow
import com.voria.umsh.services.radio.AdministeredSessions
import com.voria.umsh.services.radio.StagedAdministeredDevices
import com.voria.umsh.services.regions.RegionDatabaseCopy
import com.voria.umsh.services.regions.RegionDatabaseSource
import com.voria.umsh.services.regions.RegionService
import java.io.File
import java.io.InputStream
import java.util.concurrent.Executors
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * The setup flow over a faked [SetupSession] (P4-D7): every apply outcome
 * reaches the page or dialog it should, "Check the device" for a setting
 * read back differently among them, with the staged devices and the real
 * core underneath everything but the apply.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class SetupFlowTest {
    @get:Rule val temp = TemporaryFolder()

    private val main = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var staged: StagedHost? = null

    @Before
    fun setUp() = Dispatchers.setMain(main)

    @After
    fun tearDown() {
        runBlocking { staged?.close() }
        scope.cancel()
        Dispatchers.resetMain()
        main.close()
    }

    /** What each core result puts in front of the form, and its words. */
    @Test
    fun everyResultMapsToWhatTheFormShows() {
        assertEquals(SetupOutcome.Done(false), SetupOutcome.of(MobileSetupResult.Configured(false)))
        assertEquals(SetupOutcome.Done(true), SetupOutcome.of(MobileSetupResult.Configured(true)))
        val differs = SetupOutcome.of(MobileSetupResult.ReportedDifferently(MobileSetupSetting.POSITIONING))
        assertEquals(SetupOutcome.ReportedDifferently(MobileSetupSetting.POSITIONING), differs)
        assertEquals(R.string.setup_differs_positioning, SetupWords.status(differs!!))
        val words = mapOf(
            MobileSetupResult.NotVerified(MobileManagementProblem.NoAnswer) to R.string.setup_status_not_verified,
            MobileSetupResult.AdministratorsNotApplied(MobileManagementProblem.NoAnswer) to R.string.setup_status_administrators,
            MobileSetupResult.Interrupted(false) to R.string.setup_status_interrupted,
            MobileSetupResult.Interrupted(true) to R.string.setup_status_interrupted_configured,
            MobileSetupResult.NotApplied(MobileManagementProblem.NoAnswer) to R.string.setup_status_no_answer,
            MobileSetupResult.NotApplied(MobileManagementProblem.RadioBusy) to R.string.setup_status_busy,
            MobileSetupResult.NotApplied(MobileManagementProblem.Unreadable) to R.string.setup_status_unreadable,
            MobileSetupResult.NotApplied(MobileManagementProblem.Unreachable) to R.string.setup_status_unreachable,
            MobileSetupResult.NotApplied(MobileManagementProblem.NoRadio) to R.string.setup_status_unreachable,
            MobileSetupResult.NotApplied(MobileManagementProblem.NotBuilt) to R.string.setup_status_not_built,
            MobileSetupResult.NotApplied(MobileManagementProblem.Unsupported) to R.string.setup_status_unsupported,
            MobileSetupResult.NotApplied(MobileManagementProblem.TableFull) to R.string.setup_status_other,
        )
        words.forEach { (result, id) ->
            val shown = SetupOutcome.of(result)
            assertEquals(SetupOutcome.Failed(result), shown)
            assertEquals("$result", id, SetupWords.status(shown!!))
        }
        listOf(MobileSetupResult.Invalid, MobileSetupResult.Cancelled, MobileSetupResult.Skipped).forEach {
            assertNull("$it shows nothing", SetupOutcome.of(it))
        }
        MobileSetupRefusal.entries.forEach { SetupWords.refusal(it) }
        MobileSetupSetting.entries.forEach {
            SetupWords.reportedDifferently(it)
            SetupWords.cannotBeSet(it)
        }
    }

    /** A faked outcome for each kind, through the whole flow over Ralston Peak. */
    @Test
    fun eachFakedOutcomeReachesItsScreen() = runBlocking<Unit> {
        val host = StagedHost(temp.newFolder()).also { staged = it }
        val runtime = host.start()
        val before = AdministeredSessions.open.value
        var next: MobileSetupResult = MobileSetupResult.Configured(false)
        val services = SetupServices(
            staged = StagedAdministeredDevices(host.air, AdministeredNow()),
            search = null,
            connector = null,
            associations = null,
            companionAddress = null,
            regions = RegionService(RegionDatabaseCopy(NoDatabase, File(temp.root, "regions")), scope),
            session = { setup -> Faked(CoreSetupSession(setup)) { next } },
            beforeAttach = {},
            background = scope,
        )
        val viewModel = withContext(main) { DeviceSetupViewModel(runtime, services) }
        val ralston = viewModel.stagedDevices.first { it.name == RALSTON }

        suspend fun until(condition: () -> Boolean) = withTimeout(BUDGET_MS) {
            while (!withContext(main) { condition() }) delay(POLL_MS)
        }

        suspend fun toForm() {
            withContext(main) {
                viewModel.choose(SetupIntent.Repeater)
                viewModel.choose(ralston)
            }
            until { viewModel.steps.lastOrNull() == SetupStep.Form }
        }

        suspend fun apply(result: MobileSetupResult) {
            next = result
            withContext(main) { viewModel.apply() }
            until { !viewModel.applying.value }
        }

        // Configured: the result page replaces the form.
        toForm()
        assertEquals(before + 1, AdministeredSessions.open.value)
        apply(MobileSetupResult.Configured(true))
        assertEquals(SetupStep.Result, viewModel.steps.last())
        assertEquals(SetupOutcome.Done(true), viewModel.result.value)
        // Set up another device: let go, at the goal chooser.
        withContext(main) { viewModel.setUpAnother() }
        assertEquals(listOf<SetupStep>(SetupStep.Goal), withContext(main) { viewModel.steps.toList() })
        until { AdministeredSessions.open.value == before }

        // Every other outcome: "Check the device", and the form stays.
        val failures = listOf(
            MobileSetupResult.ReportedDifferently(MobileSetupSetting.POSITIONING),
            MobileSetupResult.NotVerified(MobileManagementProblem.NoAnswer),
            MobileSetupResult.AdministratorsNotApplied(MobileManagementProblem.NoAnswer),
            MobileSetupResult.NotApplied(MobileManagementProblem.Unreachable),
            MobileSetupResult.Interrupted(true),
        )
        toForm()
        failures.forEach { result ->
            apply(result)
            val dialog = viewModel.dialog.value
            assertTrue("$result: $dialog", dialog is SetupDialog.Check)
            assertEquals(SetupOutcome.of(result), (dialog as SetupDialog.Check).outcome)
            assertEquals(SetupStep.Form, viewModel.steps.last())
            withContext(main) { viewModel.dismissDialog() }
        }

        // Cancelled: nothing put in front of the form.
        apply(MobileSetupResult.Cancelled)
        assertNull(viewModel.dialog.value)
        assertEquals(SetupStep.Form, viewModel.steps.last())

        // Back from the form: to the list, the driver stopped.
        withContext(main) { viewModel.back() }
        assertEquals(SetupStep.Scan, viewModel.steps.last())
        until { AdministeredSessions.open.value == before }
        assertNull(runtime.setupDevice.value)
    }

    /** Fallen Leaf as a repeater: back to the list with its refusal, nothing held. */
    @Test
    fun aRefusalReturnsToTheList() = runBlocking<Unit> {
        val host = StagedHost(temp.newFolder()).also { staged = it }
        val runtime = host.start()
        val before = AdministeredSessions.open.value
        val services = SetupServices(
            staged = StagedAdministeredDevices(host.air, AdministeredNow()),
            search = null,
            connector = null,
            associations = null,
            companionAddress = null,
            regions = RegionService(RegionDatabaseCopy(NoDatabase, File(temp.root, "regions")), scope),
            session = ::CoreSetupSession,
            beforeAttach = {},
            background = scope,
        )
        val viewModel = withContext(main) { DeviceSetupViewModel(runtime, services) }
        val fallen = viewModel.stagedDevices.first { it.name == FALLEN_LEAF }
        withContext(main) {
            viewModel.choose(SetupIntent.Repeater)
            viewModel.choose(fallen)
        }
        withTimeout(BUDGET_MS) { while (withContext(main) { viewModel.problem.value } == null) delay(POLL_MS) }
        assertEquals(SetupListProblem.Refused(MobileSetupRefusal.CANNOT_FORWARD), viewModel.problem.value)
        assertEquals(SetupStep.Scan, viewModel.steps.last())
        withTimeout(BUDGET_MS) { while (AdministeredSessions.open.value != before) delay(POLL_MS) }
        assertNull(runtime.setupDevice.value)
    }

    /**
     * The session fails while Set up writes: the flow goes to the goal
     * chooser with "Connection lost" at once, and the apply's late result
     * (over a handle already freed) changes nothing.
     */
    @Test
    fun aSessionEndingDuringSetUpLeavesTheGoalChooser() = runBlocking<Unit> {
        val host = StagedHost(temp.newFolder()).also { staged = it }
        val runtime = host.start()
        val before = AdministeredSessions.open.value
        val gate = CompletableDeferred<Unit>()
        val services = SetupServices(
            staged = StagedAdministeredDevices(host.air, AdministeredNow()),
            search = null,
            connector = null,
            associations = null,
            companionAddress = null,
            regions = RegionService(RegionDatabaseCopy(NoDatabase, File(temp.root, "regions")), scope),
            session = { setup -> Faked(CoreSetupSession(setup)) { MobileSetupResult.Configured(false) }.gatedBy(gate) },
            beforeAttach = {},
            background = scope,
        )
        val viewModel = withContext(main) { DeviceSetupViewModel(runtime, services) }
        val ralston = viewModel.stagedDevices.first { it.name == RALSTON }

        suspend fun until(condition: () -> Boolean) = withTimeout(BUDGET_MS) {
            while (!withContext(main) { condition() }) delay(POLL_MS)
        }

        withContext(main) {
            viewModel.choose(SetupIntent.Repeater)
            viewModel.choose(ralston)
        }
        until { viewModel.steps.lastOrNull() == SetupStep.Form }
        withContext(main) { viewModel.apply() }
        until { viewModel.applying.value }

        // The link goes while the apply is held.
        val driver = runtime.setupDevice.value!!.session.driver
        driver.transportChanged(MobileRadioTransportStateRecord(MobileRadioTransportPhase.FAILED, null, null, MobileRadioProblem.Disconnected))
        until { viewModel.dialog.value is SetupDialog.SessionFailed }
        assertEquals(listOf<SetupStep>(SetupStep.Goal), withContext(main) { viewModel.steps.toList() })
        assertFalse(viewModel.applying.value)
        assertFalse("Back leaves the flow", withContext(main) { viewModel.back() })
        assertNull(runtime.setupDevice.value)

        // The apply returns over the freed handle: nothing it says is shown.
        gate.complete(Unit)
        delay(LATE_MS)
        withContext(main) {
            assertEquals(listOf<SetupStep>(SetupStep.Goal), viewModel.steps.toList())
            assertTrue(viewModel.dialog.value is SetupDialog.SessionFailed)
            assertNull(viewModel.result.value)
            assertNull(viewModel.draft.value)
            assertFalse(viewModel.applying.value)
        }
        until { AdministeredSessions.open.value == before }
    }

    /** [this], with Set up waiting for [gate] first. */
    private fun SetupSession.gatedBy(gate: CompletableDeferred<Unit>): SetupSession = object : SetupSession by this {
        override suspend fun apply(draft: MobileSetupDraft): MobileSetupApplyOutcome? {
            gate.await()
            return this@gatedBy.apply(draft)
        }
    }

    /** The core's session, with Set up answered by [result] instead of the device. */
    private class Faked(private val real: SetupSession, private val result: () -> MobileSetupResult) : SetupSession by real {
        override suspend fun apply(draft: MobileSetupDraft): MobileSetupApplyOutcome = MobileSetupApplyOutcome(result(), draft)
    }

    private object NoDatabase : RegionDatabaseSource {
        override fun stamp(): String? = null

        override fun open(): InputStream = error("no database")
    }

    private companion object {
        const val RALSTON = "Ralston Peak"
        const val FALLEN_LEAF = "Fallen Leaf"
        const val BUDGET_MS = 30_000L
        const val POLL_MS = 25L
        const val LATE_MS = 500L
    }
}
