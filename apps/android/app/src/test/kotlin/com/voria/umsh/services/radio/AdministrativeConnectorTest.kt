package com.voria.umsh.services.radio

import android.bluetooth.BluetoothDevice
import android.companion.CompanionDeviceManager
import android.content.IntentSender
import androidx.activity.result.ActivityResult
import com.voria.umsh.app.AppCoreHost
import com.voria.umsh.app.AppPaths
import com.voria.umsh.app.CoreKind
import com.voria.umsh.app.HostState
import com.voria.umsh.app.MemoryVaults
import com.voria.umsh.app.VaultLog
import com.voria.umsh.core.MobileAppLifecycle
import com.voria.umsh.core.MobileRadioPhase
import com.voria.umsh.features.onboarding.ConnectFailure
import com.voria.umsh.services.preferences.AppPreferences
import java.time.Clock
import java.io.IOException
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Opening an administrative session from the device scan (P4c): the
 * association, the attach in the caller's scope, what a failed or
 * called-off attempt lets go, and the session beside an attached
 * companion on another port.
 */
class AdministrativeConnectorTest {
    @get:Rule val temp = TemporaryFolder()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private lateinit var device: FakeRadioPeripheral
    private lateinit var preferences: AppPreferences
    private val bluetooth = MutableStateFlow(BluetoothStatus.Ready)
    private val administered = AdministeredNow()
    private val associations = FakeAssociations()
    private val clock = AtomicLong(1_000_000)
    private var companion: String? = null
    private val sessions = mutableListOf<AdministeredSession>()

    private class FakeAssociations : RadioAssociations {
        override val available = true
        val known = ConcurrentHashMap<String, String>()
        @Volatile var answer: Association = Association.Made("21", DEVICE)
        val asked = AtomicInteger()
        val released: MutableList<String> = Collections.synchronizedList(mutableListOf())

        override fun associationFor(address: String): String? = known[address]

        override suspend fun associate(device: BluetoothDevice, page: ConfirmationPage): Association {
            asked.incrementAndGet()
            return answer
        }

        override fun release(associationId: String) {
            released += associationId
        }
    }

    private object NoPage : ConfirmationPage {
        override val companionDevices: CompanionDeviceManager? = null

        override suspend fun confirm(sender: IntentSender): ActivityResult? = null
    }

    @Before
    fun setUp() {
        device = FakeRadioPeripheral(temp.newFolder("device"))
        preferences = AppPreferences(AppPaths(temp.newFolder(), temp.newFolder(), temp.newFolder()).preferences, scope)
    }

    @After
    fun tearDown() = runBlocking<Unit> {
        sessions.forEach { it.close() }
        if (::host.isInitialized) withTimeout(TIMEOUT) { host.shutdown() }
        scope.cancel()
        device.close()
        if (::companionRadio.isInitialized) companionRadio.close()
    }

    private fun connector(
        budgetMs: Long = 30_000,
        pending: PendingAdminAssociations = preferences.pendingAdminAssociations,
    ) = AdministrativeConnector(
        associations,
        administered,
        companions = { listOfNotNull(companion) },
        pending = pending,
        bluetooth = bluetooth,
        ports = { device },
        clock = clock::get,
        budgetMs = budgetMs,
        retryDelayMs = 50,
    )

    private fun heard(at: String = DEVICE) = HeardRadio(
        unconstructed(),
        at,
        RadioAdvertisement(discoverable = true, modelId = 7, name = "Heltec 9C1E", hasService = true),
    )

    private suspend fun handedOff(connector: AdministrativeConnector = connector()) =
        connector.associate(heard(), NoPage) as AdministrativeConnector.Handoff.HandedOff

    private suspend fun AdministrativeConnector.failure(handoff: AdministrativeConnector.Handoff.HandedOff): AdminFailure =
        try {
            sessions += withTimeout(TIMEOUT) { attach(handoff, lazy = false) }
            fail("attached")
            throw AssertionError()
        } catch (error: AdminFailureException) {
            error.failure
        }

    // region The attach and what it leaves

    /** Associated, bonded and attached: the association is the device's, and no longer pending. */
    @Test
    fun aMadeAssociationIsKeptOnceAttached() = runBlocking<Unit> {
        val connector = connector()
        val handoff = handedOff(connector)
        assertTrue(handoff.made)
        assertEquals(setOf("21"), preferences.pendingAdminAssociations.pending())
        val session = withTimeout(TIMEOUT) { connector.attach(handoff, lazy = false) }.also { sessions += it }
        assertTrue(session.device.value.isAttached)
        assertTrue(administered.holds(DEVICE))
        assertEquals(emptySet<String>(), preferences.pendingAdminAssociations.pending())
        assertTrue(associations.released.isEmpty())
        session.close()
        assertNull(administered.address.value)
        assertTrue(associations.released.isEmpty())
    }

    /** A failed attach takes the association it made with it. */
    @Test
    fun aFailedAttachReleasesWhatItMade() = runBlocking<Unit> {
        device.unreachable = 147
        val connector = connector()
        assertEquals(AdminFailure.PairingRequired, connector.failure(handedOff(connector)))
        assertEquals(listOf("21"), associations.released)
        assertEquals(emptySet<String>(), preferences.pendingAdminAssociations.pending())
        assertNull(administered.address.value)
    }

    /** A device that refused this phone's keys: what this phone kept for it is dead, and goes too. */
    @Test
    fun aPreExistingAssociationIsReleasedWhenTheKeysAreRefused() = runBlocking<Unit> {
        associations.known[DEVICE] = "5"
        device.bonded = true
        device.refuseCccd = true
        val connector = connector()
        val handoff = handedOff(connector)
        assertEquals(false, handoff.made)
        assertEquals(0, associations.asked.get())
        assertEquals(AdminFailure.PairingRequired, connector.failure(handoff))
        assertEquals(listOf("5"), associations.released)
    }

    /** Any other failure keeps an association the device had before. */
    @Test
    fun aPreExistingAssociationIsKeptOtherwise() = runBlocking<Unit> {
        associations.known[DEVICE] = "5"
        device.unreachable = 133
        val connector = connector()
        assertEquals(AdminFailure.RadioNotFound, connector.failure(handedOff(connector)))
        assertTrue(associations.released.isEmpty())
    }

    /** Called off mid-pairing (Back on Connecting): let go as a failure is. */
    @Test
    fun aCalledOffAttachLetsTheDeviceGo() = runBlocking<Unit> {
        device.holdBond = true
        val connector = connector()
        val handoff = handedOff(connector)
        val attempt = scope.async { connector.attach(handoff, lazy = false) }
        withTimeout(TIMEOUT) { while (device.bondAttempts.get() == 0) delay(5) }
        attempt.cancel()
        withTimeout(TIMEOUT) { while (associations.released.isEmpty()) delay(5) }
        assertEquals(listOf("21"), associations.released)
        withTimeout(TIMEOUT) { while (administered.address.value != null) delay(5) }
        assertTrue(device.ports.all { it.closed })
        // Settled last, after the release.
        withTimeout(TIMEOUT) { while (preferences.pendingAdminAssociations.pending().isNotEmpty()) delay(5) }
    }

    /** A pending set that cannot be written changes nothing else: the attach and its letting go go as ever. */
    @Test
    fun anUnwritablePendingSetLeaksNothing() = runBlocking<Unit> {
        val unwritable = object : PendingAdminAssociations {
            override suspend fun add(associationId: String) = throw IOException("full")

            override suspend fun settle(associationId: String) = throw IOException("full")

            override suspend fun pending(): Set<String> = emptySet()
        }
        val connector = connector(pending = unwritable)
        val session = withTimeout(TIMEOUT) { connector.attach(handedOff(connector), lazy = false) }.also { sessions += it }
        assertTrue(session.device.value.isAttached)
        assertNull(session.end.value)
        session.close()
        assertNull(administered.address.value)

        device.unreachable = 133
        assertEquals(AdminFailure.RadioNotFound, connector.failure(handedOff(connector)))
        assertEquals(listOf("21"), associations.released)
        assertNull(administered.address.value)
    }

    /** A handoff the flow leaves before attaching lets go of what it made. */
    @Test
    fun aHandoffNeverAttachedIsReleased() = runBlocking<Unit> {
        val connector = connector()
        connector.release(handedOff(connector))
        assertEquals(listOf("21"), associations.released)
        assertEquals(emptySet<String>(), preferences.pendingAdminAssociations.pending())
    }

    /** The budget runs from the handoff, not from the attach. */
    @Test
    fun theBudgetRunsFromTheHandoff() = runBlocking<Unit> {
        device.holdBond = true
        val connector = connector(budgetMs = 5_000)
        val handoff = handedOff(connector)
        clock.addAndGet(4_800)
        val started = System.nanoTime()
        assertEquals(AdminFailure.RadioNotFound, connector.failure(handoff))
        assertTrue((System.nanoTime() - started) / 1_000_000 < 3_000)
    }

    // endregion

    // region Refusals before anything changes

    @Test
    fun aDeclinedConfirmationChangesNothing() = runBlocking<Unit> {
        associations.answer = Association.Declined
        assertEquals(AdministrativeConnector.Handoff.Declined, connector().associate(heard(), NoPage))
        assertEquals(emptySet<String>(), preferences.pendingAdminAssociations.pending())
    }

    /** The companion's own device is never administered over a second link. */
    @Test
    fun theCompanionsOwnDeviceIsRefused() = runBlocking<Unit> {
        companion = DEVICE.lowercase()
        assertEquals(
            AdministrativeConnector.Handoff.Failed(AdminFailure.IsCompanion),
            connector().associate(heard(), NoPage),
        )
        assertEquals(0, associations.asked.get())
    }

    /** One session at a time. */
    @Test
    fun aSecondSessionWaitsForTheFirst() = runBlocking<Unit> {
        val connector = connector()
        sessions += withTimeout(TIMEOUT) { connector.attach(handedOff(connector), lazy = true) }
        assertEquals(
            AdministrativeConnector.Handoff.Failed(AdminFailure.OperationInProgress),
            connector.associate(heard("C0:FF:EE:00:00:0A"), NoPage),
        )
    }

    // endregion

    // region Beside the companion

    private lateinit var host: AppCoreHost
    private lateinit var companionRadio: FakeRadioPeripheral

    /**
     * Two ports to two devices: the session attaches while the companion
     * stays attached and keeps answering, and the companion's connector
     * refuses the administered device while the session holds it.
     */
    @Test
    fun aSessionRunsBesideAnAttachedCompanion() = runBlocking<Unit> {
        companionRadio = FakeRadioPeripheral(temp.newFolder("companion"))
        val links = RadioLinkFactory { radio, registry, events ->
            BleRadioConnection(radio, registry, events, bluetooth, { companionRadio }, pairing = true, firstRetryMs = 50)
        }
        val paths = AppPaths(temp.newFolder(), temp.newFolder(), temp.newFolder())
        host = AppCoreHost(
            paths, MemoryVaults(VaultLog()), AppPreferences(paths.preferences, scope), { 65026u }, Clock.systemUTC(),
            MutableSharedFlow(), true, scope, radioLinks = links,
        )
        host.ensureRuntime()
        val ready = withTimeout(TIMEOUT) {
            host.state.first { it is HostState.Ready && it.runtime.kind == CoreKind.Live }
        } as HostState.Ready
        val runtime = ready.runtime
        withTimeout(TIMEOUT) { runtime.lifecycle.first { it is MobileAppLifecycle.Running } }
        host.connectRadio(BoundRadio(RadioKind.Ble, COMPANION, modelId = 2, name = "T1000-E 4F2A")).bound.join()
        withTimeout(TIMEOUT) { runtime.radio.first { it?.carriesThisPhone == true } }
        companion = COMPANION

        val connector = connector()
        val session = withTimeout(TIMEOUT) { connector.attach(handedOff(connector), lazy = false) }.also { sessions += it }
        assertTrue(session.device.value.isAttached)
        assertTrue(runtime.radio.value!!.carriesThisPhone)
        // The companion still answers: a read over its own driver.
        val companionDriver = host.radio.value!!.driver
        assertEquals(MobileRadioPhase.ATTACHED, withTimeout(TIMEOUT) { companionDriver.refresh() }.phase)

        // Choose a radio cannot take the administered device.
        val refused = HostRadioConnector(host, associations, administered).connect(heard(), NoPage)
        assertEquals(ConnectOutcome.Failed(ConnectFailure.ConnectFailed), refused)
        assertEquals(COMPANION, host.radio.value!!.linkId)

        // The session's loss is its own; the companion is untouched.
        device.drop()
        withTimeout(TIMEOUT) { session.end.first { it != null } }
        delay(200)
        assertTrue(runtime.radio.value!!.carriesThisPhone)
        assertEquals(1, companionRadio.opened.get())
    }

    // endregion

    private companion object {
        const val DEVICE = "C0:FF:EE:00:00:09"
        const val COMPANION = "C4:7A:11:00:4F:2A"
        const val TIMEOUT = 20_000L

        @Suppress("UNCHECKED_CAST")
        fun <T> unconstructed(type: Class<T>): T {
            val field = Class.forName("sun.misc.Unsafe").getDeclaredField("theUnsafe").apply { isAccessible = true }
            val unsafe = field.get(null)
            return unsafe.javaClass.getMethod("allocateInstance", Class::class.java).invoke(unsafe, type) as T
        }

        inline fun <reified T> unconstructed(): T = unconstructed(T::class.java)
    }
}
