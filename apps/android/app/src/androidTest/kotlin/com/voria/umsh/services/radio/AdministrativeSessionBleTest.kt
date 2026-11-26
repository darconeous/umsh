package com.voria.umsh.services.radio

import android.Manifest
import android.companion.CompanionDeviceManager
import android.content.IntentSender
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.result.ActivityResult
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.UiObject2
import androidx.test.uiautomator.Until
import com.voria.umsh.app.AppRoot
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.Tags
import com.voria.umsh.app.TestUmshApplication
import com.voria.umsh.core.MobileRadioPhase
import com.voria.umsh.core.MobileSetupGoal
import com.voria.umsh.core.MobileSetupRefusal
import com.voria.umsh.features.onboarding.RadioScanState
import com.voria.umsh.models.DeliveryState
import com.voria.umsh.services.format.PhoneZone
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger
import java.util.regex.Pattern
import kotlin.coroutines.resume
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.ExternalResource

/**
 * The administrative session beside the companion over Bluetooth (P4c),
 * against two Bumble peripherals on the emulator's netsim: the companion
 * (`make android-ble-peripheral ANDROID_BRIDGE_LAN=`, the bridge's "phone"
 * host) and the device (`make android-ble-device`, the "device" host, whose
 * commands this test sends to 10.0.2.2:21841).
 *
 * Gated off CI: it runs only with `-e ble admin`, both peripherals fresh
 * (factory reset first) and in their pairing windows. `-e dmpeer <address>`
 * also sends a direct message to the node on the bridge's "peer" host
 * (21839) and waits for its acknowledgment: once this logs
 * `READY phone=<address>`, the run keeps that host listening for the phone.
 * The device's associations are released after, so the run can be repeated.
 */
class AdministrativeSessionBleTest {
    @get:Rule(order = 0) val gate = object : ExternalResource() {
        override fun before() {
            assumeTrue("Bumble run only: -e ble admin", arguments.getString("ble") == "admin")
            val granted = mutableListOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) granted += Manifest.permission.POST_NOTIFICATIONS
            granted.forEach { instrumentation.uiAutomation.grantRuntimePermission(instrumentation.targetContext.packageName, it) }
        }
    }

    @get:Rule(order = 1) val fresh = FreshHostRule()

    @get:Rule(order = 2) val compose = createAndroidComposeRule<ComponentActivity>()

    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val context get() = instrumentation.targetContext
    private val application get() = context.applicationContext as TestUmshApplication
    private val arguments get() = InstrumentationRegistry.getArguments()
    private val device: UiDevice get() = UiDevice.getInstance(instrumentation)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @Test
    fun anAdministrativeSessionRunsBesideTheCompanion() {
        val made = mutableSetOf<String>()
        try {
            run(made)
        } finally {
            control("window off")
            made.forEach { application.associations.release(it) }
            runBlocking { fresh.host.forgetRadio().join() }
            scope.cancel()
        }
    }

    private fun run(made: MutableSet<String>) {
        // The device stays out of the list until the companion is paired.
        control("window off")
        val runtime = pairCompanion()
        val companion = fresh.host.radio.value!!
        val companionAssociation = runBlocking { fresh.host.preferences.radioRegistry.bound() }!!.associationId
        assertNotNull(companionAssociation)
        mark("companion attached at ${companion.linkId}, association $companionAssociation")

        // 1. Associated, bonded and fully attached beside the companion.
        control("window on")
        val connector = application.administrativeConnector()
        val heard = hear { it.advertisement.pairing && it.advertisement.name == DEVICE_NAME }
        val handoff = associate(connector, heard)
        assertTrue("a new association", handoff.made)
        made += handoff.associationId!!
        val full = attach(connector, handoff, lazy = false, answerPairing = true)
        mark("device attached fully at ${full.address}")
        assertTrue(full.device.value.isAttached)
        assertTrue("the companion stays attached", runtime.radio.value!!.carriesThisPhone)
        assertTrue(application.administeredNow.holds(full.address))
        // The pending association is settled once attached.
        assertEquals(emptySet<String>(), runBlocking { fresh.host.preferences.pendingAdminAssociations.pending() })

        // The companion still answers: a property read, and a direct message.
        val read = runBlocking { withTimeout(TIMEOUT) { companion.driver.refresh() } }
        assertEquals(MobileRadioPhase.ATTACHED, read.phase)
        mark("companion read: ${read.phase}")
        arguments.getString("dmpeer")?.let { dmRoundTrip(runtime, it) }

        // 2. The spare soft device cannot forward: a repeater goal is refused.
        val refusal = runBlocking {
            val setup = runtime.core.setUpDevice(
                full.driver,
                MobileSetupGoal.REPEATER,
                runtime.core.setupCompanion(),
                runtime.phoneNodeKey(),
                true,
                PhoneZone.rule(),
            )
            try {
                setup.snapshot().refusal
            } finally {
                setup.release()
                setup.close()
            }
        }
        mark("repeater goal: $refusal")
        assertTrue("refused: $refusal", refusal == MobileSetupRefusal.CANNOT_FORWARD || refusal == MobileSetupRefusal.FORWARDING_UNREPORTED)

        // 3. A dropped device ends the session failed, and nothing reconnects.
        val phases = mutableListOf<MobileRadioPhase>()
        val watching = scope.async { full.device.collect { phases += it.phase } }
        control("drop")
        val dropped = runBlocking { withTimeout(TIMEOUT) { full.end.first { it != null } } }
        mark("after drop: $dropped")
        assertTrue(dropped is AdminSessionEnd.Failed)
        Thread.sleep(QUIET_MS)
        watching.cancel()
        val afterEnd = phases.dropWhile { it != MobileRadioPhase.FAILED }
        assertTrue("no reconnect: $afterEnd", afterEnd.none { it == MobileRadioPhase.CONNECTING || it == MobileRadioPhase.ATTACHED })

        // 4. While the session holds the device, in its pairing window, Choose a radio leaves it out.
        control("window on")
        val heldAddress = full.address
        assertFalse("listed while held", listedWithin(heldAddress, LISTEN_MS))
        // Let go, it is listed in its window (the control for the line above).
        full.close()
        assertNull(application.administeredNow.address.value)
        assertTrue("listed once let go", listedWithin(heldAddress, LISTEN_MS))
        // Out of its window, the companion-used rule keeps an associated, set-up device out (P4-D8).
        control("window off")
        assertFalse("listed out of its window", listedWithin(heldAddress, PRUNED_MS, settleMs = PRUNE_SETTLE_MS))

        // 5. A lazy attach, then a factory reset: Ended(FactoryReset), and the association goes.
        val bonded = hear { it.address.equals(heldAddress, ignoreCase = true) }
        val known = associate(connector, bonded)
        assertFalse("associated already", known.made)
        val lazy = attach(connector, known, lazy = true, answerPairing = false)
        assertTrue(lazy.device.value.isAttached)
        mark("device attached lazily")
        lazy.linkForTests.abandonBinding()
        control("factory-reset")
        assertEquals(
            AdminSessionEnd.Ended(AdminSessionEnd.Reason.FactoryReset),
            runBlocking { withTimeout(TIMEOUT) { lazy.end.first { it != null } } },
        )
        lazy.close()
        awaitReleased(known.associationId!!)
        made -= known.associationId!!
        mark("factory reset released association ${known.associationId}")

        // 6. Keys forgotten by the device: the retry ends AttachmentRefused, and the association goes.
        val reset = hear { it.advertisement.pairing && it.advertisement.name == DEVICE_NAME }
        val again = associate(connector, reset)
        made += again.associationId!!
        attach(connector, again, lazy = true, answerPairing = true).close()
        control("forget-bond")
        val forgotten = hear { it.address.equals(reset.address, ignoreCase = true) }
        val retry = associate(connector, forgotten)
        assertFalse(retry.made)
        assertEquals(AdminFailure.PairingRequired, attachFailure(connector, retry))
        awaitReleased(retry.associationId!!)
        made -= retry.associationId!!
        mark("refused keys released association ${retry.associationId}")

        // The companion's association and binding are untouched by all of it.
        assertTrue(application.associations.inventory().values.contains(companionAssociation))
        assertEquals(companion.linkId, runBlocking { fresh.host.preferences.radioRegistry.bound() }!!.linkId)
        assertTrue(runtime.radio.value!!.carriesThisPhone)
        mark("companion untouched")

        // 7. The phone's Bluetooth off mid-attach fails it as Bluetooth unavailable.
        control("factory-reset")
        val last = hear { it.advertisement.pairing && it.advertisement.name == DEVICE_NAME }
        val lastHandoff = associate(connector, last)
        made += lastHandoff.associationId!!
        // Each write held a while: the full read is still under way when Bluetooth goes.
        control("slow-writes $SLOW_WRITE_MS")
        try {
            val attempt = scope.async { runCatching { connector.attach(lastHandoff, lazy = false) } }
            pairingPrompt()?.click()
            Thread.sleep(MID_ATTACH_MS)
            assertFalse("attached before Bluetooth went", attempt.isCompleted)
            shell("svc bluetooth disable")
            val outcome = runBlocking { withTimeout(TIMEOUT) { attempt.await() } }
            val failure = (outcome.exceptionOrNull() as? AdminFailureException)?.failure
            mark("bluetooth off mid-attach: $failure")
            assertEquals(AdminFailure.BluetoothUnavailable, failure)
            awaitReleased(lastHandoff.associationId!!)
            made -= lastHandoff.associationId!!
        } finally {
            shell("svc bluetooth enable")
            control("slow-writes 0")
        }
    }

    // region Steps

    private fun pairCompanion(): AppRuntime {
        application.radioSearchFactory = { application.realRadioSearch() }
        fresh.host.ensureRuntime(staging = false)
        val runtime = runBlocking {
            (withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready).runtime
        }
        compose.setContent { AppRoot(fresh.host) }
        waitFor(Tags.WELCOME_CONTINUE)
        compose.onNodeWithTag(Tags.WELCOME_CONTINUE).performClick()
        waitFor(Tags.CONNECT_RADIO_ROW, SCAN_TIMEOUT)
        compose.onNodeWithTag(Tags.CONNECT_RADIO_ROW).performClick()
        // The page raises Android's dialogs from effects, which run only while
        // Compose's test clock is pumped: these waits go through the rule.
        pumped(By.text(ALLOW), DIALOG_TIMEOUT)?.click() ?: throw AssertionError("no companion device confirmation")
        pumped(By.text(PAIR), JUST_WORKS_WAIT)?.click()
        compose.waitUntil(ATTACH_TIMEOUT) { runtime.radio.value?.carriesThisPhone == true }
        return runtime
    }

    /** The first radio the app's own scanner hears that [matches]. */
    private fun hear(matches: (HeardRadio) -> Boolean): HeardRadio = runBlocking {
        val scanner = BleScanner(context)
        val found = kotlinx.coroutines.CompletableDeferred<HeardRadio>()
        withContext(Dispatchers.Main) {
            check(scanner.start(onHeard = { if (matches(it)) found.complete(it) }, onFailed = { }))
        }
        try {
            withTimeout(SCAN_TIMEOUT) { found.await() }
        } finally {
            withContext(Dispatchers.Main) { scanner.stop() }
        }
    }

    private fun associate(connector: AdministrativeConnector, heard: HeardRadio): AdministrativeConnector.Handoff.HandedOff {
        val asked = scope.async { connector.associate(heard, page) }
        if (application.associations.associationFor(heard.address) == null) {
            device.wait(Until.findObject(By.text(ALLOW)), DIALOG_TIMEOUT)?.click()
        }
        val handoff = runBlocking { withTimeout(TIMEOUT) { asked.await() } }
        assertTrue("handed off: $handoff", handoff is AdministrativeConnector.Handoff.HandedOff)
        return handoff as AdministrativeConnector.Handoff.HandedOff
    }

    private fun attach(
        connector: AdministrativeConnector,
        handoff: AdministrativeConnector.Handoff.HandedOff,
        lazy: Boolean,
        answerPairing: Boolean,
    ): AdministrativeBleSession {
        val attaching: Deferred<AdministrativeBleSession> = scope.async { connector.attach(handoff, lazy) }
        if (answerPairing) device.wait(Until.findObject(By.text(PAIR)), JUST_WORKS_WAIT)?.click()
        return runBlocking { withTimeout(ATTACH_TIMEOUT) { attaching.await() } }
    }

    private fun attachFailure(connector: AdministrativeConnector, handoff: AdministrativeConnector.Handoff.HandedOff): AdminFailure =
        runBlocking {
            try {
                withTimeout(ATTACH_TIMEOUT) { connector.attach(handoff, lazy = true) }.close()
                fail("attached")
                throw AssertionError()
            } catch (error: AdminFailureException) {
                error.failure
            }
        }

    private fun dmRoundTrip(runtime: AppRuntime, peer: String) = runBlocking {
        runtime.savePeer(peer, null, true).await()
        Log.i(TAG, "READY phone=${runtime.identity.value.address}")
        delay(LISTEN_SETTLE_MS)
        val text = "P4c admin beside the companion"
        runtime.send(peer, text, forwardSecret = null).await()
        withTimeout(DM_TIMEOUT) {
            while (true) {
                val sent = runtime.transcriptNewest(peer, 20).messages.firstOrNull { it.isOutbound && it.body == text }
                if (sent?.delivery == DeliveryState.Acknowledged) break
                delay(250)
            }
        }
        mark("direct message acknowledged by the peer host")
    }

    /** Whether Choose a radio's search lists [address] within [ms] of starting (after [settleMs] heard). */
    private fun listedWithin(address: String, ms: Long, settleMs: Long = 0): Boolean = runBlocking {
        val search = withContext(Dispatchers.Main) { application.realRadioSearch(offersAssociated = true).also { it.start() } }
        try {
            if (settleMs > 0) delay(settleMs)
            val deadline = System.currentTimeMillis() + ms
            var listed = false
            while (System.currentTimeMillis() < deadline) {
                val state = search.state.value as? RadioScanState.Looking
                listed = state?.radios?.any { it.id.equals(address, ignoreCase = true) } == true
                if (listed) break
                delay(250)
            }
            mark("listed $address: $listed")
            listed
        } finally {
            withContext(Dispatchers.Main) { search.stop() }
        }
    }

    private fun awaitReleased(associationId: String) = runBlocking {
        withTimeout(TIMEOUT) {
            while (application.associations.inventory().values.contains(associationId)) delay(250)
        }
    }

    // endregion

    // region Plumbing

    private val confirmations = AtomicInteger()

    /** Android's confirmation, raised from the test's activity. */
    private val page = object : ConfirmationPage {
        override val companionDevices: CompanionDeviceManager?
            get() = compose.activity.getSystemService(CompanionDeviceManager::class.java)

        override suspend fun confirm(sender: IntentSender): ActivityResult? = withContext(Dispatchers.Main) {
            suspendCancellableCoroutine { continuation ->
                val activity = compose.activity
                var launcher: androidx.activity.result.ActivityResultLauncher<IntentSenderRequest>? = null
                launcher = activity.activityResultRegistry.register(
                    "admin-confirm-${confirmations.incrementAndGet()}",
                    ActivityResultContracts.StartIntentSenderForResult(),
                ) { result ->
                    launcher?.unregister()
                    continuation.resume(result)
                }
                launcher.launch(IntentSenderRequest.Builder(sender).build())
            }
        }
    }

    /** A command to the device peripheral's control listener (the machine's loopback). */
    private fun control(command: String) {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(CONTROL_HOST, CONTROL_PORT), 5_000)
            socket.soTimeout = 10_000
            socket.getOutputStream().write("$command\n".toByteArray())
            val reply = BufferedReader(InputStreamReader(socket.getInputStream())).readLine()
            mark("device: $command -> $reply")
            assertEquals("device: $command", "ok", reply)
        }
        Thread.sleep(COMMAND_SETTLE_MS)
    }

    private fun shell(command: String) {
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command)).use { it.readBytes() }
    }

    private fun mark(message: String) = Log.i(TAG, message)

    private fun pairingPrompt() = device.wait(Until.findObject(By.text(PAIR)), JUST_WORKS_WAIT)

    private fun pumped(selector: BySelector, timeout: Long): UiObject2? {
        var found: UiObject2? = null
        runCatching {
            compose.waitUntil(timeout) {
                found = device.findObject(selector)
                found != null
            }
        }
        return found
    }

    private fun waitFor(tag: String, timeout: Long = TIMEOUT) =
        compose.waitUntil(timeout) { compose.onAllNodes(hasTestTag(tag)).fetchSemanticsNodes().isNotEmpty() }

    // endregion

    private companion object {
        const val TAG = "AdminSessionBleTest"
        const val DEVICE_NAME = "Heltec 9C1E"
        const val CONTROL_HOST = "10.0.2.2"
        const val CONTROL_PORT = 21841
        const val TIMEOUT = 20_000L
        const val SCAN_TIMEOUT = 30_000L
        const val DIALOG_TIMEOUT = 20_000L
        const val JUST_WORKS_WAIT = 8_000L
        const val ATTACH_TIMEOUT = 90_000L
        const val DM_TIMEOUT = 90_000L
        const val LISTEN_SETTLE_MS = 5_000L
        const val QUIET_MS = 5_000L
        const val LISTEN_MS = 12_000L
        const val PRUNED_MS = 8_000L
        const val PRUNE_SETTLE_MS = 12_000L
        const val COMMAND_SETTLE_MS = 1_000L
        const val SLOW_WRITE_MS = 3_000
        const val MID_ATTACH_MS = 2_000L

        val ALLOW: Pattern = Pattern.compile("(?i)allow")
        val PAIR: Pattern = Pattern.compile("(?i)pair")
    }
}
