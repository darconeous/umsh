package com.voria.umsh.features

import android.Manifest
import android.os.Build
import android.util.Log
import android.view.KeyEvent
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.UiObject2
import com.voria.umsh.app.AppRoot
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.Tags
import com.voria.umsh.app.TestUmshApplication
import com.voria.umsh.services.radio.AdministeredSessions
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.util.regex.Pattern
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.ExternalResource

/**
 * Change a device's settings over Bluetooth (P4k), against the same two
 * Bumble peripherals as P4c's run: the companion (`make
 * android-ble-peripheral ANDROID_BRIDGE_LAN=`) and the device (`make
 * android-ble-device`, commands on 10.0.2.2:21841). The companion is paired
 * through onboarding; then Settings › Set up a device › Change a device's
 * settings lists the device in its pairing window, and choosing it reaches
 * Manage device over its own session.
 *
 * Gated off CI: it runs only with `-e ble setup`, both peripherals fresh,
 * the device with an identity (`make android-ble-device` makes one).
 * The associations it made are released after, so the run can be repeated.
 */
class DeviceSetupBleTest {
    @get:Rule(order = 0) val gate = object : ExternalResource() {
        override fun before() {
            assumeTrue("Bumble run only: -e ble setup", InstrumentationRegistry.getArguments().getString("ble") == "setup")
            val granted = mutableListOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) granted += Manifest.permission.POST_NOTIFICATIONS
            granted.forEach { instrumentation.uiAutomation.grantRuntimePermission(instrumentation.targetContext.packageName, it) }
        }
    }

    @get:Rule(order = 1) val fresh = FreshHostRule()

    @get:Rule(order = 2) val compose = createAndroidComposeRule<ComponentActivity>()

    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val application get() = instrumentation.targetContext.applicationContext as TestUmshApplication
    private val device: UiDevice get() = UiDevice.getInstance(instrumentation)

    @Test
    fun changingADevicesSettingsReachesManageDevice() {
        var companionAssociation: String? = null
        try {
            control("window off")
            val runtime = pairCompanion()
            companionAssociation = runBlocking { fresh.host.preferences.radioRegistry.bound() }?.associationId
            mark("companion attached at ${fresh.host.radio.value?.linkId}")
            val before = AdministeredSessions.open.value

            control("window on")
            application.deviceSearchFactory = { connector -> application.realDeviceSearch(connector) }
            waitFor(Tags.NAV_SETTINGS)
            compose.onAllNodesWithTag(Tags.NAV_SETTINGS)[0].performClick()
            waitFor(Tags.SETTINGS_SET_UP_DEVICE)
            compose.onNodeWithTag(Tags.SETTINGS_SET_UP_DEVICE).performClick()
            waitFor(Tags.SETUP_GOAL_CHANGE)
            compose.onNodeWithTag(Tags.SETUP_GOAL_CHANGE).performClick()
            waitFor(Tags.SETUP_LIST)
            compose.waitUntil(SCAN_TIMEOUT) { compose.onAllNodes(hasText(DEVICE_NAME), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }
            mark("device listed")
            compose.onAllNodes(hasText(DEVICE_NAME))[0].performClick()
            pumped(By.text(ALLOW), DIALOG_TIMEOUT)?.click() ?: throw AssertionError("no companion device confirmation")
            pumped(By.text(PAIR), JUST_WORKS_WAIT)?.click()
            waitFor(Tags.MANAGE_CARD, ATTACH_TIMEOUT)
            mark("manage device shown over the device's session")
            val held = runtime.setupDevice.value
            mark("device key at manage: ${held?.session?.device?.value?.deviceKeyHex != null}, phase ${held?.session?.device?.value?.phase}")
            assertEquals(before + 1, AdministeredSessions.open.value)
            assertTrue("the companion stays attached", runtime.radio.value!!.carriesThisPhone)
            // A device this phone has not saved offers Save to Peers once the
            // session reports its key, which the lazy attach reads first (D-1).
            val offered = runCatching { waitFor(Tags.SETUP_SAVE_TO_PEERS, OFFER_WAIT) }.isSuccess
            mark("save to peers offered: $offered; device key ${runtime.setupDevice.value?.session?.device?.value?.deviceKeyHex != null}")
            assertTrue("Save to Peers offered", offered)

            // Back from Manage device lets the device go.
            compose.waitForIdle()
            instrumentation.sendKeyDownUpSync(KeyEvent.KEYCODE_BACK)
            waitFor(Tags.SETUP_LIST)
            compose.waitUntil(TIMEOUT) { AdministeredSessions.open.value == before }
            mark("back: the device's driver stopped")
        } finally {
            runCatching { control("window off") }
            application.associations.inventory().values.filter { it != companionAssociation }.forEach { application.associations.release(it) }
            runBlocking { fresh.host.forgetRadio().join() }
        }
    }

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
        pumped(By.text(ALLOW), DIALOG_TIMEOUT)?.click() ?: throw AssertionError("no companion device confirmation")
        pumped(By.text(PAIR), JUST_WORKS_WAIT)?.click()
        compose.waitUntil(ATTACH_TIMEOUT) { runtime.radio.value?.carriesThisPhone == true }
        return runtime
    }

    /** A system dialog, waited for through the rule so the page's effects keep running. */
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
        compose.waitUntil(timeout) { compose.onAllNodes(hasTestTag(tag), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }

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

    private fun mark(message: String) = Log.i(TAG, message)

    private companion object {
        const val TAG = "DeviceSetupBleTest"
        const val DEVICE_NAME = "Heltec 9C1E"
        const val CONTROL_HOST = "10.0.2.2"
        const val CONTROL_PORT = 21841
        const val TIMEOUT = 20_000L
        const val SCAN_TIMEOUT = 30_000L
        const val DIALOG_TIMEOUT = 20_000L
        const val JUST_WORKS_WAIT = 8_000L
        const val ATTACH_TIMEOUT = 90_000L
        const val COMMAND_SETTLE_MS = 1_000L
        const val OFFER_WAIT = 10_000L

        val ALLOW: Pattern = Pattern.compile("(?i)allow")
        val PAIR: Pattern = Pattern.compile("(?i)pair")
    }
}
