package com.voria.umsh.features

import android.view.inputmethod.InputMethodManager
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import com.voria.umsh.app.AppRoot
import com.voria.umsh.app.CoreKind
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.ShotRule
import com.voria.umsh.app.Tags
import com.voria.umsh.app.TestUmshApplication
import com.voria.umsh.core.MobileAppLifecycle
import com.voria.umsh.core.generateIdentitySecret
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.features.settings.IdentityUnavailableScreen
import com.voria.umsh.services.identity.KeystoreIdentityVault
import com.voria.umsh.services.identity.KeystoreSecretVault
import com.voria.umsh.services.preferences.OnboardingStep
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Screenshots of `identity.svg` 1, 3, 4 and 8 (Your identity, its QR code,
 * Edit name and Erase identity), `storage-unavailable.svg`,
 * `identity-unavailable.svg` and `identity-lost.svg`, in the real app root.
 * Off unless the run passes `-e shots <suffix>`. Boards 2, 5 and 6 need a
 * shared location or a radio carrying the phone, which live mode has not;
 * board 7 lists values and 9 is the tablet run's (`-e window tablet`).
 */
class IdentityShots {
    @get:Rule(order = 0) val shots = ShotRule()

    @get:Rule(order = 1) val fresh = FreshHostRule()

    @get:Rule(order = 2) val compose = createAndroidComposeRule<ComponentActivity>()

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private val paths get() = (context.applicationContext as TestUmshApplication).paths!!

    @Before
    fun onlyWhenAsked() = assumeTrue(shots.enabled)

    private fun shot(name: String) = shots.take(name, compose, SETTLE_MS)

    private fun present(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun waitFor(tag: String) = compose.waitUntil(TIMEOUT) { present(tag) }

    private fun waitGone(tag: String) = compose.waitUntil(TIMEOUT) { !present(tag) }

    private fun hideKeyboard() = compose.runOnUiThread {
        val view = compose.activity.window.decorView
        view.context.getSystemService(InputMethodManager::class.java).hideSoftInputFromWindow(view.windowToken, 0)
    }

    /** Boards 1, 3, 4 and 8, and 9 in a tablet run. */
    @Test
    fun yourIdentity() {
        runBlocking { fresh.host.preferences.setFallbackScheme(true) }
        fresh.host.ensureRuntime(staging = false)
        val runtime = runBlocking {
            val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
            ready.runtime.setOnboarding(OnboardingStep.Done).await()
            withTimeout(TIMEOUT) { ready.runtime.lifecycle.first { it is MobileAppLifecycle.Running } }
            ready.runtime
        }
        runBlocking { runtime.saveName("Juniper").await() }
        compose.setContent { AppRoot(fresh.host) }
        waitFor(Tags.NAV_SETTINGS)
        compose.onAllNodesWithTag(Tags.NAV_SETTINGS)[0].performClick()
        waitFor(Tags.SETTINGS_YOUR_IDENTITY)
        compose.onNodeWithTag(Tags.SETTINGS_YOUR_IDENTITY).performClick()
        waitFor(Tags.YOUR_IDENTITY)
        shot(if (shots.window == com.voria.umsh.app.ShotWindow.Tablet) "identity-9" else "identity-1")

        compose.onNodeWithTag(Tags.IDENTITY_QR).performClick()
        waitFor(Tags.QR_IMAGE)
        shot("identity-3")
        UiDevice.getInstance(InstrumentationRegistry.getInstrumentation()).pressBack()
        waitGone(Tags.QR_SHEET)

        compose.onNodeWithTag(Tags.IDENTITY_EDIT_NAME).performClick()
        waitFor(Tags.EDIT_NAME_DIALOG)
        shot("identity-4")
        hideKeyboard()
        compose.onNodeWithTag(Tags.CONFIRM_CANCEL).performClick()
        waitGone(Tags.EDIT_NAME_DIALOG)

        compose.onNodeWithTag(Tags.IDENTITY_ERASE).performScrollTo().performClick()
        waitFor(Tags.CONFIRM_DIALOG)
        shot("identity-8")
        compose.onNodeWithTag(Tags.CONFIRM_CANCEL).performClick()
        waitGone(Tags.CONFIRM_DIALOG)
    }

    /** `storage-unavailable.svg`: a store that will not open. */
    @Test
    fun storageUnavailable() {
        val store = paths.store(CoreKind.Live).apply { parentFile!!.mkdirs() }
        store.writeBytes(ByteArray(8192) { (it * 31).toByte() })
        fresh.host.ensureRuntime(staging = false)
        runBlocking { withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.StoreUnavailable } } }
        compose.setContent { AppRoot(fresh.host) }
        waitFor(Tags.STORAGE_UNAVAILABLE)
        shot("storage-unavailable-1")
    }

    /** `identity-lost.svg`: a stored identity that will never open. */
    @Test
    fun identityLost() {
        val vault = KeystoreIdentityVault(KeystoreSecretVault(paths.identity, paths.identityAlias))
        vault.store(generateIdentitySecret())
        paths.identity.listFiles()!!.single().writeBytes(byteArrayOf(1, 2, 3))
        fresh.host.ensureRuntime(staging = false)
        runBlocking { withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.IdentityLost } } }
        compose.setContent { AppRoot(fresh.host) }
        waitFor(Tags.IDENTITY_LOST)
        shot("identity-lost-1")
    }

    /** `identity-unavailable.svg`, drawn alone: the host reaches it only while the key store is busy. */
    @Test
    fun identityUnavailable() {
        compose.setContent { UmshTheme(fallbackScheme = true) { IdentityUnavailableScreen() } }
        waitFor(Tags.IDENTITY_UNAVAILABLE)
        shot("identity-unavailable-1")
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val SETTLE_MS = 1_000L
    }
}
