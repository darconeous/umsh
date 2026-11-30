package com.voria.umsh.features

import android.view.inputmethod.InputMethodManager
import androidx.activity.ComponentActivity
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import com.voria.umsh.app.AppRoot
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.ShotRule
import com.voria.umsh.app.Tags
import com.voria.umsh.app.debug.FakeRadioScanSource
import com.voria.umsh.core.MobileAppException
import com.voria.umsh.core.MobileStoreException
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.features.onboarding.ConnectRadioScreen
import com.voria.umsh.features.onboarding.WelcomeContent
import com.voria.umsh.features.onboarding.WelcomeFailure
import com.voria.umsh.models.NodeHint
import com.voria.umsh.models.Octets
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Screenshots of `onboarding.svg` 1–9: Welcome in the real app on a first
 * launch, its failure dialog drawn alone, Connect a radio over the debug
 * build's fake search (radios found, connecting, failed, and Nearby devices
 * refused, the permission's own page), and the first Conversations after
 * Set up later. Off unless the run passes `-e shots <suffix>`.
 */
class OnboardingShots {
    @get:Rule(order = 0) val shots = ShotRule()

    @get:Rule(order = 1) val fresh = FreshHostRule()

    @get:Rule(order = 2) val compose = createAndroidComposeRule<ComponentActivity>()

    @Before
    fun onlyWhenAsked() = assumeTrue(shots.enabled)

    private fun shot(name: String) = shots.take(name, compose, SETTLE_MS)

    private fun present(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun waitFor(tag: String) = compose.waitUntil(TIMEOUT) { present(tag) }

    private fun hideKeyboard() = compose.runOnUiThread {
        val view = compose.activity.window.decorView
        view.context.getSystemService(InputMethodManager::class.java).hideSoftInputFromWindow(view.windowToken, 0)
    }

    /** Boards 1, 2, 4 and 9: Welcome, typing, Connect a radio looking, and Conversations after Set up later. */
    @Test
    fun firstLaunch() {
        runBlocking { fresh.host.preferences.setFallbackScheme(true) }
        fresh.host.ensureRuntime(staging = false)
        runBlocking { withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } }
        compose.setContent { AppRoot(fresh.host) }
        waitFor(Tags.WELCOME_NAME)
        hideKeyboard()
        shot("onboarding-1")
        compose.onNodeWithTag(Tags.WELCOME_NAME).performTextInput("Juniper")
        shot("onboarding-2")
        hideKeyboard()
        compose.onNodeWithTag(Tags.WELCOME_CONTINUE).performClick()
        waitFor(Tags.CONNECT_RADIO)
        shot("onboarding-4")
        compose.onNodeWithTag(Tags.SET_UP_LATER).performClick()
        waitFor(Tags.CONVERSATIONS_ROOT)
        shot("onboarding-9")
    }

    /** Board 3: the name would not save, with the reason Android gave. */
    @Test
    fun nameNotSaved() {
        val failure = mutableStateOf<WelcomeFailure?>(null)
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                WelcomeContent(
                    hint = HINT,
                    initialName = "Juniper",
                    saving = false,
                    failure = failure.value,
                    onContinue = {
                        failure.value = WelcomeFailure.NameNotSaved(
                            MobileAppException.Store(MobileStoreException.Failed(13, "database or disk is full")),
                        )
                    },
                    onDismissFailure = { failure.value = null },
                )
            }
        }
        hideKeyboard()
        compose.onNodeWithTag(Tags.WELCOME_CONTINUE).performClick()
        waitFor(Tags.FAILURE_DIALOG)
        shot("onboarding-3")
    }

    /** Boards 5–8: radios found, connecting, the pairing failed, and Nearby devices not allowed. */
    @Test
    fun connectRadio() {
        val source = mutableStateOf(FakeRadioScanSource.scenario("found"))
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                key(source.value) { ConnectRadioScreen(source.value, onSetUpLater = {}, onConnected = {}) }
            }
        }
        compose.waitUntil(TIMEOUT) { compose.onAllNodesWithTag(Tags.CONNECT_RADIO_ROW).fetchSemanticsNodes().size == 3 }
        shot("onboarding-5")
        compose.runOnUiThread { source.value = FakeRadioScanSource.scenario("connecting") }
        waitFor(Tags.CONNECT_RADIO_PROGRESS)
        shot("onboarding-6")
        compose.runOnUiThread { source.value = FakeRadioScanSource.scenario("failed") }
        waitFor(Tags.CONNECT_RADIO_FAILURE)
        shot("onboarding-7")
        compose.runOnUiThread { source.value = FakeRadioScanSource.scenario("denied") }
        waitFor(Tags.CONNECT_RADIO_BLOCKED_ACTION)
        shot("onboarding-8")
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val SETTLE_MS = 1_000L
        val HINT = NodeHint(Octets(byteArrayOf(0x1e, 0x7b, 0x45)), "Ju8Q")
    }
}
