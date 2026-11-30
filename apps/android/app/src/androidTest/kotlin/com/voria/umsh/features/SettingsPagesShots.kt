package com.voria.umsh.features

import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.ManageSpaceActivity
import com.voria.umsh.app.ShotRule
import com.voria.umsh.app.Tags
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Screenshots of `manage-space.svg` 2–4: UMSH's storage screen, which the
 * system's storage page opens, and Start over's two questions there. Board 1
 * is the system's own page. Notifications, Storage and Diagnostics in
 * Settings (`settings.svg` 5–7) are `SettingsShots`'. Off unless the run
 * passes `-e shots <suffix>`. Nothing is erased: each question is canceled.
 */
class SettingsPagesShots {
    @get:Rule(order = 0) val shots = ShotRule()

    @get:Rule(order = 1) val fresh = FreshHostRule()

    @get:Rule(order = 2) val compose = createAndroidComposeRule<ManageSpaceActivity>()

    @Before
    fun onlyWhenAsked() = assumeTrue(shots.enabled)

    private fun shot(name: String) = shots.take(name, compose, SETTLE_MS)

    private fun waitFor(tag: String) =
        compose.waitUntil(TIMEOUT) { compose.onAllNodes(hasTestTag(tag)).fetchSemanticsNodes().isNotEmpty() }

    @Test
    fun manageSpace() {
        fresh.host.ensureRuntime(staging = false)
        val ready = runBlocking { withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } } as HostState.Ready
        runBlocking { ready.runtime.saveName("Juniper").await() }
        // The screen read its summary before the core was up; read it again.
        compose.activityRule.scenario.recreate()
        waitFor(Tags.MANAGE_SPACE_IDENTITY)
        shot("manage-space-2")
        compose.onNodeWithTag(Tags.MANAGE_SPACE_START_OVER).performClick()
        waitFor(Tags.CONFIRM_DIALOG)
        shot("manage-space-3")
        compose.onNodeWithTag(Tags.CONFIRM_ACTION).performClick()
        // The second question replaces the first.
        compose.waitUntil(TIMEOUT) { compose.onAllNodes(hasTestTag(Tags.CONFIRM_DIALOG)).fetchSemanticsNodes().isNotEmpty() }
        shot("manage-space-4")
        compose.onNodeWithTag(Tags.CONFIRM_CANCEL).performClick()
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val SETTLE_MS = 1_000L
    }
}
