package com.voria.umsh.features

import android.Manifest
import android.app.LocaleManager
import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.os.Build
import android.os.LocaleList
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.R
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.MainActivity
import com.voria.umsh.app.ShotRule
import com.voria.umsh.app.Tags
import com.voria.umsh.app.UmshApplication
import com.voria.umsh.core.MobileNotificationEventRecord
import com.voria.umsh.services.background.RadioServiceNotification
import com.voria.umsh.services.notifications.MessageNotifier
import com.voria.umsh.services.notifications.NotificationChannels
import com.voria.umsh.services.preferences.OnboardingStep
import com.voria.umsh.services.radio.BoundRadio
import com.voria.umsh.services.radio.RadioKind
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test

/**
 * The app's language changed while the radio's service runs (gated: `-e
 * bridgeRadio 1`, with `make android-bridge` serving the "phone" host): the
 * service's notification, a message notification already shown and the
 * notification channels' names follow at once, without waiting for the
 * radio's state to change or another message. Set through the
 * app's own LocaleManager, as Android's per-app language page sets it.
 */
class RadioLocaleBridgeTest {
    @get:Rule(order = 0) val shots = ShotRule(always = true)

    @get:Rule(order = 1) val fresh = FreshHostRule()

    @get:Rule(order = 2) val compose = createEmptyComposeRule()

    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val context get() = instrumentation.targetContext
    private val gated: Boolean get() = InstrumentationRegistry.getArguments().getString("bridgeRadio") == "1"

    private fun locales(tags: String) {
        context.getSystemService(LocaleManager::class.java).applicationLocales = LocaleList.forLanguageTags(tags)
    }

    @After
    fun englishAgain() {
        if (gated && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) locales("")
        context.getSystemService(NotificationManager::class.java).cancel(PEER, MessageNotifier.MESSAGE_ID)
    }

    private fun radioNotification(): Notification? =
        context.getSystemService(NotificationManager::class.java).activeNotifications
            .firstOrNull { it.id == RadioServiceNotification.ID }?.notification

    private fun action(): String? = radioNotification()?.actions?.singleOrNull()?.title?.toString()

    /** The actions' labels on [PEER]'s conversation notification. */
    private fun messageActions(): List<String> =
        context.getSystemService(NotificationManager::class.java).activeNotifications
            .firstOrNull { it.tag == PEER && it.id == MessageNotifier.MESSAGE_ID }
            ?.notification?.actions?.map { it.title.toString() }.orEmpty()

    private fun channelNames(): List<String> {
        val manager = context.getSystemService(NotificationManager::class.java)
        return NotificationChannels.categories.map { manager.getNotificationChannel(it.id)?.name?.toString().orEmpty() }
    }

    private fun waitUntil(what: String, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + TIMEOUT
        while (!condition()) {
            check(System.currentTimeMillis() < deadline) { "never: $what" }
            Thread.sleep(POLL_MS)
        }
    }

    private fun localized(tags: String): Context =
        context.createConfigurationContext(Configuration(context.resources.configuration).apply { setLocales(LocaleList.forLanguageTags(tags)) })

    private fun shade(board: String) {
        instrumentation.uiAutomation.executeShellCommand("cmd statusbar expand-notifications").close()
        Thread.sleep(SHADE_MS)
        shots.capture(board)
        instrumentation.uiAutomation.executeShellCommand("cmd statusbar collapse").close()
        Thread.sleep(POLL_MS)
    }

    @Test
    fun aLanguageChangeRenamesTheNotificationsAndChannels() {
        assumeTrue("needs -e bridgeRadio 1", gated)
        assumeTrue("per-app languages need Android 13", Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU)
        instrumentation.uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
        runBlocking {
            fresh.host.preferences.setNotificationsAsked()
            fresh.host.preferences.radioRegistry.bind(BoundRadio(RadioKind.Tcp, BRIDGE))
        }
        ActivityScenario.launch<MainActivity>(Intent(context, MainActivity::class.java)).use { switchLanguage() }
    }

    private fun switchLanguage() {
        runBlocking {
            val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
            ready.runtime.setOnboarding(OnboardingStep.Done).await()
            withTimeout(TIMEOUT) { ready.runtime.radio.first { it?.carriesThisPhone == true } }
            // Any conversation's: the notifier names it from the event.
            val notifier = (context.applicationContext as UmshApplication).notifier
            notifier.post(ready.runtime, MobileNotificationEventRecord.Message(PEER, null, PEER, "Juniper", null, "Hello", false, null))
        }
        compose.waitUntil(TIMEOUT) { compose.onAllNodesWithTag(Tags.CONVERSATIONS_ROOT).fetchSemanticsNodes().isNotEmpty() }
        val english = localized("en")
        waitUntil("the radio's notification in English") { action() == english.getString(R.string.radio_disconnect) }
        waitUntil("the message notification in English") { english.getString(R.string.notification_mark_read) in messageActions() }
        assertEquals(NotificationChannels.categories.map { english.getString(it.name) }, channelNames())
        shade("locale-switch-1-en")

        locales(PSEUDO)
        val pseudo = localized(PSEUDO)
        waitUntil("the radio's notification in $PSEUDO") { action() == pseudo.getString(R.string.radio_disconnect) }
        waitUntil("the message notification in $PSEUDO") { pseudo.getString(R.string.notification_mark_read) in messageActions() }
        val title = radioNotification()?.extras?.getCharSequence(Notification.EXTRA_TITLE)?.toString()
        val name = radioNotification()?.extras?.getCharSequence(Notification.EXTRA_SUB_TEXT)?.toString()
        if (name != null) assertEquals(pseudo.getString(R.string.radio_notif_connected, name), title)
        assertEquals(NotificationChannels.categories.map { pseudo.getString(it.name) }, channelNames())
        compose.waitUntil(TIMEOUT) { compose.onAllNodesWithTag(Tags.CONVERSATIONS_ROOT).fetchSemanticsNodes().isNotEmpty() }
        Thread.sleep(SHADE_MS)
        shots.capture("locale-switch-2-app")
        shade("locale-switch-3-shade")
    }

    private companion object {
        const val BRIDGE = "10.0.2.2:21838"
        const val PEER = "AnotherNodeAddressThatIsNotStored"
        const val PSEUDO = "ar-XB"
        const val TIMEOUT = 30_000L
        const val POLL_MS = 200L
        const val SHADE_MS = 2_000L
    }
}
