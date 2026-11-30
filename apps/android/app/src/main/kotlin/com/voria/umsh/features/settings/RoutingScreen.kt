package com.voria.umsh.features.settings

import android.icu.text.NumberFormat
import androidx.annotation.StringRes
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.voria.umsh.R
import com.voria.umsh.app.LocalAppRuntime
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileLimitsRecord
import com.voria.umsh.designsystem.ConfirmDialog
import com.voria.umsh.designsystem.DetailPane
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.UmshScaffold
import com.voria.umsh.designsystem.UmshTopAppBar
import com.voria.umsh.services.mobilecore.AppLog
import com.voria.umsh.services.mobilecore.CoreLimits
import com.voria.umsh.services.preferences.PolicyPreferences
import java.util.Locale
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.launch
import com.voria.umsh.designsystem.ReflowingRow

/**
 * Routing (`settings.svg` 3–4): Reach, this phone's default hop limits for
 * its messages and its beacons. The range, the defaults and both warning
 * thresholds are the core's (`mobile_limits()`, P4-D20). Choosing a reach
 * above its recommendation, from at or below it, keeps the choice and asks
 * (board 4); Cancel puts the earlier choice back, or, when none was ever
 * made, the core's recommendation to follow. "Channels can set their own."
 * is left out until channel routing ships (P3l). [onBack] is null beside the
 * Settings list.
 */
@Composable
fun RoutingScreen(onBack: (() -> Unit)?) {
    val runtime = LocalAppRuntime.current
    val policy by runtime.policy.collectAsStateWithLifecycle(initialValue = null)
    // Saved, so the question outlives rotation and process death: the new
    // reach is already stored, and only Cancel takes it back.
    var warning by rememberSaveable(stateSaver = ReachWarning.StateSaver) { mutableStateOf<ReachWarning?>(null) }
    val limits = CoreLimits.record
    val scope = rememberCoroutineScope()

    // The question is decided inside the write, from the reach it replaced.
    fun choose(kind: ReachKind, hops: Int) {
        scope.launch {
            var asked: ReachWarning? = null
            try {
                runtime.setPolicy {
                    asked = ReachWarning.after(kind, kind.reach(this), hops, kind.stored(this))
                    kind.setStored(this, hops)
                }.await()
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                AppLog.w(TAG, "reach not stored: ${error.javaClass.simpleName}")
                return@launch
            }
            asked?.let { warning = it }
        }
    }

    DetailPane {
        UmshScaffold(
            topBar = { UmshTopAppBar(stringResource(R.string.routing_title), onBack = onBack) },
            modifier = Modifier.testTag(Tags.ROUTING_PAGE),
        ) { padding ->
            Box(Modifier.padding(padding).fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
                Column(Modifier.widthIn(max = 600.dp).fillMaxWidth().verticalScroll(rememberScrollState())) {
                    SectionHeader(stringResource(R.string.routing_reach))
                    // Nothing until the stored policy is read: a default shown first would flicker.
                    policy?.let { stored ->
                        ReachRow(ReachKind.Messages, stored.floodHops.toInt(), Tags.ROUTING_MESSAGES) { hops ->
                            choose(ReachKind.Messages, hops)
                        }
                        ReachRow(ReachKind.Beacons, stored.beaconFloodHops.toInt(), Tags.ROUTING_BEACONS) { hops ->
                            choose(ReachKind.Beacons, hops)
                        }
                    }
                }
            }
        }
    }

    warning?.let { asked ->
        val threshold = asked.kind.recommended(limits)
        val count = reachNumber(threshold)
        ConfirmDialog(
            title = pluralStringResource(R.plurals.reach_warning_title, threshold, count),
            body = when (asked.kind) {
                ReachKind.Messages -> stringResource(R.string.reach_warning_messages, count)
                ReachKind.Beacons -> pluralStringResource(R.plurals.reach_warning_beacons, threshold, count)
            },
            confirm = stringResource(R.string.reach_warning_continue),
            destructive = false,
            onConfirm = { warning = null },
            onDismiss = {
                runtime.setPolicy { asked.kind.setStored(this, asked.previous) }
                warning = null
            },
        )
    }
}

/**
 * One reach, its value trailing as a menu (board 3): Messages and requests
 * from 1, Beacons from 0 ("Direct neighbors only"), each to the core's
 * maximum.
 */
@Composable
private fun ReachRow(kind: ReachKind, hops: Int, tag: String, onChoose: (hops: Int) -> Unit) {
    var open by rememberSaveable { mutableStateOf(false) }
    val value = reachText(hops)
    ReflowingRow(
        headlineContent = { Text(stringResource(kind.title)) },
        trailingContent = {
            Box {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        value,
                        color = MaterialTheme.colorScheme.primary,
                        style = MaterialTheme.typography.labelLarge,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    Icon(
                        painterResource(R.drawable.ic_arrow_drop_down),
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(24.dp),
                    )
                }
                DropdownMenu(expanded = open, onDismissRequest = { open = false }, modifier = Modifier.testTag(Tags.ROUTING_MENU)) {
                    kind.choices(CoreLimits.record).forEach { choice ->
                        DropdownMenuItem(
                            text = { Text(reachText(choice)) },
                            trailingIcon = if (choice == hops) {
                                { Icon(painterResource(R.drawable.ic_check), contentDescription = null) }
                            } else {
                                null
                            },
                            onClick = {
                                open = false
                                if (choice != hops) onChoose(choice)
                            },
                            modifier = Modifier
                                .semantics { selected = choice == hops }
                                .testTag(Tags.routingOption(choice)),
                        )
                    }
                }
            }
        },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier
            .clickable(role = Role.DropdownList) { open = true }
            .testTag(tag),
    )
}

/** "10 hops", or for zero "Direct neighbors only". */
@Composable
private fun reachText(hops: Int): String =
    if (hops == 0) {
        stringResource(R.string.reach_direct)
    } else {
        pluralStringResource(R.plurals.reach_hops, hops, reachNumber(hops))
    }

@Composable
private fun reachNumber(hops: Int): String {
    val locale: Locale = LocalConfiguration.current.locales[0]
    return NumberFormat.getIntegerInstance(locale).format(hops.toLong())
}

/** The two reaches Routing sets. */
enum class ReachKind(@param:StringRes val title: Int) {
    Messages(R.string.routing_messages),
    Beacons(R.string.routing_beacons);

    /** What the menu offers: a message reaches at least one hop; a beacon may stay with direct neighbors. */
    fun choices(limits: MobileLimitsRecord): IntRange =
        (if (this == Messages) 1 else 0)..limits.maxFloodHops.toInt()

    /** Above this, keeping a reach asks first. */
    fun recommended(limits: MobileLimitsRecord): Int = when (this) {
        Messages -> limits.recommendedFloodHops.toInt()
        Beacons -> limits.recommendedBeaconFloodHops.toInt()
    }

    /** The reach the core gets. */
    fun reach(editor: PolicyPreferences.Editor): Int = when (this) {
        Messages -> editor.floodHops
        Beacons -> editor.beaconFloodHops
    }

    /** The reach as stored; null follows the core's recommendation. */
    fun stored(editor: PolicyPreferences.Editor): Int? = when (this) {
        Messages -> editor.storedFloodHops
        Beacons -> editor.storedBeaconFloodHops
    }

    fun setStored(editor: PolicyPreferences.Editor, hops: Int?) {
        when (this) {
            Messages -> editor.storedFloodHops = hops
            Beacons -> editor.storedBeaconFloodHops = hops
        }
    }
}

private const val TAG = "umsh.routing"

/**
 * The question after a reach crossed its recommendation, and the stored
 * reach Cancel puts back: null, none was chosen, so the core's
 * recommendation is followed again, as on iOS.
 */
data class ReachWarning(val kind: ReachKind, val previous: Int?) {
    companion object {
        /**
         * The question to ask after [kind] moved from [before] to [after],
         * where [previous] is what was stored for [before]: only when it
         * crossed the core's recommendation from at or below it, as iOS
         * asks. A move between two reaches above it asks nothing.
         */
        fun after(
            kind: ReachKind,
            before: Int,
            after: Int,
            previous: Int?,
            limits: MobileLimitsRecord = CoreLimits.record,
        ): ReachWarning? {
            val recommended = kind.recommended(limits)
            return if (after > recommended && before <= recommended) ReachWarning(kind, previous) else null
        }

        val StateSaver = Saver<ReachWarning?, List<Any>>(
            save = { it?.let { warning -> listOfNotNull(warning.kind.name, warning.previous) } },
            restore = { saved -> ReachWarning(ReachKind.valueOf(saved[0] as String), saved.getOrNull(1) as Int?) },
        )
    }
}
