package com.voria.umsh.features.settings

import android.icu.text.NumberFormat
import android.text.format.Formatter
import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import androidx.compose.foundation.clickable
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.voria.umsh.R
import com.voria.umsh.app.LocalAppCoreHost
import com.voria.umsh.app.LocalAppRuntime
import com.voria.umsh.app.LocalRegionService
import com.voria.umsh.app.StorageSummary
import com.voria.umsh.app.ScrollToTopOnReselect
import com.voria.umsh.app.Tags
import com.voria.umsh.app.debug.DeveloperSection
import com.voria.umsh.designsystem.AvatarSize
import com.voria.umsh.designsystem.PeerAvatar
import com.voria.umsh.designsystem.PeerAvatarShape
import com.voria.umsh.designsystem.RowTrailing
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.UmshScaffold
import com.voria.umsh.designsystem.UmshTopAppBar
import com.voria.umsh.designsystem.selectionBackground
import com.voria.umsh.features.radio.RadioDetailModel
import com.voria.umsh.services.radio.RadioSnapshot
import com.voria.umsh.services.regions.RegionState
import com.voria.umsh.services.regions.RegionUnavailable
import com.voria.umsh.designsystem.ReflowingRow
import com.voria.umsh.designsystem.reflowLines

/** The Settings rows that open a page beside the list. */
enum class SettingsRow { YourIdentity, Groups, CompanionRadio, Routing, Notifications, Storage, Diagnostics, About }

/**
 * The Settings root (`settings.svg` 1–2, D4, D13): Identity › Your identity
 * and Groups, Radios › Companion radio and Set up a device, Mesh ›
 * Routing and the Region database (information only), This app ›
 * Notifications, Storage, Diagnostics and About UMSH, and in debug builds
 * the Developer section. [selected] is the row whose page is beside the
 * list; null when nothing is beside it.
 */
@Composable
fun SettingsScreen(
    selected: SettingsRow?,
    onOpenIdentity: () -> Unit,
    onOpenRadio: () -> Unit,
    /** Companion radio with none set up: Choose a radio. */
    onChooseRadio: () -> Unit,
    onOpenNotifications: () -> Unit,
    reselects: Int,
    onOpenGroups: () -> Unit = {},
    onOpenRouting: () -> Unit = {},
    onOpenStorage: () -> Unit = {},
    onOpenDiagnostics: () -> Unit = {},
    onOpenAbout: () -> Unit = {},
    /** Set up a device: the setup flow above the shell, never a detail page, so never selected. */
    onSetUpDevice: () -> Unit = {},
) {
    val runtime = LocalAppRuntime.current
    val host = LocalAppCoreHost.current
    val identity by runtime.identity.collectAsStateWithLifecycle()
    val radio by runtime.radio.collectAsStateWithLifecycle()
    val radioKnown by runtime.radioKnown.collectAsStateWithLifecycle()
    val appState by runtime.appState.collectAsStateWithLifecycle()
    val policy by runtime.policy.collectAsStateWithLifecycle(initialValue = null)
    // Read again each time the overview is shown: what is stored changes elsewhere.
    var resumes by remember { mutableIntStateOf(0) }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { resumes++ }
    val storage by produceState<StorageSummary?>(null, host, resumes) { value = host.storageSummary() }
    val list = rememberLazyListState()
    ScrollToTopOnReselect(reselects, list)
    UmshScaffold(
        topBar = { UmshTopAppBar(stringResource(R.string.nav_settings)) },
        modifier = Modifier.testTag(Tags.SETTINGS_ROOT),
    ) { padding ->
        LazyColumn(state = list, contentPadding = padding, modifier = Modifier.testTag(Tags.SETTINGS_LIST)) {
            item { SectionHeader(stringResource(R.string.settings_section_identity)) }
            item {
                val name = identity.advertisedName
                ReflowingRow(
                    headlineContent = { Text(name.ifEmpty { stringResource(R.string.your_identity) }) },
                    supportingContent = if (name.isNotEmpty()) {
                        { Text(stringResource(R.string.your_identity)) }
                    } else {
                        null
                    },
                    leadingContent = {
                        PeerAvatar(identity.hint, PeerAvatarShape.Circle, size = AvatarSize.List, describe = false)
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    // Drawn only, as a selected conversation is: the content
                    // stays where it is when the row is selected.
                    modifier = Modifier
                        .selectionBackground(
                            selected == SettingsRow.YourIdentity,
                            Color.Transparent,
                            MaterialTheme.colorScheme.secondaryContainer,
                            MaterialTheme.shapes.large,
                        )
                        .clickable(onClick = onOpenIdentity)
                        .testTag(Tags.SETTINGS_YOUR_IDENTITY),
                )
            }
            item {
                // Joined on this phone; the radio's own groups are managed apart.
                val joined = appState?.groups?.count { it.joinedPhone }
                ReflowingRow(
                    headlineContent = { Text(stringResource(R.string.groups_title)) },
                    leadingContent = { Icon(painterResource(R.drawable.ic_tag), contentDescription = null) },
                    trailingContent = joined?.let { count ->
                        { Text(pluralStringResource(R.plurals.settings_groups_joined, count, NumberFormat.getIntegerInstance(LocalConfiguration.current.locales[0]).format(count.toLong()))) }
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    modifier = Modifier
                        .selectionBackground(
                            selected == SettingsRow.Groups,
                            Color.Transparent,
                            MaterialTheme.colorScheme.secondaryContainer,
                            MaterialTheme.shapes.large,
                        )
                        .clickable(role = Role.Button, onClick = onOpenGroups)
                        .semantics(mergeDescendants = true) {}
                        .testTag(Tags.SETTINGS_GROUPS),
                )
            }
            item { SectionHeader(stringResource(R.string.settings_section_radios)) }
            item {
                CompanionRadioRow(
                    radio,
                    radioKnown,
                    selected == SettingsRow.CompanionRadio,
                    onOpen = if (radio != null) onOpenRadio else onChooseRadio,
                )
            }
            item {
                PageRow(R.string.settings_set_up_device, R.drawable.ic_device_setup, false, Tags.SETTINGS_SET_UP_DEVICE, onSetUpDevice)
            }
            item { SectionHeader(stringResource(R.string.settings_section_mesh)) }
            item {
                PageRow(R.string.routing_title, R.drawable.ic_route, selected == SettingsRow.Routing, Tags.SETTINGS_ROUTING, onOpenRouting)
            }
            item { RegionDatabaseRow() }
            item { SectionHeader(stringResource(R.string.settings_section_privacy)) }
            item {
                val allows = policy?.refuseStrangers?.not() ?: true
                ReflowingRow(
                    headlineContent = { Text(stringResource(R.string.allow_message_requests)) },
                    trailing = RowTrailing.Control,
                    trailingContent = { Switch(checked = allows, onCheckedChange = null) },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    modifier = Modifier
                        .toggleable(value = allows, role = Role.Switch) { allow ->
                            runtime.setPolicy { allowMessageRequests = allow }
                        }
                        .testTag(Tags.SETTINGS_MESSAGE_REQUESTS),
                )
            }
            item { SectionHeader(stringResource(R.string.settings_section_this_app)) }
            item {
                PageRow(
                    R.string.notifications_title,
                    R.drawable.ic_notifications,
                    selected == SettingsRow.Notifications,
                    Tags.SETTINGS_NOTIFICATIONS,
                    onOpenNotifications,
                )
            }
            item {
                val context = LocalContext.current
                PageRow(
                    R.string.storage_title,
                    R.drawable.ic_storage,
                    selected == SettingsRow.Storage,
                    Tags.SETTINGS_STORAGE,
                    onOpenStorage,
                    // The two rows Storage shows, together.
                    value = storage?.let { Formatter.formatShortFileSize(context, it.contentBytes + it.keyBytes) },
                )
            }
            item {
                PageRow(
                    R.string.diagnostics_title,
                    R.drawable.ic_bug,
                    selected == SettingsRow.Diagnostics,
                    Tags.SETTINGS_DIAGNOSTICS,
                    onOpenDiagnostics,
                )
            }
            item { PageRow(R.string.about_title, R.drawable.ic_info, selected == SettingsRow.About, Tags.SETTINGS_ABOUT, onOpenAbout) }
            item { DeveloperSection(host, runtime) }
        }
    }
}

/** A row that opens a page, selected while its page is beside the list; [value] trails it. */
@Composable
private fun PageRow(
    @StringRes title: Int,
    @DrawableRes icon: Int,
    selected: Boolean,
    tag: String,
    onClick: () -> Unit,
    value: String? = null,
) {
    ReflowingRow(
        headlineContent = { Text(stringResource(title)) },
        leadingContent = { Icon(painterResource(icon), contentDescription = null) },
        trailingContent = value?.let { { Text(it) } },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier
            .selectionBackground(
                selected,
                Color.Transparent,
                MaterialTheme.colorScheme.secondaryContainer,
                MaterialTheme.shapes.large,
            )
            .clickable(role = Role.Button, onClick = onClick)
            .semantics(mergeDescendants = true) {}
            .testTag(tag),
    )
}

/**
 * Mesh › Region database (`settings.svg` 1), information only, as on iOS:
 * the release and how many regions it holds, or why it cannot be opened;
 * nothing while it opens. Showing the row is what first opens it.
 */
@Composable
private fun RegionDatabaseRow() {
    val regions = LocalRegionService.current
    LaunchedEffect(regions) { regions.load() }
    val state by regions.state.collectAsStateWithLifecycle()
    val locale = LocalConfiguration.current.locales[0]
    val detail = when (val shown = state) {
        RegionState.Loading -> null
        is RegionState.Ready -> pluralStringResource(
            R.plurals.region_database_detail,
            shown.regionCount,
            shown.datasetVersion,
            NumberFormat.getIntegerInstance(locale).format(shown.regionCount.toLong()),
        )
        is RegionState.Unavailable -> stringResource(
            when (shown.reason) {
                RegionUnavailable.NoDatabase -> R.string.region_database_none
                RegionUnavailable.CannotOpen -> R.string.region_database_cannot_open
            },
        )
    }
    ReflowingRow(
        headlineContent = { Text(stringResource(R.string.region_database_title)) },
        supportingContent = detail?.let { { Text(it) } },
        leadingContent = { Icon(painterResource(R.drawable.ic_globe), contentDescription = null) },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier.semantics(mergeDescendants = true) {}.testTag(Tags.SETTINGS_REGION_DATABASE),
    )
}

/**
 * Radios › Companion radio (`radio-detail.svg` board 6): name, state and
 * live battery. With no radio set up it says so and opens Choose a radio
 * (D20). Until the core has said ([known]), it says nothing and opens
 * nothing: a radio not yet reported is not "none".
 */
@Composable
private fun CompanionRadioRow(radio: RadioSnapshot?, known: Boolean, selected: Boolean, onOpen: () -> Unit) {
    val detail = when {
        radio != null -> companionRadioLine(radio)
        known -> stringResource(R.string.banner_no_radio_title)
        else -> null
    }
    ReflowingRow(
        headlineContent = { Text(stringResource(R.string.radio_detail_title)) },
        supportingContent = detail?.let { { Text(it, maxLines = reflowLines(1), overflow = TextOverflow.Ellipsis) } },
        leadingContent = {
            Icon(
                painterResource(if (radio == null && known) R.drawable.ic_sensors_off else R.drawable.ic_sensors),
                contentDescription = null,
            )
        },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier
            .selectionBackground(
                selected,
                Color.Transparent,
                MaterialTheme.colorScheme.secondaryContainer,
                MaterialTheme.shapes.large,
            )
            // Not yet known: no radio to open, and none known to be missing.
            .let { if (radio != null || known) it.clickable(role = Role.Button, onClick = onOpen) else it.semantics(mergeDescendants = true) {} }
            .testTag(Tags.SETTINGS_COMPANION_RADIO),
    )
}

/** "T1000-E 4F2A · Connected · 78%": the battery only while live. */
@Composable
private fun companionRadioLine(radio: RadioSnapshot): String {
    val model = RadioDetailModel.from(radio)
    val name = model.name ?: stringResource(R.string.radio_detail_title)
    val state = stringResource(model.status.label)
    val live = model.battery as? RadioDetailModel.Battery.Live
        ?: return stringResource(R.string.companion_radio_row_no_battery, name, state)
    val percent = NumberFormat.getPercentInstance(LocalConfiguration.current.locales[0]).format(live.percent / 100.0)
    return stringResource(R.string.companion_radio_row, name, state, percent)
}
