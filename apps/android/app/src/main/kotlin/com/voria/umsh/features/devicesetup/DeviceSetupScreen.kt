package com.voria.umsh.features.devicesetup

import androidx.activity.compose.BackHandler
import androidx.annotation.DrawableRes
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.disabled
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.voria.umsh.R
import com.voria.umsh.app.LocalAppCoreHost
import com.voria.umsh.app.LocalAppRuntime
import com.voria.umsh.app.LocalRegionService
import com.voria.umsh.app.NodePickerUse
import com.voria.umsh.app.Tags
import com.voria.umsh.app.UmshApplication
import com.voria.umsh.app.runtimeViewModel
import com.voria.umsh.core.MobileChoiceList
import com.voria.umsh.core.MobileDeviceSetupRecord
import com.voria.umsh.core.MobileOptionalIntegerField
import com.voria.umsh.core.MobileRegionEntryProblem
import com.voria.umsh.core.MobileSetupDraft
import com.voria.umsh.core.MobileSetupGoal
import com.voria.umsh.core.MobileSetupRadioParameter
import com.voria.umsh.core.MobileSetupReviewRecord
import com.voria.umsh.core.MobileSetupSection
import com.voria.umsh.core.draftAddRepeaterRegion
import com.voria.umsh.core.setupAdoptPreset
import com.voria.umsh.core.setupSetRadioParameter
import com.voria.umsh.core.ulcpRadioPresets
import com.voria.umsh.designsystem.BoardPhoto
import com.voria.umsh.designsystem.ConfirmDialog
import com.voria.umsh.designsystem.DialogAction
import com.voria.umsh.designsystem.FailureDialog
import com.voria.umsh.designsystem.FieldUnit
import com.voria.umsh.designsystem.FullScreenDialogScaffold
import com.voria.umsh.designsystem.LeaveGuard
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.boardName
import com.voria.umsh.designsystem.reasonText
import com.voria.umsh.designsystem.secondaryClick
import com.voria.umsh.features.onboarding.Blocked
import com.voria.umsh.features.onboarding.RadioScanState
import com.voria.umsh.features.onboarding.RadioSearchEffects
import com.voria.umsh.features.peers.regionText
import com.voria.umsh.features.radio.presetLabel
import com.voria.umsh.features.regions.RegionChips
import com.voria.umsh.features.regions.RegionRequest
import com.voria.umsh.features.regions.RegionsOutcome
import com.voria.umsh.features.peers.nodepicker.NodePickerRequest
import com.voria.umsh.designsystem.rememberListEnvironment
import com.voria.umsh.features.remotemanagement.AddNodesRow
import com.voria.umsh.features.remotemanagement.EditorText
import com.voria.umsh.features.remotemanagement.NodeKeyRow
import com.voria.umsh.features.remotemanagement.PeerNodesListing
import com.voria.umsh.features.remotemanagement.ManagementText
import com.voria.umsh.features.remotemanagement.ModeChoice
import com.voria.umsh.features.remotemanagement.TagMenu
import com.voria.umsh.features.remotemanagement.ValueFormats
import com.voria.umsh.features.remotemanagement.fields.ChoiceItem
import com.voria.umsh.features.remotemanagement.fields.ChoiceRow
import com.voria.umsh.features.remotemanagement.fields.IntegerRow
import com.voria.umsh.features.remotemanagement.fields.MenuRow
import com.voria.umsh.features.remotemanagement.fields.NotReadRow
import com.voria.umsh.features.remotemanagement.fields.ProblemLine
import com.voria.umsh.features.remotemanagement.fields.TextRow
import com.voria.umsh.features.remotemanagement.fields.ToggleRow
import com.voria.umsh.features.remotemanagement.fields.choiceItems
import com.voria.umsh.services.mobilecore.ReasonText
import com.voria.umsh.services.radio.RadioKind
import com.voria.umsh.services.radio.StagedAdministeredDevices
import com.voria.umsh.services.regions.RegionState
import java.text.NumberFormat
import com.voria.umsh.designsystem.ReflowingRow
import com.voria.umsh.designsystem.RowTrailing

/**
 * Set up a device (`device-setup.svg` 1–7; iOS `DeviceSetupFlow`): a
 * full-screen flow above the shell with its own stack (§3.8), drawn from
 * [DeviceSetupViewModel.steps]. Manage device over the device it holds,
 * and Regions for this place and the node picker over its form, open
 * above it on the app stack ([onOpenManagement], [onOpenRegions],
 * [onOpenNodePicker]); what they hand back comes as [regions] and
 * [administrators] (addresses), taken once by [takeResult].
 */
@Composable
fun DeviceSetupScreen(
    onClose: () -> Unit,
    onOpenManagement: () -> Unit,
    onOpenRegions: (RegionRequest) -> Unit,
    onOpenNodePicker: (NodePickerRequest) -> Unit,
    regions: RegionsOutcome?,
    administrators: List<String>?,
    takeResult: () -> Unit,
) {
    val app = LocalContext.current.applicationContext as UmshApplication
    val host = LocalAppCoreHost.current
    val regionService = LocalRegionService.current
    val viewModel = runtimeViewModel { runtime ->
        val staged = host.stagingRadio.value
        DeviceSetupViewModel(
            runtime,
            SetupServices(
                staged = staged?.let { StagedAdministeredDevices(it, app.administeredNow) },
                search = if (staged == null) app::deviceSearch else null,
                connector = if (staged == null) app.administrativeConnector() else null,
                associations = if (staged == null) app.associations else null,
                companionAddress = host.radio.value?.takeIf { it.kind == RadioKind.Ble }?.linkId,
                regions = regionService,
                session = app::setupSession,
                beforeAttach = app::beforeAdministrativeAttach,
                background = app.backgroundScope,
            ),
        )
    }
    val step = viewModel.steps.lastOrNull() ?: SetupStep.Goal
    val applying by viewModel.applying.collectAsStateWithLifecycle()
    val openManagement by viewModel.openManagement.collectAsStateWithLifecycle()
    LaunchedEffect(openManagement) {
        if (openManagement) {
            onOpenManagement()
            viewModel.managementOpened()
        }
    }
    LaunchedEffect(regions) {
        regions ?: return@LaunchedEffect
        takeResult()
        viewModel.adoptRegions(regions)
    }
    LaunchedEffect(administrators) {
        administrators ?: return@LaunchedEffect
        takeResult()
        viewModel.addAdministrators(administrators)
    }
    // Every page above the goal chooser goes back within the flow; while
    // Set up writes, Back is held (§2.3). At the goal chooser Back leaves.
    BackHandler(enabled = step != SetupStep.Goal || applying) { viewModel.back() }
    // A rail selection beside the flow closes it, except while Set up writes
    // (`large-screen-pages.svg` 5).
    LeaveGuard(applying) { answer -> answer(false) }

    val pages = rememberSaveableStateHolder()
    // The pages over a device keep their state under that device's visit;
    // once it is let go, what they kept goes with it.
    val visit by viewModel.visit.collectAsStateWithLifecycle()
    var keptVisit by rememberSaveable { mutableStateOf(visit) }
    LaunchedEffect(visit) {
        if (keptVisit != visit) {
            DEVICE_PAGES.forEach { pages.removeState(pageKey(it, keptVisit)) }
            keptVisit = visit
        }
    }
    Box(Modifier.fillMaxSize().testTag(Tags.SETUP_FLOW)) {
        pages.SaveableStateProvider(if (step in DEVICE_PAGES) pageKey(step, visit) else step.toString()) {
            when (step) {
                SetupStep.Goal -> GoalPage(onClose, viewModel::choose)
                SetupStep.Scan -> ScanPage(viewModel)
                SetupStep.Connecting -> ConnectingPage(viewModel)
                SetupStep.Form -> FormPage(viewModel, onOpenRegions, onOpenNodePicker)
                SetupStep.Radio -> RadioPage(viewModel)
                SetupStep.Result -> ResultPage(viewModel, onClose)
            }
        }
    }
    SetupDialogs(viewModel)
}

/** The pages over one device: their saved state is that device's. */
private val DEVICE_PAGES = listOf(SetupStep.Form, SetupStep.Radio, SetupStep.Result)

private fun pageKey(step: SetupStep, visit: String) = "$step/$visit"

/** The title every page under a goal carries: the goal's. */
@Composable
private fun goalTitle(intent: SetupIntent): String = stringResource(
    when (intent) {
        SetupIntent.Tracker -> R.string.setup_goal_tracker
        SetupIntent.Repeater -> R.string.setup_goal_repeater
        SetupIntent.ChangeSettings -> R.string.setup_goal_change
    },
)

// --- Goal (board 1) ---------------------------------------------------------

@Composable
private fun GoalPage(onClose: () -> Unit, onChoose: (SetupIntent) -> Unit) {
    FullScreenDialogScaffold(
        title = stringResource(R.string.setup_title),
        navigationIcon = R.drawable.ic_close,
        navigationDescription = stringResource(R.string.action_close),
        onNavigate = onClose,
        action = null,
        modifier = Modifier.testTag(Tags.SETUP_GOAL),
    ) { padding ->
        Column(
            Modifier.padding(padding).fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            GoalCard(R.drawable.ic_navigation, R.string.setup_goal_tracker, R.string.setup_goal_tracker_detail, Tags.SETUP_GOAL_TRACKER) {
                onChoose(SetupIntent.Tracker)
            }
            GoalCard(R.drawable.ic_setup_repeater, R.string.setup_goal_repeater, R.string.setup_goal_repeater_detail, Tags.SETUP_GOAL_REPEATER) {
                onChoose(SetupIntent.Repeater)
            }
            GoalCard(R.drawable.ic_tune, R.string.setup_goal_change, R.string.setup_goal_change_detail, Tags.SETUP_GOAL_CHANGE) {
                onChoose(SetupIntent.ChangeSettings)
            }
        }
    }
}

@Composable
private fun GoalCard(@DrawableRes icon: Int, title: Int, detail: Int, tag: String, onClick: () -> Unit) {
    OutlinedCard(onClick = onClick, modifier = Modifier.fillMaxWidth().testTag(tag)) {
        Row(Modifier.padding(16.dp), horizontalArrangement = Arrangement.spacedBy(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Surface(shape = CircleShape, color = MaterialTheme.colorScheme.secondaryContainer, modifier = Modifier.size(40.dp)) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(painterResource(icon), contentDescription = null, tint = MaterialTheme.colorScheme.onSecondaryContainer, modifier = Modifier.size(24.dp))
                }
            }
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(stringResource(title), style = MaterialTheme.typography.titleMedium)
                Text(stringResource(detail), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

// --- Choose a device (board 2) ------------------------------------------------

@Composable
private fun ScanPage(viewModel: DeviceSetupViewModel) {
    val intent by viewModel.intent.collectAsStateWithLifecycle()
    LaunchedEffect(viewModel) { viewModel.listShown() }
    FullScreenDialogScaffold(
        title = goalTitle(intent),
        navigationIcon = R.drawable.ic_arrow_back,
        navigationDescription = stringResource(R.string.action_back),
        onNavigate = { viewModel.back() },
        action = null,
        modifier = Modifier.testTag(Tags.SETUP_LIST),
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxSize()) {
            val search = viewModel.search
            if (search == null) {
                DeviceList(viewModel, viewModel.stagedDevices.map { SetupDeviceRow(it.linkId, it.name, null, isCompanion = false, removable = false) }, looking = false) { row ->
                    viewModel.stagedDevices.firstOrNull { it.linkId == row.id }?.let(viewModel::choose)
                }
            } else {
                RadioSearchEffects(search)
                val state by search.state.collectAsStateWithLifecycle()
                val associated by viewModel.associated.collectAsStateWithLifecycle()
                when (val shown = state) {
                    is RadioScanState.Looking -> DeviceList(
                        viewModel,
                        shown.radios.map { DeviceSetupViewModel.row(it, viewModel.companionAddress, associated) },
                        looking = shown.connecting == null,
                        connecting = shown.connecting,
                    ) { row -> shown.radios.firstOrNull { it.id == row.id }?.let(search::connect) }
                    RadioScanState.NearbyDenied -> Blocked(stringResource(R.string.banner_nearby_denied_title), stringResource(R.string.action_allow), search::allow)
                    RadioScanState.BluetoothOff -> Blocked(stringResource(R.string.banner_bluetooth_off_title), stringResource(R.string.action_turn_on), search::turnOn)
                    RadioScanState.BluetoothUnavailable -> Blocked(stringResource(R.string.bluetooth_unavailable), null) {}
                    // Handed off: the flow shows Connecting.
                    RadioScanState.Connected -> Unit
                }
            }
        }
    }
}

@Composable
private fun DeviceList(
    viewModel: DeviceSetupViewModel,
    rows: List<SetupDeviceRow>,
    looking: Boolean,
    connecting: String? = null,
    onChoose: (SetupDeviceRow) -> Unit,
) {
    val problem by viewModel.problem.collectAsStateWithLifecycle()
    var removing by remember { mutableStateOf<SetupDeviceRow?>(null) }
    LazyColumn(Modifier.fillMaxSize()) {
        item {
            Text(
                stringResource(R.string.setup_available_devices),
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier
                    .padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 4.dp)
                    .semantics { heading() },
            )
        }
        items(rows, key = { it.id }) { row ->
            DeviceRow(
                row,
                choosable = viewModel.choosable(row) && connecting == null,
                connecting = row.id == connecting,
                dimmed = connecting != null && row.id != connecting,
                onChoose = { onChoose(row) },
                onRemove = { removing = row },
            )
        }
        problem?.let { shown ->
            item {
                Text(
                    stringResource(
                        when (shown) {
                            is SetupListProblem.Refused -> SetupWords.refusal(shown.refusal)
                            is SetupListProblem.Failure -> SetupWords.failure(shown.failure)
                        },
                    ),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                    textAlign = TextAlign.Center,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 24.dp, vertical = 16.dp)
                        .semantics { liveRegion = LiveRegionMode.Polite }
                        .testTag(Tags.SETUP_PROBLEM),
                )
            }
        }
        if (looking) {
            item {
                Column(
                    Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 16.dp).testTag(Tags.SETUP_LOOKING),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(stringResource(R.string.setup_looking), style = MaterialTheme.typography.bodyLarge)
                    Text(
                        stringResource(R.string.setup_open_window),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                    )
                }
            }
        }
    }
    removing?.let { row ->
        ConfirmDialog(
            title = stringResource(R.string.setup_remove_title, row.name ?: boardName(row.modelId) ?: stringResource(R.string.unknown_model)),
            body = stringResource(R.string.setup_remove_body),
            confirm = stringResource(R.string.setup_remove),
            onConfirm = {
                removing = null
                viewModel.remove(row)
            },
            onDismiss = { removing = null },
        )
    }
}

/**
 * One device: its name over its model, with its board photo. This phone's
 * radio is listed but never chosen ("This phone's radio" in place of the
 * model); a device this phone associated has Remove on long press (D9).
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
internal fun DeviceRow(
    row: SetupDeviceRow,
    choosable: Boolean,
    connecting: Boolean,
    dimmed: Boolean,
    onChoose: () -> Unit,
    onRemove: () -> Unit,
) {
    val model = boardName(row.modelId)
    val subtitle = when {
        row.isCompanion -> stringResource(R.string.setup_this_phones_radio)
        row.name != null -> model
        else -> null
    }
    val unavailable = stringResource(R.string.setup_row_unavailable)
    val removeLabel = stringResource(R.string.setup_remove)
    var menu by rememberSaveable { mutableStateOf(false) }
    Box {
        ReflowingRow(
            headlineContent = { Text(row.name ?: model ?: stringResource(R.string.unknown_model)) },
            supportingContent = subtitle?.let { { Text(it) } },
            leadingContent = { BoardPhoto(row.modelId, Modifier.size(width = 56.dp, height = 48.dp)) },
            trailing = RowTrailing.Beside,
            trailingContent = if (connecting) {
                { CircularProgressIndicator(Modifier.size(24.dp), strokeWidth = 3.dp) }
            } else {
                null
            },
            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
            modifier = Modifier
                .alpha(if (row.isCompanion || dimmed) DIMMED_ALPHA else 1f)
                .secondaryClick(if (row.removable) ({ menu = true }) else null)
                .combinedClickable(
                    enabled = choosable || row.removable,
                    onClick = { if (choosable) onChoose() },
                    onLongClick = if (row.removable) ({ menu = true }) else null,
                    onLongClickLabel = if (row.removable) removeLabel else null,
                )
                .semantics(mergeDescendants = true) {
                    if (row.isCompanion) {
                        stateDescription = unavailable
                        disabled()
                    }
                    if (row.removable) customActions = listOf(CustomAccessibilityAction(removeLabel) { onRemove(); true })
                }
                .testTag(if (row.isCompanion) Tags.SETUP_COMPANION_ROW else Tags.setupRow(row.id)),
        )
        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
            DropdownMenuItem(
                text = { Text(removeLabel, color = MaterialTheme.colorScheme.error) },
                onClick = {
                    menu = false
                    onRemove()
                },
                modifier = Modifier.testTag(Tags.SETUP_REMOVE),
            )
        }
    }
}

// --- Connecting (board 3) -----------------------------------------------------

@Composable
private fun ConnectingPage(viewModel: DeviceSetupViewModel) {
    val name by viewModel.connectingName.collectAsStateWithLifecycle()
    val intent by viewModel.intent.collectAsStateWithLifecycle()
    FullScreenDialogScaffold(
        title = name ?: goalTitle(intent),
        navigationIcon = R.drawable.ic_arrow_back,
        navigationDescription = stringResource(R.string.action_back),
        onNavigate = { viewModel.back() },
        action = null,
    ) { padding ->
        Column(
            Modifier
                .padding(padding)
                .fillMaxSize()
                .padding(24.dp)
                .semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite }
                .testTag(Tags.SETUP_CONNECTING),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp, Alignment.CenterVertically),
        ) {
            CircularProgressIndicator()
            Text(
                name?.let { stringResource(R.string.setup_connecting, it) } ?: stringResource(R.string.setup_connecting_unnamed),
                style = MaterialTheme.typography.titleMedium,
                textAlign = TextAlign.Center,
            )
            Text(
                stringResource(R.string.setup_keep_nearby),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
        }
    }
}

// --- The form (boards 4–5) ----------------------------------------------------

@Composable
private fun FormPage(viewModel: DeviceSetupViewModel, onOpenRegions: (RegionRequest) -> Unit, onOpenNodePicker: (NodePickerRequest) -> Unit) {
    val intent by viewModel.intent.collectAsStateWithLifecycle()
    val record by viewModel.snapshot.collectAsStateWithLifecycle()
    val draft by viewModel.draft.collectAsStateWithLifecycle()
    val review by viewModel.review.collectAsStateWithLifecycle()
    val applying by viewModel.applying.collectAsStateWithLifecycle()
    FullScreenDialogScaffold(
        title = goalTitle(intent),
        navigationIcon = R.drawable.ic_arrow_back,
        navigationDescription = stringResource(R.string.action_back),
        onNavigate = { viewModel.back() },
        action = DialogAction(
            label = stringResource(R.string.setup_apply),
            enabled = review?.canApply == true && !applying,
            tag = Tags.SETUP_APPLY,
            busy = applying,
            busyDescription = stringResource(R.string.setup_applying),
            onClick = viewModel::apply,
        ),
        modifier = Modifier.testTag(Tags.SETUP_FORM),
    ) { padding ->
        val shown = draft
        val snapshot = record
        if (shown == null || snapshot == null) return@FullScreenDialogScaffold
        Box(Modifier.padding(padding).fillMaxSize(), contentAlignment = Alignment.TopCenter) {
            Column(Modifier.widthIn(max = 600.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(bottom = 24.dp)) {
                FormContent(viewModel, snapshot, shown, review, applying, onOpenRegions, onOpenNodePicker)
            }
        }
    }
}

@Composable
private fun ColumnScope.FormContent(
    viewModel: DeviceSetupViewModel,
    record: MobileDeviceSetupRecord,
    draft: MobileSetupDraft,
    review: MobileSetupReviewRecord?,
    applying: Boolean,
    onOpenRegions: (RegionRequest) -> Unit,
    onOpenNodePicker: (NodePickerRequest) -> Unit,
) {
    val problems = remember(review) { review?.problems.orEmpty().associate { it.propertyId to ManagementText.field(it.problem) } }
    val problem = { property: UInt -> problems[property] }
    val sections = record.sections
    val resources = LocalResources.current

    if (MobileSetupSection.NAME in sections) {
        TextRow(
            title = stringResource(R.string.setup_name),
            field = draft.name,
            problem = problem(draft.name.propertyId),
            tag = Tags.SETUP_NAME,
            enabled = !applying,
        ) { text -> viewModel.edit { it.copy(name = it.name.copy(text = text)) } }
    }

    if (MobileSetupSection.RADIO_PROFILE in sections) {
        SectionHeader(stringResource(R.string.setup_section_radio))
        val line = SetupWords.profileLine(record.profile, review?.profileChosen == true)
        val presetName = review?.presetId?.let { id -> presetLabel(id)?.let { stringResource(it) } ?: ulcpRadioPresets().firstOrNull { it.id == id }?.name }
        val owed = line?.problem == true
        ReflowingRow(
            headlineContent = {
                Text(
                    presetName ?: stringResource(if (owed) R.string.setup_radio_choose else R.string.setup_radio_custom),
                    color = if (owed) MaterialTheme.colorScheme.error else Color.Unspecified,
                )
            },
            supportingContent = line?.let {
                {
                    Text(
                        if (it.arg != null) stringResource(it.id, it.arg) else stringResource(it.id),
                        color = if (it.problem) MaterialTheme.colorScheme.error else Color.Unspecified,
                    )
                }
            },
            trailing = RowTrailing.Beside,
            trailingContent = { Icon(painterResource(R.drawable.ic_chevron_right), contentDescription = null) },
            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
            modifier = Modifier
                .combinedClickableRow(enabled = !applying, onClick = viewModel::openRadioEditor)
                .testTag(Tags.SETUP_RADIO_ROW),
        )
    }

    if (MobileSetupSection.FORWARDING in sections) {
        val repeater = draft.repeater
        SectionHeader(stringResource(R.string.setup_section_forwarding))
        ModeChoice(repeater, problem(repeater.mode.propertyId), enabled = !applying) { mode ->
            viewModel.edit { it.copy(repeater = it.repeater.copy(mode = it.repeater.mode.copy(value = mode))) }
        }

        SectionHeader(stringResource(R.string.setup_section_regions))
        if (repeater.regions.known) {
            val regionService = LocalRegionService.current
            LaunchedEffect(regionService) { regionService.load() }
            val databaseState by regionService.state.collectAsStateWithLifecycle()
            val filling by viewModel.filling.collectAsStateWithLifecycle()
            val fill by viewModel.fill.collectAsStateWithLifecycle()
            val invalid = stringResource(R.string.manage_repeater_region_invalid)
            RegionChips(
                regions = repeater.regions.value,
                label = ::regionText,
                placeholder = stringResource(R.string.manage_repeater_region_placeholder),
                onAdd = { text ->
                    try {
                        draftAddRepeaterRegion(repeater, text)
                        viewModel.edit { current ->
                            current.copy(repeater = runCatching { draftAddRepeaterRegion(current.repeater, text) }.getOrDefault(current.repeater))
                        }
                        null
                    } catch (_: MobileRegionEntryProblem.Invalid) {
                        invalid
                    } catch (_: MobileRegionEntryProblem.AlreadyListed) {
                        null
                    }
                },
                onRemove = { region ->
                    viewModel.edit { it.copy(repeater = it.repeater.copy(regions = it.repeater.regions.copy(value = it.repeater.regions.value - region))) }
                },
                enabled = !applying,
                onUpdate = if (databaseState is RegionState.Ready && !applying) ({ viewModel.regionRequest()?.let(onOpenRegions) }) else null,
                updating = filling,
                tag = Tags.SETUP_REGIONS,
            )
            problem(repeater.regions.propertyId)?.let { ProblemLine(reasonText(it)) }
            RegionFillLine(filling, fill, repeater.regions.value, repeater.defaultRegion.text, !applying, viewModel::undoFill)
        } else {
            NotReadRow(stringResource(R.string.setup_section_regions), Tags.SETUP_REGIONS)
        }
        if (repeater.defaultRegion.known) {
            TagMenu(repeater.defaultRegion, review?.taggableRegions.orEmpty(), problem(repeater.defaultRegion.propertyId), enabled = !applying) { text ->
                viewModel.edit { it.copy(repeater = it.repeater.copy(defaultRegion = it.repeater.defaultRegion.copy(text = text))) }
            }
        }
        ThresholdRow(
            title = stringResource(R.string.setup_min_signal),
            field = repeater.minRssi,
            choices = review?.choices?.minRssiDbm,
            unit = R.string.setup_dbm,
            spokenUnit = R.plurals.unit_value_dbm,
            problem = problem(repeater.minRssi.propertyId),
            tag = Tags.SETUP_MIN_SIGNAL,
            enabled = !applying,
        ) { value -> viewModel.edit { it.copy(repeater = it.repeater.copy(minRssi = it.repeater.minRssi.copy(value = value))) } }
        ThresholdRow(
            title = stringResource(R.string.setup_min_quality),
            field = repeater.minSnr,
            choices = review?.choices?.minSnrDb,
            unit = R.string.setup_db,
            spokenUnit = R.plurals.unit_value_db,
            problem = problem(repeater.minSnr.propertyId),
            tag = Tags.SETUP_MIN_QUALITY,
            enabled = !applying,
        ) { value -> viewModel.edit { it.copy(repeater = it.repeater.copy(minSnr = it.repeater.minSnr.copy(value = value))) } }
    }

    if (MobileSetupSection.DISCOVERABILITY in sections) {
        SectionHeader(stringResource(R.string.setup_section_identity))
        ToggleRow(stringResource(R.string.setup_discoverable), draft.discoverable, problem(draft.discoverable.propertyId), Tags.SETUP_DISCOVERABLE, enabled = !applying) { on ->
            viewModel.edit { it.copy(discoverable = it.discoverable.copy(value = on)) }
        }
    }

    if (MobileSetupSection.POSITIONING in sections) {
        SectionHeader(stringResource(R.string.setup_section_position))
        ToggleRow(stringResource(R.string.setup_gnss), draft.gnssEnabled, problem(draft.gnssEnabled.propertyId), Tags.SETUP_GNSS, enabled = !applying) { on ->
            viewModel.edit { it.copy(gnssEnabled = it.gnssEnabled.copy(value = on)) }
        }
        ToggleRow(stringResource(R.string.setup_share_location), draft.sharePosition, problem(draft.sharePosition.propertyId), Tags.SETUP_SHARE_LOCATION, enabled = !applying) { on ->
            viewModel.edit { it.copy(sharePosition = it.sharePosition.copy(value = on)) }
        }
    }

    if (MobileSetupSection.ANNOUNCEMENTS in sections) {
        SectionHeader(stringResource(R.string.setup_section_announcements))
        ChoiceRow(
            title = stringResource(R.string.setup_beacon),
            field = draft.beaconInterval,
            items = choiceItems(review?.choices?.beaconIntervalsS) { EditorText.interval(resources, it) },
            problem = problem(draft.beaconInterval.propertyId),
            tag = Tags.SETUP_BEACON,
            enabled = !applying,
        ) { value -> viewModel.edit { it.copy(beaconInterval = it.beaconInterval.copy(value = value)) } }
        ChoiceRow(
            title = stringResource(R.string.setup_advert),
            field = draft.advertInterval,
            items = choiceItems(review?.choices?.advertIntervalsS) { EditorText.interval(resources, it) },
            problem = problem(draft.advertInterval.propertyId),
            tag = Tags.SETUP_ADVERT,
            enabled = !applying,
        ) { value -> viewModel.edit { it.copy(advertInterval = it.advertInterval.copy(value = value)) } }
        ToggleRow(stringResource(R.string.setup_startup_beacon), draft.startupBeacon, problem(draft.startupBeacon.propertyId), Tags.SETUP_STARTUP_BEACON, enabled = !applying) { on ->
            viewModel.edit { it.copy(startupBeacon = it.startupBeacon.copy(value = on)) }
        }
    }

    if (MobileSetupSection.ADMINISTRATORS in sections && review != null) {
        Administrators(viewModel, review, applying, onOpenNodePicker)
    }

    review?.unshownProblems?.forEach { setting ->
        ProblemLine(stringResource(SetupWords.cannotBeSet(setting)), Tags.SETUP_UNSHOWN_PROBLEM)
    }
}

/** A clickable row, read as a button. */
private fun Modifier.combinedClickableRow(enabled: Boolean, onClick: () -> Unit): Modifier =
    clickable(enabled = enabled, role = Role.Button, onClick = onClick)

/**
 * Under the chips: looking up the regions around this phone, then what
 * the fill did, with Undo, while the list or the tag still differs from
 * what the device held (§3.12); or the empty-result line while a fill that
 * found nothing leaves the list empty (iOS `suggestionNote`).
 */
@Composable
private fun RegionFillLine(filling: Boolean, fill: RegionFill?, regions: List<String>, defaultRegion: String, enabled: Boolean, onUndo: () -> Unit) {
    if (filling) {
        Note(stringResource(R.string.setup_regions_looking), Tags.SETUP_REGIONS_LOOKING)
        return
    }
    fill ?: return
    val displaces = fill.displacedRegions != regions || fill.displacedDefault != defaultRegion
    val foundNone = fill.filled.isEmpty() && regions.isEmpty()
    if (!displaces && !foundNone) return
    Row(
        Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            stringResource(if (foundNone) R.string.setup_regions_none else R.string.setup_regions_filled),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier
                .weight(1f)
                .padding(vertical = 8.dp)
                .semantics { liveRegion = LiveRegionMode.Polite }
                .testTag(if (foundNone) Tags.SETUP_REGIONS_NONE else Tags.SETUP_REGIONS_FILLED),
        )
        if (displaces) {
            TextButton(onClick = onUndo, enabled = enabled, modifier = Modifier.testTag(Tags.SETUP_REGIONS_UNDO)) {
                Text(stringResource(R.string.setup_regions_undo))
            }
        }
    }
}

@Composable
private fun Note(text: String, tag: String) {
    Text(
        text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier
            .padding(horizontal = 16.dp, vertical = 8.dp)
            .semantics { liveRegion = LiveRegionMode.Polite }
            .testTag(tag),
    )
}

/** Minimum signal or quality (board 4): Off, then the core's offered thresholds. */
@Composable
private fun ThresholdRow(
    title: String,
    field: MobileOptionalIntegerField,
    choices: MobileChoiceList?,
    unit: Int,
    spokenUnit: Int,
    problem: ReasonText?,
    tag: String,
    enabled: Boolean,
    onChoose: (Long?) -> Unit,
) {
    if (!field.known) {
        NotReadRow(title, tag)
        return
    }
    val resources = LocalResources.current
    val locale = EditorText.locale()
    val label = { value: Long -> resources.getString(unit, signed(value, locale)) }
    // Read in words: "−110 decibel-milliwatts", never "d B m".
    val spoken = { value: Long ->
        val number = NumberFormat.getIntegerInstance(locale).format(value)
        resources.getQuantityString(spokenUnit, kotlin.math.abs(value).toInt(), number)
    }
    val items = listOf(ChoiceItem(null, stringResource(R.string.setup_threshold_off))) + choiceItems(choices, spoken = spoken, label = label)
    val chosen = items.firstOrNull { it.value == field.value }
    val current = chosen?.label ?: field.value?.let(label).orEmpty()
    MenuRow(
        title,
        current,
        items.map { it.label to (it.value == field.value) },
        problem,
        null,
        tag,
        enabled,
        spoken = items.map { it.spoken },
        currentSpoken = chosen?.spoken ?: field.value?.let(spoken),
    ) { index -> onChoose(items[index].value) }
}

/** A signed number in the reader's digits, with a true minus sign. */
private fun signed(value: Long, locale: java.util.Locale): String {
    val text = NumberFormat.getIntegerInstance(locale).format(kotlin.math.abs(value))
    return if (value < 0) "−$text" else text
}

/**
 * Administrators (board 5): This phone as a switch, then every other node
 * listed, then Add administrators, which opens the node picker, and the
 * board's footer.
 */
@Composable
private fun Administrators(
    viewModel: DeviceSetupViewModel,
    review: MobileSetupReviewRecord,
    applying: Boolean,
    onOpenNodePicker: (NodePickerRequest) -> Unit,
) {
    val runtime = LocalAppRuntime.current
    val state by runtime.appState.collectAsStateWithLifecycle()
    val now by runtime.now.collectAsStateWithLifecycle()
    val peers = state?.peers.orEmpty()
    val environment = rememberListEnvironment()
    val listing = remember(review.administrators, peers, environment) {
        PeerNodesListing.of(review.administrators, peers, environment.names, environment.collation)
    }
    SectionHeader(stringResource(R.string.setup_section_administrators))
    val switchEnabled = review.phoneSwitchEnabled && !applying
    ReflowingRow(
        headlineContent = { Text(stringResource(R.string.setup_this_phone)) },
        trailing = RowTrailing.Control,
        trailingContent = { Switch(checked = review.phoneAdministers, onCheckedChange = null, enabled = switchEnabled) },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier
            .toggleable(value = review.phoneAdministers, enabled = switchEnabled, role = Role.Switch, onValueChange = viewModel::setPhoneAdministers)
            .testTag(Tags.SETUP_THIS_PHONE),
    )
    listing.rows.forEachIndexed { index, row ->
        key(row.id) {
            NodeKeyRow(
                row = row,
                names = environment.names,
                now = now,
                tag = Tags.setupAdmin(index),
                onOpen = null,
                onRemove = { viewModel.removeAdministrator(row.key) }.takeIf { row.removable && !applying },
            )
        }
    }
    AddNodesRow(
        stringResource(NodePickerUse.DeviceAdministrators.title),
        enabled = !review.administratorsFull && !applying,
        tag = Tags.SETUP_ADMIN_ADD,
    ) { onOpenNodePicker(viewModel.administratorPickerRequest(listing.addresses)) }
    Text(
        stringResource(R.string.setup_administrators_footer),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
    )
}

// --- The radio editor ---------------------------------------------------------

/**
 * The radio profile over the setup draft: Manage device's Radio fields,
 * each written through the core's setup rules (`setup_adopt_preset`,
 * `setup_set_radio_parameter`). Nothing is sent until Set up.
 */
@Composable
private fun RadioPage(viewModel: DeviceSetupViewModel) {
    val record by viewModel.snapshot.collectAsStateWithLifecycle()
    val draft by viewModel.draft.collectAsStateWithLifecycle()
    val review by viewModel.review.collectAsStateWithLifecycle()
    val resources = LocalResources.current
    val locale = EditorText.locale()
    FullScreenDialogScaffold(
        title = stringResource(R.string.setup_radio_title),
        navigationIcon = R.drawable.ic_arrow_back,
        navigationDescription = stringResource(R.string.action_back),
        onNavigate = { viewModel.back() },
        action = null,
        modifier = Modifier.testTag(Tags.SETUP_RADIO_EDITOR),
    ) { padding ->
        val shown = draft ?: return@FullScreenDialogScaffold
        val snapshot = record ?: return@FullScreenDialogScaffold
        val radio = shown.radio
        val problems = review?.problems.orEmpty().associate { it.propertyId to ManagementText.field(it.problem) }
        val choices = review?.choices
        val set = { parameter: MobileSetupRadioParameter, value: Long? ->
            value?.let { chosen -> viewModel.edit { setupSetRadioParameter(it, parameter, chosen) } }
        }
        Column(Modifier.padding(padding).fillMaxSize().verticalScroll(rememberScrollState()).padding(bottom = 24.dp)) {
            if (snapshot.showsPresets) {
                SectionHeader(stringResource(R.string.manage_radio_section_preset))
                val presets = remember { ulcpRadioPresets() }
                val names = presets.map { preset -> presetLabel(preset.id)?.let { stringResource(it) } ?: preset.name }
                val current = presets.indexOfFirst { it.id == review?.presetId }
                MenuRow(
                    title = stringResource(R.string.manage_radio_profile),
                    current = names.getOrNull(current) ?: stringResource(R.string.manage_radio_profile_custom),
                    choices = names.mapIndexed { index, name -> name to (index == current) },
                    problem = null,
                    subtitle = null,
                    tag = Tags.MANAGE_PRESET,
                ) { index -> viewModel.edit { setupAdoptPreset(it, presets[index].id) } }
            }
            SectionHeader(stringResource(R.string.manage_radio_section_radio))
            IntegerRow(
                title = stringResource(R.string.manage_radio_frequency),
                unit = FieldUnit.Kilohertz,
                field = radio.frequencyKhz,
                problem = problems[radio.frequencyKhz.propertyId],
            ) { value -> set(MobileSetupRadioParameter.FREQUENCY, value) }
            if (snapshot.showsModem) {
                SectionHeader(stringResource(R.string.manage_radio_section_modem))
                ChoiceRow(
                    title = stringResource(R.string.manage_radio_bandwidth),
                    field = radio.bandwidth,
                    items = choiceItems(choices?.bandwidthsHz) { ValueFormats.bandwidth(it, locale) },
                    problem = problems[radio.bandwidth.propertyId],
                ) { value -> set(MobileSetupRadioParameter.BANDWIDTH, value) }
                ChoiceRow(
                    title = stringResource(R.string.manage_radio_spreading_factor),
                    field = radio.spreadingFactor,
                    items = choiceItems(choices?.spreadingFactors) { resources.getString(R.string.manage_radio_sf, it.toInt()) },
                    problem = problems[radio.spreadingFactor.propertyId],
                ) { value -> set(MobileSetupRadioParameter.SPREADING_FACTOR, value) }
                ChoiceRow(
                    title = stringResource(R.string.manage_radio_coding_rate),
                    field = radio.codingRate,
                    items = choiceItems(choices?.codingRates) { resources.getString(R.string.manage_radio_cr, it.toInt()) },
                    problem = problems[radio.codingRate.propertyId],
                ) { value -> set(MobileSetupRadioParameter.CODING_RATE, value) }
            }
            SectionHeader(stringResource(R.string.manage_radio_section_transmit))
            IntegerRow(
                title = stringResource(R.string.manage_radio_power),
                unit = FieldUnit.Dbm,
                field = radio.transmitPowerDbm,
                problem = problems[radio.transmitPowerDbm.propertyId],
                signed = true,
            ) { value -> set(MobileSetupRadioParameter.TRANSMIT_POWER, value) }
            if (snapshot.showsDutyLimit) {
                val disabled = stringResource(R.string.manage_radio_limit_disabled)
                ChoiceRow(
                    title = stringResource(R.string.manage_radio_limit),
                    field = radio.dutyLimit,
                    items = choiceItems(choices?.dutyLimits) { limit ->
                        if (limit == ValueFormats.DUTY_FULL_SCALE.toLong()) disabled else ValueFormats.dutyCycle(limit.toInt(), locale)
                    },
                    problem = problems[radio.dutyLimit.propertyId],
                ) { value -> set(MobileSetupRadioParameter.DUTY_LIMIT, value) }
            }
        }
    }
}

// --- Result (board 6) ---------------------------------------------------------

@Composable
private fun ResultPage(viewModel: DeviceSetupViewModel, onClose: () -> Unit) {
    val intent by viewModel.intent.collectAsStateWithLifecycle()
    val result by viewModel.result.collectAsStateWithLifecycle()
    val draft by viewModel.draft.collectAsStateWithLifecycle()
    val record by viewModel.snapshot.collectAsStateWithLifecycle()
    val saving by viewModel.saving.collectAsStateWithLifecycle()
    val runtime = LocalAppRuntime.current
    val state by runtime.appState.collectAsStateWithLifecycle()
    val address = viewModel.deviceAddress
    val saved = address != null && state?.peers?.any { it.address == address && it.isSaved } == true
    val name = draft?.name?.text?.takeIf { it.isNotBlank() } ?: viewModel.deviceName
    FullScreenDialogScaffold(
        title = goalTitle(intent),
        navigationIcon = R.drawable.ic_arrow_back,
        navigationDescription = stringResource(R.string.action_back),
        onNavigate = { viewModel.back() },
        action = DialogAction(label = stringResource(R.string.setup_done), enabled = true, tag = Tags.SETUP_DONE, onClick = onClose),
        modifier = Modifier.testTag(Tags.SETUP_RESULT),
    ) { padding ->
        Column(
            Modifier.padding(padding).fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Icon(
                painterResource(R.drawable.ic_check),
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(48.dp),
            )
            Text(
                stringResource(if (record?.goal == MobileSetupGoal.TRACKER) R.string.setup_done_tracker else R.string.setup_done_repeater),
                style = MaterialTheme.typography.headlineSmall,
                textAlign = TextAlign.Center,
                modifier = Modifier.semantics { heading() }.testTag(Tags.SETUP_RESULT_TITLE),
            )
            name?.let { Text(it, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            if (result?.clockFailed == true) {
                Text(
                    stringResource(R.string.setup_done_clock_failed),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.testTag(Tags.SETUP_CLOCK_FAILED),
                )
            }
            if (address != null) {
                Button(
                    onClick = { viewModel.saveToPeers(name, record?.advertisedRole?.toInt()) },
                    enabled = !saved && !saving,
                    modifier = Modifier.fillMaxWidth().testTag(if (saved) Tags.SETUP_SAVED else Tags.SETUP_SAVE_TO_PEERS),
                ) { Text(stringResource(if (saved) R.string.setup_saved_to_peers else R.string.setup_save_to_peers)) }
            }
            OutlinedButton(onClick = viewModel::reviewAllSettings, modifier = Modifier.fillMaxWidth().testTag(Tags.SETUP_REVIEW_ALL)) {
                Text(stringResource(R.string.setup_review_all))
            }
            TextButton(onClick = viewModel::setUpAnother, modifier = Modifier.fillMaxWidth().testTag(Tags.SETUP_ANOTHER)) {
                Text(stringResource(R.string.setup_another))
            }
        }
    }
}

// --- Dialogs ------------------------------------------------------------------

@Composable
private fun SetupDialogs(viewModel: DeviceSetupViewModel) {
    val dialog by viewModel.dialog.collectAsStateWithLifecycle()
    val saveFailure by viewModel.saveFailure.collectAsStateWithLifecycle()
    when (val shown = dialog) {
        null -> Unit
        is SetupDialog.SessionFailed -> FailureDialog(
            title = stringResource(R.string.setup_connection_lost),
            body = stringResource(SetupWords.failure(shown.failure)),
            reason = null,
            details = shown.details,
            onDismiss = viewModel::dismissDialog,
        )
        SetupDialog.NotReported -> FailureDialog(
            title = stringResource(R.string.setup_configuration_unavailable),
            body = stringResource(R.string.setup_refusal_not_reported),
            reason = null,
            details = "setup: settings not reported",
            onDismiss = viewModel::dismissDialog,
        )
        is SetupDialog.Check -> FailureDialog(
            title = stringResource(R.string.setup_check_title),
            body = SetupWords.status(shown.outcome)?.let { stringResource(it) }.orEmpty(),
            reason = if (shown.outcome is SetupOutcome.ReportedDifferently) stringResource(R.string.setup_check_body) else null,
            details = shown.details,
            onDismiss = viewModel::dismissDialog,
        )
    }
    saveFailure?.let { error ->
        FailureDialog(stringResource(R.string.setup_save_failed_title), stringResource(R.string.setup_save_failed_body), error, onDismiss = viewModel::dismissSaveFailure)
    }
}

private const val DIMMED_ALPHA = 0.38f
