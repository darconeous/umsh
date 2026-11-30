package com.voria.umsh.features.settings

import android.app.Application
import android.content.ClipData
import android.content.Intent
import android.icu.text.NumberFormat
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.voria.umsh.R
import com.voria.umsh.app.LocalAppRuntime
import com.voria.umsh.app.Tags
import com.voria.umsh.app.UmshApplication
import com.voria.umsh.core.mobileApiVersion
import com.voria.umsh.designsystem.DetailPane
import com.voria.umsh.designsystem.FailureDialog
import com.voria.umsh.designsystem.LocalTimeFormatting
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.UmshScaffold
import com.voria.umsh.designsystem.UmshTopAppBar
import com.voria.umsh.designsystem.failureReasonText
import com.voria.umsh.services.diagnostics.LogEntry
import com.voria.umsh.services.mobilecore.FailureText
import com.voria.umsh.services.radio.RadioProvisioning
import java.time.Instant

/**
 * Diagnostics (`settings.svg` 7 as redrawn, P4-D14, §3.10): Versions (UMSH,
 * Android, Device, Core API, and the radio's firmware, model and capability
 * count once it has been read), then the Log, newest first, with All and
 * Errors; pull to refresh. Share diagnostics in the top bar writes one
 * text file and hands it to the Sharesheet. [onBack] is null beside the
 * Settings list.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DiagnosticsScreen(onBack: (() -> Unit)?) {
    val context = LocalContext.current
    val runtime = LocalAppRuntime.current
    val viewModel = viewModel { DiagnosticsViewModel(context.applicationContext as Application, runtime.radio) }
    val read by viewModel.read.collectAsStateWithLifecycle()
    val refreshing by viewModel.refreshing.collectAsStateWithLifecycle()
    val sharing by viewModel.sharing.collectAsStateWithLifecycle()
    val shareFailure by viewModel.shareFailure.collectAsStateWithLifecycle()
    val radio by runtime.radio.collectAsStateWithLifecycle()
    var errorsOnly by rememberSaveable { mutableStateOf(false) }
    val shareLabel = stringResource(R.string.diagnostics_share)
    // A pull has no semantics action: the log's header, notes and rows carry its refresh for TalkBack.
    val refreshLabel = stringResource(R.string.diagnostics_refresh)
    val refresh = remember(viewModel, refreshLabel) {
        listOf(CustomAccessibilityAction(refreshLabel) { viewModel.reload(pulled = true); true })
    }

    LaunchedEffect(viewModel) {
        viewModel.exports.collect { uri ->
            val send = Intent(Intent.ACTION_SEND)
                .setType("text/plain")
                .putExtra(Intent.EXTRA_STREAM, uri)
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            // The chooser carries the grant on to the app chosen.
            send.clipData = ClipData.newRawUri(null, uri)
            (context.applicationContext as UmshApplication).externalApps.share(context, Intent.createChooser(send, null))
        }
    }

    DetailPane {
        UmshScaffold(
            topBar = {
                UmshTopAppBar(
                    stringResource(R.string.diagnostics_title),
                    onBack = onBack,
                    actions = {
                        IconButton(
                            onClick = viewModel::share,
                            enabled = read is DiagnosticsViewModel.Read.Lines && !sharing,
                            modifier = Modifier.testTag(Tags.DIAGNOSTICS_SHARE),
                        ) {
                            Icon(painterResource(R.drawable.ic_share), contentDescription = shareLabel)
                        }
                    },
                )
            },
            modifier = Modifier.testTag(Tags.DIAGNOSTICS_PAGE),
        ) { padding ->
            PullToRefreshBox(
                isRefreshing = refreshing,
                onRefresh = { viewModel.reload(pulled = true) },
                modifier = Modifier.padding(padding).fillMaxSize(),
                contentAlignment = Alignment.TopCenter,
            ) {
                LazyColumn(Modifier.widthIn(max = 600.dp).fillMaxSize().testTag(Tags.DIAGNOSTICS_LIST)) {
                    item(key = "versions") { Versions(radio?.provisioning) }
                    item(key = "log") { SectionHeader(stringResource(R.string.diagnostics_log), Modifier.semantics { customActions = refresh }) }
                    item(key = "filter") {
                        SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)) {
                            listOf(false, true).forEachIndexed { index, errors ->
                                SegmentedButton(
                                    selected = errorsOnly == errors,
                                    onClick = { errorsOnly = errors },
                                    shape = SegmentedButtonDefaults.itemShape(index, 2),
                                    modifier = Modifier.testTag(if (errors) Tags.DIAGNOSTICS_FILTER_ERRORS else Tags.DIAGNOSTICS_FILTER_ALL),
                                ) {
                                    Text(stringResource(if (errors) R.string.diagnostics_filter_errors else R.string.diagnostics_filter_all), maxLines = 1)
                                }
                            }
                        }
                    }
                    when (val shown = read) {
                        DiagnosticsViewModel.Read.Reading -> item(key = "reading") {
                            Box(Modifier.fillMaxWidth().padding(24.dp).testTag(Tags.DIAGNOSTICS_READING), contentAlignment = Alignment.Center) {
                                CircularProgressIndicator()
                            }
                        }
                        DiagnosticsViewModel.Read.Unreadable -> item(key = "unreadable") {
                            Note(stringResource(R.string.diagnostics_unreadable), Tags.DIAGNOSTICS_UNREADABLE, refresh)
                        }
                        is DiagnosticsViewModel.Read.Lines -> {
                            val lines = shown.entries.asReversed().filter { !errorsOnly || it.level.isError }
                            if (lines.isEmpty()) {
                                item(key = "empty") { Note(stringResource(R.string.diagnostics_empty), Tags.DIAGNOSTICS_EMPTY, refresh) }
                            } else {
                                items(lines, key = { it.id }) { EntryRow(it, refresh) }
                            }
                        }
                    }
                }
            }
        }
    }

    // D-8: the shared failure dialog; the reason Android gave is the body.
    shareFailure?.let { error ->
        FailureDialog(
            title = stringResource(R.string.diagnostics_share_failed_title),
            body = failureReasonText(FailureText.reason(error)),
            reason = null,
            details = FailureText.details(error),
            onDismiss = viewModel::dismissShareFailure,
        )
    }
}

/** Versions: ours, the phone's, the core's, and the radio's once it has been read. */
@Composable
private fun Versions(provisioning: RadioProvisioning?) {
    val locale = LocalConfiguration.current.locales[0]
    Column {
        SectionHeader(stringResource(R.string.diagnostics_versions))
        VersionRow(stringResource(R.string.diagnostics_app), DiagnosticsViewModel.appVersion, Tags.DIAGNOSTICS_APP)
        VersionRow(stringResource(R.string.diagnostics_android), DiagnosticsViewModel.androidRelease, Tags.DIAGNOSTICS_ANDROID)
        VersionRow(stringResource(R.string.diagnostics_device), DiagnosticsViewModel.deviceName, Tags.DIAGNOSTICS_DEVICE)
        VersionRow(stringResource(R.string.diagnostics_core_api), mobileApiVersion().toString(), Tags.DIAGNOSTICS_CORE_API)
        provisioning?.let { radio ->
            radio.deviceVersion?.let {
                VersionRow(stringResource(R.string.diagnostics_radio_firmware), it, Tags.DIAGNOSTICS_RADIO_FIRMWARE)
            }
            radio.deviceModel?.let {
                VersionRow(stringResource(R.string.diagnostics_radio_model), it, Tags.DIAGNOSTICS_RADIO_MODEL)
            }
            VersionRow(
                stringResource(R.string.diagnostics_capabilities),
                NumberFormat.getIntegerInstance(locale).format(radio.capabilities.size.toLong()),
                Tags.DIAGNOSTICS_CAPABILITIES,
            )
        }
    }
}

@Composable
private fun VersionRow(label: String, value: String, tag: String) {
    ListItem(
        headlineContent = { Text(label) },
        trailingContent = { Text(value, maxLines = 1, overflow = TextOverflow.Ellipsis) },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier.semantics(mergeDescendants = true) {}.testTag(tag),
    )
}

@Composable
private fun Note(text: String, tag: String, actions: List<CustomAccessibilityAction>) {
    Text(
        text,
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 12.dp)
            .semantics { customActions = actions }
            .testTag(tag),
    )
}

/**
 * One line: an error mark on error lines, the time to the second and the
 * tag, then the message (selectable). Read as one node: "Error" on an
 * error line (iOS's label for the mark), the time, the tag and the message;
 * [actions] are the log's refresh.
 */
@Composable
private fun EntryRow(entry: LogEntry, actions: List<CustomAccessibilityAction>) {
    val time = LocalTimeFormatting.current.timeOfDaySeconds(Instant.ofEpochMilli(entry.timeMs))
    val error = entry.level.isError
    val mono = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace)
    Column(
        Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 6.dp)
            .semantics(mergeDescendants = true) { customActions = actions }
            .testTag(Tags.DIAGNOSTICS_ENTRY),
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
            if (error) {
                Icon(
                    painterResource(R.drawable.ic_warning),
                    contentDescription = stringResource(R.string.diagnostics_error),
                    tint = MaterialTheme.colorScheme.error,
                    modifier = Modifier.size(14.dp),
                )
            }
            Text(time, style = mono, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(
                entry.tag,
                style = mono,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.MiddleEllipsis,
            )
        }
        SelectionContainer {
            Text(
                entry.message,
                style = mono,
                color = if (error) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
            )
        }
    }
}
