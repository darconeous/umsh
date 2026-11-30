package com.voria.umsh.features.settings

import android.text.format.Formatter
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.voria.umsh.R
import com.voria.umsh.app.EraseMode
import com.voria.umsh.app.LocalAppCoreHost
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.DetailPane
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.UmshScaffold
import com.voria.umsh.designsystem.UmshTopAppBar
import com.voria.umsh.designsystem.ReflowingRow

/**
 * Storage (`settings.svg` 6): Space used › Messages and peers, Identity and
 * keys; Erase › Start over…, asked twice with Manage space's confirmations.
 * Start over also clears the map's tile cache (P4-D13) and keeps the region
 * database (the same on every phone); neither is counted here. While staging
 * is on, Start over is left out (D16). Erase identity stays on Your
 * identity. [onBack] is null beside the Settings list.
 */
@Composable
fun StorageScreen(onBack: (() -> Unit)?) {
    val host = LocalAppCoreHost.current
    val viewModel = viewModel { ManageSpaceViewModel(host, inApp = true) }
    val summary by viewModel.summary.collectAsStateWithLifecycle()
    val erasing by viewModel.erasing.collectAsStateWithLifecycle()
    // 0: none; 1: the first confirmation; 2: the last.
    var asking by rememberSaveable { mutableIntStateOf(0) }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { viewModel.refresh() }
    val context = LocalContext.current
    val transparent = ListItemDefaults.colors(containerColor = Color.Transparent)

    DetailPane {
        UmshScaffold(
            topBar = { UmshTopAppBar(stringResource(R.string.storage_title), onBack = onBack) },
            modifier = Modifier.testTag(Tags.STORAGE_PAGE),
        ) { padding ->
            Box(Modifier.padding(padding).fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
                summary?.let { shown ->
                    Column(Modifier.widthIn(max = 600.dp).fillMaxWidth().verticalScroll(rememberScrollState())) {
                        SectionHeader(stringResource(R.string.space_used))
                        ReflowingRow(
                            headlineContent = { Text(stringResource(R.string.space_messages)) },
                            trailingContent = { Text(Formatter.formatShortFileSize(context, shown.contentBytes)) },
                            colors = transparent,
                            modifier = Modifier.testTag(Tags.STORAGE_MESSAGES),
                        )
                        ReflowingRow(
                            headlineContent = { Text(stringResource(R.string.space_keys)) },
                            trailingContent = { Text(Formatter.formatShortFileSize(context, shown.keyBytes)) },
                            colors = transparent,
                            modifier = Modifier.testTag(Tags.STORAGE_KEYS),
                        )
                        if (!shown.stagingOn) {
                            SectionHeader(stringResource(R.string.storage_erase))
                            val error = MaterialTheme.colorScheme.error
                            ReflowingRow(
                                headlineContent = { Text(stringResource(R.string.storage_start_over), color = error) },
                                supportingContent = { Text(stringResource(R.string.storage_start_over_detail)) },
                                leadingContent = { Icon(painterResource(R.drawable.ic_storage), contentDescription = null, tint = error) },
                                colors = transparent,
                                modifier = Modifier
                                    .clickable(enabled = !erasing, role = Role.Button) { asking = 1 }
                                    .testTag(Tags.STORAGE_START_OVER),
                            )
                        }
                    }
                }
            }
        }
    }

    when (asking) {
        1 -> StartOverDialog(again = false, onConfirm = { asking = 2 }, onDismiss = { asking = 0 })
        2 -> StartOverDialog(
            again = true,
            onConfirm = {
                asking = 0
                viewModel.erase(EraseMode.Everything)
            },
            onDismiss = { asking = 0 },
        )
    }
}
