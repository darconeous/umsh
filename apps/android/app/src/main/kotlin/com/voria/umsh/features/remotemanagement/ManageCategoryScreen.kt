package com.voria.umsh.features.remotemanagement

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.voria.umsh.app.Tags
import com.voria.umsh.app.runtimeViewModel
import com.voria.umsh.core.MobileDraftReviewRecord
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.designsystem.ValueRow
import java.time.Instant
import kotlinx.coroutines.delay

/**
 * One category of a managed device (`manage-device.svg` 3–8), pushed on
 * the stack of the Manage device page that opened it. Read on opening
 * (from the cache over the mesh), asked again on Refresh; a category with
 * settings turns Refresh into Apply once edited.
 */
@Composable
fun ManageCategoryScreen(target: ManageTarget, category: UlcpManageCategory, onBack: () -> Unit) {
    val viewModel = runtimeViewModel { ManageCategoryViewModel(it, target, category) }
    val state by viewModel.state.collectAsStateWithLifecycle()
    val view by viewModel.view.collectAsStateWithLifecycle()
    val peer by viewModel.peer.collectAsStateWithLifecycle()
    val radio by viewModel.radio.collectAsStateWithLifecycle()
    val now by viewModel.now.collectAsStateWithLifecycle()
    val draft by viewModel.draft.collectAsStateWithLifecycle()
    val review by viewModel.review.collectAsStateWithLifecycle()
    val leaving by viewModel.leaving.collectAsStateWithLifecycle()
    LaunchedEffect(viewModel) { viewModel.shown() }

    val title = CategoryTable.entry(category)?.let { stringResource(it.title) } ?: ""
    val shown = view
    if (shown == null) {
        ManagementOpening(state, title, onBack, Tags.MANAGE_CATEGORY)
        return
    }
    val editing = if (CategoryTable.draftKind(category) != null) {
        Editing(
            hasEdits = review?.hasEdits == true,
            hasProblems = review?.problems?.isNotEmpty() == true,
            warning = null,
            apply = { leaveAfter -> viewModel.apply(leaveAfter) },
            discard = viewModel::discard,
            leaving = leaving,
            left = viewModel::left,
        )
    } else {
        null
    }
    ManagementScaffold(
        title = title,
        subtitle = deviceName(shown, peer, radio),
        onBack = onBack,
        view = shown,
        onRefresh = if (shown.enteredDfu) null else viewModel::refresh,
        onCancel = viewModel::cancel,
        onDismissProblem = viewModel::dismissProblem,
        tag = Tags.MANAGE_CATEGORY,
        editing = editing,
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
            Column(Modifier.widthIn(max = 600.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(bottom = 24.dp)) {
                val page = CategoryPage(shown, shown.readings[category], now, draft, review)
                when (category) {
                    UlcpManageCategory.POWER -> PowerContent(page)
                    UlcpManageCategory.SENSORS -> SensorsContent(page)
                    UlcpManageCategory.STATISTICS -> StatisticsContent(page, onReset = viewModel::resetCounters)
                    UlcpManageCategory.GNSS -> GnssContent(page, onEdit = viewModel::edit)
                    else -> Unit
                }
            }
        }
    }
}

/** What a category's content draws from. */
class CategoryPage(
    val view: ManagedView,
    val reading: CategoryReading?,
    val now: Instant,
    val draft: MobileManagementDraft?,
    val review: MobileDraftReviewRecord?,
) {
    val busy: Boolean get() = view.busy
}

/** The page's one freshness line, under its first reading section. */
@Composable
internal fun ColumnScope.Freshness(page: CategoryPage) = FreshnessLine(page.reading, page.busy, page.now)

/** A read-only row: its value, or why it has none. */
@Composable
internal fun ReadingRow(label: String, value: String, tag: String? = null) = ValueRow(label, value, tag = tag)

/** A row for a section that has nothing to show yet: "Not read". */
@Composable
internal fun EmptyReading() {
    Text(
        stringResource(com.voria.umsh.R.string.manage_value_not_read),
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp).testTag(Tags.MANAGE_EMPTY_READING),
    )
}

/**
 * The wall clock, a second at a time, while a row that counts (uptime) is
 * on screen: it advances exactly a second per second, so extrapolating
 * from the read is as true as the read was.
 */
@Composable
internal fun tickingMillis(): Long {
    val now by produceState(System.currentTimeMillis()) {
        while (true) {
            delay(TICK_MS)
            value = System.currentTimeMillis()
        }
    }
    return now
}

private const val TICK_MS = 1_000L
