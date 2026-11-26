package com.voria.umsh.features.settings

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.voria.umsh.R
import com.voria.umsh.app.LocalRegionService
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileRegionDataSourceRecord
import com.voria.umsh.designsystem.DetailPane
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.UmshScaffold
import com.voria.umsh.designsystem.UmshTopAppBar
import com.voria.umsh.services.mobilecore.AppLog
import com.voria.umsh.services.regions.RegionState
import com.voria.umsh.services.regions.RegionUnavailable
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Open-source licenses (P4-D22): one scrolling page of the app's notices
 * (the map, its data and fonts, the icons), the region database's sources
 * as the database credits them, and the Rust crates the core links with
 * their license texts. Above
 * About UMSH, in the same pane, with Back.
 */
@Composable
fun LicensesScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val texts by produceState<Texts?>(null) {
        value = withContext(Dispatchers.IO) {
            val assets = context.assets
            Texts(
                LicenseNotices.sections(assets.open(LicenseNotices.NOTICES_ASSET).bufferedReader().use { it.readText() }),
                LicenseNotices.sections(assets.open(LicenseNotices.CRATES_ASSET).bufferedReader().use { it.readText() }),
            )
        }
    }
    val regions = LocalRegionService.current
    LaunchedEffect(regions) { regions.load() }
    val regionState by regions.state.collectAsStateWithLifecycle()
    val sources by produceState<List<MobileRegionDataSourceRecord>?>(null, regions, regionState) {
        if (regionState is RegionState.Ready) {
            value = try {
                regions.sources()
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                AppLog.w(TAG, "region sources not read: ${error.javaClass.simpleName}")
                emptyList()
            }
        }
    }

    DetailPane {
        UmshScaffold(
            topBar = { UmshTopAppBar(stringResource(R.string.about_licenses), onBack = onBack) },
            modifier = Modifier.testTag(Tags.LICENSES_PAGE),
        ) { padding ->
            val shown = texts
            Box(Modifier.padding(padding).fillMaxSize(), contentAlignment = Alignment.TopCenter) {
                if (shown == null) {
                    CircularProgressIndicator(Modifier.align(Alignment.Center))
                    return@Box
                }
                LazyColumn(
                    Modifier.widthIn(max = 600.dp).fillMaxWidth().testTag(Tags.LICENSES_LIST),
                    contentPadding = PaddingValues(bottom = 24.dp),
                ) {
                    shown.notices.forEach { section ->
                        item { Title(section.title) }
                        items(section.paragraphs) { Body(it) }
                    }
                    item { SectionHeader(stringResource(R.string.licenses_region_data)) }
                    when (val state = regionState) {
                        is RegionState.Unavailable -> item {
                            Body(
                                stringResource(
                                    when (state.reason) {
                                        RegionUnavailable.NoDatabase -> R.string.region_database_none
                                        RegionUnavailable.CannotOpen -> R.string.region_database_cannot_open
                                    },
                                ),
                            )
                        }
                        else -> sources?.forEach { source ->
                            item { Title(source.name) }
                            // Whom to credit, the terms, then where it is published.
                            listOfNotNull(source.attribution, source.license, source.url).forEach { line -> item { Body(line) } }
                        }
                    }
                    item { SectionHeader(stringResource(R.string.licenses_rust_crates)) }
                    // Each license expression, the crates under it, then the text they ship.
                    shown.crates.forEach { section ->
                        item { Title(section.title) }
                        items(section.paragraphs) { Body(it) }
                    }
                }
            }
        }
    }
}

private class Texts(val notices: List<LicenseNotices.Section>, val crates: List<LicenseNotices.Section>)

@Composable
private fun Title(text: String) = Text(
    text,
    style = MaterialTheme.typography.titleSmall,
    modifier = Modifier
        .fillMaxWidth()
        .padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 4.dp)
        .semantics { heading() }
        .testTag(Tags.licenseSection(text)),
)

@Composable
private fun Body(text: String) = Text(
    text,
    style = MaterialTheme.typography.bodySmall,
    color = MaterialTheme.colorScheme.onSurfaceVariant,
    modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
)

private const val TAG = "umsh.settings"
