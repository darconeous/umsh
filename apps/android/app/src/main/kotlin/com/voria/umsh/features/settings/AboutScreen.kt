package com.voria.umsh.features.settings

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
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.voria.umsh.BuildConfig
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.app.UmshApplication
import com.voria.umsh.designsystem.DetailPane
import com.voria.umsh.designsystem.UmshScaffold
import com.voria.umsh.designsystem.isolated
import com.voria.umsh.designsystem.UmshTopAppBar
import com.voria.umsh.designsystem.ReflowingRow
import com.voria.umsh.designsystem.RowTrailing

/**
 * About UMSH (`settings.svg` 8): the version, the website (in a Custom Tab)
 * and Open-source licenses. [onBack] is null beside the Settings list.
 */
@Composable
fun AboutScreen(onBack: (() -> Unit)?, onOpenLicenses: () -> Unit) {
    val context = LocalContext.current
    val transparent = ListItemDefaults.colors(containerColor = Color.Transparent)
    DetailPane {
        UmshScaffold(
            topBar = { UmshTopAppBar(stringResource(R.string.about_title), onBack = onBack) },
            modifier = Modifier.testTag(Tags.ABOUT_PAGE),
        ) { padding ->
            Box(Modifier.padding(padding).fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
                Column(Modifier.widthIn(max = 600.dp).fillMaxWidth().verticalScroll(rememberScrollState())) {
                    ReflowingRow(
                        headlineContent = { Text(stringResource(R.string.about_version)) },
                        trailingContent = {
                            // A version reads left to right in every layout: "0.1 (1)", never "(1) 0.1".
                            Text(isolated(stringResource(R.string.about_version_value, BuildConfig.VERSION_NAME, BuildConfig.VERSION_CODE.toString())))
                        },
                        colors = transparent,
                        modifier = Modifier.semantics(mergeDescendants = true) {}.testTag(Tags.ABOUT_VERSION),
                    )
                    ReflowingRow(
                        headlineContent = { Text(stringResource(R.string.about_website)) },
                        leadingContent = { Icon(painterResource(R.drawable.ic_globe), contentDescription = null) },
                        trailing = RowTrailing.Beside,
                        trailingContent = { Icon(painterResource(R.drawable.ic_open_in_new), contentDescription = null) },
                        colors = transparent,
                        modifier = Modifier
                            .clickable(role = Role.Button) {
                                (context.applicationContext as UmshApplication).externalApps.openWebPage(context, WEBSITE)
                            }
                            .testTag(Tags.ABOUT_WEBSITE),
                    )
                    ReflowingRow(
                        headlineContent = { Text(stringResource(R.string.about_licenses)) },
                        leadingContent = { Icon(painterResource(R.drawable.ic_info), contentDescription = null) },
                        trailing = RowTrailing.Beside,
                        trailingContent = { Icon(painterResource(R.drawable.ic_chevron_right), contentDescription = null) },
                        colors = transparent,
                        modifier = Modifier.clickable(role = Role.Button, onClick = onOpenLicenses).testTag(Tags.ABOUT_LICENSES),
                    )
                }
            }
        }
    }
}

/** The project's website. */
const val WEBSITE = "https://umsh.dev"
