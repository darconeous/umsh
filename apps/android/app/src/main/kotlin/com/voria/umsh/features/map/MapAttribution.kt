package com.voria.umsh.features.map

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.LinkAnnotation
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextLinkStyles
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.withLink
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.app.UmshApplication
import com.voria.umsh.designsystem.UnscaledText

/**
 * The map data's attribution (P4-D27): a line above the sheet at every
 * detent, each name a link that opens its page in a Custom Tab through
 * [com.voria.umsh.services.external.ExternalApps]. MapLibre's own "i"
 * button is off: it would sit under the sheet.
 */
@Composable
fun MapAttribution(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val apps = (context.applicationContext as UmshApplication).externalApps
    val parts = listOf(
        stringResource(R.string.map_attribution_openfreemap) to OPENFREEMAP_URL,
        stringResource(R.string.map_attribution_openmaptiles) to OPENMAPTILES_URL,
        stringResource(R.string.map_attribution_openstreetmap) to OPENSTREETMAP_URL,
    )
    val colors = MaterialTheme.colorScheme
    val text = remember(parts, colors) {
        buildAnnotatedString {
            parts.forEachIndexed { index, (name, url) ->
                if (index > 0) append(" ")
                withLink(
                    LinkAnnotation.Clickable(url, TextLinkStyles(SpanStyle(color = colors.onSurface))) {
                        apps.openWebPage(context, url)
                    },
                ) { append(name) }
            }
        }
    }
    // Part of the map, at its size whatever the font scale (`large-text.svg` AQ-5).
    UnscaledText {
        Text(
            text,
            style = MaterialTheme.typography.labelSmall,
            color = colors.onSurface,
            // One line on most phones; a narrow one wraps rather than lose a credit.
            modifier = modifier
                .background(colors.surface.copy(alpha = 0.75f), RoundedCornerShape(4.dp))
                .padding(horizontal = 4.dp, vertical = 1.dp)
                .testTag(Tags.MAP_ATTRIBUTION),
        )
    }
}

const val OPENFREEMAP_URL = "https://openfreemap.org"
const val OPENMAPTILES_URL = "https://www.openmaptiles.org"
const val OPENSTREETMAP_URL = "https://www.openstreetmap.org/copyright"
