package com.voria.umsh.features.remotemanagement

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.UlcpFixKind
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.features.remotemanagement.fields.RowProblems
import com.voria.umsh.features.remotemanagement.fields.ToggleRow

/**
 * GNSS (undrawn; iOS `RemoteGnssScreen`): whether the receiver runs, a
 * setting applied like any other, and what it sees now. The fix is a
 * measurement and read-only; where a device claims to be is Identity's.
 */
@Composable
internal fun ColumnScope.GnssContent(page: CategoryPage, onEdit: ((MobileManagementDraft) -> MobileManagementDraft) -> Unit) {
    val locale = LocalConfiguration.current.locales[0]
    val draft = (page.draft as? MobileManagementDraft.Gnss)?.draft
    val problems = RowProblems(page.view.writeRefusals[UlcpManageCategory.GNSS].orEmpty(), page.review)

    SectionHeader(stringResource(R.string.manage_gnss_receiver))
    ToggleRow(
        title = stringResource(R.string.manage_gnss_enabled),
        field = draft?.enabled,
        problem = draft?.let { problems[it.enabled.propertyId] },
        tag = Tags.MANAGE_GNSS_ENABLED,
    ) { on ->
        onEdit { current ->
            val gnss = (current as? MobileManagementDraft.Gnss)?.draft ?: return@onEdit current
            MobileManagementDraft.Gnss(gnss.copy(enabled = gnss.enabled.copy(value = on)))
        }
    }

    SectionHeader(stringResource(R.string.manage_gnss_current_fix))
    val gnss = page.reading?.properties?.gnss
    if (gnss != null) {
        ReadingRow(stringResource(R.string.manage_gnss_fix), stringResource(gnss.fix.label), tag = Tags.MANAGE_GNSS_FIX)
        val latitude = gnss.latitudeDeg
        val longitude = gnss.longitudeDeg
        if (latitude != null && longitude != null) {
            ReadingRow(
                stringResource(R.string.manage_gnss_position),
                stringResource(
                    R.string.manage_gnss_coordinates,
                    ValueFormats.degrees(latitude, locale),
                    ValueFormats.degrees(longitude, locale),
                ),
            )
        }
        gnss.altitudeM?.let { ReadingRow(stringResource(R.string.manage_gnss_altitude), ValueFormats.meters(it.toLong(), locale)) }
        ReadingRow(stringResource(R.string.manage_gnss_satellites_used), ValueFormats.integer(gnss.satellitesUsed.toLong(), locale))
        gnss.satellitesInView?.let {
            ReadingRow(stringResource(R.string.manage_gnss_satellites_in_view), ValueFormats.integer(it.toLong(), locale))
        }
    } else {
        EmptyReading()
    }
    Freshness(page)
}

private val UlcpFixKind.label: Int
    get() = when (this) {
        UlcpFixKind.NONE -> R.string.manage_gnss_searching
        UlcpFixKind.TWO_D -> R.string.manage_gnss_fix_2d
        UlcpFixKind.THREE_D -> R.string.manage_gnss_fix_3d
        UlcpFixKind.UNKNOWN -> R.string.manage_gnss_fix_unknown
    }
