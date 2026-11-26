package com.voria.umsh.features.remotemanagement

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileTemperatureNames
import com.voria.umsh.core.MobileTemperatureValue
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.reasonText
import java.util.Locale

/**
 * Sensors (undrawn; iOS `RemoteSensorsScreen`): ambient light and each
 * temperature sensor the device measures, with the two sensor-name
 * problems and "No temperature sensors". iOS's per-section dates are left
 * out for the page's one freshness line.
 */
@Composable
internal fun ColumnScope.SensorsContent(page: CategoryPage) {
    val locale = LocalConfiguration.current.locales[0]
    val ids = PropertyIds.all
    val covered = page.view.properties(com.voria.umsh.core.UlcpManageCategory.SENSORS)
    var freshnessShown = false
    if (ids.illuminance in covered) {
        ReadingRow(stringResource(R.string.manage_sensors_light), lightText(page, locale), tag = Tags.manageProperty(ids.illuminance))
        Freshness(page)
        freshnessShown = true
    }
    if (ids.temperatures in covered) {
        SectionHeader(stringResource(R.string.manage_sensors_temperature))
        val summary = page.reading?.record?.temperatures
        val failure = summary?.failure?.let(ManagementText::propertyState)?.let { reasonText(it) }
        val rows = summary?.rows.orEmpty()
        rows.forEach { row ->
            val name = row.name ?: stringResource(R.string.manage_sensors_unnamed, row.index.toInt() + 1)
            val value = failure ?: when (val reading = row.value) {
                is MobileTemperatureValue.Reading -> temperatureText(reading.tenthsKelvin.toInt(), locale)
                MobileTemperatureValue.Unavailable -> stringResource(R.string.manage_value_unavailable)
                MobileTemperatureValue.NotRead -> stringResource(R.string.manage_value_not_read)
            }
            ReadingRow(name, value)
        }
        if (rows.isEmpty()) {
            val state = failure ?: stringResource(
                if (page.reading?.properties?.temperatures != null) R.string.manage_sensors_none else R.string.manage_value_not_read,
            )
            Note(state, Tags.MANAGE_SENSORS_STATE)
        }
        when (summary?.names) {
            MobileTemperatureNames.UNREADABLE -> Note(stringResource(R.string.manage_sensors_names_unreadable), Tags.MANAGE_SENSORS_NAMES)
            MobileTemperatureNames.INCOMPLETE -> Note(stringResource(R.string.manage_sensors_names_incomplete), Tags.MANAGE_SENSORS_NAMES)
            MobileTemperatureNames.KNOWN, null -> Unit
        }
        if (!freshnessShown) Freshness(page)
    }
}

@Composable
private fun lightText(page: CategoryPage, locale: Locale): String {
    val ids = PropertyIds.all
    val state = page.reading?.state(ids.illuminance) ?: com.voria.umsh.core.MobilePropertyState.NotRead
    ManagementText.propertyState(state)?.let { return reasonText(it) }
    val millilux = page.reading?.properties?.illuminanceMillilux ?: return stringResource(R.string.manage_value_invalid)
    return ValueFormats.lux(millilux.toLong(), locale)
}

/** A temperature in the locale's unit, with Celsius beside it when that is another unit. */
@Composable
private fun temperatureText(tenthsKelvin: Int, locale: Locale): String {
    val temperature = ValueFormats.temperature(tenthsKelvin, locale)
    return temperature.celsius?.let { stringResource(R.string.manage_temperature_with_celsius, temperature.preferred, it) }
        ?: temperature.preferred
}

/** A line under a section, in the secondary color. */
@Composable
private fun Note(text: String, tag: String) {
    Text(
        text,
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp).testTag(tag),
    )
}
