package com.voria.umsh.features.remotemanagement

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobilePropertyState
import com.voria.umsh.core.MobileRefusalReason
import com.voria.umsh.core.UlcpBatteryDiagnosticValue
import com.voria.umsh.core.UlcpChargeState
import com.voria.umsh.core.inspectUlcpBatteryDiagnostic
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.reasonText
import java.util.Locale

/**
 * Power (`manage-device.svg` 8, read-only): the battery's Charge, Voltage
 * and State, then the Battery, Charging and Fuel gauge diagnostics, each
 * section shown only when it has a row. iOS's explanatory footers are left
 * out, as the board says.
 */
@Composable
internal fun ColumnScope.PowerContent(page: CategoryPage) {
    val locale = LocalConfiguration.current.locales[0]
    val battery = page.reading?.properties?.battery
    if (battery != null) {
        battery.percentage?.let { ReadingRow(stringResource(R.string.manage_power_charge), percent(it.toInt(), locale)) }
        battery.voltageMv?.let { ReadingRow(stringResource(R.string.manage_power_voltage), ValueFormats.voltage(it.toLong(), 2, locale)) }
        battery.chargeState?.let { ReadingRow(stringResource(R.string.manage_power_state), stringResource(it.label)) }
        if (battery.percentage == null && battery.voltageMv == null && battery.chargeState == null) {
            ReadingRow(stringResource(R.string.manage_power_battery), stringResource(R.string.manage_power_no_readings))
        }
    } else {
        EmptyReading()
    }
    Freshness(page)
    val ids = PropertyIds.all
    DiagnosticSection(
        page,
        R.string.manage_power_section_battery,
        listOf(
            ids.batteryCurrent to R.string.manage_power_current,
            ids.batteryRemainingCapacity to R.string.manage_power_remaining_capacity,
            ids.batteryFullCapacity to R.string.manage_power_full_capacity,
            ids.batteryDesignCapacity to R.string.manage_power_design_capacity,
            ids.batteryPresent to R.string.manage_power_battery_present,
        ),
        locale,
    )
    DiagnosticSection(
        page,
        R.string.manage_power_section_charging,
        listOf(
            ids.batteryExtPowerPresent to R.string.manage_power_external_power,
            ids.batteryChargeVoltageRequest to R.string.manage_power_requested_voltage,
            ids.batteryGaugeFull to R.string.manage_power_gauge_full,
        ),
        locale,
    )
    DiagnosticSection(
        page,
        R.string.manage_power_section_gauge,
        listOf(
            ids.batteryGaugeInitialized to R.string.manage_power_initialized,
            ids.batteryGaugeSmoothing to R.string.manage_power_smoothing,
            ids.batteryGaugeFormat to R.string.manage_power_format,
            ids.batteryGaugeStatus to R.string.manage_power_status_flags,
            ids.batteryGaugeOperationStatus to R.string.manage_power_operation_flags,
        ),
        locale,
    )
}

/**
 * One diagnostics section, shown when any of its rows is: a row shows
 * when the device gave it a value, or refused it with a status for a
 * reason other than not having it. Only a missing property means
 * unsupported; an empty answer and a passing failure stay on screen and
 * are asked again.
 */
@Composable
private fun ColumnScope.DiagnosticSection(page: CategoryPage, @StringRes title: Int, fields: List<Pair<UInt, Int>>, locale: Locale) {
    val reading = page.reading ?: return
    val visible = fields.filter { (property, _) ->
        if (reading.values[property] != null) return@filter true
        val refused = reading.state(property) as? MobilePropertyState.Refused ?: return@filter false
        refused.refusal.reason != MobileRefusalReason.NO_SUCH_PROPERTY && refused.refusal.status != null
    }
    if (visible.isEmpty()) return
    SectionHeader(stringResource(title))
    visible.forEach { (property, label) ->
        ReadingRow(stringResource(label), diagnosticText(reading, property, locale), tag = Tags.manageProperty(property))
    }
}

@Composable
private fun diagnosticText(reading: CategoryReading, property: UInt, locale: Locale): String {
    val state = reading.state(property)
    if (state is MobilePropertyState.Refused) return reasonText(ManagementText.readFailed(state.refusal.status))
    val bytes = reading.values[property] ?: return stringResource(R.string.manage_value_not_read)
    val value = try {
        inspectUlcpBatteryDiagnostic(property, bytes)
    } catch (error: Exception) {
        return stringResource(R.string.manage_value_invalid)
    }
    val ids = PropertyIds.all
    return when (value) {
        UlcpBatteryDiagnosticValue.Unavailable -> stringResource(R.string.manage_value_unavailable)
        is UlcpBatteryDiagnosticValue.Current -> ValueFormats.current(value.milliamps.toLong(), locale)
        is UlcpBatteryDiagnosticValue.Unsigned ->
            if (property == ids.batteryGaugeStatus || property == ids.batteryGaugeOperationStatus) {
                // Raw flags, as the gauge's datasheet writes them.
                "0x" + value.value.toString(HEX).uppercase(Locale.ROOT).padStart(FLAG_DIGITS, '0')
            } else {
                ValueFormats.capacity(value.value.toLong(), locale)
            }
        is UlcpBatteryDiagnosticValue.Boolean -> stringResource(if (value.value) R.string.manage_yes else R.string.manage_no)
        is UlcpBatteryDiagnosticValue.Voltage -> ValueFormats.voltage(value.millivolts.toLong(), 3, locale)
        UlcpBatteryDiagnosticValue.Maximum -> stringResource(R.string.manage_power_maximum)
        is UlcpBatteryDiagnosticValue.GaugeFormat ->
            if (value.value == BQ27220_FORMAT) "BQ27220" else stringResource(R.string.manage_power_format_unknown, value.value.toInt())
    }
}

private val UlcpChargeState.label: Int
    get() = when (this) {
        UlcpChargeState.DISCHARGING -> R.string.manage_charge_discharging
        UlcpChargeState.CHARGING -> R.string.manage_charge_charging
        UlcpChargeState.CHARGED -> R.string.manage_charge_charged
        UlcpChargeState.NOT_CHARGING -> R.string.manage_charge_not_charging
    }

private fun percent(value: Int, locale: Locale): String = android.icu.text.NumberFormat.getPercentInstance(locale).format(value / 100.0)

private const val HEX = 16
private const val FLAG_DIGITS = 4
private const val BQ27220_FORMAT = 1u
