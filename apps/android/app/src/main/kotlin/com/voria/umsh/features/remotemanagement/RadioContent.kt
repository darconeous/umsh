package com.voria.umsh.features.remotemanagement

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileDraftDetails
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.MobileRadioDraft
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.core.draftAdoptPreset
import com.voria.umsh.core.draftChoiceLists
import com.voria.umsh.core.ulcpRadioPresets
import com.voria.umsh.designsystem.FieldUnit
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.SignalPresentation
import com.voria.umsh.features.radio.presetLabel
import com.voria.umsh.features.remotemanagement.fields.ChoiceRow
import com.voria.umsh.features.remotemanagement.fields.IntegerRow
import com.voria.umsh.features.remotemanagement.fields.MenuRow
import com.voria.umsh.features.remotemanagement.fields.RowProblems
import com.voria.umsh.features.remotemanagement.fields.ToggleRow
import com.voria.umsh.features.remotemanagement.fields.choiceItems

/**
 * Radio (`manage-device.svg` 3–5; iOS `RemoteRadioEditor`): what the
 * device transmits on, how loudly, and under what modem profile. The
 * pickers carry a value the device holds that they do not offer (P4-D5).
 * Over the mesh, a change that can strand the device asks first (board 5).
 */
@Composable
internal fun ColumnScope.RadioContent(page: CategoryPage, onEdit: ((MobileManagementDraft) -> MobileManagementDraft) -> Unit) {
    val wrapped = page.draft as? MobileManagementDraft.Radio
    val draft = wrapped?.draft
    val problems = RowProblems(page.view.writeRefusals[UlcpManageCategory.RADIO].orEmpty(), page.review)
    val card = page.view.card
    val resources = LocalResources.current
    val locale = EditorText.locale()
    val choices = remember(wrapped) { wrapped?.let(::draftChoiceLists).orEmpty().associate { it.propertyId to it.list } }
    val edit: ((MobileRadioDraft) -> MobileRadioDraft) -> Unit = { change ->
        onEdit { current -> (current as? MobileManagementDraft.Radio)?.let { MobileManagementDraft.Radio(change(it.draft)) } ?: current }
    }

    val details = page.review?.details as? MobileDraftDetails.Radio
    if (draft != null && details?.showsPresets == true) {
        SectionHeader(stringResource(R.string.manage_radio_section_preset))
        val presets = remember { ulcpRadioPresets() }
        val names = presets.map { preset -> presetLabel(preset.id)?.let { stringResource(it) } ?: preset.name }
        val current = presets.indexOfFirst { it.id == details.presetId }
        MenuRow(
            title = stringResource(R.string.manage_radio_profile),
            current = names.getOrNull(current) ?: stringResource(R.string.manage_radio_profile_custom),
            choices = names.mapIndexed { index, name -> name to (index == current) },
            problem = null,
            subtitle = null,
            tag = Tags.MANAGE_PRESET,
        ) { index -> edit { draftAdoptPreset(it, presets[index].id) } }
    }

    SectionHeader(stringResource(R.string.manage_radio_section_radio))
    ToggleRow(
        title = stringResource(R.string.manage_radio_enabled),
        field = draft?.enabled,
        problem = draft?.let { problems[it.enabled.propertyId] },
        tag = Tags.manageProperty(PropertyIds.all.phyEnabled),
    ) { on -> edit { it.copy(enabled = it.enabled.copy(value = on)) } }
    IntegerRow(
        title = stringResource(R.string.manage_radio_frequency),
        unit = FieldUnit.Kilohertz,
        field = draft?.frequencyKhz,
        problem = draft?.let { problems[it.frequencyKhz.propertyId] },
    ) { value -> edit { it.copy(frequencyKhz = it.frequencyKhz.copy(value = value)) } }
    Freshness(page)

    if (card?.supportsLora == true) {
        SectionHeader(stringResource(R.string.manage_radio_section_modem))
        ChoiceRow(
            title = stringResource(R.string.manage_radio_bandwidth),
            field = draft?.bandwidth,
            items = choiceItems(draft?.let { choices[it.bandwidth.propertyId] }) { ValueFormats.bandwidth(it, locale) },
            problem = draft?.let { problems[it.bandwidth.propertyId] },
        ) { value -> edit { it.copy(bandwidth = it.bandwidth.copy(value = value)) } }
        ChoiceRow(
            title = stringResource(R.string.manage_radio_spreading_factor),
            field = draft?.spreadingFactor,
            items = choiceItems(draft?.let { choices[it.spreadingFactor.propertyId] }) {
                resources.getString(R.string.manage_radio_sf, it.toInt())
            },
            problem = draft?.let { problems[it.spreadingFactor.propertyId] },
        ) { value -> edit { it.copy(spreadingFactor = it.spreadingFactor.copy(value = value)) } }
        ChoiceRow(
            title = stringResource(R.string.manage_radio_coding_rate),
            field = draft?.codingRate,
            items = choiceItems(draft?.let { choices[it.codingRate.propertyId] }) {
                resources.getString(R.string.manage_radio_cr, it.toInt())
            },
            problem = draft?.let { problems[it.codingRate.propertyId] },
        ) { value -> edit { it.copy(codingRate = it.codingRate.copy(value = value)) } }
    }

    if (draft?.rxGain?.known == true || draft?.dutyCycledRx?.known == true) {
        SectionHeader(stringResource(R.string.manage_radio_section_receive))
    }
    if (draft?.rxGain?.known == true) {
        ChoiceRow(
            title = stringResource(R.string.manage_radio_gain),
            field = draft.rxGain,
            items = choiceItems(
                choices[draft.rxGain.propertyId],
                spoken = { SignalPresentation.dbSpoken(resources, it.toDouble(), 0, locale) },
            ) { SignalPresentation.dbText(resources, it.toInt(), locale) },
            problem = problems[draft.rxGain.propertyId],
        ) { value -> edit { it.copy(rxGain = it.rxGain.copy(value = value)) } }
    }
    if (draft?.dutyCycledRx?.known == true) {
        ToggleRow(
            title = stringResource(R.string.manage_radio_duty_cycled),
            field = draft.dutyCycledRx,
            problem = problems[draft.dutyCycledRx.propertyId],
            tag = Tags.manageProperty(PropertyIds.all.dutyCycledRx),
        ) { on -> edit { it.copy(dutyCycledRx = it.dutyCycledRx.copy(value = on)) } }
        SectionFooter(stringResource(R.string.manage_radio_duty_cycled_footer))
    }

    SectionHeader(stringResource(R.string.manage_radio_section_transmit))
    IntegerRow(
        title = stringResource(R.string.manage_radio_power),
        unit = FieldUnit.Dbm,
        field = draft?.transmitPowerDbm,
        problem = draft?.let { problems[it.transmitPowerDbm.propertyId] },
        signed = true,
    ) { value -> edit { it.copy(transmitPowerDbm = it.transmitPowerDbm.copy(value = value)) } }
    if (card?.supportsDutyCycleLimit == true) {
        val disabled = stringResource(R.string.manage_radio_limit_disabled)
        val used = page.reading?.properties?.dutyCycleNow?.let {
            stringResource(R.string.manage_radio_limit_used, ValueFormats.dutyCycle(it.toInt(), locale))
        }
        ChoiceRow(
            title = stringResource(R.string.manage_radio_limit),
            field = draft?.dutyLimit,
            items = choiceItems(draft?.let { choices[it.dutyLimit.propertyId] }) { limit ->
                if (limit == ValueFormats.DUTY_FULL_SCALE.toLong()) disabled else ValueFormats.dutyCycle(limit.toInt(), locale)
            },
            problem = draft?.let { problems[it.dutyLimit.propertyId] },
            subtitle = used,
        ) { value -> edit { it.copy(dutyLimit = it.dutyLimit.copy(value = value)) } }
    }
}
