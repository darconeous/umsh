package com.voria.umsh.features.remotemanagement

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileAnnouncementKind
import com.voria.umsh.core.MobileAnnouncementReach
import com.voria.umsh.core.MobileDraftDetails
import com.voria.umsh.core.MobileIdentityDraft
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.core.draftChoiceLists
import com.voria.umsh.core.draftClearPosition
import com.voria.umsh.core.draftSetPrecision
import com.voria.umsh.designsystem.FieldUnit
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.labelRes
import com.voria.umsh.features.remotemanagement.fields.ChoiceItem
import com.voria.umsh.features.remotemanagement.fields.ChoiceRow
import com.voria.umsh.features.remotemanagement.fields.MenuRow
import com.voria.umsh.features.remotemanagement.fields.OptionalIntegerRow
import com.voria.umsh.features.remotemanagement.fields.PositionRows
import com.voria.umsh.features.remotemanagement.fields.ProblemLine
import com.voria.umsh.features.remotemanagement.fields.RowProblems
import com.voria.umsh.features.remotemanagement.fields.TextRow
import com.voria.umsh.features.remotemanagement.fields.ToggleRow
import com.voria.umsh.features.remotemanagement.fields.choiceItems
import com.voria.umsh.models.PeerRole
import com.voria.umsh.services.location.SharedPrecision

/** Why Use this phone's position wrote nothing. */
enum class PhoneProblem {
    /** The phone has no fix to give: "This phone could not find where it is." */
    Unavailable,

    /** Only approximate location is allowed (P4-D16): the Allow line. */
    NeedsPrecise,
}

/** What Identity's position and announcements hand back to the page. */
class IdentityActions(
    /** Choose on map, opening on the place shown (when both halves are) at the grid it is written to. */
    val onChooseOnMap: (latitude: Double?, longitude: Double?, precision: Int) -> Unit,
    val onUsePhone: () -> Unit,
    /** The Allow line's button: precise location asked for again. */
    val onAllowPrecise: () -> Unit,
    val onAnnounce: (MobileAnnouncementKind, MobileAnnouncementReach) -> Unit,
    val readingPhone: Boolean,
    val phoneProblem: PhoneProblem?,
)

/**
 * Identity (`manage-device.svg` 6; iOS `RemoteIdentityEditor`): what the
 * device tells the mesh about itself, including where it is. The position
 * is a claim rather than a measurement; when the device keeps its own from
 * its receiver, the rows go read-only.
 */
@Composable
internal fun ColumnScope.IdentityContent(
    page: CategoryPage,
    actions: IdentityActions,
    onEdit: ((MobileManagementDraft) -> MobileManagementDraft) -> Unit,
) {
    val wrapped = page.draft as? MobileManagementDraft.Identity
    val draft = wrapped?.draft
    val problems = RowProblems(page.view.writeRefusals[UlcpManageCategory.IDENTITY].orEmpty(), page.review)
    val card = page.view.card
    val resources = LocalResources.current
    val locale = EditorText.locale()
    val choices = remember(wrapped) { wrapped?.let(::draftChoiceLists).orEmpty().associate { it.propertyId to it.list } }
    val details = page.review?.details as? MobileDraftDetails.Identity
    val edit: ((MobileIdentityDraft) -> MobileIdentityDraft) -> Unit = { change ->
        onEdit { current -> (current as? MobileManagementDraft.Identity)?.let { MobileManagementDraft.Identity(change(it.draft)) } ?: current }
    }

    var freshnessShown = false
    if (card?.supportsDeviceName == true) {
        SectionHeader(stringResource(R.string.manage_identity_section_name))
        TextRow(
            title = stringResource(R.string.manage_identity_name),
            field = draft?.name,
            problem = draft?.let { problems[it.name.propertyId] },
        ) { text -> edit { it.copy(name = it.name.copy(text = text)) } }
        Freshness(page)
        freshnessShown = true
    }

    if (card?.supportsIdent == true) {
        SectionHeader(stringResource(R.string.manage_identity_section_advertised))
        val automatic = stringResource(R.string.manage_identity_role_automatic)
        val roles = listOf(ChoiceItem(null, automatic)) +
            SELECTABLE_ROLES.map { ChoiceItem(it.code!!.toLong(), resources.getString(it.labelRes)) }
        val held = draft?.role?.value
        val offList = held?.takeIf { value -> roles.none { it.value == value } }
            ?.let { ChoiceItem(it, resources.getString(R.string.role_code, it.toInt())) }
        ChoiceRow(
            title = stringResource(R.string.manage_identity_role),
            field = draft?.role,
            items = listOfNotNull(offList) + roles,
            problem = draft?.let { problems[it.role.propertyId] },
        ) { value -> edit { it.copy(role = it.role.copy(value = value)) } }
        ToggleRow(
            title = stringResource(R.string.manage_identity_mobile),
            field = draft?.mobile,
            problem = draft?.let { problems[it.mobile.propertyId] },
            tag = Tags.manageProperty(PropertyIds.all.identMobile),
        ) { on -> edit { it.copy(mobile = it.mobile.copy(value = on)) } }
        if (card.supportsDeviceIdentity) {
            ToggleRow(
                title = stringResource(R.string.manage_identity_discoverable),
                field = draft?.discoverable,
                problem = draft?.let { problems[it.discoverable.propertyId] },
                tag = Tags.manageProperty(PropertyIds.all.devDiscoverable),
            ) { on -> edit { it.copy(discoverable = it.discoverable.copy(value = on)) } }
        }
        if (!freshnessShown) {
            Freshness(page)
            freshnessShown = true
        }

        SectionHeader(stringResource(R.string.manage_identity_section_position))
        if (details?.selfPositioning == true) {
            val latitude = details.latitudeDeg
            val longitude = details.longitudeDeg
            val digits = details.coordinateDecimals.toInt()
            ReadingRow(
                stringResource(R.string.manage_identity_position),
                if (latitude != null && longitude != null) {
                    stringResource(
                        R.string.manage_gnss_coordinates,
                        ValueFormats.degrees(latitude, locale, digits),
                        ValueFormats.degrees(longitude, locale, digits),
                    )
                } else {
                    stringResource(R.string.manage_identity_position_none)
                },
                tag = Tags.MANAGE_POSITION,
            )
            draft?.altitudeM?.reported?.let {
                ReadingRow(stringResource(R.string.manage_identity_altitude), ValueFormats.height(it, locale))
            }
        } else {
            PositionRows(
                field = draft?.position,
                decimals = details?.coordinateDecimals?.toInt() ?: DEFAULT_DECIMALS,
                problem = draft?.let { problems[it.position.propertyId] },
                onLatitude = { value -> edit { it.copy(position = it.position.copy(latitude = value)) } },
                onLongitude = { value -> edit { it.copy(position = it.position.copy(longitude = value)) } },
            )
            OptionalIntegerRow(
                title = stringResource(R.string.manage_identity_altitude),
                unit = FieldUnit.height(locale),
                field = draft?.altitudeM,
                problem = draft?.let { problems[it.altitudeM.propertyId] },
                signed = true,
            ) { value -> edit { it.copy(altitudeM = it.altitudeM.copy(value = value)) } }
            if (draft != null && draft.position.known) {
                PositionActions(draft, details, page, actions, edit)
            }
        }
        if (card.supportsGnss) {
            ToggleRow(
                title = stringResource(R.string.manage_identity_gnss_updates),
                field = draft?.selfPositions,
                problem = draft?.let { problems[it.selfPositions.propertyId] },
                tag = Tags.manageProperty(PropertyIds.all.gnssIdentUpdate),
            ) { on -> edit { it.copy(selfPositions = it.selfPositions.copy(value = on)) } }
        }
        if (draft != null) {
            if (draft.precision.known) {
                ChoiceRow(
                    title = stringResource(R.string.manage_identity_precision),
                    field = draft.precision,
                    items = choiceItems(choices[draft.precision.propertyId]) { EditorText.precision(resources, it.toInt(), locale) },
                    problem = problems[draft.precision.propertyId],
                    tag = Tags.MANAGE_PRECISION,
                ) { value -> value?.let { chosen -> edit { draftSetPrecision(it, chosen.toInt().toUByte()) } } }
            } else if (details?.selfPositioning != true && draft.position.known) {
                // A device with no precision property: the grid a placed
                // position is encoded to, chosen here and written inside it.
                val sizes = SharedPrecision.core.sizes
                val current = draft.manualPrecision
                MenuRow(
                    title = stringResource(R.string.manage_identity_precision),
                    current = EditorText.precision(resources, current.toInt(), locale),
                    choices = sizes.map { EditorText.precision(resources, it.precision.toInt(), locale) to (it.precision == current) },
                    problem = null,
                    subtitle = null,
                    tag = Tags.MANAGE_PRECISION,
                ) { index -> edit { draftSetPrecision(it, sizes[index].precision) } }
            }
        }
    }

    if (card?.supportsAdvert == true) {
        SectionHeader(stringResource(R.string.manage_identity_section_announcements))
        ChoiceRow(
            title = stringResource(R.string.manage_identity_beacon),
            field = draft?.beaconInterval,
            items = choiceItems(draft?.let { choices[it.beaconInterval.propertyId] }) { EditorText.interval(resources, it) },
            problem = draft?.let { problems[it.beaconInterval.propertyId] },
        ) { value -> edit { it.copy(beaconInterval = it.beaconInterval.copy(value = value)) } }
        ChoiceRow(
            title = stringResource(R.string.manage_identity_advert),
            field = draft?.advertInterval,
            items = choiceItems(draft?.let { choices[it.advertInterval.propertyId] }) { EditorText.interval(resources, it) },
            problem = draft?.let { problems[it.advertInterval.propertyId] },
        ) { value -> edit { it.copy(advertInterval = it.advertInterval.copy(value = value)) } }
        ToggleRow(
            title = stringResource(R.string.manage_identity_startup_beacon),
            field = draft?.startupBeacon,
            problem = draft?.let { problems[it.startupBeacon.propertyId] },
            tag = Tags.manageProperty(PropertyIds.all.startupBeacon),
        ) { on -> edit { it.copy(startupBeacon = it.startupBeacon.copy(value = on)) } }
        Announce(page.busy, actions.onAnnounce)
    }
    if (!freshnessShown) Freshness(page)
}

/** Choose on map, Use this phone's position (only off the mesh), Clear position, and why the phone placed nothing. */
@Composable
private fun PositionActions(
    draft: MobileIdentityDraft,
    details: MobileDraftDetails.Identity?,
    page: CategoryPage,
    actions: IdentityActions,
    edit: ((MobileIdentityDraft) -> MobileIdentityDraft) -> Unit,
) {
    val precision = (details?.encodingPrecision ?: draft.manualPrecision).toInt()
    val latitude = draft.position.latitude
    val longitude = draft.position.longitude
    ActionButton(stringResource(R.string.manage_identity_choose_on_map), Tags.MANAGE_CHOOSE_ON_MAP) {
        actions.onChooseOnMap(latitude?.takeIf { longitude != null }, longitude?.takeIf { latitude != null }, precision)
    }
    if (page.view.record.phoneStandsForDevice) {
        ActionButton(
            stringResource(R.string.manage_identity_use_phone),
            Tags.MANAGE_USE_PHONE,
            enabled = !actions.readingPhone,
            busy = actions.readingPhone,
            onClick = actions.onUsePhone,
        )
    }
    if (latitude != null || longitude != null || draft.altitudeM.value != null) {
        ActionButton(stringResource(R.string.manage_identity_clear_position), Tags.MANAGE_CLEAR_POSITION, destructive = true) {
            edit(::draftClearPosition)
        }
    }
    when (actions.phoneProblem) {
        PhoneProblem.Unavailable -> ProblemLine(stringResource(R.string.manage_identity_phone_unavailable), Tags.MANAGE_PHONE_UNAVAILABLE)
        PhoneProblem.NeedsPrecise -> Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp).testTag(Tags.MANAGE_ALLOW_PRECISE),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                stringResource(R.string.manage_identity_allow_precise),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = actions.onAllowPrecise, modifier = Modifier.testTag(Tags.MANAGE_ALLOW)) {
                Text(stringResource(R.string.manage_identity_allow))
            }
        }
        null -> Unit
    }
}

/** Reach, Send advertisement and Send beacon: announcements now, queued at the device. */
@Composable
private fun Announce(busy: Boolean, onAnnounce: (MobileAnnouncementKind, MobileAnnouncementReach) -> Unit) {
    var reach by rememberSaveable { mutableStateOf(MobileAnnouncementReach.NEARBY) }
    val reachName = stringResource(R.string.manage_identity_reach)
    SingleChoiceSegmentedButtonRow(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp).semantics { contentDescription = reachName }.testTag(Tags.MANAGE_REACH),
    ) {
        val options = listOf(
            MobileAnnouncementReach.NEARBY to R.string.manage_identity_reach_nearby,
            MobileAnnouncementReach.MESH to R.string.manage_identity_reach_mesh,
        )
        options.forEachIndexed { index, (option, label) ->
            SegmentedButton(
                selected = reach == option,
                onClick = { reach = option },
                shape = SegmentedButtonDefaults.itemShape(index, options.size),
            ) { Text(stringResource(label)) }
        }
    }
    ActionButton(stringResource(R.string.manage_identity_send_advert), Tags.MANAGE_SEND_ADVERT, enabled = !busy) {
        onAnnounce(MobileAnnouncementKind.ADVERTISEMENT, reach)
    }
    ActionButton(stringResource(R.string.manage_identity_send_beacon), Tags.MANAGE_SEND_BEACON, enabled = !busy) {
        onAnnounce(MobileAnnouncementKind.BEACON, reach)
    }
}

/** A text button under a section, indented to the rows' text, as the boards draw Choose on map. */
@Composable
internal fun ActionButton(
    label: String,
    tag: String,
    enabled: Boolean = true,
    busy: Boolean = false,
    destructive: Boolean = false,
    onClick: () -> Unit,
) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 4.dp), horizontalArrangement = Arrangement.Start, verticalAlignment = Alignment.CenterVertically) {
        TextButton(
            onClick = onClick,
            enabled = enabled,
            colors = if (destructive) ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error) else ButtonDefaults.textButtonColors(),
            modifier = Modifier.testTag(tag),
        ) { Text(label) }
        if (busy) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
    }
}

/** The roles an operator may give a device (iOS `PeerRole.selectable`). */
private val SELECTABLE_ROLES = listOf(PeerRole.Repeater, PeerRole.Chat, PeerRole.Tracker, PeerRole.Sensor, PeerRole.Bridge)

private const val DEFAULT_DECIMALS = 5
