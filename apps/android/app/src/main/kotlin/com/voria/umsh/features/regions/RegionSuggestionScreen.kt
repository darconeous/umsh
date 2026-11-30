package com.voria.umsh.features.regions

import android.icu.text.ListFormatter
import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.voria.umsh.R
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.LocalAppCoreHost
import com.voria.umsh.app.LocalRegionService
import com.voria.umsh.app.Tags
import com.voria.umsh.app.runtimeViewModel
import com.voria.umsh.core.MobileRegionException
import com.voria.umsh.core.MobileRegionMatchRecord
import com.voria.umsh.core.MobileRegionMembership
import com.voria.umsh.core.MobileRegionOutcomeRecord
import com.voria.umsh.core.MobileRegionPositionRecord
import com.voria.umsh.core.MobileRegionProposalRecord
import com.voria.umsh.designsystem.CoordinateText
import com.voria.umsh.designsystem.FullScreenDialogScaffold
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.UmshColors
import com.voria.umsh.features.map.MapCamera
import com.voria.umsh.features.peers.regionText
import com.voria.umsh.features.remotemanagement.EditorText
import com.voria.umsh.features.remotemanagement.ValueFormats
import com.voria.umsh.features.remotemanagement.fields.NumberEntry
import com.voria.umsh.services.location.LocationGrant
import com.voria.umsh.services.location.LocationText
import com.voria.umsh.services.location.rememberLocationAskers
import com.voria.umsh.services.regions.RegionService
import com.voria.umsh.services.regions.RegionState
import com.voria.umsh.services.regions.RegionUnavailable
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Regions for this place (`region-suggestion.svg` 1–3, iOS
 * `RegionSuggestionSheet`): a full-screen dialog over the shell, from a
 * repeater's Update based on location. It lists the places [request]
 * offers ([RegionPlaces]), asks the region database what covers the one
 * chosen, and shows what Add and Replace would make of the list. It never
 * touches a device: a choice goes back to the editor ([onAccepted]) as a
 * whole list and tag, which that editor's own Apply writes.
 *
 * This phone asks for location when it is chosen without any (P4-D19);
 * approximate is enough, since the place is seen before it is used.
 * Choose on map opens the place picker without a cell; what it chooses
 * comes back as [place], taken once with [takePlace].
 */
@Composable
fun RegionSuggestionScreen(
    request: RegionRequest,
    onClose: () -> Unit,
    onAccepted: (MobileRegionOutcomeRecord) -> Unit,
    onChooseOnMap: (latitude: Double?, longitude: Double?) -> Unit,
    place: Pair<Double, Double>? = null,
    takePlace: () -> Unit = {},
) {
    val regions = LocalRegionService.current
    val viewModel = runtimeViewModel { RegionSuggestionViewModel(it, regions) }
    val host = LocalAppCoreHost.current
    val locale = EditorText.locale()
    val entry = remember(locale) { CoordinateEntry(locale) }
    val offered = remember(request) { RegionPlaces.offered(request) }

    var chosen by rememberSaveable { mutableStateOf(offered.first().place) }
    var latitudeText by rememberSaveable { mutableStateOf("") }
    var longitudeText by rememberSaveable { mutableStateOf("") }
    // This phone asks once per choosing; a restored dialog does not ask again.
    var asked by rememberSaveable { mutableStateOf(false) }

    val phone by viewModel.phone.collectAsStateWithLifecycle()
    val lookup by viewModel.lookup.collectAsStateWithLifecycle()
    val regionState by regions.state.collectAsStateWithLifecycle()

    val askers = rememberLocationAskers(host.preferences, { viewModel.grant.value }) {
        viewModel.locationAnswered()
        viewModel.readPhone()
    }
    LaunchedEffect(Unit) { regions.load() }
    LaunchedEffect(chosen) {
        if (chosen != RegionPlace.Phone) {
            // Chosen again later, This phone tries again, and asks again.
            asked = false
            viewModel.forgetUnavailable()
            return@LaunchedEffect
        }
        if (viewModel.phone.value !is PhoneReading.Idle) return@LaunchedEffect
        viewModel.locationAnswered()
        when {
            viewModel.grant.value != LocationGrant.None -> viewModel.readPhone()
            !asked -> {
                asked = true
                askers.location.ask()
            }
            else -> viewModel.readPhone()
        }
    }
    // A place chosen on the map fills the coordinates, five decimals in the reader's convention.
    LaunchedEffect(place) {
        val (latitude, longitude) = place ?: return@LaunchedEffect
        val format = NumberEntry(locale)
        latitudeText = format.text(latitude, MANUAL_DECIMALS)
        longitudeText = format.text(MapCamera.normalizedLongitude(longitude), MANUAL_DECIMALS)
        chosen = RegionPlace.Manual
        takePlace()
    }

    val position: MobileRegionPositionRecord? = when (chosen) {
        RegionPlace.Phone -> (phone as? PhoneReading.Read)?.position
        RegionPlace.Manual -> {
            val latitude = entry.latitude(latitudeText)
            val longitude = entry.longitude(longitudeText)
            if (latitude != null && longitude != null) MobileRegionPositionRecord(latitude, longitude, null, null) else null
        }
        else -> offered.firstOrNull { it.place == chosen }?.position
    }
    // An effect key, never shown.
    @Suppress("JoinedWithSeparator")
    val key = listOf(
        chosen.name,
        position?.let { "${it.latitude},${it.longitude}" }.orEmpty(),
        position?.locationBytes?.let(ValueFormats::hex).orEmpty(),
        position?.accuracyM?.toString().orEmpty(),
    ).joinToString("|")
    LaunchedEffect(key) { viewModel.propose(position, request) }

    FullScreenDialogScaffold(
        title = stringResource(R.string.region_suggestion_title),
        navigationIcon = R.drawable.ic_close,
        navigationDescription = stringResource(R.string.action_close),
        onNavigate = onClose,
        action = null,
        modifier = Modifier.testTag(Tags.REGION_SUGGESTION),
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxSize(), contentAlignment = Alignment.TopCenter) {
            Column(Modifier.widthIn(max = 600.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(bottom = 24.dp)) {
                SectionHeader(stringResource(R.string.region_suggestion_place))
                Column(Modifier.selectableGroup()) {
                    offered.forEach { option ->
                        PlaceRow(option.place, selected = chosen == option.place) { chosen = option.place }
                        if (option.place == RegionPlace.Phone && chosen == RegionPlace.Phone) PhoneLine(phone)
                    }
                }
                position?.let { PlaceSummary(it, (lookup as? Lookup.Found)?.proposal?.cellMeters) }
                if (chosen == RegionPlace.Manual) {
                    CoordinateFields(
                        latitudeText,
                        longitudeText,
                        onLatitude = { latitudeText = it },
                        onLongitude = { longitudeText = it },
                    )
                    TextButton(
                        onClick = { onChooseOnMap(entry.latitude(latitudeText), entry.longitude(longitudeText)) },
                        modifier = Modifier.padding(horizontal = 4.dp).testTag(Tags.REGION_CHOOSE_ON_MAP),
                    ) { Text(stringResource(R.string.manage_identity_choose_on_map)) }
                }

                when (val shown = lookup) {
                    Lookup.Idle -> Unit
                    Lookup.Looking -> Looking()
                    is Lookup.Failed -> ProblemCard(stringResource(RegionProblems.text(shown.error, regionState)))
                    is Lookup.Found -> Proposal(shown.proposal, request) { onAccepted(it) }
                }
            }
        }
    }
}

/** One place to suggest from: its title and line, as a radio choice. */
@Composable
private fun PlaceRow(place: RegionPlace, selected: Boolean, onSelect: () -> Unit) {
    Row(
        Modifier
            .fillMaxWidth()
            .selectable(selected = selected, role = Role.RadioButton, onClick = onSelect)
            .padding(horizontal = 4.dp, vertical = 4.dp)
            .testTag(Tags.regionPlace(place.name)),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = null, modifier = Modifier.padding(12.dp))
        Column(Modifier.weight(1f).padding(end = 16.dp)) {
            Text(stringResource(place.title), style = MaterialTheme.typography.bodyLarge)
            Text(stringResource(place.detail), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

/** Under This phone while it is chosen: reading, or why there is no position. */
@Composable
private fun PhoneLine(phone: PhoneReading) {
    val text = when (phone) {
        PhoneReading.Reading -> stringResource(R.string.region_phone_finding)
        PhoneReading.Unavailable -> stringResource(R.string.region_phone_unavailable)
        else -> return
    }
    Row(
        Modifier
            .fillMaxWidth()
            .padding(start = 60.dp, end = 16.dp, top = 4.dp, bottom = 8.dp)
            .semantics { liveRegion = LiveRegionMode.Polite }
            .testTag(Tags.REGION_PHONE_LINE),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (phone == PhoneReading.Reading) {
            CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
            Spacer(Modifier.width(8.dp))
        }
        Text(text, style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** Latitude and longitude side by side, typed in decimal degrees. */
@Composable
private fun CoordinateFields(latitude: String, longitude: String, onLatitude: (String) -> Unit, onLongitude: (String) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
        listOf(
            Triple(R.string.manage_identity_latitude, latitude, onLatitude) to Tags.REGION_LATITUDE,
            Triple(R.string.manage_identity_longitude, longitude, onLongitude) to Tags.REGION_LONGITUDE,
        ).forEach { (field, tag) ->
            val (title, text, onChange) = field
            TextField(
                value = text,
                onValueChange = onChange,
                label = { Text(stringResource(title)) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Text, autoCorrectEnabled = false),
                colors = TextFieldDefaults.colors(
                    focusedContainerColor = Color.Transparent,
                    unfocusedContainerColor = Color.Transparent,
                ),
                modifier = Modifier.weight(1f).testTag(tag),
            )
        }
    }
}

/** The chosen place, and once the database has sized it, how wide its uncertainty is. */
@Composable
private fun PlaceSummary(position: MobileRegionPositionRecord, cellMeters: Double?) {
    val locale = EditorText.locale()
    val digits = CoordinateText.digits(cellMeters)
    val coordinates = stringResource(
        R.string.picker_coordinates,
        ValueFormats.degrees(position.latitude, locale, digits),
        ValueFormats.degrees(position.longitude, locale, digits),
    )
    val text = cellMeters?.let { stringResource(R.string.region_place_summary, coordinates, LocationText.cellSize(it, locale)) } ?: coordinates
    Text(
        text,
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp).testTag(Tags.REGION_SUMMARY),
    )
}

@Composable
private fun Looking() {
    Row(
        Modifier.fillMaxWidth().padding(16.dp).semantics { liveRegion = LiveRegionMode.Polite }.testTag(Tags.REGION_LOOKING),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
        Spacer(Modifier.width(8.dp))
        Text(stringResource(R.string.region_looking_up), color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** An error or empty answer, in place of the results (board 3). */
@Composable
private fun ProblemCard(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp)
            .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(12.dp))
            .padding(16.dp)
            .semantics { liveRegion = LiveRegionMode.Polite }
            .testTag(Tags.REGION_PROBLEM),
    )
}

/** What the database says covers the place, what each choice would change, and the two choices. */
@Composable
private fun Proposal(proposal: MobileRegionProposalRecord, request: RegionRequest, onTake: (MobileRegionOutcomeRecord) -> Unit) {
    val lookup = proposal.lookup
    SectionHeader(stringResource(R.string.region_covers))
    if (lookup.matches.isEmpty()) {
        Note(stringResource(R.string.region_none_cover), Tags.REGION_NONE)
    }
    lookup.matches.forEachIndexed { index, match -> MatchRow(match, Tags.regionMatch(index)) }
    Note(stringResource(R.string.region_data_version, lookup.datasetVersion), Tags.REGION_DATA_VERSION)

    if (proposal.uncertainRegions.isNotEmpty()) {
        val locale = EditorText.locale()
        val named = ListFormatter.getInstance(locale).format(proposal.uncertainRegions.map(::regionText))
        Note(stringResource(R.string.region_uncertain, named), Tags.REGION_UNCERTAIN)
    }

    val additions = lookup.radioRegions.map { it.name }.filter { name -> proposal.alreadyPresent.none { it == name } }
    SectionHeader(stringResource(R.string.region_change))
    var row = 0
    additions.forEach { ChangeRow(it, R.string.region_change_added, UmshColors.fixed.connected, R.drawable.ic_add, Tags.regionChange(row++)) }
    proposal.alreadyPresent.forEach {
        ChangeRow(it, R.string.region_change_listed, MaterialTheme.colorScheme.onSurfaceVariant, R.drawable.ic_check, Tags.regionChange(row++))
    }
    proposal.notSuggested.forEach { ChangeRow(it, R.string.region_change_kept, UmshColors.fixed.caution, R.drawable.ic_remove, Tags.regionChange(row++)) }
    lookup.suggestedDefaultRegion?.let { tag ->
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp).semantics(mergeDescendants = true) {}.testTag(Tags.REGION_TAG),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(stringResource(R.string.region_change_tag), style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
            Text(regionText(tag.name), style = regionTextStyle().merge(MaterialTheme.typography.bodyMedium), color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
    if (additions.isEmpty() && proposal.notSuggested.isEmpty()) Note(stringResource(R.string.region_change_none), Tags.REGION_UNCHANGED)

    val appended = proposal.addMissing.regions.size - request.regions.size
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 16.dp),
        horizontalArrangement = Arrangement.spacedBy(16.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        OutlinedButton(
            onClick = { onTake(proposal.addMissing) },
            enabled = proposal.addMissing.changesAnything,
            modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag(Tags.REGION_ADD_MISSING),
        ) { Text(pluralStringResource(R.plurals.region_add_missing, appended.coerceAtLeast(0), appended.coerceAtLeast(0))) }
        Button(
            onClick = { onTake(proposal.replace) },
            enabled = proposal.replace.changesAnything,
            modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag(Tags.REGION_REPLACE),
        ) { Text(stringResource(R.string.region_replace_all)) }
    }
    if (!proposal.replace.changesAnything && !proposal.addMissing.changesAnything) {
        Note(stringResource(R.string.region_nothing_to_do), Tags.REGION_NOTHING_TO_DO)
    }
}

/** A region that covers the place, and what kind of place it is. */
@Composable
private fun MatchRow(match: MobileRegionMatchRecord, tag: String) {
    val layer = stringResource(LayerLabels.label(match.layer))
    val detail = when (match.membership) {
        MobileRegionMembership.CORE -> layer
        MobileRegionMembership.EXPANDED -> stringResource(R.string.region_nearby, layer)
    }
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp).semantics(mergeDescendants = true) {}.testTag(tag),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(regionText(match.radioName), style = regionTextStyle(), modifier = Modifier.weight(1f))
        Text(detail, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** A region in What would change: its mark (a glyph in a disc, not hue alone), the region, and what Add and Replace do with it. */
@Composable
private fun ChangeRow(region: String, @StringRes note: Int, mark: Color, @DrawableRes glyph: Int, tag: String) {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp).semantics(mergeDescendants = true) {}.testTag(tag),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(19.dp).background(mark, CircleShape), contentAlignment = Alignment.Center) {
            Icon(painterResource(glyph), contentDescription = null, tint = MaterialTheme.colorScheme.surface, modifier = Modifier.size(15.dp))
        }
        Spacer(Modifier.width(16.dp))
        Text(regionText(region), style = regionTextStyle(), modifier = Modifier.weight(1f))
        Text(stringResource(note), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun Note(text: String, tag: String) {
    Text(
        text,
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp).testTag(tag),
    )
}

/** Where this phone's reading stands, while This phone is chosen. */
sealed interface PhoneReading {
    data object Idle : PhoneReading

    data object Reading : PhoneReading

    data object Unavailable : PhoneReading

    data class Read(val position: MobileRegionPositionRecord) : PhoneReading
}

/** What the database last said for the chosen place. */
sealed interface Lookup {
    data object Idle : Lookup

    data object Looking : Lookup

    data class Found(val proposal: MobileRegionProposalRecord) : Lookup

    data class Failed(val error: MobileRegionException) : Lookup
}

/**
 * The dialog's reads: this phone's position, held once read so choosing
 * another place and back does not spend another fix (iOS), and one
 * proposal at a time, a new place replacing whatever was being looked up.
 * Nothing here writes to a device.
 */
class RegionSuggestionViewModel(private val runtime: AppRuntime, private val regions: RegionService) : ViewModel() {
    val grant: StateFlow<LocationGrant> get() = runtime.locationGrant

    private val _phone = MutableStateFlow<PhoneReading>(PhoneReading.Idle)
    val phone: StateFlow<PhoneReading> = _phone.asStateFlow()

    private val _lookup = MutableStateFlow<Lookup>(Lookup.Idle)
    val lookup: StateFlow<Lookup> = _lookup.asStateFlow()

    private var proposing: Job? = null

    fun locationAnswered() = runtime.refreshLocationGrant()

    /** One reading of where this phone is, under whatever grant there is; none is unavailable. */
    fun readPhone() {
        if (_phone.value == PhoneReading.Reading || _phone.value is PhoneReading.Read) return
        _phone.value = PhoneReading.Reading
        viewModelScope.launch {
            val fix = runtime.phoneFixIfGranted()
            _phone.value = fix?.let {
                // A fix with no stated accuracy is taken as exact, as iOS takes one.
                PhoneReading.Read(MobileRegionPositionRecord(it.latitudeDegrees, it.longitudeDegrees, null, it.accuracyMeters?.takeIf { a -> a > 0 }))
            } ?: PhoneReading.Unavailable
        }
    }

    /** A failed reading is not kept: This phone chosen again reads again. A position read is kept. */
    fun forgetUnavailable() {
        if (_phone.value == PhoneReading.Unavailable) _phone.value = PhoneReading.Idle
    }

    /** What the database proposes for [position] against [request]'s list; nothing without a place. */
    fun propose(position: MobileRegionPositionRecord?, request: RegionRequest) {
        proposing?.cancel()
        if (position == null) {
            _lookup.value = Lookup.Idle
            return
        }
        _lookup.value = Lookup.Looking
        proposing = viewModelScope.launch {
            _lookup.value = try {
                Lookup.Found(regions.propose(position, request.regions, request.defaultRegionCode))
            } catch (error: CancellationException) {
                throw error
            } catch (error: MobileRegionException) {
                Lookup.Failed(error)
            }
        }
    }
}

/** The database's failures in iOS's words (`RegionService.text(for:)`). */
object RegionProblems {
    @StringRes
    fun text(error: MobileRegionException, state: RegionState): Int = when (error) {
        is MobileRegionException.NotARegionDatabase -> R.string.region_error_not_database
        is MobileRegionException.UnsupportedFormat -> R.string.region_error_unsupported
        is MobileRegionException.MissingSpatialIndex -> R.string.region_error_spatial
        is MobileRegionException.Corrupt -> R.string.region_error_corrupt
        is MobileRegionException.InvalidPosition -> R.string.region_error_invalid_position
        is MobileRegionException.PositionTooCoarse -> R.string.region_error_too_coarse
        is MobileRegionException.InvalidRegionCode -> R.string.region_error_invalid_code
        // A build with no database says so; anything else is a database not answering.
        is MobileRegionException.DatabaseUnavailable ->
            if ((state as? RegionState.Unavailable)?.reason == RegionUnavailable.NoDatabase) R.string.region_database_none else R.string.region_error_unavailable
    }
}

/** Decimals a place chosen on the map is written into the coordinate fields with (iOS's five). */
private const val MANUAL_DECIMALS = 5
