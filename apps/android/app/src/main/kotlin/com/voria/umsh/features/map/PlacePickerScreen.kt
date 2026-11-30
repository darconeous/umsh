package com.voria.umsh.features.map

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableDoubleStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.text
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.voria.umsh.R
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.LocalAppCoreHost
import com.voria.umsh.app.Tags
import com.voria.umsh.app.runtimeViewModel
import com.voria.umsh.core.locationCellBounds
import com.voria.umsh.designsystem.CoordinateText
import com.voria.umsh.designsystem.FullScreenDialogScaffold
import com.voria.umsh.features.remotemanagement.EditorText
import com.voria.umsh.features.remotemanagement.ValueFormats
import com.voria.umsh.services.location.LocationGrant
import com.voria.umsh.services.location.PhoneFix
import com.voria.umsh.services.location.SharedPrecision
import com.voria.umsh.services.location.rememberLocationAskers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Choose a place (`place-picker.svg` 1–3, iOS `PlacePicker`): the map
 * moves under a fixed crosshair, so the point chosen stays where no finger
 * covers it. With [precision] the cell under the crosshair is drawn and
 * Cell offers every size; without, the readout is five decimals and there
 * is no cell. Use this place hands back the crosshair unrounded and the
 * grid chosen ([onChosen]); the opener's draft rounds it. Nothing is sent.
 *
 * It never asks for location on opening (P4-D18): it opens on [latitude],
 * [longitude], else on the world, then the phone's fix only when location
 * is already allowed. My location asks; approximate is enough, since the
 * place is seen before it is used. The camera and the Cell choice are saved
 * state, so a restored picker reopens where it was.
 */
@Composable
fun PlacePickerScreen(
    latitude: Double?,
    longitude: Double?,
    precision: Int?,
    onClose: () -> Unit,
    onChosen: (latitude: Double, longitude: Double, precision: Int?) -> Unit,
) {
    val viewModel = runtimeViewModel { PlacePickerViewModel(it) }
    val host = LocalAppCoreHost.current
    val locale = EditorText.locale()
    val window = LocalWindowInfo.current.containerSize
    val density = LocalDensity.current.density
    val start = if (latitude != null && longitude != null) LatLon(latitude, longitude) else null

    var chosen by rememberSaveable { mutableStateOf(precision) }
    val cellMeters = chosen?.let { SharedPrecision.core.cellMeters(it.toUByte()) }
    val openingSpan = maxOf((cellMeters ?: 0.0) * 12, MIN_SPAN_METERS)

    // The camera, saved as the crosshair's place and the zoom.
    var opened by rememberSaveable { mutableStateOf(false) }
    var centerLatitude by rememberSaveable { mutableStateOf(start?.latitude) }
    var centerLongitude by rememberSaveable { mutableStateOf(start?.longitude) }
    var zoom by rememberSaveable { mutableDoubleStateOf(Double.NaN) }
    val initialCamera = remember {
        val saved = centerLatitude?.let { lat -> centerLongitude?.let { lon -> LatLon(lat, lon) } }
        when {
            saved != null && !zoom.isNaN() -> CameraSnapshot(saved, zoom)
            start != null -> CameraSnapshot(
                start,
                MapCamera.zoomForSpan(
                    openingSpan,
                    start.latitude,
                    MapViewport(window.width / density, window.height / density - FOOTER_ESTIMATE_DP),
                ),
            )
            else -> CameraSnapshot(WORLD, WORLD_ZOOM)
        }
    }
    val center = centerLatitude?.let { lat -> centerLongitude?.let { lon -> LatLon(lat, lon) } }
    // Where the crosshair came to rest: the one place spoken (§3.13), so a
    // pan or a flight is not read out frame by frame.
    var rest by remember { mutableStateOf(center) }

    val reading by viewModel.reading.collectAsStateWithLifecycle()
    val failed by viewModel.failed.collectAsStateWithLifecycle()
    val fix by viewModel.fix.collectAsStateWithLifecycle()
    val request by viewModel.request.collectAsStateWithLifecycle()
    val askers = rememberLocationAskers(host.preferences, { viewModel.grant.value }) {
        viewModel.locationAnswered()
        if (viewModel.grant.value != LocationGrant.None) viewModel.readPhone(openingSpan)
    }
    // Opening on the world: the phone's fix, only when already allowed.
    LaunchedEffect(Unit) {
        if (opened) return@LaunchedEffect
        opened = true
        if (start == null) viewModel.readIfAllowed(openingSpan)
    }

    // The cell under the crosshair, at most every few frames during a pan and always at rest.
    var square by remember { mutableStateOf<List<LatLon>?>(null) }
    var squaredAt by remember { mutableLongStateOf(0L) }
    fun follow(snapshot: CameraSnapshot, atRest: Boolean) {
        centerLatitude = snapshot.center.latitude
        centerLongitude = snapshot.center.longitude
        zoom = snapshot.zoom
        if (atRest) rest = snapshot.center
        val now = System.nanoTime()
        if (atRest || now - squaredAt > SQUARE_THROTTLE_NS) {
            squaredAt = now
            square = chosen?.let { cellSquare(snapshot.center, it) }
        }
    }
    LaunchedEffect(chosen) { center?.let { square = chosen?.let { p -> cellSquare(it, p) } } }

    FullScreenDialogScaffold(
        title = stringResource(R.string.picker_title),
        navigationIcon = R.drawable.ic_close,
        navigationDescription = stringResource(R.string.action_close),
        onNavigate = onClose,
        action = null,
        modifier = Modifier.testTag(Tags.PICKER),
        // The map takes the whole content area beside the rail (`large-screen-pages.svg` 7).
        fullWidth = true,
        iconActions = {
            val readingText = stringResource(R.string.picker_reading)
            IconButton(
                onClick = {
                    if (viewModel.grant.value == LocationGrant.None) askers.location.ask() else viewModel.readPhone(openingSpan)
                },
                enabled = !reading,
                modifier = Modifier
                    .semantics { if (reading) stateDescription = readingText }
                    .testTag(Tags.PICKER_MY_LOCATION),
            ) {
                if (reading) {
                    CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
                } else {
                    Icon(painterResource(R.drawable.ic_my_location), contentDescription = stringResource(R.string.picker_my_location))
                }
            }
        },
    ) { padding ->
        Column(Modifier.padding(padding).fillMaxSize()) {
            Box(Modifier.weight(1f).fillMaxWidth()) {
                UmshMap(
                    scene = MapScene(
                        pins = emptyList(),
                        cells = emptyList(),
                        radio = null,
                        square = square,
                        phone = fix?.let { PhoneDot(LatLon(it.latitudeDegrees, it.longitudeDegrees), it.accuracyMeters) },
                    ),
                    initialCamera = initialCamera,
                    request = request,
                    insets = MapInsets(),
                    settled = true,
                    description = stringResource(R.string.picker_map),
                    onCameraIdle = { follow(it, atRest = true) },
                    onCameraMove = { follow(it, atRest = false) },
                    onUserMove = {},
                    onRequestDone = viewModel::requestDone,
                    onPinClick = {},
                    onMapClick = {},
                    modifier = Modifier.fillMaxSize(),
                )
                Crosshair(Modifier.align(Alignment.Center))
                MapAttribution(Modifier.align(Alignment.BottomEnd).padding(end = 8.dp, bottom = 4.dp))
            }
            Footer(
                readout = readout(center, cellMeters, locale),
                spoken = readout(rest, cellMeters, locale),
                chosen = chosen.takeIf { precision != null },
                onChoose = { chosen = it },
                failed = failed,
                canUse = center != null,
                onUse = { center?.let { onChosen(it.latitude, MapCamera.normalizedLongitude(it.longitude), chosen) } },
            )
        }
    }
}

/** The readout, Cell, the failure line and Use this place, under the map. */
@Composable
private fun Footer(
    readout: String,
    spoken: String,
    chosen: Int?,
    onChoose: (Int) -> Unit,
    failed: Boolean,
    canUse: Boolean,
    onUse: () -> Unit,
) {
    Surface(color = MaterialTheme.colorScheme.surfaceContainer) {
        Column(
            Modifier.fillMaxWidth().navigationBarsPadding().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    readout,
                    style = MaterialTheme.typography.bodyLarge,
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier
                        .weight(1f)
                        .clearAndSetSemantics {
                            text = AnnotatedString(spoken)
                            liveRegion = LiveRegionMode.Polite
                        }
                        .testTag(Tags.PICKER_READOUT),
                )
                if (chosen != null) CellChoice(chosen, onChoose)
            }
            if (failed) {
                Text(
                    stringResource(R.string.picker_phone_failed),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.testTag(Tags.PICKER_FAILED),
                )
            }
            Button(onClick = onUse, enabled = canUse, modifier = Modifier.fillMaxWidth().testTag(Tags.PICKER_USE)) {
                Text(stringResource(R.string.picker_use))
            }
        }
    }
}

/** The crosshair's [place] at the digits [cellMeters] calls for; "finding" before there is one. */
@Composable
private fun readout(place: LatLon?, cellMeters: Double?, locale: java.util.Locale): String {
    if (place == null) return stringResource(R.string.picker_finding)
    val digits = CoordinateText.digits(cellMeters)
    return stringResource(
        R.string.picker_coordinates,
        ValueFormats.degrees(place.latitude, locale, digits),
        ValueFormats.degrees(MapCamera.normalizedLongitude(place.longitude), locale, digits),
    )
}

/** Cell: every precision the core accepts, coarsest first, by the cell's size. */
@Composable
private fun CellChoice(chosen: Int, onChoose: (Int) -> Unit) {
    val locale = EditorText.locale()
    var open by rememberSaveable { mutableStateOf(false) }
    val label = stringResource(R.string.picker_cell)
    val current = EditorText.cellSize(chosen, locale)
    Box {
        Column(
            Modifier
                .clickable(role = Role.DropdownList) { open = true }
                .padding(horizontal = 8.dp, vertical = 4.dp)
                .semantics(mergeDescendants = true) { stateDescription = current }
                .testTag(Tags.PICKER_CELL),
        ) {
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(current, style = MaterialTheme.typography.bodyLarge)
                Icon(painterResource(R.drawable.ic_arrow_drop_down), contentDescription = null)
            }
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            SharedPrecision.core.sizes.forEach { size ->
                val value = size.precision.toInt()
                DropdownMenuItem(
                    text = { Text(EditorText.cellSize(value, locale)) },
                    trailingIcon = if (value == chosen) {
                        { Icon(painterResource(R.drawable.ic_check), contentDescription = null) }
                    } else {
                        null
                    },
                    onClick = {
                        open = false
                        onChoose(value)
                    },
                    modifier = Modifier.testTag(Tags.pickerCell(value)),
                )
            }
        }
    }
}

/** The fixed crosshair in the accent: decorative, never in the way of a pan. */
@Composable
private fun Crosshair(modifier: Modifier) {
    val accent = MaterialTheme.colorScheme.primary
    val halo = Color.Black.copy(alpha = 0.35f)
    Canvas(modifier.size(36.dp)) {
        val middle = Offset(size.width / 2, size.height / 2)
        val radius = size.minDimension * 0.3f
        val reach = size.minDimension / 2
        listOf(halo to 4.dp.toPx(), accent to 2.dp.toPx()).forEach { (color, width) ->
            drawCircle(color, radius, middle, style = Stroke(width))
            drawLine(color, Offset(middle.x, 0f), Offset(middle.x, middle.y - radius * 0.5f), width)
            drawLine(color, Offset(middle.x, middle.y + radius * 0.5f), Offset(middle.x, reach * 2), width)
            drawLine(color, Offset(0f, middle.y), Offset(middle.x - radius * 0.5f, middle.y), width)
            drawLine(color, Offset(middle.x + radius * 0.5f, middle.y), Offset(reach * 2, middle.y), width)
        }
    }
}

/** The cell [center] falls in at [precision], as a closed ring; the core answers it (`location_cell_bounds`). */
private fun cellSquare(center: LatLon, precision: Int): List<LatLon>? {
    val cell = locationCellBounds(center.latitude, MapCamera.normalizedLongitude(center.longitude), precision.toUByte()) ?: return null
    return listOf(
        LatLon(cell.south, cell.west),
        LatLon(cell.south, cell.east),
        LatLon(cell.north, cell.east),
        LatLon(cell.north, cell.west),
        LatLon(cell.south, cell.west),
    )
}

/**
 * The picker's reads of this phone's position: one at a time, in this
 * ViewModel's scope so a rotation keeps it, each limited to 20 s
 * (`PositionSource`). A fix flies the camera to it and draws the dot.
 */
class PlacePickerViewModel(private val runtime: AppRuntime) : ViewModel() {
    val grant: StateFlow<LocationGrant> get() = runtime.locationGrant

    private val _reading = MutableStateFlow(false)
    val reading: StateFlow<Boolean> = _reading.asStateFlow()

    private val _failed = MutableStateFlow(false)

    /** The last read found nothing; shown only once a read was tried. */
    val failed: StateFlow<Boolean> = _failed.asStateFlow()

    private val _fix = MutableStateFlow<PhoneFix?>(null)
    val fix: StateFlow<PhoneFix?> = _fix.asStateFlow()

    private val _request = MutableStateFlow<CameraRequest?>(null)
    val request: StateFlow<CameraRequest?> = _request.asStateFlow()
    private var nextRequest = 1L

    fun locationAnswered() = runtime.refreshLocationGrant()

    /** On opening without a place: the phone's fix, only when location is already allowed (P4-D18). */
    fun readIfAllowed(spanMeters: Double) {
        runtime.refreshLocationGrant()
        if (grant.value != LocationGrant.None) readPhone(spanMeters)
    }

    fun readPhone(spanMeters: Double) {
        if (_reading.value) return
        _reading.value = true
        _failed.value = false
        viewModelScope.launch {
            val fix = try {
                runtime.phoneFixIfGranted()
            } finally {
                _reading.value = false
            }
            if (fix == null) {
                _failed.value = true
                return@launch
            }
            _fix.value = fix
            _request.value = CameraRequest.Focus(LatLon(fix.latitudeDegrees, fix.longitudeDegrees), spanMeters, nextRequest++)
        }
    }

    fun requestDone(id: Long) {
        if (_request.value?.id == id) _request.value = null
    }
}

/** Where a picker given nothing opens: the whole world (iOS's 20°N 0°E). */
private val WORLD = LatLon(20.0, 0.0)
private const val WORLD_ZOOM = 1.0

/** The least ground a picker opens on: enough to see where the place sits. */
private const val MIN_SPAN_METERS = 800.0

/** The bar and footer the map shares the screen with, for the opening zoom before it is measured. */
private const val FOOTER_ESTIMATE_DP = 240

/** How often the cell under a moving crosshair is worked out again. */
private const val SQUARE_THROTTLE_NS = 50_000_000L
