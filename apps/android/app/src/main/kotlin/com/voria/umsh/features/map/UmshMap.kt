package com.voria.umsh.features.map

import android.animation.ValueAnimator
import android.content.ComponentCallbacks2
import android.content.res.Configuration
import android.graphics.PointF
import android.graphics.RectF
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFontFamilyResolver
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.voria.umsh.BuildConfig
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.app.UmshApplication
import com.voria.umsh.designsystem.LocalFixedColors
import com.voria.umsh.models.MapNode
import com.voria.umsh.services.map.MapLibreInit
import com.voria.umsh.services.radio.RadioFix
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.maplibre.android.camera.CameraPosition
import org.maplibre.android.camera.CameraUpdateFactory
import org.maplibre.android.geometry.LatLng
import org.maplibre.android.maps.MapLibreMap
import org.maplibre.android.maps.MapLibreMapOptions
import org.maplibre.android.maps.MapView
import org.maplibre.android.maps.Style
import org.maplibre.android.style.expressions.Expression
import org.maplibre.android.style.layers.CircleLayer
import org.maplibre.android.style.layers.FillLayer
import org.maplibre.android.style.layers.LineLayer
import org.maplibre.android.style.layers.Property
import org.maplibre.android.style.layers.PropertyFactory
import org.maplibre.android.style.layers.SymbolLayer
import org.maplibre.android.style.sources.GeoJsonSource
import org.maplibre.geojson.Feature
import org.maplibre.geojson.FeatureCollection
import org.maplibre.geojson.Point
import org.maplibre.geojson.Polygon

/** One pin to draw. */
data class MapPin(val key: String, val position: LatLon, val spec: PinSpec)

/** A location cell to shade: a circle as wide as the cell. */
data class CellShade(val center: LatLon, val diameterMeters: Double)

/**
 * What the map draws of the app's own, apart from the basemap: the pins,
 * the cells and This radio. Plain values, built off the main thread from
 * the filtered nodes; [UmshMap] installs them whenever they change or a
 * style finishes loading.
 */
data class MapScene(
    val pins: List<MapPin>,
    val cells: List<CellShade>,
    val radio: LatLon?,
    /** A cell drawn as the square it is (the place picker's), as a closed ring. */
    val square: List<LatLon>? = null,
    /** This phone, as the place picker shows it: a dot with its accuracy circle. */
    val phone: PhoneDot? = null,
) {
    companion object {
        val EMPTY = MapScene(emptyList(), emptyList(), null)

        /** The filtered [nodes] as pins, the cells §2.5 draws, and the radio's fix with its cell from 100 m up. */
        fun of(nodes: List<MapNode>, selected: String?, fix: RadioFix?): MapScene {
            val pins = nodes.map { node ->
                MapPin(
                    node.key,
                    LatLon(node.latitude, node.longitude),
                    PinSpec(
                        hint = node.hint,
                        shape = MapNodes.shape(node),
                        favorite = node.isFavorite,
                        reported = node.isReported,
                        attributable = node.isAttributable,
                        selected = node.key == selected,
                    ),
                )
            }
            val cells = nodes.filter { MapNodes.drawsCell(it, it.key == selected) }
                .map { CellShade(LatLon(it.latitude, it.longitude), it.cellMeters!!) } +
                listOfNotNull(
                    fix?.cellMeters?.takeIf { it >= MapNodes.SELF_CELL_MIN_METERS }
                        ?.let { CellShade(LatLon(fix.latitude, fix.longitude), it) },
                )
            return MapScene(pins, cells, fix?.let { LatLon(it.latitude, it.longitude) })
        }
    }
}

/** This phone's position on the map, and how far off it may be. */
data class PhoneDot(val center: LatLon, val accuracyMeters: Double?)

/** A camera move asked of the map, made once (by [id]). */
sealed interface CameraRequest {
    val id: Long

    /** The first framing: every node and the radio. */
    data class Fit(val region: GeoRegion, override val id: Long) : CameraRequest

    /** A selected node: [spanMeters] across, flown to ([animate]) or moved to at once. */
    data class Focus(val center: LatLon, val spanMeters: Double, override val id: Long, val animate: Boolean = true) : CameraRequest
}

/** The map view's edges that something covers: the chips above and the sheet below. */
data class MapInsets(val top: Dp = 0.dp, val bottom: Dp = 0.dp, val start: Dp = 0.dp, val end: Dp = 0.dp)

/**
 * MapLibre's map in Compose (ADR 0008, P4-D25): one `MapView` in
 * TextureView mode, so it clips and composes under the sheet and the chips.
 *
 * **Lifecycle.** The view is created here and destroyed when this leaves
 * the composition, exactly once. The lifecycle owner is the Activity,
 * which stays resumed while the Map entry is disposed on a tab switch or
 * under a full-screen dialog, so the view is driven up to the owner's
 * state while composed and down from whatever state it reached when it
 * goes; mirroring the owner alone would leak the GL context. No saved
 * Bundle: the camera lives in the ViewModel ([initialCamera]).
 *
 * **Style loaded is the single install point:** every image, source and
 * layer is put back from [scene] whenever a style finishes loading. The
 * style is set only once [settled] (the entry's transition is over), so a
 * back gesture's peek never parses the style and glyphs.
 *
 * One node for TalkBack ([description]); pins are not in the tree (P4-D26).
 * MapLibre's own logo and attribution are off (our line instead, P4-D27).
 * Never inside a lazy list.
 */
@Composable
fun UmshMap(
    scene: MapScene,
    initialCamera: CameraSnapshot?,
    request: CameraRequest?,
    insets: MapInsets,
    settled: Boolean,
    description: String,
    onCameraIdle: (CameraSnapshot) -> Unit,
    onCameraMove: (CameraSnapshot) -> Unit,
    onUserMove: () -> Unit,
    onRequestDone: (Long) -> Unit,
    onPinClick: (String) -> Unit,
    onMapClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val app = context.applicationContext as UmshApplication
    val density = LocalDensity.current
    val layoutDirection = LocalLayoutDirection.current
    val dark = isSystemInDarkTheme()
    val colorScheme = MaterialTheme.colorScheme
    val caution = LocalFixedColors.current.caution
    val pinColors = remember(colorScheme, caution, dark) {
        PinColors(
            surface = colorScheme.surface,
            accent = colorScheme.primary,
            muted = colorScheme.onSurfaceVariant,
            favoriteStar = com.voria.umsh.designsystem.FixedColors.FavoriteStar,
            caution = caution,
            text = colorScheme.onSurface,
            dark = dark,
        )
    }
    val radioLabel = stringResource(R.string.map_this_radio)
    val insetsPx = rememberUpdatedState(insetsPx(insets, density, layoutDirection))

    val fontFamilyResolver = LocalFontFamilyResolver.current
    val bitmaps = remember(density, fontFamilyResolver) {
        PinBitmaps(
            context.applicationContext,
            Density(density.density, 1f),
            TextMeasurer(fontFamilyResolver, Density(density.density, 1f), LayoutDirection.Ltr, 0),
            labelDensity = density,
        )
    }
    // Pins and their collections are built off the main thread, one at a time.
    val drawing = remember { Dispatchers.Default.limitedParallelism(1) }

    val mapView = remember {
        MapLibreInit.ensure(context, app.mapNetwork)
        val options = MapLibreMapOptions.createFromAttributes(context)
            .textureMode(true)
            .logoEnabled(false)
            .attributionEnabled(false)
            .compassEnabled(true)
            .foregroundLoadColor(colorScheme.surfaceVariant.toArgb())
        // The snapshot is the view's own center, so it reopens exactly where it was whatever the insets are yet.
        initialCamera?.let { options.camera(position(it.center, it.zoom, it.bearing, DoubleArray(4))) }
        MapView(context, options).also { view ->
            view.onCreate(null)
            // Pins are not in the tree; the list is the accessible path (P4-D26).
            view.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
            MapDebug.created()
        }
    }

    // Down from whatever state the view reached, then destroyed: exactly once.
    val reached = remember { mutableIntStateOf(CREATED) }
    DisposableEffect(mapView) {
        val callbacks = object : ComponentCallbacks2 {
            override fun onConfigurationChanged(newConfig: Configuration) = Unit

            @Deprecated("Deprecated in Java")
            override fun onLowMemory() = mapView.onLowMemory()

            override fun onTrimMemory(level: Int) {
                if (level >= ComponentCallbacks2.TRIM_MEMORY_BACKGROUND) mapView.onLowMemory()
            }
        }
        context.registerComponentCallbacks(callbacks)
        onDispose {
            context.unregisterComponentCallbacks(callbacks)
            if (reached.intValue >= RESUMED) mapView.onPause()
            if (reached.intValue >= STARTED) mapView.onStop()
            mapView.onDestroy()
            reached.intValue = DESTROYED
            MapDebug.destroyed()
        }
    }
    // Up (and down) with the owner while composed.
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner, mapView) {
        fun follow(state: Lifecycle.State) {
            val target = when {
                state.isAtLeast(Lifecycle.State.RESUMED) -> RESUMED
                state.isAtLeast(Lifecycle.State.STARTED) -> STARTED
                else -> CREATED
            }
            if (reached.intValue == DESTROYED) return
            while (reached.intValue < target) {
                if (reached.intValue == CREATED) mapView.onStart() else mapView.onResume()
                reached.intValue++
            }
            while (reached.intValue > target) {
                if (reached.intValue == RESUMED) mapView.onPause() else mapView.onStop()
                reached.intValue--
            }
        }
        val observer = LifecycleEventObserver { owner, _ -> follow(owner.lifecycle.currentState) }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    var map by remember { mutableStateOf<MapLibreMap?>(null) }
    var style by remember { mutableStateOf<Style?>(null) }
    var styleLoads by remember { mutableIntStateOf(0) }
    var viewSize by remember { mutableStateOf(IntSize.Zero) }
    val installed = remember { Installed() }
    val onPinClickNow by rememberUpdatedState(onPinClick)
    val onMapClickNow by rememberUpdatedState(onMapClick)
    val onCameraIdleNow by rememberUpdatedState(onCameraIdle)
    val onCameraMoveNow by rememberUpdatedState(onCameraMove)
    val onUserMoveNow by rememberUpdatedState(onUserMove)

    DisposableEffect(mapView) {
        var alive = true
        mapView.getMapAsync { ready ->
            if (!alive) return@getMapAsync
            ready.uiSettings.apply {
                isLogoEnabled = false
                isAttributionEnabled = false
                isCompassEnabled = true
            }
            ready.addOnMapClickListener { point ->
                val screen = ready.projection.toScreenLocation(point)
                val slop = with(density) { TAP_SLOP.toPx() }
                val hit = ready.queryRenderedFeatures(
                    RectF(screen.x - slop, screen.y - slop, screen.x + slop, screen.y + slop),
                    PINS_LAYER,
                ).firstNotNullOfOrNull { it.getStringProperty(KEY) }
                if (hit != null) onPinClickNow(hit) else onMapClickNow()
                true
            }
            ready.addOnCameraMoveStartedListener { reason ->
                if (reason == MapLibreMap.OnCameraMoveStartedListener.REASON_API_GESTURE) onUserMoveNow()
            }
            ready.addOnCameraMoveListener { onCameraMoveNow(snapshot(ready, mapView)) }
            ready.addOnCameraIdleListener { onCameraIdleNow(snapshot(ready, mapView)) }
            onCameraMoveNow(snapshot(ready, mapView))
            map = ready
        }
        onDispose { alive = false }
    }

    // The style, once the entry has settled, and again whenever the appearance changes.
    var styleAllowed by remember { mutableStateOf(false) }
    LaunchedEffect(settled) { if (settled) styleAllowed = true }
    LaunchedEffect(map, dark, styleAllowed) {
        val ready = map ?: return@LaunchedEffect
        if (!styleAllowed) return@LaunchedEffect
        style = null
        ready.setStyle(Style.Builder().fromJson(app.mapStyles.styleJson(dark))) { loaded ->
            installBase(loaded, pinColors)
            installed.reset()
            styleLoads++
            style = loaded
        }
    }

    // Every pin, cell and the radio, from the scene: on each change and each style load.
    LaunchedEffect(style, scene, pinColors, radioLabel) {
        val loaded = style ?: return@LaunchedEffect
        val have = installed.images.toSet()
        val prepared = withContext(drawing) { prepare(scene, bitmaps, pinColors, radioLabel, have) }
        if (style !== loaded || !loaded.isFullyLoaded) return@LaunchedEffect
        install(loaded, prepared, installed)
    }

    // A camera move asked for, made once the map knows its size.
    LaunchedEffect(map, request?.id, viewSize) {
        val ready = map ?: return@LaunchedEffect
        val asked = request ?: return@LaunchedEffect
        if (viewSize == IntSize.Zero) return@LaunchedEffect
        // A frame, so the sheet's new resting height (a selection drops it) is the padding aimed inside.
        withFrameNanos { }
        val padding = insetsPx.value
        val viewport = MapViewport(
            widthDp = viewSize.width / density.density,
            heightDp = viewSize.height / density.density,
            topDp = (padding[1] / density.density).toFloat(),
            bottomDp = (padding[3] / density.density).toFloat(),
            startDp = (padding[0] / density.density).toFloat(),
            endDp = (padding[2] / density.density).toFloat(),
        )
        val bearing = ready.cameraPosition.bearing
        when (asked) {
            is CameraRequest.Fit -> ready.moveCamera(
                CameraUpdateFactory.newCameraPosition(
                    position(asked.region.center, MapCamera.zoomToFit(asked.region, viewport), bearing, padding),
                ),
            )
            is CameraRequest.Focus -> {
                val update = CameraUpdateFactory.newCameraPosition(
                    position(asked.center, MapCamera.zoomForSpan(asked.spanMeters, asked.center.latitude, viewport), bearing, padding),
                )
                if (MapCamera.flies(asked, ValueAnimator::areAnimatorsEnabled)) ready.animateCamera(update, FLY_MS) else ready.moveCamera(update)
            }
        }
        onRequestDone(asked.id)
    }

    if (BuildConfig.DEBUG) {
        DisposableEffect(map) {
            val ready = map ?: return@DisposableEffect onDispose { }
            val probe = object : MapDebug.Probe {
                override fun camera(): MapDebug.Camera {
                    val position = ready.cameraPosition
                    val padding = position.padding ?: DoubleArray(4)
                    return MapDebug.Camera(
                        LatLon(position.target!!.latitude, position.target!!.longitude),
                        position.zoom,
                        padding[1],
                        padding[3],
                    )
                }

                override fun screenPoint(point: LatLon): PointF =
                    ready.projection.toScreenLocation(LatLng(point.latitude, point.longitude))

                override fun viewSize(): Pair<Int, Int> = mapView.width to mapView.height

                override fun installed(): MapDebug.Installed {
                    val current = ready.style
                    return MapDebug.Installed(
                        styleLoads = styleLoads,
                        pinImages = installed.images.count { it.startsWith(PIN_PREFIX) && current?.getImage(it) != null },
                        pins = installed.pins,
                        selectedKey = installed.selectedKey,
                        selectedImagePresent = installed.selectedImage?.let { current?.getImage(it) != null } == true,
                        radioMarker = current?.getImage(RADIO_IMAGE) != null && installed.radio,
                    )
                }
            }
            MapDebug.probe = probe
            onDispose { if (MapDebug.probe === probe) MapDebug.probe = null }
        }
    }

    Box(
        modifier
            // The tag inside: a modifier after clearAndSetSemantics is a cleared descendant.
            .clearAndSetSemantics {
                contentDescription = description
                testTag = Tags.MAP_SURFACE
            },
    ) {
        AndroidView(
            // MapLibre makes its view focusable as the map starts, and a
            // focused ancestor hands focus to a descendant that becomes
            // focusable; before Android 13 the first Back would then only take
            // focus out of the map. Like TalkBack (P4-D26), focus stays out of
            // the map: the list is the way to its nodes.
            factory = { context ->
                FrameLayout(context).apply {
                    descendantFocusability = ViewGroup.FOCUS_BLOCK_DESCENDANTS
                    (mapView.parent as? ViewGroup)?.removeView(mapView)
                    addView(mapView, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
                }
            },
            modifier = Modifier.matchParentSize().onSizeChanged { viewSize = it },
        )
    }
}

/** The view's lifecycle states, in order. */
private const val CREATED = 0
private const val STARTED = 1
private const val RESUMED = 2
private const val DESTROYED = -1

private const val NODES_SOURCE = "umsh-nodes"
private const val PHONE_SOURCE = "umsh-phone"
private const val ACCURACY_SOURCE = "umsh-phone-accuracy"
private const val PHONE_LAYER = "umsh-phone"
private const val ACCURACY_LAYER = "umsh-phone-accuracy"
private const val CELLS_SOURCE = "umsh-cells"
private const val RADIO_SOURCE = "umsh-radio"
private const val PINS_LAYER = "umsh-pins"
private const val RADIO_LAYER = "umsh-radio"
private const val CELLS_FILL = "umsh-cells-fill"
private const val CELLS_LINE = "umsh-cells-line"
private const val RADIO_IMAGE = "umsh-radio"
private const val KEY = "key"
private const val ICON = "icon"
private const val ORDER = "order"
private val TAP_SLOP = 8.dp
private const val FLY_MS = 600

/** What this view's current style holds of the app's own. */
private class Installed {
    val images = HashSet<String>()
    var pins = 0
    var selectedKey: String? = null
    var selectedImage: String? = null
    var radio = false

    fun reset() {
        images.clear()
        pins = 0
        selectedKey = null
        selectedImage = null
        radio = false
    }
}

/** A scene ready to hand MapLibre: its collections, and the images the style does not have yet. */
private class Prepared(
    val nodes: FeatureCollection,
    val cells: FeatureCollection,
    val radio: FeatureCollection,
    val phone: FeatureCollection,
    val accuracy: FeatureCollection,
    val wanted: Set<String>,
    val newImages: Map<String, android.graphics.Bitmap>,
    val pins: Int,
    val selected: MapPin?,
    val selectedImage: String?,
)

private fun prepare(
    scene: MapScene,
    bitmaps: PinBitmaps,
    colors: PinColors,
    radioLabel: String,
    have: Set<String>,
): Prepared {
    val wanted = HashSet<String>()
    val newImages = HashMap<String, android.graphics.Bitmap>()
    var selectedImage: String? = null
    val features = scene.pins.mapIndexed { index, pin ->
        val id = bitmaps.imageId(pin.spec, colors)
        wanted += id
        if (id !in have && id !in newImages) newImages[id] = bitmaps.pin(pin.spec, colors)
        if (pin.spec.selected) selectedImage = id
        Feature.fromGeometry(Point.fromLngLat(pin.position.longitude, pin.position.latitude)).apply {
            addStringProperty(KEY, pin.key)
            addStringProperty(ICON, id)
            // The selected pin over every other; otherwise the list's order.
            addNumberProperty(ORDER, if (pin.spec.selected) Int.MAX_VALUE else scene.pins.size - index)
        }
    }
    if (scene.radio != null) {
        wanted += RADIO_IMAGE
        if (RADIO_IMAGE !in have) newImages[RADIO_IMAGE] = bitmaps.radioMarker(radioLabel, colors)
    }
    val cells = scene.cells.map { cell ->
        val ring = CellPolygons.circle(cell.center, cell.diameterMeters / 2).map { Point.fromLngLat(it.longitude, it.latitude) }
        Feature.fromGeometry(Polygon.fromLngLats(listOf(ring)))
    } + listOfNotNull(
        scene.square?.let { square -> Feature.fromGeometry(Polygon.fromLngLats(listOf(square.map { Point.fromLngLat(it.longitude, it.latitude) }))) },
    )
    val radio = listOfNotNull(scene.radio?.let { Feature.fromGeometry(Point.fromLngLat(it.longitude, it.latitude)) })
    val phone = listOfNotNull(scene.phone?.let { Feature.fromGeometry(Point.fromLngLat(it.center.longitude, it.center.latitude)) })
    val accuracy = listOfNotNull(
        scene.phone?.accuracyMeters?.takeIf { it > 0 }?.let { meters ->
            val ring = CellPolygons.circle(scene.phone.center, meters).map { Point.fromLngLat(it.longitude, it.latitude) }
            Feature.fromGeometry(Polygon.fromLngLats(listOf(ring)))
        },
    )
    return Prepared(
        nodes = FeatureCollection.fromFeatures(features),
        cells = FeatureCollection.fromFeatures(cells),
        radio = FeatureCollection.fromFeatures(radio),
        phone = FeatureCollection.fromFeatures(phone),
        accuracy = FeatureCollection.fromFeatures(accuracy),
        wanted = wanted,
        newImages = newImages,
        pins = features.size,
        selected = scene.pins.firstOrNull { it.spec.selected },
        selectedImage = selectedImage,
    )
}

/** The app's sources and layers, empty, over the basemap: once per style load. */
private fun installBase(style: Style, colors: PinColors) {
    val accent = colors.accent.toArgb()
    style.addSource(GeoJsonSource(CELLS_SOURCE))
    style.addSource(GeoJsonSource(RADIO_SOURCE))
    style.addSource(GeoJsonSource(NODES_SOURCE))
    style.addSource(GeoJsonSource(ACCURACY_SOURCE))
    style.addSource(GeoJsonSource(PHONE_SOURCE))
    style.addLayer(
        FillLayer(CELLS_FILL, CELLS_SOURCE).withProperties(
            PropertyFactory.fillColor(accent),
            PropertyFactory.fillOpacity(0.12f),
        ),
    )
    style.addLayer(
        LineLayer(CELLS_LINE, CELLS_SOURCE).withProperties(
            PropertyFactory.lineColor(accent),
            PropertyFactory.lineOpacity(0.45f),
            PropertyFactory.lineWidth(1f),
        ),
    )
    // This phone: our own dot and accuracy circle, never MapLibre's location component (one location source).
    style.addLayer(
        FillLayer(ACCURACY_LAYER, ACCURACY_SOURCE).withProperties(
            PropertyFactory.fillColor(accent),
            PropertyFactory.fillOpacity(0.10f),
        ),
    )
    style.addLayer(
        CircleLayer(PHONE_LAYER, PHONE_SOURCE).withProperties(
            PropertyFactory.circleColor(accent),
            PropertyFactory.circleRadius(6f),
            PropertyFactory.circleStrokeColor(colors.surface.toArgb()),
            PropertyFactory.circleStrokeWidth(2f),
        ),
    )
    style.addLayer(
        SymbolLayer(RADIO_LAYER, RADIO_SOURCE).withProperties(
            PropertyFactory.iconImage(RADIO_IMAGE),
            PropertyFactory.iconAllowOverlap(true),
            PropertyFactory.iconIgnorePlacement(true),
        ),
    )
    style.addLayer(
        SymbolLayer(PINS_LAYER, NODES_SOURCE).withProperties(
            PropertyFactory.iconImage(Expression.get(ICON)),
            PropertyFactory.iconAnchor(Property.ICON_ANCHOR_BOTTOM),
            PropertyFactory.iconAllowOverlap(true),
            PropertyFactory.iconIgnorePlacement(true),
            PropertyFactory.symbolSortKey(Expression.get(ORDER)),
        ),
    )
}

/** Hands a prepared scene to the style: new images first, then the sources, then stale images out. */
private fun install(style: Style, prepared: Prepared, installed: Installed) {
    if (prepared.newImages.isNotEmpty()) style.addImages(HashMap(prepared.newImages))
    installed.images += prepared.newImages.keys
    style.getSourceAs<GeoJsonSource>(CELLS_SOURCE)?.setGeoJson(prepared.cells)
    style.getSourceAs<GeoJsonSource>(RADIO_SOURCE)?.setGeoJson(prepared.radio)
    style.getSourceAs<GeoJsonSource>(PHONE_SOURCE)?.setGeoJson(prepared.phone)
    style.getSourceAs<GeoJsonSource>(ACCURACY_SOURCE)?.setGeoJson(prepared.accuracy)
    style.getSourceAs<GeoJsonSource>(NODES_SOURCE)?.setGeoJson(prepared.nodes)
    val stale = installed.images - prepared.wanted
    stale.forEach(style::removeImage)
    installed.images -= stale
    installed.pins = prepared.pins
    installed.selectedKey = prepared.selected?.key
    installed.selectedImage = prepared.selectedImage
    installed.radio = RADIO_IMAGE in prepared.wanted
}

/** A camera position aimed inside [padding] (left, top, right, bottom, px). */
private fun position(center: LatLon, zoom: Double, bearing: Double, padding: DoubleArray): CameraPosition =
    CameraPosition.Builder()
        .target(LatLng(center.latitude, center.longitude))
        .zoom(zoom)
        .bearing(bearing)
        .padding(padding)
        .build()

/**
 * Where the camera rests, as the point at the view's center rather than its
 * padded target: the padding follows the sheet and the chips, which a new
 * view has not measured yet when it opens.
 */
private fun snapshot(map: MapLibreMap, view: View): CameraSnapshot {
    val position = map.cameraPosition
    val center = if (view.width > 0 && view.height > 0) {
        map.projection.fromScreenLocation(PointF(view.width / 2f, view.height / 2f))
    } else {
        position.target ?: LatLng(0.0, 0.0)
    }
    return CameraSnapshot(LatLon(center.latitude, MapCamera.normalizedLongitude(center.longitude)), position.zoom, position.bearing)
}

/** [insets] as MapLibre's padding: left, top, right, bottom, in pixels. */
private fun insetsPx(insets: MapInsets, density: Density, direction: LayoutDirection): DoubleArray = with(density) {
    val start = insets.start.toPx().toDouble()
    val end = insets.end.toPx().toDouble()
    val (left, right) = if (direction == LayoutDirection.Ltr) start to end else end to start
    doubleArrayOf(left, insets.top.toPx().toDouble(), right, insets.bottom.toPx().toDouble())
}
