package com.voria.umsh.features.map

import android.content.ComponentCallbacks2
import android.content.Context
import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.os.Handler
import android.os.Looper
import android.util.LruCache
import androidx.annotation.MainThread
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFontFamilyResolver
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.testTag
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.app.UmshApplication
import com.voria.umsh.designsystem.FixedColors
import com.voria.umsh.designsystem.LocalFixedColors
import com.voria.umsh.designsystem.LocalTimeFormatting
import com.voria.umsh.models.MapNode
import com.voria.umsh.services.format.TimeFormatting
import com.voria.umsh.services.location.LocationText
import com.voria.umsh.services.map.MapLibreInit
import java.time.Instant
import java.util.Locale
import kotlin.coroutines.resume
import kotlin.math.max
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.maplibre.android.camera.CameraPosition
import org.maplibre.android.geometry.LatLng
import org.maplibre.android.maps.Style
import org.maplibre.android.snapshotter.MapSnapshotter

/**
 * Where a node says it is (`peer-page.svg` 1–2; iOS `PeerMapCard`): a
 * still picture of its pin and cell, and when this phone heard it and how
 * wide the cell is. A [MapSnapshotter] image, never a live map in a
 * scrolling page; the pin and the cell are drawn onto it by the map's own
 * [PinBitmaps], so it looks as it does on the Map tab. A surface-variant
 * box stands in while it renders. Tapping it is Show on map ([onShowOnMap]).
 * TalkBack reads one item, "Show on map", with the caption as its value.
 */
@Composable
fun PeerMapCard(
    node: MapNode,
    /** When this phone heard the advertisement that placed it; null for an imported one. */
    heardAt: Instant?,
    now: Instant,
    onShowOnMap: (() -> Unit)?,
    modifier: Modifier = Modifier,
) {
    val format = LocalTimeFormatting.current
    val locale = LocalConfiguration.current.locales[0]
    val caption = caption(node, heardAt, now, format, locale)
    val label = stringResource(R.string.map_show_on_map)
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        shape = MaterialTheme.shapes.large,
        modifier = modifier
            .fillMaxWidth()
            .then(if (onShowOnMap != null) Modifier.clickable(role = Role.Button, onClick = onShowOnMap) else Modifier)
            // The tag inside: a modifier after clearAndSetSemantics is a cleared descendant.
            .clearAndSetSemantics {
                contentDescription = label
                caption?.let { stateDescription = it }
                testTag = Tags.PEER_MAP_CARD
            },
    ) {
        Column {
            BoxWithConstraints(Modifier.fillMaxWidth().height(CARD_MAP_HEIGHT)) {
                Snapshot(node, maxWidth, CARD_MAP_HEIGHT)
                Text(
                    stringResource(R.string.peer_map_credit),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier
                        .align(Alignment.BottomEnd)
                        .padding(6.dp)
                        .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.75f), RoundedCornerShape(4.dp))
                        .padding(horizontal = 4.dp, vertical = 1.dp),
                )
            }
            caption?.let {
                Text(
                    it,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                )
            }
        }
    }
}

/** The map picture, or the placeholder while it renders. */
@Composable
private fun Snapshot(node: MapNode, width: Dp, height: Dp) {
    val context = LocalContext.current
    val app = context.applicationContext as UmshApplication
    val density = LocalDensity.current
    val dark = isSystemInDarkTheme()
    val colorScheme = MaterialTheme.colorScheme
    val caution = LocalFixedColors.current.caution
    val colors = remember(colorScheme, caution, dark) {
        PinColors(
            surface = colorScheme.surface,
            accent = colorScheme.primary,
            muted = colorScheme.onSurfaceVariant,
            favoriteStar = FixedColors.FavoriteStar,
            caution = caution,
            text = colorScheme.onSurface,
            dark = dark,
        )
    }
    val fontFamilyResolver = LocalFontFamilyResolver.current
    val bitmaps = remember(density, fontFamilyResolver) {
        PinBitmaps(
            context.applicationContext,
            Density(density.density, 1f),
            TextMeasurer(fontFamilyResolver, Density(density.density, 1f), LayoutDirection.Ltr, 0),
        )
    }
    val spec = PinSpec(
        hint = node.hint,
        shape = MapNodes.shape(node),
        favorite = node.isFavorite,
        reported = node.isReported,
        attributable = node.isAttributable,
        selected = false,
    )
    val key = PeerMapSnapshots.Key(
        address = node.peer?.address ?: node.key,
        latitude = node.latitude,
        longitude = node.longitude,
        cellMeters = node.cellMeters,
        widthPx = with(density) { width.roundToPx() },
        heightPx = with(density) { height.roundToPx() },
        pin = spec,
        colors = colors,
    )
    var picture by remember(key) { mutableStateOf(PeerMapSnapshots.cached(key)) }
    LaunchedEffect(key) {
        if (picture != null) {
            MapDebug.cardShown()
            return@LaunchedEffect
        }
        if (key.widthPx <= 0 || key.heightPx <= 0) return@LaunchedEffect
        val span = max((node.cellMeters ?: 0.0) * CELL_SPANS, MIN_SPAN_METERS)
        val zoom = MapCamera.zoomForSpan(span, node.latitude, MapViewport(width.value, height.value))
        MapLibreInit.ensure(context, app.mapNetwork)
        val options = MapSnapshotter.Options(width.value.toInt().coerceAtLeast(1), height.value.toInt().coerceAtLeast(1))
            .withStyleBuilder(Style.Builder().fromJson(app.mapStyles.styleJson(dark)))
            .withCameraPosition(CameraPosition.Builder().target(LatLng(node.latitude, node.longitude)).zoom(zoom).build())
            .withPixelRatio(density.density)
            .withLogo(false)
            .withAttribution(false)
        val base = PeerMapSnapshots.take(context, options) ?: return@LaunchedEffect
        val drawn = withContext(Dispatchers.Default) {
            overlay(base, node, spec, zoom, density.density, bitmaps, colors)
        }
        PeerMapSnapshots.put(context, key, drawn)
        picture = drawn
        MapDebug.cardShown()
    }
    val shown = picture
    if (shown == null) {
        Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.surfaceVariant))
    } else {
        Image(shown.asImageBitmap(), contentDescription = null, contentScale = ContentScale.Crop, modifier = Modifier.fillMaxSize())
    }
}

/**
 * The node drawn onto the basemap: its cell as the Map tab shades a
 * selected one, then its pin with the tip at the center, where the
 * camera put the node.
 */
private fun overlay(base: Bitmap, node: MapNode, spec: PinSpec, zoom: Double, pixelRatio: Float, bitmaps: PinBitmaps, colors: PinColors): Bitmap {
    val picture = base.copy(Bitmap.Config.ARGB_8888, true)
    val canvas = Canvas(picture)
    val centerX = picture.width / 2f
    val centerY = picture.height / 2f
    node.cellMeters?.let { cell ->
        val radius = (cell / 2 / MapCamera.metersPerDp(zoom, node.latitude) * pixelRatio).toFloat()
        val accent = colors.accent.toArgb()
        canvas.drawCircle(centerX, centerY, radius, Paint(Paint.ANTI_ALIAS_FLAG).apply { color = accent; alpha = CELL_FILL_ALPHA })
        canvas.drawCircle(
            centerX,
            centerY,
            radius,
            Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = accent
                alpha = CELL_LINE_ALPHA
                style = Paint.Style.STROKE
                strokeWidth = pixelRatio
            },
        )
    }
    val pin = bitmaps.pin(spec, colors)
    canvas.drawBitmap(pin, centerX - pin.width / 2f, centerY - pin.height, null)
    return picture
}

/** "10:21 AM · within 38 m" (a date and time when not today), "Within 38 m", the time, or nothing (iOS's four). */
@Composable
private fun caption(node: MapNode, heardAt: Instant?, now: Instant, format: TimeFormatting, locale: Locale): String? {
    val time = heardAt?.let { at ->
        if (at.atZone(format.zone).toLocalDate() == now.atZone(format.zone).toLocalDate()) format.timeOfDay(at) else format.monthDayTime(at)
    }
    val size = node.cellMeters?.let { LocationText.cellSize(it, locale) }
    return when {
        time != null && size != null -> stringResource(R.string.peer_map_caption, time, size)
        size != null -> stringResource(R.string.peer_map_within, size)
        else -> time
    }
}

/**
 * The peer cards' snapshots: one rendering at a time (a newer card waits
 * for the older), and the drawn pictures in a cache bounded in bytes,
 * dropped when the system asks for memory back. Everything on the main
 * thread.
 */
internal object PeerMapSnapshots {
    /**
     * What a picture depends on: the node's place, the card's size, the pin
     * drawn on it (role, favorite, verified) and the theme's colors, which
     * change with the wallpaper as well as with dark mode.
     */
    data class Key(
        val address: String,
        val latitude: Double,
        val longitude: Double,
        val cellMeters: Double?,
        val widthPx: Int,
        val heightPx: Int,
        val pin: PinSpec,
        val colors: PinColors,
    )

    private val cache = object : LruCache<Key, Bitmap>(MIN_CACHE_BYTES) {
        override fun sizeOf(key: Key, value: Bitmap) = value.byteCount
    }

    /** One rendering at a time; a newer card waits its turn rather than ending another's. */
    private val turn = Mutex()
    private var listening = false
    private val main = Handler(Looper.getMainLooper())

    fun cached(key: Key): Bitmap? = cache.get(key)

    @MainThread
    fun put(context: Context, key: Key, picture: Bitmap) {
        listen(context)
        // A full-width card on a large screen is several MB: grow to hold a few of them,
        // or putting one would evict every other picture and then itself.
        val wanted = picture.byteCount.toLong() * CARDS_KEPT
        if (wanted > cache.maxSize()) cache.resize(wanted.coerceAtMost(Int.MAX_VALUE.toLong()).toInt())
        cache.put(key, picture)
    }

    /**
     * The basemap [options] describe, or null when the snapshotter failed.
     * A card that leaves composition cancels its own rendering, which frees
     * the turn for the next.
     */
    @MainThread
    suspend fun take(context: Context, options: MapSnapshotter.Options): Bitmap? = turn.withLock {
        suspendCancellableCoroutine { continuation ->
            val snapshotter = MapSnapshotter(context.applicationContext, options)
            var done = false
            val finish: (Bitmap?) -> Unit = { picture ->
                if (!done) {
                    done = true
                    continuation.resume(picture)
                }
            }
            snapshotter.start({ snapshot -> finish(snapshot.bitmap) }, { _ -> finish(null) })
            continuation.invokeOnCancellation {
                main.post {
                    done = true
                    snapshotter.cancel()
                }
            }
        }
    }

    private fun listen(context: Context) {
        if (listening) return
        listening = true
        context.applicationContext.registerComponentCallbacks(
            object : ComponentCallbacks2 {
                override fun onConfigurationChanged(newConfig: Configuration) = Unit

                @Deprecated("Deprecated in Java")
                override fun onLowMemory() = cache.evictAll()

                // As the live map: not at UI_HIDDEN, which every trip to the background sends.
                override fun onTrimMemory(level: Int) {
                    if (level >= ComponentCallbacks2.TRIM_MEMORY_BACKGROUND) cache.evictAll()
                }
            },
        )
    }

    /** The cache's floor; it grows to [CARDS_KEPT] of the largest picture put. */
    private const val MIN_CACHE_BYTES = 4 * 1024 * 1024

    /** Pictures kept at the largest size seen. */
    private const val CARDS_KEPT = 4
}

/** The card's map: as tall as iOS's. */
private val CARD_MAP_HEIGHT = 150.dp

/** The view holds the cell three times over ... */
private const val CELL_SPANS = 3.0

/** ... and never less than 2 km, so a precise fix shows more than one street. */
private const val MIN_SPAN_METERS = 2_000.0

/** The Map tab's cell shading: 12 % fill, 45 % outline. */
private const val CELL_FILL_ALPHA = 31
private const val CELL_LINE_ALPHA = 115
