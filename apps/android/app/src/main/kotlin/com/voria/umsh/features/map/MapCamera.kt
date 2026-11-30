package com.voria.umsh.features.map

import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.ln
import kotlin.math.log2
import kotlin.math.max
import kotlin.math.min
import kotlin.math.tan

/** A point on the map, in degrees: the app's own, so the camera's rules test on the JVM. */
data class LatLon(val latitude: Double, val longitude: Double)

/** A region to show: its center and how many degrees it spans each way. */
data class GeoRegion(val center: LatLon, val latitudeSpan: Double, val longitudeSpan: Double)

/** Where the camera rests: kept by the map's ViewModel across tab switches, so a new map view opens where the old one was. */
data class CameraSnapshot(val center: LatLon, val zoom: Double, val bearing: Double = 0.0)

/**
 * The part of the map view nothing covers, in dp: the view less the chips
 * above and the sheet below it (or the side sheet beside it).
 */
data class MapViewport(
    val widthDp: Float,
    val heightDp: Float,
    val topDp: Float = 0f,
    val bottomDp: Float = 0f,
    val startDp: Float = 0f,
    val endDp: Float = 0f,
) {
    val visibleWidthDp: Float get() = widthDp - startDp - endDp
    val visibleHeightDp: Float get() = heightDp - topDp - bottomDp
    val isUsable: Boolean get() = visibleWidthDp > 0f && visibleHeightDp > 0f
}

/**
 * The camera's rules (iOS `NodeMapView`'s), in plain numbers: the first
 * framing, a node's focus, and the zoom that fits either into the part of
 * the map the sheet leaves. MapLibre's zoom is in 512 dp tiles.
 */
object MapCamera {
    /** MapLibre's tile size in dp: zoom 0 shows the world 512 dp wide. */
    const val TILE_DP = 512.0

    /**
     * Whether [request] flies the camera rather than moving it at once: a
     * focus asked to animate, and only while the system animates (Remove
     * animations, or an animator scale of 0, makes it jump, as Compose's
     * own motion does). [animatorsEnabled] is `ValueAnimator.areAnimatorsEnabled`.
     */
    fun flies(request: CameraRequest, animatorsEnabled: () -> Boolean): Boolean =
        request is CameraRequest.Focus && request.animate && animatorsEnabled()

    /** The Earth's equatorial circumference, in meters, on the Web Mercator sphere. */
    private const val EQUATOR_METERS = 40_075_016.686

    /** MapLibre's deepest zoom, and the shallowest worth framing. */
    const val MAX_ZOOM = 20.0
    const val MIN_ZOOM = 0.0

    /** Web Mercator's latitude limit. */
    private const val MAX_LATITUDE = 85.051_128_779_806_59

    /**
     * A region holding every point, with room around the edges (×1.4, at
     * least 0.01°). Longitude lives on a circle: the arc that holds
     * everyone is the complement of the widest empty gap between them, so
     * nodes at 179° and −179° are two degrees apart, not 358.
     */
    fun fitting(points: List<LatLon>): GeoRegion? {
        if (points.isEmpty()) return null
        val minLatitude = points.minOf { it.latitude }
        val maxLatitude = points.maxOf { it.latitude }
        val longitudes = points.map { it.longitude }.sorted()
        var gapStart = longitudes.last()
        var gapWidth = longitudes.first() + 360 - gapStart
        for (index in 1 until longitudes.size) {
            val previous = longitudes[index - 1]
            val next = longitudes[index]
            if (next - previous > gapWidth) {
                gapStart = previous
                gapWidth = next - previous
            }
        }
        val arcStart = gapStart + gapWidth
        val arcWidth = 360 - gapWidth
        val centerLongitude = normalizedLongitude(arcStart + arcWidth / 2)
        return GeoRegion(
            center = LatLon((minLatitude + maxLatitude) / 2, centerLongitude),
            latitudeSpan = ((maxLatitude - minLatitude) * PADDING).coerceIn(MIN_SPAN, 180.0),
            longitudeSpan = (arcWidth * PADDING).coerceIn(MIN_SPAN, 360.0),
        )
    }

    /** How wide a focus on a node is: its cell, never less than 400 m, four times over. */
    fun focusSpanMeters(cellMeters: Double?): Double = max(cellMeters ?: 0.0, 400.0) * 4

    /** Meters one dp covers at [zoom] and [latitude]. */
    fun metersPerDp(zoom: Double, latitude: Double): Double =
        EQUATOR_METERS * cos(Math.toRadians(latitude.coerceIn(-MAX_LATITUDE, MAX_LATITUDE))) /
            (TILE_DP * Math.pow(2.0, zoom))

    /** The zoom at which [region] fits [viewport]'s visible part. */
    fun zoomToFit(region: GeoRegion, viewport: MapViewport): Double {
        if (!viewport.isUsable) return MIN_ZOOM
        val byWidth = log2(viewport.visibleWidthDp * 360.0 / (TILE_DP * region.longitudeSpan))
        val north = (region.center.latitude + region.latitudeSpan / 2).coerceIn(-MAX_LATITUDE, MAX_LATITUDE)
        val south = (region.center.latitude - region.latitudeSpan / 2).coerceIn(-MAX_LATITUDE, MAX_LATITUDE)
        val mercator = max(mercatorY(north) - mercatorY(south), 1e-12)
        val byHeight = log2(viewport.visibleHeightDp * 2 * PI / (TILE_DP * mercator))
        return min(byWidth, byHeight).coerceIn(MIN_ZOOM, MAX_ZOOM)
    }

    /** The zoom at which [spanMeters] fits the shorter side of [viewport]'s visible part, at [latitude]. */
    fun zoomForSpan(spanMeters: Double, latitude: Double, viewport: MapViewport): Double {
        if (!viewport.isUsable || spanMeters <= 0) return MIN_ZOOM
        val side = min(viewport.visibleWidthDp, viewport.visibleHeightDp).toDouble()
        val zoom = log2(EQUATOR_METERS * cos(Math.toRadians(latitude.coerceIn(-MAX_LATITUDE, MAX_LATITUDE))) * side / (TILE_DP * spanMeters))
        return zoom.coerceIn(MIN_ZOOM, MAX_ZOOM)
    }

    /** [longitude] in −180…180. */
    fun normalizedLongitude(longitude: Double): Double {
        var value = (longitude + 180) % 360
        if (value < 0) value += 360
        return value - 180
    }

    private fun mercatorY(latitude: Double): Double = ln(tan(PI / 4 + Math.toRadians(latitude) / 2))

    private const val PADDING = 1.4
    private const val MIN_SPAN = 0.01
}
