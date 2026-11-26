package com.voria.umsh.features.map

import kotlin.math.asin
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.sin

/**
 * The shapes the map shades for location cells, as closed rings of
 * points. A node's cell is drawn as a circle as wide as the cell (iOS
 * draws `MapCircle(radius: cellMeters / 2)`); geodesic, so it stays a
 * circle on the ground at any latitude.
 */
object CellPolygons {
    /** Ring vertices: enough that the edge never shows a corner at any zoom it is drawn at. */
    const val VERTICES = 64

    private const val EARTH_RADIUS_METERS = 6_371_008.8

    /** A closed ring (first point repeated last) [radiusMeters] around [center]. */
    fun circle(center: LatLon, radiusMeters: Double, vertices: Int = VERTICES): List<LatLon> {
        val angular = radiusMeters / EARTH_RADIUS_METERS
        val phi1 = Math.toRadians(center.latitude)
        val lambda1 = Math.toRadians(center.longitude)
        val ring = (0 until vertices).map { index ->
            val bearing = 2 * Math.PI * index / vertices
            val phi2 = asin(sin(phi1) * cos(angular) + cos(phi1) * sin(angular) * cos(bearing))
            val lambda2 = lambda1 + atan2(sin(bearing) * sin(angular) * cos(phi1), cos(angular) - sin(phi1) * sin(phi2))
            // Unwrapped rather than normalized: a circle across ±180° stays one ring.
            LatLon(Math.toDegrees(phi2), Math.toDegrees(lambda2))
        }
        return ring + ring.first()
    }
}
