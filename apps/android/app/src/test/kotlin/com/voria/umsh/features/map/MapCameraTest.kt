package com.voria.umsh.features.map

import kotlin.math.abs
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The camera's rules: first framing, the antimeridian, focus span and the zoom that fits the part the sheet leaves. */
class MapCameraTest {
    @Test
    fun fitsWithRoomAndAMinimumSpan() {
        assertNull(MapCamera.fitting(emptyList()))
        val region = MapCamera.fitting(listOf(LatLon(38.0, -120.0), LatLon(39.0, -121.0)))!!
        assertEquals(LatLon(38.5, -120.5), region.center)
        assertEquals(1.4, region.latitudeSpan, 1e-9)
        assertEquals(1.4, region.longitudeSpan, 1e-9)
        val one = MapCamera.fitting(listOf(LatLon(38.9, -120.1)))!!
        assertEquals(0.01, one.latitudeSpan, 1e-12)
        assertEquals(0.01, one.longitudeSpan, 1e-12)
    }

    @Test
    fun theAntimeridianIsCrossedNotCircled() {
        val region = MapCamera.fitting(listOf(LatLon(-17.0, 179.0), LatLon(-18.0, -179.0)))!!
        assertEquals(2.8, region.longitudeSpan, 1e-9)
        assertEquals(180.0, abs(region.center.longitude), 1e-9)
        // Three points around the world's back: the widest gap decides.
        val pacific = MapCamera.fitting(listOf(LatLon(0.0, 170.0), LatLon(0.0, -170.0), LatLon(0.0, 178.0)))!!
        assertEquals(28.0, pacific.longitudeSpan, 1e-9)
        assertEquals(-180.0, pacific.center.longitude, 1e-9)
        // Spread around the whole world: capped at 360.
        val world = MapCamera.fitting(listOf(LatLon(0.0, 0.0), LatLon(0.0, 120.0), LatLon(0.0, -120.0)))!!
        assertEquals(336.0, world.longitudeSpan, 1e-9)
    }

    @Test
    fun focusSpanIsTheCellOrFourHundredMetersFourTimes() {
        assertEquals(1600.0, MapCamera.focusSpanMeters(null), 0.0)
        assertEquals(1600.0, MapCamera.focusSpanMeters(38.0), 0.0)
        assertEquals(40_000.0, MapCamera.focusSpanMeters(10_000.0), 0.0)
    }

    @Test
    fun zoomFitsTheVisiblePartOnly() {
        val viewport = MapViewport(widthDp = 400f, heightDp = 800f, topDp = 56f, bottomDp = 360f)
        val span = 1600.0
        val zoom = MapCamera.zoomForSpan(span, 38.9, viewport)
        // At that zoom the span fills the shorter visible side (384 dp tall vs 400 wide).
        assertEquals(384.0, span / MapCamera.metersPerDp(zoom, 38.9), 1e-6)
        // Less room, a wider view.
        assertTrue(MapCamera.zoomForSpan(span, 38.9, viewport.copy(bottomDp = 700f)) < zoom)

        val region = GeoRegion(LatLon(0.0, 0.0), latitudeSpan = 1.0, longitudeSpan = 1.0)
        val fit = MapCamera.zoomToFit(region, MapViewport(512f, 512f))
        assertEquals(Math.log(360.0) / Math.log(2.0), fit, 0.01)
        assertEquals(MapCamera.MIN_ZOOM, MapCamera.zoomToFit(region, MapViewport(100f, 100f, bottomDp = 200f)), 0.0)
    }

    @Test
    fun longitudesNormalize() {
        assertEquals(-180.0, MapCamera.normalizedLongitude(180.0), 0.0)
        assertEquals(-170.0, MapCamera.normalizedLongitude(190.0), 1e-9)
        assertEquals(170.0, MapCamera.normalizedLongitude(-190.0), 1e-9)
    }
}
