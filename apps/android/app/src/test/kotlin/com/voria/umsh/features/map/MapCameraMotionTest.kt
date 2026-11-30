package com.voria.umsh.features.map

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** A focus flies only while the system animates; Remove animations makes it jump (P5b). */
class MapCameraMotionTest {
    private val focus = CameraRequest.Focus(LatLon(44.05, -123.09), spanMeters = 2_000.0, id = 1)

    @Test
    fun aFocusFliesWhileTheSystemAnimates() {
        assertTrue(MapCamera.flies(focus) { true })
    }

    @Test
    fun aFocusJumpsUnderRemoveAnimations() {
        assertFalse(MapCamera.flies(focus) { false })
    }

    @Test
    fun aFocusAskedToJumpAndTheFirstFramingNeverFly() {
        assertFalse(MapCamera.flies(focus.copy(animate = false)) { true })
        val region = MapCamera.fitting(listOf(LatLon(44.0, -123.0)))!!
        assertFalse(MapCamera.flies(CameraRequest.Fit(region, id = 2)) { true })
    }
}
