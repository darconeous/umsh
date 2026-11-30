package com.voria.umsh.app

import org.junit.Assert.assertEquals
import org.junit.Test

/** The model this phone advertises (D27): a hinge makes a phone; otherwise 600 dp makes a tablet; decided once. */
class PlatformModelTest {
    @Test
    fun aDeviceWithAHingeIsAPhoneWhicheverScreenStartedIt() {
        assertEquals(PlatformModel.PHONE, PlatformModel.of(hasHinge = true, smallestWidthDp = 673))
        assertEquals(PlatformModel.PHONE, PlatformModel.of(hasHinge = true, smallestWidthDp = 360))
    }

    @Test
    fun withoutAHingeTheSmallestWidthDecides() {
        assertEquals(PlatformModel.TABLET, PlatformModel.of(hasHinge = false, smallestWidthDp = 600))
        assertEquals(PlatformModel.TABLET, PlatformModel.of(hasHinge = false, smallestWidthDp = 800))
        assertEquals(PlatformModel.PHONE, PlatformModel.of(hasHinge = false, smallestWidthDp = 599))
    }

    @Test
    fun theFirstReadHoldsForTheProcess() {
        var width = 800
        var reads = 0
        val model = PlatformModel(hasHinge = { false }, smallestWidthDp = { reads++; width })
        assertEquals(PlatformModel.TABLET, model.value)
        // A window that changes afterward (split screen, a desktop window) changes nothing.
        width = 400
        assertEquals(PlatformModel.TABLET, model.value)
        assertEquals(1, reads)
    }
}
