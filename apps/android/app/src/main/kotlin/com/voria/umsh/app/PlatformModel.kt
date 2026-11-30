package com.voria.umsh.app

/**
 * The platform model this phone advertises (`docs/hardware/platforms.json`):
 * Android phone or Android tablet. Decided once per process (D27), at its
 * first read, so a foldable opened or closed while the app runs never
 * changes what it calls itself: a device with a hinge is a phone whichever
 * screen started it; any other is a tablet from a 600 dp smallest width.
 */
class PlatformModel(hasHinge: () -> Boolean, smallestWidthDp: () -> Int) {
    val value: UShort by lazy { of(hasHinge(), smallestWidthDp()) }

    companion object {
        const val PHONE: UShort = 65026u
        const val TABLET: UShort = 65027u
        const val TABLET_WIDTH_DP = 600

        fun of(hasHinge: Boolean, smallestWidthDp: Int): UShort = when {
            hasHinge -> PHONE
            smallestWidthDp >= TABLET_WIDTH_DP -> TABLET
            else -> PHONE
        }
    }
}
