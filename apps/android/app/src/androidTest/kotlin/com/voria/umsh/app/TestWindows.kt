package com.voria.umsh.app

import androidx.compose.material3.adaptive.Posture
import androidx.compose.material3.adaptive.WindowAdaptiveInfo
import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry
import androidx.window.core.layout.WindowSizeClass

/**
 * Windows a test pins through `LocalWindowOverride`, so a layout test runs
 * the same whatever display, orientation or size the device has.
 */
object TestWindows {
    /** Narrower than 600 dp: the bottom bar, one page at a time. */
    val Phone = WindowAdaptiveInfo(WindowSizeClass(minWidthDp = 0, minHeightDp = 0), Posture())

    /** 840 dp and wider: the rail, and a list beside its detail. */
    val Tablet = WindowAdaptiveInfo(WindowSizeClass(minWidthDp = 840, minHeightDp = 480), Posture())
}

/**
 * The emulator's screen at 1280 × 800 dp for a test, and back after:
 * 2560 × 1600 px at 320 dpi, or, where the override is capped at twice
 * the panel (api31's 320 × 640 panel), 640 × 400 px at 80 dpi.
 */
object TabletScreen {
    private const val SCREEN_MS = 2_000L

    fun use(block: () -> Unit) {
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        fun run(command: String): String =
            ParcelFileDescriptor.AutoCloseInputStream(automation.executeShellCommand(command)).use { it.readBytes().decodeToString() }
        run("wm size 2560x1600")
        run("wm density 320")
        if (!run("wm size").contains("Override size: 2560x1600")) {
            run("wm size 640x400")
            run("wm density 80")
        }
        try {
            Thread.sleep(SCREEN_MS)
            block()
        } finally {
            run("wm size reset")
            run("wm density reset")
            Thread.sleep(SCREEN_MS)
        }
    }
}
