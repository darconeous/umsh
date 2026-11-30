package com.voria.umsh.app

import android.os.ParcelFileDescriptor
import androidx.compose.material3.adaptive.HingeInfo
import androidx.compose.material3.adaptive.Posture
import androidx.compose.material3.adaptive.WindowAdaptiveInfo
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.geometry.Rect
import androidx.test.platform.app.InstrumentationRegistry
import androidx.window.core.layout.WindowSizeClass

/**
 * Windows a test pins through `LocalWindowOverride`, so a layout test runs
 * the same whatever display, orientation or size the device has.
 */
object TestWindows {
    // First: the windows below are built from them as the object starts.
    private val WIDTH_BREAKPOINTS = listOf(0, 600, 840)
    private val HEIGHT_BREAKPOINTS = listOf(0, 480, 900)

    /** Narrower than 600 dp: the bottom bar, one page at a time. */
    val Phone = WindowAdaptiveInfo(WindowSizeClass(minWidthDp = 0, minHeightDp = 0), Posture())

    /** 840 dp and wider: the rail, and a list beside its detail. */
    val Tablet = WindowAdaptiveInfo(WindowSizeClass(minWidthDp = 840, minHeightDp = 480), Posture())

    /** 701 × 841 dp: the rail, one pane at a time (a small tablet upright, a fold's inner screen turned). */
    val Medium = window(701, 841)

    /** 914 × 411 dp: a phone on its side, expanded width but compact height. */
    val LandscapePhone = window(914, 411)

    /** 841 × 701 dp, open flat, with a vertical hinge down the middle that does not split the screen. */
    val FoldFlat: WindowAdaptiveInfo get() = fold(separating = false)

    /** The same fold half-open like a book: the hinge splits the screen in two. */
    val FoldBook: WindowAdaptiveInfo get() = fold(separating = true)

    /** The size class a window of this size falls in: each side at its breakpoint, as the platform buckets it. */
    private fun window(widthDp: Int, heightDp: Int, posture: Posture = Posture()): WindowAdaptiveInfo {
        val width = WIDTH_BREAKPOINTS.last { widthDp >= it }
        val height = HEIGHT_BREAKPOINTS.last { heightDp >= it }
        return WindowAdaptiveInfo(WindowSizeClass(minWidthDp = width, minHeightDp = height), posture)
    }

    /** The hinge is a line at the window's middle, in pixels, as the platform reports one. */
    private fun fold(separating: Boolean): WindowAdaptiveInfo {
        val density = InstrumentationRegistry.getInstrumentation().targetContext.resources.displayMetrics.density
        val middle = FOLD_WIDTH_DP / 2f * density
        val hinge = HingeInfo(
            bounds = Rect(middle, 0f, middle, FOLD_HEIGHT_DP * density),
            isFlat = !separating,
            isVertical = true,
            isSeparating = separating,
            isOccluding = false,
        )
        return window(FOLD_WIDTH_DP, FOLD_HEIGHT_DP, Posture(isTabletop = false, hingeList = listOf(hinge)))
    }

    private const val FOLD_WIDTH_DP = 841
    private const val FOLD_HEIGHT_DP = 701
}

/**
 * A window a test can change while the content stays composed: provide
 * [current] through `LocalWindowOverride` and call [switchWindow], as a fold
 * opening or a window resizing does, with no recreation.
 */
class SwitchableWindow(initial: WindowAdaptiveInfo) {
    var current: WindowAdaptiveInfo by mutableStateOf(initial)
        private set

    fun switchWindow(to: WindowAdaptiveInfo) {
        current = to
    }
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
