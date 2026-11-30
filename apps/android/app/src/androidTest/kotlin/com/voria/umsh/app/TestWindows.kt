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
import org.junit.Assume.assumeTrue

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
    fun use(block: () -> Unit) = TestScreen.use("2560x1600", 320, fallback = "640x400" to 80, block = block)
}

/**
 * The emulator's screen at a fold's inner size, 841 × 701 dp
 * (1682 × 1402 px at 320 dpi), for a test pinning [TestWindows.FoldFlat]
 * or [TestWindows.FoldBook], whose hinge is drawn in this screen's pixels.
 * Skipped where the override is capped below it (api31).
 */
object FoldScreen {
    fun use(block: () -> Unit) = TestScreen.use("1682x1402", 320, fallback = null, block = block)
}

/** A `wm size` and `wm density` for the length of a test, put back after. */
object TestScreen {
    private const val SCREEN_MS = 2_000L

    /** A shell command run as the test's automation, and what it printed. */
    fun run(command: String): String {
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        return ParcelFileDescriptor.AutoCloseInputStream(automation.executeShellCommand(command)).use { it.readBytes().decodeToString() }
    }

    /** The screen at [size] in place, at the density [use] set: no recreation when the orientation stays. */
    fun resize(size: String) {
        run("wm size $size")
        Thread.sleep(SCREEN_MS)
    }

    fun use(size: String, density: Int, fallback: Pair<String, Int>?, block: () -> Unit) {
        try {
            run("wm size $size")
            run("wm density $density")
            if (!run("wm size").contains("Override size: $size")) {
                assumeTrue("wm size $size is beyond this screen", fallback != null)
                run("wm size ${fallback!!.first}")
                run("wm density ${fallback.second}")
            }
            Thread.sleep(SCREEN_MS)
            block()
        } finally {
            run("wm size reset")
            run("wm density reset")
            Thread.sleep(SCREEN_MS)
        }
    }
}
