package com.voria.umsh.app

import android.app.LocaleManager
import android.content.Context
import android.content.res.Configuration
import android.graphics.Bitmap
import android.os.Build
import android.os.LocaleList
import android.os.ParcelFileDescriptor
import android.util.DisplayMetrics
import androidx.compose.material3.adaptive.WindowAdaptiveInfo
import androidx.compose.ui.test.junit4.AndroidComposeTestRule
import androidx.compose.ui.test.junit4.ComposeTestRule
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import java.io.File
import java.util.Locale
import kotlin.math.roundToInt
import org.junit.Assume.assumeTrue
import org.junit.rules.TestRule
import org.junit.runner.Description
import org.junit.runners.model.Statement

/**
 * Screenshots for the build and audit reports, by board. Off unless the run
 * passes `-e shots <suffix>` (the suffix names the device's appearance, light
 * or dark); then the rule also reads
 * - `-e locale <tag>`: the app's language (Android 13 and up; below, the
 *   test is skipped, so no English shot carries a pseudolocale's name);
 * - `-e fontScale <x>`: the system font scale;
 * - `-e window phone|tablet|medium|fold|landscape`: the screen's size in dp
 *   (`wm size`), and the window a test that pins one takes ([pinned]).
 *   Without it the window is the device's own, bucketed by its size
 *   ([ShotWindow.of]), and the screen is left as it is;
 * - `-e a11y 1`: the Accessibility Test Framework's results at each shot,
 *   written beside it as JSON; they never fail the run.
 *
 * Order it first, before [FreshHostRule] and the compose rule, so the app
 * starts in the requested configuration: it resets font scale and the app's
 * languages, applies the request, and waits until the app's resources show
 * it. It puts the screen back after. Files are named from the configuration
 * the app reports: `<board>-<suffix>.png` at the defaults, so English files
 * keep their names, and otherwise `<board>-<suffix>[-<window>]` then
 * `-<locale>-fs<percent>` and `-dpi<density>` where they differ.
 *
 * With [always] the rule takes shots with no `-e shots` too, named
 * `<board>.png`, for a run that is itself the reason to look.
 */
class ShotRule(private val always: Boolean = false) : TestRule {
    private val arguments get() = InstrumentationRegistry.getArguments()
    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val context: Context get() = instrumentation.targetContext

    /** The appearance suffix, or null when shots are off. */
    val suffix: String? get() = arguments.getString("shots")

    /** Shots are taken in this run. */
    val enabled: Boolean get() = always || suffix != null

    private val locale: String? get() = arguments.getString("locale")
    private val fontScale: Float? get() = arguments.getString("fontScale")?.toFloat()
    private val a11y: Boolean get() = arguments.getString("a11y") == "1"

    /** The window the run asked for with `-e window`, which the rule sets; null to take the device's own. */
    private val requested: ShotWindow? get() = arguments.getString("window")?.let(ShotWindow::of)

    /** The run's window: the one asked for, or the device's own by its size. */
    val window: ShotWindow get() = requested ?: ShotWindow.of(context.applicationContext.resources.configuration)

    /**
     * What a test that pins its window should pin: on a shots run, the run's
     * window (so a tablet's shots are drawn as a tablet's), or [default] for
     * a phone; with shots off, always [default].
     */
    fun pinned(default: WindowAdaptiveInfo): WindowAdaptiveInfo = if (suffix == null) default else window.adaptive ?: default

    /** Skips the test unless the run's window is one of [windows]. */
    fun assumeWindow(vararg windows: ShotWindow) = assumeTrue("-e window ${windows.joinToString("|") { it.argument }}", window in windows)

    override fun apply(base: Statement, description: Description): Statement = object : Statement() {
        override fun evaluate() {
            if (suffix == null) return base.evaluate()
            if (locale != null) assumeTrue("per-app languages need Android 13", Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU)
            reset()
            try {
                fontScale?.let { shell("settings put system font_scale $it") }
                locale?.let { setLocales(it) }
                requested?.apply(::shell)
                awaitConfiguration()
                base.evaluate()
            } finally {
                requested?.restore(::shell)
                reset()
            }
        }
    }

    private fun reset() {
        shell("settings put system font_scale 1.0")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) setLocales("")
    }

    /** Through the app's own LocaleManager, as a language picker would set it. */
    private fun setLocales(tags: String) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        context.getSystemService(LocaleManager::class.java).applicationLocales = LocaleList.forLanguageTags(tags)
    }

    /** Until the app's resources show the request (font scale, language, width), or fail. */
    private fun awaitConfiguration() {
        val deadline = System.currentTimeMillis() + CONFIGURATION_MS
        while (true) {
            val configuration = context.applicationContext.resources.configuration
            val scaled = fontScale?.let { kotlin.math.abs(configuration.fontScale - it) < 0.01f } ?: true
            val spoken = locale?.let { configuration.locales[0].toLanguageTag() == Locale.forLanguageTag(it).toLanguageTag() } ?: true
            // Within a system bar's width: a bar at the side narrows the window.
            val sized = requested?.widthDp?.let { kotlin.math.abs(configuration.screenWidthDp - it) <= BAR_DP } ?: true
            if (scaled && spoken && sized) return
            check(System.currentTimeMillis() < deadline) {
                "the app's configuration never showed the request: fontScale ${configuration.fontScale}, " +
                    "locale ${configuration.locales[0].toLanguageTag()}, width ${configuration.screenWidthDp} dp"
            }
            Thread.sleep(POLL_MS)
        }
    }

    /** The file name for [board], from what the app's configuration reports now. */
    fun fileName(board: String): String {
        val configuration = context.applicationContext.resources.configuration
        val parts = mutableListOf(board)
        suffix?.let { parts += it }
        if (window != ShotWindow.Phone) parts += window.argument
        if (locale != null || kotlin.math.abs(configuration.fontScale - 1f) >= 0.01f) {
            parts += configuration.locales[0].toLanguageTag()
            parts += "fs${(configuration.fontScale * 100).roundToInt()}"
        }
        // Display size, which the run sets itself; a window sets its own density.
        if (window == ShotWindow.Phone && configuration.densityDpi != DisplayMetrics.DENSITY_DEVICE_STABLE) {
            parts += "dpi${configuration.densityDpi}"
        }
        return parts.joinToString("-")
    }

    private val directory: File get() = File(context.getExternalFilesDir(null), "shots").apply { mkdirs() }

    /**
     * [board] once [compose] is idle and [settleMs] has passed: the accessibility
     * results first (with `-e a11y 1`), then the screen, then, with [tree], the
     * accessibility tree as UI Automator dumps it.
     */
    fun take(board: String, compose: ComposeTestRule, settleMs: Long = SETTLE_MS, tree: Boolean = false) {
        if (!enabled) return
        compose.waitForIdle()
        Thread.sleep(settleMs)
        // The checks need an activity's rule; an empty rule's run has none to check.
        if (a11y && compose is AndroidComposeTestRule<*, *>) {
            A11yValidator.writeResults(compose, File(directory, "${fileName(board)}-a11y.json"))
        }
        capture(board)
        if (tree) UiDevice.getInstance(instrumentation).dumpWindowHierarchy(File(directory, "${fileName(board)}.xml"))
    }

    /** The screen as it is now, with no wait: for a page outside the app, such as the notification shade. */
    fun capture(board: String) {
        if (!enabled) return
        val bitmap = instrumentation.uiAutomation.takeScreenshot() ?: return
        File(directory, "${fileName(board)}.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    private fun shell(command: String): String =
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command))
            .use { it.readBytes().decodeToString() }

    private companion object {
        const val SETTLE_MS = 800L
        const val CONFIGURATION_MS = 10_000L
        const val POLL_MS = 100L
        const val BAR_DP = 64
    }
}

/**
 * The screens a shot run can ask for. A size other than the phone's own is
 * set with `wm size` at 320 dpi; where the emulator caps the override at
 * twice its panel (api31's 320 × 640), at 80 dpi, as [TabletScreen] does.
 */
enum class ShotWindow(val argument: String, val widthDp: Int?, val heightDp: Int?) {
    /** A compact screen: the device's own, untouched. */
    Phone("phone", null, null),
    Tablet("tablet", 1280, 800),
    Medium("medium", 701, 841),

    /** A fold's inner screen; tests that pin a window get [TestWindows.FoldFlat]. */
    Fold("fold", 841, 701),
    Landscape("landscape", 914, 411),
    ;

    /** What a test that pins its window takes for this run. */
    val adaptive: WindowAdaptiveInfo?
        get() = when (this) {
            Phone -> null
            Tablet -> TestWindows.Tablet
            Medium -> TestWindows.Medium
            Fold -> TestWindows.FoldFlat
            Landscape -> TestWindows.LandscapePhone
        }

    fun apply(shell: (String) -> String) {
        val width = widthDp ?: return
        val height = heightDp ?: return
        shell("wm size ${width * 2}x${height * 2}")
        shell("wm density 320")
        if (!shell("wm size").contains("Override size: ${width * 2}x${height * 2}")) {
            shell("wm size ${width / 2}x${height / 2}")
            shell("wm density 80")
        }
    }

    fun restore(shell: (String) -> String) {
        if (widthDp == null) return
        shell("wm size reset")
        shell("wm density reset")
    }

    companion object {
        fun of(argument: String): ShotWindow =
            entries.firstOrNull { it.argument == argument } ?: error("-e window $argument: not one of ${entries.map { it.argument }}")

        /**
         * The device's own screen by its size class: expanded width is a
         * tablet (or a phone on its side, when the height is compact), medium
         * width a fold or a small tablet, the rest a phone.
         */
        fun of(configuration: Configuration): ShotWindow {
            val width = configuration.screenWidthDp
            val height = configuration.screenHeightDp
            return when {
                width >= EXPANDED_DP && height < COMPACT_HEIGHT_DP -> Landscape
                width >= EXPANDED_DP -> Tablet
                width >= MEDIUM_DP && height < COMPACT_HEIGHT_DP -> Landscape
                width >= MEDIUM_DP -> Medium
                else -> Phone
            }
        }

        private const val MEDIUM_DP = 600
        private const val EXPANDED_DP = 840
        private const val COMPACT_HEIGHT_DP = 480
    }
}
