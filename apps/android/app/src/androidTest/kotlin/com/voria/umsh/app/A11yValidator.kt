package com.voria.umsh.app

import android.view.View
import android.view.ViewGroup
import android.view.inspector.WindowInspector
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.isRoot
import androidx.compose.ui.test.junit4.AndroidComposeTestRule
import androidx.compose.ui.test.junit4.accessibility.disableAccessibilityChecks
import androidx.compose.ui.test.junit4.accessibility.enableAccessibilityChecks
import androidx.compose.ui.test.tryPerformAccessibilityChecks
import com.google.android.apps.common.testing.accessibility.framework.AccessibilityCheckResult.AccessibilityCheckResultType
import com.google.android.apps.common.testing.accessibility.framework.AccessibilityViewCheckResult
import com.google.android.apps.common.testing.accessibility.framework.integrations.espresso.AccessibilityValidator
import java.io.File
import java.util.Locale
import org.hamcrest.BaseMatcher
import org.hamcrest.Description
import org.json.JSONArray
import org.json.JSONObject

/**
 * The Accessibility Test Framework, as the app's tests run it: every check
 * of the latest preset from each window's root, with the suppressions below.
 *
 * A suppression names a test tag (the node or any ancestor carries it) or a
 * view class, and the checks it covers, never a position, with its reason.
 * ATF reports a Compose node by its place on the screen, so a result is
 * joined to its node's tags through the semantics tree under the same point.
 */
object A11yValidator {
    // First: the suppressions below read them as the object starts.
    private const val TOUCH_TARGET = "TouchTargetSizeCheck"
    private const val TEXT_CONTRAST = "TextContrastCheck"

    /** Every check (compared by identity). */
    private val ALL = emptySet<String>()

    class Suppression(val tag: String?, val className: String?, val checks: Set<String>, val reason: String)

    val suppressions = listOf(
        Suppression(
            Tags.MAP_ATTRIBUTION, null, setOf(TOUCH_TARGET, TEXT_CONTRAST),
            "The attribution links are inline text, as the map data's terms ask (P4b R1-4); they sit over the map's tiles.",
        ),
        Suppression(
            Tags.MAP_SCALE, null, setOf(TEXT_CONTRAST),
            "Text over map tiles: what lies under it is the map's own drawing, which ATF reads as a background.",
        ),
        Suppression(
            null, "org.maplibre.android.maps.MapView", ALL,
            "The map's own view: MapLibre draws it in GL, with nothing for accessibility; the app's node list is the accessible form.",
        ),
        Suppression(
            Tags.REACTION_CHIPS, null, setOf(TOUCH_TARGET),
            "32 dp reaction chips are accepted (P5-D17): WCAG 2.5.8 passes, and the message's actions reach them.",
        ),
        Suppression(
            Tags.MEMBER_AVATAR, null, setOf(TOUCH_TARGET),
            "The 28 dp channel member avatar is accepted (P5-D17): the message's actions open the member too.",
        ),
    )

    /** Checks ATF ran and found nothing to say about are left out; these are what a reader needs. */
    private val reported = setOf(AccessibilityCheckResultType.ERROR, AccessibilityCheckResultType.WARNING)

    /**
     * The results for every window [compose] holds, written to [file] as JSON,
     * suppressed ones with their reason. Nothing throws.
     */
    fun writeResults(compose: AndroidComposeTestRule<*, *>, file: File) {
        val results = mutableListOf<AccessibilityViewCheckResult>()
        val validator = AccessibilityValidator()
            .setRunChecksFromRootView(true)
            // Null: no result type throws; every one is reported.
            .setThrowExceptionFor(null)
            .addCheckListener { _, found -> results += found }
        compose.enableAccessibilityChecks(validator)
        try {
            compose.onAllNodes(isRoot(), useUnmergedTree = true).tryPerformAccessibilityChecks()
        } finally {
            compose.disableAccessibilityChecks()
        }
        val reportedResults = results.filter { it.type in reported }
        // The semantics trees are read on the main thread, where ATF ran.
        val tags = mutableMapOf<AccessibilityViewCheckResult, Set<String>>()
        compose.runOnUiThread { reportedResults.forEach { tags[it] = tagsOf(it) } }
        val array = JSONArray()
        for (result in reportedResults) {
            val element = result.element
            val bounds = element?.boundsInScreen
            val nodeTags = tags[result].orEmpty()
            val entry = JSONObject()
                .put("check", checkName(result))
                .put("type", result.type.name)
                .put("message", result.getMessage(Locale.US).toString())
                .put("class", element?.className?.toString())
                .put("text", element?.text?.toString())
                .put("description", element?.contentDescription?.toString())
                .put("tags", JSONArray(nodeTags.toList()))
                .put("bounds", bounds?.let { JSONArray(listOf(it.left, it.top, it.right, it.bottom)) })
            suppression(result, nodeTags)?.let { entry.put("suppressed", it.reason) }
            array.put(entry)
        }
        file.writeText(array.toString(2))
    }

    /**
     * Turns the checks on for every action [compose] performs, throwing on
     * any error not suppressed: the standing guard a test class keeps.
     */
    fun enableThrowing(compose: AndroidComposeTestRule<*, *>) {
        val validator = AccessibilityValidator()
            .setRunChecksFromRootView(true)
            .setThrowExceptionFor(AccessibilityCheckResultType.ERROR)
            .setSuppressingResultMatcher(
                object : BaseMatcher<AccessibilityViewCheckResult>() {
                    // On the main thread, where ATF runs its checks.
                    override fun matches(item: Any?): Boolean {
                        val result = item as? AccessibilityViewCheckResult ?: return false
                        return suppression(result, tagsOf(result)) != null
                    }

                    override fun describeTo(description: Description) {
                        description.appendText("a result the app's suppressions cover")
                    }
                },
            )
        compose.enableAccessibilityChecks(validator)
    }

    private fun checkName(result: AccessibilityViewCheckResult): String =
        (result.accessibilityHierarchyCheck ?: result.sourceCheckClass).simpleName

    private fun suppression(result: AccessibilityViewCheckResult, tags: Set<String>): Suppression? {
        val check = checkName(result)
        val className = result.element?.className?.toString()
        return suppressions.firstOrNull { rule ->
            (rule.checks === ALL || check in rule.checks) &&
                ((rule.tag != null && rule.tag in tags) || (rule.className != null && rule.className == className))
        }
    }

    /**
     * The tags of the node [result] reports, and of its ancestors: every node
     * whose bounds hold the center of the result's bounds on the screen, in
     * the semantics trees of the Compose roots in the topmost of the app's
     * windows that holds that point, so a dialog, sheet or menu never takes
     * the tags of what it covers, nor the screen under it theirs. ATF
     * gives a Compose node no view and no name, only its place (the rule
     * still matches by tag). The center, not the exact bounds: ATF reports a
     * node's touch bounds, which Compose may widen or clip, and a chip's
     * ring is outside its semantics. Call it on the main thread.
     */
    private fun tagsOf(result: AccessibilityViewCheckResult): Set<String> {
        val bounds = result.element?.boundsInScreen ?: return emptySet()
        val x = (bounds.left + bounds.right) / 2f
        val y = (bounds.top + bounds.bottom) / 2f
        val found = mutableSetOf<String>()
        fun walk(node: SemanticsNode, root: Boolean) {
            val position = node.positionOnScreen
            val holds = x >= position.x && x <= position.x + node.size.width &&
                y >= position.y && y <= position.y + node.size.height
            if (!holds && !root) return
            if (holds) node.config.getOrNull(SemanticsProperties.TestTag)?.let { found += it }
            node.children.forEach { walk(it, root = false) }
        }
        val window = topmostWindowAt(x, y) ?: return found
        composeRoots(window).forEach { walk(it.semanticsOwner.unmergedRootSemanticsNode, root = true) }
        return found
    }

    /**
     * The app's topmost shown window whose bounds hold ([x], [y]): the
     * window manager lists a process's windows in the order they were added,
     * so a dialog, sheet or popup comes after the screen it covers.
     */
    private fun topmostWindowAt(x: Float, y: Float): View? = WindowInspector.getGlobalWindowViews().lastOrNull { view ->
        if (!view.isShown) return@lastOrNull false
        val origin = IntArray(2).also(view::getLocationOnScreen)
        x >= origin[0] && x <= origin[0] + view.width && y >= origin[1] && y <= origin[1] + view.height
    }

    /** Every Compose root in [window]. */
    private fun composeRoots(window: View): List<ViewRootForTest> {
        val roots = mutableListOf<ViewRootForTest>()
        fun collect(view: View) {
            if (view is ViewRootForTest) roots += view
            if (view is ViewGroup) for (i in 0 until view.childCount) collect(view.getChildAt(i))
        }
        collect(window)
        return roots
    }
}
