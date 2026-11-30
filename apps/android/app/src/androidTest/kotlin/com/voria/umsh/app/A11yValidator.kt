package com.voria.umsh.app

import android.view.View
import android.view.inspector.WindowInspector
import androidx.compose.ui.test.isRoot
import androidx.compose.ui.test.junit4.AndroidComposeTestRule
import androidx.compose.ui.test.junit4.accessibility.disableAccessibilityChecks
import androidx.compose.ui.test.junit4.accessibility.enableAccessibilityChecks
import androidx.compose.ui.test.tryPerformAccessibilityChecks
import com.google.android.apps.common.testing.accessibility.framework.AccessibilityCheckResult.AccessibilityCheckResultType
import com.google.android.apps.common.testing.accessibility.framework.AccessibilityViewCheckResult
import com.google.android.apps.common.testing.accessibility.framework.integrations.espresso.AccessibilityValidator
import com.google.android.apps.common.testing.accessibility.framework.uielement.ViewHierarchyElement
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
 * ATF reads a Compose node's test tag itself, so a result is joined to the
 * tags of the node it reports and of that node's ancestors in ATF's own
 * hierarchy: no geometry, and no window to guess.
 */
object A11yValidator {
    // First: the suppressions below read them as the object starts.
    private const val TOUCH_TARGET = "TouchTargetSizeCheck"
    private const val TEXT_CONTRAST = "TextContrastCheck"
    private const val DUPLICATE_SPEAKABLE = "DuplicateSpeakableTextCheck"

    /** Every check (compared by identity). */
    private val ALL = emptySet<String>()

    /**
     * A tag, a view class, or a library's own label (by its string
     * resource's name, read in the window's language) picks the node. A
     * keyed tag's [tagPrefix] matches only the reported node's own tag, never
     * an ancestor's, so it covers that node and not the controls inside it.
     */
    class Suppression(
        val tag: String?,
        val className: String?,
        val checks: Set<String>,
        val reason: String,
        val libraryLabel: String? = null,
        val tagPrefix: String? = null,
    )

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
        Suppression(
            null, null, setOf(TOUCH_TARGET),
            "A message with one line is its line's height, 40 to 44 dp, as a long-press target; accepted with batch 6b (P5-D17): WCAG 2.5.8 passes, and its actions reach the message menu.",
            tagPrefix = Tags.message(""),
        ),
        *listOf(Tags.NAV_CONVERSATIONS, Tags.NAV_PEERS, Tags.NAV_MAP, Tags.NAV_SETTINGS).map { tag ->
            Suppression(
                tag, null, setOf(DUPLICATE_SPEAKABLE),
                "A destination's label is also the title of the page it shows; TalkBack reads the bar as tabs and the title as a heading.",
            )
        }.toTypedArray(),
        Suppression(
            Tags.BANNER_ACTION, null, setOf(DUPLICATE_SPEAKABLE),
            "Two banners can both offer Details; each banner's title, read first, says which.",
        ),
        Suppression(
            Tags.SHEET_DRAG_HANDLE, null, setOf(TOUCH_TARGET),
            "Material's sheet handle, 32 dp wide as Material draws it: a swipe anywhere on the sheet and Back do what it does, and it carries the sheet's expand and close actions.",
        ),
        Suppression(
            null, null, setOf(TOUCH_TARGET),
            "Material's sheet scrim where it shows only behind the navigation bar: Back, Esc and a swipe close the sheet.",
            libraryLabel = "close_sheet",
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
        val array = JSONArray()
        for (result in reportedResults) {
            val element = result.element
            val bounds = element?.boundsInScreen
            val nodeTags = tagsOf(result)
            val entry = JSONObject()
                .put("check", checkName(result))
                .put("type", result.type.name)
                .put("message", result.getMessage(Locale.US).toString())
                .put("class", element?.className?.toString())
                .put("text", element?.text?.toString())
                .put("description", element?.contentDescription?.toString())
                .put("tag", nodeTags.own)
                .put("tags", JSONArray(nodeTags.all.toList()))
                .put("bounds", bounds?.let { JSONArray(listOf(it.left, it.top, it.right, it.bottom)) })
            // The library's label is read from the window's resources, on the main thread.
            var rule: Suppression? = null
            compose.runOnUiThread { rule = suppression(result, nodeTags) }
            rule?.let { entry.put("suppressed", it.reason) }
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

    private fun suppression(result: AccessibilityViewCheckResult, tags: NodeTags): Suppression? {
        val check = checkName(result)
        val className = result.element?.className?.toString()
        val description = result.element?.contentDescription?.toString()
        return suppressions.firstOrNull { rule ->
            (rule.checks === ALL || check in rule.checks) &&
                (
                    (rule.tag != null && rule.tag in tags.all) ||
                        (rule.tagPrefix != null && tags.own?.startsWith(rule.tagPrefix) == true) ||
                        (rule.className != null && rule.className == className) ||
                        (rule.libraryLabel != null && description != null && description == libraryLabel(result, rule.libraryLabel))
                    )
        }
    }

    /**
     * A library's own label [name] as the window [result] sits in reads it,
     * so a pseudolocale's label matches too. Null when there is no such
     * string. On the main thread.
     */
    private fun libraryLabel(result: AccessibilityViewCheckResult, name: String): String? {
        val bounds = result.element?.boundsInScreen ?: return null
        val window = topmostWindowAt((bounds.left + bounds.right) / 2f, (bounds.top + bounds.bottom) / 2f) ?: return null
        val resources = window.context.resources
        @Suppress("DiscouragedApi") // A library's private string, found by name.
        val id = resources.getIdentifier(name, "string", window.context.packageName)
        return if (id == 0) null else resources.getString(id)
    }

    /**
     * The reported node's own test tag; and every tag that names it: its own,
     * its ancestors', and those of nodes inside it that fill exactly its box.
     */
    private class NodeTags(val own: String?, val all: Set<String>)

    /**
     * The tags of the node [result] reports and of its ancestors, as ATF
     * read them: Compose gives each node's test tag to accessibility as extra
     * data, and ATF keeps it on the element. A node inside a sheet, dialog or
     * menu has that window's ancestors only, whatever lies under it on the
     * screen, and an offset the library applies after a tag moves nothing.
     *
     * A library that wraps a slot in a node of its own, merging the slot's
     * semantics, reports the wrapper: Material's sheet puts the drag handle
     * in a node that carries the sheet's actions. A tagged node inside it
     * that fills exactly the wrapper's box names the wrapper too; a smaller
     * one never does, so a tagged chip inside a row does not cover the row.
     */
    private fun tagsOf(result: AccessibilityViewCheckResult): NodeTags {
        val element = result.element ?: return NodeTags(null, emptySet())
        val all = mutableSetOf<String>()
        val box = element.boundsInScreen
        element.selfAndAllDescendants.drop(1)
            .filter { it.boundsInScreen == box }
            .forEach { inner -> tagOf(inner)?.let { all += it } }
        var node: ViewHierarchyElement? = element
        while (node != null) {
            tagOf(node)?.let { all += it }
            node = node.parentView
        }
        return NodeTags(tagOf(element), all)
    }

    private fun tagOf(element: ViewHierarchyElement): String? {
        val tag: CharSequence? = element.testTag
        return tag?.toString()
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
}
