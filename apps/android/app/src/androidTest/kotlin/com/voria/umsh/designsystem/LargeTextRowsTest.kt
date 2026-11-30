package com.voria.umsh.designsystem

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeUp
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.FontScale
import androidx.compose.ui.test.ForcedSize
import androidx.compose.ui.test.getBoundsInRoot
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.then
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.services.radio.RadioBanner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

/**
 * The large-text rule (`large-text.svg`, P5i) on a 360 dp phone: at 200%
 * rows reflow (360 / 2 = 180 < 250), at 100% they keep their drawn shape.
 * Each case asserts the reflowed layout at 2.0 and the drawn one at 1.0,
 * so with the rule off the 2.0 half fails.
 */
class LargeTextRowsTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    private var scale by mutableFloatStateOf(LARGE)

    private fun show(content: @Composable () -> Unit) {
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.FontScale(scale) then DeviceConfigurationOverride.ForcedSize(DpSize(360.dp, 800.dp))) {
                UmshTheme(fallbackScheme = true) { content() }
            }
        }
    }

    private fun at(fontScale: Float) {
        compose.runOnIdle { scale = fontScale }
        compose.waitForIdle()
    }

    private fun bounds(tag: String): Rect = (if (tag == DRIFT_TEXT) compose.onNode(hasText(DRIFT), useUnmergedTree = true) else compose.onNodeWithTag(tag, useUnmergedTree = true)).getBoundsInRoot().let {
        Rect(it.left.value, it.top.value, it.right.value, it.bottom.value)
    }

    private fun layout(tag: String): TextLayoutResult {
        val node = if (tag == DRIFT_TEXT) compose.onNode(hasText(DRIFT), useUnmergedTree = true) else compose.onNodeWithTag(tag, useUnmergedTree = true)
        val results = mutableListOf<TextLayoutResult>()
        node.fetchSemanticsNode().config[SemanticsActions.GetTextLayoutResult].action!!(results)
        return results.first()
    }

    /** A value row (AQ-2, Time › Drift): the value moves under the whole title, at the start. */
    @Test
    fun valueRowPutsItsValueUnderTheTitleAtTheStart() {
        show {
            Column {
                ValueRow(DRIFT, supporting = null, tag = ROW) {
                    Text("3 sec ahead of this phone", Modifier.testTag(VALUE))
                }
            }
        }
        val title = layout(DRIFT_TEXT)
        assertFalse("the title is whole at 200%", title.hasVisualOverflow)
        assertTrue("the value is under the title at 200%", bounds(VALUE).top >= bounds(DRIFT_TEXT).bottom - 1)
        assertEquals("the value starts where the title does", bounds(DRIFT_TEXT).left, bounds(VALUE).left, 1f)

        at(1f)
        assertTrue("beside the title at 100%", bounds(VALUE).top < bounds(DRIFT_TEXT).bottom)
        assertTrue("past the title's start", bounds(VALUE).left > bounds(DRIFT_TEXT).left)
    }

    /** Below the threshold a value takes at most half the row and wraps there, so it never squeezes the title. */
    @Test
    fun aValueBesideItsTitleTakesAtMostHalfTheRow() {
        scale = 1f
        show {
            Column {
                ValueRow("Drift", supporting = null, tag = ROW) {
                    Text("3 seconds ahead of this phone, as last read a moment ago", Modifier.testTag(VALUE))
                }
            }
        }
        val row = bounds(ROW)
        assertTrue("at most half of ${row.width}", bounds(VALUE).width <= row.width / 2 + 1)
        assertTrue("it wraps there", layout(VALUE).lineCount > 1)
    }

    /** A switch row (AQ-2, Notifications): the switch moves under the text, at the end. */
    @Test
    fun switchRowPutsItsSwitchUnderTheTextAtTheEnd() {
        show {
            Column {
                ReflowingRow(
                    headlineContent = { Text("Hide contents on the lock screen", Modifier.testTag(TITLE)) },
                    trailing = RowTrailing.Control,
                    trailingContent = { Switch(checked = true, onCheckedChange = null, modifier = Modifier.testTag(SWITCH)) },
                    modifier = Modifier.testTag(ROW),
                )
            }
        }
        assertFalse(layout(TITLE).hasVisualOverflow)
        assertTrue("under the text at 200%", bounds(SWITCH).top >= bounds(TITLE).bottom - 1)
        assertTrue("at the row's end", bounds(ROW).right - bounds(SWITCH).right < 32)

        at(1f)
        assertTrue("beside the text at 100%", bounds(SWITCH).top < bounds(TITLE).bottom)
    }

    /**
     * A list row (AQ-1): a one-line title takes every line it needs once
     * reflowed, and the time moves under the text; at 100% it is cut.
     */
    @Test
    fun listRowTitleIsWholeWhenReflowed() {
        show {
            Column {
                ReflowingRow(
                    headlineContent = { Text(LONG_NAME, Modifier.testTag(TITLE), maxLines = reflowLines(1), overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis) },
                    supportingContent = { Text("Chat") },
                    leadingContent = { Box(Modifier.size(40.dp)) },
                    trailingContent = { Text("10:21", Modifier.testTag(VALUE)) },
                    modifier = Modifier.testTag(ROW),
                )
            }
        }
        assertFalse("the whole name at 200%", layout(TITLE).hasVisualOverflow)
        assertTrue("several lines", layout(TITLE).lineCount > 1)
        assertTrue("the time is under the name", bounds(VALUE).top >= bounds(TITLE).bottom - 1)

        at(1f)
        assertTrue("one line, cut, at 100%", layout(TITLE).hasVisualOverflow)
    }

    /** The bar (AQ-3): a page with a subtitle puts its title on rows of its own at 200%, never at 100%. */
    @Test
    fun topBarTitleTakesItsOwnRowsWhenRowsReflow() {
        show {
            UmshScaffold(topBar = { UmshTopAppBar("Manage device", onBack = {}, subtitle = "Tallac Ridge", titleTag = TITLE, subtitleTag = SUBTITLE) }) {
                Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) { repeat(40) { Text("Row $it") } }
            }
        }
        compose.onNodeWithTag(Tags.TOP_BAR_TITLE_ROWS).assertExists()
        assertFalse("the title is whole", layout(TITLE).hasVisualOverflow)
        assertTrue("the rows sit under the bar's line", bounds(TITLE).top >= bounds(Tags.TOP_BAR_BACK).bottom - 1)

        at(1f)
        compose.onNodeWithTag(Tags.TOP_BAR_TITLE_ROWS).assertDoesNotExist()
        assertTrue("on the bar's line at 100%", bounds(TITLE).top < bounds(Tags.TOP_BAR_BACK).bottom)
    }

    /**
     * A row's click, toggle and merged semantics sit on the node that carries
     * its text, reflowed or not: TalkBack reads one labeled control per row.
     */
    @Test
    fun rowsKeepTheirLabelOnTheirControlNode() {
        show {
            Column {
                ValueRow(DRIFT, "3 sec ahead", tag = VALUE)
                ActionRow("Reboot", Color.Unspecified, tag = ROW) {}
                ReflowingRow(
                    headlineContent = { Text("Discoverable") },
                    trailing = RowTrailing.Control,
                    trailingContent = { Switch(checked = true, onCheckedChange = null) },
                    modifier = Modifier.toggleable(value = true, role = Role.Switch, onValueChange = {}).testTag(SWITCH),
                )
            }
        }
        for (fontScale in listOf(LARGE, 1f)) {
            at(fontScale)
            compose.onNodeWithTag(VALUE).assertTextContains(DRIFT).assertTextContains("3 sec ahead")
            compose.onNodeWithTag(ROW).assertTextContains("Reboot").assert(hasClickAction())
            compose.onNodeWithTag(SWITCH).assertTextContains("Discoverable").assertIsOn()
        }
    }

    /** A dropdown value keeps its arrow beside the text, which wraps in what is left. */
    @Test
    fun aDropdownValueKeepsItsArrow() {
        scale = 1.3f
        show {
            Column {
                ReflowingRow(
                    headlineContent = { Text("Beacons") },
                    trailingContent = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text("Direct neighbors only", Modifier.weight(1f, fill = false).testTag(VALUE))
                            Box(Modifier.size(24.dp).testTag(SWITCH))
                        }
                    },
                    modifier = Modifier.testTag(ROW),
                )
            }
        }
        assertEquals("the arrow keeps its size", 24f, bounds(SWITCH).width, 1f)
        assertTrue("after the value", bounds(SWITCH).left >= bounds(VALUE).right - 1)
    }

    /** The bar (AQ-3): a long title with no subtitle, cut on the bar's line, takes rows of its own. */
    @Test
    fun aCutTitleTakesItsOwnRows() {
        show {
            UmshScaffold(topBar = { UmshTopAppBar(LONG_NAME, onBack = {}, titleTag = TITLE) }) {
                Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) { repeat(40) { Text("Row $it") } }
            }
        }
        compose.onNodeWithTag(Tags.TOP_BAR_TITLE_ROWS).assertExists()
        assertFalse("the title is whole", layout(TITLE).hasVisualOverflow)
        compose.onNodeWithTag(TITLE).assertTextEquals(LONG_NAME).assert(SemanticsMatcher.keyIsDefined(SemanticsProperties.Heading))

        at(1f)
        compose.onNodeWithTag(Tags.TOP_BAR_TITLE_ROWS).assertDoesNotExist()
    }

    /** Once the title rows have scrolled away, the bar's line is the page's heading. */
    @Test
    fun theBarNamesThePageOnceItsRowsScrollAway() {
        show {
            UmshScaffold(topBar = { UmshTopAppBar("Manage device", onBack = {}, subtitle = "Tallac Ridge", titleTag = TITLE) }) { padding ->
                Column(Modifier.fillMaxSize().padding(padding).verticalScroll(rememberScrollState()).testTag(ROW)) { repeat(80) { Text("Row $it") } }
            }
        }
        compose.onNodeWithTag(ROW).performTouchInput { swipeUp() }
        compose.waitForIdle()
        compose.onNodeWithTag(TITLE).assertTextEquals("Manage device").assert(SemanticsMatcher.keyIsDefined(SemanticsProperties.Heading))
        assertTrue("on the bar's line", bounds(TITLE).top < bounds(Tags.TOP_BAR_BACK).bottom)
    }

    /** The banner (AQ-7): title and action only when rows reflow; the detail line at 100%. */
    @Test
    fun bannerDropsItsDetailWhenRowsReflow() {
        show {
            ProblemBanner(
                icon = R.drawable.ic_bluetooth,
                title = "No radio set up",
                detail = DETAIL,
                tone = RadioBanner.Tone.Warning,
                action = "Choose radio" to {},
            )
        }
        compose.onNodeWithTag(Tags.BANNER_ACTION).assertExists()
        compose.onNode(hasText(DETAIL)).assertDoesNotExist()

        at(1f)
        compose.onNode(hasText(DETAIL)).assertExists()
    }

    /** Segmented buttons (AQ-2, Forwarding): one full-width option per line once a label would wrap. */
    @Test
    fun segmentedButtonsStackWhenALabelWouldWrap() {
        show {
            SegmentedChoice(
                listOf("Off", "Adaptive", "On").mapIndexed { index, label -> SegmentedOption(label, index == 1, "segment/$index") {} },
                Modifier.testTag(ROW),
            )
        }
        assertTrue("Adaptive under Off", bounds("segment/1").top >= bounds("segment/0").bottom - 1)
        assertTrue("On under Adaptive", bounds("segment/2").top >= bounds("segment/1").bottom - 1)
        assertEquals("full width", bounds(ROW).width, bounds("segment/1").width, 2f)

        at(1f)
        assertEquals("side by side at 100%", bounds("segment/0").top, bounds("segment/2").top, 1f)
    }

    /** Paired buttons (AQ-8): stacked full width with the main action on top when a label would wrap. */
    @Test
    fun pairedButtonsStackMainActionFirst() {
        // The forced size's own density, which may differ from the screen's.
        var density: Density? = null
        show {
            // The exchange page's 24 dp margins (`nearby-exchange.svg` 3).
            density = LocalDensity.current
            Box(Modifier.padding(horizontal = 24.dp)) {
                PairedButtons(
                    secondary = {
                        OutlinedButton({}, Modifier.testTag(SECONDARY)) { Text("Not the same", Modifier.testTag(SECONDARY_LABEL)) }
                    },
                    primary = { Button({}, Modifier.testTag(PRIMARY)) { Text("Same") } },
                    modifier = Modifier.testTag(ROW),
                )
            }
        }
        // The case under test: at 200% the label's one line is wider than
        // its half on this platform's fonts, whatever they are.
        val labelWidth = with(density!!) { layout(SECONDARY_LABEL).multiParagraph.intrinsics.maxIntrinsicWidth.toDp().value }
        val half = (bounds(ROW).width - 12f) / 2
        assertTrue("the label ($labelWidth dp) overflows its half ($half dp)", labelWidth > half)
        assertTrue("the main action on top", bounds(PRIMARY).bottom <= bounds(SECONDARY).top + 1)
        assertEquals("full width", bounds(ROW).width, bounds(PRIMARY).width, 1f)

        at(1f)
        assertEquals("side by side at 100%", bounds(PRIMARY).top, bounds(SECONDARY).top, 1f)
        assertTrue("the main action last", bounds(PRIMARY).left > bounds(SECONDARY).left)
    }

    private companion object {
        const val LARGE = 2f
        const val ROW = "row"
        const val VALUE = "value"
        const val TITLE = "title"
        const val SUBTITLE = "subtitle"
        const val SWITCH = "switch"
        const val PRIMARY = "primary"
        const val SECONDARY = "secondary"
        const val SECONDARY_LABEL = "secondary label"
        const val DRIFT = "Drift between the device and this phone"

        /** Not a tag: the value row's title, found by its text. */
        const val DRIFT_TEXT = "drift text"
        const val DETAIL = "Choose a radio to send and receive"
        const val LONG_NAME = "Maximilian Featherstonehaugh-Worthington"
    }
}
