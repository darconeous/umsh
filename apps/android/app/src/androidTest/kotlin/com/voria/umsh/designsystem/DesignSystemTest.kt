package com.voria.umsh.designsystem

import android.content.ClipboardManager
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.placeCursorAtEnd
import androidx.compose.runtime.remember
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.test.assertWidthIsAtLeast
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEvent
import androidx.compose.ui.test.isRoot
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.performMouseInput
import androidx.compose.ui.test.pressKey
import androidx.compose.ui.test.withKeyDown
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.tryPerformAccessibilityChecks
import com.voria.umsh.app.A11yValidator
import com.voria.umsh.app.assertTouchTargetAtLeast
import com.voria.umsh.app.assertTouchTargetAtLeast48
import com.voria.umsh.features.conversations.ComposeMode
import com.voria.umsh.features.conversations.Composer
import com.voria.umsh.features.conversations.ComposerState
import com.voria.umsh.features.conversations.ReactionChip
import com.voria.umsh.features.conversations.ReactionChipRow
import java.time.Instant
import org.junit.Before
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.size
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.test.LayoutDirection
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.unit.LayoutDirection
import com.voria.umsh.features.conversations.bubbleShape
import com.voria.umsh.features.conversations.enterSends
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.clickable
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Text
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.hasText
import com.voria.umsh.features.remotemanagement.ValueFormats
import com.voria.umsh.services.location.LocationText
import java.util.Locale
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.text.VerbatimTtsAnnotation
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.models.ChannelKind
import com.voria.umsh.models.ChannelSummary
import com.voria.umsh.models.NodeHint
import com.voria.umsh.models.Octets
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

/**
 * The design system's spoken text, dialog wiring and touch targets, on a
 * device. The Accessibility Test Framework checks every action here and
 * fails on an error the app's suppressions do not cover.
 */
class DesignSystemTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    @Before
    fun checkAccessibility() = A11yValidator.enableThrowing(compose)

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    private val ap5r = NodeHint(Octets(byteArrayOf(0x8b.toByte(), 0x60, 0xf5.toByte())), "AP5R")

    @Test
    fun anAvatarSpellsItsHint() {
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                PeerAvatar(ap5r, PeerAvatarShape.Circle, Modifier.testTag("plain"))
                PeerAvatar(ap5r, PeerAvatarShape.Circle, Modifier.testTag("favorite"), favorite = true)
            }
        }
        val plain = compose.onNodeWithTag("plain").fetchSemanticsNode().config[SemanticsProperties.Text].single()
        assertEquals("Node hint ⁦AP5R⁩", plain.text)
        val spelled = plain.getTtsAnnotations(0, plain.length).single().item
        assertEquals(VerbatimTtsAnnotation("AP5R"), spelled)
        val favorite = compose.onNodeWithTag("favorite").fetchSemanticsNode().config[SemanticsProperties.Text].single()
        assertEquals("Favorite node, hint ⁦AP5R⁩", favorite.text)
    }

    @Test
    fun aMergedRowSilencesTheAvatar() {
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                PeerAvatar(ap5r, PeerAvatarShape.Circle, Modifier.testTag("quiet"), describe = false)
            }
        }
        val config = compose.onNodeWithTag("quiet").fetchSemanticsNode().config
        assertEquals(null, config.getOrNull(SemanticsProperties.Text))
        assertEquals(null, config.getOrNull(SemanticsProperties.ContentDescription))
    }

    @Test
    fun aBadgeNamesItsChannelByTitle() {
        val channel = ChannelSummary(
            id = "ID", kind = ChannelKind.Named, canonicalName = null, name = "🔥 Hot Topic", alias = null,
            channelIdHex = "5b2a", tint = Octets(byteArrayOf(0x5b, 0x2a, 0x86.toByte())), regionCode = null,
            maxFloodHops = null, joinedPhone = true, notificationsEnabled = true, joinedAtMs = null,
            conversationAddress = null,
        )
        compose.setContent { UmshTheme(fallbackScheme = true) { ChannelBadge(channel, Modifier.testTag("badge")) } }
        compose.onNodeWithTag("badge").assert(
            SemanticsMatcher.expectValue(
                SemanticsProperties.ContentDescription,
                listOf(context.getString(R.string.channel_badge, "Hot Topic")),
            ),
        )
    }

    @Test
    fun aNeverNamedBadgeSpellsItsIdentifier() {
        val channel = channel(kind = ChannelKind.PrivateKey, name = null, idHex = "3f9a")
        compose.setContent { UmshTheme(fallbackScheme = true) { ChannelBadge(channel, Modifier.testTag("badge")) } }
        val spoken = compose.onNodeWithTag("badge").fetchSemanticsNode().config[SemanticsProperties.Text].single()
        assertEquals(context.getString(R.string.channel_badge_private, "\u2066" + "3F9A\u2069"), spoken.text)
        assertEquals(VerbatimTtsAnnotation("3F9A"), spoken.getTtsAnnotations(0, spoken.length).single().item)
    }

    @Test
    fun theAddressIsAFullSizeTarget() {
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                CanonicalAddress("Ju8QmN2rT5vXbC7kLpZ4wYhD9sFgE3aRtUiKqP6nM1xW", Modifier.testTag("address"))
            }
        }
        compose.onNodeWithTag("address").assertHeightIsAtLeast(48.dp)
    }

    @Test
    fun theFailureDialogOffersCopyAndOkOnly() {
        var dismissed = false
        val words = listOf("Title", "Body", "Reason", "DETAILS")
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                FailureDialog(words[0], words[1], words[2], words[3], onDismiss = { dismissed = true })
            }
        }
        compose.onNodeWithTag(Tags.FAILURE_DIALOG).assertIsDisplayed()
        // Two actions, and no third (no retry).
        val actions = compose.onAllNodes(hasClickAction() and hasAnyAncestor(hasTestTag(Tags.FAILURE_DIALOG)))
        actions.assertCountEquals(2)
        actions[0].assert(hasTestTag(Tags.FAILURE_COPY_DETAILS) or hasTestTag(Tags.FAILURE_OK))
        actions[1].assert(hasTestTag(Tags.FAILURE_COPY_DETAILS) or hasTestTag(Tags.FAILURE_OK))

        compose.onNodeWithTag(Tags.FAILURE_COPY_DETAILS).performClick()
        compose.waitForIdle()
        val clipboard = InstrumentationRegistry.getInstrumentation().targetContext
            .getSystemService(ClipboardManager::class.java)
        assertEquals("DETAILS", clipboard.primaryClip?.getItemAt(0)?.text?.toString())
        assertTrue(!dismissed)
        compose.onNodeWithTag(Tags.FAILURE_OK).performClick()
        assertTrue(dismissed)
    }

    // --- P5b: dialogs at large text, headings, pane titles, units ------------

    /** Material leaves the top bar's title unmarked; TalkBack's heading navigation needs it marked. */
    @Test
    fun theTopBarTitleIsAHeading() {
        var form by mutableStateOf(0)
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                when (form) {
                    0 -> UmshTopAppBar("Settings")
                    // A clickable title (a thread's) is its own node: the heading is on it, with its name.
                    1 -> UmshTopAppBar(title = {
                        Row(Modifier.clickable {}.topBarHeading().testTag(TITLE)) { Text("Ridge Medic") }
                    })
                    // A page whose title is in its body adds no empty heading.
                    else -> UmshTopAppBar(title = {})
                }
            }
        }
        val heading = SemanticsMatcher.keyIsDefined(SemanticsProperties.Heading)
        compose.onNode(hasText("Settings") and heading).assertExists()
        compose.runOnIdle { form = 1 }
        compose.onNode(hasTestTag(TITLE) and hasText("Ridge Medic") and heading).assertExists()
        compose.runOnIdle { form = 2 }
        compose.waitForIdle()
        compose.onAllNodes(heading).assertCountEquals(0)
    }

    /** A page names its pane by its title; a detail card beside a list does not. */
    @Test
    fun aPageNamesItsPaneUnlessItIsACardBesideAList() {
        var card by mutableStateOf(false)
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                Box(Modifier.testTag("entry")) {
                    TitledPane {
                        CompositionLocalProvider(LocalInDetailCard provides card) { UmshTopAppBar("Peers") }
                    }
                }
            }
        }
        val paneTitle = { compose.onAllNodes(SemanticsMatcher.expectValue(SemanticsProperties.PaneTitle, "Peers")).fetchSemanticsNodes().size }
        compose.waitUntil { paneTitle() == 1 }
        // The window widens and the page becomes a card beside its list.
        compose.runOnIdle { card = true }
        compose.waitUntil { paneTitle() == 0 }
    }

    /** A run's tight corners follow the layout direction: right to left, mine join on the left (L-7). */
    @Test
    fun aBubblesJoinedCornersMirrorRightToLeft() {
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.LayoutDirection(LayoutDirection.Rtl)) {
                Box(
                    Modifier
                        .size(200.dp, 80.dp)
                        .clip(bubbleShape(outbound = true, first = false, last = false))
                        .background(Color.Black)
                        .testTag("bubble"),
                )
            }
        }
        val image = compose.onNodeWithTag("bubble").captureToImage().toPixelMap()
        val inset = (4 * context.resources.displayMetrics.density).toInt()
        // A 6 dp corner covers a point 4 dp in; a 20 dp corner leaves it clear.
        assertEquals(Color.Black, image[inset, inset])
        assertEquals(Color.Black, image[inset, image.height - 1 - inset])
        // Outside a 20 dp corner the window shows through, whatever its color.
        assertTrue(image[image.width - 1 - inset, inset] != Color.Black)
    }

    /** Units and readings in words, in the app's language; lengths in the reader's system (P5-D13, D19). */
    @Test
    fun unitsAreSpokenInWordsAndLengthsFollowTheMeasurementSystem() {
        val us = Locale.US
        val germany = Locale.GERMANY
        val resources = context.resources
        assertEquals("kilohertz", FieldUnit.Kilohertz.spokenName(resources))
        assertEquals("meters", FieldUnit.Meters.spokenName(resources))
        assertEquals("feet", FieldUnit.Feet.spokenName(resources))
        assertEquals("degrees", FieldUnit.Degrees.spokenName(resources))
        assertEquals("bits", FieldUnit.Bits.spokenName(resources))
        assertEquals("decibel-milliwatts", FieldUnit.Dbm.spokenName(resources))
        assertEquals("decibels", FieldUnit.Db.spokenName(resources))
        // In the strings' own language and variety, whatever the phone's: American English, no "und".
        assertEquals(Locale.US, wordsLocale(resources))
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            assertEquals("Wien, Linz, Graz", ListJoin.of(resources).join(listOf("Wien", "Linz", "Graz")))
        }
        // Readings in words, never "d B m" (D19).
        assertEquals(
            "-97 decibel-milliwatts, signal-to-noise ratio 6.5 decibels",
            SignalPresentation.readingSpoken(resources, -97, 65, us),
        )
        assertEquals("-1 decibel-milliwatt", SignalPresentation.dbmSpoken(resources, -1, us))
        assertEquals("1 decibel", SignalPresentation.dbSpoken(resources, 1.0, 0, us))
        // "1.0" takes the plural, as a number with a decimal does in English.
        assertEquals("1.0 decibels", SignalPresentation.dbSpoken(resources, 1.0, 1, us))
        assertEquals("signal-to-noise ratio 7.5 decibels", SignalPresentation.readingSpokenQuarterDb(resources, null, 30, us))
        assertEquals(FieldUnit.Feet, FieldUnit.height(us))
        assertEquals(FieldUnit.Meters, FieldUnit.height(germany))
        assertEquals(FieldUnit.Meters, FieldUnit.height(Locale.forLanguageTag("en-US-u-ms-metric")))
        assertEquals("2,005 ft", LocationText.cellSize(611.0, us))
        assertEquals("611 m", LocationText.cellSize(611.0, germany))
        assertEquals("1.6 mi", LocationText.cellSize(2_500.0, us))
        assertEquals("2,5 km", LocationText.cellSize(2_500.0, germany))
        assertEquals("3,950 ft", ValueFormats.height(1_204, us))
        assertEquals("1.204 m", ValueFormats.height(1_204, germany))
    }

    // --- P5c: touch targets ---------------------------------------------------

    /**
     * Android's 48 dp touch target on the controls people reach for most, with
     * D17's accepted exception: a reaction chip is 32 dp (WCAG 2.5.8's 24 dp
     * minimum holds, and the message's actions reach it too). The member
     * avatar (28 dp) is the other accepted exception; it is drawn only inside
     * a channel thread and is covered by the same suppression in ATF runs.
     */
    @Test
    fun touchTargetsAreFullSizeOrAnAcceptedException() {
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                Column {
                    RadioControl(radio = null, now = Instant.EPOCH, onShowDetails = {})
                    CanonicalAddress("Ju8QmN2rT5vXbC7kLpZ4wYhD9sFgE3aRtUiKqP6nM1xW", Modifier.testTag("address"))
                    Composer(
                        draft = remember { TextFieldState("Ten minutes out.") },
                        editText = remember { TextFieldState() },
                        title = "Ridge Medic",
                        state = ComposerState.Ready,
                        security = MessageSecurity.Encrypted,
                        mode = ComposeMode.Plain,
                        replyName = null,
                        sending = false,
                        onSend = {},
                        onCancelMode = {},
                        onConnectRadio = null,
                        focusRequester = remember { FocusRequester() },
                    )
                    ReactionChipRow(
                        listOf(ReactionChip("👍", 2, ReactionChip.Style.Theirs, forwardSecret = false)),
                        MessageSecurity.Encrypted,
                        onChip = {},
                    )
                }
            }
        }
        compose.onNodeWithTag(Tags.RADIO_CONTROL).assertTouchTargetAtLeast48()
        compose.onNodeWithTag("address").assertTouchTargetAtLeast48()
        // Drawn at the full size too (P5-D17), not only touched at it.
        compose.onNodeWithTag(Tags.COMPOSER_SEND).assertTouchTargetAtLeast48().assertWidthIsAtLeast(48.dp)
        compose.onAllNodes(hasClickAction() and hasAnyAncestor(hasTestTag(Tags.REACTION_CHIPS))).onFirst()
            .assertTouchTargetAtLeast(24.dp)
        // ATF over the whole page, with the chips' suppression.
        compose.onAllNodes(isRoot()).tryPerformAccessibilityChecks()
    }

    /**
     * A phone's sheet passes ATF with only its accepted exceptions (the drag
     * handle and the scrim's sliver): Material moves the sheet up after its
     * tagged modifier, and the join still finds the handle's tag.
     */
    @OptIn(ExperimentalMaterial3Api::class)
    @Test
    fun aSheetOnAPhoneHasOnlyItsAcceptedExceptions() {
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                UmshBottomSheet(onDismissRequest = {}) {
                    Text("Ten minutes out.", Modifier.testTag("sheet text"))
                }
            }
        }
        compose.onNodeWithTag("sheet text").assertIsDisplayed()
        compose.onNodeWithTag(Tags.SHEET_DRAG_HANDLE, useUnmergedTree = true).assertExists()
        compose.onAllNodes(isRoot()).tryPerformAccessibilityChecks()
    }

    // --- P5g: hardware keyboard and mouse ----------------------------------

    /** The composer over [draft], counting sends, with a hardware keyboard or none. */
    private fun composer(draft: TextFieldState, keyboard: Boolean, sends: () -> Unit) {
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                CompositionLocalProvider(LocalHardwareKeyboard provides keyboard) {
                    Composer(
                        draft = draft,
                        editText = remember { TextFieldState() },
                        title = "Ridge Medic",
                        state = ComposerState.Ready,
                        security = MessageSecurity.Encrypted,
                        mode = ComposeMode.Plain,
                        replyName = null,
                        sending = false,
                        onSend = sends,
                        onCancelMode = {},
                        onConnectRadio = null,
                        focusRequester = remember { FocusRequester() },
                    )
                }
            }
        }
        compose.onNodeWithTag(Tags.COMPOSER_FIELD).performClick()
        // A click puts the cursor under the pointer, which on a narrow screen
        // (API 31's 320 dp) falls inside the draft; the keys go at its end.
        compose.runOnIdle { draft.edit { placeCursorAtEnd() } }
    }

    /** With a hardware keyboard (D26), Enter sends and Shift+Enter starts a new line. */
    @Test
    fun withAHardwareKeyboardEnterSendsAndShiftEnterBreaksTheLine() {
        val draft = TextFieldState("Ten minutes out.")
        var sent = 0
        composer(draft, keyboard = true) { sent++ }
        compose.onNodeWithTag(Tags.COMPOSER_FIELD).performKeyInput {
            withKeyDown(Key.ShiftLeft) { pressKey(Key.Enter) }
        }
        compose.runOnIdle {
            assertEquals(0, sent)
            assertEquals("Ten minutes out.\n", draft.text.toString())
        }
        compose.onNodeWithTag(Tags.COMPOSER_FIELD).performKeyInput { pressKey(Key.Enter) }
        compose.runOnIdle {
            assertEquals(1, sent)
            // The newline Enter would have typed is not there.
            assertEquals("Ten minutes out.\n", draft.text.toString())
        }
    }

    /** Enter while the IME is still composing a word is the IME's: it commits the word, never a send (D26). */
    @Test
    fun enterDuringACompositionDoesNotSend() {
        var sent = 0
        for (action in listOf(android.view.KeyEvent.ACTION_DOWN, android.view.KeyEvent.ACTION_UP)) {
            val enter = KeyEvent(android.view.KeyEvent(action, android.view.KeyEvent.KEYCODE_ENTER))
            assertFalse(enterSends(enter, hardwareKeyboard = true, composing = true) { sent++ })
            assertTrue(enterSends(enter, hardwareKeyboard = true, composing = false) { sent++ })
        }
        // Once, on the press.
        assertEquals(1, sent)
    }

    /** With none, Enter is the soft keyboard's: a new line, never a send. */
    @Test
    fun withoutAHardwareKeyboardEnterBreaksTheLine() {
        val draft = TextFieldState("Ten minutes out.")
        var sent = 0
        composer(draft, keyboard = false) { sent++ }
        compose.onNodeWithTag(Tags.COMPOSER_FIELD).performKeyInput { pressKey(Key.Enter) }
        compose.runOnIdle {
            assertEquals(0, sent)
            assertEquals("Ten minutes out.\n", draft.text.toString())
        }
    }

    /**
     * The radio control takes keyboard focus (D26), as Tab moves it;
     * Material's Surface draws its focus and hover states. Its semantics
     * are cleared for one spoken description, so focus is read from the
     * layout.
     */
    @Test
    fun theRadioControlTakesKeyboardFocus() {
        var focused = false
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                Box(Modifier.onFocusChanged { focused = it.hasFocus }) {
                    RadioControl(radio = null, now = Instant.EPOCH, onShowDetails = {})
                }
            }
        }
        compose.onNodeWithTag(Tags.RADIO_CONTROL).performMouseInput { moveTo(center) }
        // Through the window, as a keyboard's Tab arrives: Android moves focus into the content.
        InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_TAB)
        compose.runOnIdle { assertTrue("Tab reaches the radio control", focused) }
    }

    private fun channel(kind: ChannelKind, name: String?, idHex: String) = ChannelSummary(
        id = "ID", kind = kind, canonicalName = null, name = name, alias = null,
        channelIdHex = idHex, tint = Octets(byteArrayOf(0x3f, 0x9a.toByte(), 0x10)), regionCode = null,
        maxFloodHops = null, joinedPhone = true, notificationsEnabled = true, joinedAtMs = null,
        conversationAddress = null,
    )

    private companion object {
        const val TITLE = "title"
    }
}
