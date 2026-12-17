package com.voria.umsh.features

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.features.conversations.TearActions
import com.voria.umsh.features.conversations.TornBubble
import com.voria.umsh.models.MessagePiece
import com.voria.umsh.models.PartGap
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

/** The labels at a torn bubble's tears. */
class TornBubbleTest {
    @get:Rule val compose = createComposeRule()

    private val asked = mutableListOf<String>()
    private val actions = TearActions(onAsk = { asked += "parts" }, onMenu = { asked += "menu" })

    private var gap by mutableStateOf(PartGap.Missing)

    private fun show(shown: PartGap, actions: TearActions?) {
        gap = shown
        compose.setContent { Torn(actions) }
    }

    @Composable
    private fun Torn(actions: TearActions?) {
        UmshTheme(fallbackScheme = true) {
            val pieces = listOf(MessagePiece.Text("1"), MessagePiece.Gap(gap), MessagePiece.Text("3"))
            TornBubble(pieces, Color.LightGray, RoundedCornerShape(20.dp), Modifier.testTag(Tags.BUBBLE), actions) { text, _ -> Text(text) }
        }
    }

    private fun spoken(id: Int) = InstrumentationRegistry.getInstrumentation().targetContext.getString(id)

    @Test
    fun aMissingPartIsAskedForAtItsLabel() {
        show(PartGap.Missing, actions)
        compose.onNodeWithContentDescription(spoken(R.string.part_missing)).assertExists()
        compose.onNode(hasClickAction()).performClick()
        compose.onNode(hasClickAction()).performTouchInput { longClick() }
        assertEquals(listOf("parts", "menu"), asked)
    }

    @Test
    fun aPartOnItsWayIsNotAskedForAgain() {
        show(PartGap.Coming, actions)
        compose.onNodeWithContentDescription(spoken(R.string.part_coming)).assertExists()
        compose.onAllNodes(hasClickAction()).assertCountEquals(0)
    }

    @Test
    fun theBubbleKeepsItsSizeWhenAPartIsAskedFor() {
        show(PartGap.Missing, actions)
        val missing = compose.onNodeWithTag(Tags.BUBBLE).fetchSemanticsNode().size
        gap = PartGap.Coming
        compose.onNodeWithContentDescription(spoken(R.string.part_coming)).assertExists()
        assertEquals(missing, compose.onNodeWithTag(Tags.BUBBLE).fetchSemanticsNode().size)
    }

    @Test
    fun aPartNobodyHasIsNotAskedFor() {
        show(PartGap.Unavailable, actions)
        compose.onNodeWithContentDescription(spoken(R.string.part_missing)).assertExists()
        compose.onAllNodes(hasClickAction()).assertCountEquals(0)
    }
}
