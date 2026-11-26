package com.voria.umsh.app

import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.ComposeTestRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performSemanticsAction

/**
 * Scrolls the lazy list [list] to the row tagged [tag], clear of the top app
 * bar and the problem banner. The list runs under them (its content padding
 * makes room), and scrolling to a row puts it at the list's top edge, where
 * a click lands on the bar instead.
 */
fun ComposeTestRule.scrollToRow(list: String, tag: String): SemanticsNodeInteraction {
    onNodeWithTag(list).performScrollToNode(hasTestTag(tag))
    val top = onNodeWithTag(tag).fetchSemanticsNode().boundsInRoot.top
    val covered = listOf(Tags.TOP_APP_BAR, Tags.RADIO_BANNER, Tags.DATA_LOAD_BANNER)
        .flatMap { onAllNodesWithTag(it).fetchSemanticsNodes() }
        .maxOfOrNull { it.boundsInRoot.bottom } ?: 0f
    if (top < covered) {
        onNodeWithTag(list).performSemanticsAction(SemanticsActions.ScrollBy) { it(0f, top - covered) }
    }
    return onNodeWithTag(tag)
}
