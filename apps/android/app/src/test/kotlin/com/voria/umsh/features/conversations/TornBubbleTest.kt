package com.voria.umsh.features.conversations

import androidx.compose.ui.geometry.Offset
import com.voria.umsh.core.MobileStoredChatGap
import com.voria.umsh.core.MobileStoredChatPiece
import com.voria.umsh.models.MessagePiece
import com.voria.umsh.models.PartGap
import com.voria.umsh.services.mobilecore.RecordMapping
import org.junit.Assert.assertEquals
import org.junit.Test

/** A message that came in part: its pieces as the core gives them, and the line both edges of a tear follow. */
class TornBubbleTest {
    @Test
    fun piecesKeepTheirOrderAndStates() {
        val stored = listOf(
            MobileStoredChatPiece.Gap(MobileStoredChatGap.UNAVAILABLE),
            MobileStoredChatPiece.Text("one"),
            MobileStoredChatPiece.Gap(MobileStoredChatGap.MISSING),
            MobileStoredChatPiece.Text("two"),
            MobileStoredChatPiece.Gap(MobileStoredChatGap.COMING),
        )
        assertEquals(
            listOf(
                MessagePiece.Gap(PartGap.Unavailable),
                MessagePiece.Text("one"),
                MessagePiece.Gap(PartGap.Missing),
                MessagePiece.Text("two"),
                MessagePiece.Gap(PartGap.Coming),
            ),
            stored.map(RecordMapping::piece),
        )
    }

    @Test
    fun teethAreWholeAndSpanTheWidth() {
        // 100 / 16 is 6.25: six teeth, each a little wider.
        val teeth = teeth(width = 100f, toothWidth = 16f, depth = 7f)
        assertEquals(2 * 6 + 1, teeth.size)
        assertEquals(Offset(0f, 0f), teeth.first())
        assertEquals(Offset(100f, 0f), teeth.last())
        teeth.forEachIndexed { index, point -> assertEquals(if (index % 2 == 0) 0f else 7f, point.y) }
    }

    @Test
    fun aNarrowPieceStillHasTwoTeeth() {
        assertEquals(2 * 2 + 1, teeth(width = 10f, toothWidth = 16f, depth = 7f).size)
    }

    /** Laid out right to left the line is the same one, so a tear matches either way. */
    @Test
    fun teethReadTheSameFromBothEnds() {
        val teeth = teeth(width = 96f, toothWidth = 16f, depth = 7f)
        assertEquals(teeth, teeth.asReversed().map { Offset(96f - it.x, it.y) })
    }
}
