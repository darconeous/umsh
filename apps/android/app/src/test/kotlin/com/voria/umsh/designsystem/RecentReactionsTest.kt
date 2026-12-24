package com.voria.umsh.designsystem

import org.junit.Assert.assertEquals
import org.junit.Test

class RecentReactionsTest {
    @Test
    fun theNewestFivePickedAreKept() {
        val recent = listOf("🔥", "👍", "❤️", "🎉", "🔥", "👀", "🙏", "🚀")
            .fold(emptyList<String>()) { recent, emoji -> RecentReactions.adding(emoji, recent) }
        assertEquals(listOf("🚀", "🙏", "👀", "🔥", "🎉"), recent)
    }

    @Test
    fun mineIsAlwaysOffered() {
        val recent = listOf("🚀", "🙏", "👀", "🔥", "🎉")
        for (mine in listOf(null, Glyphs.THUMBS_UP, "🎉")) assertEquals(recent, RecentReactions.offered(recent, mine))
        assertEquals(listOf("🐟", "🚀", "🙏", "👀", "🔥"), RecentReactions.offered(recent, "🐟"))
    }

    @Test
    fun suggestionsMakeUpTheRowAndNoneComesTwice() {
        assertEquals(5, RecentReactions.offered(emptyList(), null).size)
        assertEquals(listOf("🔥", "🐟", "🎉", "🙏", "👀"), RecentReactions.offered(listOf("🔥", "🐟"), null))
        assertEquals(listOf("🐟", "🔥", "🎉", "🙏", "👀"), RecentReactions.offered(listOf("🔥"), "🐟"))
    }
}
