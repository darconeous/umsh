package com.voria.umsh.designsystem

/** The emoji lately picked to react with, newest first, as the menu offers them after ⊕. */
object RecentReactions {
    /** With ⊕, as many as the palette. */
    private const val COUNT = 5

    /** [recent] once [emoji] is picked. The palette's own are always offered, so they are not kept. */
    fun adding(emoji: String, recent: List<String>): List<String> =
        if (inPalette(emoji)) recent else (listOf(emoji) + (recent - emoji)).take(COUNT)

    /** What fills the row until enough have been picked. Communicators draw all of them. */
    private val suggestions = listOf("🎉", "🙏", "👀", "🔥", "😢")

    /**
     * What to offer, always a whole row: [recent], then suggestions, and
     * [mine] first when it is nowhere else, so the menu can always take it back.
     */
    fun offered(recent: List<String>, mine: String?): List<String> {
        val row = (recent + (suggestions - recent.toSet())).take(COUNT)
        return if (mine == null || mine in row || inPalette(mine)) row else (listOf(mine) + row).take(COUNT)
    }

    private fun inPalette(glyph: String) = Glyphs.reactionPalette.any { it.first == glyph }
}
