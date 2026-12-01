package com.voria.umsh.designsystem

import com.voria.umsh.models.GroupKind
import com.voria.umsh.models.GroupSummary
import com.voria.umsh.models.Octets
import org.junit.Assert.assertEquals
import org.junit.Test

/** The lettering and title rules of `docs/ux/src/apps/group-badges.md` and `avatars-and-badges.svg` board 3. */
class GroupNamingTest {
    private fun group(
        name: String?,
        alias: String? = null,
        canonical: String? = null,
        hex: String = "3f9a",
    ) = GroupSummary(
        id = "ID",
        kind = if (canonical != null) GroupKind.Builtin else GroupKind.PrivateKey,
        canonicalName = canonical,
        name = name,
        alias = alias,
        groupHintHex = hex,
        tint = Octets(byteArrayOf(0x3f, 0x9a.toByte(), 0x10)),
        regionCode = null,
        maxFloodHops = null,
        joinedPhone = true,
        notificationsEnabled = true,
        joinedAtMs = null,
        conversationAddress = null,
    )

    private fun letters(name: String?) = GroupNaming.lettering(group(name))
    private fun title(name: String?) = GroupNaming.title(group(name))

    @Test
    fun boardThreeRows() {
        assertEquals(listOf("H", "T"), letters("Hot Topic"))
        assertEquals(GroupTitle.Text("Hot Topic"), title("Hot Topic"))
        assertEquals(listOf("H", "C"), letters("hike-club"))
        assertEquals(GroupTitle.Text("hike-club"), title("hike-club"))
        assertEquals(listOf("O", "T", "👍🏽", "F"), letters("one two 👍🏽 four five"))
        assertEquals(GroupTitle.Text("one two 👍🏽 four five"), title("one two 👍🏽 four five"))
        assertEquals(listOf("🔥"), letters("🔥 Hot Topic"))
        assertEquals(GroupTitle.Text("Hot Topic"), title("🔥 Hot Topic"))
        assertEquals(listOf("3", "F", "9", "A"), letters(null))
        assertEquals(GroupTitle.Private, title(null))
    }

    @Test
    fun threeAndFourInitialsGoTwoOverTwo() {
        val style = AvatarStyle.group(letters("one two 👍🏽 four five"), byteArrayOf(1, 2, 3))
        assertEquals(listOf("OT", "👍🏽F"), style.lines)
        assertEquals(listOf("HT"), AvatarStyle.group(letters("Hot Topic"), byteArrayOf(1, 2, 3)).lines)
        assertEquals(listOf("3F", "9A"), AvatarStyle.group(letters(null), byteArrayOf(1, 2, 3)).lines)
        assertEquals(0.76f, AvatarStyle.group(letters("🔥"), byteArrayOf(1, 2, 3)).fontRatio)
    }

    @Test
    fun theChapterExamples() {
        assertEquals(GroupTitle.Text("Hot"), title("🔥Hot"))
        assertEquals(listOf("🔥"), letters("🔥🎉 Party"))
        assertEquals(GroupTitle.Text("🎉 Party"), title("🔥🎉 Party"))
        // An emoji-only name: a flag is titled by its region; others keep the
        // name as written until CLDR short names are bundled (design.md D9).
        assertEquals(GroupTitle.Text("FR"), title("🇫🇷"))
        assertEquals(GroupTitle.Text("GB-SCT"), title("🏴󠁧󠁢󠁳󠁣󠁴󠁿"))
        assertEquals(GroupTitle.Text("🔥"), title("🔥"))
        assertEquals(listOf("👌"), letters("👌"))
    }

    @Test
    fun wordsSplitAtWhitespaceHyphensAndUnderscores() {
        assertEquals(listOf("N", "R", "S", "T"), letters("north_ridge-search  team extra"))
        assertEquals(listOf("É", "S"), letters("équipe sud"))
        // Uppercasing is locale-free: a Turkish phone letters the same badge.
        assertEquals(listOf("I"), letters("istanbul"))
        // A text-presentation symbol is not an emoji.
        assertEquals(listOf("©", "M"), letters("© mine"))
        assertEquals(listOf("1️⃣"), letters("1️⃣ first"))
        // Text-default pictographs inside the emoji blocks need the selector too.
        assertEquals(listOf("\uD83C\uDF21", "W"), letters("\uD83C\uDF21 Weather"))
        assertEquals(GroupTitle.Text("\uD83C\uDF21 Weather"), title("\uD83C\uDF21 Weather"))
        assertEquals(listOf("\uD83C\uDF21\uFE0F"), letters("\uD83C\uDF21\uFE0F Weather"))
        assertEquals(GroupTitle.Text("Weather"), title("\uD83C\uDF21\uFE0F Weather"))
        assertEquals(listOf("\uD83D\uDEE0", "T"), letters("\uD83D\uDEE0 Tools"))
    }

    /** Unicode spaces break words as iOS's `isWhitespace` does, whatever the regex engine. */
    @Test
    fun noBreakAndIdeographicSpacesSplitWords() {
        assertEquals(listOf("T", "C"), letters("Trail\u00A0Crew"))
        assertEquals(listOf("T", "C"), letters("Trail\u3000Crew"))
        assertEquals(listOf("T", "C"), letters("Trail\u202FCrew"))
    }

    @Test
    fun theStandardGroupsAreFixedUnlessRenamed() {
        assertEquals(GroupTitle.Public, GroupNaming.title(group("public", canonical = "public")))
        assertEquals(listOf("P"), GroupNaming.lettering(group("public", canonical = "public")))
        assertEquals(GroupTitle.Emergency, GroupNaming.title(group("EMERGENCY", canonical = "emergency")))
        assertEquals(listOf("E"), GroupNaming.lettering(group("EMERGENCY", canonical = "emergency")))
        val renamed = group("public", alias = "Town square", canonical = "public")
        assertEquals(GroupTitle.Text("Town square"), GroupNaming.title(renamed))
        assertEquals(listOf("T", "S"), GroupNaming.lettering(renamed))
        assertEquals(GroupNaming.Builtin.Public, GroupNaming.builtin(renamed))
    }

    @Test
    fun anAliasOutranksTheName() {
        assertEquals(GroupTitle.Text("Leads"), GroupNaming.title(group("Crew Leads", alias = "Leads")))
        assertEquals(GroupTitle.Text("Crew Leads"), GroupNaming.title(group("Crew Leads", alias = " ")))
    }
}
