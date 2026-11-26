package com.voria.umsh.features.settings

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LicenseNoticesTest {
    /** The shipped notices: every section the page must credit, by title, and no rule left in a paragraph. */
    @Test
    fun theShippedNoticesCreditTheMapItsDataAndItsFonts() {
        val sections = LicenseNotices.sections(asset(LicenseNotices.NOTICES_ASSET))
        val titles = sections.map { it.title }
        assertEquals("Material Symbols, by Google", titles.first())
        listOf(
            "MapLibre Native",
            // What MapLibre Native's library carries inside it.
            "FreeType",
            "HarfBuzz",
            "ICU",
            "nunicode",
            "PMTiles",
            "MapLibre Android Gestures",
            "OkHttp",
            "OpenStreetMap",
            "OpenFreeMap",
            "OpenMapTiles",
            "Noto fonts",
        ).forEach { name ->
            assertTrue("$name is credited in $titles", titles.any { name in it })
        }
        sections.forEach { section ->
            assertTrue("${section.title} has text", section.paragraphs.isNotEmpty())
            section.paragraphs.forEach { paragraph ->
                // A rule is four or more; FreeType's closing "--- end of FTL.TXT ---" is text.
                assertFalse("a rule left in ${section.title}", Regex("""^[-=]{4,}""").containsMatchIn(paragraph))
            }
        }
        // The glyphs include Noto Sans CJK's full-width forms: Adobe's notice, with its reserved name.
        val noto = sections.first { "Noto fonts" in it.title }.paragraphs.joinToString("\n")
        assertTrue(noto, "Adobe" in noto && "Reserved Font Name 'Source'" in noto)
    }

    @Test
    fun aParagraphIsJoinedButAListItemOrHeadingStartsItsOwn() {
        val text = """
            The file's heading

            First, by someone
            https://example.org

            A paragraph wrapped
            across two lines.
            * an item
              that wraps
            * another
            -----
            # Heading
            (a) a lettered clause
            ===============================================================================

            Second, by another
            Its text.
        """.trimIndent()
        val sections = LicenseNotices.sections(text)
        assertEquals(listOf("First, by someone", "Second, by another"), sections.map { it.title })
        assertEquals(
            listOf(
                "https://example.org",
                "A paragraph wrapped across two lines.",
                "* an item that wraps",
                "* another",
                "# Heading",
                "(a) a lettered clause",
            ),
            sections[0].paragraphs,
        )
        assertEquals(listOf("Its text."), sections[1].paragraphs)
    }

    /**
     * The committed crate list (`make android-crate-notices`): each license
     * expression, its crates, and the text they ship, so every copyright
     * line is there; MPL-2.0 says where the source is.
     */
    @Test
    fun theCrateListCarriesEachLicensesCratesAndText() {
        val sections = LicenseNotices.sections(asset(LicenseNotices.CRATES_ASSET))
        assertTrue(sections.isNotEmpty())
        fun crates(section: LicenseNotices.Section) = section.paragraphs.first().split(", ")
        val sqlite = sections.first { "rusqlite" in crates(it) }
        assertEquals("MIT", sqlite.title)
        assertTrue(sqlite.paragraphs.any { it.startsWith("Copyright") })
        assertTrue(sqlite.paragraphs.any { "Permission is hereby granted" in it })
        val dalek = sections.first { "curve25519-dalek" in crates(it) }
        assertTrue(dalek.paragraphs.any { "Redistribution and use" in it })
        val uniffi = sections.first { it.title == "MPL-2.0" }
        assertTrue("uniffi" in crates(uniffi))
        assertTrue(uniffi.paragraphs.any { "https://github.com/mozilla/uniffi-rs" in it })
        sections.forEach { assertTrue(it.title, it.paragraphs.size >= 2) }
    }

    private fun asset(name: String) = File("src/main/assets", name).readText()
}
