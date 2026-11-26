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
        listOf("MapLibre Native", "OkHttp", "OpenStreetMap", "OpenFreeMap", "OpenMapTiles", "Noto Sans").forEach { name ->
            assertTrue("$name is credited in $titles", titles.any { name in it })
        }
        sections.forEach { section ->
            assertTrue("${section.title} has text", section.paragraphs.isNotEmpty())
            section.paragraphs.forEach { paragraph ->
                assertFalse("a rule left in ${section.title}", paragraph.startsWith("---") || paragraph.startsWith("==="))
            }
        }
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

    /** The committed crate list (`make android-crate-notices`): a license, then its crates, on each line. */
    @Test
    fun theCrateListNamesEachLicenseAndItsCrates() {
        val groups = LicenseNotices.crates(asset(LicenseNotices.CRATES_ASSET))
        assertTrue(groups.isNotEmpty())
        assertTrue(groups.any { "rusqlite" in it.crates.split(", ") })
        assertTrue(groups.any { it.license == "MPL-2.0" && "uniffi" in it.crates.split(", ") })
        groups.forEach { assertTrue(it.license.isNotBlank() && it.crates.isNotBlank()) }
    }

    private fun asset(name: String) = File("src/main/assets", name).readText()
}
