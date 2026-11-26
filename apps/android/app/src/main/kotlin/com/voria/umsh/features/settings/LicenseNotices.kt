package com.voria.umsh.features.settings

/**
 * The texts Open-source licenses shows, read from the app's own assets:
 * the third-party notices (`third_party_notices.txt`) and the Rust crates
 * the core links (`notices/rust-crates.txt`, written by
 * `scripts/crate_notices.py --android`). Plain JVM, so it is tested there.
 */
object LicenseNotices {
    const val NOTICES_ASSET = "third_party_notices.txt"
    const val CRATES_ASSET = "notices/rust-crates.txt"

    /** One notice: what it credits, then its text as paragraphs that wrap to the screen. */
    data class Section(val title: String, val paragraphs: List<String>)

    /** One license, and the crates under it. */
    data class CrateGroup(val license: String, val crates: String)

    /**
     * The notices file's sections, split at its `=====` rules. Its first
     * paragraph is the file's own heading, which the page's title replaces;
     * each section's first line is what it credits. The file is wrapped for
     * a fixed-width reader, so a paragraph's lines are joined again, except
     * where a list item or a heading starts a line; dashed rules go.
     */
    fun sections(text: String): List<Section> =
        text.replace("\r\n", "\n").split(RULE).mapIndexedNotNull { index, chunk ->
            val blocks = chunk.split(BLANK).map(String::trim).filter(String::isNotEmpty)
                .let { if (index == 0) it.drop(1) else it }
            val first = blocks.firstOrNull() ?: return@mapIndexedNotNull null
            val title = first.lineSequence().first().trim()
            val rest = listOf(first.lines().drop(1).joinToString("\n")) + blocks.drop(1)
            Section(title, rest.flatMap(::paragraphs))
        }

    /** `MIT OR Apache-2.0: aes, ahash, ...` lines, as written. */
    fun crates(text: String): List<CrateGroup> =
        text.lineSequence().mapNotNull { line ->
            val colon = line.indexOf(": ")
            if (colon <= 0) null else CrateGroup(line.substring(0, colon).trim(), line.substring(colon + 2).trim())
        }.toList()

    private fun paragraphs(block: String): List<String> {
        val out = mutableListOf<String>()
        val current = StringBuilder()
        fun flush() {
            if (current.isNotEmpty()) out += current.toString()
            current.clear()
        }
        block.lineSequence().map(String::trim).forEach { line ->
            when {
                line.isEmpty() || DASHES.matches(line) -> flush()
                else -> {
                    if (ITEM.containsMatchIn(line)) flush()
                    if (current.isNotEmpty()) current.append(' ')
                    current.append(line)
                }
            }
        }
        flush()
        return out
    }

    private val RULE = Regex("""\n=+\n""")
    private val BLANK = Regex("""\n[ \t]*\n""")
    private val DASHES = Regex("""-{3,}""")

    /** A line that starts something of its own: a bullet, `(a)`, `1.`, or a `#` heading. */
    private val ITEM = Regex("""^(\* |- |\([0-9a-z]{1,4}\) |[0-9]{1,2}\. |# )""")
}
