package com.voria.umsh.designsystem

import com.voria.umsh.models.GroupSummary
import java.util.Locale

/**
 * What a group's badge spells and what its title says, by the rules in
 * `docs/ux/src/apps/group-badges.md`. Pure Kotlin; the Compose side
 * ([GroupBadge], [groupTitle]) only resolves the strings.
 */
object GroupNaming {
    const val PUBLIC = "public"
    const val EMERGENCY = "emergency"

    /** The name the user sees for [group] before the title rules: their alias, else its name. */
    private fun shownName(group: GroupSummary): String? =
        group.alias?.takeIf { it.isNotBlank() } ?: group.name?.takeIf { it.isNotBlank() }

    /**
     * The title beside a badge. The standard groups keep their fixed
     * titles unless the user named them; a group never named is a
     * private group.
     */
    fun title(group: GroupSummary): GroupTitle {
        val alias = group.alias?.takeIf { it.isNotBlank() }
        if (alias == null) {
            when (group.canonicalName) {
                PUBLIC -> return GroupTitle.Public
                EMERGENCY -> return GroupTitle.Emergency
            }
        }
        val name = shownName(group) ?: return GroupTitle.Private
        return GroupTitle.Text(titleFor(name))
    }

    /**
     * A name as a title: a leading emoji is what the badge shows, so it and
     * the whitespace after it are dropped. A name that is that emoji alone
     * keeps a title: a flag's region code, else the name as written (CLDR
     * short names are not bundled yet).
     */
    fun titleFor(name: String): String {
        val clusters = Graphemes.split(name)
        val first = clusters.firstOrNull() ?: return name
        if (!Graphemes.isEmoji(first)) return name
        val rest = name.substring(first.length).trimStart()
        if (rest.isNotEmpty()) return rest
        return Graphemes.flagRegion(first) ?: name
    }

    /** The badge's lettering, as whole grapheme clusters: one to four. */
    fun lettering(group: GroupSummary): List<String> {
        val alias = group.alias?.takeIf { it.isNotBlank() }
        if (alias == null) {
            when (group.canonicalName) {
                PUBLIC -> return listOf("P")
                EMERGENCY -> return listOf("E")
            }
        }
        return lettering(shownName(group), group.groupHintHex)
    }

    /**
     * A name that starts with an emoji is lettered with it alone; any other
     * with the first cluster of each word (split at whitespace, hyphens and
     * underscores), uppercased, up to four. A group never named shows its
     * group hint.
     */
    fun lettering(name: String?, hintHex: String): List<String> {
        val clusters = name?.let(Graphemes::split).orEmpty()
        val first = clusters.firstOrNull()
        if (first != null && Graphemes.isEmoji(first)) return listOf(first)
        val initials = words(name.orEmpty())
            .take(4)
            .map { Graphemes.split(it).first().uppercase(Locale.ROOT) }
        return initials.ifEmpty { Graphemes.split(hintHex.uppercase(Locale.ROOT)) }
    }

    /** The fixed fill a standard group takes, or null for a derived one. */
    fun builtin(group: GroupSummary): Builtin? = when (group.canonicalName) {
        PUBLIC -> Builtin.Public
        EMERGENCY -> Builtin.Emergency
        else -> null
    }

    enum class Builtin { Public, Emergency }

    /**
     * [text]'s words, split at whitespace, hyphens and underscores. Kotlin's
     * `isWhitespace` is Unicode's on the JVM and on a phone alike (a regex
     * `\s` is ASCII-only on the JVM but not in Android's ICU engine), and
     * it takes the no-break and ideographic spaces as iOS does.
     */
    private fun words(text: String): List<String> = buildList {
        val word = StringBuilder()
        for (char in text) {
            if (char.isWhitespace() || char == '-' || char == '_') {
                if (word.isNotEmpty()) add(word.toString())
                word.clear()
            } else {
                word.append(char)
            }
        }
        if (word.isNotEmpty()) add(word.toString())
    }
}

/** A group's title, before its strings are resolved. */
sealed interface GroupTitle {
    data class Text(val text: String) : GroupTitle
    data object Public : GroupTitle
    data object Emergency : GroupTitle

    /** Never named: "Private group". The badge shows the group hint. */
    data object Private : GroupTitle
}
