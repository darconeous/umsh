package com.voria.umsh.designsystem

import android.content.res.Resources
import android.icu.text.ListFormatter
import android.os.Build
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalResources
import com.voria.umsh.R

/**
 * Joins a list the user reads or hears in the reader's language: commas,
 * spacing and any conjunction come from the language, never from a literal
 * separator (lint's `JoinedWithSeparator`). A plain run of items ("Paris,
 * Lyon"), as a list of names or addresses reads, not a sentence with "and".
 */
fun interface ListJoin {
    fun join(items: List<String>): String

    companion object {
        /**
         * ICU's short units list from Android 13 ("a, b, c" in English, the
         * language's own separators elsewhere), in the app's language
         * ([wordsLocale]) so a conjunction matches the text around it;
         * before it, the translated two-item join, applied in turn.
         */
        fun of(resources: Resources): ListJoin =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val formatter = ListFormatter.getInstance(wordsLocale(resources), ListFormatter.Type.UNITS, ListFormatter.Width.SHORT)
                ListJoin { items -> formatter.format(items) }
            } else {
                ListJoin { items -> items.reduceOrNull { joined, item -> resources.getString(R.string.list_join_pair, joined, item) }.orEmpty() }
            }
    }
}

/** [ListJoin.of] for the composition's resources. */
@Composable
fun rememberListJoin(): ListJoin {
    val resources = LocalResources.current
    return remember(resources) { ListJoin.of(resources) }
}
