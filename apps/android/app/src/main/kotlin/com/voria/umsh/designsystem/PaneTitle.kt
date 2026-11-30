package com.voria.umsh.designsystem

import androidx.compose.foundation.layout.Box
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics

/** Where a page's top bar reports its title, for the navigation entry around it ([TitledPane]). */
val LocalPaneTitleSink = staticCompositionLocalOf<((String?) -> Unit)?> { null }

/**
 * Reports [title] as the page's pane title. A page drawn as a card beside
 * a list ([DetailPane]) names no pane, even one it named alone before the
 * window widened: the list's pane is already named, and a detail that
 * changes under it would be announced twice.
 */
@Composable
fun ReportPaneTitle(title: String) {
    val sink = LocalPaneTitleSink.current ?: return
    val named = title.takeUnless { LocalInDetailCard.current }
    SideEffect { sink(named) }
}

/**
 * A navigation entry named by its page's own title, so TalkBack says where
 * a person has arrived (the destination's pane title), with no string of
 * its own. The title comes from the page's top bar through [ReportPaneTitle].
 */
@Composable
fun TitledPane(content: @Composable () -> Unit) {
    var title by remember { mutableStateOf<String?>(null) }
    // Written from the page's side effect: a new title recomposes only this wrapper.
    val named = title
    CompositionLocalProvider(LocalPaneTitleSink provides { title = it }) {
        Box(
            if (named != null) Modifier.semantics { paneTitle = named } else Modifier,
            propagateMinConstraints = true,
        ) { content() }
    }
}
