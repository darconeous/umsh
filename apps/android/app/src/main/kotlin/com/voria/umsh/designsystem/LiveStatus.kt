package com.voria.umsh.designsystem

import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle

/**
 * A status line whose node stays while its words change. A polite live region
 * is spoken when the node it is on changes; a node that only appears, as most
 * of the app's status and problem lines do, may be silent, depending on the
 * TalkBack version. This one is composed whether or not there is anything to
 * say, so [text] arriving, changing or clearing is a change to the same node.
 *
 * Named ahead of use (P5c). A screen moves an appearing line onto it only
 * where the spoken pass shows that line silent.
 */
@Composable
fun LiveStatus(
    text: String?,
    modifier: Modifier = Modifier,
    style: TextStyle = LocalTextStyle.current,
    color: Color = Color.Unspecified,
) {
    Text(
        text.orEmpty(),
        style = style,
        color = color,
        modifier = modifier.semantics { liveRegion = LiveRegionMode.Polite },
    )
}
