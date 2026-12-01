package com.voria.umsh.designsystem

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.text
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.Dp
import com.voria.umsh.R
import com.voria.umsh.models.GroupSummary
import java.util.Locale

/**
 * A group's badge (`avatars-and-badges.svg` board 3): a rounded square,
 * corner a quarter of its size, lettered in the system sans, semibold. The
 * fill comes from the group's key; Public and EMERGENCY are fixed.
 *
 * TalkBack reads "Group Hot Topic", or "Private group 3F9A" for one
 * never named. Inside a merged row pass
 * [describe] = false.
 */
@Composable
fun GroupBadge(
    group: GroupSummary,
    modifier: Modifier = Modifier,
    size: Dp = AvatarSize.List,
    describe: Boolean = true,
) {
    val fixed = UmshColors.fixed
    val builtinFill = when (GroupNaming.builtin(group)) {
        GroupNaming.Builtin.Public -> fixed.publicGroup
        GroupNaming.Builtin.Emergency -> fixed.emergencyGroup
        null -> null
    }
    val style = AvatarStyle.group(
        lettering = GroupNaming.lettering(group),
        tint = group.tint.toByteArray(),
        builtinFill = builtinFill?.let { it.toArgb() and 0xFFFFFF },
    )
    val semantics = when {
        !describe -> Modifier.clearAndSetSemantics {}
        // Never named: the group hint the badge shows, spelled, so two such
        // groups in a list sound different.
        GroupNaming.title(group) == GroupTitle.Private -> {
            val description = identifierStringResource(
                R.string.group_badge_private,
                group.groupHintHex.uppercase(Locale.ROOT),
            )
            Modifier.clearAndSetSemantics { text = description }
        }
        else -> {
            val description = stringResource(R.string.group_badge, groupTitle(group))
            Modifier.clearAndSetSemantics { contentDescription = description }
        }
    }
    Box(
        modifier
            .size(size)
            .then(semantics)
            .background(opaque(style.fill), GroupBadgeShape),
        contentAlignment = Alignment.Center,
    ) {
        StackedLettering(
            lines = style.lines,
            size = size,
            fontRatio = style.fontRatio,
            lineSpacingRatio = style.lineSpacingRatio,
            color = if (style.whiteText) Color.White else Color.Black,
            fontFamily = FontFamily.Default,
        )
    }
}

/** [group]'s title, beside its badge. Elsewhere (fields, quotes) show the name as written. */
@Composable
fun groupTitle(group: GroupSummary): String = when (val title = GroupNaming.title(group)) {
    is GroupTitle.Text -> title.text
    GroupTitle.Public -> stringResource(R.string.group_public)
    GroupTitle.Emergency -> stringResource(R.string.group_emergency)
    GroupTitle.Private -> stringResource(R.string.group_private)
}

/** `0xRRGGBB` as an opaque color. */
internal fun opaque(rgb: Int): Color = Color(OPAQUE or rgb)

private const val OPAQUE = -0x1000000
