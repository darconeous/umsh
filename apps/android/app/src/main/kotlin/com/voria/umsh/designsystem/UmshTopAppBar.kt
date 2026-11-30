package com.voria.umsh.designsystem

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.TopAppBarState
import androidx.compose.material3.rememberTopAppBarState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.nestedscroll.NestedScrollConnection
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import kotlin.math.roundToInt

/**
 * The radio control as the shell draws it, or null where it is not in top
 * bars: on rail layouts it sits in the rail's header instead.
 */
val LocalTopBarRadioControl = compositionLocalOf<(@Composable () -> Unit)?> { null }

/**
 * The problem banner as the shell draws it, for a screen to place under its
 * top app bar; null on rail layouts, where the shell places it above both
 * panes, and when there is no problem.
 */
val LocalScreenBanner = compositionLocalOf<(@Composable () -> Unit)?> { null }

/**
 * Every in-shell screen's top app bar (`radio-control.svg`): Back on pushed
 * pages, the title, at most two actions, then the radio control at the very
 * end. On rail layouts the radio control is in the rail, not here.
 *
 * Material does not mark the title a heading, and TalkBack's heading
 * navigation finds a page by it: a [title] marks its own title node with
 * [Modifier.topBarHeading] (a clickable title is its own node, so a
 * heading around it would hold no text). The `String` overload does.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun UmshTopAppBar(
    title: @Composable () -> Unit,
    modifier: Modifier = Modifier,
    onBack: (() -> Unit)? = null,
    /** [onBack] draws Close rather than Back: a page that returns to where it was opened from (`peer-page.svg` 5). */
    closes: Boolean = false,
    actions: @Composable RowScope.() -> Unit = {},
) {
    val radioControl = LocalTopBarRadioControl.current
    TopAppBar(
        title = title,
        modifier = modifier.testTag(Tags.TOP_APP_BAR),
        navigationIcon = {
            if (onBack != null && closes) {
                IconButton(onClick = onBack, modifier = Modifier.testTag(Tags.TOP_BAR_CLOSE)) {
                    Icon(painterResource(R.drawable.ic_close), contentDescription = stringResource(R.string.action_close))
                }
            } else if (onBack != null) {
                IconButton(onClick = onBack, modifier = Modifier.testTag(Tags.TOP_BAR_BACK)) {
                    Icon(painterResource(R.drawable.ic_arrow_back), contentDescription = stringResource(R.string.action_back))
                }
            }
        },
        actions = {
            actions()
            radioControl?.let {
                it()
                // The pill ends 12 dp from the edge, as the drawn bar does.
                Spacer(Modifier.width(8.dp))
            }
        },
        colors = if (LocalInDetailCard.current) {
            TopAppBarDefaults.topAppBarColors(containerColor = Color.Transparent, scrolledContainerColor = Color.Transparent)
        } else {
            TopAppBarDefaults.topAppBarColors()
        },
    )
}

/**
 * A top app bar whose title is text, with an optional [subtitle] under it
 * (the node a management page is about) and an optional [titleLeading]
 * mark before it (the exchange's glyph), which says nothing.
 *
 * At large text (`large-text.svg` AQ-3) the title may take rows of its own
 * under the bar ([TitleRowsBar]).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun UmshTopAppBar(
    title: String,
    modifier: Modifier = Modifier,
    onBack: (() -> Unit)? = null,
    subtitle: String? = null,
    titleTag: String? = null,
    subtitleTag: String? = null,
    titleLeading: (@Composable () -> Unit)? = null,
    actions: @Composable RowScope.() -> Unit = {},
) {
    TitleRowsBar(
        title = title,
        subtitle = subtitle,
        titleTag = titleTag,
        subtitleTag = subtitleTag,
        titleLeading = titleLeading,
        rowsColor = if (LocalInDetailCard.current) Color.Transparent else TopAppBarDefaults.topAppBarColors().containerColor,
    ) { barTitle ->
        UmshTopAppBar(title = barTitle, modifier = modifier, onBack = onBack, actions = actions)
    }
}

/**
 * The large-text rule for a bar whose title is text (`large-text.svg`
 * AQ-3), around the [bar] it draws with the title it is given: when rows
 * reflow ([rowReflows]) and the title would be cut beside the bar's
 * actions, or there is a subtitle, the title moves to rows of its own
 * under the bar, in [rowsColor], taking the lines it needs; the bar keeps
 * its navigation icon, its actions and the radio control. Inside a
 * scaffold that hosts a [TitleRowsScroll] those rows scroll away with the
 * content and leave the title on the bar's line, ended by an ellipsis,
 * which then is the page's heading. It reports the page's pane title.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun TitleRowsBar(
    title: String,
    subtitle: String?,
    titleTag: String?,
    subtitleTag: String?,
    titleLeading: (@Composable () -> Unit)?,
    rowsColor: Color,
    bar: @Composable (title: @Composable () -> Unit) -> Unit,
) {
    ReportPaneTitle(title)
    val scroll = LocalTitleRowsScroll.current
    BoxWithConstraints {
        val reflowed = rowReflows(maxWidth, LocalDensity.current.fontScale)
        // Whether the title is cut on the bar's line, which it keeps (hidden) while it has rows.
        var cut by remember(title) { mutableStateOf(false) }
        val rows = reflowed && (cut || subtitle != null)
        SideEffect { scroll?.show(rows) }
        // With the rows gone the bar's line names the page, for TalkBack as for the eye.
        val collapsed by remember(scroll) { derivedStateOf { scroll != null && scroll.state.collapsedFraction >= 1f } }
        val align = layoutStartAlign()
        Column {
            bar {
                when {
                    rows -> Box(
                        // Seen only once the rows have scrolled away.
                        Modifier.graphicsLayer { alpha = scroll?.let { ((it.state.collapsedFraction - 0.5f) * 2f).coerceIn(0f, 1f) } ?: 0f },
                    ) {
                        BarTitle(
                            title,
                            align,
                            titleLeading,
                            onCut = { cut = it },
                            modifier = if (collapsed) Modifier.topBarHeading().tagged(titleTag) else Modifier.clearAndSetSemantics {},
                        )
                    }
                    else -> Column {
                        BarTitle(title, align, titleLeading, onCut = { cut = it }, modifier = Modifier.topBarHeading().tagged(titleTag))
                        subtitle?.let {
                            Text(
                                it,
                                style = MaterialTheme.typography.bodySmall.copy(textAlign = align),
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.tagged(subtitleTag),
                            )
                        }
                    }
                }
            }
            if (rows) TitleRows(title, subtitle, scroll?.state, titleTag, subtitleTag, titleLeading, rowsColor, named = !collapsed)
        }
    }
}

/** The title on the bar's line, one line, after [leading]; [modifier] goes on the title's text. */
@Composable
private fun BarTitle(title: String, align: TextAlign, leading: (@Composable () -> Unit)?, onCut: (Boolean) -> Unit, modifier: Modifier) {
    val text = @Composable {
        Text(
            title,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            style = LocalTextStyle.current.copy(textAlign = align),
            onTextLayout = { onCut(it.hasVisualOverflow) },
            modifier = modifier,
        )
    }
    if (leading == null) {
        text()
    } else {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Box(Modifier.clearAndSetSemantics {}) { leading() }
            text()
        }
    }
}

/**
 * The title, and the subtitle under it, on rows of their own under the
 * bar (AQ-3), in the bar's color. They take the lines they need, and the
 * scaffold's scroll moves them away ([TitleRowsScroll]). Once [named] is
 * false the bar's line is the heading and these rows say nothing.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun TitleRows(
    title: String,
    subtitle: String?,
    state: TopAppBarState?,
    titleTag: String?,
    subtitleTag: String?,
    leading: (@Composable () -> Unit)?,
    color: Color,
    named: Boolean,
) {
    val align = layoutStartAlign()
    Layout(
        content = {
            Column(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, bottom = 12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    leading?.let { Box(Modifier.clearAndSetSemantics {}) { it() } }
                    Text(
                        title,
                        style = MaterialTheme.typography.titleLarge.copy(textAlign = align),
                        modifier = Modifier
                            .fillMaxWidth()
                            .then(if (named) Modifier.topBarHeading().tagged(titleTag) else Modifier.clearAndSetSemantics {}),
                    )
                }
                subtitle?.let {
                    Text(
                        it,
                        style = MaterialTheme.typography.bodyLarge.copy(textAlign = align),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.fillMaxWidth().tagged(subtitleTag),
                    )
                }
            }
        },
        modifier = Modifier.fillMaxWidth().background(color).clipToBounds().testTag(Tags.TOP_BAR_TITLE_ROWS),
    ) { measurables, constraints ->
        val rows = measurables.first().measure(constraints.copy(minHeight = 0, maxHeight = Constraints.Infinity))
        // The scroll may carry the rows away entirely, and no further.
        if (state != null && state.heightOffsetLimit != -rows.height.toFloat()) state.heightOffsetLimit = -rows.height.toFloat()
        val offset = state?.heightOffset?.roundToInt() ?: 0
        layout(constraints.maxWidth, (rows.height + offset).coerceAtLeast(0)) { rows.place(0, offset) }
    }
}

private fun Modifier.tagged(tag: String?): Modifier = if (tag != null) testTag(tag) else this

/**
 * How far a top bar's title rows have scrolled away (AQ-3): Material's
 * exit-until-collapsed scroll over the rows' own height, idle (it moves
 * nothing) while the bar has no rows. A scaffold remembers one
 * ([rememberTitleRowsScroll]), puts its [nestedScrollConnection] on itself
 * and hosts it around its bar ([ProvideTitleRowsScroll]).
 */
@OptIn(ExperimentalMaterial3Api::class)
internal class TitleRowsScroll(val state: TopAppBarState) {
    var active by mutableStateOf(false)
        private set

    fun show(rows: Boolean) {
        if (active == rows) return
        active = rows
        if (!rows) {
            state.heightOffsetLimit = 0f
            state.heightOffset = 0f
        }
    }

    @Composable
    fun nestedScrollConnection(): NestedScrollConnection =
        TopAppBarDefaults.exitUntilCollapsedScrollBehavior(state, canScroll = { active }).nestedScrollConnection
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun rememberTitleRowsScroll(): TitleRowsScroll {
    // No limit until a bar has title rows, so the scroll moves nothing before then.
    val state = rememberTopAppBarState(initialHeightOffsetLimit = 0f)
    return remember(state) { TitleRowsScroll(state) }
}

@Composable
internal fun ProvideTitleRowsScroll(scroll: TitleRowsScroll, bar: @Composable () -> Unit) {
    CompositionLocalProvider(LocalTitleRowsScroll provides scroll, content = bar)
}

private val LocalTitleRowsScroll = staticCompositionLocalOf<TitleRowsScroll?> { null }

/** The top app bar title's own node as a heading (see [UmshTopAppBar]). */
fun Modifier.topBarHeading(): Modifier = semantics { heading() }

/**
 * A screen inside the shell: its top app bar, then (on a phone) the
 * problem banner beneath it, pushing the content down.
 */
@Composable
fun UmshScaffold(
    topBar: @Composable () -> Unit,
    modifier: Modifier = Modifier,
    floatingActionButton: @Composable () -> Unit = {},
    content: @Composable (PaddingValues) -> Unit,
) {
    val banner = LocalScreenBanner.current
    val titleRows = rememberTitleRowsScroll()
    Scaffold(
        modifier = modifier.nestedScroll(titleRows.nestedScrollConnection()),
        topBar = {
            ProvideTitleRowsScroll(titleRows) {
                Column {
                    topBar()
                    banner?.invoke()
                }
            }
        },
        floatingActionButton = floatingActionButton,
        containerColor = if (LocalInDetailCard.current) Color.Transparent else MaterialTheme.colorScheme.background,
        content = content,
    )
}

/**
 * Room a scrolling list leaves under its last row for a floating action
 * button: the button's 56 dp and the 16 dp margin on either side of it,
 * so the last row can scroll clear of it.
 */
val FAB_CLEARANCE = 88.dp
