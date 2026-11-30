package com.voria.umsh.designsystem

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.material3.LocalMinimumInteractiveComponentSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.VerticalDragHandle
import androidx.compose.material3.Surface
import androidx.compose.material3.adaptive.ExperimentalMaterial3AdaptiveApi
import androidx.compose.material3.adaptive.WindowAdaptiveInfo
import androidx.compose.material3.adaptive.currentWindowAdaptiveInfoV2
import androidx.compose.material3.adaptive.layout.HingePolicy
import androidx.compose.material3.adaptive.layout.PaneExpansionAnchor
import androidx.compose.material3.adaptive.layout.PaneExpansionState
import androidx.compose.material3.adaptive.layout.ThreePaneScaffoldScope
import androidx.compose.material3.adaptive.layout.PaneScaffoldDirective
import androidx.compose.material3.adaptive.layout.calculatePaneScaffoldDirective
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.window.core.layout.WindowSizeClass
import com.voria.umsh.app.Tags

/**
 * The window the layout is chosen for: the real one, unless a test pins
 * one (a phone, or a tablet) so it runs the same on any display.
 */
val LocalWindowOverride = staticCompositionLocalOf<WindowAdaptiveInfo?> { null }

/** Every layout decision reads the window here: the rail, the panes and the scene strategy alike. */
@Composable
fun windowAdaptiveInfo(): WindowAdaptiveInfo = LocalWindowOverride.current ?: currentWindowAdaptiveInfoV2()

/** The window is wide enough for a rail (600 dp and up). */
@Composable
fun isRailLayout(): Boolean =
    windowAdaptiveInfo().windowSizeClass.isWidthAtLeastBreakpoint(WindowSizeClass.WIDTH_DP_MEDIUM_LOWER_BOUND)

/**
 * The one directive every pane decision reads: the scene strategy, Back
 * beside a list, the selection highlight and the link router alike.
 */
@Composable
fun paneDirective(): PaneScaffoldDirective = paneDirectiveFor(windowAdaptiveInfo())

/**
 * Material's directive, with two changes (D24, D25): every vertical hinge
 * falls between the panes, never across one, and a window under 480 dp
 * tall (a phone on its side) keeps one pane beside the rail.
 */
@OptIn(ExperimentalMaterial3AdaptiveApi::class)
fun paneDirectiveFor(window: WindowAdaptiveInfo): PaneScaffoldDirective {
    val directive = calculatePaneScaffoldDirective(window, verticalHingePolicy = HingePolicy.AlwaysAvoid)
    val tallEnough = window.windowSizeClass.isHeightAtLeastBreakpoint(WindowSizeClass.HEIGHT_DP_MEDIUM_LOWER_BOUND)
    return if (tallEnough) directive else directive.copy(maxHorizontalPartitions = 1)
}

/** A list and its detail side by side: expanded width, and at least 480 dp tall. */
@Composable
fun isTwoPaneLayout(): Boolean = paneDirective().maxHorizontalPartitions > 1

/**
 * The map's list beside it rather than under it: width alone, 840 dp and
 * up (D24). On a phone on its side a side sheet reads better than a
 * bottom sheet in 411 dp of height.
 */
@Composable
fun isSideSheetMap(): Boolean =
    windowAdaptiveInfo().windowSizeClass.isWidthAtLeastBreakpoint(WindowSizeClass.WIDTH_DP_EXPANDED_LOWER_BOUND)

/** Where the handle between a list and its detail stops (D20, `list-detail.svg` 1). */
@OptIn(ExperimentalMaterial3AdaptiveApi::class)
object PaneSplit {
    /** The list at its usual 360 dp, half and half, and the detail at 360 dp. */
    val anchors: List<PaneExpansionAnchor> = listOf(
        PaneExpansionAnchor.Offset.fromStart(360.dp),
        PaneExpansionAnchor.Proportion(0.5f),
        PaneExpansionAnchor.Offset.fromEnd(360.dp),
    )
}

/**
 * The handle between a list and its detail, with the library's own
 * semantics: TalkBack names it and moves it from stop to stop.
 */
@OptIn(ExperimentalMaterial3AdaptiveApi::class)
@Composable
fun ThreePaneScaffoldScope.PaneDragHandle(state: PaneExpansionState) {
    val interactions = remember { MutableInteractionSource() }
    VerticalDragHandle(
        modifier = Modifier
            // The library's own semantics when none are given.
            .paneExpansionDraggable(state, LocalMinimumInteractiveComponentSize.current, interactions)
            .testTag(Tags.PANE_DRAG_HANDLE),
        interactionSource = interactions,
    )
}

/** Where a page is drawn: in the detail pane beside a list, or alone. */
enum class PaneRole { Beside, Alone }

/**
 * The role of the page being drawn, set per navigation entry (G2): a
 * detail entry beside its list is [PaneRole.Beside]; every other entry,
 * and every page above the shell, is alone.
 */
val LocalPaneRole = staticCompositionLocalOf { PaneRole.Alone }

/**
 * A detail page: beside a list it is a surface-container-low card
 * (`list-detail.svg` board 1); alone it fills the screen, wherever the
 * window is wide (a page on Map's stack, a page above the shell).
 */
@Composable
fun DetailPane(content: @Composable () -> Unit) {
    if (LocalPaneRole.current != PaneRole.Beside) {
        content()
        return
    }
    // The card starts below the status bar; its own top bar then adds none.
    Box(
        Modifier
            .fillMaxSize()
            .windowInsetsPadding(WindowInsets.statusBars)
            .padding(end = 16.dp, top = 8.dp, bottom = 16.dp),
    ) {
        Surface(
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            shape = MaterialTheme.shapes.large,
            modifier = Modifier.fillMaxSize().testTag(Tags.DETAIL_CARD),
        ) {
            CompositionLocalProvider(LocalInDetailCard provides true, content = content)
        }
    }
}

/** True inside [DetailPane]'s card: screens draw no background of their own there. */
val LocalInDetailCard = compositionLocalOf { false }

/** The color behind a page's content: the card's beside a list, else the window's. */
@Composable
fun pageColor(): Color =
    if (LocalInDetailCard.current) MaterialTheme.colorScheme.surfaceContainerLow else MaterialTheme.colorScheme.background
