package com.voria.umsh.app

import androidx.activity.compose.PredictiveBackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.absolutePadding
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.onPlaced
import androidx.compose.ui.layout.positionInWindow
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.navigation3.runtime.NavEntry
import androidx.navigation3.runtime.NavKey
import androidx.navigation3.scene.OverlayScene
import androidx.navigation3.scene.Scene
import androidx.navigation3.scene.SceneStrategy
import androidx.navigation3.scene.SceneStrategyScope
import com.voria.umsh.designsystem.AppPageForm
import com.voria.umsh.designsystem.Covered
import com.voria.umsh.designsystem.DialogScrim
import com.voria.umsh.designsystem.LargeScreenDialogSurface
import com.voria.umsh.designsystem.LeaveGuardScope
import com.voria.umsh.designsystem.LeaveGuards
import com.voria.umsh.designsystem.LocalAppPageForm
import com.voria.umsh.designsystem.LocalLeaveGuard
import kotlin.coroutines.cancellation.CancellationException

/**
 * Where the shell's content area sits in the window, beside the rail: the
 * shell measures it, and the pages above the shell draw into it (D23).
 */
@Stable
class ContentArea {
    var bounds: Rect? by mutableStateOf(null)
}

/** Metadata for an app-stack entry that opens in the dialog surface on a large window (D22 (c)). */
fun dialogSurface(): Map<String, Any> = mapOf(DIALOG_SURFACE_KEY to true)

private const val DIALOG_SURFACE_KEY = "umsh.dialogSurface"

private val NavEntry<*>.inSurface: Boolean get() = metadata[DIALOG_SURFACE_KEY] == true

/**
 * What the app stack's overlay draws, kept outside the scene: Nav3 keeps
 * the first scene it is given under a key and draws that one while the
 * key stays, so a page pushed or popped beneath an unchanged key would
 * otherwise never be drawn. Each scene the strategy makes updates this,
 * and only the overlay under the current [key] draws from it.
 */
@Stable
class AppStackLayerState(val area: ContentArea, val guards: LeaveGuards) {
    var key: Any? by mutableStateOf(null)
        internal set
    var entries: List<NavEntry<NavKey>> by mutableStateOf(emptyList())
        internal set
    var surfaces: Boolean by mutableStateOf(false)
        internal set
    internal var onBack: () -> Unit = {}
}

/**
 * The app stack from 600 dp (D23 (a)): every page above the shell draws in
 * the content area beside the rail, the shell staying composed beneath it
 * and the rail live, as one overlay however deep the stack. [surfaces]:
 * the short forms open in the dialog surface instead (D22 (c)). Under
 * 600 dp there is no scene here, and the pages cover the window as before.
 */
internal class AppStackSceneStrategy(
    private val besideRail: Boolean,
    private val surfaces: Boolean,
    private val layer: AppStackLayerState,
) : SceneStrategy<NavKey> {
    override fun SceneStrategyScope<NavKey>.calculateScene(entries: List<NavEntry<NavKey>>): Scene<NavKey>? {
        // Asked again for the shell alone, beneath the overlay: that changes nothing here.
        if (entries.size < 2) return null
        if (!besideRail) {
            // Over the whole window now: the leaving overlay draws nothing, so
            // no page is drawn in two places while it goes.
            layer.key = null
            return null
        }
        val pages = entries.drop(1)
        // One overlay for the stack above its first page, keyed by that page:
        // one closed and another opened at once are two overlays, the first
        // drawing nothing while it leaves.
        val key = pages.first().contentKey
        layer.key = key
        layer.entries = pages
        layer.surfaces = surfaces
        layer.onBack = onBack
        return AppStackOverlayScene(key, pages, entries.take(1), entries.dropLast(1), layer)
    }
}

/**
 * The pages above the shell, drawn in the shell's content area: the
 * topmost page, and any dialog surfaces opened over it. Pages beneath the
 * topmost are not drawn; their state waits with their entries. Back is
 * handled here, since the shell beneath has none to go back to.
 */
internal class AppStackOverlayScene(
    override val key: Any,
    override val entries: List<NavEntry<NavKey>>,
    override val overlaidEntries: List<NavEntry<NavKey>>,
    override val previousEntries: List<NavEntry<NavKey>>,
    private val layer: AppStackLayerState,
) : OverlayScene<NavKey> {
    override val content: @Composable () -> Unit = {
        if (layer.key == key) {
            AppStackLayer(layer.entries, layer.surfaces, layer.area, layer.guards, layer.onBack)
        }
    }

    override fun equals(other: Any?): Boolean = other is AppStackOverlayScene && other.key == key && other.entries == entries

    override fun hashCode(): Int = 31 * key.hashCode() + entries.hashCode()
}

@Composable
private fun AppStackLayer(
    entries: List<NavEntry<NavKey>>,
    surfaces: Boolean,
    area: ContentArea,
    guards: LeaveGuards,
    onBack: () -> Unit,
) {
    // The topmost page; the dialog surfaces above it draw over it.
    val page = entries.indexOfLast { !surfaces || !it.inSurface }
    val first = maxOf(page, 0)
    // Back previews only what it would show: the shell beneath the one page,
    // or the page beneath a surface. A page over another page goes back
    // without a preview, since the page beneath is not drawn.
    val previews = entries.size == 1 || entries.last().inSurface && surfaces
    SideEffect { guards.topmost = entries.last().contentKey }
    var progress by remember { mutableFloatStateOf(0f) }
    PredictiveBackHandler { events ->
        try {
            events.collect { progress = it.progress }
            progress = 0f
            onBack()
        } catch (cancelled: CancellationException) {
            progress = 0f
            throw cancelled
        }
    }
    InContentArea(area) {
        for (index in first..entries.lastIndex) {
            val entry = entries[index]
            val topmost = index == entries.lastIndex
            val preview = if (topmost && previews) {
                Modifier.graphicsLayer {
                    val scale = 1f - PREVIEW_SHRINK * progress
                    scaleX = scale
                    scaleY = scale
                }
            } else {
                Modifier
            }
            key(entry.contentKey) {
                // Beneath the topmost: shown under its scrim, and nothing more.
                if (index == page) {
                    Covered(!topmost, Modifier.fillMaxSize().then(preview)) {
                        Surface(
                            color = MaterialTheme.colorScheme.background,
                            modifier = Modifier.fillMaxSize().testTag(Tags.APP_PAGE_LAYER),
                        ) { AppStackEntry(entry, AppPageForm.ContentArea, guards) }
                    }
                } else {
                    Covered(!topmost) {
                        DialogScrim()
                        LargeScreenDialogSurface(preview) { AppStackEntry(entry, AppPageForm.Surface, guards) }
                    }
                }
            }
        }
    }
}

@Composable
private fun AppStackEntry(entry: NavEntry<NavKey>, form: AppPageForm, guards: LeaveGuards) {
    val scope = remember(guards, entry.contentKey) { LeaveGuardScope(guards, entry.contentKey) }
    CompositionLocalProvider(LocalAppPageForm provides form, LocalLeaveGuard provides scope) { entry.Content() }
}

/**
 * Lays [content] over the shell's content area, as the shell measured it,
 * the window's insets beside it taken by the rail. Nothing is drawn
 * until the area is known, for the frame that takes.
 */
@Composable
private fun InContentArea(area: ContentArea, content: @Composable () -> Unit) {
    var origin by remember { mutableStateOf<Offset?>(null) }
    var width by remember { mutableFloatStateOf(0f) }
    var height by remember { mutableFloatStateOf(0f) }
    val density = LocalDensity.current
    Box(
        Modifier.fillMaxSize().onPlaced {
            origin = it.positionInWindow()
            width = it.size.width.toFloat()
            height = it.size.height.toFloat()
        },
    ) {
        val bounds = area.bounds
        val at = origin
        if (bounds != null && at != null) {
            val (left, top, right, bottom) = with(density) {
                listOf(
                    (bounds.left - at.x).coerceAtLeast(0f).toDp(),
                    (bounds.top - at.y).coerceAtLeast(0f).toDp(),
                    (at.x + width - bounds.right).coerceAtLeast(0f).toDp(),
                    (at.y + height - bounds.bottom).coerceAtLeast(0f).toDp(),
                )
            }
            Box(
                Modifier
                    .fillMaxSize()
                    .absolutePadding(left, top, right, bottom)
                    .consumeWindowInsets(PaddingValues.Absolute(left, top, right, bottom)),
            ) { content() }
        }
    }
}

/** How far a page shrinks as the back gesture runs, before it is committed. */
private const val PREVIEW_SHRINK = 0.1f
