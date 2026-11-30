package com.voria.umsh.designsystem

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.testTag
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.unit.dp
import com.voria.umsh.app.Tags

/** How a page above the shell is drawn (D22, D23). */
enum class AppPageForm {
    /** Over the whole window, under 600 dp, as on a phone. */
    Window,

    /** In the content area beside the rail, its content in a 600 dp column (`large-screen-pages.svg`, AO-5). */
    ContentArea,

    /** In the dialog surface, over a scrim on the content area (`large-screen-dialogs.svg` 1). */
    Surface,
}

/** The form the page being drawn takes; set by the app stack's scene for each page. */
val LocalAppPageForm = staticCompositionLocalOf { AppPageForm.Window }

/**
 * The window is large enough for the dialog surface (D22, D24): two panes
 * wide and tall, as the list-detail layout is, and not half open like a
 * book, where a centered surface would sit across the fold (6a answer 3).
 */
@Composable
fun isLargeDialogWindow(): Boolean {
    val window = windowAdaptiveInfo()
    return paneDirectiveFor(window).maxHorizontalPartitions > 1 && window.windowPosture.hingeList.none { it.isSeparating }
}

/** The widest a page's content grows beside the rail, centered. */
val PageColumnWidth = 600.dp

/**
 * The scrim under the dialog surface: over the content area only, so the
 * rail stays live beside it. A tap on it does nothing (D22), and it is not
 * read: what it covers is hidden while the dialog is open.
 */
@Composable
fun DialogScrim() {
    Box(
        Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.scrim.copy(alpha = SCRIM_ALPHA))
            // Takes every touch so none reaches what it covers, and acts on none.
            .pointerInput(Unit) { awaitPointerEventScope { while (true) awaitPointerEvent() } }
            .clearAndSetSemantics { testTag = Tags.DIALOG_SCRIM },
    )
}

/**
 * The large dialog surface (D22, `large-screen-dialogs.svg` 1): at most
 * 640 dp wide and 90% of the window tall, centered on the content area,
 * clear of the system bars and above the keyboard. What it holds sees no
 * insets of its own.
 */
@Composable
fun LargeScreenDialogSurface(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    BoxWithConstraints(Modifier.fillMaxSize()) {
        // The content area is the window's height: the rail beside it is all that is taken.
        val tallest = maxHeight * SURFACE_HEIGHT_FRACTION
        Box(
            Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing).padding(SURFACE_MARGIN),
            contentAlignment = Alignment.Center,
        ) {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                shape = MaterialTheme.shapes.extraLarge,
                modifier = modifier
                    .widthIn(max = SURFACE_WIDTH)
                    .fillMaxWidth()
                    .heightIn(max = tallest)
                    .fillMaxHeight()
                    .testTag(Tags.DIALOG_SURFACE),
                content = content,
            )
        }
    }
}

private const val SCRIM_ALPHA = 0.32f
private const val SURFACE_HEIGHT_FRACTION = 0.9f
private val SURFACE_WIDTH = 640.dp
private val SURFACE_MARGIN = 24.dp
