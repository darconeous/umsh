package com.voria.umsh.designsystem

import android.view.View
import androidx.activity.findViewTreeOnBackPressedDispatcherOwner
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.material3.BottomSheetDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.SheetState
import androidx.compose.material3.contentColorFor
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.focusTarget
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.testTag
import com.voria.umsh.app.Tags

/**
 * Material's modal bottom sheet, which Esc also closes (D26), as Back does.
 *
 * The sheet is its own window, and with predictive back on, Android turns
 * Esc into Back in neither the activity nor a dialog window: the sheet
 * takes focus when shown and sends Esc to its window's own back, so the
 * sheet hides and dismisses exactly as Back makes it, refusals included.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun UmshBottomSheet(
    onDismissRequest: () -> Unit,
    modifier: Modifier = Modifier,
    sheetState: SheetState = rememberModalBottomSheetState(),
    containerColor: Color = BottomSheetDefaults.ContainerColor,
    contentColor: Color = contentColorFor(containerColor),
    content: @Composable ColumnScope.() -> Unit,
) {
    val focus = remember { FocusRequester() }
    var focused by remember { mutableStateOf(false) }
    // The sheet's own window, whose Back Esc is.
    var window by remember { mutableStateOf<View?>(null) }
    ModalBottomSheet(
        onDismissRequest = onDismissRequest,
        modifier = modifier
            .onPreviewKeyEvent { event ->
                if (event.key != Key.Escape) return@onPreviewKeyEvent false
                if (event.type == KeyEventType.KeyUp) {
                    window?.findViewTreeOnBackPressedDispatcherOwner()?.onBackPressedDispatcher?.onBackPressed()
                }
                true
            }
            .onFocusChanged { focused = it.hasFocus }
            .focusRequester(focus)
            .focusTarget(),
        sheetState = sheetState,
        containerColor = containerColor,
        contentColor = contentColor,
        dragHandle = { BottomSheetDefaults.DragHandle(Modifier.testTag(Tags.SHEET_DRAG_HANDLE)) },
    ) {
        val view = LocalView.current
        SideEffect { window = view }
        // Unless something in the sheet (a text field) has taken focus already.
        LaunchedEffect(Unit) { if (!focused) runCatching { focus.requestFocus() } }
        content()
    }
}
