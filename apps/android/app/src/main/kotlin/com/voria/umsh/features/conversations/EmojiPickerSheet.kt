package com.voria.umsh.features.conversations

import android.content.Context
import android.view.ContextThemeWrapper
import android.view.MotionEvent
import android.widget.FrameLayout
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.viewinterop.AndroidView
import androidx.emoji2.emojipicker.EmojiPickerView
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.UmshBottomSheet

/** The message menu's More reactions: any emoji, from the platform's picker. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun EmojiPickerSheet(onPick: (String) -> Unit, onDismiss: () -> Unit) {
    val pick by rememberUpdatedState(onPick)
    UmshBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        modifier = Modifier.testTag(Tags.EMOJI_PICKER),
    ) {
        AndroidView(
            factory = { context ->
                val picker = EmojiPickerView(ContextThemeWrapper(context, R.style.Theme_Umsh_EmojiPicker))
                picker.setOnEmojiPickedListener { pick(it.emoji) }
                DragKeeper(context).apply { addView(picker) }
            },
            modifier = Modifier.navigationBarsPadding().fillMaxWidth().fillMaxHeight(PICKER_HEIGHT),
        )
    }
}

/**
 * Keeps a drag that starts in it for the view it holds. The sheet would
 * otherwise claim every one before the picker's list sees that it is a
 * scroll. What the list cannot scroll still reaches the sheet, as nested scroll.
 */
private class DragKeeper(context: Context) : FrameLayout(context) {
    override fun onInterceptTouchEvent(event: MotionEvent): Boolean {
        if (event.actionMasked == MotionEvent.ACTION_DOWN) parent.requestDisallowInterceptTouchEvent(true)
        return false
    }
}

/** Of the window's: tall enough to browse, with the thread still in sight. */
private const val PICKER_HEIGHT = 0.5f
