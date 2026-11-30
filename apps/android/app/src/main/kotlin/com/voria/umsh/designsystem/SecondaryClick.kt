package com.voria.umsh.designsystem

import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.PointerEventType
import androidx.compose.ui.input.pointer.isSecondaryPressed
import androidx.compose.ui.input.pointer.pointerInput

/**
 * A mouse's right click (or a touchpad's two-finger click) opens what a
 * long press opens (D26, G9), on its release. The press is taken before
 * the element's own handlers see it, and every event up to its release,
 * so the primary action (open the row, the bubble's own gestures) never
 * fires too. Null, for an element with no menu, leaves the click to the
 * element. Nested, the outermost takes the click: a press another
 * element has already taken is left alone.
 */
fun Modifier.secondaryClick(onClick: (() -> Unit)?): Modifier = if (onClick == null) this else composed {
    val current by rememberUpdatedState(onClick)
    pointerInput(Unit) {
        awaitPointerEventScope {
            while (true) {
                val press = awaitPointerEvent(PointerEventPass.Initial)
                if (press.type != PointerEventType.Press || !press.buttons.isSecondaryPressed) continue
                if (press.changes.any { it.isConsumed }) continue
                press.changes.forEach { it.consume() }
                // The rest of this press is ours too; what it opens opens on
                // the release, as a click's action does.
                while (true) {
                    val event = awaitPointerEvent(PointerEventPass.Initial)
                    event.changes.forEach { it.consume() }
                    if (event.changes.none { it.pressed }) break
                }
                current()
            }
        }
    }
}
