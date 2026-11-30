package com.voria.umsh.designsystem

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AlertDialogDefaults
import androidx.compose.material3.BasicAlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ProvideTextStyle
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.unit.Constraints
import androidx.compose.material3.LocalContentColor
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import com.voria.umsh.app.Tags

/**
 * The app's one dialog (lint's `RawAlertDialog` keeps Material's out of
 * the screens). Its body scrolls, so at large text and in landscape the
 * title and buttons stay on screen and the body moves under them.
 *
 * With a [field] (a name to type), the dialog is laid out edge to edge
 * and padded for the keyboard, and the whole dialog scrolls, so the field
 * and the buttons stay above the IME at any text size; [dismissButton]
 * then [confirmButton] sit at its end.
 *
 * [overlay] draws over the body's visible area, not its scrolled content
 * (the failure dialog's copy notice), so it needs a [body] or a [field].
 * An [icon] sits centered above the title, which it centers, in either form.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun UmshAlertDialog(
    onDismissRequest: () -> Unit,
    confirmButton: @Composable () -> Unit,
    modifier: Modifier = Modifier,
    dismissButton: (@Composable () -> Unit)? = null,
    icon: (@Composable () -> Unit)? = null,
    title: String? = null,
    field: (@Composable ColumnScope.() -> Unit)? = null,
    overlay: (@Composable BoxScope.() -> Unit)? = null,
    body: (@Composable ColumnScope.() -> Unit)? = null,
) {
    require(overlay == null || body != null || field != null) { "An overlay draws over a body or a field" }
    if (field == null) {
        AlertDialog(
            onDismissRequest = onDismissRequest,
            // Both buttons in the app's own row: Material's lays a button
            // that wraps to several lines over the one after it.
            confirmButton = { DialogButtons(dismissButton, confirmButton) },
            modifier = modifier,
            icon = icon,
            title = title?.let { { Text(it, Modifier.semantics { heading() }) } },
            text = if (body == null) {
                null
            } else {
                {
                    Box {
                        Column(Modifier.verticalScroll(rememberScrollState()).testTag(Tags.DIALOG_BODY), content = body)
                        overlay?.invoke(this)
                    }
                }
            },
        )
        return
    }
    BasicAlertDialog(
        onDismissRequest = onDismissRequest,
        properties = DialogProperties(decorFitsSystemWindows = false),
        // Safe drawing takes in the keyboard.
        modifier = modifier.safeDrawingPadding(),
    ) {
        Surface(
            shape = AlertDialogDefaults.shape,
            color = AlertDialogDefaults.containerColor,
            tonalElevation = AlertDialogDefaults.TonalElevation,
        ) {
            Box {
                Column(Modifier.verticalScroll(rememberScrollState()).testTag(Tags.DIALOG_BODY).padding(24.dp)) {
                    if (icon != null) {
                        CompositionLocalProvider(LocalContentColor provides AlertDialogDefaults.iconContentColor) {
                            Box(Modifier.fillMaxWidth().padding(bottom = 16.dp), contentAlignment = Alignment.Center) { icon() }
                        }
                    }
                    if (title != null) {
                        Text(
                            title,
                            style = MaterialTheme.typography.headlineSmall,
                            color = AlertDialogDefaults.titleContentColor,
                            textAlign = if (icon != null) TextAlign.Center else TextAlign.Start,
                            modifier = Modifier.fillMaxWidth().padding(bottom = 16.dp).semantics { heading() },
                        )
                    }
                    if (body != null) {
                        CompositionLocalProvider(LocalContentColor provides AlertDialogDefaults.textContentColor) {
                            ProvideTextStyle(MaterialTheme.typography.bodyMedium) {
                                Column(Modifier.padding(bottom = 16.dp), content = body)
                            }
                        }
                    }
                    field()
                    DialogButtons(dismissButton, confirmButton, Modifier.padding(top = 24.dp))
                }
                overlay?.invoke(this)
            }
        }
    }
}

/**
 * [dismissButton] then [confirmButton] side by side at the row's end, or,
 * when they do not fit (long words, large text), stacked at the end with
 * [confirmButton] on top, as Material stacks a dialog's buttons.
 */
@Composable
private fun DialogButtons(
    dismissButton: (@Composable () -> Unit)?,
    confirmButton: @Composable () -> Unit,
    modifier: Modifier = Modifier,
) {
    Layout(contents = listOf(dismissButton ?: {}, confirmButton), modifier = modifier.fillMaxWidth()) { (dismisses, confirms), constraints ->
        val gap = BUTTON_GAP.roundToPx()
        val stackGap = STACK_GAP.roundToPx()
        val width = constraints.maxWidth
        val loose = constraints.copy(minWidth = 0, minHeight = 0)
        val wanted = (dismisses + confirms).sumOf { it.maxIntrinsicWidth(Constraints.Infinity) } +
            if (dismisses.isEmpty()) 0 else gap
        val dismiss = dismisses.map { it.measure(loose) }
        val confirm = confirms.map { it.measure(loose) }
        if (wanted <= width) {
            val height = (dismiss + confirm).maxOf { it.height }
            layout(width, height) {
                var x = width
                (confirm + dismiss).forEach {
                    x -= it.width
                    it.placeRelative(x, (height - it.height) / 2)
                    x -= gap
                }
            }
        } else {
            val stack = confirm + dismiss
            val height = stack.sumOf { it.height } + stackGap * (stack.size - 1)
            layout(width, height) {
                var y = 0
                stack.forEach {
                    it.placeRelative(width - it.width, y)
                    y += it.height + stackGap
                }
            }
        }
    }
}

private val BUTTON_GAP = 8.dp
private val STACK_GAP = 12.dp
