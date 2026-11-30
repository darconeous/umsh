package com.voria.umsh.designsystem

import androidx.compose.foundation.focusGroup
import androidx.compose.foundation.layout.Box
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.navigationevent.compose.LocalNavigationEventDispatcherOwner
import androidx.navigationevent.compose.rememberNavigationEventDispatcherOwner

/**
 * [content], which a page or dialog surface may be drawn over while it
 * stays composed (D23). While [covered] it is neither read nor focused,
 * its Back handlers take nothing, and focus it already held is let go
 * (the keyboard with it), so a key meant for what covers it never
 * reaches it. The same composition either way, so nothing in it resets.
 */
@Composable
fun Covered(covered: Boolean, modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    val focus = LocalFocusManager.current
    var holdsFocus by remember { mutableStateOf(false) }
    LaunchedEffect(covered) {
        if (covered && holdsFocus) focus.clearFocus(force = true)
    }
    // Its handlers were registered after whatever covers it, so they would win.
    val back = rememberNavigationEventDispatcherOwner(enabled = !covered)
    Box(
        modifier
            .then(if (covered) Modifier.clearAndSetSemantics {} else Modifier)
            .onFocusChanged { holdsFocus = it.hasFocus }
            .focusProperties { if (covered) onEnter = { cancelFocusChange() } }
            .focusGroup(),
    ) {
        CompositionLocalProvider(LocalNavigationEventDispatcherOwner provides back, content = content)
    }
}
