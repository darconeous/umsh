package com.voria.umsh.designsystem

import android.content.res.Configuration
import androidx.compose.runtime.Composable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.platform.LocalConfiguration

/**
 * Whether a hardware keyboard is attached, for a test to pin either way
 * beside [LocalWindowOverride]: every emulator reports one, so the
 * configuration alone cannot test both. Null reads the configuration.
 */
val LocalHardwareKeyboard = staticCompositionLocalOf<Boolean?> { null }

/** A hardware keyboard is attached and open: Enter sends in the composer (D26). */
@Composable
fun hasHardwareKeyboard(): Boolean {
    LocalHardwareKeyboard.current?.let { return it }
    val configuration = LocalConfiguration.current
    return configuration.keyboard == Configuration.KEYBOARD_QWERTY &&
        configuration.hardKeyboardHidden == Configuration.HARDKEYBOARDHIDDEN_NO
}
