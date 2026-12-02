package com.voria.umsh.designsystem

import android.content.ContentResolver
import android.database.ContentObserver
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext

/**
 * Draws motion as the system's Remove animations does, whatever the
 * setting: true or false for a test or a shot that needs one look (the
 * radar's glow, a still arc); null to follow the setting.
 */
val LocalReducedMotion = compositionLocalOf<Boolean?> { null }

/**
 * Whether motion is reduced: [LocalReducedMotion] if set, otherwise the
 * system's Remove animations (animator duration scale 0), read again
 * whenever that setting changes. Read from the setting itself, since the
 * framework's own copy may not have caught up when the change arrives.
 * A screen draws a still form in place of a looping animation, rather
 * than relying on the scale to stop it.
 */
@Composable
fun rememberReducedMotion(): Boolean {
    LocalReducedMotion.current?.let { return it }
    val context = LocalContext.current
    var reduced by remember(context) { mutableStateOf(animationsRemoved(context.contentResolver)) }
    DisposableEffect(context) {
        val observer = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean) {
                reduced = animationsRemoved(context.contentResolver)
            }
        }
        context.contentResolver.registerContentObserver(
            Settings.Global.getUriFor(Settings.Global.ANIMATOR_DURATION_SCALE),
            false,
            observer,
        )
        // The setting may have changed while nothing was observing it.
        reduced = animationsRemoved(context.contentResolver)
        onDispose { context.contentResolver.unregisterContentObserver(observer) }
    }
    return reduced
}

private fun animationsRemoved(resolver: ContentResolver): Boolean =
    Settings.Global.getFloat(resolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f
