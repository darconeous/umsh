package com.voria.umsh.designsystem

import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.graphicsLayer

/** Material's opacity for what cannot be used now. */
private const val DISABLED_ALPHA = 0.38f

/**
 * Drawn at [alpha], as something out of reach. Unlike `Modifier.alpha`, it
 * does not clip: an avatar's outline and star reach past its square.
 */
fun Modifier.dimmed(alpha: Float = DISABLED_ALPHA): Modifier = graphicsLayer {
    this.alpha = alpha
    compositingStrategy = CompositingStrategy.ModulateAlpha
}
