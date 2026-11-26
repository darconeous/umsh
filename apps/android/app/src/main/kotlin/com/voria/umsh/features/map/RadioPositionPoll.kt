package com.voria.umsh.features.map

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay

/**
 * Asks the radio where it is while the map shows (iOS `RadioPositionPoll`):
 * once on arriving and every minute while the app is started. The radio
 * never volunteers its fix, and the map is the one screen that keeps
 * asking: it draws This radio and measures every row from it. A radio
 * with no receiver ([needed] false) is never asked. Leaving the Map tab
 * leaves the composition, which ends the poll.
 */
@Composable
fun RadioPositionPoll(needed: Boolean, refresh: () -> Unit) {
    val owner = LocalLifecycleOwner.current
    val ask by rememberUpdatedState(refresh)
    LaunchedEffect(needed, owner) {
        if (!needed) return@LaunchedEffect
        owner.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                ask()
                delay(INTERVAL_MS)
            }
        }
    }
}

private const val INTERVAL_MS = 60_000L
