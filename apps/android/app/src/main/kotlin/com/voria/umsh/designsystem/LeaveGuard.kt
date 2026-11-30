package com.voria.umsh.designsystem

import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.staticCompositionLocalOf

/** Asked whether a page may close: answers true to let it go, false to keep it. */
typealias LeaveAsk = (answer: (Boolean) -> Unit) -> Unit

/**
 * What the pages above the shell say when something other than their own
 * Back or Close would close them: a rail selection beside them (AO-1,
 * AP-4, AP-5). A page with no guard may go.
 */
class LeaveGuards {
    private val asks = HashMap<Any, LeaveAsk>()

    /** The answers each guard still owes. */
    private val owed = HashMap<LeaveAsk, MutableList<(Boolean) -> Unit>>()

    /** The key of the topmost page drawn, set by whatever draws the pages. */
    var topmost: Any? = null

    /** Asks the topmost page; [answer] may come later, from a dialog, and comes once. */
    fun askTopmost(answer: (Boolean) -> Unit) {
        val ask = topmost?.let(asks::get) ?: return answer(true)
        val pending = owed.getOrPut(ask) { mutableListOf() }
        lateinit var once: (Boolean) -> Unit
        once = { leave ->
            if (pending.remove(once)) {
                if (pending.isEmpty()) owed.remove(ask, pending)
                answer(leave)
            }
        }
        pending += once
        ask(once)
    }

    internal fun register(key: Any, ask: LeaveAsk) {
        asks[key] = ask
    }

    /**
     * [ask] no longer guards: its page stopped asking, or left this
     * composition with whatever dialog it was asking from. What it never
     * answered is answered false, so nothing waits on it.
     */
    internal fun unregister(key: Any, ask: LeaveAsk) {
        if (asks[key] === ask) asks.remove(key)
        owed[ask]?.toList()?.forEach { it(false) }
    }
}

/** The guards, and the key of the page being drawn, where a page above the shell is drawn beside the rail. */
class LeaveGuardScope(val guards: LeaveGuards, val key: Any)

val LocalLeaveGuard = staticCompositionLocalOf<LeaveGuardScope?> { null }

/**
 * While [enabled], a rail selection asks this page before closing it, as
 * its Back does: [ask] answers at once, or once a person has chosen.
 * Nothing where there is no rail beside the page.
 */
@Composable
fun LeaveGuard(enabled: Boolean, ask: LeaveAsk) {
    val scope = LocalLeaveGuard.current ?: return
    val current by rememberUpdatedState(ask)
    if (enabled) {
        DisposableEffect(scope) {
            val registered: LeaveAsk = { answer -> current(answer) }
            scope.guards.register(scope.key, registered)
            onDispose { scope.guards.unregister(scope.key, registered) }
        }
    }
}
