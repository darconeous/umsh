package com.voria.umsh.designsystem

import org.junit.Assert.assertEquals
import org.junit.Test

/** What a rail selection asks the topmost page above the shell (P5h). */
class LeaveGuardsTest {
    @Test
    fun aPageWithNoGuardMayGo() {
        val guards = LeaveGuards()
        guards.topmost = "page"
        val answers = mutableListOf<Boolean>()
        guards.askTopmost(answers::add)
        assertEquals(listOf(true), answers)
    }

    @Test
    fun onlyTheTopmostPagesGuardIsAsked() {
        val guards = LeaveGuards()
        guards.register("beneath") { it(false) }
        val asked = mutableListOf<(Boolean) -> Unit>()
        guards.register("top") { asked += it }
        guards.topmost = "top"
        val answers = mutableListOf<Boolean>()
        guards.askTopmost(answers::add)
        // Answered later, as a dialog does.
        assertEquals(emptyList<Boolean>(), answers)
        asked.single()(true)
        assertEquals(listOf(true), answers)
    }

    @Test
    fun anUnregisteredGuardNoLongerAsks() {
        val guards = LeaveGuards()
        val refuse: LeaveAsk = { it(false) }
        guards.register("page", refuse)
        guards.topmost = "page"
        val answers = mutableListOf<Boolean>()
        guards.askTopmost(answers::add)
        // Another registration under the same key is not removed by the first's leaving.
        val other: LeaveAsk = { it(false) }
        guards.register("page", other)
        guards.unregister("page", refuse)
        guards.askTopmost(answers::add)
        guards.unregister("page", other)
        guards.askTopmost(answers::add)
        assertEquals(listOf(false, false, true), answers)
    }

    /** A guard that goes while its dialog asks (the page moved composition, say) answers false. */
    @Test
    fun aGuardThatGoesWhileAskingAnswersFalse() {
        val guards = LeaveGuards()
        val asked = mutableListOf<(Boolean) -> Unit>()
        val ask: LeaveAsk = { asked += it }
        guards.register("page", ask)
        guards.topmost = "page"
        val answers = mutableListOf<Boolean>()
        guards.askTopmost(answers::add)
        guards.unregister("page", ask)
        assertEquals(listOf(false), answers)
        // A dialog restored elsewhere answering late changes nothing.
        asked.single()(true)
        assertEquals(listOf(false), answers)
    }

    /** An answer comes once, and a guard that answered owes nothing when it goes. */
    @Test
    fun anAnswerComesOnce() {
        val guards = LeaveGuards()
        val asked = mutableListOf<(Boolean) -> Unit>()
        val ask: LeaveAsk = { asked += it }
        guards.register("page", ask)
        guards.topmost = "page"
        val answers = mutableListOf<Boolean>()
        guards.askTopmost(answers::add)
        asked.single()(true)
        asked.single()(false)
        guards.unregister("page", ask)
        assertEquals(listOf(true), answers)
    }
}
