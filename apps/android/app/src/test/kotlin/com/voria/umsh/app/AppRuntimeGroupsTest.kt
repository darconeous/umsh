package com.voria.umsh.app

import com.voria.umsh.core.MobileAppException
import com.voria.umsh.features.groups.GroupInputProblem
import com.voria.umsh.features.groups.GroupJoinViewModel
import com.voria.umsh.features.groups.GroupLists
import com.voria.umsh.models.GroupKind
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.flow.first
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Phone-side groups over the real core and the staged air (§4.1 `GroupsTest`). */
class AppRuntimeGroupsTest {
    @get:Rule val temp = TemporaryFolder()

    private lateinit var staged: StagedHost

    @After
    fun tearDown() = runBlocking { staged.close() }

    private suspend fun start(): AppRuntime {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        staged.stateWhere { state -> state.groups.any { it.canonicalName == "public" } }
        return runtime
    }

    private suspend fun problemOf(runtime: AppRuntime, input: String): GroupInputProblem? = try {
        runtime.previewGroup(input)
        null
    } catch (error: MobileAppException) {
        GroupJoinViewModel.problem(error)
    }

    @Test
    fun createJoinByNameAndByInvitationAlreadyJoinedAndAConflict() = runBlocking<Unit> {
        val runtime = start()

        // New private group: joined on this phone, under the name given.
        val fire = runtime.createPrivateGroup(" Fire ").await()
        val created = staged.stateWhere { state -> state.groups.any { it.id == fire } }.groups.first { it.id == fire }
        assertEquals(GroupKind.PrivateKey, created.kind)
        assertEquals("Fire", created.name)
        assertTrue(created.joinedPhone)
        assertNull("a new group has no conversation until asked", created.conversationAddress)

        // Its invitation carries the key; looking it up finds it joined (board 8).
        val invitation = runtime.groupInvitation(fire).await()
        assertTrue(invitation, invitation.startsWith("umsh:gk:"))
        val again = runtime.previewGroup(invitation)
        assertTrue(again.isPrivate)
        assertTrue(again.alreadyJoined)
        assertEquals(fire, again.existing?.id)
        assertEquals(32, again.key.size)

        // Join by name, with an alias kept on this phone (board 6).
        val byName = runtime.previewGroup("hike-club")
        assertFalse(byName.isPrivate)
        assertEquals("hike-club", byName.canonicalName)
        assertNull(byName.existing)
        val joined = runtime.joinGroup(byName.input, " Hikers ", openConversation = false).await()
        assertNull(joined.conversationAddress)
        val hike = staged.stateWhere { state -> state.groups.any { it.id == joined.groupRecordId } }.groups.first { it.id == joined.groupRecordId }
        assertEquals(GroupKind.Public, hike.kind)
        assertEquals("Hikers", hike.alias)
        assertTrue(runtime.previewGroup("HIKE-CLUB").alreadyJoined)

        // Update keeps the alias with none given, and clears it when asked.
        runtime.joinGroup("hike-club", null, openConversation = false).await()
        assertEquals("Hikers", runtime.appState.value!!.groups.first { it.id == joined.groupRecordId }.alias)
        runtime.joinGroup("hike-club", null, openConversation = false, clearAlias = true).await()
        assertNull(staged.stateWhere { state -> state.groups.any { it.id == joined.groupRecordId && it.alias == null } }.groups.first { it.id == joined.groupRecordId }.alias)

        // Left, a private group's key goes; a different group called the same is a conflict, not the same (board 9).
        runtime.leaveGroup(fire).await()
        staged.stateWhere { state -> state.groups.none { it.id == fire } }
        val other = runtime.createPrivateGroup("fire").await()
        val conflict = runtime.previewGroup(invitation)
        assertNull(conflict.existing)
        assertEquals(other, conflict.nameConflict?.id)
        assertEquals("Fire", conflict.displayName)

        // Joining the invitation again opens its conversation when asked.
        val rejoined = runtime.joinGroup(invitation, null, openConversation = true).await()
        assertNotNull(rejoined.conversationAddress)
        val state = staged.stateWhere { s -> s.groupConversations.any { it.address == rejoined.conversationAddress } }
        assertEquals(2, state.groups.count { it.joinedPhone && it.name.equals("fire", ignoreCase = true) })
    }

    @Test
    fun publicIsLeftAndRejoinedFromTheSuggestions() = runBlocking<Unit> {
        val runtime = start()
        val public = runtime.appState.value!!.groups.first { it.canonicalName == "public" }
        assertTrue(public.joinedPhone)
        assertTrue(GroupLists.suggested(runtime.appState.value!!.groups).isEmpty())

        runtime.leaveGroup(public.id).await()
        val left = staged.stateWhere { state -> state.groups.any { it.id == public.id && !it.joinedPhone } }
        assertEquals("a built-in group stays, to be suggested", listOf(public.id), GroupLists.suggested(left.groups).map { it.id })
        assertTrue(left.groupConversations.none { it.group.id == public.id })
        // Looking it up by name finds it held, but not joined: a join, not an update.
        val preview = runtime.previewGroup("public")
        assertEquals(public.id, preview.existing?.id)
        assertFalse(preview.alreadyJoined)

        runtime.rejoinGroup(public.id).await()
        val back = staged.stateWhere { state -> state.groups.any { it.id == public.id && it.joinedPhone } }
        assertTrue(GroupLists.suggested(back.groups).isEmpty())
    }

    @Test
    fun textThatNamesNoGroupSaysWhy() = runBlocking<Unit> {
        val runtime = start()
        assertEquals(GroupInputProblem.NotAscii, problemOf(runtime, "Café"))
        assertEquals(GroupInputProblem.TooLong, problemOf(runtime, "a".repeat(65)))
        assertEquals(GroupInputProblem.NotGroup, problemOf(runtime, "umsh:gk:abc"))
        assertEquals(GroupInputProblem.NotGroup, problemOf(runtime, "umsh:n:7cQR"))
        assertNull(problemOf(runtime, "a".repeat(64)))
    }

    /**
     * A phone holding as many groups as it can refuses the next, keeping
     * nothing; and joining reaches the staged radio's host group table when
     * the radio reports one.
     */
    @Test
    fun aFullTableRefusesTheNextAndJoinsReachTheRadio() = runBlocking<Unit> {
        val runtime = start()
        val before = runtime.radio.value?.provisioning?.hostGroupCount
        val joinedBefore = runtime.appState.value!!.groups.count { it.joinedPhone }
        val first = runtime.createPrivateGroup("Ridge SAR").await()
        staged.stateWhere { state -> state.groups.any { it.id == first } }
        if (before != null) {
            withTimeout(StagedHost.TIMEOUT) { runtime.radio.first { it?.provisioning?.hostGroupCount == before + 1 } }
        }
        println("host group count before=$before joined=$joinedBefore")

        var made = 1
        while (true) {
            try {
                runtime.createPrivateGroup("Group $made").await()
                made++
            } catch (error: MobileAppException.GroupTableFull) {
                break
            }
            if (made > 64) fail("never full")
        }
        val full = runtime.reload(full = false).let { it.await(); runtime.appState.value!! }
        val joined = full.groups.count { it.joinedPhone }
        assertEquals("the refused group is not kept", joinedBefore + made, joined)
        try {
            runtime.joinGroup("ridge-runners", null, openConversation = false).await()
            fail("joined past a full table")
        } catch (_: MobileAppException.GroupTableFull) {
        }
        assertTrue(runtime.appState.value!!.groups.none { it.canonicalName == "ridge-runners" })
        println("table full at $joined joined groups; host group count now ${runtime.radio.value?.provisioning?.hostGroupCount}")
    }
}
