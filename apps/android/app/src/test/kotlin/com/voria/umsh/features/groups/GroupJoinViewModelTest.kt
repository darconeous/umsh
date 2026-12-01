package com.voria.umsh.features.groups

import com.voria.umsh.core.MobileAppException
import com.voria.umsh.core.MobileException
import com.voria.umsh.models.GroupKind
import com.voria.umsh.models.GroupPreview
import com.voria.umsh.models.GroupSummary
import com.voria.umsh.models.JoinedGroup
import com.voria.umsh.models.Octets
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** Join group's lookup and join, over a fake host. */
@OptIn(ExperimentalCoroutinesApi::class)
class GroupJoinViewModelTest {
    private class Host : GroupJoinHost {
        val previews = HashMap<String, CompletableDeferred<GroupPreview>>()
        val joins = mutableListOf<Triple<String, String?, Boolean>>()
        val clears = mutableListOf<Boolean>()
        var joining = CompletableDeferred<JoinedGroup>()
        val rejoins = mutableListOf<String>()

        fun answer(input: String): CompletableDeferred<GroupPreview> = previews.getOrPut(input) { CompletableDeferred() }

        override suspend fun preview(input: String): GroupPreview = answer(input).await()

        override fun join(input: String, alias: String?, clearAlias: Boolean, openConversation: Boolean): Deferred<JoinedGroup> {
            joins += Triple(input, alias, openConversation)
            clears += clearAlias
            return joining
        }

        override fun rejoin(id: String): Deferred<Unit> {
            rejoins += id
            return CompletableDeferred(Unit)
        }
    }

    private fun preview(input: String, existing: GroupSummary? = null) = GroupPreview(
        input = input,
        isPrivate = false,
        canonicalName = input.lowercase(),
        displayName = input,
        key = Octets(ByteArray(32)),
        groupHintHex = "a41c",
        tint = Octets(byteArrayOf(0xA4.toByte(), 0x1C, 0x10)),
        existing = existing,
        nameConflict = null,
    )

    private fun stored(joined: Boolean, alias: String? = null) = GroupSummary(
        id = "ID", kind = GroupKind.Public, canonicalName = "hike-club", name = "hike-club", alias = alias,
        groupHintHex = "3f9a", tint = Octets(byteArrayOf(1, 2, 3)), regionCode = null, maxFloodHops = null,
        joinedPhone = joined, notificationsEnabled = false, joinedAtMs = null, conversationAddress = null,
    )

    @Before
    fun setUp() = Dispatchers.setMain(UnconfinedTestDispatcher())

    @After
    fun tearDown() = Dispatchers.resetMain()

    @Test
    fun theFieldsLineSaysWhyTextNamesNoGroup() {
        assertEquals(GroupInputProblem.NotAscii, GroupJoinViewModel.problem(MobileAppException.InvalidInput(MobileException.GroupNameNotAscii())))
        assertEquals(GroupInputProblem.TooLong, GroupJoinViewModel.problem(MobileAppException.InvalidInput(MobileException.GroupNameTooLong())))
        assertEquals(GroupInputProblem.NotGroup, GroupJoinViewModel.problem(MobileAppException.InvalidInput(MobileException.InvalidUri())))
        // Anything else is a failure dialog, not the field's line.
        assertNull(GroupJoinViewModel.problem(MobileAppException.Busy()))
    }

    @Test
    fun anEditOrANewerLookupOutrunsAnOlderAnswer() {
        val host = Host()
        val model = GroupJoinViewModel(host)
        model.lookUp("ridge")
        model.lookUp("ridge-runners")
        host.answer("ridge-runners").complete(preview("ridge-runners"))
        host.answer("ridge").complete(preview("ridge"))
        assertEquals("ridge-runners", model.preview.value?.input)

        model.lookUp(" hike-club ")
        model.edited()
        host.answer("hike-club").complete(preview("hike-club"))
        assertNull("the field changed since", model.preview.value)

        model.lookUp("Café")
        host.answer("Café").completeExceptionally(MobileAppException.InvalidInput(MobileException.GroupNameNotAscii()))
        assertEquals(GroupInputProblem.NotAscii, model.problem.value)
        assertNull(model.preview.value)
        model.edited()
        assertNull(model.problem.value)

        model.lookUp("x")
        host.answer("x").completeExceptionally(MobileAppException.Busy())
        assertTrue(model.failure.value is GroupJoinFailure.NotLookedUp)
        assertNull(model.problem.value)
    }

    @Test
    fun joinSendsWhatWasLookedUpOnceAndSaysWhenDone() = runBlocking {
        val host = Host()
        val model = GroupJoinViewModel(host)
        model.join("ignored", openConversation = false)
        assertTrue("nothing looked up, nothing joined", host.joins.isEmpty())

        model.lookUp("hike-club")
        host.answer("hike-club").complete(preview("hike-club", existing = stored(joined = true)))
        assertTrue(model.preview.value!!.alreadyJoined)
        model.join("  Hikers ", openConversation = true)
        model.join("again", openConversation = true)
        assertEquals("one join at a time", listOf(Triple("hike-club", "Hikers", true)), host.joins)
        assertTrue(model.joining.value)
        host.joining.complete(JoinedGroup("ID", "chat"))
        assertEquals(JoinedGroup("ID", "chat"), withTimeout(1_000) { model.joined.first() })
        assertFalse(model.joining.value)

        host.joining = CompletableDeferred()
        model.join("", openConversation = false)
        assertEquals(Triple("hike-club", null, false), host.joins.last())
        assertEquals("no alias to clear", false, host.clears.last())
        host.joining.completeExceptionally(MobileAppException.GroupTableFull())
        assertTrue(model.failure.value is GroupJoinFailure.NotJoined)
        model.dismissFailure()
        assertNull(model.failure.value)

        // A left built-in group is held, not joined: Join, not Update.
        assertFalse(preview("public", existing = stored(joined = false)).alreadyJoined)

        // Update with the alias field cleared clears the held group's alias; a typed one sets it.
        model.lookUp("hike")
        host.answer("hike").complete(preview("hike", existing = stored(joined = true, alias = "Hikers")))
        host.joining = CompletableDeferred(JoinedGroup("ID", null))
        model.join(" ", openConversation = false)
        withTimeout(1_000) { model.joined.first() }
        assertEquals(Triple("hike", null, false), host.joins.last())
        assertTrue(host.clears.last())
        model.join("Ridge", openConversation = false)
        withTimeout(1_000) { model.joined.first() }
        assertFalse(host.clears.last())
        model.rejoin("PUBLIC")
        assertEquals(listOf("PUBLIC"), host.rejoins)
        assertEquals(JoinedGroup("PUBLIC", null), withTimeout(1_000) { model.joined.first() })
    }
}
