package com.voria.umsh.features.groups

import com.voria.umsh.models.GroupKind
import com.voria.umsh.models.GroupSummary
import com.voria.umsh.models.Octets
import org.junit.Assert.assertEquals
import org.junit.Test

/** Which groups Settings › Groups lists, Join group suggests, and New group chat offers. */
class GroupListsTest {
    private fun group(id: String, kind: GroupKind, joined: Boolean, conversation: String? = null) = GroupSummary(
        id = id, kind = kind, canonicalName = null, name = id, alias = null, groupHintHex = "0000",
        tint = Octets(byteArrayOf(0, 0, 0)), regionCode = null, maxFloodHops = null, joinedPhone = joined,
        notificationsEnabled = true, joinedAtMs = null, conversationAddress = conversation,
    )

    private val groups = listOf(
        group("public", GroupKind.Builtin, joined = true, conversation = "p"),
        group("emergency", GroupKind.Builtin, joined = false),
        group("hike", GroupKind.Public, joined = true),
        group("fire", GroupKind.PrivateKey, joined = true, conversation = "f"),
        group("left", GroupKind.Public, joined = false),
    )

    @Test
    fun joinedSuggestedAndWithoutAConversation() {
        assertEquals(listOf("public", "hike", "fire"), GroupLists.joined(groups).map { it.id })
        assertEquals("only built-in groups come back as suggestions", listOf("emergency"), GroupLists.suggested(groups).map { it.id })
        assertEquals(listOf("hike"), GroupLists.withoutConversation(groups).map { it.id })
    }
}
