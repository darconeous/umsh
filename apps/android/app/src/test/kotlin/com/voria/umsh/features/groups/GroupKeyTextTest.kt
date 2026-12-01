package com.voria.umsh.features.groups

import java.util.UUID
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** A private group key never reaches saved state; anything else does as it is. */
class GroupKeyTextTest {
    private val invitation = "umsh:gk:" + "A".repeat(43)

    @Test
    fun aKeyIsSealedAndOpensOnlyInThisProcess() {
        val sealed = GroupKeyText.seal(invitation)
        assertFalse(sealed.contains(invitation))
        assertFalse(sealed.contains("A".repeat(43)))
        assertEquals("the same text seals the same way", sealed, GroupKeyText.seal(invitation))
        assertEquals(invitation, GroupKeyText.open(sealed))
        // The deprecated spelling, any case, with spaces, and one the core cannot read all hold a key.
        assertTrue(GroupKeyText.holdsKey("  UMSH:CK:xyz "))
        assertTrue(GroupKeyText.holdsKey("umsh:gk:not-a-key"))
        assertNotEquals("  UMSH:CK:xyz ", GroupKeyText.seal("  UMSH:CK:xyz "))
        // A handle from before the process started opens to nothing.
        // (The handle's own form with an ID no seal in this process made.)
        val unknown = sealed.dropLast(36) + UUID.randomUUID()
        assertNotEquals(sealed, unknown)
        assertNull(GroupKeyText.open(unknown))
    }

    @Test
    fun otherTextIsSavedAsItIs() {
        for (text in listOf("", "hike-club", "umsh:gs:hike-club", "umsh:n:xyz", "Café")) {
            assertFalse(text, GroupKeyText.holdsKey(text))
            assertEquals(text, GroupKeyText.seal(text))
            assertEquals(text, GroupKeyText.open(text))
        }
    }

    @Test
    fun theFieldSaverRestoresAKeyOnlyWhileItIsHeld() {
        val saver = GroupKeyText.FieldSaver
        val saved = with(saver) { androidx.compose.runtime.saveable.SaverScope { true }.save(invitation) }!!
        assertEquals(invitation, saver.restore(saved))
        assertEquals("", saver.restore("\u0000held:gone"))
        assertEquals("hike-club", with(saver) { androidx.compose.runtime.saveable.SaverScope { true }.save("hike-club") })
    }
}
