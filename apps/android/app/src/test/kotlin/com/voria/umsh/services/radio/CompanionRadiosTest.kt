package com.voria.umsh.services.radio

import com.voria.umsh.services.preferences.AppPreferences
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Choose a radio's inventory (P4-D8): only associations this phone has
 * used as its companion are offered out of their pairing window, never a
 * device associated only to be set up, until it is chosen and attaches.
 */
class CompanionRadiosTest {
    @get:Rule val temp = TemporaryFolder()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @After
    fun tearDown() = scope.cancel()

    private fun preferences() = AppPreferences(temp.root.resolve("preferences.preferences_pb"), scope)

    private val companion = "C4:7A:11:00:4F:2A"
    private val setUp = "D0:0D:00:00:9C:1E"

    @Test
    fun onlyCompanionUsedAssociationsAreOffered() {
        // Both associated; only the companion has attached as one.
        val inventory = setOf(companion, setUp)
        assertEquals(setOf(companion), CompanionRadios.offered(setOf(companion), inventory, administered = null))
    }

    /** Read against the inventory: a companion whose association is gone is not offered. */
    @Test
    fun theUsedSetIsIntersectedWithTheInventory() {
        assertEquals(emptySet<String>(), CompanionRadios.offered(setOf(companion), setOf(setUp), administered = null))
    }

    /** Keyed as the inventory keys them (uppercase addresses; the association IDs on API 31–32). */
    @Test
    fun keysMatchTheInventoryWhateverTheCase() {
        val offered = CompanionRadios.offered(setOf(companion.lowercase()), setOf(companion), administered = null)
        assertEquals(setOf(companion), offered)
    }

    @Test
    fun theAdministeredDeviceIsNeverOffered() {
        val offered = CompanionRadios.offered(setOf(companion, setUp), setOf(companion, setUp), administered = setUp.lowercase())
        assertEquals(setOf(companion), offered)
    }

    /** A set-up device chosen as the companion joins once it attaches as one; nothing moves out. */
    @Test
    fun aSetUpDeviceChosenAsCompanionJoins() = runBlocking<Unit> {
        val preferences = preferences()
        val registry = preferences.radioRegistry
        registry.bind(BoundRadio(RadioKind.Ble, companion, associationId = "7"))
        registry.attached(companion)
        assertEquals(setOf(companion), preferences.companionRadios.first())

        // Chosen, but not attached yet: not one of them.
        registry.bind(BoundRadio(RadioKind.Ble, setUp.lowercase(), associationId = "9", pending = PendingBinding.KnownAssociation))
        assertEquals(setOf(companion), preferences.companionRadios.first())
        registry.attached(setUp.lowercase())
        assertEquals(setOf(companion, setUp), preferences.companionRadios.first())

        // Released for another: still offered, as ADR 0005's released companion stays listed.
        registry.clear(setUp.lowercase())
        assertEquals(setOf(companion, setUp), preferences.companionRadios.first())
    }

    /** A bridged radio is no Bluetooth association: never in the set. */
    @Test
    fun onlyBluetoothRadiosAreRecorded() = runBlocking<Unit> {
        val preferences = preferences()
        preferences.radioRegistry.bind(BoundRadio(RadioKind.Tcp, "10.0.2.2:21838"))
        preferences.radioRegistry.attached("10.0.2.2:21838")
        assertEquals(emptySet<String>(), preferences.companionRadios.first())
    }
}
