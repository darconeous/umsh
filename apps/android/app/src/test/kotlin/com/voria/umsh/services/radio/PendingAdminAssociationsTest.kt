package com.voria.umsh.services.radio

import com.voria.umsh.app.AppCoreHost
import com.voria.umsh.app.AppPaths
import com.voria.umsh.app.MemoryVaults
import com.voria.umsh.app.StartOrigin
import com.voria.umsh.app.VaultLog
import com.voria.umsh.services.preferences.AppPreferences
import java.time.Clock
import java.util.Collections
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Process death mid-pairing (P4-D10): an association made for an
 * administrative attach stays pending until the attach settles, and one
 * still pending at the next start is undone, headless starts included.
 */
class PendingAdminAssociationsTest {
    @get:Rule val temp = TemporaryFolder()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val released: MutableList<String> = Collections.synchronizedList(mutableListOf())
    private val bindings = RadioBindings { released += it }

    @After
    fun tearDown() = scope.cancel()

    private fun preferences(paths: AppPaths) = AppPreferences(paths.preferences, scope)

    @Test
    fun anAssociationIsPendingUntilItsAttachSettles() = runBlocking<Unit> {
        val pending = preferences(AppPaths(temp.newFolder(), temp.newFolder(), temp.newFolder())).pendingAdminAssociations
        pending.add("11")
        pending.add("12")
        assertEquals(setOf("11", "12"), pending.pending())
        // Attached: committed.
        pending.settle("11")
        assertEquals(setOf("12"), pending.pending())
    }

    /** Only what is still pending is undone, and then it is pending no longer. */
    @Test
    fun onlyPendingEntriesAreUndone() = runBlocking<Unit> {
        val pending = preferences(AppPaths(temp.newFolder(), temp.newFolder(), temp.newFolder())).pendingAdminAssociations
        pending.add("11")
        pending.add("12")
        pending.settle("11")
        PendingAdminAssociations.undoCutOff(pending, bindings)
        assertEquals(listOf("12"), released)
        assertEquals(emptySet<String>(), pending.pending())
        PendingAdminAssociations.undoCutOff(pending, bindings)
        assertEquals(listOf("12"), released)
    }

    /** The next process's first start, a headless one included, undoes what the last left. */
    @Test
    fun aHeadlessStartRunsTheUndo() = runBlocking<Unit> {
        val paths = AppPaths(temp.newFolder(), temp.newFolder(), temp.newFolder())
        val preferences = preferences(paths)
        preferences.pendingAdminAssociations.add("13")
        val vaults = MemoryVaults(VaultLog()).apply { identity.secret = ByteArray(32) { 9 } }
        val host = AppCoreHost(
            paths, vaults, preferences, { 65026u }, Clock.systemUTC(), MutableSharedFlow(), true,
            CoroutineScope(SupervisorJob() + Dispatchers.Default), bindings = bindings,
        )
        try {
            assertTrue(host.ensureRuntime(origin = StartOrigin.Headless).await())
            assertEquals(listOf("13"), released)
            assertEquals(emptySet<String>(), preferences.pendingAdminAssociations.pending())
        } finally {
            withTimeout(20_000) { host.shutdown() }
        }
    }
}
