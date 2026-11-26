package com.voria.umsh.services.regions

import com.voria.umsh.core.MobileRegionDataSourceRecord
import com.voria.umsh.core.MobileRegionDatabase
import com.voria.umsh.core.MobileRegionException
import com.voria.umsh.core.MobileRegionLookupRecord
import com.voria.umsh.core.MobileRegionPositionRecord
import com.voria.umsh.core.MobileRegionProposalRecord
import com.voria.umsh.services.mobilecore.AppLog
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext

/** Why there are no region answers. */
enum class RegionUnavailable {
    /** This build carries no region database. */
    NoDatabase,

    /** The database could not be copied out or opened: a bad or missing file. */
    CannotOpen,
}

/** Where the region database stands. */
sealed interface RegionState {
    /** Not opened yet: a reader shows nothing rather than a failure. */
    data object Loading : RegionState

    data class Ready(val datasetVersion: String, val regionCount: Int) : RegionState

    data class Unavailable(val reason: RegionUnavailable) : RegionState
}

/**
 * The region database this app answers "which regions cover here?" from,
 * one for the process: copied out ([RegionDatabaseCopy]) and opened on
 * first need, never closed. It is derived data, the same on every phone,
 * so it lives apart from the app's own files: erasing them, or a test
 * discarding its own, leaves it open.
 *
 * Nothing here decides anything geographic; the core answers. Every call
 * runs on [io], since the core's SQLite read blocks (briefly: a worst-case
 * lookup is about a millisecond).
 */
class RegionService(
    private val copy: RegionDatabaseCopy,
    scope: CoroutineScope,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    private val _state = MutableStateFlow<RegionState>(RegionState.Loading)
    val state: StateFlow<RegionState> = _state.asStateFlow()

    private val opening = scope.async(io, start = CoroutineStart.LAZY) { open() }

    /** Start opening the database, once; later calls do nothing. */
    fun load() {
        opening.start()
    }

    /** Every region covering one exact position. Throws `MobileRegionException`. */
    suspend fun lookup(latitude: Double, longitude: Double): MobileRegionLookupRecord {
        val database = database()
        return withContext(io) { database.lookup(latitude, longitude) }
    }

    /**
     * A region configuration for [position], against what the device holds.
     * Throws `MobileRegionException`.
     */
    suspend fun propose(
        position: MobileRegionPositionRecord,
        currentRegions: List<String>,
        currentDefaultRegion: ByteArray?,
    ): MobileRegionProposalRecord {
        val database = database()
        return withContext(io) { database.propose(position, currentRegions, currentDefaultRegion) }
    }

    /** Every source the regions were drawn from, as the database credits them. Throws `MobileRegionException`. */
    suspend fun sources(): List<MobileRegionDataSourceRecord> {
        val database = database()
        return withContext(io) { database.sources() }
    }

    /** The open database, waiting for it to open; `DatabaseUnavailable` when it cannot. */
    private suspend fun database(): MobileRegionDatabase =
        opening.also { it.start() }.await() ?: throw MobileRegionException.DatabaseUnavailable()

    /**
     * Every failure, not only the expected ones, ends [RegionState.Unavailable]:
     * an exception left to escape would fail [opening] for the process,
     * leave the state `Loading` and rethrow raw to every later caller.
     */
    private fun open(): MobileRegionDatabase? {
        val file = try {
            copy.ensure()
        } catch (error: Exception) {
            if (error is CancellationException) throw error
            AppLog.e(TAG, "region database not copied: ${error.javaClass.simpleName}")
            _state.value = RegionState.Unavailable(RegionUnavailable.CannotOpen)
            return null
        }
        if (file == null) {
            AppLog.i(TAG, "this build carries no region database")
            _state.value = RegionState.Unavailable(RegionUnavailable.NoDatabase)
            return null
        }
        return try {
            MobileRegionDatabase.open(file.absolutePath).also { database ->
                _state.value = RegionState.Ready(database.datasetVersion(), database.regionCount().toInt())
                AppLog.i(TAG, "region database ${database.datasetVersion()} open")
            }
        } catch (error: Exception) {
            if (error is CancellationException) throw error
            AppLog.e(TAG, "region database not opened: ${error.javaClass.simpleName}")
            _state.value = RegionState.Unavailable(RegionUnavailable.CannotOpen)
            null
        }
    }

    private companion object {
        const val TAG = "umsh.regions"
    }
}
