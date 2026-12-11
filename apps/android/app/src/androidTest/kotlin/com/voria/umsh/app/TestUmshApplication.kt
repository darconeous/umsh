package com.voria.umsh.app

import android.content.Context
import android.content.Intent
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.app.debug.FakeRadioScanSource
import com.voria.umsh.core.MobileDeviceSetup
import com.voria.umsh.features.devicesetup.SetupSession
import com.voria.umsh.features.onboarding.RadioScanSource
import com.voria.umsh.services.background.PresenceObservations
import com.voria.umsh.services.external.ExternalApps
import com.voria.umsh.services.location.LocationGrant
import com.voria.umsh.services.location.PhoneFix
import com.voria.umsh.services.location.PhoneLocationSource
import com.voria.umsh.services.map.MapNetwork
import com.voria.umsh.services.map.MapStyleSource
import com.voria.umsh.services.map.TileCache
import com.voria.umsh.services.radio.RadioLinkFactory
import com.voria.umsh.services.radio.ScannedRadioConnector
import com.voria.umsh.services.radio.ScriptedRadioLinks
import com.voria.umsh.services.regions.RegionDatabaseSource
import java.io.File
import java.security.KeyStore
import java.util.Collections
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking

/**
 * The application instrumented tests run under. Its files live in a
 * directory of each test's own and its Keystore aliases carry that test's
 * ID, so no test touches the app's real store or identity, or another
 * test's. [FreshHostRule] gives each test a new host and removes it after.
 * A test that wants staging passes the launch extra, or calls `setStaging`
 * before `ensureRuntime`.
 */
class TestUmshApplication : UmshApplication() {
    /** The current test's files and aliases. */
    @Volatile
    var paths: AppPaths? = null
        private set

    override fun onCreate() {
        // What a run that was killed left behind.
        cacheDir.listFiles { file -> file.name.startsWith(RUN_PREFIX) }?.forEach { it.deleteRecursively() }
        deleteAliases(ALIAS_PREFIX)
        super.onCreate()
    }

    /** Nothing observed: the installed app's presence requests are left as they are. */
    override fun presenceObservations(): PresenceObservations = object : PresenceObservations {
        override val available = false

        override fun associationIds(): Collection<String> = emptyList()

        override fun observe(associationId: String, observe: Boolean) = Unit
    }

    /**
     * Share location's grant and readings, set by each test, so no test
     * raises Android's location dialog unasked; the app's own with
     * [realLocation], for the gated runs that answer the system's dialog.
     */
    val testLocation = TestLocationSource()

    @Volatile
    var realLocation = false

    override fun phoneLocationSource(): PhoneLocationSource = if (realLocation) phoneLocation else testLocation

    /** The committed Bay Area fixture, from the test APK's assets, whatever region database the app carries. */
    override fun regionDatabaseSource(): RegionDatabaseSource =
        RegionDatabaseSource.assets(InstrumentationRegistry.getInstrumentation().context.assets)

    /** A run that passes `-e realMap 1` (the store's screenshots) draws the app's own map. */
    private val realMap: Boolean get() = InstrumentationRegistry.getArguments().getString("realMap") == "1"

    /** No test fetches a tile: the map draws on a style with no sources (§4.2). */
    override fun mapStyleSource(): MapStyleSource = if (realMap) super.mapStyleSource() else MapStyleSource.blank

    /** Every map request fails and is counted, so a stray fetch is loud. */
    override fun mapNetworkClient(): MapNetwork = if (realMap) super.mapNetworkClient() else MapNetwork.refusing()

    /** How many times a host cleared the tile cache (Start over); the real cache is still cleared. */
    val tileCacheClears = AtomicInteger()

    override fun tileCache(): TileCache {
        val real = super.tileCache()
        return TileCache {
            tileCacheClears.incrementAndGet()
            real.clear()
        }
    }

    /** Launches recorded, never made: no test leaves the app for a browser. */
    val launches = RecordingExternalApps()

    override fun externalAppLauncher(): ExternalApps = launches

    /** Scripted radios as well as the real links, for states the emulator cannot reach. */
    override fun radioLinks(): RadioLinkFactory = ScriptedRadioLinks(super.radioLinks())

    /**
     * The radio search Connect a radio and Choose a radio use: by default
     * a stand-in that looks and finds nothing, so no test raises Android's
     * Nearby devices dialog unasked. A test sets its own, or [realRadioSearch].
     */
    @Volatile
    var radioSearchFactory: (() -> RadioScanSource)? = null

    override fun radioSearch(offersAssociated: Boolean): RadioScanSource =
        radioSearchFactory?.invoke() ?: FakeRadioScanSource()

    /** The app's own Bluetooth search, for the gated runs against a test peripheral. */
    fun realRadioSearch(offersAssociated: Boolean = false): RadioScanSource = super.radioSearch(offersAssociated)

    /**
     * Device setup's Bluetooth list: by default a stand-in that finds
     * nothing, as [radioSearchFactory]'s; the gated run sets [realDeviceSearch].
     */
    @Volatile
    var deviceSearchFactory: ((ScannedRadioConnector) -> RadioScanSource)? = null

    override fun deviceSearch(connector: ScannedRadioConnector): RadioScanSource =
        deviceSearchFactory?.invoke(connector) ?: FakeRadioScanSource()

    /** The app's own device search, for the gated runs against a test peripheral. */
    fun realDeviceSearch(connector: ScannedRadioConnector): RadioScanSource = super.deviceSearch(connector)

    /** Wraps each setup handle device setup opens: a test fakes an apply's outcome over it (P4-D7). */
    @Volatile
    var setupSessionWrapper: ((SetupSession) -> SetupSession)? = null

    override fun setupSession(setup: MobileDeviceSetup): SetupSession =
        super.setupSession(setup).let { session -> setupSessionWrapper?.invoke(session) ?: session }

    /** Attaches device setup began; each waits on [attachGate] while it is set. */
    val attachesStarted = AtomicInteger()

    @Volatile
    var attachGate: CompletableDeferred<Unit>? = null

    override suspend fun beforeAdministrativeAttach() {
        attachesStarted.incrementAndGet()
        attachGate?.await()
    }

    override fun appPaths(): AppPaths {
        val run = UUID.randomUUID().toString()
        val root = File(cacheDir, "$RUN_PREFIX$run")
        return AppPaths(
            filesDirectory = File(root, "files"),
            noBackupDirectory = File(root, "no-backup"),
            // The real one: the FileProvider serves only the cache's own diagnostics folder.
            cacheDirectory = cacheDir,
            keyAliasPrefix = "$ALIAS_PREFIX$run",
        ).also { paths = it }
    }

    /** Before a test: the last host is shut down and removed, and a new one made over new files. */
    fun reset() {
        radioSearchFactory = null
        deviceSearchFactory = null
        setupSessionWrapper = null
        attachGate = null
        attachesStarted.set(0)
        testLocation.reset()
        launches.clear()
        tileCacheClears.set(0)
        realLocation = false
        discard()
        replaceHost(appPaths())
    }

    /** A new host whose runtimes read the app's own location and grant. */
    fun useRealLocation() {
        discard()
        realLocation = true
        replaceHost(appPaths())
    }

    /** After a test: its host is shut down, and its files and Keystore keys deleted. */
    fun discard() = runBlocking {
        coreHost.shutdown()
        paths?.let { done ->
            done.filesDirectory.parentFile?.deleteRecursively()
            deleteAliases("${done.keyAliasPrefix}.")
        }
        paths = null
    }

    private fun deleteAliases(prefix: String) {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        keyStore.aliases().toList().filter { it.startsWith(prefix) }.forEach(keyStore::deleteEntry)
    }

    private companion object {
        const val RUN_PREFIX = "test-run-"
        const val ALIAS_PREFIX = "com.voria.umsh.test."
    }
}

/** A location source a test drives: the grant it shows, and the readings it hands out while listened to. */
class TestLocationSource : PhoneLocationSource {
    override val grant = MutableStateFlow(LocationGrant.None)
    override val inUse = MutableStateFlow(true)
    val readings = MutableSharedFlow<PhoneFix>(replay = 1)

    override fun refresh() = Unit

    override fun fixes(grant: LocationGrant, cellMeters: Double): Flow<PhoneFix> = readings

    /** The last reading handed out, at once: a test with none reads no fix. */
    override suspend fun currentFix(grant: LocationGrant): PhoneFix? = readings.replayCache.lastOrNull()

    fun reset() {
        grant.value = LocationGrant.None
        inUse.value = true
        @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
        readings.resetReplayCache()
    }
}

/**
 * Web pages and places the app asked to open, in order. Whether a `geo:`
 * link resolves is the system's answer (the emulator's AOSP image has no
 * map app) unless a test says otherwise with [geoResolves].
 */
class RecordingExternalApps : ExternalApps {
    val webPages: MutableList<String> = Collections.synchronizedList(mutableListOf())
    val geoLinks: MutableList<String> = Collections.synchronizedList(mutableListOf())
    val shares: MutableList<Intent> = Collections.synchronizedList(mutableListOf())

    /** What [canOpenGeo] answers; null asks the real resolver. */
    @Volatile
    var geoResolves: Boolean? = null

    override fun openWebPage(context: Context, url: String) {
        webPages += url
    }

    override fun canOpenGeo(context: Context): Boolean = geoResolves ?: ExternalApps.System.canOpenGeo(context)

    override fun openGeo(context: Context, uri: String) {
        geoLinks += uri
    }

    override fun share(context: Context, chooser: Intent) {
        shares += chooser
    }

    fun clear() {
        webPages.clear()
        geoLinks.clear()
        shares.clear()
        geoResolves = null
    }
}
