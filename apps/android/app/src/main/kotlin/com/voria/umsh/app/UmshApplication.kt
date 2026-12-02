package com.voria.umsh.app

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.os.LocaleList
import android.os.StrictMode
import android.util.Log
import androidx.core.content.ContextCompat
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import com.voria.umsh.BuildConfig
import com.voria.umsh.core.MobileDeviceSetup
import com.voria.umsh.core.MobileLogLevel
import com.voria.umsh.core.setLogger
import com.voria.umsh.features.devicesetup.CoreSetupSession
import com.voria.umsh.features.devicesetup.SetupSession
import com.voria.umsh.features.onboarding.RadioScanSource
import com.voria.umsh.services.background.PresenceObservations
import com.voria.umsh.services.background.RadioPresence
import com.voria.umsh.services.background.RadioServiceController
import com.voria.umsh.services.background.ReconnectStrategy
import com.voria.umsh.services.background.UserStop
import com.voria.umsh.services.external.ExternalApps
import com.voria.umsh.services.location.PhoneLocation
import com.voria.umsh.services.location.PhoneLocationSource
import com.voria.umsh.services.map.MapNetwork
import com.voria.umsh.services.map.MapStyleSource
import com.voria.umsh.services.map.TileCache
import com.voria.umsh.services.mobilecore.AppLog
import com.voria.umsh.services.mobilecore.CoreLogger
import com.voria.umsh.services.notifications.MessageNotifier
import com.voria.umsh.services.notifications.NotificationChannels
import com.voria.umsh.services.preferences.AppPreferences
import com.voria.umsh.services.radio.AdministeredNow
import com.voria.umsh.services.radio.AdministrativeConnector
import com.voria.umsh.services.radio.AndroidGattPort
import com.voria.umsh.services.radio.BleRadioScanSource
import com.voria.umsh.services.radio.BleScanner
import com.voria.umsh.services.radio.BluetoothAvailability
import com.voria.umsh.services.radio.BluetoothStatus
import com.voria.umsh.services.radio.CompanionAssociations
import com.voria.umsh.services.radio.CompanionRadios
import com.voria.umsh.services.radio.HostRadioConnector
import com.voria.umsh.services.radio.RadioKind
import com.voria.umsh.services.radio.RadioLinkFactory
import com.voria.umsh.services.radio.RadioLinks
import com.voria.umsh.services.radio.ScannedRadioConnector
import com.voria.umsh.services.regions.RegionDatabaseCopy
import com.voria.umsh.services.regions.RegionDatabaseSource
import com.voria.umsh.services.regions.RegionService
import java.io.File
import java.time.Clock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.plus

/**
 * The process, and the one [AppCoreHost] in it.
 *
 * Opens and starts nothing: the host is constructed here and brought up
 * by `MainActivity` (or, never minting, by the radio's service), so a
 * process started for another reason (Manage space, a test) never touches
 * the store or the identity unasked. The core's logger, the notification
 * channels, the notifier and the radio service's controller are what is
 * set up here.
 */
open class UmshApplication : Application() {
    /** Replaced only by instrumented tests, from their own thread. */
    @Volatile
    lateinit var coreHost: AppCoreHost
        private set

    /** Starts the radio's foreground service and says what it shows; follows [coreHost]. */
    @Volatile
    lateinit var radioService: RadioServiceController
        private set

    private var radioServiceScope: CoroutineScope? = null

    /** Posts what the core asks to be told; handed every host's runtimes. One per process. */
    lateinit var notifier: MessageNotifier
        private set

    /** Work that outlives what asked for it, such as a notification action's. */
    val backgroundScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /** Where everything is kept; tests point it elsewhere. */
    protected open fun appPaths(): AppPaths = AppPaths.of(this)

    /** Whether Bluetooth is on and Nearby devices granted; one per process. */
    lateinit var bluetooth: BluetoothAvailability
        private set

    /** The radios associated through CompanionDeviceManager; one per process. */
    lateinit var associations: CompanionAssociations
        private set

    /**
     * The Developer switch's choice of what follows the reconnect window
     * (D7), followed from the current host's preferences; Presence until
     * read, and always in release builds.
     */
    val preferredStrategy = MutableStateFlow(ReconnectStrategy.Presence)

    /**
     * Where Android observes the bound radio's presence. Tests observe
     * nothing: their hosts' registries are their own, and following one
     * would stop what the installed app asked Android to watch.
     */
    protected open fun presenceObservations(): PresenceObservations = associations

    /** The links a bound radio is reached over; tests add scripted ones. */
    protected open fun radioLinks(): RadioLinkFactory = RadioLinks(this, bluetooth, associations, preferredStrategy)

    /** The device the one open administrative session holds; one per process. */
    val administeredNow = AdministeredNow()

    /** The radios that have attached as the companion (P4-D8), from the current host's preferences. */
    private val companionRadios = MutableStateFlow<Set<String>>(emptySet())

    /**
     * The search Connect a radio and Choose a radio list radios from: the
     * Bluetooth scan, whose rows connect through the host. Choose a radio
     * ([offersAssociated]) also lists the associated radios this phone has
     * used as its companion, such as one released by choosing another
     * (§2.2), but no device associated only to be set up (P4-D8). Neither
     * lists the device an administrative session holds. Tests swap in a
     * stand-in.
     */
    open fun radioSearch(offersAssociated: Boolean): RadioScanSource =
        BleRadioScanSource(
            bluetooth.status,
            BleScanner(this),
            HostRadioConnector(coreHost, associations, administeredNow),
            associated = if (offersAssociated) {
                {
                    CompanionRadios.offered(
                        companionRadios.value,
                        associations.inventory().keys,
                        administeredNow.address.value,
                    )
                }
            } else {
                { emptySet() }
            },
            excluded = administeredNow::holds,
        )

    /**
     * Opens administrative sessions to devices the device scan found, beside
     * the companion's link; tests swap in a stand-in.
     */
    open fun administrativeConnector(): AdministrativeConnector =
        AdministrativeConnector(
            associations,
            administeredNow,
            // The binding too: between a teardown and the next bring-up no
            // connection is held, but the bound radio's is about to be.
            companions = {
                listOfNotNull(
                    coreHost.radio.value?.takeIf { it.kind == RadioKind.Ble }?.linkId,
                    coreHost.preferences.radioRegistry.bound.first()?.takeIf { it.kind == RadioKind.Ble }?.linkId,
                )
            },
            pending = coreHost.preferences.pendingAdminAssociations,
            bluetooth = bluetooth.status,
            ports = { radio -> AndroidGattPort.factory(this, radio.device) },
        )

    /**
     * Device setup's list (`device-setup.svg` 2): the Bluetooth scan, whose
     * rows only hand off to [connector] (Android's confirmation), listing
     * the devices this phone associated out of their pairing window too.
     * Tests swap in a stand-in.
     */
    open fun deviceSearch(connector: ScannedRadioConnector): RadioScanSource =
        BleRadioScanSource(
            bluetooth.status,
            BleScanner(this),
            connector,
            associated = { associations.inventory().keys.mapTo(HashSet()) { it.uppercase() } },
            excluded = administeredNow::holds,
        )

    /** A setup handle as device setup drives it; tests wrap it to fake an apply's outcome (P4-D7). */
    open fun setupSession(setup: MobileDeviceSetup): SetupSession = CoreSetupSession(setup)

    /** Awaited before device setup attaches to a device; tests hold it to rotate during Connecting. */
    open suspend fun beforeAdministrativeAttach() = Unit

    /**
     * Nearby devices was just granted from inside the app: no ON_START
     * follows a permission dialog, so the grant is read now, and the radio's
     * service is started if it was held back for want of it.
     */
    fun nearbyDevicesAnswered() {
        bluetooth.refresh()
        radioService.nearbyDevicesAnswered()
    }

    /** Whether the user stopped the app and has not opened it since; one per process. */
    lateinit var userStop: UserStop
        private set

    /** This phone's location readings and grant: one per process, read by every runtime. */
    lateinit var phoneLocation: PhoneLocation
        private set

    /** The source the host's runtimes read; tests swap in a stand-in. */
    protected open fun phoneLocationSource(): PhoneLocationSource = phoneLocation

    /** The region database this build carries; tests read the fixture from their own assets. */
    protected open fun regionDatabaseSource(): RegionDatabaseSource = RegionDatabaseSource.assets(assets)

    /**
     * The region database, one per process and apart from [AppPaths]: it is
     * derived data, the same on every phone, so Start over keeps it, and
     * runtimes come and go without reopening it. Opened on first need, so a
     * headless start never pays for it.
     */
    val regions: RegionService by lazy {
        RegionService(RegionDatabaseCopy(regionDatabaseSource()) { File(noBackupFilesDir, "regions") }, backgroundScope)
    }

    /** The map's styles; tests draw on a blank one with no sources. */
    protected open fun mapStyleSource(): MapStyleSource =
        if (BuildConfig.SMOKE_BLANK_MAP) MapStyleSource.blank else MapStyleSource.bundled(assets)

    /** The client MapLibre fetches with; tests (and the release smoke build) refuse every request. */
    protected open fun mapNetworkClient(): MapNetwork =
        if (BuildConfig.SMOKE_BLANK_MAP) MapNetwork.refusing() else MapNetwork.real()

    /** One per process; read by every map, the place picker and the peer card. */
    val mapStyles: MapStyleSource by lazy { mapStyleSource() }

    /** One per process, handed to MapLibre the first time a map needs it. */
    val mapNetwork: MapNetwork by lazy { mapNetworkClient() }

    /** MapLibre's ambient tile cache, which Start over clears; tests count the clears. */
    protected open fun tileCache(): TileCache = TileCache.of(this)

    /** How the app hands the user to another app; tests record instead. */
    protected open fun externalAppLauncher(): ExternalApps = ExternalApps.System

    /** One per process: the map's attribution links, the maps app, the browser and the Sharesheet. */
    val externalApps: ExternalApps by lazy { externalAppLauncher() }

    private val foregroundSignals =
        MutableSharedFlow<Unit>(extraBufferCapacity = 1, onBufferOverflow = BufferOverflow.DROP_OLDEST)

    override fun onCreate() {
        super.onCreate()
        if (BuildConfig.DEBUG) enableStrictMode()
        AppLog.sink = AppLog.Sink { level, tag, message ->
            val priority = when (level) {
                AppLog.Level.Error -> Log.ERROR
                AppLog.Level.Warn -> Log.WARN
                AppLog.Level.Info -> Log.INFO
                AppLog.Level.Debug -> Log.DEBUG
            }
            Log.println(priority, tag, message)
        }
        setLogger(
            CoreLogger(includePrivate = BuildConfig.DEBUG),
            if (BuildConfig.DEBUG) MobileLogLevel.DEBUG else MobileLogLevel.INFO,
        )

        // Read before anything can start the radio headless; off the main thread (disk and binder).
        userStop = UserStop(
            UserStop.preferences(this),
            { UserStop.exits(this) },
            backgroundScope + Dispatchers.IO,
        )
        bluetooth = BluetoothAvailability(this)
        associations = CompanionAssociations(this)
        phoneLocation = PhoneLocation(this)
        channelLocales = resources.configuration.locales
        NotificationChannels.ensure(this)
        notifier = MessageNotifier(
            context = this,
            hideOnLockScreen = { coreHost.preferences.hideLockScreenContents.first() },
            openConversation = { address -> MainActivity.conversationIntent(this, address) },
            openPeer = { address -> MainActivity.peerIntent(this, address) },
            openRequests = { MainActivity.requestsIntent(this) },
        )
        notifier.watchProcess()
        coreHost = makeHost(appPaths())
        followHost()

        ProcessLifecycleOwner.get().lifecycle.addObserver(
            object : DefaultLifecycleObserver {
                override fun onStart(owner: LifecycleOwner) {
                    // A grant changed in Settings is read before anything acts on it.
                    bluetooth.refresh()
                    // And the location grant, before the next reading is taken under it (§3.8).
                    phoneLocationSource().refresh()
                    phoneLocation.setInUse(true)
                    foregroundSignals.tryEmit(Unit)
                }

                override fun onStop(owner: LifecycleOwner) {
                    // No background location (D9): readings stop; the core keeps the last.
                    phoneLocation.setInUse(false)
                    // The last keystrokes survive backgrounding and process death.
                    coreHost.flushDrafts()
                }
            },
        )
        ContextCompat.registerReceiver(
            this,
            object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    coreHost.timeChanged()
                    // The channels' names in Android's settings follow the language.
                    if (intent.action == Intent.ACTION_LOCALE_CHANGED) NotificationChannels.ensure(context)
                }
            },
            IntentFilter().apply {
                addAction(Intent.ACTION_TIME_CHANGED)
                addAction(Intent.ACTION_TIMEZONE_CHANGED)
                addAction(Intent.ACTION_LOCALE_CHANGED)
                addAction(Intent.ACTION_DATE_CHANGED)
            },
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
    }

    /** A per-app language change reaches the channels' names and the shown notifications here; a system one, by broadcast too. */
    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        if (newConfig.locales != channelLocales) {
            channelLocales = newConfig.locales
            NotificationChannels.ensure(this)
            // The running radio service's notification says nothing new until its state changes.
            if (::radioService.isInitialized) radioService.repostNotification()
            notifier.relabel()
        }
    }

    /** The languages the channels were last named in. */
    private var channelLocales: LocaleList? = null

    /** Tests: a new host over [paths], in place of one already shut down. */
    protected fun replaceHost(paths: AppPaths) {
        coreHost = makeHost(paths)
        followHost()
    }

    private fun followHost() {
        radioServiceScope?.cancel()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
        radioServiceScope = scope
        val preferences = coreHost.preferences
        scope.launch { preferences.reconnectStrategy.collect { preferredStrategy.value = it } }
        scope.launch { preferences.companionRadios.collect { companionRadios.value = it } }
        radioService = RadioServiceController(
            this,
            coreHost,
            foregroundSignals,
            scope,
            preferredStrategy = preferredStrategy,
            presenceAvailable = associations.available,
            bluetoothOn = {
                bluetooth.refresh()
                bluetooth.status.value.adapter == BluetoothStatus.Adapter.On
            },
            awaitBluetoothOn = { bluetooth.status.first { it.adapter == BluetoothStatus.Adapter.On } },
            stoppedByUser = userStop::stopped,
        )
        // Off the main thread: CompanionDeviceManager's calls are binder calls.
        RadioPresence(presenceObservations(), preferences.radioRegistry.bound, preferredStrategy, scope + Dispatchers.Default)
    }

    /** Phone or tablet, decided at the first runtime's start and kept for the process (D27). */
    private val platformModel = PlatformModel(
        hasHinge = { packageManager.hasSystemFeature(PackageManager.FEATURE_SENSOR_HINGE_ANGLE) },
        smallestWidthDp = { resources.configuration.smallestScreenWidthDp },
    )

    private fun makeHost(paths: AppPaths) = AppCoreHost(
        paths = paths,
        vaults = KeystoreVaults(paths),
        preferences = AppPreferences(paths.preferences, CoroutineScope(Dispatchers.IO + SupervisorJob())),
        platformModel = { platformModel.value },
        clock = Clock.systemDefaultZone(),
        foregroundSignals = foregroundSignals,
        stagingAvailable = BuildConfig.DEBUG,
        radioLinks = radioLinks(),
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
        notifications = notifier,
        bluetooth = bluetooth.status,
        bindings = associations,
        location = phoneLocationSource(),
        tileCache = tileCache(),
    )

    /** Logs disk and network access on the main thread, and leaks. */
    private fun enableStrictMode() {
        StrictMode.setThreadPolicy(
            StrictMode.ThreadPolicy.Builder().detectAll().penaltyLog().build(),
        )
        StrictMode.setVmPolicy(
            StrictMode.VmPolicy.Builder().detectAll().penaltyLog().build(),
        )
    }
}
