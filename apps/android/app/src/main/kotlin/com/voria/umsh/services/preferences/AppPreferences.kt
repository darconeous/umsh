package com.voria.umsh.services.preferences

import androidx.datastore.core.DataStore
import androidx.datastore.core.handlers.ReplaceFileCorruptionHandler
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import com.voria.umsh.core.MobileAppPolicyRecord
import com.voria.umsh.designsystem.RecentReactions
import com.voria.umsh.services.background.ReconnectStrategy
import com.voria.umsh.services.mobilecore.AppLog
import com.voria.umsh.services.mobilecore.CoreLimits
import com.voria.umsh.services.radio.BoundRadio
import com.voria.umsh.services.radio.PendingAdminAssociations
import com.voria.umsh.services.radio.PendingBinding
import com.voria.umsh.services.radio.RadioKind
import com.voria.umsh.services.radio.RadioRegistry
import java.io.File
import java.io.IOException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

/** Where first-run setup stands. */
enum class OnboardingStep { Welcome, ConnectRadio, Done }

/** What a runtime reads from the preferences. */
interface RuntimePreferences {
    /** The policy the core acts on, every time it changes. */
    val policy: Flow<MobileAppPolicyRecord>
    val onboarding: Flow<OnboardingStep>

    suspend fun setOnboarding(step: OnboardingStep)

    suspend fun editPolicy(edit: PolicyPreferences.Editor.() -> Unit)
}

/**
 * The app's preferences: one Preferences DataStore, which must be the only
 * one over its file in the process.
 *
 * Holds what iOS keeps in `UserDefaults`, with the same defaults. Start over
 * clears it with [clear]; the file itself is never deleted under the store.
 */
class AppPreferences(file: File, scope: CoroutineScope) : RuntimePreferences {
    private val store: DataStore<Preferences> = PreferenceDataStoreFactory.create(
        // A damaged file reads as a first launch's, never a crash on every one.
        corruptionHandler = ReplaceFileCorruptionHandler { error ->
            AppLog.e(TAG, "preferences damaged; replaced: ${error.javaClass.simpleName}")
            emptyPreferences()
        },
        scope = scope,
        produceFile = { file },
    )

    /** What is stored, or the defaults while it cannot be read. Writes still throw. */
    private val data: Flow<Preferences> = store.data.catch { error ->
        if (error !is IOException) throw error
        AppLog.e(TAG, "preferences unreadable: ${error.javaClass.simpleName}")
        emit(emptyPreferences())
    }

    override val policy: Flow<MobileAppPolicyRecord> =
        data.map { PolicyPreferences.record(it) }.distinctUntilChanged()

    override val onboarding: Flow<OnboardingStep> = data.map { preferences ->
        // An identity that predates the key has been through setup.
        preferences[ONBOARDING]?.let { name -> OnboardingStep.entries.firstOrNull { it.name == name } }
            ?: OnboardingStep.Done
    }.distinctUntilChanged()

    override suspend fun setOnboarding(step: OnboardingStep) {
        store.edit { it[ONBOARDING] = step.name }
    }

    override suspend fun editPolicy(edit: PolicyPreferences.Editor.() -> Unit) {
        store.edit { PolicyPreferences.Editor(it).edit() }
    }

    /** Debug builds: whether the staging core is the one wanted. */
    val stagingEnabled: Flow<Boolean> = data.map { it[STAGING_ENABLED] ?: false }.distinctUntilChanged()

    suspend fun stagingEnabled(): Boolean = stagingEnabled.first()

    suspend fun setStagingEnabled(enabled: Boolean) {
        store.edit { it[STAGING_ENABLED] = enabled }
    }

    /** Debug builds: the staged radio scans only over Wi-Fi. */
    val stagingWifiScanOnly: Flow<Boolean> =
        data.map { it[STAGING_WIFI_SCAN_ONLY] ?: false }.distinctUntilChanged()

    suspend fun setStagingWifiScanOnly(enabled: Boolean) {
        store.edit { it[STAGING_WIFI_SCAN_ONLY] = enabled }
    }

    /** Debug builds: draw with the fallback scheme instead of dynamic color. */
    val fallbackScheme: Flow<Boolean> = data.map { it[FALLBACK_SCHEME] ?: false }.distinctUntilChanged()

    suspend fun setFallbackScheme(enabled: Boolean) {
        store.edit { it[FALLBACK_SCHEME] = enabled }
    }

    /**
     * Debug builds: what follows the reconnect window (D7). Presence unless
     * the Developer switch chose Waiting; release builds never write it.
     */
    val reconnectStrategy: Flow<ReconnectStrategy> = data.map { preferences ->
        ReconnectStrategy.entries.firstOrNull { it.name == preferences[RECONNECT_STRATEGY] } ?: ReconnectStrategy.Presence
    }.distinctUntilChanged()

    suspend fun setReconnectStrategy(strategy: ReconnectStrategy) {
        store.edit { it[RECONNECT_STRATEGY] = strategy.name }
    }

    /**
     * Android has stopped showing its Nearby devices dialog, as the last
     * request's result showed: Allow opens the app's settings instead.
     */
    val nearbyDevicesBlocked: Flow<Boolean> = data.map { it[NEARBY_BLOCKED] ?: false }.distinctUntilChanged()

    suspend fun setNearbyDevicesBlocked(blocked: Boolean) {
        store.edit { it[NEARBY_BLOCKED] = blocked }
    }

    /**
     * Hide contents on the lock screen (D10): a message notification posted
     * while the phone is locked shows only its public version until unlock.
     */
    val hideLockScreenContents: Flow<Boolean> = data.map { it[HIDE_LOCK_SCREEN] ?: false }.distinctUntilChanged()

    suspend fun setHideLockScreenContents(hide: Boolean) {
        store.edit { it[HIDE_LOCK_SCREEN] = hide }
    }

    /** Android has stopped showing its location dialog: Allow opens the app's settings. */
    val locationBlocked: Flow<Boolean> = data.map { it[LOCATION_BLOCKED] ?: false }.distinctUntilChanged()

    suspend fun setLocationBlocked(blocked: Boolean) {
        store.edit { it[LOCATION_BLOCKED] = blocked }
    }

    /** Android has stopped offering precise location over an approximate grant. */
    val preciseLocationBlocked: Flow<Boolean> = data.map { it[PRECISE_LOCATION_BLOCKED] ?: false }.distinctUntilChanged()

    suspend fun setPreciseLocationBlocked(blocked: Boolean) {
        store.edit { it[PRECISE_LOCATION_BLOCKED] = blocked }
    }

    /** Notifications were asked for once, after the first radio connected (§6.6); never asked unprompted again. */
    suspend fun notificationsAsked(): Boolean = data.map { it[NOTIFICATIONS_ASKED] ?: false }.first()

    /** [asked] false: an ask that ended unanswered, so a later one comes back. */
    suspend fun setNotificationsAsked(asked: Boolean = true) {
        store.edit { it[NOTIFICATIONS_ASKED] = asked }
    }

    /** Android has stopped showing its notifications dialog: Turn on opens the app's notification settings. */
    val notificationsBlocked: Flow<Boolean> = data.map { it[NOTIFICATIONS_BLOCKED] ?: false }.distinctUntilChanged()

    suspend fun setNotificationsBlocked(blocked: Boolean) {
        store.edit { it[NOTIFICATIONS_BLOCKED] = blocked }
    }

    /** Android has stopped showing its camera dialog: the scanner's Allow camera opens the app's settings. */
    val cameraBlocked: Flow<Boolean> = data.map { it[CAMERA_BLOCKED] ?: false }.distinctUntilChanged()

    suspend fun setCameraBlocked(blocked: Boolean) {
        store.edit { it[CAMERA_BLOCKED] = blocked }
    }

    /** The Peers list's order, by its name; null until one is chosen (`peers-list.svg` 2: remembered). */
    val peersSort: Flow<String?> = data.map { it[PEERS_SORT] }.distinctUntilChanged()

    suspend fun setPeersSort(sort: String) {
        store.edit { it[PEERS_SORT] = sort }
    }

    /** A node picker's order, by its name; null until one is chosen. Every picker shares it. */
    val nodePickerSort: Flow<String?> = data.map { it[NODE_PICKER_SORT] }.distinctUntilChanged()

    suspend fun setNodePickerSort(sort: String) {
        store.edit { it[NODE_PICKER_SORT] = sort }
    }

    /** The emoji lately picked to react with, newest first. */
    val recentReactions: Flow<List<String>> = data.map(::recentReactions).distinctUntilChanged()

    suspend fun addRecentReaction(emoji: String) {
        store.edit { it[RECENT_REACTIONS] = RecentReactions.adding(emoji, recentReactions(it)).joinToString(" ") }
    }

    private fun recentReactions(preferences: Preferences): List<String> =
        preferences[RECENT_REACTIONS].orEmpty().split(" ").filter { it.isNotEmpty() }

    /**
     * The map's filters (`map.svg` 3: kept across launches), by the meaning
     * of iOS's keys: the tier and recency by name, the capabilities as bits.
     * Null for a filter never chosen.
     */
    val mapFilters: Flow<StoredMapFilters> = data.map {
        StoredMapFilters(it[MAP_TIER], it[MAP_CAPABILITIES] ?: 0, it[MAP_RECENCY])
    }.distinctUntilChanged()

    suspend fun setMapFilters(filters: StoredMapFilters) {
        store.edit {
            if (filters.tier != null) it[MAP_TIER] = filters.tier else it.remove(MAP_TIER)
            it[MAP_CAPABILITIES] = filters.capabilities
            if (filters.recency != null) it[MAP_RECENCY] = filters.recency else it.remove(MAP_RECENCY)
        }
    }

    /** Everything, as on a first launch. */
    suspend fun clear() {
        store.edit { it.clear() }
    }

    /** The bound live radio; the same file, so [clear] forgets it too. */
    val radioRegistry: RadioRegistry = object : RadioRegistry {
        override val bound: Flow<BoundRadio?> = data.map(::boundRadio).distinctUntilChanged()

        override suspend fun bind(radio: BoundRadio) {
            store.edit { preferences ->
                RADIO_KEYS.forEach { preferences.remove(it) }
                preferences[RADIO_KIND] = radio.kind.name
                preferences[RADIO_LINK_ID] = radio.linkId
                radio.associationId?.let { preferences[RADIO_ASSOCIATION_ID] = it }
                radio.modelId?.let { preferences[RADIO_MODEL_ID] = it }
                radio.name?.let { preferences[RADIO_NAME] = it }
                preferences[RADIO_AUTO_CONNECT] = radio.autoConnect
                radio.pending?.let { preferences[RADIO_PENDING] = it.name }
            }
        }

        override suspend fun attached(linkId: String) {
            store.edit { preferences ->
                if (preferences[RADIO_LINK_ID] != linkId) return@edit
                preferences[RADIO_AUTO_CONNECT] = true
                preferences.remove(RADIO_PENDING)
                // A radio that attached as the companion is one Choose a
                // radio offers again (P4-D8), a device set up here included.
                if (preferences[RADIO_KIND] == RadioKind.Ble.name) {
                    preferences[COMPANION_RADIOS] = preferences[COMPANION_RADIOS].orEmpty() + linkId.uppercase()
                }
            }
        }

        override suspend fun setAutoConnect(linkId: String, enabled: Boolean) {
            store.edit { if (it[RADIO_LINK_ID] == linkId) it[RADIO_AUTO_CONNECT] = enabled }
        }

        override suspend fun setName(linkId: String, name: String) {
            store.edit { if (it[RADIO_LINK_ID] == linkId) it[RADIO_NAME] = name }
        }

        override suspend fun clear(linkId: String) {
            store.edit { preferences ->
                if (preferences[RADIO_LINK_ID] == linkId) RADIO_KEYS.forEach { preferences.remove(it) }
            }
        }
    }

    /**
     * The Bluetooth radios that have attached as this phone's companion, by
     * address (uppercase, as the association inventory keys them): the
     * associations Choose a radio offers out of their pairing window
     * (P4-D8). A device associated only to be set up is never in it.
     */
    val companionRadios: Flow<Set<String>> = data.map { it[COMPANION_RADIOS].orEmpty() }.distinctUntilChanged()

    /**
     * Associations made for an administrative attach that has not attached
     * yet (P4-D10): one still here at a process start was cut off, and is
     * undone.
     */
    val pendingAdminAssociations: PendingAdminAssociations = object : PendingAdminAssociations {
        override suspend fun add(associationId: String) {
            store.edit { it[ADMIN_PENDING] = it[ADMIN_PENDING].orEmpty() + associationId }
        }

        override suspend fun settle(associationId: String) {
            store.edit { preferences ->
                val left = preferences[ADMIN_PENDING].orEmpty() - associationId
                if (left.isEmpty()) preferences.remove(ADMIN_PENDING) else preferences[ADMIN_PENDING] = left
            }
        }

        override suspend fun pending(): Set<String> = data.map { it[ADMIN_PENDING].orEmpty() }.first()
    }

    /** Null when nothing is bound, or what is stored names no kind this build knows. */
    private fun boundRadio(preferences: Preferences): BoundRadio? {
        val linkId = preferences[RADIO_LINK_ID] ?: return null
        val kind = preferences[RADIO_KIND]?.let { name ->
            RadioKind.entries.firstOrNull { it.name == name && it != RadioKind.Staging }
        } ?: return null
        return BoundRadio(
            kind = kind,
            linkId = linkId,
            associationId = preferences[RADIO_ASSOCIATION_ID],
            modelId = preferences[RADIO_MODEL_ID],
            name = preferences[RADIO_NAME],
            autoConnect = preferences[RADIO_AUTO_CONNECT] ?: true,
            // One this build does not know reads as made for the attempt: released with it.
            pending = preferences[RADIO_PENDING]?.let { name ->
                PendingBinding.entries.firstOrNull { it.name == name } ?: PendingBinding.NewAssociation
            },
        )
    }

    private companion object {
        const val TAG = "umsh.preferences"
        val ONBOARDING = stringPreferencesKey("onboarding.step")
        val STAGING_ENABLED = booleanPreferencesKey("staging.enabled")
        val STAGING_WIFI_SCAN_ONLY = booleanPreferencesKey("staging.wifiScanOnly")
        val FALLBACK_SCHEME = booleanPreferencesKey("debug.fallbackScheme")
        val RECONNECT_STRATEGY = stringPreferencesKey("debug.reconnectStrategy")
        val NEARBY_BLOCKED = booleanPreferencesKey("permissions.nearby.blocked")
        val HIDE_LOCK_SCREEN = booleanPreferencesKey("notifications.hideLockScreen")
        val NOTIFICATIONS_ASKED = booleanPreferencesKey("notifications.asked")
        val NOTIFICATIONS_BLOCKED = booleanPreferencesKey("permissions.notifications.blocked")
        val PEERS_SORT = stringPreferencesKey("peers.sort")
        val NODE_PICKER_SORT = stringPreferencesKey("nodePicker.sort")
        val RECENT_REACTIONS = stringPreferencesKey("chat.recentReactions")
        val MAP_TIER = stringPreferencesKey("map.tier")
        val MAP_CAPABILITIES = intPreferencesKey("map.capabilities")
        val MAP_RECENCY = stringPreferencesKey("map.recency")
        val LOCATION_BLOCKED = booleanPreferencesKey("permissions.location.blocked")
        val PRECISE_LOCATION_BLOCKED = booleanPreferencesKey("permissions.preciseLocation.blocked")
        val CAMERA_BLOCKED = booleanPreferencesKey("permissions.camera.blocked")
        val RADIO_KIND = stringPreferencesKey("radio.kind")
        val RADIO_LINK_ID = stringPreferencesKey("radio.linkId")
        val RADIO_ASSOCIATION_ID = stringPreferencesKey("radio.associationId")
        val RADIO_MODEL_ID = intPreferencesKey("radio.modelId")
        val RADIO_NAME = stringPreferencesKey("radio.name")
        val RADIO_AUTO_CONNECT = booleanPreferencesKey("radio.autoConnect")
        val RADIO_PENDING = stringPreferencesKey("radio.pending")
        val COMPANION_RADIOS = stringSetPreferencesKey("radio.companionRadios")
        val ADMIN_PENDING = stringSetPreferencesKey("admin.pendingAssociations")
        val RADIO_KEYS = listOf(RADIO_KIND, RADIO_LINK_ID, RADIO_ASSOCIATION_ID, RADIO_MODEL_ID, RADIO_NAME, RADIO_AUTO_CONNECT, RADIO_PENDING)
    }
}

/**
 * The policy keys, their defaults, and the record they make. The hop and
 * precision defaults and the hop ceiling are the core's (`mobile_limits()`);
 * the announcement defaults are this app's, as iOS's.
 */
object PolicyPreferences {
    private val ADVERT_INTERVAL = intPreferencesKey("policy.advertIntervalSeconds")
    private val BEACON_INTERVAL = intPreferencesKey("policy.beaconIntervalSeconds")
    private val DISCOVERABLE = booleanPreferencesKey("policy.discoverable")
    private val FLOOD_HOPS = intPreferencesKey("policy.floodHops")
    private val BEACON_FLOOD_HOPS = intPreferencesKey("policy.beaconFloodHops")
    private val SHARE_LOCATION = booleanPreferencesKey("policy.shareLocation")
    private val LOCATION_PRECISION = intPreferencesKey("policy.locationPrecision")
    private val TEST_MESSAGE_ALERTS = booleanPreferencesKey("policy.testMessageAlerts")
    private val ALLOW_MESSAGE_REQUESTS = booleanPreferencesKey("policy.allowMessageRequests")

    /** Both off: a phone is carried, and announcing it on a timer is a decision. */
    const val DEFAULT_ADVERT_INTERVAL = 0
    const val DEFAULT_BEACON_INTERVAL = 0

    /** The core's recommended reach for messages and requests. */
    val defaultFloodHops: Int get() = CoreLimits.record.recommendedFloodHops.toInt()

    /** The core's recommended reach for beacons. */
    val defaultBeaconFloodHops: Int get() = CoreLimits.record.recommendedBeaconFloodHops.toInt()

    val defaultLocationPrecision: Int get() = CoreLimits.record.defaultLocationPrecision.toInt()

    /** What the flood-hop field can carry. */
    private val maxFloodHops: Int get() = CoreLimits.record.maxFloodHops.toInt()

    fun record(preferences: Preferences) = MobileAppPolicyRecord(
        advertIntervalSeconds = (preferences[ADVERT_INTERVAL] ?: DEFAULT_ADVERT_INTERVAL).coerceAtLeast(0).toUInt(),
        beaconIntervalSeconds = (preferences[BEACON_INTERVAL] ?: DEFAULT_BEACON_INTERVAL).coerceAtLeast(0).toUInt(),
        discoverable = preferences[DISCOVERABLE] ?: true,
        floodHops = hops(preferences[FLOOD_HOPS], defaultFloodHops),
        beaconFloodHops = hops(preferences[BEACON_FLOOD_HOPS], defaultBeaconFloodHops),
        // The user's choice; the runtime clamps it to the grant before the core sees it.
        locationPrecision = if (preferences[SHARE_LOCATION] == true) {
            (preferences[LOCATION_PRECISION] ?: defaultLocationPrecision).coerceIn(0, 255).toUByte()
        } else {
            null
        },
        testMessageAlerts = preferences[TEST_MESSAGE_ALERTS] ?: false,
        refuseStrangers = !(preferences[ALLOW_MESSAGE_REQUESTS] ?: true),
    )

    /** A stray stored value never makes the core refuse the whole policy. */
    private fun hops(stored: Int?, fallback: Int): UByte =
        (if (stored == null || stored < 0) fallback else stored.coerceAtMost(maxFloodHops)).toUByte()

    /** Writes to the policy keys, inside one edit. */
    class Editor internal constructor(private val preferences: androidx.datastore.preferences.core.MutablePreferences) {
        var advertIntervalSeconds: Int
            get() = preferences[ADVERT_INTERVAL] ?: DEFAULT_ADVERT_INTERVAL
            set(value) { preferences[ADVERT_INTERVAL] = value }
        var beaconIntervalSeconds: Int
            get() = preferences[BEACON_INTERVAL] ?: DEFAULT_BEACON_INTERVAL
            set(value) { preferences[BEACON_INTERVAL] = value }
        var discoverable: Boolean
            get() = preferences[DISCOVERABLE] ?: true
            set(value) { preferences[DISCOVERABLE] = value }
        /** The reach the core gets: the stored one, or the core's recommendation. */
        var floodHops: Int
            get() = hops(preferences[FLOOD_HOPS], defaultFloodHops).toInt()
            set(value) { preferences[FLOOD_HOPS] = value }
        var beaconFloodHops: Int
            get() = hops(preferences[BEACON_FLOOD_HOPS], defaultBeaconFloodHops).toInt()
            set(value) { preferences[BEACON_FLOOD_HOPS] = value }

        /** The reach as stored; null, never chosen, follows the core's recommendation, and setting null forgets the choice. */
        var storedFloodHops: Int?
            get() = preferences[FLOOD_HOPS]
            set(value) { if (value != null) preferences[FLOOD_HOPS] = value else preferences.remove(FLOOD_HOPS) }
        var storedBeaconFloodHops: Int?
            get() = preferences[BEACON_FLOOD_HOPS]
            set(value) { if (value != null) preferences[BEACON_FLOOD_HOPS] = value else preferences.remove(BEACON_FLOOD_HOPS) }
        /** Share location: the identity carries this phone's position. */
        var shareLocation: Boolean
            get() = preferences[SHARE_LOCATION] ?: false
            set(value) { preferences[SHARE_LOCATION] = value }

        /** The precision the user chose; what the core gets may be coarser (`SharedPrecision`). */
        var locationPrecision: Int
            get() = preferences[LOCATION_PRECISION] ?: defaultLocationPrecision
            set(value) { preferences[LOCATION_PRECISION] = value }
        var testMessageAlerts: Boolean
            get() = preferences[TEST_MESSAGE_ALERTS] ?: false
            set(value) { preferences[TEST_MESSAGE_ALERTS] = value }
        /** Messages from senders not accepted are kept as requests; off declines them. */
        var allowMessageRequests: Boolean
            get() = preferences[ALLOW_MESSAGE_REQUESTS] ?: true
            set(value) { preferences[ALLOW_MESSAGE_REQUESTS] = value }
    }
}

/** The map's filters as stored: names and bits, read into the map's own types by the map. */
data class StoredMapFilters(val tier: String?, val capabilities: Int, val recency: String?)
