package com.voria.umsh.features.map

import com.voria.umsh.models.Capabilities
import com.voria.umsh.models.MapNode
import com.voria.umsh.models.NodeHint
import com.voria.umsh.models.Octets
import com.voria.umsh.models.PeerRole
import com.voria.umsh.models.PeerSummary

/** Peers and pins for the map's rule tests. */
object MapFixtures {
    const val NOW = 1_800_000_000_000L
    const val MINUTE = 60_000L
    const val HOUR = 60 * MINUTE
    const val DAY = 24 * HOUR

    private var nextId = 1L

    fun peer(name: String?, saved: Boolean = true, favorite: Boolean = false, role: PeerRole = PeerRole.Chat) = PeerSummary(
        id = nextId++,
        address = "addr-$name-${nextId}",
        hint = NodeHint(Octets(byteArrayOf(1, 2, 3)), "AB12"),
        alias = null,
        advertisedName = name,
        isCompanionRadio = false,
        storedRole = role,
        advertised = null,
        advertisementAuthenticated = false,
        advertisementReceivedAtMs = null,
        lastHeardAtMs = null,
        isSaved = saved,
        isFavorite = favorite,
        isOnDeviceIdentity = false,
        notifyWhenHeard = false,
    )

    fun own(
        peer: PeerSummary,
        latitude: Double = 38.9,
        longitude: Double = -120.1,
        heardAsOf: Long? = NOW - 5 * MINUTE,
        lastHeard: Long? = heardAsOf,
        reportedAt: Long? = lastHeard,
        capabilities: Int = Capabilities.TEXT_MESSAGES,
        cellMeters: Double? = 38.0,
    ) = MapNode(
        key = MapNode.ownKey(peer.address),
        peer = peer,
        hint = peer.hint,
        isFavorite = peer.isFavorite,
        reportedBy = null,
        relayedName = null,
        latitude = latitude,
        longitude = longitude,
        cellMeters = cellMeters,
        reportedAtMs = reportedAt,
        lastHeardAtMs = lastHeard,
        heardAsOfMs = heardAsOf,
        capabilities = Capabilities(capabilities),
        isAttributable = true,
    )

    fun reported(
        reporter: PeerSummary,
        hint: ByteArray = byteArrayOf(0x8C.toByte(), 0x2A),
        relayedName: String? = null,
        latitude: Double = 38.95,
        longitude: Double = -120.05,
        heardAsOf: Long? = NOW - 20 * MINUTE,
        lastHeard: Long? = heardAsOf,
    ) = MapNode(
        key = MapNode.reportedKey(Octets(hint)),
        peer = null,
        hint = NodeHint(Octets(hint), "8C*"),
        isFavorite = false,
        reportedBy = reporter,
        relayedName = relayedName,
        latitude = latitude,
        longitude = longitude,
        cellMeters = 611.0,
        reportedAtMs = NOW - 30 * MINUTE,
        lastHeardAtMs = lastHeard,
        heardAsOfMs = heardAsOf,
        capabilities = Capabilities(Capabilities.REPEATER),
        isAttributable = true,
    )
}
