package com.voria.umsh.models

/**
 * A node this phone holds no record of, as an ordinary one, so a list can
 * draw it. Nothing is stored behind it. [advertised] is what its link
 * claimed, where that may be believed.
 */
fun unrecordedPeer(address: String, hint: NodeHint, advertised: AdvertisedIdentity? = null) = PeerSummary(
    id = 0,
    address = address,
    hint = hint,
    alias = null,
    advertisedName = advertised?.name?.takeIf { it.isNotBlank() },
    isCompanionRadio = false,
    storedRole = PeerRole.Unknown,
    advertised = advertised,
    advertisementAuthenticated = false,
    advertisementReceivedAtMs = null,
    lastHeardAtMs = null,
    isSaved = false,
    isFavorite = false,
    isOnDeviceIdentity = false,
    notifyWhenHeard = false,
)

/**
 * Neither saved nor ever heard to name itself: a list has nothing to call
 * it, and can offer to ask it who it is.
 */
val PeerSummary.isUnknown: Boolean
    get() = !isSaved && !isCompanionRadio && DisplayNames.given(this) == null

/** Named nodes by name, then the nameless by address. */
fun peersByName(names: DisplayNames, collation: Comparator<String>): Comparator<PeerSummary> =
    compareBy<PeerSummary> { it.isUnknown }
        .thenComparator { a, b -> if (a.isUnknown) 0 else collation.compare(names.peer(a), names.peer(b)) }
        .thenBy { it.address }
