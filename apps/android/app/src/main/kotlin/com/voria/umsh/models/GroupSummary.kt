package com.voria.umsh.models

enum class GroupKind { Builtin, Public, PrivateKey }

/** A group this phone holds, as one state read found it. */
data class GroupSummary(
    /** The group record ID: a UUID, uppercase, as the store keeps it. */
    val id: String,
    val kind: GroupKind,
    /** `public` and `emergency` for the built-in groups. */
    val canonicalName: String?,
    val name: String?,
    val alias: String?,
    val groupHintHex: String,
    val tint: Octets,
    val regionCode: Octets?,
    val maxFloodHops: Int?,
    val joinedPhone: Boolean,
    val notificationsEnabled: Boolean,
    val joinedAtMs: Long?,
    /** Its conversation's address, when it has one. */
    val conversationAddress: String?,
)

/**
 * A group name or invitation, read before anything is joined
 * (`groups.svg` 6–9): what it is, and how it meets the groups this
 * phone holds. The key is kept only as long as the preview is shown.
 */
class GroupPreview(
    /** The text it was read from; joining hands it back to the core, which reads it again. */
    val input: String,
    /** True for an invitation that carries its key; false for a name. */
    val isPrivate: Boolean,
    /** The lowercase name the key derives from, for a name. */
    val canonicalName: String?,
    /** The name the invitation suggests, as written. */
    val displayName: String?,
    val key: Octets,
    val groupHintHex: String,
    val tint: Octets,
    /** The group this phone already holds under the same key, joined or left. */
    val existing: GroupSummary?,
    /** Another group this phone holds called the same, ignoring case. */
    val nameConflict: GroupSummary?,
) {
    /** Joining only updates a group already joined (board 8). */
    val alreadyJoined: Boolean get() = existing?.joinedPhone == true

    /** The group as a badge draws it: named as the invitation names it. */
    val summary: GroupSummary
        get() = GroupSummary(
            id = "",
            kind = if (isPrivate) GroupKind.PrivateKey else GroupKind.Public,
            canonicalName = canonicalName,
            name = displayName ?: canonicalName,
            alias = null,
            groupHintHex = groupHintHex,
            tint = tint,
            regionCode = null,
            maxFloodHops = null,
            joinedPhone = false,
            notificationsEnabled = false,
            joinedAtMs = null,
            conversationAddress = null,
        )
}

/** A group joined: its record ID, and its conversation when the join opened it. */
data class JoinedGroup(val groupRecordId: String, val conversationAddress: String?)
