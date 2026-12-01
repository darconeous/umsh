import Foundation
import UMSHMobileCore

/// A group as the interface presents it.
///
/// Carries no key material: the core keeps the key in its vault under `id`,
/// and reads it only when something needs it.
struct GroupSummary: Identifiable, Hashable, Sendable {
    let id: UUID
    let kind: StoredGroupKind
    /// The folded form the key is derived from. Machinery—it decides which
    /// group this is, but it is not what the group is called, and the
    /// interface does not show it.
    let canonicalName: String?
    /// The group's own name, written the way it was typed or shared.
    let name: String?
    /// What this user calls it. Takes display precedence everywhere but never
    /// overwrites `name`, exactly as a peer alias behaves.
    let alias: String?
    /// The two-octet group hint, hex. Shown as a disambiguator, never as an
    /// identity—distinct keys may collide here.
    let groupHintHex: String
    /// Three presentation octets, the group hint extended by one byte. Drives
    /// the group's color so it looks the same on every device that holds
    /// the key.
    let tint: Data
    let regionCode: Data?
    let maxFloodHops: Int?
    let joinedPhone: Bool
    let notificationsEnabled: Bool
    let joinedAt: Date?
    /// Which group the protocol fixes rules for this is, if any: the
    /// core's rule, read once from the canonical name.
    let wellKnown: MobileWellKnownGroupRecord?

    init(
        id: UUID,
        kind: StoredGroupKind,
        canonicalName: String?,
        name: String?,
        alias: String?,
        groupHintHex: String,
        tint: Data,
        regionCode: Data?,
        maxFloodHops: Int?,
        joinedPhone: Bool,
        notificationsEnabled: Bool,
        joinedAt: Date?
    ) {
        self.id = id
        self.kind = kind
        self.canonicalName = canonicalName
        self.name = name
        self.alias = alias
        self.groupHintHex = groupHintHex
        self.tint = tint
        self.regionCode = regionCode
        self.maxFloodHops = maxFloodHops
        self.joinedPhone = joinedPhone
        self.notificationsEnabled = notificationsEnabled
        self.joinedAt = joinedAt
        wellKnown = wellKnownGroup(canonicalName: canonicalName)
    }

    /// What to call this group anywhere it is listed or titled. A private
    /// group that was never named still needs a stable label, so it falls
    /// back to its group hint.
    var title: String {
        if let alias, !alias.isEmpty { return alias }
        if let name, !name.isEmpty { return name }
        return "Group \(groupHintHex)"
    }

    /// Short label for the group's type.
    var kindLabel: String {
        switch kind {
        case .builtin: "Built-in"
        case .public: "Public"
        case .privateKey: "Private"
        }
    }

    /// Whether an invitation to this group discloses the key. Public and
    /// built-in groups share only a name, which is not a secret.
    var invitationIsSecret: Bool {
        kind == .privateKey
    }

    /// The flood-hop ceiling the protocol fixes for this group, when it
    /// fixes one, so it is not the user's to choose. The mesh session
    /// enforces the same ceiling whatever it is asked to register.
    ///
    /// Keyed on the canonical name rather than the record's kind, because the
    /// name is what derives the key: joining `umsh:gs:public` by hand reaches
    /// the same group and inherits the same rules.
    var protocolMaxFloodHops: Int? {
        wellKnown.map { Int($0.fixedMaxFloodHops) }
    }

    /// Whether this is `EMERGENCY`, keyed on the canonical name for the same
    /// reason as `protocolMaxFloodHops`.
    var isEmergency: Bool {
        wellKnown?.group == .emergency
    }

    /// How this group behaves, where the protocol decides it.
    ///
    /// Written as statements of fact, not instructions: the app applies these
    /// itself and the user has nothing to comply with.
    var protocolBehavior: [String] {
        switch wellKnown?.group {
        case .public:
            [
                String(
                    localized: "Every sender is identified. Messages that arrive without a full sender key are ignored.",
                    comment: "How the Public group works."
                ),
                String(
                    localized: "This group carries multicast traffic only—it is never used to conceal a direct message.",
                    comment: "How the Public group works."
                ),
            ]
        case .emergency:
            [
                String(
                    localized: "All traffic here is unencrypted, so any node in range can read it—including nodes that never joined.",
                    comment: "How the EMERGENCY group works."
                ),
                String(
                    localized: "Every message is signed and identifies its sender. Anything unsigned or unattributed is ignored.",
                    comment: "How the EMERGENCY group works."
                ),
                String(
                    localized: "Repeaters give this group priority.",
                    comment: "How the EMERGENCY group works."
                ),
            ]
        case nil:
            []
        }
    }

    /// Whether the user may leave without losing the ability to come back.
    /// Built-in groups are always re-joinable by name; a private group's
    /// key is gone once deleted.
    var canRejoinAfterLeaving: Bool {
        kind != .privateKey
    }

    /// The question before leaving this group.
    var leaveTitle: String {
        String(localized: "Leave “\(title)”?", comment: "Confirmation title before leaving a group. The placeholder is its name.")
    }

    /// What leaving this group costs, said before it happens.
    var leaveMessage: String {
        if canRejoinAfterLeaving {
            return String(
                localized: "You can join again with its name. Its messages are removed from this phone.",
                comment: "Confirmation before leaving a group joined by name."
            )
        }
        return String(
            localized: "The group key is deleted from this phone. Joining again requires a new invitation from someone still in the group. Its messages are removed from this phone.",
            comment: "Confirmation before leaving a private group."
        )
    }

    /// Whether this group answers to a search query, across the names a user
    /// would type and the group hint they might read off someone else's
    /// device. An empty query matches everything, so a caller can filter
    /// unconditionally.
    ///
    /// The group's own name is matched alongside `title` so an aliased
    /// group is still found by what it calls itself. The group hint matches
    /// on a prefix: it is four hex digits, and a hit in the middle of one says
    /// nothing.
    func matches(searchQuery: String) -> Bool {
        let query = searchQuery.trimmingCharacters(in: .whitespaces)
        guard !query.isEmpty else { return true }
        let textOptions: String.CompareOptions = [.caseInsensitive, .diacriticInsensitive]
        if title.range(of: query, options: textOptions) != nil { return true }
        if let name, name.range(of: query, options: textOptions) != nil { return true }
        return groupHintHex.hasPrefix(query.lowercased())
    }
}

/// What a join flow resolved before anything was committed.
struct GroupPreview: Equatable, Sendable {
    /// The text the preview was read from. Joining hands it back to the
    /// core, which reads it again, so an edit after Look Up cannot join
    /// something else.
    let input: String
    let preview: MeshGroupPreview
    /// The group this phone already holds for the same key, when there is
    /// one. Its presence turns a join into an update of local details.
    let existing: GroupSummary?
    /// A different group already using the resolved name. Two groups may
    /// legitimately share a display name with different keys; the user should
    /// see that before joining.
    let nameConflict: GroupSummary?
    /// Which group the protocol fixes rules for this is, if any.
    let wellKnown: MobileWellKnownGroupRecord?
}

/// The group operations the Groups tab is built from. Each runs a core
/// command and throws the core's reason when it does not happen.
struct GroupActions {
    /// Resolve a pasted URI or a typed public name without committing.
    var preview: ((String) async -> Result<GroupPreview, MeshEngineError>)? = nil
    /// Join by the text a preview was read from, or update the alias when
    /// the key is already held. A `nil` alias keeps a held group's alias
    /// unless `clearAlias`. With `openConversation`, the group's
    /// conversation opens too, and its address is returned.
    var join: ((_ input: String, _ alias: String?, _ clearAlias: Bool, _ openConversation: Bool) async throws -> String?)? = nil
    /// Re-join a group whose row and key this phone still holds—a
    /// built-in the user left. No invitation is involved.
    var rejoin: ((GroupSummary) async throws -> Void)? = nil
    /// Leave on the phone. Every group but a built-in loses its key.
    var leave: ((GroupSummary) async throws -> Void)? = nil
    /// Create a private group with a freshly generated key. The name is the
    /// group's own—it travels with the invitation—not a local alias.
    var createPrivate: ((String) async throws -> Void)? = nil
    /// What this user calls the group; `nil` clears it.
    var setAlias: ((GroupSummary, String?) async throws -> Void)? = nil
    /// The group's region and flood-hop ceiling; `nil` is the default.
    var setRouting: ((GroupSummary, Data?, Int?) async throws -> Void)? = nil
    var setNotifications: ((GroupSummary, Bool) async throws -> Void)? = nil
    /// Build a shareable URI.
    var invitation: ((GroupSummary) async throws -> String)? = nil
    /// Open this group's chat, creating it the first time. Joining a
    /// group does not start a chat; this is what does.
    var enterConversation: ((GroupSummary) async throws -> Void)? = nil
    /// Read a routing region written as a short code, an agreed name, or a
    /// raw code. Returns nil when the text names no region.
    var parseRegion: ((String) async -> Data?)? = nil
    /// Render a region code the way it is written and the way it appears in a
    /// capture.
    var describeRegion: ((Data) async -> String?)? = nil

    @MainActor static let unavailable = GroupActions()
}
