import Foundation
import UMSHMobileCore

extension AppRuntime {
    /// The group operations the Groups tab is built from, assembled here
    /// for the same reason as `peerActions`.
    ///
    /// Opening the conversation a group leads to is navigation, which is
    /// the view's business rather than the pipeline's, so the caller passes
    /// what to do with the conversation this resolves.
    func groupActions(
        enterConversation: @escaping (GroupConversationSummary) -> Void
    ) -> GroupActions {
        GroupActions(
            preview: previewGroup,
            join: joinGroup,
            rejoin: rejoinGroup,
            leave: leaveGroup,
            createPrivate: createPrivateGroup,
            setAlias: setGroupAlias,
            setRouting: setGroupRouting,
            setNotifications: setGroupNotifications,
            invitation: groupInvitation,
            shortGroupID: groupShortID,
            enterConversation: { group in
                enterConversation(try await self.startGroupConversation(group))
            },
            parseRegion: { text in try? await self.meshEngine.regionCode(from: text) },
            describeRegion: { code in try? await self.meshEngine.regionDescription(code) }
        )
    }

    // MARK: - Groups

    /// Resolve typed input—a public group name or a pasted `umsh:gs:` /
    /// `umsh:gk:` URI—into a preview, with whatever local context the user
    /// needs to see before committing.
    private func previewGroup(_ input: String) async -> Result<GroupPreview, MeshEngineError> {
        do {
            return .success(GroupPreview(try await read { try $0.previewGroup(input: input) }, input: input))
        } catch MobileAppError.InvalidInput(let error) {
            return .failure(RustMeshEngine.inputError(error, invalidURI: .invalidGroupURI))
        } catch {
            return .failure(.coreFailure)
        }
    }

    /// Join by the text a preview was read from, which the core reads again:
    /// a key the phone already holds keeps its routing and takes the alias,
    /// one it does not is stored and registered. A `nil` alias keeps a held
    /// group's alias unless `clearAlias`; a clear that fails is logged and
    /// the join still stands. With `openConversation` the group's
    /// conversation opens too, and its address is returned.
    private func joinGroup(
        input: String,
        alias: String?,
        clearAlias: Bool,
        openConversation: Bool
    ) async throws -> String? {
        let logger = Self.logger
        return try await run { core in
            let joined = try await core.joinGroup(input: input, alias: alias, openConversation: openConversation)
            if clearAlias, alias == nil {
                do {
                    try await core.setGroupAlias(id: joined.groupRecordId, alias: nil)
                } catch {
                    logger.warning("group alias not cleared: \(String(describing: error), privacy: .public)")
                }
            }
            return joined
        }.conversationAddress
    }

    /// Create a private group under a key the core makes and keeps.
    private func createPrivateGroup(name: String) async throws {
        _ = try await run { try await $0.createPrivateGroup(name: name) }
    }

    /// Leave on the phone identity. The conversation and its messages go,
    /// and every group but a built-in loses its row and key.
    private func leaveGroup(_ group: GroupSummary) async throws {
        let id = group.id.uuidString
        try await run { try await $0.leaveGroup(id: id) }
    }

    /// Join a group the phone left but still holds.
    private func rejoinGroup(_ group: GroupSummary) async throws {
        let id = group.id.uuidString
        try await run { try await $0.rejoinGroup(id: id) }
    }

    private func setGroupAlias(_ group: GroupSummary, _ alias: String?) async throws {
        let id = group.id.uuidString
        try await run { try await $0.setGroupAlias(id: id, alias: alias) }
    }

    /// A group's region and flood-hop ceiling; `nil` for either is the
    /// default. A changed ceiling applies at once.
    private func setGroupRouting(
        _ group: GroupSummary,
        _ regionCode: Data?,
        _ maxFloodHops: Int?
    ) async throws {
        let id = group.id.uuidString
        // The stored code is the region's two bytes, big-endian.
        let regions = try regionCode.map { code -> [UInt16] in
            guard code.count == 2 else { throw MobileAppError.InvalidRequest }
            return [code.reduce(UInt16(0)) { $0 << 8 | UInt16($1) }]
        } ?? []
        let hops = try maxFloodHops.map { hops in
            guard let hops = UInt8(exactly: hops) else { throw MobileAppError.InvalidRequest }
            return hops
        }
        try await run { try await $0.setGroupRouting(id: id, regions: regions, maxFloodHops: hops) }
    }

    /// Toggle a group's banners, from its page or from inside its
    /// conversation, where the question actually comes up. The same switch
    /// decides, through the core, whether a companion radio holding this
    /// group's traffic makes a sound about it.
    func setGroupNotifications(_ group: GroupSummary, _ enabled: Bool) async throws {
        let id = group.id.uuidString
        try await run { try await $0.setGroupNotifications(id: id, enabled: enabled) }
    }

    /// Toggle a direct conversation's banners, from the same sheet the
    /// group switch lives in—and, through the mute tables, whether a
    /// companion radio chirps when it takes one of these messages in for a
    /// phone that is away.
    func setConversationNotifications(
        _ conversation: DirectConversationSummary,
        _ enabled: Bool
    ) async throws {
        try await run {
            try await $0.setConversationNotifications(address: conversation.conversationAddress, enabled: enabled)
        }
    }

    /// The URI that invites someone else to this group: a public group
    /// shares only its name, a private one its key. The alias stays here.
    private func groupInvitation(_ group: GroupSummary) async throws -> String {
        guard let core else { throw MobileAppError.NotRunning }
        return try await core.groupInvitation(id: group.id.uuidString)
    }

    /// The sixteen-octet short group ID a group's page shows.
    private func groupShortID(_ group: GroupSummary) async throws -> Data {
        guard let core else { throw MobileAppError.NotRunning }
        return try await core.groupShortId(id: group.id.uuidString)
    }
}
