import SwiftUI
import UMSHMobileCore

/// Who may change this device, and who it talks to.
///
/// Two tables of public keys. Both apply as they are edited rather than
/// behind an Apply button: each change is its own exchange with the device,
/// and there is nothing to batch. This phone heads each list whether or not
/// it is on it, since it is the node most often added and the one a picker
/// of peers cannot offer.
struct RemotePeerNodesScreen: View {
    let model: ManageDeviceModel
    let browsing: RemotePeerBrowsing

    /// The table a node picker is open for.
    @State private var adding: MobileKeyTable?
    /// Tables this phone was just added to, until the device answers.
    @State private var joining: Set<MobileKeyTable> = []

    private var reading: RemoteCategoryReading? { model.readings[.peerNodes] }

    var body: some View {
        Form {
            if model.card?.supportsAdmin == true {
                section(.administrators)
            }
            section(.peers)
            Section {
                EmptyView()
            } footer: {
                RemoteReadingFooter(reading: reading, isBusy: model.isBusy)
            }
        }
        // Rows arrive and leave because the device answered a write and the
        // reading republished—a plain model update that animates nothing
        // on its own. Keyed on the two key lists so a refresh that changes
        // nothing moves nothing.
        .animation(UMSHAnimation.list, value: reading?.properties.devPeerKeys)
        .animation(UMSHAnimation.list, value: reading?.properties.devAdminKeys)
        .remoteCategoryChrome(
            model: model,
            category: .peerNodes,
            title: String(localized: "Peer Nodes", comment: "Managing a node: the nodes it lists as administrators and peers.")
        )
        .sheet(item: $adding) { table in picker(for: table) }
    }

    // MARK: - Tables

    private func section(_ table: MobileKeyTable) -> some View {
        let entries = entries(of: table)
        let nodes = RemotePeerNodesListing(entries: entries ?? [], knownPeers: browsing.knownPeers)
        return Section {
            if let entries {
                phoneRow(table, entry: entries.first(where: \.isThisPhone), isFull: isFull(table, entries))
                ForEach(nodes.rows) { node in
                    row(node) { remove(node.id, from: table) }
                }
            } else {
                Text("Not read").foregroundStyle(.secondary)
            }
            addRow(table, isEnabled: entries.map { !isFull(table, $0) } ?? false)
        } header: {
            HStack {
                table.name
                Spacer()
                if let entries { tally(table, entries.count) }
            }
            .accessibilityElement(children: .combine)
        } footer: {
            switch table {
            case .administrators:
                VStack(alignment: .leading, spacing: 4) {
                    Text("Can change this device's settings over the mesh.", comment: "Footer under a device's administrators.")
                    // The core says so: across the mesh, removing this
                    // phone would be the last request the device answered.
                    if entries?.contains(where: { $0.isThisPhone && !$0.removable }) == true {
                        Text("This phone can only be removed over Bluetooth.", comment: "Footer under a device's administrators, while managing it over the mesh.")
                    }
                }
            case .peers:
                Text("Nodes this device can reach on its own.", comment: "Footer under a device's peers.")
            }
        }
    }

    /// What the device lists, or `nil` until it has said.
    private func entries(of table: MobileKeyTable) -> [MobileKeyEntryRecord]? {
        switch table {
        case .administrators: model.snapshot.administrators?.entries
        case .peers: model.snapshot.peers?.entries
        }
    }

    /// A device does not say how many peers it can hold.
    private func isFull(_ table: MobileKeyTable, _ entries: [MobileKeyEntryRecord]) -> Bool {
        table.capacity.map { entries.count >= $0 } ?? false
    }

    private func tally(_ table: MobileKeyTable, _ count: Int) -> Text {
        if let capacity = table.capacity {
            Text("\(count) of \(capacity)", comment: "How many nodes a list holds, then the most it can.")
        } else {
            Text(count, format: .number)
        }
    }

    // MARK: - Changing a table

    private func insert(_ keys: [Data], into table: MobileKeyTable) async {
        let held = (entries(of: table) ?? []).map(\.key)
        await model.setKeys(Set(held).union(keys), table: table)
    }

    private func remove(_ key: Data, from table: MobileKeyTable) {
        let held = (entries(of: table) ?? []).map(\.key)
        Task { await model.setKeys(Set(held).subtracting([key]), table: table) }
    }

    // MARK: - This phone

    /// This phone, first in its list. One tap adds it where it is missing.
    @ViewBuilder
    private func phoneRow(_ table: MobileKeyTable, entry: MobileKeyEntryRecord?, isFull: Bool) -> some View {
        if let key = entry?.key ?? model.phoneNodeKey {
            // The button stands beside the row, not in its trailing slot: the
            // row is dimmed while the phone is missing, and reads as one
            // element.
            HStack {
                PeerRow(
                    hint: MeshPublicIdentity(publicKey: key)?.hint,
                    shape: .circle,
                    title: String(localized: "This phone", comment: "This phone's own entry in a device's list of nodes."),
                    size: .compact,
                    isStale: entry == nil
                )
                .accessibilityIdentifier("peerNodes.thisPhone.\(table.identifier)")
                if entry == nil {
                    if joining.contains(table) {
                        ProgressView()
                    } else {
                        Button("Add") {
                            joining.insert(table)
                            Task {
                                await insert([key], into: table)
                                joining.remove(table)
                            }
                        }
                        .font(.subheadline.weight(.semibold))
                        .buttonStyle(.bordered)
                        .buttonBorderShape(.capsule)
                        .disabled(isFull)
                        .accessibilityIdentifier("peerNodes.addThisPhone.\(table.identifier)")
                    }
                }
            }
            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                if let entry, entry.removable {
                    // Not role: .destructive, which animates the row away on
                    // the tap. This row stays, with an Add button.
                    removeButton { remove(entry.key, from: table) }
                        .tint(.red)
                }
            }
        }
    }

    // MARK: - Other nodes

    /// One key a device holds, as a node.
    ///
    /// Every key that reads as a node opens that node's page, whether or not
    /// this phone has it saved—an unsaved one arrives there as itself, and
    /// saving it is what that page's own action is for. Removal is a swipe
    /// rather than a button on the row, so tapping a node does what tapping
    /// a node does everywhere else.
    private func row(_ node: RemotePeerNodesListing.Row, remove: @escaping () -> Void) -> some View {
        Group {
            if let peer = node.peer {
                NavigationLink {
                    browsing.open(peer)
                } label: {
                    PeerRow(
                        hint: peer.identity.hint,
                        shape: peer.avatarShape,
                        title: peer.listName,
                        subtitle: node.subtitle,
                        size: .compact,
                        trailing: {
                            if peer.isUnknown, let lookUp = browsing.lookUp {
                                HintDiscoveryButton { try await lookUp(peer) }
                            }
                        }
                    )
                }
            } else {
                // Bytes that do not read as a key have no page behind them.
                PeerRow(
                    hint: nil,
                    shape: .hexagon,
                    title: String(localized: "Unrecognized key", comment: "Device setup: an administrator list entry that is not a node key."),
                    size: .compact
                )
            }
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            if node.removable { removeButton(role: .destructive, remove) }
        }
    }

    private func removeButton(role: ButtonRole? = nil, _ action: @escaping () -> Void) -> some View {
        Button(role: role, action: action) {
            Label("Remove", systemImage: "trash")
        }
    }

    // MARK: - Adding

    private func addRow(_ table: MobileKeyTable, isEnabled: Bool) -> some View {
        Button {
            adding = table
        } label: {
            Label {
                Text(table.addTitle)
            } icon: {
                Image(systemName: "plus")
            }
            .foregroundStyle(isEnabled ? AnyShapeStyle(.tint) : AnyShapeStyle(.secondary))
        }
        .disabled(!isEnabled)
        .accessibilityIdentifier("peerNodes.add.\(table.identifier)")
    }

    private func picker(for table: MobileKeyTable) -> some View {
        NodePickerSheet(
            title: table.addTitle,
            peers: browsing.knownPeers,
            alreadyChosen: Set((entries(of: table) ?? []).compactMap {
                MeshPublicIdentity(publicKey: $0.key)?.canonicalAddress
            }),
            // A device is no peer of its own.
            excluded: [model.address],
            limit: table.capacity,
            startingFilter: table == .administrators ? .people : .all
        ) { picks in
            let keys = picks.compactMap(\.identity.publicKey)
            Task { await insert(keys, into: table) }
        }
    }
}

/// A device's nodes other than this phone, in the order the screen lists
/// them: by name, then the ones nobody has named.
struct RemotePeerNodesListing: Equatable {
    struct Row: Identifiable, Equatable {
        /// The key the device holds.
        let id: Data
        /// The node it names; `nil` when the bytes are not a key.
        let peer: PeerSummary?
        let removable: Bool

        /// What is known about the node, and whether it is saved.
        var subtitle: String? {
            guard let peer else { return nil }
            // “Unknown node” already says it is not saved.
            if peer.isSaved || peer.isUlcpDevice || peer.isUnknown { return peer.roleAndLastHeard }
            guard let detail = peer.roleAndLastHeard else {
                return String(localized: "Not saved", comment: "A node row's second line: the node is not saved on this phone.")
            }
            return String(
                localized: "Not saved · \(detail)",
                comment: "A node row's second line. The placeholder is its role and when it was last heard, such as “Repeater · heard 5 min. ago”."
            )
        }
    }

    let rows: [Row]

    init(entries: [MobileKeyEntryRecord], knownPeers: [PeerSummary]) {
        let known = Dictionary(
            knownPeers.map { ($0.identity.canonicalAddress, $0) },
            uniquingKeysWith: { first, _ in first }
        )
        rows = entries
            .filter { !$0.isThisPhone }
            .map { entry in
                Row(
                    id: entry.key,
                    peer: MeshPublicIdentity(publicKey: entry.key).map {
                        known[$0.canonicalAddress] ?? .unrecorded($0)
                    },
                    removable: entry.removable
                )
            }
            .sorted {
                switch ($0.peer, $1.peer) {
                case let (first?, second?): PeerSummary.precedesByName(first, second)
                case (.some, nil): true
                case (nil, _): false
                }
            }
    }
}

extension MobileKeyTable: @retroactive Identifiable {
    public var id: Self { self }
}

private extension MobileKeyTable {
    /// The most nodes the table holds, where that is known.
    var capacity: Int? {
        switch self {
        case .administrators: deviceAdminCapacity
        case .peers: nil
        }
    }

    var name: Text {
        switch self {
        case .administrators: Text("Administrators")
        case .peers: Text("Peers")
        }
    }

    var addTitle: LocalizedStringResource {
        switch self {
        case .administrators: LocalizedStringResource("Add Administrators", comment: "Button, and the title of the sheet it opens: choose nodes that may change a device's settings.")
        case .peers: LocalizedStringResource("Add Peers", comment: "Button, and the title of the sheet it opens: choose nodes a device may reach on its own.")
        }
    }

    var identifier: String {
        switch self {
        case .administrators: "administrators"
        case .peers: "peers"
        }
    }
}
