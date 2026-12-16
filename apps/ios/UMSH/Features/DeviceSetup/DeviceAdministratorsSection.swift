import SwiftUI
import UMSHMobileCore

/// One entry of a device's administrator list.
///
/// A device reports keys, not names: what the list means to a person is
/// whatever this phone can put to those bytes—itself, a node it has
/// saved, or nothing at all.
struct DeviceAdministrator: Identifiable, Hashable {
    let publicKey: Data
    /// The node these bytes name, or nil when they are not a node key.
    /// A device should never report anything else; nothing here has to
    /// trust that it does not.
    let identity: MeshPublicIdentity?
    /// This phone itself, which is the entry that matters most and the one
    /// a person is least able to recognize by address.
    let isThisPhone: Bool

    var id: Data { publicKey }

    init(publicKey: Data, isThisPhone: Bool) {
        self.publicKey = publicKey
        self.isThisPhone = isThisPhone
        identity = MeshPublicIdentity(publicKey: publicKey)
    }

    /// What to call this entry, given the nodes the phone has saved.
    func label(among peers: [PeerSummary]) -> String {
        if isThisPhone {
            return String(localized: "This phone", comment: "Device setup: this phone's own entry in a device's administrator list.")
        }
        guard let identity else {
            return String(localized: "Unrecognized key", comment: "Device setup: an administrator list entry that is not a node key.")
        }
        let saved = peers.first {
            $0.identity.canonicalAddress == identity.canonicalAddress
        }
        return saved?.displayName ?? identity.hint.text
    }
}

/// Who may configure this device from a distance.
///
/// The list is the device's own, and it is the only thing standing between
/// a node on a mast and a node nobody can change: a device answers a
/// management request from a node it lists, and answers nothing at all to
/// one it does not. That silence is why the list is edited here, while the
/// device is in reach, rather than discovered later.
struct DeviceAdministratorsSection: View {
    let administrators: [DeviceAdministrator]
    /// Whether this phone is on the list, as a switch because it is the
    /// entry an operator actually decides.
    @Binding var phoneAdministers: Bool
    /// False on a phone whose own node key is unknown.
    let phoneKeyKnown: Bool
    /// Whether the switch can be moved: off and unusable on a phone whose
    /// key is unknown, rather than lying about what it would do, and on a
    /// full list this phone is not on.
    let phoneSwitchEnabled: Bool
    let isFull: Bool
    /// Nodes this phone has a record of, to name entries and to add from.
    let knownPeers: [PeerSummary]
    /// The device's own address, which it cannot list.
    let deviceAddress: String?
    let add: (Data) -> Void
    let remove: (DeviceAdministrator) -> Void

    @State private var isAdding = false

    var body: some View {
        Section {
            Toggle("This phone", isOn: $phoneAdministers)
                .disabled(!phoneSwitchEnabled)

            ForEach(administrators.filter { !$0.isThisPhone }) { administrator in
                LabeledContent(administrator.label(among: knownPeers)) {
                    Button("Remove") { remove(administrator) }
                }
            }

            Button {
                isAdding = true
            } label: {
                Label {
                    Text("Add Administrators", comment: "Button, and the title of the sheet it opens: choose nodes that may change a device's settings.")
                } icon: {
                    Image(systemName: "plus")
                }
            }
            .disabled(isFull)
            .accessibilityIdentifier("deviceSetup.addAdministrators")
            .sheet(isPresented: $isAdding) { picker }
        } header: {
            Text("Administrators")
        } footer: {
            VStack(alignment: .leading, spacing: 4) {
                Text("Nodes listed here can read and change this device's settings over the mesh. It ignores everyone else, silently.")
                if !phoneKeyKnown {
                    Text("This phone's own node identity is not available, so it cannot list itself.")
                } else if !phoneAdministers {
                    Text("Without this phone on the list, its settings can only be changed from here, over Bluetooth.")
                }
                if isFull {
                    Text(
                        "The list is full (\(deviceAdminCapacity) of \(deviceAdminCapacity))—remove one to add another.",
                        comment: "Device setup: administrators footer. Both placeholders are the list's capacity."
                    )
                }
            }
        }
    }

    private var picker: some View {
        NodePickerSheet(
            title: LocalizedStringResource("Add Administrators", comment: "Button, and the title of the sheet it opens: choose nodes that may change a device's settings."),
            peers: knownPeers,
            alreadyChosen: Set(administrators.compactMap { $0.identity?.canonicalAddress }),
            excluded: Set([deviceAddress].compactMap { $0 }),
            limit: deviceAdminCapacity,
            startingFilter: .people
        ) { picks in
            for key in picks.compactMap(\.identity.publicKey) { add(key) }
        }
    }
}
