import SwiftUI
import UMSHMobileCore

struct ManageDeviceIdentitySection: View {
    let model: ManageDeviceModel

    var body: some View {
        Section {
            if let card = model.card {
                RemoteValueRow("Name", value: card.deviceName ?? model.fallbackName)
                if let model = card.deviceModel {
                    RemoteValueRow("Model", value: model)
                }
                RemoteValueRow("Firmware", value: card.deviceVersion ?? "Not reported")
                if card.supportsAlert && !model.enteredDfu {
                    findButton
                }
            } else if model.isBusy {
                ProgressView("Asking the device what it is")
                    .frame(maxWidth: .infinity)
            } else {
                // Reached when the first card fetch failed. The problem
                // section below says why, and the toolbar's refresh is how
                // to try again.
                Text("This device has not said what it is yet.")
                    .foregroundStyle(.secondary)
            }
        } footer: {
            // The companion section below is part of the same answer, and
            // carries the age where there is one.
            if model.companionHost == nil {
                ManageDeviceAskedLabel(model: model)
            }
        }
    }

    private var findButton: some View {
        Button {
            Task { await model.setAlert(model.alert == .locating ? .none : .locating) }
        } label: {
            Label(
                model.alert == .locating ? "Stop Locating" : "Find This Device",
                systemImage: model.alert == .locating ? "bell.slash" : "bell"
            )
        }
    }
}

/// When the device was last asked what it is.
private struct ManageDeviceAskedLabel: View {
    let model: ManageDeviceModel

    var body: some View {
        if let asOf = model.cardAsOf {
            AgeLabel(since: asOf) { age in
                Text("Asked \(age).", comment: "When the device was last asked what it is. The placeholder is an age, such as 5 min. ago or just now.")
            }
        }
    }
}

/// The node this device is the companion radio of, and whether that node is
/// connected to it. The node opens its own page, as a node does everywhere;
/// this phone has none.
struct ManageDeviceCompanionSection: View {
    let host: MobileCompanionHostRecord
    let model: ManageDeviceModel
    let browsing: RemotePeerBrowsing

    var body: some View {
        // The core reports only a key that reads as one.
        if let identity = MeshPublicIdentity(publicKey: host.key) {
            Section {
                if host.isThisPhone {
                    row(
                        hint: identity.hint,
                        shape: .circle,
                        title: String(localized: "This phone", comment: "Managing a node: the device is this phone's own companion radio.")
                    )
                } else {
                    let peer = browsing.peer(with: identity)
                    NavigationLink {
                        browsing.open(peer)
                    } label: {
                        row(hint: identity.hint, shape: peer.avatarShape, title: peer.listName)
                    }
                }
            } header: {
                Text("Companion Radio For", comment: "Managing a node: section header over the node whose companion radio this device is.")
            } footer: {
                ManageDeviceAskedLabel(model: model)
            }
        }
    }

    private func row(hint: MeshNodeHint, shape: PeerAvatarShape, title: String) -> some View {
        IdentityRowLayout {
            PeerAvatar(hint: hint, shape: shape, diameter: IdentityRowSize.compact.avatarDiameter)
        } title: {
            Text(verbatim: title)
        } subtitle: {
            if let connected = host.connected {
                HStack(spacing: 6) {
                    ConnectionDot(isConnected: connected)
                    if connected {
                        Text("Connected", comment: "Managing a node: the node whose companion radio this device is has it connected.")
                    } else {
                        Text("Detached", comment: "Managing a node: the node whose companion radio this device is does not have it connected.")
                    }
                }
            }
        } trailing: {
            EmptyView()
        }
        .accessibilityIdentifier("manageDevice.companionHost")
    }
}

/// Filled while connected and hollow while not, so the two differ by more
/// than color.
private struct ConnectionDot: View {
    let isConnected: Bool

    var body: some View {
        Circle()
            .strokeBorder(isConnected ? RadioStatusTone.connected.color : Color(uiColor: .tertiaryLabel), lineWidth: 1.5)
            .background { if isConnected { Circle().fill(RadioStatusTone.connected.color) } }
            .frame(width: 8, height: 8)
            .accessibilityHidden(true)
    }
}

struct ManageDeviceCategoriesSection: View {
    let model: ManageDeviceModel
    let browsing: RemotePeerBrowsing

    var body: some View {
        Section {
            ForEach(ManageDeviceCategory.offered(by: model)) { entry in
                NavigationLink {
                    entry.destination(model, browsing)
                } label: {
                    Label(entry.title, systemImage: entry.symbol)
                }
            }
        }
    }
}

struct ManageDeviceLifecycleSection: View {
    let model: ManageDeviceModel
    @Binding var confirmsRestart: Bool
    @Binding var confirmsFactoryReset: Bool
    @Binding var confirmsDfu: Bool

    var body: some View {
        // DFU and a factory reset both end in a restart, so a device that
        // cannot restart is offered none of the three. Each waits for whatever
        // the device is already doing, since the core would queue a second
        // command behind it rather than refuse it.
        if model.supportsRestart {
            Section {
                Button("Enter DFU Mode…", role: .destructive) {
                    confirmsDfu = true
                }
                Button("Restart This Device…", role: .destructive) {
                    confirmsRestart = true
                }
                if model.offersFactoryReset {
                    Button("Factory Reset…", role: .destructive) {
                        confirmsFactoryReset = true
                    }
                }
            } footer: {
                Text(model.offersFactoryReset
                     ? "A restart keeps everything the device has saved. A factory reset keeps nothing, the device's own identity included."
                     : "A restart keeps everything the device has saved. Erasing a device is only offered while it is connected to this phone.")
            }
            .disabled(model.isBusy)
        }
    }
}
