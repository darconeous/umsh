import SwiftUI

/// What Add Peer's other ways in need from the app: this phone's own code
/// for My Code, the stored nodes a scanned code may already name, and
/// Join Group for a scanned group code.
///
/// Deliberately not `Sendable`, like `PeerActions`: main-actor operations
/// owned by the app root, handed to views that also live on the main actor.
struct AddPeerOtherWays {
    /// This phone's identity; nil until there is one, which leaves My Code
    /// with nothing to show.
    var localIdentity: LocalIdentitySnapshot?
    var advertisedName: String
    /// The signed link that carries this phone's advertised identity.
    var identityShareURI: (() async -> String)?
    /// The stored node at a canonical address, saved or not.
    var peer: (String) -> PeerSummary?
    var groupActions: GroupActions

    @MainActor static let unavailable = AddPeerOtherWays(
        localIdentity: nil,
        advertisedName: "",
        identityShareURI: nil,
        peer: { _ in nil },
        groupActions: .unavailable
    )
}

/// Where Add Peer goes next, pushed in its own stack.
enum AddPeerDestination: Hashable {
    /// Enter Address, prefilled with a scanned link when there is one.
    case enterAddress(String?)
    /// A saved node's page.
    case peer(PeerSummary)
    /// Join Group, looking up a scanned group link.
    case joinGroup(String)
}

/// Where a scanned code leads from Add Peer: a node already saved opens
/// its page, any other node its import preview, and a group Join Group.
/// `nil` for this phone's own code, which is not a peer.
enum AddPeerScanRoute {
    static func destination(
        for code: ScannedCode,
        ownAddress: String?,
        peer: (String) -> PeerSummary?
    ) -> AddPeerDestination? {
        switch code {
        case let .node(link, address):
            if address == ownAddress { return nil }
            if let saved = peer(address), saved.isSaved { return .peer(saved) }
            return .enterAddress(link)
        case let .group(link):
            return .joinGroup(link)
        case .unknown:
            return nil
        }
    }
}

/// Add Peer's first page: Meet in Person, then the other ways in—Scan
/// Code, My Code, and Enter Address.
struct AddPeerView: View {
    let exchange: ContactExchange
    let otherWays: AddPeerOtherWays
    /// Leaves Add Peer for the companion radio's page.
    let connectRadio: () -> Void
    let open: (AddPeerDestination) -> Void
    /// The scanner or My Code came up over the radar (`true`), or went.
    var coversRadar: (Bool) -> Void = { _ in }

    @Environment(\.dismiss) private var dismiss
    @Environment(\.showTransientNotice) private var showTransientNotice
    @State private var showsScanner = false
    /// The code the scanner handed back, routed once it has closed.
    @State private var scanned: ScannedCode?
    @State private var showsMyCode = false
    /// The radar's size, shrunk so the whole page fits the sheet.
    @State private var radarDiameter = MeetRadar.largestDiameter

    var body: some View {
        Form {
            MeetInPersonSection(exchange: exchange, connectRadio: connectRadio, radarDiameter: radarDiameter)
            Section {
                ActionTileRow {
                    ActionTile(
                        title: LocalizedStringResource("Scan Code", comment: "Add Peer tile: scan a node's or group's QR code."),
                        systemImage: "qrcode.viewfinder"
                    ) { showsScanner = true }
                    .accessibilityIdentifier("addPeer.scan")
                    ActionTile(
                        title: LocalizedStringResource("My Code", comment: "Add Peer tile: show this phone's own QR code."),
                        systemImage: "qrcode"
                    ) { showsMyCode = true }
                    .disabled(otherWays.localIdentity == nil)
                    .accessibilityIdentifier("addPeer.myCode")
                    ActionTile(
                        title: LocalizedStringResource("Enter Address", comment: "Add Peer tile: type a node's link, address, or key."),
                        systemImage: "keyboard"
                    ) { open(.enterAddress(nil)) }
                    .accessibilityIdentifier("addPeer.enterAddress")
                }
                .cardListRow()
            } header: {
                Text("Other ways", comment: "Add Peer section header: ways to add a peer besides meeting in person.")
            }
        }
        .listSectionSpacing(.compact)
        .contentMargins(.top, 8, for: .scrollContent)
        .onScrollGeometryChange(for: CGFloat.self) { geometry in
            geometry.contentSize.height + geometry.contentInsets.top + geometry.contentInsets.bottom
                - geometry.containerSize.height
        } action: { _, overflow in
            fitRadar(overflow: overflow)
        }
        .navigationTitle(Text("Add Peer", comment: "Title of the sheet that adds a peer."))
        .navigationBarTitleDisplayMode(.inline)
        .navigationDestination(isPresented: exchangeShown) {
            ExchangeView(exchange: exchange)
        }
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") { dismiss() }
            }
        }
        .fullScreenCover(isPresented: $showsScanner, onDismiss: routeScanned) {
            CodeScannerView { code in
                scanned = code
                showsScanner = false
            }
        }
        .onChange(of: showsScanner || showsMyCode) { _, covered in coversRadar(covered) }
        .sheet(isPresented: $showsMyCode) {
            if let identity = otherWays.localIdentity {
                IdentityCodeSheet(
                    localIdentity: identity,
                    name: otherWays.advertisedName,
                    resolveLink: otherWays.identityShareURI
                )
                .presentationSizing(.form)
            }
        }
    }

    /// The code screen shows while both holders compare codes; asking and
    /// being asked stay on the radar, and so does an ending. Backing out of
    /// it ends the attempt and opens a fresh one.
    ///
    /// The setter runs with the state of the render that built it, which
    /// may be long gone, so whether there is anything to back out of is
    /// left to the runtime, which has the live one.
    private var exchangeShown: Binding<Bool> {
        Binding(
            get: { exchange.state?.exchange.isComparing == true },
            set: { shown in
                guard !shown else { return }
                Task { await exchange.leaveComparison() }
            }
        )
    }

    /// Shrink the radar by however far the page runs past the sheet, or
    /// grow it back into room to spare, so the other ways in stay on
    /// screen. Past the smallest radar, the page scrolls.
    private func fitRadar(overflow: CGFloat) {
        let fitted = min(
            MeetRadar.largestDiameter,
            max(MeetRadar.smallestDiameter, (radarDiameter - overflow).rounded(.down))
        )
        if abs(fitted - radarDiameter) >= 1 {
            radarDiameter = fitted
        }
    }

    /// Go where the scanned code leads, now that the scanner is down.
    private func routeScanned() {
        guard let code = scanned else { return }
        scanned = nil
        if let destination = AddPeerScanRoute.destination(
            for: code,
            ownAddress: otherWays.localIdentity?.publicIdentity.canonicalAddress,
            peer: otherWays.peer
        ) {
            open(destination)
        } else if case .node = code {
            showTransientNotice(LocalizedStringResource("That's your own code", comment: "Brief notice: the scanned code is this phone's own."))
        }
    }
}
