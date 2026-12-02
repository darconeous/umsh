import SwiftUI
import UMSHMobileCore

/// How far what this phone sends may travel. Neither limit says anything
/// about who this phone is, so they live here rather than on Your Identity.
struct RoutingView: View {
    /// In repeater hops. Read straight from storage: the runtime reads the
    /// same keys and hands them to the mesh session, so a closure round trip
    /// would only add a way for the two to disagree. Optional, so an unset
    /// key follows the core's recommended reach rather than a copy of it.
    @AppStorage("phone.floodHops") private var storedFloodHops: Int?
    @AppStorage("phone.beaconFloodHops") private var storedBeaconFloodHops: Int?
    private let limits = CoreLimits.current

    private var phoneFloodHops: Int {
        get { Int(CoreLimits.floodHops(stored: storedFloodHops)) }
        nonmutating set { storedFloodHops = newValue }
    }

    private var phoneBeaconFloodHops: Int {
        get { Int(CoreLimits.beaconFloodHops(stored: storedBeaconFloodHops)) }
        nonmutating set { storedBeaconFloodHops = newValue }
    }

    /// Past these, the picker asks for confirmation.
    private var recommendedFloodHops: Int { Int(limits.recommendedFloodHops) }
    private var recommendedBeaconFloodHops: Int { Int(limits.recommendedBeaconFloodHops) }
    /// A reach just picked past its recommended ceiling, held until the
    /// user confirms or the picker is put back.
    @State private var reachWarning: ReachWarning?

    private struct ReachWarning {
        let isBeacon: Bool
        /// The stored value before the pick; nil keeps following the
        /// core's recommended reach.
        let previous: Int?
    }

    var body: some View {
        List {
            Section {
                Picker(selection: Binding(
                    get: { phoneFloodHops },
                    set: { phoneFloodHops = $0 }
                )) {
                    ForEach(1...Int(limits.maxFloodHops), id: \.self) { hops in
                        Text("\(hops) hops", comment: "A flood reach choice, in repeater hops. Has plural variants.")
                            .tag(hops)
                    }
                } label: {
                    Text("Messages and requests", comment: "Routing row: the most hops this phone's messages and requests may flood.")
                }
                .onChange(of: storedFloodHops) { previous, _ in
                    let before = Int(CoreLimits.floodHops(stored: previous))
                    if phoneFloodHops > recommendedFloodHops, before <= recommendedFloodHops {
                        reachWarning = ReachWarning(isBeacon: false, previous: previous)
                    }
                }
                Picker(selection: Binding(
                    get: { phoneBeaconFloodHops },
                    set: { phoneBeaconFloodHops = $0 }
                )) {
                    ForEach(0...Int(limits.maxFloodHops), id: \.self) { hops in
                        if hops == 0 {
                            Text("Direct neighbors only", comment: "Beacon reach choice: no repeater forwards this phone's beacons.").tag(hops)
                        } else {
                            Text("\(hops) hops", comment: "A flood reach choice, in repeater hops. Has plural variants.")
                                .tag(hops)
                        }
                    }
                } label: {
                    Text("Beacons", comment: "Routing row: the most hops this phone's beacons may flood.")
                }
                .onChange(of: storedBeaconFloodHops) { previous, _ in
                    let before = Int(CoreLimits.beaconFloodHops(stored: previous))
                    if phoneBeaconFloodHops > recommendedBeaconFloodHops,
                       before <= recommendedBeaconFloodHops {
                        reachWarning = ReachWarning(isBeacon: true, previous: previous)
                    }
                }
            } header: {
                Text("Reach", comment: "Section header: how far this phone's transmissions may flood.")
            } footer: {
                Text("The most repeaters a transmission may cross.", comment: "Footer of the Routing page's Reach section.")
            }
        }
        .navigationTitle(Text("Routing", comment: "Title of the page that sets this phone's flood reach."))
        .alert(
            Text("Warning", comment: "Alert title: a flood reach past the recommended one was picked."),
            isPresented: Binding(
                get: { reachWarning != nil },
                set: { if !$0 { reachWarning = nil } }
            ),
            presenting: reachWarning
        ) { warning in
            Button("Cancel", role: .cancel) {
                if warning.isBeacon {
                    storedBeaconFloodHops = warning.previous
                } else {
                    storedFloodHops = warning.previous
                }
            }
            Button("Continue") {}
        } message: { warning in
            if warning.isBeacon {
                Text("Beacons reaching past \(recommendedBeaconFloodHops) hops are not recommended.", comment: "Alert on Routing: the beacon reach picked is past the recommended one, the placeholder. Has plural variants.")
            } else {
                Text("Messages reaching past \(recommendedFloodHops) hops are not recommended.", comment: "Alert on Routing: the message reach picked is past the recommended one, the placeholder. Has plural variants.")
            }
        }
    }
}
