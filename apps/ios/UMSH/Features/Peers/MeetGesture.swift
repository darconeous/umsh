import UMSHMobileCore

/// What tapping a device on Add Peer's radar does, given where the exchange
/// stands. Both holders tap the device they want: tapping a device that is
/// asking accepts it, tapping the one this phone asked withdraws the ask,
/// and tapping anyone else asks it instead. Being asked holds nothing up,
/// so no tap has to turn anyone down first.
enum MeetGesture: Equatable {
    /// Ask the device to exchange, or accept it if it is asking. The core
    /// withdraws any ask of this phone's to another device first.
    case ask(UInt32)
    /// Withdraw this phone's own ask.
    case withdraw
    /// Nothing: the exchange is opening, under way, or over.
    case ignore

    /// The gesture a tap on `tapped` makes while the exchange is `exchange`.
    static func forTap(on tapped: UInt32, while exchange: MobileMeetExchange) -> MeetGesture {
        switch exchange {
        case .idle:
            .ask(tapped)
        case let .asking(device):
            device.id == tapped ? .withdraw : .ask(tapped)
        case .closed, .opening, .accepted, .comparing, .ended, .exchanged:
            .ignore
        }
    }
}
