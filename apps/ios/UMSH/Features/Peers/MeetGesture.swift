import UMSHMobileCore

/// What tapping a device on Add Peer's radar does, given where the exchange
/// stands. Both holders tap the device they want: tapping the one that is
/// asking accepts, tapping the one this phone asked cancels, and tapping
/// anyone else turns the current attempt down first.
enum MeetGesture: Equatable {
    /// Ask the device to exchange.
    case ask(UInt32)
    /// Back out of this phone's own ask (or a crossed ask it accepted).
    case cancel
    /// Back out of this phone's own ask, then ask another device.
    case cancelAndAsk(UInt32)
    /// Accept the device that is asking.
    case accept
    /// Turn down the device that is asking, then ask another device.
    case declineAndAsk(UInt32)
    /// Nothing: the exchange is opening, comparing codes, or over.
    case ignore

    /// The gesture a tap on `tapped` makes while the exchange is `exchange`.
    static func forTap(on tapped: UInt32, while exchange: MobileMeetExchange) -> MeetGesture {
        switch exchange {
        case .idle:
            .ask(tapped)
        case let .asking(device):
            device.id == tapped ? .cancel : .cancelAndAsk(tapped)
        case let .asked(device):
            device.id == tapped ? .accept : .declineAndAsk(tapped)
        case let .accepted(device):
            device.id == tapped ? .cancel : .ignore
        case .closed, .opening, .comparing, .ended, .exchanged:
            .ignore
        }
    }
}
