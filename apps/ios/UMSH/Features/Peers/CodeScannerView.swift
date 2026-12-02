import AVFoundation
import SwiftUI
import UIKit
import VisionKit

/// A full-screen QR scanner for `umsh:` codes.
///
/// It hands back the first code `accepts` takes and stops there; the
/// presenter closes it. A code it refuses says so in the pill while
/// scanning goes on. Where the camera cannot scan (the simulator, an old
/// phone, camera access turned off) it says so instead.
struct CodeScannerView: View {
    var title = LocalizedStringResource("Scan Code", comment: "Title of the full-screen QR code scanner.")
    var hint = LocalizedStringResource("Point at a UMSH code", comment: "Scanner pill: what to aim the camera at.")
    var refusal = LocalizedStringResource("Not a UMSH code", comment: "Scanner pill: the code in view is not one this app takes.")
    /// Whether a code is one to hand back.
    var accepts: (ScannedCode) -> Bool = { $0 != .unknown }
    let found: (ScannedCode) -> Void

    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    @State private var camera: CameraState = .checking
    /// A code is in view that `accepts` refused.
    @State private var refused = false
    /// A code was handed back; later frames are ignored.
    @State private var latched = false
    @State private var torchOn = false

    private enum CameraState {
        case checking, ready, off, unsupported, unavailable
    }

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            switch camera {
            case .checking:
                ProgressView()
            case .ready:
                DataScannerRepresentable(onItems: handle)
                    .ignoresSafeArea()
                    .accessibilityLabel(Text("Camera viewfinder", comment: "Accessibility label of the scanner's camera view."))
                viewfinder
            case .off:
                ContentUnavailableView {
                    Label {
                        Text("Camera access is off for UMSH", comment: "Scanner: the user turned camera access off.")
                    } icon: {
                        Image(systemName: "camera")
                    }
                } actions: {
                    Button {
                        if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) }
                    } label: {
                        Text("Allow Camera", comment: "Button: open Settings to turn camera access on.")
                    }
                    .buttonStyle(.borderedProminent)
                    .buttonBorderShape(.capsule)
                }
            case .unsupported:
                ContentUnavailableView {
                    Label {
                        Text("This device can't scan codes", comment: "Scanner: the device has no camera that can scan.")
                    } icon: {
                        Image(systemName: "qrcode.viewfinder")
                    }
                }
            case .unavailable:
                ContentUnavailableView {
                    Label {
                        Text("Camera unavailable", comment: "Scanner: the camera cannot be used right now.")
                    } icon: {
                        Image(systemName: "camera")
                    }
                }
            }
        }
        .overlay(alignment: .top) { topBar }
        .environment(\.colorScheme, .dark)
        .task { await checkCamera() }
        .onChange(of: refused) {
            if refused {
                AccessibilityNotification.Announcement(String(localized: refusal)).post()
            }
        }
    }

    private var topBar: some View {
        ZStack {
            Text(title)
                .font(.headline)
                .foregroundStyle(.white)
                .accessibilityAddTraits(.isHeader)
            HStack {
                Button {
                    dismiss()
                } label: {
                    Image(systemName: "xmark")
                        .font(.body.weight(.semibold))
                        .foregroundStyle(.white)
                        .frame(width: 36, height: 36)
                        .background(.white.opacity(0.2), in: Circle())
                }
                .accessibilityLabel(Text("Close", comment: "Button: close the scanner."))
                .accessibilityIdentifier("scanner.close")
                Spacer()
            }
        }
        .padding(.horizontal, 16)
        .padding(.top, 8)
    }

    /// The aiming frame, the pill under it, and the flashlight.
    private var viewfinder: some View {
        GeometryReader { geometry in
            let side = min(geometry.size.width, geometry.size.height) * 0.7
            VStack(spacing: 20) {
                Spacer()
                ScanFrameCorners()
                    .stroke(Color.yellow, style: StrokeStyle(lineWidth: 5, lineCap: .round, lineJoin: .round))
                    .frame(width: side, height: side)
                    .accessibilityHidden(true)
                Text(refused ? refusal : hint)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.white)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .background(.black.opacity(0.55), in: Capsule())
                    .padding(.horizontal, 16)
                Spacer()
                if Self.hasTorch {
                    Button {
                        torchOn.toggle()
                        Self.setTorch(torchOn)
                    } label: {
                        Image(systemName: torchOn ? "flashlight.on.fill" : "flashlight.off.fill")
                            .font(.title3)
                            .foregroundStyle(.white)
                            .frame(width: 56, height: 56)
                            .background(.white.opacity(torchOn ? 0.4 : 0.2), in: Circle())
                    }
                    .accessibilityLabel(Text("Flashlight", comment: "Scanner button: turn the camera's light on or off."))
                    .accessibilityValue(torchOn
                        ? Text("On", comment: "State of a switch-like control.")
                        : Text("Off", comment: "State of a switch-like control."))
                    .padding(.bottom, 24)
                }
            }
            .frame(maxWidth: .infinity)
        }
    }

    private func handle(_ payloads: [String]) {
        guard !latched else { return }
        let codes = payloads.map(ScannedCode.init)
        if let code = codes.first(where: accepts) {
            latched = true
            refused = false
            UINotificationFeedbackGenerator().notificationOccurred(.success)
            if torchOn { Self.setTorch(false) }
            found(code)
        } else {
            refused = !payloads.isEmpty
        }
    }

    private func checkCamera() async {
        guard DataScannerViewController.isSupported else {
            camera = .unsupported
            return
        }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .notDetermined:
            let granted = await AVCaptureDevice.requestAccess(for: .video)
            camera = granted ? availableState : .off
        case .authorized:
            camera = availableState
        default:
            camera = .off
        }
    }

    private var availableState: CameraState {
        DataScannerViewController.isAvailable ? .ready : .unavailable
    }

    private static var hasTorch: Bool {
        AVCaptureDevice.default(for: .video)?.hasTorch == true
    }

    private static func setTorch(_ on: Bool) {
        guard let device = AVCaptureDevice.default(for: .video), device.hasTorch else { return }
        do {
            try device.lockForConfiguration()
            device.torchMode = on ? .on : .off
            device.unlockForConfiguration()
        } catch {
            // The light is a convenience; scanning goes on without it.
        }
    }
}

/// The four corner brackets of the aiming frame.
private struct ScanFrameCorners: Shape {
    func path(in rect: CGRect) -> Path {
        let arm = min(rect.width, rect.height) * 0.14
        var path = Path()
        path.move(to: CGPoint(x: rect.minX, y: rect.minY + arm))
        path.addLine(to: CGPoint(x: rect.minX, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.minX + arm, y: rect.minY))
        path.move(to: CGPoint(x: rect.maxX - arm, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.minY + arm))
        path.move(to: CGPoint(x: rect.minX, y: rect.maxY - arm))
        path.addLine(to: CGPoint(x: rect.minX, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.minX + arm, y: rect.maxY))
        path.move(to: CGPoint(x: rect.maxX - arm, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY - arm))
        return path
    }
}

/// VisionKit's live scanner, reading QR codes only, reporting the text of
/// every code in view whenever that set changes.
private struct DataScannerRepresentable: UIViewControllerRepresentable {
    let onItems: ([String]) -> Void

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .balanced,
            recognizesMultipleItems: false,
            isHighFrameRateTrackingEnabled: false,
            isPinchToZoomEnabled: true,
            isGuidanceEnabled: false,
            isHighlightingEnabled: false
        )
        scanner.delegate = context.coordinator
        return scanner
    }

    func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {
        context.coordinator.onItems = onItems
        if !scanner.isScanning {
            try? scanner.startScanning()
        }
    }

    static func dismantleUIViewController(_ scanner: DataScannerViewController, coordinator: Coordinator) {
        scanner.stopScanning()
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(onItems: onItems)
    }

    @MainActor
    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        var onItems: ([String]) -> Void

        init(onItems: @escaping ([String]) -> Void) {
            self.onItems = onItems
        }

        func dataScanner(_ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            report(allItems)
        }

        func dataScanner(_ dataScanner: DataScannerViewController, didUpdate updatedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            report(allItems)
        }

        func dataScanner(_ dataScanner: DataScannerViewController, didRemove removedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            report(allItems)
        }

        private func report(_ items: [RecognizedItem]) {
            onItems(items.compactMap { item in
                if case let .barcode(barcode) = item { barcode.payloadStringValue } else { nil }
            })
        }
    }
}
