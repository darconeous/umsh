import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

/// The QR code itself. Generation runs off the render path and the result is
/// cached per URI so scrolling the containing list stays cheap.
struct IdentityQRCodeView: View {
    let uri: String
    @State private var image: UIImage?

    var body: some View {
        Group {
            if let image {
                Image(uiImage: image)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
            } else {
                Image(systemName: "qrcode")
                    .resizable()
                    .scaledToFit()
                    .foregroundStyle(.quaternary)
            }
        }
        .frame(width: 200, height: 200)
        .accessibilityLabel(Text("QR code", comment: "VoiceOver label on a node's identity QR code."))
        .task(id: uri) {
            let uri = uri
            image = await Task.detached(priority: .userInitiated) {
                Self.qrImage(for: uri)
            }.value
        }
    }

    private nonisolated static func qrImage(for uri: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(uri.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        guard let cgImage = CIContext().createCGImage(output, from: output.extent) else {
            return nil
        }
        return UIImage(cgImage: cgImage)
    }
}
