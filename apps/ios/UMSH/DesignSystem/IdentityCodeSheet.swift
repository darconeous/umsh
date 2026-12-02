import SwiftUI
import UIKit

/// A node's identity link, to hand to someone else: as a QR code to scan, as
/// text to copy, or through the system share sheet.
///
/// One sheet for every node: a saved peer, and this phone's own identity
/// from Your Identity and Add Peer.
struct IdentityCodeSheet: View {
    let title: LocalizedStringResource
    /// Nil when the node has no name; the address then stands alone.
    let name: String?
    let hint: MeshNodeHint
    let shape: PeerAvatarShape
    let address: String
    /// What the code carries until `resolveLink` answers, if it is given.
    let initialLink: String
    /// A fresher link, such as this phone's signed one, fetched on appear.
    var resolveLink: (() async -> String)? = nil

    @State private var resolvedLink: String?
    @Environment(\.dismiss) private var dismiss
    @ScaledMetric(relativeTo: .title) private var avatarDiameter: CGFloat = 64

    private var link: String { resolvedLink ?? initialLink }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    PeerAvatar(hint: hint, shape: shape, diameter: avatarDiameter)
                        .accessibilityHidden(true)
                    if let name, !name.isEmpty {
                        Text(verbatim: name)
                            .font(.title2.bold())
                            .multilineTextAlignment(.center)
                    }
                    IdentityQRCodeView(uri: link)
                        .padding(20)
                        .background(.white, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 20, style: .continuous)
                                .strokeBorder(Color(uiColor: .separator))
                        )
                    Text(verbatim: CanonicalAddressView.grouped(address))
                        .font(.subheadline.monospaced())
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityLabel(Text("Address", comment: "Row label: a node's public address."))
                        .accessibilityValue(Text(verbatim: address))
                    buttons
                        .padding(.top, 8)
                }
                .frame(maxWidth: .infinity)
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .background(Color(uiColor: .systemGroupedBackground))
            .navigationTitle(Text(title))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        dismiss()
                    } label: {
                        Text("Done", comment: "Closes a sheet.")
                    }
                }
            }
        }
        .transientNoticePresenter()
        .task {
            if let resolveLink {
                resolvedLink = await resolveLink()
            }
        }
    }

    private var buttons: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) { CopyLinkButton(link: link); shareButton }
            VStack(spacing: 12) { CopyLinkButton(link: link); shareButton }
        }
    }

    private var shareButton: some View {
        ShareLink(item: link) {
            Text("Share", comment: "Button: open the system share sheet for a node's identity link.")
                .font(.body.weight(.semibold))
                .frame(maxWidth: .infinity, minHeight: 34)
        }
        .buttonStyle(.borderedProminent)
        .buttonBorderShape(.capsule)
        .controlSize(.large)
        .accessibilityIdentifier("identityCode.share")
    }
}

/// Its own view so it reads the notice presenter the sheet installs, not
/// the one under the sheet.
private struct CopyLinkButton: View {
    let link: String
    @Environment(\.showTransientNotice) private var showTransientNotice

    var body: some View {
        Button {
            UIPasteboard.general.string = link
            showTransientNotice(LocalizedStringResource("Link copied", comment: "Brief notice after a node's link was copied."))
        } label: {
            Text("Copy Link", comment: "Button: copy a node's identity link.")
                .font(.body.weight(.semibold))
                .frame(maxWidth: .infinity, minHeight: 34)
        }
        .buttonStyle(.bordered)
        .buttonBorderShape(.capsule)
        .controlSize(.large)
        .accessibilityIdentifier("identityCode.copy")
    }
}

extension IdentityCodeSheet {
    /// A saved peer's code.
    init(peer: PeerSummary) {
        self.init(
            title: LocalizedStringResource("Share", comment: "Title of the sheet that shares a node's identity link."),
            name: peer.displayName,
            hint: peer.identity.hint,
            shape: peer.avatarShape,
            address: peer.identity.canonicalAddress,
            initialLink: peer.identity.nodeURI
        )
    }

    /// This phone's own code. `link` is the signed link when the caller has
    /// it; `resolveLink` refreshes it.
    init(
        localIdentity: LocalIdentitySnapshot,
        name: String,
        title: LocalizedStringResource = LocalizedStringResource("My Code", comment: "Title of the sheet that shows this phone's own QR code and link."),
        link: String? = nil,
        resolveLink: (() async -> String)? = nil
    ) {
        self.init(
            title: title,
            name: name,
            hint: localIdentity.publicIdentity.hint,
            shape: .circle,
            address: localIdentity.publicIdentity.canonicalAddress,
            initialLink: link ?? localIdentity.publicIdentity.nodeURI,
            resolveLink: resolveLink
        )
    }
}
