import Foundation
import UMSHMobileCore

/// What a scanned code, or an opened link, names: a node, a group, or
/// nothing this app takes.
///
/// Only `umsh:` links count. A bare address or key is something typed,
/// not something printed as a code, and a group name is plain text, so
/// both are `unknown` here even though the address and group fields
/// accept them. Each kind is parsed in full by the core's own local
/// parser, so a link that would fail to preview is refused while the
/// camera is still on it.
enum ScannedCode: Equatable, Sendable {
    /// A node link, trimmed, with the canonical address it names.
    case node(link: String, address: String)
    /// A group link (`gs:`, `gk:`, or the deprecated `cs:`, `ck:`), trimmed.
    case group(link: String)
    case unknown

    init(_ text: String) {
        let link = text.trimmingCharacters(in: .whitespacesAndNewlines)
        switch Self.kind(of: link) {
        case .node:
            if let preview = try? inspectNodeUri(uri: link) {
                self = .node(link: link, address: preview.canonicalAddress)
            } else {
                self = .unknown
            }
        case .group:
            self = (try? inspectGroupUri(uri: link)) == nil ? .unknown : .group(link: link)
        case .notLink:
            self = .unknown
        }
    }

    /// Which kind of `umsh:` link `text` is, by scheme and kind prefix
    /// alone: the rule an opened URL is sorted by.
    static func kind(of text: String) -> MobileLinkKind {
        classifyUmshLink(input: text)
    }

    var isGroup: Bool {
        if case .group = self { true } else { false }
    }
}
