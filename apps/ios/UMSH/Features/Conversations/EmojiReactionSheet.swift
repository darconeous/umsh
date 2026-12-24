import SwiftUI
import UIKit

/// Picks any emoji as a reaction, from the system's emoji keyboard.
struct EmojiReactionSheet: View {
    let onPick: (String) -> Void
    let cancel: () -> Void

    var body: some View {
        NavigationStack {
            VStack(spacing: 12) {
                EmojiField(onPick: onPick)
                    .frame(width: 72, height: 72)
                    .background(Color(uiColor: .secondarySystemFill), in: Circle())
                if let hint {
                    Text(hint)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
            }
            .padding(.horizontal)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .navigationTitle(Text(
                "React",
                comment: "Title of the sheet that picks an emoji to react to a message with."
            ))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: cancel)
                }
            }
        }
        .presentationDetents([.height(hint == nil ? 180 : 220)])
    }

    /// How to come by an emoji where the emoji keyboard does not open itself.
    private var hint: LocalizedStringResource? {
        if ProcessInfo.processInfo.isiOSAppOnMac {
            LocalizedStringResource(
                "Press Control-Command-Space to choose an emoji.",
                comment: "Hint, on a Mac, in the sheet that picks an emoji to react to a message with."
            )
        } else if EmojiTextField.emojiMode == nil {
            LocalizedStringResource(
                "The Emoji keyboard is turned off in Settings.",
                comment: "Hint in the sheet that picks an emoji to react to a message with."
            )
        } else {
            nil
        }
    }
}

/// A field that holds nothing: the first emoji entered is the pick.
private struct EmojiField: UIViewRepresentable {
    let onPick: (String) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(onPick: onPick) }

    func makeUIView(context: Context) -> EmojiTextField {
        let field = EmojiTextField()
        field.delegate = context.coordinator
        field.font = .systemFont(ofSize: 40)
        field.textAlignment = .center
        field.autocorrectionType = .no
        field.spellCheckingType = .no
        field.inlinePredictionType = .no
        field.accessibilityLabel = String(
            localized: "Emoji",
            comment: "Accessibility label: the field that takes the emoji to react with."
        )
        field.accessibilityIdentifier = "reaction-emoji-field"
        return field
    }

    func updateUIView(_ field: EmojiTextField, context: Context) {
        context.coordinator.onPick = onPick
    }

    final class Coordinator: NSObject, UITextFieldDelegate {
        var onPick: (String) -> Void
        /// Only the first counts: the keyboard is still there as the sheet goes.
        private var picked = false

        init(onPick: @escaping (String) -> Void) { self.onPick = onPick }

        func textField(
            _ textField: UITextField,
            shouldChangeCharactersIn range: NSRange,
            replacementString string: String
        ) -> Bool {
            if !picked, let emoji = string.first(where: \.isEmoji) {
                picked = true
                onPick(String(emoji))
            }
            return false
        }
    }
}

private final class EmojiTextField: UITextField {
    // Without an identifier of its own, a field opens on the keyboard last
    // used rather than asking for its `textInputMode`.
    override var textInputContextIdentifier: String? { "" }

    override var textInputMode: UITextInputMode? {
        Self.emojiMode ?? super.textInputMode
    }

    static var emojiMode: UITextInputMode? {
        UITextInputMode.activeInputModes.first { $0.primaryLanguage == "emoji" }
    }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        if window != nil { becomeFirstResponder() }
    }
}

extension Character {
    /// Drawn as an emoji: one by default, or made one by a variation
    /// selector, as ❤️ and 1️⃣ are. A bare digit is neither.
    var isEmoji: Bool {
        guard let first = unicodeScalars.first else { return false }
        return first.properties.isEmojiPresentation
            || (first.properties.isEmoji && unicodeScalars.contains("\u{FE0F}"))
    }
}
