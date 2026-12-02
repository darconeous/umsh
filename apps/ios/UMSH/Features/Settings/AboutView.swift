import SwiftUI

struct AboutView: View {
    private static let website = URL(string: "https://umsh.dev")!

    private var version: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
    }

    private var build: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
    }

    var body: some View {
        List {
            Section {
                LabeledContent {
                    Text("\(version) (\(build))", comment: "The app's version, then its build number in parentheses, such as “1.2 (34)”.")
                        .textSelection(.enabled)
                } label: {
                    Text("Version", comment: "About row: the app's version.")
                }
                Link(destination: Self.website) {
                    LabeledContent {
                        Text(verbatim: "umsh.dev")
                    } label: {
                        Text("Website", comment: "About row: opens the UMSH website.")
                    }
                }
                .accessibilityIdentifier("about.website")
            }
        }
        .navigationTitle(Text("About UMSH", comment: "Title of the page with the app's version and website."))
    }
}
