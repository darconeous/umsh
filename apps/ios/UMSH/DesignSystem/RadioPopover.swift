import SwiftUI

/// What the radio toolbar item needs from the window it is in: the radio's
/// state, and the ways to act on it.
struct RadioToolbarContext {
    var snapshot: RadioSnapshot
    var reconnectRadio: () async -> Void
    var selectRadio: (UUID) async throws -> Void
    var disconnectRadio: () async -> Void
    /// The whole Companion Radio page: a sheet on iPhone, the Settings page
    /// beside its list on iPad.
    var openDetails: @MainActor () -> Void
}

extension EnvironmentValues {
    /// The radio the toolbar item reports, set once at a window's root so
    /// any column can carry the item.
    @Entry var radioToolbarContext: RadioToolbarContext? = nil
}

extension View {
    /// The companion radio's toolbar item, and the banner under the bar while
    /// the radio has a problem.
    ///
    /// On iPhone the item sits in the middle of the bar and opens Companion
    /// Radio. Where the width is regular the middle of the bar belongs to
    /// the tab bar, so the item moves to the trailing end and opens a
    /// popover summary instead. Apply it to one column only: the column
    /// that carries it is the one that shows the banner.
    func radioToolbar() -> some View {
        modifier(RadioToolbarModifier())
    }
}

private struct RadioToolbarModifier: ViewModifier {
    @Environment(\.radioToolbarContext) private var context
    @Environment(\.horizontalSizeClass) private var sizeClass
    @State private var showsPopover = false

    func body(content: Content) -> some View {
        if let context {
            content
                .toolbar {
                    if sizeClass == .regular {
                        ToolbarItem(placement: .topBarTrailing) {
                            RadioToolbarItem(snapshot: context.snapshot) {
                                showsPopover = true
                            }
                            .popover(isPresented: $showsPopover) {
                                RadioPopover(context: context) {
                                    showsPopover = false
                                    context.openDetails()
                                }
                            }
                        }
                    } else {
                        ToolbarItem(placement: .principal) {
                            RadioToolbarItem(snapshot: context.snapshot, action: context.openDetails)
                        }
                    }
                }
                .safeAreaInset(edge: .top, spacing: 0) {
                    // Animated inside the inset, over the banner alone: an
                    // `.animation` on the outside would reach the whole tree
                    // and animate whatever else changed in the same update.
                    //
                    // Keyed on whether there is a problem at all, not on the
                    // snapshot: snapshots republish many times a second while
                    // the link is busy, and the banner's text changing under a
                    // steady problem is not an arrival.
                    Group {
                        if context.snapshot.problemDescription != nil {
                            RadioProblemBanner(
                                snapshot: context.snapshot,
                                action: context.openDetails,
                                reconnectRadio: context.reconnectRadio,
                                selectRadio: context.selectRadio
                            )
                            .transition(.move(edge: .top).combined(with: .opacity))
                        }
                    }
                    .animation(UMSHAnimation.accessory, value: context.snapshot.problemDescription != nil)
                }
        } else {
            content
        }
    }
}

/// The radio at a glance, from the toolbar item on iPad: which radio, its
/// state and battery, its mesh profile on one line, and how much of its
/// transmit allowance it has used.
struct RadioPopover: View {
    let context: RadioToolbarContext
    let openDetails: () -> Void

    private var snapshot: RadioSnapshot { context.snapshot }

    private var isAttached: Bool {
        snapshot.linkState == .attached || snapshot.linkState == .ready
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            header
            if isAttached, let provisioning = snapshot.provisioning {
                Divider()
                mesh(provisioning)
            }
            Divider()
            buttons
        }
        .padding(20)
        .frame(width: 340)
        .accessibilityIdentifier("radio.popover")
    }

    private var header: some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 6) {
                Group {
                    if let name = snapshot.name {
                        Text(verbatim: name)
                    } else {
                        Text("Companion Radio", comment: "Radio popover heading before the radio reports its name.")
                    }
                }
                .font(.title3.weight(.bold))
                HStack(spacing: 6) {
                    Circle()
                        .fill(snapshot.linkState.statusTone.color)
                        .frame(width: 9, height: 9)
                        .accessibilityHidden(true)
                    Text(snapshot.linkState.statusLabel)
                }
                .font(.subheadline)
                .foregroundStyle(.secondary)
            }
            Spacer(minLength: 12)
            if let percentage = snapshot.batteryPercentage {
                Label {
                    Text((Double(percentage) / 100).formatted(.percent))
                } icon: {
                    Image(systemName: RadioToolbarItem.batterySymbol(for: percentage))
                }
                .font(.subheadline)
                .foregroundStyle(snapshot.batteryCached ? .tertiary : .secondary)
            }
        }
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private func mesh(_ provisioning: RadioProvisioningSummary) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(RadioPresetNames.title(for: provisioning))
            Text(verbatim: RadioPresetNames.phySummary(provisioning))
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
        if let limit = provisioning.dutyCycleLimit, limit != UInt16.max {
            let used = provisioning.dutyCycleNow ?? 0
            VStack(alignment: .leading, spacing: 6) {
                LabeledContent {
                    Text(
                        "\(formattedDutyCycle(used)) of \(formattedDutyCycle(limit))",
                        comment: "Radio popover: how much of its hourly transmit allowance the radio used, such as “2.1% of 10%”."
                    )
                } label: {
                    Text("Transmit limit", comment: "Row label: the most of each hour the radio may spend transmitting.")
                }
                ProgressView(value: min(Double(used), Double(limit)), total: Double(limit))
                    .accessibilityHidden(true)
            }
        }
    }

    private var buttons: some View {
        HStack(spacing: 12) {
            if isAttached {
                Button {
                    Task { await context.disconnectRadio() }
                } label: {
                    Text("Disconnect", comment: "Button: take down the link to the companion radio, keeping it saved.")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .accessibilityIdentifier("radio.popover.disconnect")
            }
            Button(action: openDetails) {
                Text("Details", comment: "Radio popover button: open the Companion Radio page.")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .accessibilityIdentifier("radio.popover.details")
        }
        .buttonBorderShape(.capsule)
        .controlSize(.large)
    }
}
