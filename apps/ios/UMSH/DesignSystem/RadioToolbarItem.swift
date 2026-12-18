import SwiftUI

struct RadioToolbarItem: View {
    let snapshot: RadioSnapshot
    let action: () -> Void

    var body: some View {
        // Each minute, so a past battery reading's age in the label stays
        // true. A clock, not a timeline: this sits in a navigation bar.
        LiveClock(.everyMinute) { now in
            button(now: now)
        }
    }

    private func button(now: Date) -> some View {
        Button(action: action) {
            HStack(spacing: 6) {
                Image(systemName: snapshot.linkState.symbolName)
                // Independent of each other: a device charging off a rail
                // it cannot estimate a level from reports a charge state
                // and no percentage, and the power cue is the part that
                // still means something then.
                if let batteryPercentage = snapshot.batteryPercentage {
                    // A reading from an earlier connection is dimmed; its
                    // age is in the label.
                    Image(systemName: Self.batterySymbol(for: batteryPercentage))
                        .foregroundStyle(snapshot.batteryCached ? .tertiary : .primary)
                }
                if let symbol = snapshot.chargeState?.externalPowerSymbol {
                    Image(systemName: symbol)
                        .font(.caption2)
                }
            }
            .font(.subheadline)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(snapshot.accessibleSummary(now: now))
        .accessibilityHint("Shows radio details")
    }

    /// The battery symbol nearest the level, in quarters: 55% draws half full.
    static func batterySymbol(for percentage: Int) -> String {
        switch percentage {
        case 88...: "battery.100percent"
        case 63...: "battery.75percent"
        case 38...: "battery.50percent"
        case 13...: "battery.25percent"
        default: "battery.0percent"
        }
    }
}

struct RadioProblemBanner: View {
    let snapshot: RadioSnapshot
    let action: () -> Void
    let reconnectRadio: () async -> Void
    let selectRadio: (UUID) async throws -> Void
    @State private var accessories = RadioAccessories.shared

    var body: some View {
        if let problemDescription = snapshot.problemDescription {
            HStack(spacing: 12) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text(problemDescription)
                        .font(.subheadline.weight(.semibold))
                    // Each minute, so a past battery reading's age stays
                    // true. A clock, not a timeline: this sits along the
                    // navigation bar.
                    LiveClock(.everyMinute) { now in
                        Text(snapshot.accessibleSummary(now: now))
                    }
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
                Spacer()
                if RadioAccessories.usesSystemPicker, accessories.inventory.migrationID != nil {
                    RadioAccessoryPickerButton(migrationOnly: true) { _ in await reconnectRadio() }
                        .buttonStyle(.bordered)
                } else if RadioAccessories.usesSystemPicker, accessories.inventory.needsRadioSetup {
                    RadioAccessoryPickerButton(migrationOnly: false, onFinished: selectRadio)
                        .buttonStyle(.bordered)
                } else {
                    Button("Details", action: action)
                        .buttonStyle(.bordered)
                }
            }
            .padding(.horizontal)
            .padding(.vertical, 8)
            .background(.bar)
        }
    }
}
