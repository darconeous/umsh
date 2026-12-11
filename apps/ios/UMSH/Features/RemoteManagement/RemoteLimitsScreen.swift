import SwiftUI
import UMSHMobileCore

/// How far the device's own interface is limited, and the PIN that lifts
/// the limits there.
///
/// The level is a setting like any other. The PIN is write-only: it is
/// typed in a sheet, sent once, and never read back, kept or shown.
struct RemoteLimitsScreen: View {
    let model: ManageDeviceModel
    @State private var draft: MobileDeviceLimitsDraft?
    @State private var isSettingPin = false
    @State private var isConfirmingRemove = false

    private var reading: RemoteCategoryReading? { model.readings[.limits] }

    var body: some View {
        let review = model.review(draft)
        let problems = RemoteRowProblems(refusals: model.writeRefusals[.limits] ?? [:], review: review)
        Form {
            Section {
                if let draft = Binding($draft) {
                    RemoteChoiceField(
                        "Limits",
                        field: draft.level,
                        problem: problems[draft.wrappedValue.level.propertyId]
                    ) {
                        // A level from a newer device is listed as its own.
                        ChoiceListRows(
                            list: draftChoices(.deviceLimits(draft: draft.wrappedValue))[draft.wrappedValue.level.propertyId],
                            label: limitsLevelName
                        )
                    }
                    .accessibilityIdentifier("manage.limits.level")
                } else {
                    RemoteNotRead(title: "Limits")
                }
            } footer: {
                RemoteReadingFooter(reading: reading, isBusy: model.isBusy)
            }

            Section {
                Button("Set PIN…") { isSettingPin = true }
                    .accessibilityIdentifier("manage.limits.setPin")
                Button("Remove PIN…", role: .destructive) { isConfirmingRemove = true }
                    .accessibilityIdentifier("manage.limits.removePin")
            } header: {
                Text("PIN")
            } footer: {
                Text("Entered on the device to lift its limits.")
            }
            .disabled(model.isBusy)
        }
        .sheet(isPresented: $isSettingPin) {
            LimitsPinSheet(model: model)
        }
        .confirmationDialog(
            "Remove the PIN?",
            isPresented: $isConfirmingRemove,
            titleVisibility: .visible
        ) {
            Button("Remove PIN", role: .destructive) {
                Task { _ = await model.setLimitsPin("") }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Without a PIN, only an administrator can lift the limits.")
        }
        .remoteCategoryChrome(
            model: model,
            category: .limits,
            title: "Limits",
            apply: { await model.applyAndRebuild($draft) },
            review: review
        )
        .draft($draft, from: model, revision: reading?.revision)
    }
}

/// The name of a Limits level; a level this app does not know is its number.
private func limitsLevelName(_ level: Int64) -> String {
    switch level {
    case 0: String(localized: "Off", comment: "Managing a device: Limits level, nothing on the device is limited.")
    case 1: String(localized: "Settings", comment: "Managing a device: Limits level, its settings need the PIN.")
    case 2: String(localized: "Supervised", comment: "Managing a device: Limits level, settings and contacts need the PIN.")
    default: level.formatted()
    }
}

/// Set the device's Limits PIN.
///
/// The PIN is typed here and sent once: nothing keeps it, nothing logs it,
/// and the device never sends it back.
private struct LimitsPinSheet: View {
    let model: ManageDeviceModel

    @Environment(\.dismiss) private var dismiss
    @State private var pin = ""
    @State private var isWorking = false

    private var acceptable: Bool { !pin.isEmpty && limitsPinAcceptable(pin: pin) }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecureField("PIN", text: $pin)
                        .keyboardType(.numberPad)
                        .onChange(of: pin) { _, typed in
                            let digits = String(typed.filter(\.isASCII).filter(\.isNumber).prefix(8))
                            if digits != typed { pin = digits }
                        }
                        .accessibilityIdentifier("manage.limits.pin")
                } footer: {
                    Text("4 to 8 digits.")
                }
            }
            .disabled(isWorking)
            .managementStatus(model)
            .navigationTitle("Limits PIN")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if isWorking {
                        ProgressView()
                    } else {
                        Button {
                            Task { await send() }
                        } label: {
                            Text("Set", comment: "Limits PIN sheet: sends the typed PIN to the device; a verb.")
                        }
                            .disabled(!acceptable)
                            .accessibilityIdentifier("manage.limits.sendPin")
                    }
                }
            }
        }
    }

    private func send() async {
        isWorking = true
        defer { isWorking = false }
        // The status bar says what failed; the sheet keeps what was typed.
        if await model.setLimitsPin(pin) == .done {
            dismiss()
        }
    }
}
