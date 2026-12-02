import Foundation
import UMSHMobileCore

/// The vetted profile a radio's settings match, named in the app's own
/// words. The core lists the profiles by stable id; it never supplies the
/// text shown for them.
enum RadioPresetNames {
    /// The shared table the firmware ships its own defaults from.
    static let vetted: [RadioPresetRecord] = ulcpRadioPresets()

    /// The id of the first profile whose frequency, bandwidth, spreading
    /// factor, and coding rate all equal the radio's, or `nil` when none
    /// does. Power, duty limit, and the rest are left out: a mesh is the
    /// modulation, and a radio turned down is still on it. A radio that did
    /// not report one of the four matches nothing.
    static func matchingPresetID(
        frequencyKHz: UInt32,
        bandwidthHz: UInt32?,
        spreadingFactor: UInt8?,
        codingRateDenominator: UInt8?,
        in presets: [RadioPresetRecord]
    ) -> String? {
        guard let bandwidthHz, let spreadingFactor, let codingRateDenominator else { return nil }
        return presets.first {
            $0.frequencyKhz == frequencyKHz
                && $0.bandwidthHz == bandwidthHz
                && $0.spreadingFactor == spreadingFactor
                && $0.codingRateDenom == codingRateDenominator
        }?.id
    }

    static func matchingPresetID(
        _ provisioning: RadioProvisioningSummary,
        in presets: [RadioPresetRecord] = vetted
    ) -> String? {
        matchingPresetID(
            frequencyKHz: provisioning.frequencyKHz,
            bandwidthHz: provisioning.bandwidthHz,
            spreadingFactor: provisioning.spreadingFactor,
            codingRateDenominator: provisioning.codingRateDenominator,
            in: presets
        )
    }

    /// What the radio's settings are called: the matching profile's name,
    /// or "Custom" when they match none, or one this app has no words for.
    static func title(for provisioning: RadioProvisioningSummary, in presets: [RadioPresetRecord] = vetted) -> String {
        matchingPresetID(provisioning, in: presets).flatMap(name(id:))
            ?? String(localized: "Custom", comment: "Radio settings that match no vetted profile.")
    }

    /// The profile's name by its stable id, or `nil` for an id this app
    /// has no words for.
    static func name(id: String) -> String? {
        switch id {
        case "umsh-us-ca":
            String(localized: "UMSH USA/Canada", comment: "Radio profile name. “UMSH” stays; translate the country names.")
        case "meshcore-us-ca":
            String(localized: "MeshCore USA/Canada", comment: "Radio profile name. “MeshCore” stays; translate the country names.")
        case "meshcore-au":
            String(localized: "MeshCore Australia", comment: "Radio profile name. “MeshCore” stays; translate the country name.")
        case "meshcore-au-narrow":
            String(localized: "MeshCore Australia (narrow)", comment: "Radio profile name. “MeshCore” stays; translate the country name and “narrow” (its narrow bandwidth).")
        case "meshcore-au-mid":
            String(localized: "MeshCore Australia (mid)", comment: "Radio profile name. “MeshCore” stays; translate the country name and “mid” (its middle bandwidth).")
        case "meshcore-au-sa-wa":
            String(localized: "MeshCore Australia: SA, WA", comment: "Radio profile name. “MeshCore” stays; translate the country name. “SA” and “WA” abbreviate South Australia and Western Australia and stay as they are.")
        case "meshcore-au-qld":
            String(localized: "MeshCore Australia: QLD", comment: "Radio profile name. “MeshCore” stays; translate the country name. “QLD” abbreviates Queensland and stays as it is.")
        case "meshcore-br":
            String(localized: "MeshCore Brazil", comment: "Radio profile name. “MeshCore” stays; translate the country name.")
        case "meshcore-cr":
            String(localized: "MeshCore Costa Rica", comment: "Radio profile name. “MeshCore” stays; translate the country name.")
        case "meshcore-eu-narrow":
            String(localized: "MeshCore EU/UK (narrow)", comment: "Radio profile name. “MeshCore” stays. “EU/UK” is the European Union and the United Kingdom, in the language's own abbreviations; translate “narrow” (its narrow bandwidth).")
        case "meshcore-cz-narrow":
            String(localized: "MeshCore Czech Republic (narrow)", comment: "Radio profile name. “MeshCore” stays; translate the country name and “narrow” (its narrow bandwidth).")
        case "meshcore-eu-433-long-range":
            String(localized: "MeshCore EU 433 MHz (long range)", comment: "Radio profile name. “MeshCore” stays. “EU” is the European Union, in the language's own abbreviation; “433 MHz” is the band; translate “long range”.")
        case "meshcore-eu-433-narrow":
            String(localized: "MeshCore EU 433 MHz (narrow)", comment: "Radio profile name. “MeshCore” stays. “EU” is the European Union, in the language's own abbreviation; “433 MHz” is the band; translate “narrow” (its narrow bandwidth).")
        case "meshcore-hu":
            String(localized: "MeshCore Hungary", comment: "Radio profile name. “MeshCore” stays; translate the country name.")
        case "meshcore-nl":
            String(localized: "MeshCore Netherlands", comment: "Radio profile name. “MeshCore” stays; translate the country name.")
        case "meshcore-nz-narrow":
            String(localized: "MeshCore New Zealand (narrow)", comment: "Radio profile name. “MeshCore” stays; translate the country name and “narrow” (its narrow bandwidth).")
        case "meshcore-nz-gisborne":
            String(localized: "MeshCore New Zealand (Gisborne)", comment: "Radio profile name. “MeshCore” stays; translate the country name. Gisborne is a New Zealand city, as the language writes it.")
        case "meshcore-pt-433":
            String(localized: "MeshCore Portugal 433", comment: "Radio profile name. “MeshCore” stays; translate the country name. “433” is the band in megahertz.")
        case "meshcore-pt-868":
            String(localized: "MeshCore Portugal 868", comment: "Radio profile name. “MeshCore” stays; translate the country name. “868” is the band in megahertz.")
        case "meshcore-sk":
            String(localized: "MeshCore Slovakia", comment: "Radio profile name. “MeshCore” stays; translate the country name.")
        case "meshcore-ch":
            String(localized: "MeshCore Switzerland", comment: "Radio profile name. “MeshCore” stays; translate the country name.")
        case "meshcore-vn-narrow":
            String(localized: "MeshCore Vietnam (narrow)", comment: "Radio profile name. “MeshCore” stays; translate the country name and “narrow” (its narrow bandwidth).")
        default:
            nil
        }
    }

    /// The radio's modulation on one line: "910.525 MHz · 62.5 kHz · SF7 ·
    /// 4/5 · 22 dBm", or frequency and power alone when it did not report
    /// the rest.
    static func phySummary(_ provisioning: RadioProvisioningSummary) -> String {
        let frequency = Measurement(value: Double(provisioning.frequencyKHz) / 1_000, unit: UnitFrequency.megahertz)
            .formatted(.measurement(width: .abbreviated, usage: .asProvided, numberFormatStyle: .number.precision(.fractionLength(0...3))))
        let power = SignalPresentation.powerText(Int(provisioning.transmitPowerDBm))
        guard let bandwidthHz = provisioning.bandwidthHz,
              let spreadingFactor = provisioning.spreadingFactor,
              let codingRate = provisioning.codingRateDenominator
        else {
            return String(
                localized: "\(frequency) · \(power)",
                comment: "A radio's frequency and transmit power, such as “910.525 MHz · 22 dBm”."
            )
        }
        let bandwidth = Measurement(value: Double(bandwidthHz) / 1_000, unit: UnitFrequency.kilohertz)
            .formatted(.measurement(width: .abbreviated, usage: .asProvided, numberFormatStyle: .number.precision(.fractionLength(0...2))))
        let sf = Int(spreadingFactor)
        let cr = Int(codingRate)
        return String(
            localized: "\(frequency) · \(bandwidth) · SF\(sf) · 4/\(cr) · \(power)",
            comment: "A radio's modulation: frequency, bandwidth, spreading factor (SF), coding rate (4/n), and transmit power, such as “910.525 MHz · 62.5 kHz · SF7 · 4/5 · 22 dBm”. SF and the 4/ stay as they are."
        )
    }
}
