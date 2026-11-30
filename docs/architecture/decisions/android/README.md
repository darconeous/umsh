# Android architecture decisions

These records capture the decisions behind the native Android application.
They follow the iOS records in `../ios/` where the two apps share a concern,
and say where Android differs.

| ADR | Status |
|---|---|
| [0001—Mobile binding](0001-binding.md) | Accepted; host-JVM and emulator tests run against it |
| [0002—Identity key custody](0002-custody.md) | Accepted; StrongBox and TEE unverified on hardware |
| [0003—Application persistence](0003-persistence.md) | Accepted |
| [0004—Bluetooth boundary](0004-ble-boundary.md) | Accepted; emulator-verified against a Bumble peripheral, Pixel and radios unverified |
| [0005—CompanionDeviceManager](0005-companion-device-manager.md) | Accepted, amended in Phase 4; emulator-verified on API 31 and 36, Pixel unverified |
| [0006—Background link](0006-background.md) | Accepted; emulator-verified, power management unverified; carries the Pixel checklist |
| [0007—Links and the QR scanner](0007-links-and-scanner.md) | Accepted; emulator-verified on API 31 and 36, Pixel unverified; carries its own Pixel items |
| [0008—The map](0008-map.md) | Accepted; emulator-verified on API 31 and 36 (live tiles on API 36 only), Pixel unverified; carries the map and Settings Pixel items |
| [0009—Administrative sessions](0009-administrative-sessions.md) | Accepted; emulator-verified on API 31 and 36, Pixel and radios unverified; carries the setup and management Pixel items |
| [0011—Large screens, input and accessibility](0011-large-screens-input-accessibility.md) | Accepted; emulator-verified on API 36, the tablet AVD and API 31, Pixel, tablet and foldable hardware unverified; carries the Phase 5 Pixel items |

0010 is reserved for release and distribution, which waits for the release phase.
