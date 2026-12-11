@preconcurrency import CoreBluetooth
import Foundation
import OSLog
import UMSHMobileCore

/// Discovers and attaches the GATT transport for a companion radio.
///
/// The adapter owns ATT/GATT lifecycle, discovery, the bound-radio
/// preferences, and write backpressure, and reports where the link stands
/// to the radio driver above it (`RadioDriverAdapter`), which owns the
/// ULCP session and the published state. ULCP wire encoding, validation,
/// segmentation, and reassembly remain in Rust.
final class CoreBluetoothRadioConnection: RadioDriverAdapter, RadioConnection, UlcpFrameLink,
    @unchecked Sendable {

    private struct PendingGattWrite {
        var value: Data
        var rawTransactionID: UInt8?
    }

    private struct DiscoveredEntry {
        var peripheral: CBPeripheral
        var name: String?
        var rssiDBm: Int
        var lastSeen: DispatchTime
        /// When this radio was first heard, as a sequence number. Assigned
        /// once and never revised—see `currentDiscoveryList()`.
        let discoveryOrder: UInt64
    }

    /// Source of `DiscoveredEntry.discoveryOrder`, reset with the list.
    private var nextDiscoveryOrder: UInt64 = 0

    private enum PreferenceKey {
        /// The radio the app is bound to. Set when a session first attaches,
        /// changed by "find another radio", cleared by "forget". Kept across a
        /// user Disconnect so Reconnect knows what to target.
        static let connectedUUID = "radio.connectedUUID"
        /// Durable user intent to reconnect. The attachment lifecycle tracks
        /// whether a request is actually in flight, deferred by authorization,
        /// or stopped after exhausting fault recovery. Reconciled whenever
        /// Bluetooth becomes usable; never inferred from a stale UI snapshot.
        static let shouldAutoConnect = "radio.shouldAutoConnect"
        /// The radio a ULCP session last attached to. Its notifications sit
        /// behind encryption, so an attach proves the bond: a setup step
        /// that stalls on this radio is a degraded link, never a pairing
        /// prompt left unanswered.
        static let attachedUUID = "radio.attachedUUID"
        /// Legacy key (pre state-machine). Migrated into `connectedUUID` +
        /// `shouldAutoConnect` once, at init.
        static let lastAttachedPeripheral = "radio.lastAttachedPeripheral"
        /// The name the bound radio last reported over ULCP.
        ///
        /// `CBPeripheral.name` is iOS's cached GAP name, and iOS does not
        /// refresh it when a device is renamed—it keeps serving the name
        /// the radio had when it was first discovered, sometimes until the
        /// pairing is removed. Without this, every screen outside an
        /// attached session shows the old name.
        static let deviceName = "radio.deviceName"
    }

    /// The ULCP service is not this type's private business—administrative
    /// sessions discover the same one. `RadioGatt` owns the identifiers; this
    /// alias keeps the call sites here reading as they always have.
    private typealias UUIDs = RadioGatt

    private var central: CBCentralManager?
    private var accessoryInventory = RadioAccessoryInventory()
    private var accessoryTask: Task<Void, Never>?
    private var bluetoothWaiters: [UUID: CheckedContinuation<Void, any Error>] = [:]
    private let bluetoothQueue = DispatchQueue(
        label: "com.voria.umsh.radio.core-bluetooth",
        qos: .userInitiated
    )
    private let defaults: UserDefaults
    private var peripheral: CBPeripheral?
    private var peripheralDelegate: AttachmentDelegate?
    private var frameIn: CBCharacteristic?
    private var frameOut: CBCharacteristic?
    private var ulcpService: CBService?
    private var lifecycle = RadioLinkLifecycle()
    private var writeAttempt = UUID()
    private var retryAfterDisconnect = false
    private var retryAttempt = UUID()
    private var connectionRetryDelay: TimeInterval = 1
    /// Deferred publish of a Bluetooth-unavailable banner. Non-poweredOn
    /// states are frequently transient at launch / after sleep (especially on
    /// macOS: unknown → resetting → poweredOff → poweredOn), so the banner is
    /// held for a short grace window and cancelled if the stack settles to
    /// poweredOn—otherwise a radio that is actually on flashes a false
    /// "Bluetooth off" to the user.
    private var bluetoothUnavailableGrace: DispatchWorkItem?
    private static let bluetoothUnavailableGraceSeconds: TimeInterval = 1.5
    private var scanRequested = false
    private var scanExcludesRememberedRadio = false
    private var scanAttempt = UUID()
    /// Explicit user-driven discovery: accumulate every advertising radio and
    /// stream the list instead of connecting to the first match.
    private var discoveryMode = false
    private var discoveryRequested = false
    private var discovered: [UUID: DiscoveredEntry] = [:]
    private var discoveryContinuations: [UUID: AsyncStream<[DiscoveredRadio]>.Continuation] = [:]
    private var discoveryPruneGeneration = UUID()
    private var autoConnectRequested = false
    private var autoConnectAttempt = UUID()
    private var automaticConnectionInProgress = false
    private var intentionalDisconnect = false
    private let reassembler = MobileGattReassembler()
    private var pendingWrites: [PendingGattWrite] = []
    private var writeInProgress = false
    private var currentWriteRawTransactionID: UInt8?
    /// The driver invalidated the link with no reconnect to spend, or one
    /// this transport cannot take. Nothing brings the link back until the
    /// user does, so the failure the driver shows stands.
    private var givingUpAfterFault = false
    /// This transport reported a fault and the driver's invalidation has
    /// not arrived yet. The link is finished: nothing on it may progress
    /// toward ready, and further faults on it are the same incident.
    private var faultReported = false

    /// Stable restoration identifier: iOS relaunches the app in the
    /// background for ULCP events only when a central with this
    /// identifier is recreated promptly at launch.
    private static let restoreIdentifier = "com.voria.umsh.radio.central"
    private static var centralOptions: [String: Any] {
        [CBCentralManagerOptionRestoreIdentifierKey: restoreIdentifier]
    }
    private var restorationPendingResume = false
    /// Peripherals handed back by `willRestoreState`. Retained so a Disconnect
    /// (or the powered-on reconciliation) can revoke a standing connect that
    /// survived a force-quit even before we adopt it as the active peripheral.
    private var restoredPeripherals: [CBPeripheral] = []

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        // The session runs on CoreBluetooth's own queue, so delegate
        // callbacks reach it without a hop and in their original order.
        super.init(sessionQueue: bluetoothQueue)
        adopt(link: self)
        // One-time migration from the pre state-machine single-key scheme. A
        // radio remembered under the old key was, by definition, one the app
        // kept auto-reconnecting to, so carry that forward as autoConnect=true.
        if defaults.string(forKey: PreferenceKey.connectedUUID) == nil,
           let legacy = defaults.string(forKey: PreferenceKey.lastAttachedPeripheral) {
            defaults.set(legacy, forKey: PreferenceKey.connectedUUID)
            defaults.set(true, forKey: PreferenceKey.shouldAutoConnect)
            defaults.removeObject(forKey: PreferenceKey.lastAttachedPeripheral)
        }
        bluetoothQueue.async { [self] in
            reportTransport(.idle, name: nil)
        }
        Self.logger.notice(
            """
            launch autoConnect=\(self.shouldAutoConnect) \
            bound=\(self.rememberedPeripheralIdentifier?.uuidString ?? "nil", privacy: .public)
            """
        )
        // Recreate the central immediately when a companion radio is saved:
        // a background relaunch delivers `willRestoreState` (and the event
        // that caused it) only after this object exists. Gated on a saved
        // radio so a first launch does not prompt for Bluetooth permission
        // before onboarding reaches the radio step.
        if RadioAccessories.usesSystemPicker {
            accessoryTask = Task { [weak self] in
                for await inventory in await RadioAccessories.shared.updates() {
                    guard !Task.isCancelled else { break }
                    self?.bluetoothQueue.async { [weak self] in
                        self?.applyAccessoryInventory(inventory)
                    }
                }
            }
        } else if rememberedPeripheralIdentifier != nil {
            bluetoothQueue.async { [self] in
                if central == nil {
                    central = CBCentralManager(
                        delegate: self,
                        queue: bluetoothQueue,
                        options: Self.centralOptions
                    )
                }
            }
        }
    }

    deinit { accessoryTask?.cancel() }

    private func applyAccessoryInventory(_ inventory: RadioAccessoryInventory) {
        let previousSetupProblem = accessoryInventory.connectionBlock
        guard accessoryInventory.accept(inventory) else { return }
        if !inventory.canScan, discoveryMode {
            stopDiscoveryOnQueue()
            discoveryRequested = true
        }
        if let id = rememberedPeripheralIdentifier, inventory.removedIDs.contains(id) {
            forgetOnQueue()
        }
        yieldDiscoveryList()
        guard inventory.canCreateCentral else {
            if peripheral == nil {
                bluetoothUnavailableGrace?.cancel()
                bluetoothUnavailableGrace = nil
                reportTransport(.idle, name: nil, problem: inventory.connectionBlock?.problem)
            }
            return
        }
        if let previousSetupProblem, let report = transportReport,
           report.problem == previousSetupProblem.problem {
            // Setup can finish from an administrative list without selecting
            // the companion. Do not leave its old setup banner behind.
            reportTransport(report.phase, name: report.name)
        }
        if let id = rememberedPeripheralIdentifier, inventory.authorizedIDs.contains(id) {
            ensureCentral()
            if autoConnectRequested, central?.state == .poweredOn { startAutomaticConnection() }
        }
        if discoveryRequested { startDiscoveryOnQueue() }
    }

    @discardableResult
    private func ensureCentral() -> Bool {
        guard !RadioAccessories.usesSystemPicker || accessoryInventory.canCreateCentral else { return false }
        if central == nil {
            central = CBCentralManager(delegate: self, queue: bluetoothQueue, options: Self.centralOptions)
        }
        return true
    }

    private func waitForBluetooth(_ inventory: RadioAccessoryInventory) async throws {
        try await withCheckedThrowingContinuation { (waiter: CheckedContinuation<Void, any Error>) in
            bluetoothQueue.async { [self] in
                applyAccessoryInventory(inventory)
                guard ensureCentral() else {
                    waiter.resume(throwing: RadioConnectionError.bluetoothUnavailable)
                    return
                }
                if central?.state == .poweredOn { waiter.resume(); return }
                let token = UUID()
                bluetoothWaiters[token] = waiter
                bluetoothQueue.asyncAfter(deadline: .now() + 8) { [weak self] in
                    self?.bluetoothWaiters.removeValue(forKey: token)?
                        .resume(throwing: RadioConnectionError.bluetoothUnavailable)
                }
            }
        }
    }

    func connect() async throws {
        if RadioAccessories.usesSystemPicker {
            if let id = try await RadioAccessories.shared.addRadio() { try await selectRadio(id) }
            return
        }
        await withCheckedContinuation { result in
            bluetoothQueue.async { [self] in
                Self.logger.notice("action: user pressed Connect (scan for first match)")
                connectOnQueue()
                result.resume()
            }
        }
    }

    private func connectOnQueue() {
        intentionalDisconnect = false
        autoConnectRequested = false
        autoConnectAttempt = UUID()
        automaticConnectionInProgress = false
        scanExcludesRememberedRadio = rememberedPeripheralIdentifier != nil
        scanRequested = true
        if central == nil {
            reportTransport(.scanning, name: nil)
            central = CBCentralManager(
                delegate: self,
                queue: bluetoothQueue,
                options: Self.centralOptions
            )
            return
        }
        guard central?.state == .poweredOn else {
            publishBluetoothState()
            return
        }
        startScanning()
    }

    func discoverRadios() async -> AsyncStream<[DiscoveredRadio]> {
        await withCheckedContinuation { result in
            bluetoothQueue.async { [self] in
                let stream = AsyncStream(bufferingPolicy: .bufferingNewest(1)) { continuation in
                    let id = UUID()
                    discoveryContinuations[id] = continuation
                    continuation.yield(currentDiscoveryList())
                    continuation.onTermination = { [weak self] _ in
                        self?.bluetoothQueue.async { [weak self] in
                            self?.discoveryContinuations[id] = nil
                            if self?.discoveryContinuations.isEmpty == true { self?.stopDiscoveryOnQueue() }
                        }
                    }
                }
                Self.logger.notice("action: user opened radio discovery")
                startDiscoveryOnQueue()
                result.resume(returning: stream)
            }
        }
    }

    func selectRadio(_ id: UUID) async throws {
        let switching = await withCheckedContinuation { result in
            bluetoothQueue.async { [self] in
                result.resume(returning: peripheral.map { $0.identifier != id } ?? false)
            }
        }
        if switching {
            await releaseHost()
        }
        if RadioAccessories.usesSystemPicker {
            let inventory = try await RadioAccessories.shared.prepareSelection(id)
            try await waitForBluetooth(inventory)
        }
        try Task.checkCancellation()
        try await withCheckedThrowingContinuation {
            (result: CheckedContinuation<Void, any Error>) in
            bluetoothQueue.async { [self] in
                Self.logger.notice(
                    "action: user selected radio \(id, privacy: .public)"
                )
                selectRadioOnQueue(id, completion: result)
            }
        }
    }

    func stopDiscovery() async {
        await withCheckedContinuation { result in
            bluetoothQueue.async { [self] in
                stopDiscoveryOnQueue()
                result.resume()
            }
        }
    }

    private func startDiscoveryOnQueue() {
        discoveryRequested = true
        // A fresh discovery session always starts from an empty list so a
        // powered-off radio from a previous session does not linger.
        discovered.removeAll()
        nextDiscoveryOrder = 0
        yieldDiscoveryList()
        guard !RadioAccessories.usesSystemPicker || accessoryInventory.canScan else { return }
        if central == nil {
            central = CBCentralManager(
                delegate: self,
                queue: bluetoothQueue,
                options: Self.centralOptions
            )
            return
        }
        guard central?.state == .poweredOn else {
            // Bluetooth availability is reported through the shared radio
            // snapshot; the discovery list simply stays empty until powered on.
            publishBluetoothState()
            return
        }
        beginDiscoveryScan()
    }

    private func beginDiscoveryScan() {
        guard central?.state == .poweredOn else { return }
        guard !RadioAccessories.usesSystemPicker || accessoryInventory.canScan else { return }
        discoveryRequested = false
        discoveryMode = true
        // Cancel a normal "connect to first match" scan; discovery now owns
        // the central. A standing wait-for-radio connection request is left
        // armed—it does not interfere with scanning.
        scanRequested = false
        // Duplicates are allowed so RSSI updates keep the list live and a radio
        // that momentarily drops out reappears rather than going stale.
        central?.scanForPeripherals(
            withServices: RadioAccessories.usesSystemPicker ? nil : [UUIDs.service],
            options: [CBCentralManagerScanOptionAllowDuplicatesKey: true]
        )
        discoveryPruneGeneration = UUID()
        scheduleDiscoveryPrune(generation: discoveryPruneGeneration)
    }

    private func selectRadioOnQueue(
        _ id: UUID,
        completion: CheckedContinuation<Void, any Error>
    ) {
        if RadioAccessories.usesSystemPicker && !accessoryInventory.permitsConnection(to: id) {
            completion.resume(throwing: RadioConnectionError.pairingRequired)
            return
        }
        guard let central, central.state == .poweredOn else {
            completion.resume(throwing: RadioConnectionError.bluetoothUnavailable)
            return
        }
        let target = discovered[id]?.peripheral
            ?? central.retrievePeripherals(withIdentifiers: [id]).first
        guard let target else {
            completion.resume(throwing: RadioConnectionError.radioNotFound)
            return
        }
        // Leave discovery and drive the normal attach path for this radio.
        endDiscovery()
        central.stopScan()

        intentionalDisconnect = false
        autoConnectRequested = false
        autoConnectAttempt = UUID()
        automaticConnectionInProgress = false
        scanRequested = false
        scanExcludesRememberedRadio = false

        // "Find another radio": unregister the previously bound radio from
        // bluetoothd (its live peripheral and any standing connect) so it stops
        // competing for the slot, then bind to the newly chosen one.
        let previousID = rememberedPeripheralIdentifier
        if let existing = peripheral,
           existing.identifier != target.identifier,
           existing.state != .disconnected {
            central.cancelPeripheralConnection(existing)
        }
        if let previousID, previousID != target.identifier {
            for stale in central.retrievePeripherals(withIdentifiers: [previousID]) {
                central.cancelPeripheralConnection(stale)
            }
        }
        clearPeripheral()
        adoptPeripheral(target)
        resetRecoveryBudget()
        // Bind immediately: the user chose this radio, so it is now the
        // auto-reconnect target and a standing connect is being issued for it.
        rememberConnected(target.identifier)
        reportTransport(.connecting, name: displayName(for: target), linkID: target.identifier)
        if target.state == .connected {
            beginGattDiscovery(target)
        } else {
            issueConnect(target, on: central, reason: "selectRadio")
        }
        completion.resume()
    }

    private func stopDiscoveryOnQueue() {
        guard discoveryMode || discoveryRequested else { return }
        let wasScanning = discoveryMode
        endDiscovery()
        // Only stop the scan if discovery actually started one; a request that
        // never reached poweredOn owns no scan.
        if wasScanning {
            central?.stopScan()
        }
    }

    /// Clear discovery state and publish the now-empty list. Does not touch the
    /// central's scan; callers decide whether they still need it.
    private func endDiscovery() {
        discoveryMode = false
        discoveryRequested = false
        discoveryPruneGeneration = UUID()
        discovered.removeAll()
        nextDiscoveryOrder = 0
        yieldDiscoveryList()
    }

    private func recordDiscovered(
        _ peripheral: CBPeripheral,
        advertisementData: [String: Any],
        rssi: NSNumber
    ) {
        if RadioAccessories.usesSystemPicker {
            guard accessoryInventory.authorizedIDs.contains(peripheral.identifier),
                  (advertisementData[CBAdvertisementDataIsConnectable] as? NSNumber)?.boolValue == true else {
                discovered.removeValue(forKey: peripheral.identifier)
                yieldDiscoveryList()
                return
            }
        }
        let advertisedName = advertisementData[CBAdvertisementDataLocalNameKey] as? String
        var entry = discovered[peripheral.identifier]
        if entry == nil {
            entry = DiscoveredEntry(
                peripheral: peripheral,
                name: advertisedName ?? displayName(for: peripheral),
                rssiDBm: rssi.intValue,
                lastSeen: DispatchTime.now(),
                discoveryOrder: nextDiscoveryOrder
            )
            nextDiscoveryOrder += 1
        }
        guard var entry else { return }
        entry.peripheral = peripheral
        if let advertisedName { entry.name = advertisedName }
        else if entry.name == nil { entry.name = peripheral.name }
        // Keep the last usable RSSI when a report carries the 127 sentinel.
        if rssi.intValue != 127 { entry.rssiDBm = rssi.intValue }
        entry.lastSeen = DispatchTime.now()
        discovered[peripheral.identifier] = entry
        yieldDiscoveryList()
    }

    private func currentDiscoveryList() -> [DiscoveredRadio] {
        if RadioAccessories.usesSystemPicker {
            return accessoryInventory.availableRadios(
                sightings: discovered.values.sorted { $0.discoveryOrder < $1.discoveryOrder }.map { entry in
                    RadioAccessorySighting(
                        radio: DiscoveredRadio(id: entry.peripheral.identifier, name: entry.name,
                                               rssiDBm: entry.rssiDBm, isRemembered: true),
                        lastSeen: entry.lastSeen.uptimeNanoseconds,
                        canConnect: entry.peripheral.state == .disconnected
                            && !AdminSessionRegistry.shared.contains(entry.peripheral.identifier)
                    )
                }, now: DispatchTime.now().uptimeNanoseconds
            )
        }
        let remembered = rememberedPeripheralIdentifier
        // The saved radio stays pinned to the top—it is what most people
        // opening this list are looking for—and everything else sits in the
        // order it was first heard.
        //
        // Arrival order rather than name: RSSI churns with every
        // advertisement, and a name is not stable either, because a radio is
        // first heard with only whatever `CBPeripheral.name` gives us and
        // picks up its advertised name a moment later. Sorting on either moves
        // rows under the user's finger on a busy bench.
        //
        // A radio with no name is bonded elsewhere and not in pairing mode,
        // so it cannot be attached to and is not listed.
        return discovered.values
            .filter { $0.name != nil }
            .sorted { lhs, rhs in
                let lhsRemembered = lhs.peripheral.identifier == remembered
                let rhsRemembered = rhs.peripheral.identifier == remembered
                if lhsRemembered != rhsRemembered { return lhsRemembered }
                return lhs.discoveryOrder < rhs.discoveryOrder
            }
            .map { entry in
                DiscoveredRadio(
                    id: entry.peripheral.identifier,
                    name: entry.name,
                    rssiDBm: entry.rssiDBm,
                    isRemembered: entry.peripheral.identifier == remembered
                )
            }
    }

    private func yieldDiscoveryList() {
        let list = currentDiscoveryList()
        for continuation in discoveryContinuations.values {
            continuation.yield(list)
        }
    }

    /// Drop radios not seen recently so a powered-off bench unit disappears
    /// from the list within a few seconds.
    private func scheduleDiscoveryPrune(generation: UUID) {
        bluetoothQueue.asyncAfter(deadline: .now() + 2) { [weak self] in
            guard let self, self.discoveryMode,
                  self.discoveryPruneGeneration == generation else { return }
            let now = DispatchTime.now().uptimeNanoseconds
            let staleNanos: UInt64 = 6 * 1_000_000_000
            self.discovered = self.discovered.filter { _, entry in
                now <= entry.lastSeen.uptimeNanoseconds &+ staleNanos
            }
            self.yieldDiscoveryList()
            self.scheduleDiscoveryPrune(generation: generation)
        }
    }

    func autoConnect() async {
        await withCheckedContinuation { result in
            bluetoothQueue.async { [self] in
                Self.logger.notice("action: app startup auto-connect")
                // Startup reconnect: honors a prior deliberate Disconnect.
                autoConnectOnQueue(userInitiated: false)
                result.resume()
            }
        }
    }

    func reconnect() async {
        if RadioAccessories.usesSystemPicker {
            await RadioAccessories.shared.recoverIfNeeded()
        }
        await withCheckedContinuation { result in
            bluetoothQueue.async { [self] in
                Self.logger.notice("action: user pressed Reconnect")
                // Explicit user Reconnect: re-arms auto-connect intent.
                autoConnectOnQueue(userInitiated: true)
                result.resume()
            }
        }
    }

    private func autoConnectOnQueue(userInitiated: Bool) {
        if userInitiated {
            resetRecoveryBudget()
            connectionRetryDelay = 1
        }
        // A state-restored link may already be connected or attaching by the
        // time app bootstrap requests its usual startup reconnect; starting
        // a fresh connection here would tear that session down.
        if restorationPendingResume { return }
        if let peripheral, peripheral.state == .connected || peripheral.state == .connecting {
            return
        }
        guard rememberedPeripheralIdentifier != nil else {
            if RadioAccessories.usesSystemPicker, !accessoryInventory.canCreateCentral {
                reportTransport(.idle, name: nil, problem: accessoryInventory.connectionBlock?.problem)
            } else if userInitiated {
                reportTransport(.idle, name: nil, problem: RadioTransportProblem.noSavedRadio.problem)
            } else {
                reportTransport(.idle, name: nil)
            }
            return
        }
        if userInitiated {
            // Reconnect re-arms the standing connect and its intent flag.
            shouldAutoConnect = true
        } else if !shouldAutoConnect {
            // The user deliberately disconnected in a prior session; a saved
            // radio does not by itself justify reconnecting. Stay off until the
            // user asks. (Forget clears the radio entirely; this is Disconnect.)
            reportTransport(.idle, name: nil)
            return
        }
        intentionalDisconnect = false
        autoConnectRequested = true
        if RadioAccessories.usesSystemPicker && !accessoryInventory.canCreateCentral {
            reportTransport(.idle, name: nil, problem: accessoryInventory.connectionBlock?.problem)
            return
        }
        if central == nil {
            central = CBCentralManager(
                delegate: self,
                queue: bluetoothQueue,
                options: Self.centralOptions
            )
            return
        }
        guard central?.state == .poweredOn else {
            publishBluetoothState()
            return
        }
        startAutomaticConnection()
    }

    func disconnect() async {
        await releaseHost()
        await withCheckedContinuation { result in
            bluetoothQueue.async { [self] in
                Self.logger.notice("action: user pressed Disconnect")
                disconnectOnQueue()
                result.resume()
            }
        }
    }

    func forget() async {
        await releaseHost()
        if RadioAccessories.usesSystemPicker {
            let id: UUID? = await withCheckedContinuation { result in
                bluetoothQueue.async { [self] in result.resume(returning: rememberedPeripheralIdentifier) }
            }
            if let id {
                do { try await RadioAccessories.shared.remove(id) }
                catch {
                    driver.reportProblem(problem: RadioTransportProblem.removalFailed.problem)
                    return
                }
            }
        }
        await withCheckedContinuation { result in
            bluetoothQueue.async { [self] in
                Self.logger.notice("action: user pressed Forget")
                forgetOnQueue()
                result.resume()
            }
        }
    }

    /// Unbind from the radio entirely: revoke every standing/live connection,
    /// clear the intent flag, and drop `connectedUUID`. Unlike Disconnect, the
    /// app no longer remembers a radio and will not offer Reconnect.
    private func forgetOnQueue() {
        intentionalDisconnect = true
        scanRequested = false
        scanExcludesRememberedRadio = false
        scanAttempt = UUID()
        autoConnectRequested = false
        autoConnectAttempt = UUID()
        automaticConnectionInProgress = false
        central?.stopScan()
        shouldAutoConnect = false
        cancelAllServiceConnections()
        restoredPeripherals.removeAll()
        clearPeripheral()
        defaults.removeObject(forKey: PreferenceKey.connectedUUID)
        defaults.removeObject(forKey: PreferenceKey.attachedUUID)
        intentionalDisconnect = false
        reportTransport(.idle, name: nil)
    }

    private func disconnectOnQueue() {
        let wasDisconnecting = lifecycle.phase == .disconnecting
        intentionalDisconnect = true
        scanRequested = false
        scanExcludesRememberedRadio = false
        scanAttempt = UUID()
        autoConnectRequested = false
        autoConnectAttempt = UUID()
        automaticConnectionInProgress = false
        // Durably clear auto-reconnect intent and revoke every standing/live
        // connection for the ULCP service—including a request for the
        // bound radio resurrected by state restoration, or one with no live
        // peripheral object. A live, connected link is spared here so its
        // `.disconnecting` UI flow runs below. connectedUUID is kept so
        // Reconnect can re-arm.
        shouldAutoConnect = false
        retryAttempt = UUID()
        retryAfterDisconnect = false
        if wasDisconnecting {
            finishDisconnect(rebuildCentral: true)
            return
        }
        let live = peripheral
        let managerIsPoweredOn = central?.state == .poweredOn

        // State restoration can hand us a peripheral before the central's
        // mandatory initial state callback. CoreBluetooth rejects every scan
        // and connection command until that callback reports poweredOn. Make
        // Disconnect responsive now, but retain the restored peripherals so
        // `reconcileStandingConnectionOnPoweredOn` can revoke the daemon's
        // standing connect as soon as commands are legal.
        guard managerIsPoweredOn else {
            restorationPendingResume = false
            clearPeripheral()
            reportTransport(.idle, name: nil)
            return
        }

        central?.stopScan()
        cancelAllServiceConnections(except: live?.state == .connected ? live?.identifier : nil)
        restoredPeripherals.removeAll()
        guard let peripheral = live else {
            intentionalDisconnect = false
            // With no peripheral there is no link: abandoning a scan or a
            // standing request tears nothing down.
            reportTransport(.idle, name: nil)
            return
        }
        guard peripheral.state == .connected else {
            // Only an armed (or in-flight) connection request exists.
            // Cancelling it produces no delegate callback, so settle the
            // state here; this is the user's off switch for the standing
            // wait-for-radio request.
            central?.cancelPeripheralConnection(peripheral)
            clearPeripheral()
            intentionalDisconnect = false
            reportTransport(.idle, name: nil)
            return
        }
        beginDisconnect(retrying: false)
    }

    private func startScanning() {
        guard central?.state == .poweredOn else { return }
        scanRequested = false
        scanAttempt = UUID()
        let attempt = scanAttempt
        if let peripheral, peripheral.state != .disconnected {
            central?.cancelPeripheralConnection(peripheral)
        }
        clearPeripheral()
        reportTransport(.scanning, name: nil)
        central?.scanForPeripherals(
            withServices: [UUIDs.service],
            options: [CBCentralManagerScanOptionAllowDuplicatesKey: false]
        )
        bluetoothQueue.asyncAfter(deadline: .now() + 10) { [weak self] in
            guard let self, self.scanAttempt == attempt, self.transportPhase == .scanning else {
                return
            }
            self.central?.stopScan()
            self.scanExcludesRememberedRadio = false
            self.reportTransport(
                .failed,
                name: nil,
                problem: RadioTransportProblem.noRadioFound.problem
            )
        }
    }

    private func startAutomaticConnection() {
        guard let central, central.state == .poweredOn, autoConnectRequested else { return }
        guard lifecycle.phase != .disconnecting else { return }
        if RadioAccessories.usesSystemPicker {
            guard accessoryInventory.canCreateCentral,
                  let id = rememberedPeripheralIdentifier,
                  accessoryInventory.authorizedIDs.contains(id) else { return }
        }
        autoConnectRequested = false
        guard let identifier = rememberedPeripheralIdentifier else {
            clearPeripheral()
            reportTransport(.idle, name: nil, problem: RadioTransportProblem.noSavedRadio.problem)
            return
        }
        clearPeripheral()
        guard let remembered = central.retrievePeripherals(withIdentifiers: [identifier]).first else {
            reportTransport(
                .idle,
                name: nil,
                problem: RadioTransportProblem.savedRadioUnknown.problem
            )
            return
        }

        adoptPeripheral(remembered)
        automaticConnectionInProgress = true
        autoConnectAttempt = UUID()
        let attempt = autoConnectAttempt
        reportTransport(
            .reconnecting,
            name: displayName(for: remembered),
            linkID: remembered.identifier
        )
        if remembered.state == .connected {
            beginGattDiscovery(remembered)
        } else {
            issueConnect(remembered, on: central, reason: "startAutomaticConnection")
        }

        bluetoothQueue.asyncAfter(deadline: .now() + 8) { [weak self] in
            guard let self, let remembered = self.peripheral,
                  self.autoConnectAttempt == attempt,
                  self.automaticConnectionInProgress,
                  remembered.state != .connected
            else { return }
            // The bounded window is UI honesty only. Leave the system
            // connection request armed: it never expires, costs nothing
            // while the radio is away, and completes the moment the radio
            // powers on—waking or relaunching the app in the background.
            // Disconnect (or a fresh scan) is what cancels it.
            self.automaticConnectionInProgress = false
            self.reportTransport(
                .waitingForRadio,
                name: self.displayName(for: remembered),
                linkID: remembered.identifier
            )
        }
    }

    private func publishBluetoothState() {
        guard let central else { return }

        // A fresh state supersedes any banner we were about to show.
        bluetoothUnavailableGrace?.cancel()
        bluetoothUnavailableGrace = nil

        // ASK authorization, including an empty inventory after removal, takes
        // precedence over the manager's state. It is not the phone's power switch.
        if RadioAccessories.usesSystemPicker, !accessoryInventory.canCreateCentral,
           peripheral == nil {
            reportTransport(.idle, name: nil, problem: accessoryInventory.connectionBlock?.problem)
            return
        }

        if central.state == .poweredOn {
            let waiters = bluetoothWaiters.values
            bluetoothWaiters.removeAll()
            for waiter in waiters { waiter.resume() }
            if !discoveryMode && !discoveryRequested && !scanRequested {
                // A restored central can carry a scan from a picker that did
                // not survive process termination. Only a visible picker owns it.
                central.stopScan()
            }
            reconcileStandingConnectionOnPoweredOn()
            if restorationPendingResume {
                resumeRestoredPeripheral()
            } else if autoConnectRequested {
                startAutomaticConnection()
            }
            // Picker scanning and the companion's standing request can run
            // together. Opening the picker must not consume its reconnect.
            if discoveryRequested {
                beginDiscoveryScan()
            } else if scanRequested {
                startScanning()
            } else if transportPhase == .unavailable {
                // Bluetooth is on, but a transient off/starting state left an
                // unavailable banner up and nothing else is going to report a
                // fresh state. Clear it so the UI stops claiming Bluetooth
                // is disabled when it is not.
                reportTransport(.idle, name: nil)
            }
            return
        }

        if discoveryMode {
            stopDiscoveryOnQueue()
            discoveryRequested = true
        }
        // A manager reset invalidates the old peripheral and its GATT objects.
        // Retire protocol work immediately, even if no disconnect arrives.
        let reconnect = shouldAutoConnect && !givingUpAfterFault
        let hadPeripheral = peripheral != nil
        restorationPendingResume = false
        restoredPeripherals.removeAll()
        clearPeripheral()
        autoConnectRequested = reconnect
        if hadPeripheral {
            // The banner below waits out a grace period; the link is gone
            // now.
            reportTransport(reconnect ? .reconnecting : .idle, name: displayName(for: nil))
        }
        let problem: RadioTransportProblem
        switch central.state {
        case .unauthorized: problem = .bluetoothUnauthorized
        case .unsupported: problem = .bluetoothUnsupported
        case .poweredOff: problem = .bluetoothOff
        case .resetting: problem = .bluetoothResetting
        case .unknown: problem = .bluetoothStarting
        case .poweredOn: return // handled above
        @unknown default: problem = .bluetoothUnavailable
        }

        // Defer the banner: if the stack settles to poweredOn within the grace
        // window the work item is cancelled and no false alarm is shown. A
        // genuinely unavailable radio stays in this state and the banner
        // appears once the window elapses.
        let work = DispatchWorkItem { [weak self] in
            guard let self, let central = self.central,
                  central.state != .poweredOn else { return }
            if RadioAccessories.usesSystemPicker, !self.accessoryInventory.canCreateCentral,
               self.peripheral == nil {
                self.reportTransport(
                    .idle,
                    name: nil,
                    problem: self.accessoryInventory.connectionBlock?.problem
                )
                return
            }
            self.reportTransport(.unavailable, name: nil, problem: problem.problem)
        }
        bluetoothUnavailableGrace = work
        bluetoothQueue.asyncAfter(
            deadline: .now() + Self.bluetoothUnavailableGraceSeconds,
            execute: work
        )
    }

    private var rememberedPeripheralIdentifier: UUID? {
        defaults.string(forKey: PreferenceKey.connectedUUID)
            .flatMap(UUID.init(uuidString:))
    }

    /// The name the bound radio reported over ULCP the last time it was
    /// attached. Persisted so a rename survives a relaunch instead of
    /// reverting to Bluetooth's cached name until the next attach.
    private var rememberedDeviceName: String? {
        get { defaults.string(forKey: PreferenceKey.deviceName) }
        set {
            if let newValue {
                defaults.set(newValue, forKey: PreferenceKey.deviceName)
            } else {
                defaults.removeObject(forKey: PreferenceKey.deviceName)
            }
        }
    }

    /// The name to show for `peripheral`.
    ///
    /// The device's own ULCP-reported name is authoritative and
    /// `CBPeripheral.name` is a cache that does not track renames, so the
    /// remembered name wins for the bound radio. Any other peripheral—
    /// one being discovered, one never attached—has only the cache.
    private func displayName(for peripheral: CBPeripheral?) -> String? {
        guard let peripheral else { return rememberedDeviceName }
        let savedName = accessoryInventory.radios.first(where: { $0.id == peripheral.identifier })?.name
        guard peripheral.identifier == rememberedPeripheralIdentifier else {
            return savedName ?? peripheral.name
        }
        return rememberedDeviceName ?? savedName ?? peripheral.name
    }

    /// Auto-reconnect intent. Reading and writing this always goes through
    /// UserDefaults so the invariant survives force-quit and background
    /// relaunch.
    private var shouldAutoConnect: Bool {
        get { defaults.bool(forKey: PreferenceKey.shouldAutoConnect) }
        set { defaults.set(newValue, forKey: PreferenceKey.shouldAutoConnect) }
    }

    /// Bind the app to `identifier` and arm auto-reconnect. This is the only
    /// place both persisted fields are set together on a successful attach.
    private func rememberConnected(_ identifier: UUID) {
        // A different radio has a different name; keeping the old one would
        // label the new radio until its first attach reports otherwise.
        if rememberedPeripheralIdentifier != identifier {
            rememberedDeviceName = nil
        }
        defaults.set(identifier.uuidString, forKey: PreferenceKey.connectedUUID)
        shouldAutoConnect = true
    }

    /// Best-effort revocation of every standing/live connection this central
    /// holds for the ULCP service. CoreBluetooth exposes no single
    /// "cancel all pending connects" call, so this sweeps the sources it does
    /// surface: the bound radio's peripheral, anything currently connected for
    /// our service, and anything handed back by state restoration. Pass `keep`
    /// to spare one peripheral (e.g. a live link being torn down separately so
    /// its `didDisconnect` UI flow still runs).
    ///
    /// Peripherals held by an administrative session are always spared.
    /// `retrieveConnectedPeripherals(withServices:)` returns every device on
    /// the phone advertising the ULCP service—including one a concurrent
    /// commissioning session is in the middle of configuring, which this
    /// sweep has no business touching.
    private func cancelAllServiceConnections(except keep: UUID? = nil) {
        guard let central, central.state == .poweredOn else { return }
        var targets: [CBPeripheral] = []
        if let peripheral { targets.append(peripheral) }
        if let id = rememberedPeripheralIdentifier {
            targets += central.retrievePeripherals(withIdentifiers: [id])
        }
        targets += central.retrieveConnectedPeripherals(withServices: [UUIDs.service])
        targets += restoredPeripherals
        var seen = Set<UUID>()
        for target in targets
        where target.identifier != keep
            && !AdminSessionRegistry.shared.contains(target.identifier)
            && seen.insert(target.identifier).inserted {
            // NOTE: cancelPeripheralConnection withdraws only THIS app's
            // interest. A connection owned by another app (or another install
            // of this app) on the same phone survives this call untouched.
            Self.logger.notice(
                """
                revoke standing connect \(target.identifier, privacy: .public) \
                name=\(target.name ?? "?", privacy: .private) \
                state=\(Self.describe(target.state), privacy: .public)
                """
            )
            central.cancelPeripheralConnection(target)
        }
    }

    private static func describe(_ state: CBPeripheralState) -> String {
        switch state {
        case .disconnected: return "disconnected"
        case .connecting: return "connecting"
        case .connected: return "connected"
        case .disconnecting: return "disconnecting"
        @unknown default: return "unknown"
        }
    }

    /// Every `central.connect` in this type routes through here so the log
    /// shows exactly what armed a standing connect and why. A standing connect
    /// is what survives force-quit, so this is the ground truth for "why is my
    /// phone reconnecting".
    private func issueConnect(
        _ target: CBPeripheral,
        on central: CBCentralManager,
        reason: String
    ) {
        guard !RadioAccessories.usesSystemPicker
            || accessoryInventory.permitsConnection(to: target.identifier) else {
            // An add-radio picker can temporarily defer a retry. Its dismissal
            // publishes an inventory update that resumes the standing request.
            if shouldAutoConnect, rememberedPeripheralIdentifier == target.identifier {
                autoConnectRequested = true
            }
            return
        }
        Self.logger.notice(
            """
            connect(\(target.identifier, privacy: .public)) \
            name=\(target.name ?? "?", privacy: .private) \
            reason=\(reason, privacy: .public) \
            autoConnect=\(self.shouldAutoConnect) bound=\(self.rememberedPeripheralIdentifier?.uuidString ?? "nil", privacy: .public)
            """
        )
        central.connect(target)
    }

    /// Enforce the ShouldAutoConnect invariant the moment the central becomes
    /// usable. This is the reconciliation that makes force-quit irrelevant: the
    /// persisted intent, not whatever bluetoothd resurrected, decides whether a
    /// standing connect exists.
    private func reconcileStandingConnectionOnPoweredOn() {
        let connected = central?.retrieveConnectedPeripherals(withServices: [UUIDs.service]) ?? []
        let connectedSummary = connected
            .map(\.identifier.uuidString)
            .joined(separator: ",")
        let connectedNames = connected
            .map { $0.name ?? "?" }
            .joined(separator: ",")
        let boundName = rememberedPeripheralIdentifier
            .flatMap { central?.retrievePeripherals(withIdentifiers: [$0]).first?.name }
        Self.logger.notice(
            """
            reconcile autoConnect=\(self.shouldAutoConnect) \
            bound=\(self.rememberedPeripheralIdentifier?.uuidString ?? "nil", privacy: .public)\
            (\(boundName ?? "?", privacy: .private)) \
            restored=\(self.restoredPeripherals.count) \
            connectedForService=[\(connectedSummary, privacy: .public)]\
            (\(connectedNames, privacy: .private))
            """
        )
        if shouldAutoConnect {
            // Keep only the bound radio's connect; revoke every other
            // standing/live connection this app holds for the service—a
            // restored request, or a stray connect to some other companion
            // radio left over from an earlier session. Note this can only
            // cancel connections THIS app owns; a connection held by another
            // app (or the system's own bonded-device reconnect) is not ours to
            // cancel here.
            cancelAllServiceConnections(except: rememberedPeripheralIdentifier)
            restoredPeripherals.removeAll()
            if peripheral == nil || peripheral?.state == .disconnected {
                autoConnectRequested = true
            }
            return
        }
        // Auto-connect is off: revoke everything, including a force-quit
        // resurrected request, so the app stops squatting the radio. Leave
        // connectedUUID intact so Reconnect can re-arm.
        cancelAllServiceConnections()
        restoredPeripherals.removeAll()
        restorationPendingResume = false
        if peripheral != nil, transportPhase != .disconnecting {
            clearPeripheral()
            reportTransport(.idle, name: nil)
        }
    }

    private func writeNext() {
        guard !writeInProgress, !pendingWrites.isEmpty,
              linkIsReady, let peripheral, let frameIn else { return }
        writeInProgress = true
        let write = pendingWrites.removeFirst()
        currentWriteRawTransactionID = write.rawTransactionID
        writeAttempt = UUID()
        let attempt = writeAttempt
        let ticket = lifecycle.ticket
        peripheral.writeValue(write.value, for: frameIn, type: .withResponse)
        bluetoothQueue.asyncAfter(deadline: .now() + 8) { [weak self] in
            guard let self, self.lifecycle.ticket == ticket,
                  self.writeAttempt == attempt, self.writeInProgress else { return }
            self.fault(RadioTransportProblem.writeUnacknowledged.problem)
        }
    }

    // ------------------------------------------------------------------
    // UlcpFrameLink
    // ------------------------------------------------------------------

    private var linkIsReady: Bool {
        lifecycle.phase == .ready && central?.state == .poweredOn
            && peripheral?.state == .connected && frameIn != nil && frameOut?.isNotifying == true
    }

    var linkID: UUID? { rememberedPeripheralIdentifier }

    private var linkIsBoundRadio: Bool {
        peripheral != nil && peripheral?.identifier == rememberedPeripheralIdentifier
    }

    /// Exactly the condition `didDisconnectPeripheral` reconnects under.
    /// A radio the app has not adopted, or has been deliberately
    /// disconnected from, has no standing connect to come back on.
    private var linkCanReconnect: Bool {
        shouldAutoConnect && rememberedPeripheralIdentifier != nil && !intentionalDisconnect
    }

    /// Segment the frame and queue every ATT value, then start the queue
    /// if it was idle. GATT writes are strictly one at a time: the next
    /// value goes out from `didWriteValueFor`.
    func linkSend(frame: Data, rawTransactionID: UInt8?) {
        guard !faultReported else { return }
        guard linkIsReady, let peripheral else {
            // A link that dropped, or a Bluetooth that went off, reports
            // that itself, and the session ends with it. Only a link still
            // up that cannot carry the frame is a fault.
            if lifecycle.phase == .ready, central?.state == .poweredOn,
               self.peripheral?.state == .connected {
                fault(RadioTransportProblem.linkLost.problem)
            }
            return
        }
        // CoreBluetooth's with-response maximum may advertise the size of an
        // ATT long write. ULCP GATT SAR requires ordinary single-write values;
        // the without-response maximum is the negotiated ATT payload bound
        // even though we deliberately send each segment with a response.
        let maximumLength = UInt16(
            min(peripheral.maximumWriteValueLength(for: .withoutResponse), Int(UInt16.max))
        )
        do {
            let segments = try UMSHMobileCore.ulcpGattSegments(
                frame: frame,
                maximumValueLength: maximumLength
            )
            pendingWrites.append(contentsOf: segments.map {
                PendingGattWrite(value: $0.value, rawTransactionID: rawTransactionID)
            })
        } catch {
            fault(RadioTransportProblem.unsendableFrame.problem)
            return
        }
        writeNext()
    }

    /// The link is finished for `problem`. The driver decides what follows
    /// and says so through `linkInvalidate`.
    private func fault(_ problem: MobileRadioProblem) {
        guard !faultReported else { return }
        faultReported = true
        driver.linkFault(problem: problem)
    }

    func linkResetFraming() {
        writeAttempt = UUID()
        reassembler.reset()
        pendingWrites.removeAll(keepingCapacity: true)
        writeInProgress = false
        currentWriteRawTransactionID = nil
    }

    func linkInvalidate(retrying: Bool) {
        let retry = retrying && linkCanReconnect
        faultReported = false
        givingUpAfterFault = !retry
        beginDisconnect(retrying: retry)
        if !retry {
            // The link may already have dropped and set off a reconnect of
            // its own before this arrived; giving up calls that off too.
            autoConnectRequested = false
        }
    }

    func linkDidAttach() {
        guard linkIsReady, !intentionalDisconnect, let peripheral else { return }
        rememberConnected(peripheral.identifier)
        defaults.set(peripheral.identifier.uuidString, forKey: PreferenceKey.attachedUUID)
    }

    func linkDidReportName(_ name: String) {
        guard name != rememberedDeviceName else { return }
        rememberedDeviceName = name
        if RadioAccessories.usesSystemPicker, let id = peripheral?.identifier {
            Task { await RadioAccessories.shared.rememberConfiguredName(name, for: id) }
        }
    }

    func linkAbandonBinding() {
        shouldAutoConnect = false
        defaults.removeObject(forKey: PreferenceKey.connectedUUID)
        defaults.removeObject(forKey: PreferenceKey.attachedUUID)
    }

    func linkDidEnterDfu() {
        // The ordinary deliberate-disconnect path preserves connectedUUID
        // and bonds, and disables restored/background reconnection too.
        disconnectOnQueue()
    }

    /// Let go of the peripheral and everything cached about it. Callers
    /// report the state this leaves the transport in.
    private func clearPeripheral() {
        lifecycle.clear()
        retryAttempt = UUID()
        peripheral?.delegate = nil
        peripheralDelegate = nil
        peripheral = nil
        frameIn = nil
        frameOut = nil
        ulcpService = nil
        linkResetFraming()
        givingUpAfterFault = false
        faultReported = false
        automaticConnectionInProgress = false
        intentionalDisconnect = false
    }

    private func beginGattDiscovery(_ peripheral: CBPeripheral) {
        guard self.peripheral === peripheral,
              lifecycle.advance(from: .connecting, to: .services) else { return }
        automaticConnectionInProgress = false
        autoConnectAttempt = UUID()
        reportTransport(.attaching, name: displayName(for: peripheral), linkID: peripheral.identifier)
        armGattDeadline()
        peripheral.discoverServices([UUIDs.service])
    }

    /// A step of the attach failed before the link could carry frames.
    ///
    /// On a radio this phone has attached to before, a step that timed out
    /// or failed at the link layer is the link degrading (the radio at the
    /// edge of range, still connected but not answering), and is handled
    /// as the lost link it is: torn down and sought again, without charging
    /// the driver's fault budget. Anything else, and anything during a
    /// first pairing, where a stalled step is a passkey nobody entered, is
    /// a fault.
    private func setupFailed(_ problem: MobileRadioProblem, linkFailure: Bool) {
        guard linkFailure, !faultReported, linkCanReconnect, linkIsBoundRadio,
              let peripheral,
              peripheral.identifier.uuidString
                == defaults.string(forKey: PreferenceKey.attachedUUID),
              lifecycle.phase != .ready, lifecycle.phase != .disconnecting
        else {
            fault(problem)
            return
        }
        Self.logger.notice(
            "attach stalled on a degraded link; reconnecting \(peripheral.identifier, privacy: .public)"
        )
        // A reconnect, not a disconnect: nothing has gone wrong that the
        // user needs to see.
        beginDisconnect(retrying: true, reporting: .reconnecting)
    }

    private func armGattDeadline() {
        guard let seconds = lifecycle.deadlineSeconds else { return }
        let ticket = lifecycle.ticket
        bluetoothQueue.asyncAfter(deadline: .now() + seconds) { [weak self] in
            guard let self, self.lifecycle.ticket == ticket else { return }
            Self.logger.error("GATT deadline: generation=\(ticket.generation) phase=\(String(describing: ticket.phase), privacy: .public)")
            self.setupFailed(RadioTransportProblem.attachmentIncomplete.problem, linkFailure: true)
        }
    }

    private func beginDisconnect(retrying: Bool, reporting: MobileRadioTransportPhase? = nil) {
        retryAfterDisconnect = retrying
        lifecycle.retire()
        Self.logger.notice("Retiring BLE attachment generation=\(self.lifecycle.generation) retry=\(retrying)")
        // Giving up after a fault, the failure is the fault's own and shows
        // now, not after the disconnect completes.
        reportTransport(
            reporting ?? (givingUpAfterFault ? .failed : .disconnecting),
            name: displayName(for: peripheral)
        )
        frameIn = nil
        frameOut = nil
        ulcpService = nil
        peripheral?.delegate = nil
        linkResetFraming()
        autoConnectAttempt = UUID()
        automaticConnectionInProgress = false
        let ticket = lifecycle.ticket
        guard let peripheral, central?.state == .poweredOn,
              peripheral.state != .disconnected else {
            finishDisconnect()
            return
        }
        central?.cancelPeripheralConnection(peripheral)
        bluetoothQueue.asyncAfter(deadline: .now() + lifecycle.deadlineSeconds!) { [weak self] in
            guard let self, self.lifecycle.ticket == ticket else { return }
            Self.logger.error("Bluetooth disconnect did not complete; replacing the central")
            self.finishDisconnect(rebuildCentral: true)
        }
    }

    /// The disconnect is over. Whether a fault's failure shows now is the
    /// driver's to decide from what this reports.
    private func finishDisconnect(rebuildCentral: Bool = false) {
        let retry = retryAfterDisconnect && shouldAutoConnect
        let name = displayName(for: peripheral)
        if rebuildCentral {
            central?.delegate = nil
            central = nil
            restoredPeripherals.removeAll()
            restorationPendingResume = false
            if discoveryMode { endDiscovery(); discoveryRequested = !discoveryContinuations.isEmpty }
        }
        clearPeripheral()
        retryAfterDisconnect = false
        if retry {
            reportTransport(.reconnecting, name: name)
            scheduleReconnect()
        } else {
            reportTransport(.idle, name: name)
        }
    }

    private func scheduleReconnect() {
        let attempt = UUID()
        retryAttempt = attempt
        let delay = connectionRetryDelay
        connectionRetryDelay = min(5, connectionRetryDelay * 2)
        bluetoothQueue.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self, self.retryAttempt == attempt, self.shouldAutoConnect else { return }
            self.autoConnectRequested = true
            guard self.ensureCentral() else { return }
            self.startAutomaticConnection()
        }
    }

    private func acceptsGatt(_ peripheral: CBPeripheral) -> Bool {
        dispatchPrecondition(condition: .onQueue(bluetoothQueue))
        guard self.peripheral === peripheral, central?.state == .poweredOn,
              lifecycle.acceptsGatt, !faultReported else { return false }
        // The link went before this callback arrived. Its disconnect is
        // on the way, and reconnects as any lost link does; a fault here
        // would charge an ordinary loss of the link to the fault budget.
        // The attach deadline still stands if the disconnect never comes.
        guard peripheral.state == .connected else { return false }
        return true
    }

    private func adoptPeripheral(_ peripheral: CBPeripheral) {
        self.peripheral = peripheral
        lifecycle.begin()
        let delegate = AttachmentDelegate(owner: self, generation: lifecycle.generation)
        peripheralDelegate = delegate
        peripheral.delegate = delegate
    }

    /// CoreBluetooth can enqueue a callback before teardown. A delegate per
    /// attachment keeps that callback tied to the lifetime that requested it,
    /// even when the next connection reuses the same CBPeripheral object.
    private final class AttachmentDelegate: NSObject, CBPeripheralDelegate {
        weak var owner: CoreBluetoothRadioConnection?
        let generation: UInt64
        init(owner: CoreBluetoothRadioConnection, generation: UInt64) {
            self.owner = owner
            self.generation = generation
        }
        private func target(_ peripheral: CBPeripheral) -> CoreBluetoothRadioConnection? {
            guard let owner, owner.lifecycle.generation == generation,
                  owner.peripheral === peripheral else { return nil }
            return owner
        }
        func peripheral(_ peripheral: CBPeripheral, didModifyServices services: [CBService]) {
            target(peripheral)?.peripheral(peripheral, didModifyServices: services)
        }
        func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: (any Error)?) {
            target(peripheral)?.peripheral(peripheral, didDiscoverServices: error)
        }
        func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: (any Error)?) {
            target(peripheral)?.peripheral(peripheral, didDiscoverCharacteristicsFor: service, error: error)
        }
        func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: (any Error)?) {
            target(peripheral)?.peripheral(peripheral, didUpdateNotificationStateFor: characteristic, error: error)
        }
        func peripheral(_ peripheral: CBPeripheral, didWriteValueFor characteristic: CBCharacteristic, error: (any Error)?) {
            target(peripheral)?.peripheral(peripheral, didWriteValueFor: characteristic, error: error)
        }
        func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: (any Error)?) {
            target(peripheral)?.peripheral(peripheral, didUpdateValueFor: characteristic, error: error)
        }
    }
}

extension CoreBluetoothRadioConnection: CBCentralManagerDelegate {
    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        guard self.central === central else { return }
        publishBluetoothState()
    }

    func centralManager(_ central: CBCentralManager, willRestoreState state: [String: Any]) {
        guard self.central === central else { return }
        // iOS relaunched (or re-created) us in the background because a
        // ULCP event arrived. Adopt the restored peripheral now, but
        // defer all CoreBluetooth calls until the central reports poweredOn.
        let restored = state[CBCentralManagerRestoredStatePeripheralsKey] as? [CBPeripheral] ?? []
        restoredPeripherals = restored
        Self.logger.notice(
            """
            willRestoreState restored=\(restored.count) \
            ids=\(restored.map { $0.identifier.uuidString }.joined(separator: ","), privacy: .public) \
            autoConnect=\(self.shouldAutoConnect)
            """
        )
        // If auto-connect is off, iOS resurrected a standing connect the user
        // deliberately abandoned. Adopt nothing; the powered-on reconciliation
        // cancels every restored request so the app stops squatting the radio.
        guard shouldAutoConnect else { return }
        guard let remembered = restored.first(where: {
            $0.identifier == rememberedPeripheralIdentifier
        }) else { return }
        guard !RadioAccessories.usesSystemPicker
            || accessoryInventory.permitsConnection(to: remembered.identifier) else { return }
        Self.logger.info(
            "Restoring companion radio session for \(remembered.identifier, privacy: .public)"
        )
        adoptPeripheral(remembered)
        restorationPendingResume = true
        reportTransport(
            .reconnecting,
            name: displayName(for: remembered),
            linkID: remembered.identifier
        )
    }

    /// Continue a state-restored link once Bluetooth is powered on. Process
    /// memory did not survive, so an already-connected peripheral still
    /// re-runs discovery and ULCP synchronization from scratch.
    private func resumeRestoredPeripheral() {
        restorationPendingResume = false
        guard let central, let peripheral else { return }
        guard !RadioAccessories.usesSystemPicker
            || accessoryInventory.permitsConnection(to: peripheral.identifier) else { return }
        switch peripheral.state {
        case .connected:
            beginGattDiscovery(peripheral)
        case .connecting:
            // The system kept the pending connect alive; didConnect will
            // continue the normal attach path.
            break
        default:
            automaticConnectionInProgress = true
            autoConnectAttempt = UUID()
            let attempt = autoConnectAttempt
            issueConnect(peripheral, on: central, reason: "resumeRestoredPeripheral")
            bluetoothQueue.asyncAfter(deadline: .now() + 8) { [weak self] in
                guard let self, let remembered = self.peripheral,
                      self.autoConnectAttempt == attempt,
                      self.automaticConnectionInProgress,
                      remembered.state != .connected
                else { return }
                // Same policy as startAutomaticConnection: report honestly,
                // keep the system connection request armed.
                self.automaticConnectionInProgress = false
                self.reportTransport(
                    .waitingForRadio,
                    name: self.displayName(for: remembered),
                    linkID: remembered.identifier
                )
            }
        }
    }

    func centralManager(
        _ central: CBCentralManager,
        didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any],
        rssi RSSI: NSNumber
    ) {
        guard self.central === central else { return }
        if discoveryMode {
            recordDiscovered(peripheral, advertisementData: advertisementData, rssi: RSSI)
            return
        }
        guard transportPhase == .scanning else { return }
        if scanExcludesRememberedRadio,
           peripheral.identifier == rememberedPeripheralIdentifier {
            return
        }
        scanExcludesRememberedRadio = false
        scanAttempt = UUID()
        central.stopScan()
        adoptPeripheral(peripheral)
        let advertisedName = advertisementData[CBAdvertisementDataLocalNameKey] as? String
        reportTransport(
            .connecting,
            name: advertisedName ?? displayName(for: peripheral),
            linkID: peripheral.identifier
        )
        issueConnect(peripheral, on: central, reason: "scanMatch")
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        guard self.central === central else { return }
        Self.logger.notice(
            """
            event: didConnect \(peripheral.identifier, privacy: .public) \
            name=\(peripheral.name ?? "?", privacy: .private) \
            adopted=\(self.peripheral === peripheral)
            """
        )
        guard self.peripheral === peripheral else { return }
        guard lifecycle.phase == .connecting, !intentionalDisconnect else {
            if lifecycle.phase == .disconnecting { central.cancelPeripheralConnection(peripheral) }
            return
        }
        automaticConnectionInProgress = false
        intentionalDisconnect = false
        connectionRetryDelay = 1
        autoConnectAttempt = UUID()
        beginGattDiscovery(peripheral)
    }

    func centralManager(
        _ central: CBCentralManager,
        didFailToConnect peripheral: CBPeripheral,
        error: (any Error)?
    ) {
        guard self.central === central else { return }
        Self.logger.notice(
            """
            event: didFailToConnect \(peripheral.identifier, privacy: .public) \
            name=\(peripheral.name ?? "?", privacy: .private) \
            error=\(error?.localizedDescription ?? "none", privacy: .public)
            """
        )
        guard self.peripheral === peripheral else { return }
        if lifecycle.phase == .disconnecting { finishDisconnect(); return }
        if shouldAutoConnect,
           error.map({ !BluetoothErrorText.refusesReconnection($0) }) ?? true {
            // A transient failure of the standing connection request; iOS
            // does not retry a failed request on its own, so re-arm it and
            // keep waiting for the radio. It is the transport's own retry,
            // and spends none of the driver's fault budget: a radio at the
            // edge of range fails here as often as it likes.
            clearPeripheral()
            reportTransport(
                .waitingForRadio,
                name: displayName(for: peripheral),
                linkID: peripheral.identifier
            )
            scheduleReconnect()
            return
        }
        fault(
            error.map(MobileRadioProblem.system)
                ?? RadioTransportProblem.connectionFailed.problem
        )
    }

    func centralManager(
        _ central: CBCentralManager,
        didDisconnectPeripheral peripheral: CBPeripheral,
        error: (any Error)?
    ) {
        guard self.central === central else { return }
        Self.logger.notice(
            """
            event: didDisconnect \(peripheral.identifier, privacy: .public) \
            name=\(peripheral.name ?? "?", privacy: .private) \
            error=\(error?.localizedDescription ?? "none", privacy: .public)
            """
        )
        guard self.peripheral === peripheral else { return }
        if lifecycle.phase == .disconnecting { finishDisconnect(); return }
        if givingUpAfterFault || intentionalDisconnect || !shouldAutoConnect {
            clearPeripheral()
            reportTransport(.idle, name: displayName(for: peripheral))
            return
        }
        // A remote or link-loss disconnect is provisional. Keep the UI in a
        // reconnecting state while CoreBluetooth targets only the remembered
        // peripheral; report disconnected only after that bounded attempt.
        clearPeripheral()
        reportTransport(
            .reconnecting,
            name: displayName(for: peripheral),
            linkID: peripheral.identifier
        )
        scheduleReconnect()
    }
}

extension CoreBluetoothRadioConnection: CBPeripheralDelegate {
    /// The radio told us its attribute database changed.
    ///
    /// iOS delivers this after a Service Changed indication and has already
    /// invalidated the affected `CBService`, which takes every
    /// `CBCharacteristic` we hold with it. Continuing against those stale
    /// references addresses attributes by handles that have moved—writes
    /// land on whatever now occupies them. The only correct response is to
    /// drop everything cached about the link and discover it again, which
    /// re-enters the ordinary attach path.
    ///
    /// A radio renamed while connected, or updated to firmware with a
    /// different set of services, arrives here.
    func peripheral(
        _ peripheral: CBPeripheral,
        didModifyServices invalidatedServices: [CBService]
    ) {
        guard acceptsGatt(peripheral), lifecycle.phase != .services else { return }
        guard invalidatedServices.contains(where: { $0.uuid == UUIDs.service }) else { return }
        Self.logger.notice(
            "event: didModifyServices—rediscovering \(peripheral.identifier, privacy: .public)"
        )
        adoptPeripheral(peripheral)
        ulcpService = nil
        frameIn = nil
        frameOut = nil
        linkResetFraming()
        // Reporting the attach ends the driver's session: anything queued
        // or already handed to the radio for transmission is lost with the
        // old handles, and is failed there. A new session starts once the
        // new characteristics are in hand.
        beginGattDiscovery(peripheral)
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: (any Error)?) {
        guard acceptsGatt(peripheral), lifecycle.phase == .services else { return }
        if let error {
            setupFailed(.system(error), linkFailure: BluetoothErrorText.isLinkFailure(error))
            return
        }
        guard let service = peripheral.services?.first(where: { $0.uuid == UUIDs.service }) else {
            fault(RadioTransportProblem.serviceMissing.problem)
            return
        }
        ulcpService = service
        lifecycle.advance(from: .services, to: .characteristics)
        armGattDeadline()
        peripheral.discoverCharacteristics([UUIDs.frameIn, UUIDs.frameOut], for: service)
    }

    func peripheral(
        _ peripheral: CBPeripheral,
        didDiscoverCharacteristicsFor service: CBService,
        error: (any Error)?
    ) {
        guard acceptsGatt(peripheral), lifecycle.phase == .characteristics,
              service === ulcpService else { return }
        if let error {
            setupFailed(.system(error), linkFailure: BluetoothErrorText.isLinkFailure(error))
            return
        }
        frameIn = service.characteristics?.first(where: { $0.uuid == UUIDs.frameIn })
        frameOut = service.characteristics?.first(where: { $0.uuid == UUIDs.frameOut })
        guard frameIn != nil, let frameOut else {
            fault(RadioTransportProblem.serviceIncompatible.problem)
            return
        }
        reportTransport(
            .pairing,
            name: displayName(for: peripheral),
            linkID: peripheral.identifier
        )
        lifecycle.advance(from: .characteristics, to: .subscribing)
        // Leave time for the system's pairing UI and passkey entry.
        armGattDeadline()
        peripheral.setNotifyValue(true, for: frameOut)
    }

    func peripheral(
        _ peripheral: CBPeripheral,
        didUpdateNotificationStateFor characteristic: CBCharacteristic,
        error: (any Error)?
    ) {
        guard acceptsGatt(peripheral), characteristic === frameOut,
              lifecycle.phase == .subscribing || lifecycle.phase == .ready else { return }
        if let error {
            setupFailed(.system(error), linkFailure: BluetoothErrorText.isLinkFailure(error))
            return
        }
        guard characteristic.isNotifying else {
            fault(RadioTransportProblem.attachmentRefused.problem)
            return
        }
        // The session is about to write, so the endpoint it will write
        // to has to be usable before the handshake starts.
        guard let frameIn else {
            fault(RadioTransportProblem.endpointUnwritable.problem)
            return
        }
        guard frameIn.properties.contains(.write) else {
            fault(RadioTransportProblem.writeModeUnsupported.problem)
            return
        }
        guard lifecycle.advance(from: .subscribing, to: .ready) else { return }
        reportLinkReady(boundRadio: linkIsBoundRadio)
    }

    func peripheral(
        _ peripheral: CBPeripheral,
        didWriteValueFor characteristic: CBCharacteristic,
        error: (any Error)?
    ) {
        guard acceptsGatt(peripheral), lifecycle.phase == .ready,
              characteristic === frameIn, writeInProgress else { return }
        writeAttempt = UUID()
        writeInProgress = false
        let failedCurrentRawTransactionID = currentWriteRawTransactionID
        currentWriteRawTransactionID = nil
        if let error {
            if BluetoothErrorText.invalidatesTransport(error) || peripheral.state != .connected {
                fault(.system(error))
                return
            }
            let failedRawTransactionIDs = Set(
                pendingWrites.compactMap(\.rawTransactionID)
                    + [failedCurrentRawTransactionID].compactMap { $0 }
            )
            pendingWrites.removeAll()
            driver.linkWritesFailed(
                rawTransactionIds: Data(failedRawTransactionIDs.sorted()),
                problem: .system(error)
            )
            return
        }
        writeNext()
    }

    func peripheral(
        _ peripheral: CBPeripheral,
        didUpdateValueFor characteristic: CBCharacteristic,
        error: (any Error)?
    ) {
        guard acceptsGatt(peripheral), lifecycle.phase == .ready,
              characteristic === frameOut else { return }
        if let error {
            if BluetoothErrorText.invalidatesTransport(error) || peripheral.state != .connected {
                fault(.system(error))
                return
            }
            driver.reportProblem(problem: .system(error))
            return
        }
        // An empty value carries no segment header; the reassembler
        // discards it and resets, as it does any other invalid segment.
        let value = characteristic.value ?? Data()
        do {
            guard let frame = try reassembler.push(segment: value) else { return }
            driver.linkReceived(frame: frame)
        } catch {
            // A frame lost in reassembly. BLE delivers every segment whole
            // and in order, so the link has failed at what it exists to
            // do, and the session ends with it (spec §Sessions): the
            // connection is closed and comes back as any dropped link does.
            Self.logger.error(
                """
                ulcp: a frame from the radio was lost; closing the link \
                cause=\(UlcpFrameDiagnostic.cause(error), privacy: .public) \
                segment=\(value.count)B
                """
            )
            fault(RadioTransportProblem.linkLost.problem)
        }
    }
}

private extension RadioAccessoryBlock {
    /// The block as a problem for the driver. A load failure is reported
    /// as one, without the system's wording for it.
    var problem: MobileRadioProblem {
        let problem: RadioTransportProblem = switch self {
        case .unavailable: .accessoriesUnavailable
        case .loading: .accessoriesLoading
        case .setupOpen: .accessorySetupOpen
        case .setupUnfinished: .accessorySetupUnfinished
        case .needed: .accessoryNeeded
        }
        return problem.problem
    }
}
