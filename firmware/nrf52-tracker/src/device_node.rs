//! This board's binding of the shared device node.
//!
//! The node itself—the MAC/`Host` pump, the device-domain sync, the
//! beacon, advertisement, and identity paths—lives in
//! [`umsh_ulcp_runtime::device_node`], shared with every other UMSH
//! device firmware. What stays here is what cannot be shared: the
//! counter-store type (backed by this board's flash), the board's UX
//! hooks, and the spawnable task shims, because embassy task functions
//! cannot be generic.

use embassy_executor::Spawner;

use umsh_crypto::software::SoftwareIdentity;
use umsh_ulcp_runtime::device_node as node;

// Re-exported for `main.rs`. The beacon trigger is only reached from a
// board with a primary-action button, so it is unused in some builds.
#[allow(unused_imports)]
pub use umsh_ulcp_runtime::device_node::{
    BeaconTrigger, NODE_CH, mac_counters, node_key, publish_snapshot, quiesce_for_reboot,
    radio_enabled, repeater_mode, request_beacon, set_device_name, set_tx_power_dbm,
    sign_identity_blob, tx_power_dbm,
};

/// The node's platform binding: everything generic resolved against this
/// board's counter store.
type CounterStore = crate::firmware::NodeCounterStore;
type DeviceNode = node::DeviceNode<CounterStore>;
type DeviceNodeHandle = node::DeviceNodeHandle<CounterStore>;
type DeviceNodeHost = node::DeviceNodeHost<CounterStore>;

/// The driver's inbound event channel, which a Node Management exchange
/// crosses to reach the session.
type SessionInput =
    umsh_ulcp_runtime::driver::InputChannel<embassy_sync::blocking_mutex::raw::ThreadModeRawMutex>;

// SAFETY of every `&mut` borrow below: `bring_up` runs at most once
// (its documented contract), before any reference to the arena exists.
static mut NODE_MAC_ARENA: node::DeviceNodeMacArena<CounterStore> =
    core::mem::MaybeUninit::uninit();

// ─── Task shims ──────────────────────────────────────────────────────────────

#[embassy_executor::task]
async fn node_pump_task(host: DeviceNodeHost, mac: DeviceNodeHandle) {
    node::pump_loop(host, mac, Some(&crate::firmware::STATS)).await
}

#[embassy_executor::task]
async fn node_dev_sync_task(node_handle: DeviceNode, mac: DeviceNodeHandle, node_key: [u8; 32]) {
    node::dev_sync_loop(node_handle, mac, node_key).await
}

#[embassy_executor::task]
async fn node_identity_profile_task(node_handle: DeviceNode) {
    node::identity_profile_loop(node_handle).await
}

#[embassy_executor::task]
async fn node_identity_blob_task(node_handle: DeviceNode, identity: SoftwareIdentity) {
    node::identity_blob_loop(node_handle, identity).await
}

#[embassy_executor::task]
async fn node_beacon_task(node_handle: DeviceNode, hooks: node::NodeHooks) {
    node::beacon_loop(node_handle, hooks).await
}

#[embassy_executor::task]
async fn node_advert_task(mac: DeviceNodeHandle) {
    node::advert_loop(mac).await
}

#[embassy_executor::task]
async fn node_reboot_quiesce_task(mac: DeviceNodeHandle) {
    node::reboot_quiesce_loop(mac).await
}

#[embassy_executor::task]
async fn node_admin_task(node_handle: DeviceNode, input: &'static SessionInput, nonce: u16) {
    umsh_ulcp_runtime::admin_responder::responder_loop(node_handle, input, nonce).await
}

#[cfg(feature = "node-msg")]
#[embassy_executor::task]
async fn node_msg_task(node_handle: DeviceNode, input: &'static SessionInput) {
    umsh_ulcp_runtime::node_msg::node_msg_loop(node_handle, input).await
}

#[cfg(feature = "meshcore-forwarder")]
#[embassy_executor::task]
async fn meshcore_forwarder_task(public_key: [u8; 32], seed: [u8; 32], t_frame_ms: u32) {
    static STORAGE: static_cell::StaticCell<umsh_ulcp_runtime::meshcore::MeshCoreStorage> =
        static_cell::StaticCell::new();
    umsh_ulcp_runtime::meshcore::forwarder_loop(
        STORAGE.init_with(|| umsh_ulcp_runtime::meshcore::MeshCoreStorage::new(public_key, seed)),
        public_key,
        t_frame_ms,
        &crate::firmware::DUTY_LEDGER,
        Some(&crate::firmware::STATS),
        hooks().note_external_load,
    )
    .await
}

// ─── Bring-up ────────────────────────────────────────────────────────────────

/// This board's UX couplings.
///
/// The T-1000E marks each completed node transmit for its battery-level
/// estimator (voltage sampled near a transmission is sagged, not resting
/// OCV) and confirms a button beacon with its LED and buzzer. The Solar
/// P1 marks the load too, and confirms on its white attention LED. The
/// T-Echo has neither.
fn hooks() -> node::NodeHooks {
    #[allow(unused_mut)]
    let mut hooks = node::NodeHooks::default();
    #[cfg(all(feature = "cap-battery-saadc", feature = "t1000e"))]
    {
        hooks.note_external_load = umsh_bsp_t1000e::power::note_external_load;
    }
    #[cfg(all(feature = "cap-battery-saadc", feature = "board-sensecap-solar"))]
    {
        hooks.note_external_load = umsh_bsp_sensecap_solar::power::note_external_load;
    }
    #[cfg(feature = "t1000e")]
    {
        hooks.beacon_confirm = || {
            umsh_bsp_t1000e::indicator::LED_SEQUENCE_SIGNAL
                .signal(umsh_ux_tracker::led::LedSequence::ActionConfirm);
            umsh_bsp_t1000e::BUZZER_SIGNAL.signal(&umsh_ux_tracker::buzzer::melodies::BEACON_ACK);
        };
    }
    #[cfg(feature = "power-button")]
    {
        hooks.beacon_confirm = crate::firmware::confirm_attention_action;
    }
    hooks
}

/// Construct the node around the device identity and spawn its tasks.
/// Call at most once.
pub async fn bring_up(
    spawner: Spawner,
    identity_secret: &[u8; 32],
    node_seed: [u8; 32],
    t_frame_ms: u32,
    counters: &'static crate::firmware::NodeCountersMutex,
    input: &'static SessionInput,
    admin_nonce: u16,
) {
    // Seed the node's copy of the device name before bring-up, so the
    // Identity Request responder's profile is correct from its first
    // reply rather than only from the first name change.
    set_device_name(&crate::firmware::device_name_snapshot().await);
    let hooks = hooks();
    let parts = node::bring_up_with_packet_logging::<_, { cfg!(feature = "ble-debug") }>(
        // SAFETY: sole borrow; `bring_up` is called at most once.
        unsafe { &mut *&raw mut NODE_MAC_ARENA },
        identity_secret,
        node_seed,
        t_frame_ms,
        crate::firmware::NodeCounterStore::new(counters),
        &crate::firmware::DUTY_LEDGER,
        hooks,
    )
    .await;
    spawner.spawn(node_pump_task(parts.host, parts.mac).unwrap());
    spawner.spawn(
        node_identity_blob_task(
            parts.node.clone(),
            SoftwareIdentity::from_secret_bytes(identity_secret),
        )
        .unwrap(),
    );
    #[cfg(feature = "meshcore-forwarder")]
    spawner.spawn(
        meshcore_forwarder_task(
            parts.node_key,
            umsh_ulcp_runtime::meshcore::derive_seed(&node_seed),
            t_frame_ms,
        )
        .unwrap(),
    );
    spawner.spawn(node_dev_sync_task(parts.node.clone(), parts.mac, parts.node_key).unwrap());
    spawner.spawn(node_identity_profile_task(parts.node.clone()).unwrap());
    spawner.spawn(node_admin_task(parts.node.clone(), input, admin_nonce).unwrap());
    #[cfg(feature = "node-msg")]
    spawner.spawn(node_msg_task(parts.node.clone(), input).unwrap());
    spawner.spawn(node_beacon_task(parts.node, hooks).unwrap());
    spawner.spawn(node_advert_task(parts.mac).unwrap());
    spawner.spawn(node_reboot_quiesce_task(parts.mac).unwrap());
}
