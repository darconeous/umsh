//! The server's interfaces: its own radio and LAN membership, plus one
//! per configured client and host.
//!
//! The set is static—clients are named in the configuration, and a
//! disconnected client is an interface that is down, not an interface
//! that is gone—so an interface is an index for the whole run and the
//! engine can name one in a log line without a lookup.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::{LAN_INTERFACE, RADIO_INTERFACE, ServerConfig};
use crate::tunnel::{TunnelFrame, TunnelQueue};

/// Index into [`Interfaces::all`].
pub type InterfaceId = usize;

/// What stands behind an interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterfaceKind {
    /// The server's own radio.
    Radio,
    /// The server's membership in a LAN bearer group.
    Lan,
    /// A tunnel client, as an index into `ServerConfig::clients`.
    Client(usize),
    /// A host interface, as an index into `ServerConfig::hosts`: a
    /// socket presenting a simulated device whose radio is the bridge.
    Host(usize),
}

pub struct Interface {
    pub id: InterfaceId,
    pub name: String,
    /// Frames waiting to leave through this interface.
    pub egress: Arc<TunnelQueue>,
    pub kind: InterfaceKind,
    connected: AtomicBool,
    /// When a full egress queue was last mentioned in the log.
    last_overflow_warning: Mutex<Option<Instant>>,
}

/// How often an interface whose egress queue is full is mentioned in
/// the log. The periodic report carries the totals.
const OVERFLOW_WARNING_INTERVAL: Duration = Duration::from_secs(60);

impl Interface {
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    pub fn set_connected(&self, connected: bool) {
        self.connected.store(connected, Ordering::Relaxed);
    }

    /// Queue a frame for transmission, unless the interface is down—
    /// in which case there is nothing to hold it for.
    pub fn send(&self, frame: TunnelFrame) {
        if !self.is_connected() {
            return;
        }
        // Once per interval, not once per frame: a peer that has stopped
        // reading would otherwise have every relayed frame flood the log.
        if self.egress.push(frame) && self.note_overflow(Instant::now()) {
            tracing::warn!(
                iface = %self.name,
                "egress queue full; frames to this interface are being dropped"
            );
        }
    }

    fn note_overflow(&self, now: Instant) -> bool {
        let mut last = self.last_overflow_warning.lock().expect("warning lock");
        let due = last
            .is_none_or(|last| now.saturating_duration_since(last) >= OVERFLOW_WARNING_INTERVAL);
        if due {
            *last = Some(now);
        }
        due
    }
}

pub struct Interfaces {
    pub all: Vec<Arc<Interface>>,
    /// The server's own radio, when it has one.
    pub radio: Option<InterfaceId>,
    /// The server's LAN membership, when it has one.
    pub lan: Option<InterfaceId>,
}

impl Interfaces {
    pub fn build(config: &ServerConfig) -> Self {
        let max_age = Duration::from_secs(config.tunnel.max_frame_age_secs);
        let depth = config.tunnel.queue_depth;
        let mut all: Vec<Arc<Interface>> = Vec::new();

        let radio = (!config.radio.is_none()).then(|| {
            all.push(Arc::new(Interface {
                id: 0,
                name: RADIO_INTERFACE.to_string(),
                egress: Arc::new(TunnelQueue::new(depth, max_age)),
                kind: InterfaceKind::Radio,
                // Always up: the relay re-opens a failed device on its
                // own, and the bounded, staleness-dropped queue holds
                // what little accrues in the meantime.
                connected: AtomicBool::new(true),
                last_overflow_warning: Mutex::new(None),
            }));
            0
        });

        let lan = config.lan.is_some().then(|| {
            let id = all.len();
            all.push(Arc::new(Interface {
                id,
                name: LAN_INTERFACE.to_string(),
                egress: Arc::new(TunnelQueue::new(depth, max_age)),
                kind: InterfaceKind::Lan,
                // Always up, like the radio: the relay rejoins on its own.
                connected: AtomicBool::new(true),
                last_overflow_warning: Mutex::new(None),
            }));
            id
        });

        for (index, client) in config.clients.iter().enumerate() {
            all.push(Arc::new(Interface {
                id: all.len(),
                name: client.name.clone(),
                egress: Arc::new(TunnelQueue::new(depth, max_age)),
                kind: InterfaceKind::Client(index),
                connected: AtomicBool::new(false),
                last_overflow_warning: Mutex::new(None),
            }));
        }

        for (index, host) in config.hosts.iter().enumerate() {
            all.push(Arc::new(Interface {
                id: all.len(),
                name: host.name.clone(),
                egress: Arc::new(TunnelQueue::new(depth, max_age)),
                kind: InterfaceKind::Host(index),
                connected: AtomicBool::new(false),
                last_overflow_warning: Mutex::new(None),
            }));
        }

        Self { all, radio, lan }
    }

    pub fn get(&self, id: InterfaceId) -> &Arc<Interface> {
        &self.all[id]
    }

    pub fn by_client(&self, client: usize) -> Option<&Arc<Interface>> {
        self.all
            .iter()
            .find(|iface| iface.kind == InterfaceKind::Client(client))
    }

    pub fn by_host(&self, host: usize) -> Option<&Arc<Interface>> {
        self.all
            .iter()
            .find(|iface| iface.kind == InterfaceKind::Host(host))
    }

    pub fn name(&self, id: InterfaceId) -> &str {
        &self.all[id].name
    }
}

/// A frame that arrived, and where from.
pub struct Ingress {
    pub iface: InterfaceId,
    pub frame: TunnelFrame,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_egress_queue_is_mentioned_once_per_interval() {
        let iface = Interface {
            id: 0,
            name: "peer".to_string(),
            egress: Arc::new(TunnelQueue::new(1, Duration::from_secs(5))),
            kind: InterfaceKind::Client(0),
            connected: AtomicBool::new(true),
            last_overflow_warning: Mutex::new(None),
        };
        let start = Instant::now();
        assert!(iface.note_overflow(start));
        assert!(!iface.note_overflow(start + Duration::from_secs(1)));
        assert!(!iface.note_overflow(start + Duration::from_secs(59)));
        assert!(iface.note_overflow(start + OVERFLOW_WARNING_INTERVAL));

        // The throttle is on the log line only; every overflow still
        // drops the oldest frame and is counted for the report.
        for _ in 0..4 {
            iface.send(TunnelFrame::new(vec![1], Vec::new()));
        }
        assert_eq!(iface.egress.dropped(), (3, 0));
    }
}
