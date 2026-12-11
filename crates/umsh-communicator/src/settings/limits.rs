//! The device's limits, as its own interface knows them.
//!
//! `PROP_LIMITS`, `PROP_LIMITS_PIN` and `PROP_DEV_ADMINS` are properties
//! like any other, written through the model. Entering the PIN, locking,
//! and admitting the peer a contact exchange just met are not: they are
//! in-process calls into the device's session, made through the port, and
//! the session tells how the limits then stand back through it
//! ([`LocalPort::take_limits`]).

use umsh_ulcp::ids::limits as level;
use umsh_ulcp_admin::{LimitsCall, LimitsView, LocalPort, Unlock as Entered};
use umsh_ux_communicator::model::{Limits, LimitsLevel, Unlock};

/// Longest PIN.
const PIN_MAX: usize = 8;

/// What the interface knows of the limits beyond their properties.
#[derive(Default)]
pub(super) struct LimitsState {
    /// How the session last told the limits stand.
    view: Option<LimitsView>,
    /// The number of the last PIN entry taken in.
    entry: Option<u16>,
    /// What the latest PIN entered came to, until taken.
    outcome: Option<Unlock>,
    /// When a PIN is checked again, on the node's clock.
    wait_until: Option<u64>,
    /// The peer the last contact exchange admitted, until the exchange
    /// closes or the device locks. Kept after the session spends it on a
    /// save, so that closing the exchange still clears one the session
    /// kept because that save was refused.
    admitted: Option<[u8; 32]>,
    /// Calls the port could not take when they were made, made again at
    /// the next pump, in this order.
    owed_relock: bool,
    owed_admission: Option<Option<[u8; 32]>>,
    owed_unlock: Option<OwedPin>,
}

/// A PIN the port could not take yet, cleared as it goes.
struct OwedPin {
    len: u8,
    digits: [u8; PIN_MAX],
}

impl Drop for OwedPin {
    fn drop(&mut self) {
        self.digits = [0; PIN_MAX];
        // Read, as far as the compiler knows, so the clearing stays.
        core::hint::black_box(&self.digits);
    }
}

impl LimitsState {
    /// How the limits stand, at `raw_level` as the model has it.
    pub(super) fn limits(&self, raw_level: Option<u8>) -> Option<Limits> {
        let raw = raw_level.or(self.view.map(|view| view.level))?;
        let level = match raw {
            level::OFF => LimitsLevel::Off,
            level::SETTINGS => LimitsLevel::Settings,
            _ => LimitsLevel::Supervised,
        };
        let view = self.view;
        Some(Limits {
            level,
            pin_set: view.is_some_and(|view| view.pin_set),
            unlocked: view.is_some_and(|view| view.unlocked),
        })
    }

    /// Whether the session has told how the limits stand: only one that
    /// enforces them does.
    pub(super) fn heard(&self) -> bool {
        self.view.is_some()
    }

    /// The level the session last told.
    pub(super) fn told_level(&self) -> Option<u8> {
        self.view.map(|view| view.level)
    }

    /// Takes in how the session says the limits stand, at `now_ms`.
    /// Returns whether that changed anything the interface shows.
    pub(super) fn told(&mut self, view: LimitsView, now_ms: u64) -> bool {
        if let Some(entry) = view.entry
            && self.entry != Some(entry.number)
        {
            self.entry = Some(entry.number);
            self.outcome = Some(match entry.outcome {
                Entered::Ok => Unlock::Ok,
                Entered::Wrong => Unlock::Wrong,
                Entered::Wait(s) => Unlock::Wait(s),
            });
            self.wait_until = (entry.wait_s > 0).then(|| now_ms + u64::from(entry.wait_s) * 1_000);
        }
        // Whatever the session admitted is spent once it locks again.
        if !view.unlocked && self.view.is_some_and(|was| was.unlocked) {
            self.admitted = None;
        }
        let changed = self.view != Some(view);
        self.view = Some(view);
        changed
    }

    /// Seconds until a PIN is checked again.
    pub(super) fn wait_s(&self, now_ms: u64) -> u32 {
        self.wait_until
            .map_or(0, |at| at.saturating_sub(now_ms).div_ceil(1_000) as u32)
    }

    /// Enters `pin` through `port`. The outcome when it is known here;
    /// otherwise the session's answer follows.
    pub(super) fn unlock<P: LocalPort>(
        &mut self,
        port: &mut P,
        pin: &str,
        now_ms: u64,
    ) -> Option<Unlock> {
        let wait = self.wait_s(now_ms);
        if wait > 0 {
            return Some(Unlock::Wait(wait));
        }
        // None this long is a PIN, so none can be right.
        if pin.len() > PIN_MAX {
            return Some(Unlock::Wrong);
        }
        self.outcome = None;
        let mut digits = [0; PIN_MAX];
        digits[..pin.len()].copy_from_slice(pin.as_bytes());
        self.owed_unlock = Some(OwedPin {
            len: pin.len() as u8,
            digits,
        });
        self.retry(port);
        None
    }

    /// What the latest PIN entered came to, once.
    pub(super) fn take_outcome(&mut self) -> Option<Unlock> {
        self.outcome.take()
    }

    /// The device locked.
    pub(super) fn relock<P: LocalPort>(&mut self, port: &mut P) {
        self.admitted = None;
        self.owed_unlock = None;
        self.outcome = None;
        // What a relock spends needs no clearing of its own.
        self.owed_admission = None;
        // Locked here at once: nothing the session has yet to hear of the
        // relock passes a gate here meanwhile.
        if let Some(view) = &mut self.view {
            view.unlocked = false;
        }
        self.owed_relock = true;
        self.retry(port);
    }

    /// A contact exchange in person completed with `peer`, or with `None`
    /// closed.
    pub(super) fn admit<P: LocalPort>(&mut self, port: &mut P, peer: Option<[u8; 32]>) {
        if peer.is_none() && self.admitted.is_none() && self.owed_admission.is_none() {
            return;
        }
        self.admitted = peer;
        self.owed_admission = Some(peer);
        self.retry(port);
    }

    /// Whether `peer` is the one a contact exchange just admitted.
    pub(super) fn admitted(&self, peer: &[u8; 32]) -> bool {
        self.admitted.as_ref() == Some(peer)
    }

    /// Makes the calls owed, until the port takes no more: a relock ahead
    /// of anything made after it, so that it never undoes them.
    pub(super) fn retry<P: LocalPort>(&mut self, port: &mut P) {
        if self.owed_relock {
            if port.limits(LimitsCall::Relock).is_err() {
                return;
            }
            self.owed_relock = false;
        }
        if let Some(peer) = self.owed_admission {
            let call = match peer {
                Some(peer) => LimitsCall::AdmitPeer(peer),
                None => LimitsCall::ClearAdmission,
            };
            if port.limits(call).is_err() {
                return;
            }
            self.owed_admission = None;
        }
        if let Some(pin) = &self.owed_unlock {
            let digits = &pin.digits[..usize::from(pin.len)];
            if port.limits(LimitsCall::Unlock(digits)).is_ok() {
                self.owed_unlock = None;
            }
        }
    }

    /// Takes in how the port says the limits stand. Returns whether
    /// anything the interface shows changed.
    pub(super) fn take<P: LocalPort>(&mut self, port: &mut P, now_ms: u64) -> bool {
        port.take_limits()
            .is_some_and(|view| self.told(view, now_ms))
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use umsh_ulcp_admin::{PortBusy, PortFrame};

    use super::*;

    /// A port that takes nothing while `busy`, and notes the calls it
    /// takes.
    #[derive(Default)]
    struct Port {
        busy: bool,
        taken: Vec<&'static str>,
    }

    impl LocalPort for Port {
        fn send(&mut self, _frame: &[u8]) -> Result<(), PortBusy> {
            Err(PortBusy)
        }

        fn receive(&mut self, _out: &mut [u8]) -> Option<PortFrame> {
            None
        }

        fn limits(&mut self, call: LimitsCall<'_>) -> Result<(), PortBusy> {
            if self.busy {
                return Err(PortBusy);
            }
            self.taken.push(match call {
                LimitsCall::Unlock(_) => "unlock",
                LimitsCall::Relock => "relock",
                LimitsCall::AdmitPeer(_) => "admit",
                LimitsCall::ClearAdmission => "clear",
            });
            Ok(())
        }
    }

    /// A relock the port could not take goes ahead of what follows it,
    /// so that it never undoes a PIN entered or a peer admitted after it.
    #[test]
    fn a_relock_owed_goes_first() {
        let mut state = LimitsState::default();
        let mut port = Port {
            busy: true,
            ..Port::default()
        };
        state.relock(&mut port);
        port.busy = false;
        assert_eq!(state.unlock(&mut port, "2468", 0), None);
        state.admit(&mut port, Some([1; 32]));
        assert_eq!(port.taken, ["relock", "unlock", "admit"]);

        port.busy = true;
        state.relock(&mut port);
        state.admit(&mut port, Some([2; 32]));
        port.busy = false;
        state.retry(&mut port);
        assert_eq!(port.taken[3..], ["relock", "admit"]);
        assert!(state.admitted(&[2; 32]));
    }
}
