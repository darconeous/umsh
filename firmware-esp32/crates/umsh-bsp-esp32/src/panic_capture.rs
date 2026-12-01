//! Panic capture into RTC fast RAM—the ESP32 analog of the nRF BSP's
//! `panic_persist`: the panic message survives the ensuing software reset
//! and is reported on the next boot over UART0.
//!
//! The same record carries a watchdog capture: where the RTC watchdog's
//! first stage found the CPU, written by [`record_watchdog`] from the
//! stage's interrupt before the second stage resets the system.
//!
//! With the `panic-handler` feature enabled this module also installs the
//! `#[panic_handler]`: print the panic over UART0, record it, then software
//! reset so the RWDT never has to fire for a Rust-level panic. Exactly one
//! crate in a firmware image may provide the handler, so firmware that wants
//! a different handler leaves the feature off.

use core::fmt::Write;

/// Capacity of the persisted message; longer panics are truncated.
pub const MSG_CAPACITY: usize = 256;

const MAGIC: u32 = 0x554d_5350; // "UMSP"
const WATCHDOG_MAGIC: u32 = 0x554d_5357; // "UMSW"

/// What ended the previous boot, as its record says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A Rust panic; the message is the panic's.
    Panic,
    /// The RTC watchdog; the message is where its first stage found the
    /// CPU.
    Watchdog,
}

#[repr(C)]
struct PanicRecord {
    magic: u32,
    len: u32,
    msg: [u8; MSG_CAPACITY],
}

// Safety: plain-old-data with no padding-dependent invariants; any bit
// pattern is handled (magic mismatch just reads as "no record").
unsafe impl esp_hal::Persistable for PanicRecord {}

#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut PANIC_RECORD: PanicRecord = PanicRecord {
    magic: 0,
    len: 0,
    msg: [0; MSG_CAPACITY],
};

struct RecordWriter(&'static mut PanicRecord);

impl Write for RecordWriter {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let len = self.0.len as usize;
        let take = usize::min(MSG_CAPACITY - len, s.len());
        self.0.msg[len..len + take].copy_from_slice(&s.as_bytes()[..take]);
        self.0.len = (len + take) as u32;
        Ok(())
    }
}

/// Record a panic message for retrieval after reset. Truncates at
/// [`MSG_CAPACITY`] bytes.
pub fn record(info: &core::panic::PanicInfo<'_>) {
    let record = unsafe { &mut *&raw mut PANIC_RECORD };
    record.magic = 0;
    record.len = 0;
    let mut writer = RecordWriter(record);
    let _ = write!(writer, "{info}");
    unsafe { &mut *&raw mut PANIC_RECORD }.magic = MAGIC;
}

/// Record where the RTC watchdog's first stage found the CPU: the
/// interrupted PC and stack pointer, then the return addresses the
/// windowed-ABI frame chain gives. Called from that stage's interrupt with
/// the interrupted context; the second stage resets the system after it.
///
/// Every address read is checked against internal data RAM first, so a
/// corrupt frame chain ends the walk rather than faulting the handler.
pub fn record_watchdog(frame: &esp_hal::trapframe::TrapFrame) {
    let record = unsafe { &mut *&raw mut PANIC_RECORD };
    record.magic = 0;
    record.len = 0;
    let mut writer = RecordWriter(record);
    let _ = write!(
        writer,
        "watchdog pc={:#010x} sp={:#010x} bt:",
        frame.PC, frame.A1
    );
    // The interrupted function's own return address is still in A0; each
    // frame's caller is in the base save area below its stack pointer,
    // which the exception entry spilled.
    let mut caller = frame.A0;
    let mut sp = frame.A1;
    for _ in 0..BACKTRACE_DEPTH {
        if caller == 0 {
            break;
        }
        let _ = write!(writer, " {:#010x}", call_site(caller));
        if !in_data_ram(sp.wrapping_sub(16)) {
            break;
        }
        // SAFETY: the address was just checked against internal data RAM.
        let next_caller = unsafe { ((sp - 16) as *const u32).read_volatile() };
        let next_sp = unsafe { ((sp - 12) as *const u32).read_volatile() };
        if next_sp <= sp || !in_data_ram(next_sp) {
            break;
        }
        caller = next_caller;
        sp = next_sp;
    }
    unsafe { &mut *&raw mut PANIC_RECORD }.magic = WATCHDOG_MAGIC;
}

/// Callers the watchdog record names; with the PC and stack pointer this
/// fills the first 128 bytes, which is what the device reports.
const BACKTRACE_DEPTH: usize = 7;

/// A windowed return address as the instruction address of its call: the
/// top two bits carry the window increment, not the address, and the call
/// itself is the three-byte instruction before the return point.
fn call_site(return_address: u32) -> u32 {
    ((return_address & 0x3fff_ffff) | 0x4000_0000).wrapping_sub(3)
}

/// Internal SRAM on the data bus, where every task stack lives.
fn in_data_ram(address: u32) -> bool {
    #[cfg(feature = "esp32s3")]
    let range = 0x3fc8_8000..0x3fd0_0000;
    #[cfg(feature = "esp32")]
    let range = 0x3ffa_e000..0x4000_0000;
    address % 4 == 0 && range.contains(&address)
}

/// A captured record from the previous boot.
pub struct Record<'a> {
    pub kind: Kind,
    pub message: &'a str,
}

/// If the previous boot ended in a captured panic or watchdog, copy its
/// message into `buf` and return it. The record is consumed either way.
pub fn take(buf: &mut [u8; MSG_CAPACITY]) -> Option<Record<'_>> {
    let record = unsafe { &mut *&raw mut PANIC_RECORD };
    let kind = match record.magic {
        MAGIC => Kind::Panic,
        WATCHDOG_MAGIC => Kind::Watchdog,
        _ => return None,
    };
    record.magic = 0;
    let len = usize::min(record.len as usize, MSG_CAPACITY);
    buf[..len].copy_from_slice(&record.msg[..len]);
    // Truncation can split a UTF-8 sequence; degrade gracefully.
    let message = match core::str::from_utf8(&buf[..len]) {
        Ok(msg) => msg,
        Err(e) => core::str::from_utf8(&buf[..e.valid_up_to()]).ok()?,
    };
    Some(Record { kind, message })
}

#[cfg(feature = "panic-handler")]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    esp_println::println!("\n*** panic: {info}");
    record(info);
    // Let the UART FIFO drain before resetting, or the tail of the message
    // is lost (~1 ms at 115200 baud per 12 bytes; be generous).
    let deadline = esp_hal::time::Instant::now() + esp_hal::time::Duration::from_millis(50);
    while esp_hal::time::Instant::now() < deadline {}
    esp_hal::system::software_reset()
}
