//! A sampling profiler for the spike's frames, run on the second core.
//!
//! The ESP32-S3's debug assist records the program counter core 0 is at.
//! Core 1, otherwise unused, reads it every [`PERIOD`] cycles and counts
//! it in a table by its 16-byte bucket, tagged with the stage of the frame
//! core 0 is in. Core 1 runs only inside a stage: it is parked otherwise, so
//! that core 0 can read the table without a lock. A flash write inside a
//! stage (the autopilot's step opening a chat writes its record) parks it
//! for the write: this image's flash driver parks the other core rather
//! than refuse.
//!
//! Stages cover only work done without awaiting (the autopilot's step, a
//! frame's layout and paint), so every sample is core 0 doing that work.
//! The table is dumped as `pf` lines after each frame and before each
//! autopilot step, under the phase the samples were taken in; the host
//! symbolizes them against the ELF.
//!
//! The table and core 1's stack come out of the main stack, which has what
//! internal RAM the statics leave: keep them small.
use super::*;
use core::cell::Cell;
use core::sync::atomic::{AtomicU32, Ordering};
use critical_section::Mutex;
use esp_hal::peripherals::{ASSIST_DEBUG, CPU_CTRL};
use esp_hal::system::{Cpu, CpuControl, Stack};
use static_cell::StaticCell;

/// Cycles between samples: 100 kHz at 240 MHz.
const PERIOD: u32 = 2400;
/// Slots in the table, a power of two; past the table's probe limit a
/// sample is counted as dropped.
const SLOTS: usize = 1024;
const PROBES: usize = 32;
/// Entries per `pf` line: what fits a 64-byte debug line.
const PER_LINE: usize = 3;

/// The stage core 0 is in. Its two bits replace the program counter's top
/// two, which are always `01`.
#[derive(Clone, Copy)]
pub(super) enum Tag {
    /// A frame Buoyant laid out or painted.
    Buoyant = 0,
    /// The autopilot's step: an input applied, and the screen built.
    Step = 1,
    /// A frame the engine laid out.
    Layout = 2,
    /// A frame the engine painted.
    Paint = 3,
}

static TAG: AtomicU32 = AtomicU32::new(0);
/// The autopilot's phase, and whether the engine may draw in it.
static LABEL: Mutex<Cell<(&str, bool)>> = Mutex::new(Cell::new(("start", false)));
static DROPPED: AtomicU32 = AtomicU32::new(0);

/// Program counters, tagged, and their counts. Written by core 1 while it
/// runs, read and cleared by core 0 while it is parked.
struct Table {
    key: [u32; SLOTS],
    count: [u32; SLOTS],
}

struct Shared(core::cell::UnsafeCell<Table>);
// SAFETY: only one core touches the table at a time: core 1 while it
// runs, core 0 while core 1 is parked.
unsafe impl Sync for Shared {}

static TABLE: Shared = Shared(core::cell::UnsafeCell::new(Table {
    key: [0; SLOTS],
    count: [0; SLOTS],
}));

/// Starts core 1 sampling, and parks it until the first stage.
pub(super) fn start() {
    let regs = ASSIST_DEBUG::regs().cpu(0);
    regs.rcd_pdebugenable()
        .write(|w| w.rcd_pdebugenable().set_bit());
    regs.rcd_recording().write(|w| w.rcd_recording().set_bit());
    static STACK: StaticCell<Stack<1024>> = StaticCell::new();
    let stack = STACK.init(Stack::new());
    // SAFETY: the profiler is the only user of the second core.
    let mut cpu = CpuControl::new(unsafe { CPU_CTRL::steal() });
    match cpu.start_app_core(stack, || sample()) {
        // Never dropped: dropping it parks the core, which `end` does.
        Ok(guard) => core::mem::forget(guard),
        Err(_) => debug_log(format_args!("pf no core 1")),
    }
    end();
}

/// What the samples taken from now on are dumped under.
pub(super) fn label(phase: &'static str, engine: bool) {
    critical_section::with(|cs| LABEL.borrow(cs).set((phase, engine)));
}

/// Core 0 enters `tag`: core 1 samples it until [`end`].
#[inline(never)]
pub(super) fn begin(tag: Tag) {
    TAG.store(tag as u32, Ordering::Release);
    // SAFETY: core 1 runs only the sampler.
    unsafe { CpuControl::new(CPU_CTRL::steal()) }.unpark_core(Cpu::AppCpu);
}

/// Core 0 leaves its stage.
#[inline(never)]
pub(super) fn end() {
    // SAFETY: this runs on core 0, and parks core 1.
    unsafe { CpuControl::new(CPU_CTRL::steal()).park_core(Cpu::AppCpu) };
    TAG.store(0, Ordering::Release);
}

/// Core 1: reads core 0's program counter every [`PERIOD`] cycles, from
/// RAM so that it never competes with core 0 for the flash cache.
#[esp_hal::ram]
fn sample() {
    let pc = ASSIST_DEBUG::regs().cpu(0).rcd_pdebugpc();
    // SAFETY: core 0 reads the table only while this core is parked.
    let table = unsafe { &mut *TABLE.0.get() };
    let mut next = esp_hal::xtensa_lx::timer::get_cycle_count();
    loop {
        let key = (pc.read().bits() & 0x3fff_fff0) | (TAG.load(Ordering::Relaxed) << 30);
        let mut slot = (key.wrapping_mul(0x9e37_79b1) >> 22) as usize;
        let mut probes = 0;
        loop {
            let held = table.key[slot];
            if held == key {
                table.count[slot] += 1;
                break;
            }
            if held == 0 {
                table.key[slot] = key;
                table.count[slot] = 1;
                break;
            }
            probes += 1;
            if probes == PROBES {
                DROPPED.fetch_add(1, Ordering::Relaxed);
                break;
            }
            slot = (slot + 1) & (SLOTS - 1);
        }
        next = next.wrapping_add(PERIOD);
        let late = esp_hal::xtensa_lx::timer::get_cycle_count().wrapping_sub(next) as i32;
        if late > 0 {
            // Parked since the last sample: start the period again rather
            // than sample in a burst to catch up.
            next = esp_hal::xtensa_lx::timer::get_cycle_count().wrapping_add(PERIOD);
        }
        while (esp_hal::xtensa_lx::timer::get_cycle_count().wrapping_sub(next) as i32) < 0 {}
    }
}

/// Logs the table as `pf` lines under its [`label`], then clears it. Core 1
/// is parked: no stage spans an await.
pub(super) async fn dump() {
    let (phase, engine) = critical_section::with(|cs| LABEL.borrow(cs).get());
    let mut samples = 0u32;
    let mut entries = 0usize;
    let mut line = heapless::String::<48>::new();
    let mut in_line = 0;
    let mut from = 0;
    while let Some((next, key, count)) = take(from) {
        from = next;
        samples += count;
        entries += 1;
        if in_line == 0 {
            line.clear();
            let _ = line.push('p');
        }
        let _ = write!(line, " {key:08x}:{count:x}");
        in_line += 1;
        if in_line == PER_LINE {
            emit(&line).await;
            in_line = 0;
        }
    }
    if in_line != 0 {
        emit(&line).await;
    }
    if entries == 0 {
        return;
    }
    let dropped = DROPPED.swap(0, Ordering::Relaxed);
    emit_args(format_args!(
        "pf {phase} e={} n={samples} k={entries} x={dropped}",
        u8::from(engine)
    ))
    .await;
}

/// Takes the first entry at or after slot `from` out of the table: the
/// slot after it, its key, and its count. Out of line: inlined into the
/// interface's loop, the table's size trips the Xtensa back end.
#[inline(never)]
fn take(from: usize) -> Option<(usize, u32, u32)> {
    // SAFETY: core 1 is parked between stages.
    let table = unsafe { &mut *TABLE.0.get() };
    let slot = (from..SLOTS).find(|&slot| table.key[slot] != 0)?;
    let taken = (slot + 1, table.key[slot], table.count[slot]);
    table.key[slot] = 0;
    table.count[slot] = 0;
    Some(taken)
}

async fn emit(line: &str) {
    emit_args(format_args!("{line}")).await;
}

/// Logs a line once the debug queue has room for it, so none is dropped.
async fn emit_args(args: core::fmt::Arguments<'_>) {
    while crate::debug_room() == 0 {
        Timer::after(Duration::from_millis(1)).await;
    }
    debug_log(args);
}
