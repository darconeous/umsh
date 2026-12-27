# SX1262 RX duty cycle: bench findings

**Status: off by default.** Every board runs `RxStrategy::Continuous`. The
ESP32 images can be built with `rx-duty-cycle` to measure the mode; the nRF52
images cannot yet. It has been measured on one board, the SX1262 T-LoRa Pager,
at SF10/500 kHz.

**The verdict: preamble duty cycling works when the receiver is configured for
the sender's preamble length.** UMSH transmits 32 preamble symbols. With the
receiver set to 8, duty-cycled RX lost 11% of unretried pings. With it set to
32, and the same listening windows, it lost 0.6%, against 1% for continuous RX
over the same path.

A campaign on 2026-08-30 measured the mode at 8 only and blamed false preamble
detections, an intrinsic fault of the chip. That was wrong. [The August
campaign](#the-august-campaign) says what its measurements still show.

What is not known yet is how much power the mode saves. See [What is
open](#what-is-open).

## Why we want it

Continuous RX with the TCXO and `rx_boost` is estimated at 5–10 mA, the
dominant load on every board without a hard power switch. In duty-cycle mode
the chip's own sequencer sleeps between short listening windows, sized to catch
a 32-symbol transmit preamble. The sender does not need to know.

## How the mode works

`SetRxDutyCycle(rxPeriod, sleepPeriod)` puts the chip in a loop: listen, sleep,
repeat. Both periods are in units of 15.625 µs. Detecting a preamble breaks the
loop. The chip stays awake for the rest of the frame, because lora-phy sets
`SetStopRxTimerOnPreamble`.

Two separate numbers are easily confused, and confusing them was the August
mistake:

- **The receiver's preamble length**, a packet parameter
  (`RX_PREAMBLE_SYMBOLS`, 32). The chip restarts its detection periodically, by
  this length. The datasheet (§6.1.1.1) wants it equal to the sender's, or the
  longest expected where senders vary.
- **The symbols needed for a detection** (`detect_symbols`, 8). This only sizes
  the windows.

`duty_cycle_rx_mode` sizes them so that a preamble starting at any moment puts 8
symbols inside one window:

```
listen = detect + 1 + 2 settle                  = 11 symbols
deaf   = preamble − 2·detect − 1 − 2 settle     = 13 symbols
sleep  = deaf − 6 ms of waking
```

The 6 ms is the TCXO's 5 ms start-up, which the chip adds between sleeping and
listening, and about 1 ms to restore its context and lock the PLL (§13.1.7). It
is deaf time that the sleep timer does not count.

At SF10/500 kHz a symbol is 2.048 ms, so the chip listens for 22.5 ms and sleeps
for 20.6 ms, about 42% of the time. That share is calculated, not measured.

## Evidence

### A receiver set short detects one preamble repeatedly

`rx-irq-stats` counts the IRQs each frame raises. lora-phy reports a preamble
detection and a valid header alike, so a preamble detected once gives two. All
of these are continuous RX against a 32-symbol preamble at SF10/500 kHz:

| Chip | Receiver set to | IRQs per frame | Detections per preamble |
|---|---|---|---|
| SX1262 | 8 | 4, in 125 of 133 frames | 3 |
| SX1262 | 32 | 2, in 118 of 120 frames | 1 |
| LR1110 | 16 | 3, in 211 of 212 frames | 2 |
| LR1110 | 32 | 2, in 112 of 112 frames | 1 |

### Loss, at full signal

`umshctl ping --lan --echo` from a LAN host, through one bridge's radio to the
Pager. Nothing retries an unanswered echo, and a loss on either leg counts.

| Receive mode | Receiver set to | Pings lost |
|---|---|---|
| Continuous | 32 | 2 of 200 (1%) |
| Duty-cycled | 32 | 2 of 312 (0.6%) |
| Duty-cycled | 8 | 22 of 200 (11%), five in a row once |

Both duty-cycled rows used the same windows, so the preamble length alone made
the difference. The Pager heard 183 of the 200 requests at 8, and 311 of 312 at
32.

### Weak signals

With the bridge at its lowest power the Pager heard it at about −98 dBm, SNR −5
to +4.5 dB. Duty-cycled, it heard 200 of 200 requests; continuous, 199 of 200.

At the edge of range, with the Pager shielded by metal, the noise moved
reception by many dB within minutes, so separate runs for each mode could not
be compared. A bench build switched modes every 10 seconds instead:

| Bridge power | Continuous, heard | Duty-cycled, heard |
|---|---|---|
| −1 dBm | 37 of 44 | 36 of 41 |
| −2 dBm | 39 of 41 | 43 of 44 |
| −3 dBm | 14 of 42 | 11 of 50 |
| −4 dBm | 34 of 41 | 35 of 43 |
| Total | 124 of 168 | 125 of 178 |

Compared within each power, duty cycling heard 1.8 points fewer, ±7.5 (95%).
That rules out a large penalty, not a small one.

## The August campaign

The campaign ran on a Wio Tracker L1 with the receiver set to 8 throughout, and
windows that did not allow for all of the waking time. It lost 5–15% of pings at
first and 1–2% at best, and the mode was withdrawn.

**What it got wrong.** It counted 314 preamble detections against 119 headers in
one capture and 401 against 157 in another, and read the surplus as false
detections. That is 2.6 per frame, and a receiver set to 8 detects each real
preamble about three times. Repeats account for the surplus without any false
detections. The 1–2% it called structural was not: at 32 the mode loses no more
than continuous RX does.

**What it measured that still stands**, though only at 8:

- **`SetStopRxTimerOnPreamble` must stay on.** §13.1.7 says a detection
  restarts the timer at `2·rxPeriod + sleepPeriod`. With stop-on-preamble
  cleared, a valid header did not stop that timer, and its expiry raised no
  IRQ: the chip abandoned the frame partway through the payload, silently.
- **Growing the window to meet the §13.1.7 deadline did not help.** With
  stop-on-preamble set, the timer the deadline refers to does not run.
- **`SetLoRaSymbNumTimeout` cannot validate detections.** Set to 8, it lost
  nearly every frame.
- **A detection with no header leaves the chip waiting** until the host restarts
  RX. A supervisor that restarted it after about 110 ms rescued 5 or 6 such
  stalls in each capture. The present code has no supervisor. At full signal,
  duty-cycled at 32, 188 frames went by without one. At the edge of range both
  modes logged detections that no frame followed.

How the short setting turned into lost frames is inferred, not observed: a
restarted detection late in the preamble may leave the chip hunting for a sync
word that has already gone by.

## What other projects do

- **RadioLib** refuses to set up duty cycling when the sender's preamble is
  longer than the receiver's (`PhysicalLayer::calculateRxDutyCycle`). That is
  the rule August broke.
- **Meshtastic** calls RadioLib's `startReceiveDutyCycleAuto`, but a 16-symbol
  preamble leaves zero sleep at the default 8 symbols, so it falls back to
  continuous RX.
- **MeshCore** mainline is continuous only.

## What is open

- **Power.** The current has not been measured in either mode. That would also
  confirm directly that the chip sleeps. Until then the saving is an estimate,
  and it is the only reason to have the mode.
- **Senders with short preambles.** The windows assume 32 symbols. MeshCore
  sends 16 at SF9–SF12, and duty-cycled RX would miss many of those frames.
  Continuous RX has no such dependency.
- **Other modulations and boards.** Nothing but SF10/500 kHz on the Pager has
  been measured.
- **Stalls.** A detection with no frame after it could leave the chip awake, and
  perhaps deaf, until something restarts RX. How long that lasts at 32 has not
  been measured. Watch the `orphan` count in longer runs before deciding against
  a supervisor.
- **LR11xx: do not enable it.** lora-phy's LR11xx driver reads the two periods
  as milliseconds, while `duty_cycle_rx_mode` gives 15.625 µs units, so windows
  and sleeps come out 64 times too long. The driver also clears the LR11xx
  equivalent of stop-on-preamble. `rx-duty-cycle` does not guard against this
  on boards that may carry an LR11xx, the T-LoRa Pager among them.

## Measuring it again

- Build with `rx-irq-stats` to log the counts, and `rx-duty-cycle` for the mode.
- Compare modes inside one run when the signal is weak. Noise drifts by more
  than the difference being measured.
- For a direct path, use `umshctl ping --route <repeater key> --flood-hops 0`.
  `--flood-hops 1` alone still follows a learned route, and another repeater may
  carry the ping.
- Count loss, not function. The ESP32 boards shipped the mode at 8 for a time
  and passed a check that they received.
