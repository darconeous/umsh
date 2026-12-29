# SX1262 RX duty cycle: bench findings

**Status: on by default** on every board with an SX1262 or LR11xx.
`PROP_PHY_DUTY_CYCLED_RX` turns it off (`umshctl phy duty-cycled-rx off`). The
SX1276 in the Heltec V2 cannot duty-cycle, and there the property reads false.
The mode has been measured on two boards at SF10/500 kHz: the SX1262 T-LoRa
Pager, and briefly the LR1110 T1000-E.

**The verdict: preamble duty cycling works when the receiver is configured for
the sender's preamble length.** UMSH transmits 32 preamble symbols. With the
receiver set to 8, duty-cycled RX lost 11% of unretried pings. With it set to
32, and the same listening windows, it lost 0.6%, against 1% for continuous RX
over the same path.

A campaign on 2026-08-30 measured the mode at 8 only and blamed false preamble
detections, an intrinsic fault of the chip. That was wrong. [The August
campaign](#the-august-campaign) says what its measurements still show.

It also saves real power: an SX1262 T-LoRa Pager draws 9 mA with it, against
13 mA without. See [Power](#power).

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

### Detections with no frame

A detection stops the SX1262's timer, so when no frame follows, the chip stays
in RX instead of returning to its cycle. At the edge of range the Pager logged
such detections and then went as long as 36 seconds without restarting RX. It
was not deaf: it went on detecting preambles. It was not sleeping either. The
runner therefore restarts duty-cycled RX once the longest possible frame has
had time to arrive.

### Traffic pauses the duty cycle

Every loss measurement in this document was made on a quiet channel, before the
pauses described here existed. On a busy channel the windows have two weaknesses
that continuous RX does not:

- They spend the whole preamble on sleep. One window must hold 8 clear symbols,
  so a collision that spoils part of a preamble is more likely to lose the frame.
- They can detect a preamble as late as its end. Until then nothing stops a
  queued transmit from interrupting reception for its channel check, which may
  leave too little of the preamble to detect again.

These are inferred from the window sizes, not observed. The runner therefore
listens continuously for a while after traffic. The latest time to resume
applies, and never while a frame may be arriving:

| After | Continuous for |
|---|---|
| A transmit | 5 s or 5 maximum-length frames, whichever is longer |
| A transmit refused by a busy channel | the same |
| A reception, whether or not its CRC passes | 2 maximum-length frames |

A detection with no frame does not count, or noise at the edge of range could
keep the radio awake.

This costs power in proportion to the traffic, and a transmit costs more than a
reception. These are the shares of the saving given up at SF10/500 kHz, with
frames arriving at random:

| Frames a minute | Only heard | Each one acknowledged or forwarded |
|---|---|---|
| 6 | 12% | 39% |
| 12 | 22% | 63% |

The shares are calculated. A slower modulation gives up more, because the pause
after a reception grows with the longest frame: at SF8/62.5 kHz with 4/8 coding,
37% for 6 frames a minute that are only heard.

### Power

The SX1262 T-LoRa Pager's own fuel gauge, reading the current of the whole
device:

| Receive mode | Current |
|---|---|
| Continuous | 13 mA |
| Duty-cycled | 9 mA |

That is 31% less, or about 1.4 times the battery life at that load. It was
measured before traffic paused the duty cycle.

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
  stalls in each capture. See [Detections with no
  frame](#detections-with-no-frame).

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

- **A congested channel.** Neither the loss there nor what the pauses recover
  has been measured. See [Traffic pauses the duty
  cycle](#traffic-pauses-the-duty-cycle).
- **Power on other boards.** Only the SX1262 Pager has been measured. An LR11xx
  sleeps for less of each cycle, so it should save less.
- **Senders with short preambles.** The windows assume 32 symbols. MeshCore
  sends 16 at SF9–SF12, and duty-cycled RX would miss many of those frames.
  Turn the property off on a device that has to hear them, such as a repeater
  forwarding MeshCore traffic.
- **Other modulations and boards.** Nothing but SF10/500 kHz has been measured.
- **LR11xx at weak signal.** It has been tested at one strong signal only. See
  [The LR11xx](#the-lr11xx).

## The LR11xx

`SetRxDutyCycle` works the same way on the LR1110 and LR1121, with three
differences that matter. `RadioProfile` carries them as a `DutyCycleTiming`, so
a T-LoRa Pager gets the sizing for the radio it was built with. The source is
the LR1121 user manual (§7.2.6) and Semtech's own driver, SWDR001.

- **Its timer counts steps of 1/32768 s**, not 15.625 µs. lora-phy's
  `DutyCycleParams` are in 15.625 µs units for every chip, and the LR11xx driver
  converts them.
- **Nothing stops the restarted timer on a detection.** The manual says
  `StopTimeoutOnPreamble` has no effect in this mode. After detecting a
  preamble the chip gives up at `2·rxPeriod + sleepPeriod`, so a whole preamble
  and header must fit in that. The SX1262's windows allow 65.6 ms at SF10/500
  kHz, and a preamble and header take about 90 ms.
- **lora-phy gives its TCXO 10 ms to start**, not 5. That falls between the
  sleep and the window, as on the SX1262. The manual does not say so, but the
  BUSY line does.

At SF10/500 kHz that makes the window 40.3 ms and the sleep 15.6 ms: asleep
about 23% of the time, against the SX1262's 42%. Where 13 symbols are shorter
than the 11 ms wake-up, as at SF7/250 kHz, it falls back to continuous RX.

On a T1000-E, BUSY was high for 26.7 ms and low for 40.9 ms in every idle cycle:
the 15.6 ms sleep, the whole 11 ms wake-up, and the window. That confirms the
sizing, and that the chip sleeps.

Echo pings through one bridge, heard at about −31 dBm. The long ones carry 200
octets of data, close to the largest frame, and are on the air for several times
the 96 ms of the restarted timer:

| Receive mode | Echo data | Requests heard | Pings lost |
|---|---|---|---|
| Continuous | 200 octets | not counted | 2 of 50 |
| Duty-cycled | 200 octets | 49 of 50 | 1 of 50 |
| Duty-cycled | 8 octets | 50 of 50 | 0 of 50 |

So the restarted timer does not cut off a frame whose header has arrived, which
the manual leaves unsaid.

Not settled:

- **What follows when the restarted timer runs out** on a preamble with no
  header. The manual's figure shows the chip going back to sleep. Zephyr's
  driver says it drops to standby. Either way the runner restarts RX, as it
  does after any detection with no frame.
- **Whether the longer window is needed.** Windows sized as for the SX1262 would
  sleep more, and have not been tried.

## Measuring it again

- Build with `rx-irq-stats` to log the counts, and set
  `PROP_PHY_DUTY_CYCLED_RX` for the mode.
- Keep the pauses out of the way. A device that answers a ping then listens
  continuously for 5 s or 5 maximum-length frames, whichever is longer, so at
  `umshctl ping`'s default interval of 3 s only the first ping meets a
  duty-cycled receiver. Pass a longer one, such as `--interval 8` at SF10/500
  kHz, and keep other traffic off the channel. Ping toward the device under
  test, not from it: it always hears the reply to its own ping during a pause.
- To see what the pauses are worth on a busy channel, compare three modes:
  continuous, duty-cycled without pauses, and duty-cycled with them.
- Compare modes inside one run when the signal is weak. Noise drifts by more
  than the difference being measured.
- For a direct path, use `umshctl ping --route <repeater key> --flood-hops 0`.
  `--flood-hops 1` alone still follows a learned route, and another repeater may
  carry the ping.
- Count loss, not function. The ESP32 boards shipped the mode at 8 for a time
  and passed a check that they received.
