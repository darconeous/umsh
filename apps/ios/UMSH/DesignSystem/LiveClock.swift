import SwiftUI

/// The time, kept current on a schedule, for content that reads it: what
/// `TimelineView` does, from a task instead.
///
/// Use it, not a `TimelineView`, for anything in a navigation bar or a
/// toolbar, in an inset or bar along a navigation bar, or at the root of a
/// navigation stack. A timeline there, once the bar is laid out for a
/// regular width, sends the bar and the timeline into a layout loop that
/// never settles and holds the main thread. This redraws only when the
/// time it carries changes, and its task ends when it leaves the screen.
struct LiveClock<Content: View>: View {
    private let cadence: LiveClockCadence
    private let content: (Date) -> Content
    @State private var now = Date.now

    init(_ cadence: LiveClockCadence, @ViewBuilder content: @escaping (Date) -> Content) {
        self.cadence = cadence
        self.content = content
    }

    var body: some View {
        content(now)
            .task(id: cadence) {
                while !Task.isCancelled {
                    now = .now
                    try? await Task.sleep(for: .seconds(cadence.wait(after: now)))
                }
            }
    }
}

/// How often a `LiveClock` advances.
enum LiveClockCadence: Hashable, Sendable {
    /// At the top of every minute, as `TimelineView(.everyMinute)`.
    case everyMinute
    /// Every so many seconds from when it appears.
    case every(seconds: TimeInterval)

    fileprivate func wait(after now: Date) -> TimeInterval {
        switch self {
        case .everyMinute:
            let next = Calendar.current.nextDate(
                after: now,
                matching: DateComponents(second: 0),
                matchingPolicy: .nextTime
            ) ?? now.addingTimeInterval(60)
            return next.timeIntervalSince(now)
        case let .every(seconds):
            return seconds
        }
    }
}
