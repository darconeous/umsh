//! The chat loop on the T-Deck.

const BOARD: &umsh_ux_communicator::board::Board = &umsh_ux_communicator::board::Board::TDECK;

include!("chat_loop/cases.rs");

/// The middle of what `key` names on screen, with focus left where it was.
fn middle_of(app: &mut impl Interface, key: FocusKey) -> (i16, i16) {
    let was = focus(app.state());
    app.focus(key);
    let area = app.focus_bounds().expect("the element is on screen");
    if let Some(was) = was {
        app.focus(was);
    }
    let x = area.origin.x + area.size.width as i32 / 2;
    let y = area.origin.y + area.size.height as i32 / 2;
    (x as i16, y as i16)
}

/// A tap anywhere on a code goes back: here, at the screen's far corner,
/// away from the code and its words.
#[test]
fn a_tap_anywhere_on_a_code_goes_back() {
    use input::TouchPhase::{Ended, Started};
    let mut app = app!();
    open_category(&mut app, keys::IDENTITY);
    turn_to(&mut app, keys::IDENTITY_CODE);
    run(&mut app, &[Input::Press]);
    assert!(matches!(
        app.state().screen(),
        Screen::Device {
            page: DevicePage::Share { .. },
            ..
        }
    ));
    let size = BOARD.metrics.size();
    let corner = (size.width as i16 - 4, size.height as i16 - 4);
    input::apply(&mut app, touch(Started, corner, tick(100)), tick(0));
    input::apply(&mut app, touch(Ended, corner, tick(50)), tick(0));
    assert_eq!(focus(app.state()), Some(keys::IDENTITY_CODE));
}

/// The back arrow, tapped while the name is being edited, leaves Identity
/// with the name as typed.
#[test]
fn identity_is_renamed_by_leaving_it_mid_edit() {
    use input::TouchPhase::{Ended, Started};
    let mut app = app!();
    open_category(&mut app, keys::IDENTITY);
    assert_eq!(focus(app.state()), Some(keys::IDENTITY_NAME));
    let before = app.state().status.device_name.chars().count();
    run(&mut app, &[Input::Press]);
    run(&mut app, &vec![Input::Backspace; before]);
    run(&mut app, &typed("Robin"));
    assert!(app.state().keyboard.active());
    let m = &BOARD.metrics;
    let at = (10, (m.strip + m.header / 2) as i16);
    apply_touch(&mut app, Started, at, tick(1000));
    apply_touch(&mut app, Ended, at, tick(100));
    assert_eq!(app.state().status.device_name.as_str(), "Robin");
    assert!(!app.state().keyboard.active());
    assert_eq!(focus(app.state()), Some(keys::IDENTITY));
}

/// Taps the back arrow at the head of a saved peer's or a group's page,
/// scrolled to its top.
fn tap_detail_arrow(app: &mut impl Interface) {
    use input::TouchPhase::{Ended, Started};
    /// The head's height: the arrow is centered down it.
    const HEAD: u32 = 62;
    let at = (10, (BOARD.metrics.strip + HEAD / 2) as i16);
    apply_touch(app, Started, at, tick(1000));
    apply_touch(app, Ended, at, tick(100));
}

/// The back arrow, tapped while a saved peer's alias is being edited,
/// leaves their page with the alias as typed.
#[test]
fn a_peer_is_aliased_by_leaving_their_page_mid_edit() {
    let mut app = app!();
    open_pat(&mut app);
    let Screen::Peer { peer, .. } = *app.state().screen() else {
        panic!("not on a peer");
    };
    turn_to(&mut app, keys::PEER_ALIAS);
    run(&mut app, &[Input::Press]);
    run(&mut app, &typed("Pat"));
    assert!(app.state().keyboard.active());
    tap_detail_arrow(&mut app);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(app.state().peer(peer).unwrap().name.as_str(), "Pat");
    assert!(!app.state().keyboard.active());
    assert_eq!(focus(app.state()), Some(keys::peer(peer)));
}

/// The back arrow, tapped while a group's name is being edited, leaves
/// its page with the group renamed as typed.
#[test]
fn a_group_is_renamed_by_leaving_its_page_mid_edit() {
    let mut app = app!();
    show_trail_crew(&mut app);
    turn_to(&mut app, keys::GROUP_NAME);
    run(&mut app, &[Input::Press]);
    run(&mut app, &[Input::Backspace; 10]);
    run(&mut app, &typed("Crew"));
    assert!(app.state().keyboard.active());
    tap_detail_arrow(&mut app);
    assert!(matches!(
        app.state().screen(),
        Screen::Device {
            page: DevicePage::Groups,
            ..
        }
    ));
    assert_eq!(app.state().chat(TRAIL_CREW).unwrap().name.as_str(), "Crew");
    assert!(!app.state().keyboard.active());
    assert_eq!(focus(app.state()), Some(keys::chat(TRAIL_CREW)));
}

/// A touch the panel reported at `at`.
fn touch(phase: input::TouchPhase, (x, y): (i16, i16), at: u64) -> Input {
    Input::Touch { phase, x, y, at }
}

/// A touch reported at `now`, and taken in at once, with the interface's
/// clock at `now`, as the board's loop sets it: the engine times a touch
/// by that clock.
fn apply_touch(app: &mut impl Interface, phase: input::TouchPhase, at: (i16, i16), now: u64) {
    app.set_time(std::time::Duration::from_millis(now));
    input::apply(app, touch(phase, at, now), now);
}

/// Lets go of whatever has had its time by `now`, with the interface's
/// clock at `now`, as the board's loop does: the engine's own hold is
/// timed by that clock.
fn expire(app: &mut impl Interface, now: u64) {
    app.set_time(std::time::Duration::from_millis(now));
    input::expire(app, now);
}

/// A downward stroke through a long history, as the panel reports it: 8 px
/// every 20 ms from `start`, then lifted `lift` ms after the last move.
fn stroke(start: u64, lift: u64) -> Vec<Input> {
    use input::TouchPhase::{Ended, Moved, Started};
    let (x, y) = (160, 60);
    let mut stroke = vec![touch(Started, (x, y), start)];
    for step in 1..=5 {
        stroke.push(touch(Moved, (x, y + 8 * step), start + 20 * step as u64));
    }
    stroke.push(touch(Ended, (x, y + 40), start + 100 + lift));
    stroke
}

/// Takes in each of `inputs` as the panel reports it, returning the time.
fn at_once(app: &mut impl Interface, inputs: Vec<Input>) -> u64 {
    let mut now = 0;
    for input in inputs {
        let Input::Touch { at, .. } = input else {
            unreachable!("a stroke is touches")
        };
        now = at;
        app.set_time(std::time::Duration::from_millis(now));
        input::apply(app, input, now);
    }
    now
}

/// Takes in all of `inputs` together at `now`, as after a slow frame.
fn all_at(app: &mut impl Interface, inputs: Vec<Input>, now: u64) -> u64 {
    app.set_time(std::time::Duration::from_millis(now));
    let mut queue = inputs.into_iter().peekable();
    while let Some(input) = queue.next() {
        input::apply_before(app, input, queue.peek(), now);
    }
    now
}

/// The message a tap lands on in a long history at `start`, once what
/// `take` takes in has come to rest.
fn landing<I: Interface>(
    mut app: I,
    start: u64,
    take: impl FnOnce(&mut I) -> u64,
) -> Option<FocusKey> {
    use input::TouchPhase::{Ended, Started};
    app.state_mut().open_chat(7);
    app.set_time(std::time::Duration::from_millis(start));
    app.finalize_view();
    let mut now = take(&mut app);
    for _ in 0..100 {
        now += 20;
        app.set_time(std::time::Duration::from_millis(now));
        input::expire(&mut app, now);
        app.finalize_view();
    }
    apply_touch(&mut app, Started, (160, 180), now + 20);
    apply_touch(&mut app, Ended, (160, 180), now + 40);
    focus(app.state())
}

#[test]
fn a_flick_taken_in_late_coasts_as_far_as_one_taken_in_at_once() {
    let start = 10_000;
    // Held still before lifting, it stops where the finger left it.
    let held = landing(app!(), start, |app| at_once(app, stroke(start, 200)));
    let flung = landing(app!(), start, |app| at_once(app, stroke(start, 0)));
    assert_ne!(flung, held, "a flick coasts on");
    // The whole flick queued behind a slow frame, and taken in together.
    let late = landing(app!(), start, |app| {
        all_at(app, stroke(start, 0), start + 250)
    });
    assert_eq!(late, flung);
}

#[test]
fn tapping_a_chat_opens_it() {
    use input::TouchPhase::{Ended, Started};
    let mut app = app!();
    let at = middle_of(&mut app, keys::chat(PAT));
    apply_touch(&mut app, Started, at, tick(1000));
    apply_touch(&mut app, Ended, at, tick(100));
    assert_in_conversation(app.state(), PAT);
}

#[test]
fn holding_a_finger_on_a_chat_opens_its_menu_and_lifting_it_does_not_open_it() {
    use input::TouchPhase::{Ended, Started};
    let mut app = app!();
    let at = middle_of(&mut app, keys::chat(PAT));
    apply_touch(&mut app, Started, at, tick(1000));
    let due = app
        .state()
        .next_deadline()
        .expect("a touch held has a deadline");
    expire(&mut app, tick(due - tick(0)));
    assert_eq!(chat_menu(app.state()), Some(ChatMenu::Open(PAT)));
    apply_touch(&mut app, Ended, at, tick(100));
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(chat_menu(app.state()), Some(ChatMenu::Open(PAT)));
}

#[test]
fn a_finger_that_moves_away_is_not_held() {
    use input::TouchPhase::{Moved, Started};
    let mut app = app!();
    let (x, y) = middle_of(&mut app, keys::chat(PAT));
    apply_touch(&mut app, Started, (x, y), tick(1000));
    apply_touch(&mut app, Moved, (x, y - 20), tick(50));
    assert_eq!(app.state().next_deadline(), None);
}

#[test]
fn tapping_transmit_power_opens_it_being_edited() {
    use input::TouchPhase::{Ended, Started};
    let mut app = app!();
    open_lora(&mut app);
    turn_to(&mut app, keys::TRANSMIT_POWER);
    let row = middle_of(&mut app, keys::TRANSMIT_POWER);
    apply_touch(&mut app, Started, row, tick(100));
    apply_touch(&mut app, Ended, row, tick(50));
    assert_eq!(focus(app.state()), Some(keys::POWER_FIELD));
    assert!(app.state().keyboard.active());
}

#[test]
fn a_let_go_cancels_a_touch_whose_end_was_lost() {
    use input::TouchPhase::{Ended, Started};
    let mut app = app!();
    open_lora(&mut app);
    turn_to(&mut app, keys::TRANSMIT_POWER);
    let row = middle_of(&mut app, keys::TRANSMIT_POWER);
    apply_touch(&mut app, Started, row, tick(100));
    input::apply(&mut app, Input::LetGo, tick(10));
    assert_eq!(app.state().touch, None);
    // Held past its hold time, it presses nothing; its end, coming late,
    // taps nothing.
    let now = tick(2000);
    expire(&mut app, now);
    apply_touch(&mut app, Ended, row, tick(10));
    assert_eq!(focus(app.state()), Some(keys::TRANSMIT_POWER));
    assert!(!app.state().keyboard.active());
}

#[test]
fn the_lock_screen_takes_no_touch() {
    use input::TouchPhase::{Ended, Started};
    let mut app = app!();
    let at = middle_of(&mut app, keys::chat(PAT));
    lock(&mut app);
    apply_touch(&mut app, Started, at, tick(1000));
    apply_touch(&mut app, Ended, at, tick(100));
    assert!(app.state().lock.locked);
    assert_eq!(app.state().touch, None);
}

#[test]
fn tapping_the_back_arrow_goes_back_and_the_trackball_never_lands_on_it() {
    use input::TouchPhase::{Ended, Started};
    let mut app = app!();
    run(&mut app, &[Input::Turn(2), Input::Press]);
    assert_in_conversation(app.state(), PAT);
    // Up from the composer walks the history and stops at its top.
    for _ in 0..40 {
        click(&mut app, Input::Move(Arrow::Up), tick(100));
    }
    assert!(matches!(app.state().screen(), Screen::Conversation { .. }));
    // Off the arrow itself, toward the far corner of the place a finger
    // is taken to cover.
    let m = &BOARD.metrics;
    let reach = m.touch_target.expect("the T-Deck has touch") as i16 / 2;
    let at = (reach + 6, (m.strip + m.header) as i16 - 3);
    apply_touch(&mut app, Started, at, tick(1000));
    apply_touch(&mut app, Ended, at, tick(100));
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(focus(app.state()), Some(keys::chat(PAT)));
}

#[test]
fn a_tap_on_a_message_selects_it_and_holding_it_opens_its_actions() {
    use input::TouchPhase::{Ended, Started};
    let mut app = app!();
    run(&mut app, &[Input::Press]);
    // Measured with the composer focused, as it is for the tap: focus
    // changes the layout.
    let at = middle_of(&mut app, keys::message(SEE_YOU));
    let composer = middle_of(&mut app, keys::COMPOSER);
    app.focus(keys::COMPOSER);
    let area = app.focus_bounds().expect("the composer is on screen");
    let at = (at.0, at.1.min(area.origin.y as i16 - 30));
    assert_ne!(at, composer);
    apply_touch(&mut app, Started, at, tick(1000));
    apply_touch(&mut app, Ended, at, tick(100));
    assert_eq!(actions(app.state()), None);
    assert_eq!(focus(app.state()), Some(keys::message(SEE_YOU)));
    // Focused, it has moved again.
    let at = middle_of(&mut app, keys::message(SEE_YOU));
    apply_touch(&mut app, Started, at, tick(1000));
    let due = app
        .state()
        .next_deadline()
        .expect("a touch held has a deadline");
    expire(&mut app, tick(due - tick(0)));
    assert_eq!(actions(app.state()), Some(SEE_YOU));
    // Lifting the finger chooses nothing in the menu.
    apply_touch(&mut app, Ended, at, tick(100));
    assert_eq!(actions(app.state()), Some(SEE_YOU));
}

#[test]
fn a_tap_outside_a_menu_closes_it_and_chooses_nothing() {
    use input::TouchPhase::{Ended, Started};
    let mut app = app!();
    run(&mut app, &[Input::Turn(2)]);
    hold(&mut app);
    assert_eq!(chat_menu(app.state()), Some(ChatMenu::Open(PAT)));
    // The bottom-left corner, clear of the menu.
    let at = (4, BOARD.metrics.height as i16 - 4);
    apply_touch(&mut app, Started, at, tick(1000));
    apply_touch(&mut app, Ended, at, tick(100));
    assert_eq!(chat_menu(app.state()), None);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(focus(app.state()), Some(keys::chat(PAT)));
}

/// A drag moves the history, never focus, through its coast too.
#[test]
fn a_flick_through_the_history_selects_nothing() {
    use input::TouchPhase::{Ended, Moved, Started};
    use std::time::Duration;
    let mut app = app!();
    run(&mut app, &[Input::Turn(2), Input::Press]);
    assert_in_conversation(app.state(), PAT);
    let was = focus(app.state());
    let mut ms = 10_000u64;
    let mut at = |app: &mut App, step: u64| {
        ms += step;
        app.set_time(Duration::from_millis(ms));
        ms
    };
    let (x, y) = (100, 60);
    let now = at(&mut app, 0);
    apply_touch(&mut app, Started, (x, y), now);
    for step in 1..=5 {
        let now = at(&mut app, 20);
        apply_touch(&mut app, Moved, (x, y + 25 * step), now);
    }
    let now = at(&mut app, 20);
    apply_touch(&mut app, Ended, (x, y + 125), now);
    let mut seen = vec![focus(app.state())];
    for _ in 0..100 {
        let now = at(&mut app, 20);
        input::expire(&mut app, now);
        app.finalize_view();
        if seen.last() != Some(&focus(app.state())) {
            seen.push(focus(app.state()));
        }
    }
    assert_eq!(seen, [was]);
}

/// Flicks the content up from `y`, 25 px every 20 ms from `ms`, and paints
/// each frame until it comes to rest. Returns when it did.
fn flick_up(app: &mut impl Paint, ms: u64, y: i16) -> u64 {
    flick(app, ms, y, -25)
}

/// Flicks the content from `y`, `by` px every 20 ms from `ms`, and paints
/// each frame until it comes to rest. Returns when it did.
fn flick(app: &mut impl Paint, mut ms: u64, y: i16, by: i16) -> u64 {
    use input::TouchPhase::{Ended, Moved, Started};
    use std::time::Duration;
    let x = 160;
    app.set_time(Duration::from_millis(ms));
    apply_touch(app, Started, (x, y), ms);
    for step in 1..=6 {
        ms += 20;
        app.set_time(Duration::from_millis(ms));
        apply_touch(app, Moved, (x, y + by * step), ms);
        paint(app);
    }
    ms += 20;
    app.set_time(Duration::from_millis(ms));
    apply_touch(app, Ended, (x, y + by * 6), ms);
    for _ in 0..150 {
        ms += 20;
        app.set_time(Duration::from_millis(ms));
        input::expire(app, ms);
        app.finalize_view();
        paint(app);
    }
    ms
}

/// The time zones, past the dozen built around the one set, are all there
/// to flick through, and a tap on one far down sets it.
#[test]
fn a_flick_through_the_time_zones_reaches_far_down_and_a_tap_sets_one() {
    use input::TouchPhase::{Ended, Started};
    use std::time::Duration;
    let mut app = app!();
    open_clock(&mut app);
    turn_to(&mut app, keys::CLOCK_ZONE);
    run(&mut app, &[Input::Press]);
    let was = focus(app.state()).and_then(keys::zone_of).unwrap();
    let mut ms = tick(1000);
    paint(&mut app);
    for _ in 0..3 {
        ms = flick_up(&mut app, ms, 210);
    }
    // The zone in the middle of the screen, by touch.
    let (x, y) = (160, 130);
    ms += 1000;
    app.set_time(Duration::from_millis(ms));
    apply_touch(&mut app, Started, (x, y), ms);
    ms += 50;
    app.set_time(Duration::from_millis(ms));
    apply_touch(&mut app, Ended, (x, y), ms);
    app.finalize_view();
    let set = zones::find(&app.state().clock.zone).unwrap();
    assert!(set > was + 12, "set {set}, from {was}");
}

/// Flung, with nothing more from the panel, the list goes on building the
/// rows it glides through, frame after frame as the board paints them,
/// none dropped, until a zone far down is reached.
#[test]
fn a_fling_through_the_time_zones_keeps_building_rows() {
    use input::TouchPhase::{Ended, Moved, Started};
    use std::time::Duration;
    let mut app = app!();
    open_clock(&mut app);
    turn_to(&mut app, keys::CLOCK_ZONE);
    run(&mut app, &[Input::Press]);
    let was = focus(app.state()).and_then(keys::zone_of).unwrap();
    let size = BOARD.metrics.size();
    let mut frame = vec![0u8; (size.width * size.height * 2) as usize];
    let mut ms = tick(1000);
    let mut board_paints = |app: &mut App, ms: u64| {
        app.set_time(Duration::from_millis(ms));
        input::expire(app, ms);
        let _ = app.paint(&mut frame, size.width, size.height);
        assert_eq!(app.stats().dropped, 0, "{:?}", app.stats());
    };
    board_paints(&mut app, ms);
    let (x, y) = (160, 210);
    apply_touch(&mut app, Started, (x, y), ms);
    for step in 1..=6 {
        ms += 20;
        apply_touch(&mut app, Moved, (x, y - 25 * step), ms);
        board_paints(&mut app, ms);
    }
    ms += 20;
    apply_touch(&mut app, Ended, (x, y - 150), ms);
    let mut frames = 0;
    for _ in 0..150 {
        ms += 20;
        board_paints(&mut app, ms);
        if !app.should_redraw() {
            break;
        }
        frames += 1;
    }
    assert!(frames > 10, "the glide lasted {frames} frames");
    assert!(!app.should_redraw(), "the glide never came to rest");
    // The zone in the middle of the screen, by touch.
    let (x, y) = (160, 130);
    ms += 1000;
    app.set_time(Duration::from_millis(ms));
    apply_touch(&mut app, Started, (x, y), ms);
    ms += 50;
    app.set_time(Duration::from_millis(ms));
    apply_touch(&mut app, Ended, (x, y), ms);
    app.finalize_view();
    let set = zones::find(&app.state().clock.zone).unwrap();
    // Past the rows built around the one set when the list opened.
    assert!(set > was + 8, "set {set}, from {was}");
}

/// A finger dragging a list, and then held still: passes of the board's
/// loop with nothing waiting build nothing and ask for no frame, until the
/// clock's second turns over.
#[test]
fn only_a_turning_second_rebuilds_the_view_under_a_drag() {
    use input::TouchPhase::{Moved, Started};
    let mut app = app!();
    open_clock(&mut app);
    turn_to(&mut app, keys::CLOCK_ZONE);
    run(&mut app, &[Input::Press]);
    // Early in a second, with the rest of it to drag in.
    let ms = (tick(1000) / 1000 + 1) * 1000 + 100;
    app.set_time(std::time::Duration::from_millis(ms));
    input::events(&mut app, ms);
    app.finalize_view();
    paint(&mut app);
    let (x, y) = (160, 210);
    apply_touch(&mut app, Started, (x, y), ms + 10);
    let mut at = ms + 10;
    for step in 1..=5 {
        at = ms + 10 + 20 * step as u64;
        let (this, next) = (
            touch(Moved, (x, y - 10 * step), at),
            touch(Moved, (x, y - 10 * (step + 1)), at + 20),
        );
        app.set_time(std::time::Duration::from_millis(at));
        input::apply_before(&mut app, this, Some(&next), at);
        app.finalize_view();
        paint(&mut app);
    }
    // The finger rests; whatever the drag set moving comes to rest too.
    for _ in 0..50 {
        if !app.should_redraw() {
            break;
        }
        at += 20;
        app.set_time(std::time::Duration::from_millis(at));
        app.finalize_view();
        paint(&mut app);
    }
    assert!(!app.should_redraw(), "the list never came to rest");
    for pass in 1..=5 {
        at += 20;
        app.set_time(std::time::Duration::from_millis(at));
        input::events(&mut app, at);
        assert!(!app.should_redraw(), "pass {pass} asked for a frame");
        app.finalize_view();
        assert_eq!(app.stats().builds, 0, "pass {pass} built");
    }
    assert!(at < ms + 900, "the passes ran into the next second");
    input::events(&mut app, ms + 1000);
    assert!(app.should_redraw());
    app.finalize_view();
    assert!(app.stats().builds > 0);
}

/// A flick travels far back through a long chat, building the messages it
/// passes, and a tap selects the message under it.
#[test]
fn a_flick_travels_far_back_through_a_long_chat_and_a_tap_selects_a_message() {
    use input::TouchPhase::{Ended, Started};
    use std::time::Duration;
    let mut app = app!(long_store());
    open_chat(&mut app, PUBLIC);
    // The newest message keeps focus, and is kept built, as the content
    // moves: where it goes is how far the content went.
    read_back(&mut app, 1);
    let mut ms = tick(1000);
    app.set_time(Duration::from_millis(ms));
    paint(&mut app);
    let mut was = focus_box(&mut app).origin.y;
    let mut went = Vec::new();
    for _ in 0..3 {
        ms = flick(&mut app, ms, 60, 25);
        let now = focus_box(&mut app).origin.y;
        went.push(now - was);
        was = now;
    }
    // Each coasts on well past the finger's 150 px, as far as the last:
    // rows not yet measured cut none short.
    assert!(went[0] > 300, "{went:?}");
    assert!(went.iter().all(|&far| far == went[0]), "{went:?}");
    let rows = focusable_rows(app.state());
    // Down the middle of the history, until a tap lands on a message.
    let mut tapped = None;
    for y in (60..180).step_by(10) {
        ms += 1000;
        app.set_time(Duration::from_millis(ms));
        apply_touch(&mut app, Started, (120, y), ms);
        ms += 50;
        app.set_time(Duration::from_millis(ms));
        apply_touch(&mut app, Ended, (120, y), ms);
        app.finalize_view();
        tapped = focus(app.state()).filter(|&key| keys::is_message(key));
        if tapped.is_some() {
            break;
        }
    }
    let tapped = tapped.expect("a tap on a message");
    assert_eq!(actions(app.state()), None);
    let back = rows.len() - rows.iter().position(|&row| row == tapped).unwrap();
    assert!(back > 15, "{back} back from the newest");
}

/// The first point on screen the open picker takes as `spot`.
fn picker_point(state: &State, spot: umsh_ux_communicator::picker::Spot) -> (i16, i16) {
    let m = &BOARD.metrics;
    (0..m.height as i32)
        .flat_map(|y| (0..m.width as i32).map(move |x| (x, y)))
        .find(|&(x, y)| ui::picker_spot(state, x, y) == spot)
        .map(|(x, y)| (x as i16, y as i16))
        .expect("the spot is on screen")
}

/// A tap on a pick types it, on a tab shows the tab's picks, and off the
/// picker closes it; a stroke over the rows scrolls them, picking nothing.
#[test]
fn the_picker_takes_taps_and_strokes() {
    use input::TouchPhase::{Ended, Moved, Started};
    use umsh_ux_communicator::picker::{Spot, Tab};
    let row = ui::picker_geometry(&BOARD.metrics).row;
    let tap_at = |app: &mut _, at: (i16, i16), now: u64| {
        apply_touch(app, Started, at, tick(now));
        apply_touch(app, Ended, at, tick(now + 50));
    };
    let mut app = app!();
    open_trail_crew(&mut app);
    run(&mut app, &typed("a"));
    run(&mut app, &[Input::Picker]);
    let third = picker_point(
        app.state(),
        Spot::Grid {
            column: 2,
            y: row / 2,
        },
    );
    tap_at(&mut app, third, 0);
    assert!(app.state().picker.is_none());
    assert_eq!(draft(app.state(), TRAIL_CREW), "A#");

    // The recents' tab, the symbols', then the first emoji's.
    run(&mut app, &[Input::Picker]);
    let shown = |state: &State| {
        let picker = state.picker.as_ref().expect("the picker is open");
        picker.shown(state.recents.picks(), ui::picker_geometry(&BOARD.metrics))
    };
    let tab = picker_point(app.state(), Spot::Tab(2));
    tap_at(&mut app, tab, 1000);
    assert_eq!(shown(app.state()).tab, Some(Tab::Group(0)));
    let first = shown(app.state()).rows[0][0];
    let (x, y) = picker_point(app.state(), Spot::Grid { column: 3, y: row });
    apply_touch(&mut app, Started, (x, y), tick(2000));
    for i in 1..=6 {
        apply_touch(
            &mut app,
            Moved,
            (x, y - 10 * i),
            tick(2000 + 100 * i as u64),
        );
    }
    apply_touch(&mut app, Ended, (x, y - 60), tick(2700));
    assert_ne!(shown(app.state()).rows[0][0], first);
    assert_eq!(draft(app.state(), TRAIL_CREW), "A#");

    tap_at(&mut app, (4, 4), 3000);
    assert!(app.state().picker.is_none());
    assert_eq!(draft(app.state(), TRAIL_CREW), "A#");
}

use umsh_ux_communicator::model::volume_level;

/// Where the steps of the level row `key` lie on screen: the middle of
/// the step for each level, from the first, and the row's middle height.
fn level_steps(app: &mut impl Interface, key: FocusKey) -> ([i16; 10], i16) {
    let was = focus(app.state());
    app.focus(key);
    let row = app.focus_bounds().expect("the row is on screen");
    if let Some(was) = was {
        app.focus(was);
    }
    let steps = ui::level_steps(row.origin.x + row.size.width as i32).map(|x| x as i16);
    (steps, (row.origin.y + row.size.height as i32 / 2) as i16)
}

#[test]
fn a_tap_on_a_volume_step_sets_that_level() {
    use input::TouchPhase::{Ended, Started};
    let mut app = app!();
    app.state_mut().open_sounds();
    app.finalize_view();
    let (steps, y) = level_steps(&mut app, keys::VOLUME);
    apply_touch(&mut app, Started, (steps[2], y), tick(100));
    apply_touch(&mut app, Ended, (steps[2], y), tick(50));
    assert_eq!(volume_level(app.state().node.sound_volume()), 3);
    assert_eq!(app.state_mut().take_cue(), Some(Cue::Direct));
}

#[test]
fn a_finger_slid_across_the_volume_sets_it_as_it_goes() {
    use input::TouchPhase::{Ended, Moved, Started};
    let mut app = app!();
    app.state_mut().open_sounds();
    app.finalize_view();
    let (steps, y) = level_steps(&mut app, keys::VOLUME);
    let before = app.state().node.sound_volume();
    apply_touch(&mut app, Started, (steps[0], y), tick(100));
    // Down and not yet moved, nothing changes.
    assert_eq!(app.state().node.sound_volume(), before);
    apply_touch(&mut app, Moved, (steps[9], y), tick(20));
    assert_eq!(volume_level(app.state().node.sound_volume()), 10);
    // Past the last step, the last level.
    apply_touch(&mut app, Moved, (steps[9] + 20, y), tick(20));
    assert_eq!(volume_level(app.state().node.sound_volume()), 10);
    apply_touch(&mut app, Moved, (steps[4], y), tick(20));
    assert_eq!(volume_level(app.state().node.sound_volume()), 5);
    // Silent while the finger slides, it chimes once as it lifts.
    assert_eq!(app.state_mut().take_cue(), None);
    apply_touch(&mut app, Ended, (steps[4], y), tick(20));
    assert_eq!(volume_level(app.state().node.sound_volume()), 5);
    assert_eq!(app.state_mut().take_cue(), Some(Cue::Direct));
    assert!(matches!(
        app.state().screen(),
        Screen::Device {
            page: DevicePage::Sounds { .. },
            ..
        }
    ));
}

#[test]
fn a_touch_on_the_volume_that_the_list_scrolls_sets_nothing() {
    use input::TouchPhase::{Ended, Moved, Started};
    let mut app = app!();
    app.state_mut().open_sounds();
    app.finalize_view();
    let (steps, y) = level_steps(&mut app, keys::VOLUME);
    let before = app.state().node.sound_volume();
    apply_touch(&mut app, Started, (steps[2], y), tick(100));
    // Across, short of the list giving the touch up.
    apply_touch(&mut app, Moved, (steps[2] + 7, y), tick(20));
    assert_eq!(app.state().node.sound_volume(), before);
    // Then down: the list takes it.
    apply_touch(&mut app, Moved, (steps[2] + 7, y + 5), tick(20));
    apply_touch(&mut app, Moved, (steps[7], y + 5), tick(20));
    apply_touch(&mut app, Ended, (steps[7], y + 5), tick(20));
    assert_eq!(app.state().node.sound_volume(), before);
    assert_eq!(app.state_mut().take_cue(), None);
}

/// A finger that has gone far enough across to set the level keeps it
/// when it goes on to move up: the list has given the touch up by then.
/// A tap on the step already set changes nothing, and so plays nothing.
#[test]
fn a_tap_on_the_volume_already_set_is_silent() {
    use input::TouchPhase::{Ended, Started};
    let mut app = app!();
    app.state_mut().open_sounds();
    app.finalize_view();
    let (steps, y) = level_steps(&mut app, keys::VOLUME);
    let level = volume_level(app.state().node.sound_volume());
    let at = steps[usize::from(level) - 1];
    apply_touch(&mut app, Started, (at, y), tick(100));
    apply_touch(&mut app, Ended, (at, y), tick(50));
    assert_eq!(app.state_mut().take_cue(), None);
}

#[test]
fn a_touch_that_sets_the_volume_keeps_it() {
    use input::TouchPhase::{Ended, Moved, Started};
    let mut app = app!();
    app.state_mut().open_sounds();
    app.finalize_view();
    let (steps, y) = level_steps(&mut app, keys::VOLUME);
    let before = app.state().node.sound_volume();
    apply_touch(&mut app, Started, (steps[2], y), tick(100));
    apply_touch(&mut app, Moved, (steps[2] + 8, y), tick(20));
    assert_ne!(app.state().node.sound_volume(), before);
    apply_touch(&mut app, Moved, (steps[2] + 8, y - 10), tick(20));
    apply_touch(&mut app, Moved, (steps[7], y - 10), tick(20));
    apply_touch(&mut app, Ended, (steps[7], y - 10), tick(20));
    assert_eq!(volume_level(app.state().node.sound_volume()), 8);
}

#[test]
fn a_finger_slid_across_brightness_sets_it() {
    use input::TouchPhase::{Ended, Moved, Started};
    let mut app = app!();
    open_category(&mut app, keys::DISPLAY);
    let (steps, y) = level_steps(&mut app, keys::BRIGHTNESS);
    apply_touch(&mut app, Started, (steps[9], y), tick(100));
    apply_touch(&mut app, Moved, (steps[1], y), tick(20));
    apply_touch(&mut app, Ended, (steps[1], y), tick(20));
    assert_eq!(brightness_level(app.state().node.brightness()), 2);
}

#[cfg(feature = "directional")]
#[test]
fn the_trackball_screen_turns_each_axis_off_and_on() {
    use umsh_ux_communicator::model::Directions;
    let mut app = app!();
    open_category(&mut app, keys::TRACKBALL);
    assert_eq!(focus(app.state()), Some(keys::TRACKBALL_VERTICAL));
    let directions = |app: &App| app.state().node.directions();
    run(&mut app, &[Input::Press]);
    assert_eq!(directions(&app), Directions::HORIZONTAL);
    // Across, the other axis's switch, still worked by left and right.
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::TRACKBALL_HORIZONTAL));
    run(&mut app, &[Input::Move(Arrow::Left)]);
    assert_eq!(directions(&app), Directions(0));
    run(&mut app, &[Input::Press, Input::Turn(-1), Input::Press]);
    assert_eq!(directions(&app), Directions::ALL);
}

/// Where the node `name` is drawn on the map shown.
fn marker_at(app: &mut impl Interface, name: &str) -> (i16, i16) {
    let (x, y) = middle_of(app, keys::MAP);
    let state = app.state();
    let world = (0..state.node.placed_count())
        .filter_map(|i| state.node.placed(i))
        .find(|p| p.name.as_str() == name)
        .expect("placed")
        .world;
    let (dx, dy) = map(state).frame.offset(world);
    (x + dx as i16, y + dy as i16)
}

/// A tap on a marker focuses it; a tap on it focused opens it.
#[test]
fn tapping_a_marker_focuses_it_and_again_opens_it() {
    use input::TouchPhase::{Ended, Started};
    let mut app = app!();
    open_map(&mut app);
    let at = marker_at(&mut app, "Rick Alvarez");
    apply_touch(&mut app, Started, at, tick(1000));
    apply_touch(&mut app, Ended, at, tick(50));
    assert_eq!(map_on(app.state()).as_deref(), Some("Rick Alvarez"));
    assert!(!map(app.state()).moving);
    let at = marker_at(&mut app, "Rick Alvarez");
    apply_touch(&mut app, Started, at, tick(1000));
    apply_touch(&mut app, Ended, at, tick(50));
    assert!(matches!(app.state().screen(), Screen::Peer { .. }));
}

/// A drag pans the map, in movement mode; the back button leaves that
/// mode, then the map; + and − zoom.
#[test]
fn dragging_the_map_pans_it_and_the_buttons_zoom_and_go_back() {
    use input::TouchPhase::{Ended, Moved, Started};
    let mut app = app!();
    open_map(&mut app);
    let before = map(app.state()).frame;
    let (x, y) = middle_of(&mut app, keys::MAP);
    apply_touch(&mut app, Started, (x, y), tick(1000));
    for step in 1..=4 {
        apply_touch(&mut app, Moved, (x + 10 * step, y), tick(20));
    }
    apply_touch(&mut app, Ended, (x + 40, y), tick(20));
    let after = map(app.state()).frame;
    assert!(map(app.state()).moving);
    assert!(
        after.center.x < before.center.x,
        "dragged east, the map moves west"
    );
    assert_eq!(after.center.y, before.center.y);
    // The trackball pans too.
    run(&mut app, &[Input::Move(Arrow::Up)]);
    assert!(map(app.state()).frame.center.y < after.center.y);
    // The buttons, which focus never reaches, by where they are drawn.
    let strip = BOARD.metrics.strip as i16;
    let right = BOARD.metrics.width as i16 - 20;
    for (at, zoom) in [((right, strip + 64), 1), ((right, strip + 100), 0)] {
        apply_touch(&mut app, Started, at, tick(1000));
        apply_touch(&mut app, Ended, at, tick(50));
        assert_eq!(map(app.state()).frame.z, before.z + zoom);
    }
    let back = (22, strip + 20);
    apply_touch(&mut app, Started, back, tick(1000));
    apply_touch(&mut app, Ended, back, tick(50));
    assert!(!map(app.state()).moving);
    assert_eq!(map(app.state()).frame, before);
    apply_touch(&mut app, Started, back, tick(1000));
    apply_touch(&mut app, Ended, back, tick(50));
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
}

/// Two fingers zoom the map about the point between them, which stays
/// where it is, in movement mode.
#[test]
fn pinching_zooms_the_map_about_the_fingers() {
    let mut app = app!();
    open_map(&mut app);
    let (mx, my) = middle_of(&mut app, keys::MAP);
    let z = map(app.state()).frame.z;
    // Off the middle, up and to the left, then down and to the right.
    for (dx, dy, steps, after) in [
        (-70i16, -40i16, 1i8, 1i8),
        (-70, -40, -2, -1),
        (53, 37, 3, 2),
        (-61, 29, -1, 1),
    ] {
        let frame = map(app.state()).frame;
        let under = frame.panned(dx.into(), dy.into()).center;
        run(
            &mut app,
            &[Input::Zoom {
                x: mx + dx,
                y: my + dy,
                steps,
            }],
        );
        assert!(map(app.state()).moving);
        let frame = map(app.state()).frame;
        assert_eq!(i16::from(frame.z), i16::from(z) + i16::from(after));
        assert_eq!(
            frame.offset(under),
            (dx.into(), dy.into()),
            "{steps} at ({dx}, {dy})"
        );
    }
}

/// Each device on the radar takes a touch of a finger's size.
#[test]
fn touching_a_disc_asks_it() {
    use input::TouchPhase::{Ended, Started};
    let mut app = app!();
    open_nearby(&mut app);
    for id in [1, 2] {
        app.focus(keys::nearby(id));
        let area = app.focus_bounds().expect("on screen");
        assert!(
            area.size.width >= 44 && area.size.height >= 44,
            "{id}: {area:?}"
        );
    }
    let at = middle_of(&mut app, keys::nearby(2));
    apply_touch(&mut app, Started, at, tick(1000));
    apply_touch(&mut app, Ended, at, tick(100));
    input::events(&mut app, tick(0));
    assert!(matches!(app.state().meet.exchange, Exchange::Asking(d) if d.id == 2));
}

#[test]
fn a_touch_dismisses_the_notice_and_is_not_passed_on() {
    use input::TouchPhase::{Ended, Started};
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    let at = middle_of(&mut app, keys::nearby(2));
    run(&mut app, &[Input::Press]);
    other_holder(&mut app, store, fixture::MeetStep::Busy);
    assert!(app.state().meet_view.notice.is_some());
    apply_touch(&mut app, Started, at, tick(1000));
    apply_touch(&mut app, Ended, at, tick(100));
    input::events(&mut app, tick(0));
    assert_eq!(app.state().meet_view.notice, None);
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
}

/// A finger resting on one device when another asks neither taps nor
/// holds it: focus jumped from under it.
#[test]
fn a_finger_resting_on_a_disc_when_another_asks_does_nothing() {
    use input::TouchPhase::{Ended, Started};
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    let at = middle_of(&mut app, keys::nearby(2));
    apply_touch(&mut app, Started, at, tick(1000));
    other_holder(&mut app, store, fixture::MeetStep::Asks);
    assert!(app.state().meet.devices.iter().any(|d| d.id == 1 && d.asks));
    // Past the engine's own hold, then lifted.
    for _ in 0..10 {
        expire(&mut app, tick(100));
    }
    apply_touch(&mut app, Ended, at, tick(100));
    input::events(&mut app, tick(0));
    assert!(app.state().meet.devices.iter().any(|d| d.id == 1 && d.asks));
}

/// The header's back arrow is Backspace: it declines an ask and stays,
/// and a second tap right after stays too; it lets go of a notice before
/// it leaves; the code's goes back to the radar.
#[test]
fn the_back_arrow_on_add_peer_acts_as_backspace() {
    use input::TouchPhase::{Ended, Started};
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    let m = &BOARD.metrics;
    let arrow = (10, (m.strip + m.header / 2) as i16);
    let tap = |app: &mut App, ms| {
        apply_touch(app, Started, arrow, tick(ms));
        apply_touch(app, Ended, arrow, tick(50));
        input::events(app, tick(0));
    };
    // Within the guard after focus jumped to the device that asks.
    other_holder(&mut app, store, fixture::MeetStep::Asks);
    tap(&mut app, 50);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    assert!(!app.state().meet.devices.iter().any(|d| d.asks));
    tap(&mut app, 100);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    // Our ask ends: the first tap lets go of the notice, and stays.
    app.focus(keys::nearby(2));
    run(&mut app, &[Input::Press]);
    other_holder(&mut app, store, fixture::MeetStep::Busy);
    assert!(app.state().meet_view.notice.is_some());
    tap(&mut app, 1000);
    assert_eq!(app.state().meet_view.notice, None);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    // From the code, back to the radar.
    app.focus(keys::nearby(1));
    run(&mut app, &[Input::Press]);
    other_holder(&mut app, store, fixture::MeetStep::Answers(true));
    assert!(matches!(app.state().screen(), Screen::Exchange { .. }));
    tap(&mut app, 1000);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    // With nothing under way, it leaves.
    let screens = app.state().screens.len();
    tap(&mut app, 1000);
    assert_eq!(app.state().screens.len(), screens - 1);
}

/// A touch on the header's title, or the status strip, lets go of a
/// notice as any touch does: only the arrow acts as Backspace.
#[test]
fn a_header_touch_off_the_arrow_lets_go_of_a_notice() {
    use input::TouchPhase::{Ended, Started};
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    let m = &BOARD.metrics;
    let screens = app.state().screens.len();
    for (device, at) in [
        (1, ((m.width / 2) as i16, (m.strip + m.header / 2) as i16)),
        (2, ((m.width / 2) as i16, (m.strip / 2) as i16)),
    ] {
        app.focus(keys::nearby(device));
        run(&mut app, &[Input::Press]);
        other_holder(&mut app, store, fixture::MeetStep::TimesOut);
        assert!(app.state().meet_view.notice.is_some());
        apply_touch(&mut app, Started, at, tick(1000));
        apply_touch(&mut app, Ended, at, tick(50));
        input::events(&mut app, tick(0));
        assert_eq!(app.state().meet_view.notice, None);
        assert_eq!(app.state().screens.len(), screens);
    }
}

#[test]
fn trackball_arrows_move_between_discs_and_reach_the_other_ways() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    store.meet_hears(1);
    input::events(&mut app, tick(100));
    // 2 upper right, 3 east, 1 lower left.
    assert_eq!(focus(app.state()), Some(keys::nearby(1)));
    let rolled = |app: &mut App, arrow| {
        click(app, Input::Move(arrow), tick(100));
        focus(app.state())
    };
    assert_eq!(rolled(&mut app, Arrow::Right), Some(keys::nearby(3)));
    assert!(app.state().meet_view.turned);
    assert_eq!(rolled(&mut app, Arrow::Up), Some(keys::nearby(2)));
    assert_eq!(rolled(&mut app, Arrow::Down), Some(keys::nearby(3)));
    // Past the rightmost device, the other ways; and back to the nearest.
    let way = rolled(&mut app, Arrow::Right);
    assert!(
        way == Some(keys::SHOW_MY_CODE) || way == Some(keys::ENTER_ADDRESS),
        "{way:?}"
    );
    assert_eq!(rolled(&mut app, Arrow::Left), Some(keys::nearby(3)));
}

#[test]
fn holding_a_finger_on_a_heard_node_opens_its_menu() {
    use input::TouchPhase::{Ended, Started};
    let mut app = app!();
    open_peers(&mut app);
    let riverbend = heard_called(app.state(), "Riverbend Camp");
    turn_to(&mut app, keys::peer(riverbend));
    let at = middle_of(&mut app, keys::peer(riverbend));
    apply_touch(&mut app, Started, at, tick(1000));
    let due = app
        .state()
        .next_deadline()
        .expect("a touch held has a deadline");
    expire(&mut app, tick(due - tick(0)));
    assert_eq!(peers_menu(app.state()), Some(PeersMenu::Heard(riverbend)));
    apply_touch(&mut app, Ended, at, tick(100));
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(peers_menu(app.state()), Some(PeersMenu::Heard(riverbend)));
}
