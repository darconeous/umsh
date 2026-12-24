// The chat loop driven the way a board drives it: inputs through
// `input::apply`, with no frame drawn between them. Each board's test
// target includes this with its `BOARD`.

use umsh_ux_communicator::FocusKey;
use umsh_ux_communicator::board::{KeyboardKind, Unlock};
use umsh_ux_communicator::clock_settings::DateParts;
use umsh_ux_communicator::input::{self, Arrow, Input};
use umsh_ux_communicator::keyboard::{Latch, Modifier};
use umsh_ux_communicator::picker::Pick;
use umsh_ux_communicator::model::{
    BatteryReading, GroupAccess, Charge, GaugeReading, GaugeSetup, GroupEntry, ChatKind, ClockSource, Delivery, Details, Direction, Ending, Exchange,
    ExchangeEnd, FoundKind,
    Glance, ListingAsk, Node as _, NodeEvent, Notice, Presence, Profile, Reaction, Rule, Section, Shareable, State,
    brightness_level,
};
use umsh_ux_communicator::model::DiscoverFilter;
use umsh_ux_communicator::model::{BatteryControl, ChargeMode, GaugeProfile};
use umsh_ux_communicator::nav::PeersMenu;
use umsh_ux_communicator::nav::{
    ChatMenu, DevicePage, EditOver, EditRow, MemberFrom, PickRow, RouteDraft, Screen, Unsent, keys,
};
use umsh_ux_communicator::model::Cue;
use umsh_ux_communicator::model::WifiStatus;
use umsh_ux_communicator::model::{LoraChoice, SPREADING_FACTORS, TRANSMIT_LIMITS};
use umsh_ux_communicator::model::{Leg, PeerRoute, PingReply, PingView, RouteKind, Way, route_text};
use umsh_ux_communicator::shell::{Interface, Shell};
use umsh_ux_communicator::{fixture, ui, zones};

/// The fixture's chats, in list order.
const RIDGE: u32 = 1;
const PAT: u32 = 3;
const RIDGE_DRAFT: &str = "On my way, save me some hot coffee";

/// The open chat's messages, oldest first, as its rows show them: a run
/// on its way again as the first of it.
fn messages(state: &State) -> Vec<umsh_ux_communicator::model::Message> {
    let chat = state.conversation.as_ref().expect("a chat is open").chat;
    (0..state.node.rows(chat))
        .filter_map(|row| state.node.row_message(chat, row))
        .collect()
}

/// Where the fixture's chats keep their messages, for the life of a test.
fn store() -> &'static fixture::Store {
    Box::leak(Box::new(fixture::Store::new(&std::alloc::System)))
}

/// The app as a board runs it: the engine over the whole screen.
#[allow(dead_code)]
type App = umsh_ux_communicator::dual::Dual<'static>;

macro_rules! app {
    () => {
        app!(store())
    };
    ($store:expr) => {{
        let shell = Shell::new(fixture::state($store, BOARD));
        umsh_ux_communicator::dual::Dual::new(Box::leak(Box::new(shell)))
    }};
}

/// Each input, then what the node says of it, as a board takes them. A
/// press is let go at once, which makes it a click.
fn run(app: &mut impl Interface, inputs: &[Input]) {
    // A second apart: never quick enough to be a double tap.
    for &input in inputs {
        let now = tick(1000);
        click(app, input, now);
    }
}

/// `input` at `now`, then what the node says of it; a press is let go at
/// once.
fn click(app: &mut impl Interface, input: Input, now: u64) {
    input::apply(app, input, now);
    if input == Input::Press {
        input::apply(app, Input::Release, now);
    }
    input::events(app, now);
}

/// Holds the wheel down until its hold has had its time, as a board's loop
/// wakes for it, then lets go.
fn hold(app: &mut impl Interface) {
    input::apply(app, Input::Press, tick(1000));
    let due = app.state().next_deadline().expect("a hold has a deadline");
    let now = tick(due.saturating_sub(tick(0)));
    app.state_mut().expire(now);
    app.finalize_view();
    input::apply(app, Input::Release, tick(100));
    input::events(app, tick(0));
}

/// Inputs in quick succession, a tenth of a second apart.
fn quick(app: &mut impl Interface, inputs: &[Input]) {
    for &input in inputs {
        let now = tick(100);
        click(app, input, now);
    }
}

/// Moves the test's clock on by `ms`, and returns it.
fn tick(ms: u64) -> u64 {
    thread_local!(static CLOCK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) });
    CLOCK.with(|clock| {
        clock.set(clock.get() + ms);
        clock.get()
    })
}

fn typed(text: &str) -> Vec<Input> {
    text.chars().map(Input::Character).collect()
}

fn focus(state: &State) -> Option<FocusKey> {
    state.screen().focus().current()
}

/// Turns the wheel a notch at a time until `key` has focus: down first,
/// then back up. A test names the row it wants, not how far down it sits.
fn turn_to(app: &mut impl Interface, key: FocusKey) {
    for step in [1, -1] {
        let mut passed = Vec::new();
        while !passed.contains(&focus(app.state())) {
            if focus(app.state()) == Some(key) {
                return;
            }
            passed.push(focus(app.state()));
            run(app, &[Input::Turn(step)]);
        }
    }
    panic!("never reached {key:?}: {:?}", focus(app.state()));
}

/// Opens `chat` from the Chats list.
fn open_chat(app: &mut impl Interface, chat: u32) {
    turn_to(app, keys::chat(chat));
    run(app, &[Input::Press]);
    assert_in_conversation(app.state(), chat);
}

/// Device, from the Chats list, on its first category.
fn open_device(app: &mut impl Interface) {
    run(app, &[Input::Backspace]);
    turn_to(app, keys::rail(Section::Device));
    run(app, &[Input::Press]);
    assert_eq!(app.state().section, Section::Device);
    assert_eq!(focus(app.state()), Some(keys::IDENTITY));
}

/// Opens the Device category at `key`, from the Chats list.
fn open_category(app: &mut impl Interface, key: FocusKey) {
    open_device(app);
    turn_to(app, key);
    run(app, &[Input::Press]);
}

fn draft(state: &State, chat: u32) -> &str {
    state.chat(chat).expect("chat exists").draft.text()
}

fn assert_in_conversation(state: &State, chat: u32) {
    assert!(
        matches!(state.screen(), Screen::Conversation { chat: c, .. } if *c == chat),
        "expected chat {chat}, got {:?}",
        state.screen()
    );
    assert_eq!(focus(state), Some(keys::COMPOSER));
}

#[test]
fn the_list_opens_on_its_first_chat() {
    let app = app!();
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(focus(app.state()), Some(keys::chat(RIDGE)));
}

#[test]
fn press_and_enter_both_open_the_focused_chat() {
    let mut pressed = app!();
    run(&mut pressed, &[Input::Press]);
    assert_in_conversation(pressed.state(), RIDGE);

    let mut entered = app!();
    run(&mut entered, &[Input::Enter]);
    assert_in_conversation(entered.state(), RIDGE);
}

#[test]
fn enter_opens_a_focused_row_as_a_press_does() {
    // A rail entry, then a settings row: neither takes Enter of its own.
    let opened = |input: Input| {
        let mut app = app!();
        run(&mut app, &[Input::Backspace]);
        turn_to(&mut app, keys::rail(Section::Device));
        run(&mut app, &[input]);
        assert_eq!(app.state().section, Section::Device);
        assert_eq!(focus(app.state()), Some(keys::IDENTITY));
        turn_to(&mut app, keys::DISPLAY);
        run(&mut app, &[input]);
        (format!("{:?}", app.state().screen()), focus(app.state()))
    };
    let pressed = opened(Input::Press);
    assert_ne!(pressed.1, Some(keys::DISPLAY), "the press opened the row");
    assert_eq!(opened(Input::Enter), pressed);
}

#[test]
fn typing_edits_at_the_cursor_and_back_keeps_the_draft() {
    let mut app = app!();
    run(&mut app, &[Input::Press]);
    // The first letter wakes the field and is typed.
    run(&mut app, &typed("!"));
    assert_eq!(
        draft(app.state(), RIDGE),
        "On my way, save me some hot coffee!"
    );
    // In an active field the wheel moves the cursor, not focus.
    run(&mut app, &[Input::Turn(-7)]);
    run(&mut app, &typed("cup of "));
    assert_eq!(
        draft(app.state(), RIDGE),
        "On my way, save me some hot cup of coffee!"
    );
    assert_eq!(focus(app.state()), Some(keys::COMPOSER));

    // Press is Done; then Backspace is Back.
    run(&mut app, &[Input::Press, Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(focus(app.state()), Some(keys::chat(RIDGE)));
    assert_eq!(
        draft(app.state(), RIDGE),
        "On my way, save me some hot cup of coffee!"
    );
}

#[test]
fn backspace_erases_while_typing() {
    let mut app = app!();
    run(&mut app, &[Input::Press, Input::Enter, Input::Backspace]);
    assert_in_conversation(app.state(), RIDGE);
    assert_eq!(
        draft(app.state(), RIDGE),
        "On my way, save me some hot coffe"
    );
}

#[test]
fn backspace_with_nothing_to_erase_ends_the_edit_then_goes_back() {
    let mut app = app!();
    open_chat(&mut app, PAT);
    run(&mut app, &[Input::Enter]);
    run(&mut app, &[Input::Backspace]);
    assert_in_conversation(app.state(), PAT);
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
}

#[test]
fn enter_sends_the_draft() {
    let mut app = app!();
    // Enter wakes the field, then sends.
    run(&mut app, &[Input::Press, Input::Enter, Input::Enter]);
    assert!(app.state().conversation(RIDGE).is_some(), "chat exists");
    let sent = messages(app.state()).pop().expect("a message");
    assert_eq!(sent.direction, Direction::Outbound);
    assert_eq!(sent.text.as_str(), RIDGE_DRAFT);
    assert_eq!(sent.delivery, Delivery::Sending);
    assert_eq!(draft(app.state(), RIDGE), "");
    assert_eq!(focus(app.state()), Some(keys::COMPOSER));

    // Sending ends the edit, so the wheel reaches the history again.
    let sent = sent.id;
    run(&mut app, &[Input::Turn(-1)]);
    assert_eq!(focus(app.state()), Some(keys::message(sent)));
}

#[test]
fn a_draft_longer_than_a_fragment_is_sent_whole() {
    let mut app = app!();
    open_chat(&mut app, PAT);
    let long ="Trail is washed out past the second creek crossing. ".repeat(6);
    assert!(long.len() > 160);
    run(&mut app, &typed(&long));
    assert_eq!(draft(app.state(), PAT), long);
    run(&mut app, &[Input::Enter]);
    assert!(app.state().conversation(PAT).is_some(), "chat is open");
    let sent = messages(app.state()).pop().expect("a message");
    assert_eq!(sent.text.as_str(), long);
}

#[test]
fn a_draft_being_written_keeps_its_text_under_a_lowered_limit() {
    let store = store();
    let mut app = app!(store);
    open_chat(&mut app, PAT);
    run(&mut app, &typed("Washed out"));
    store.limit_chat(PAT, 6);
    input::events(&mut app, 0);
    assert_eq!(draft(app.state(), PAT), "Washed out");
    run(&mut app, &typed("!"));
    assert_eq!(draft(app.state(), PAT), "Washed out", "it may not grow");
    run(&mut app, &[Input::Backspace; 5]);
    run(&mut app, &typed("!"));
    assert_eq!(draft(app.state(), PAT), "Washe!");
}

#[test]
fn a_sent_message_is_there_when_the_chat_opens_again() {
    let mut app = app!();
    run(&mut app, &[Input::Press, Input::Enter, Input::Enter]);
    run(&mut app, &[Input::Backspace]);
    assert!(app.state().conversation.is_none());
    let summary = app.state().chat(RIDGE).expect("chat exists");
    assert_eq!(
        summary.preview.as_str(),
        "You: On my way, save me some hot coffee"
    );

    run(&mut app, &[Input::Press]);
    assert_in_conversation(app.state(), RIDGE);
    assert!(app.state().conversation(RIDGE).is_some(), "chat is open");
    let shown = messages(app.state());
    let texts: Vec<&str> = shown.iter().map(|m| m.text.as_str()).collect();
    assert_eq!(texts.len(), 4);
    assert_eq!(texts[3], RIDGE_DRAFT);
}

#[test]
fn a_chat_that_moves_to_the_top_keeps_focus() {
    let mut app = app!();
    open_chat(&mut app, PAT);
    run(&mut app, &typed("ok"));
    run(&mut app, &[Input::Enter, Input::Backspace]);
    assert_eq!(app.state().chats[0].id, PAT);
    assert_eq!(focus(app.state()), Some(keys::chat(PAT)));
}

#[test]
fn backspace_on_the_list_goes_to_the_rail_and_press_returns() {
    let mut app = app!();
    turn_to(&mut app, keys::chat(TRAIL_CREW));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::rail(Section::Chats)));
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::chat(TRAIL_CREW)));
}

#[test]
fn the_lock_control_locks_then_darkens_then_lights() {
    use umsh_ux_communicator::lock::attention_config;
    use umsh_ux_display_tracker::attention::{Attention, DisplayKind, Transition};
    let mut app = app!();
    let mut attention = Attention::new(DisplayKind::Emissive, attention_config(false, 30), 0);
    // Lit and unlocked, it locks and stays lit.
    assert_eq!(app.state_mut().lock_control(&mut attention, 10), None);
    assert!(app.state().lock.locked);
    assert!(attention.accepts_redraw());
    // Lit and locked, it goes dark.
    assert_eq!(
        app.state_mut().lock_control(&mut attention, 20),
        Some(Transition::Lapsed)
    );
    assert!(!attention.accepts_redraw());
    // Dark, it lights, still locked.
    assert_eq!(
        app.state_mut().lock_control(&mut attention, 30),
        Some(Transition::Woke)
    );
    assert!(app.state().lock.locked);
}

#[test]
fn auto_lock_sets_how_long_the_panel_stays_lit() {
    use core::time::Duration;
    use umsh_ux_communicator::lock::attention_config;
    use umsh_ux_display_tracker::attention::AttentionConfig;
    let secs = |s| Some(Duration::from_secs(s));
    assert_eq!(attention_config(false, 60).timeout, secs(60));
    assert_eq!(attention_config(false, 30).timeout, secs(30));
    // Never, unless locked: a locked screen is only glanced at.
    assert_eq!(attention_config(false, 0).timeout, None);
    assert_eq!(attention_config(true, 0), AttentionConfig::LOCKED);
    assert_eq!(attention_config(true, 60), AttentionConfig::LOCKED);
    // Locked, no longer than Auto-Lock says.
    assert_eq!(attention_config(true, 10).timeout, secs(10));
}

#[test]
fn backspace_on_the_rail_locks_a_board_without_a_lock_button() {
    let mut app = app!();
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::rail(Section::Chats)));
    assert!(!app.state().lock.locked);
    run(&mut app, &[Input::Backspace]);
    let locks = !BOARD.controls.lock_button;
    assert_eq!(app.state().lock.locked, locks);
    if !locks {
        assert_eq!(focus(app.state()), Some(keys::rail(Section::Chats)));
    }
    // Again, it stays locked, and on the lock screen asks for the dark.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(app.state().lock.locked, locks);
    assert_eq!(app.state().lock.wants_dark(), locks);
}

#[test]
fn backspace_on_the_lock_screen_darkens_it_as_the_lock_control_does() {
    use umsh_ux_communicator::lock::attention_config;
    use umsh_ux_display_tracker::attention::{Attention, DisplayKind, Transition};
    let mut app = app!();
    let mut attention = Attention::new(DisplayKind::Emissive, attention_config(false, 30), 0);
    // Unlocked, it is Back, and asks nothing of the panel.
    run(&mut app, &[Input::Backspace]);
    assert!(!app.state().lock.wants_dark());
    lock(&mut app);
    run(&mut app, &[Input::Backspace]);
    assert!(app.state().lock.locked);
    assert!(app.state().lock.wants_dark());
    // The board takes it as its lock control: lit and locked, it goes dark.
    assert_eq!(
        app.state_mut().lock_control(&mut attention, 10),
        Some(Transition::Lapsed)
    );
    assert!(!app.state().lock.wants_dark());
    assert!(app.state().lock.locked);
    // Unlocked after it, the ask is gone.
    run(&mut app, &[Input::Backspace]);
    unlock(&mut app);
    assert!(!app.state().lock.locked);
    assert!(!app.state().lock.wants_dark());
}

#[test]
fn open_back_and_open_again_with_no_frame_between() {
    let mut app = app!();
    run(&mut app, &[Input::Press, Input::Backspace, Input::Press]);
    assert_in_conversation(app.state(), RIDGE);
}

#[test]
fn typing_from_the_history_goes_to_the_composer() {
    let mut app = app!();
    run(&mut app, &[Input::Press, Input::Turn(-1)]);
    let reading = focus(app.state()).expect("a message is focused");
    assert!(keys::is_message(reading));
    // The composer is folded to a bar here; the letter unfolds it and lands.
    run(&mut app, &typed("k"));
    assert_in_conversation(app.state(), RIDGE);
    assert_eq!(
        draft(app.state(), RIDGE),
        "On my way, save me some hot coffeek"
    );
}

#[test]
fn backspace_in_the_history_is_back() {
    let mut app = app!();
    run(&mut app, &[Input::Press, Input::Turn(-2), Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(focus(app.state()), Some(keys::chat(RIDGE)));
}

/// Ridge Medic's messages: the question, my answer, and "See you at the hut".
const QUESTION: u32 = 0x100;
const ANSWER: u32 = 0x101;
const SEE_YOU: u32 = 0x102;

fn chat_menu(state: &State) -> Option<ChatMenu> {
    match state.screen() {
        Screen::Chats { menu, .. } => *menu,
        _ => None,
    }
}

#[test]
fn holding_the_wheel_on_a_chat_opens_its_menu_and_letting_go_does_not_open_it() {
    let mut app = app!();
    turn_to(&mut app, keys::chat(PAT));
    hold(&mut app);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(chat_menu(app.state()), Some(ChatMenu::Open(PAT)));
    assert_eq!(focus(app.state()), Some(keys::CHAT_SHOW));
    // Backspace closes it, back to the row.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(chat_menu(app.state()), None);
    assert_eq!(focus(app.state()), Some(keys::chat(PAT)));
}

#[test]
fn a_press_opens_a_chat_when_the_wheel_comes_back_up() {
    let mut app = app!();
    input::apply(&mut app, Input::Press, tick(1000));
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    input::apply(&mut app, Input::Release, tick(100));
    assert_in_conversation(app.state(), RIDGE);
}

#[test]
fn turning_while_the_wheel_is_down_lets_go_of_the_press() {
    let mut app = app!();
    input::apply(&mut app, Input::Press, tick(1000));
    input::apply(&mut app, Input::Turn(1), tick(100));
    input::apply(&mut app, Input::Release, tick(100));
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(app.state().next_deadline(), None);
}

#[test]
fn show_peer_opens_the_chats_saved_peer() {
    let mut app = app!();
    turn_to(&mut app, keys::chat(PAT));
    hold(&mut app);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Peer { .. }));
    assert_eq!(focus(app.state()), Some(keys::PEER_MESSAGE));
}

#[test]
fn show_peer_offers_to_save_a_chats_unsaved_peer() {
    let mut app = app!();
    assert_eq!(focus(app.state()), Some(keys::chat(RIDGE)));
    hold(&mut app);
    assert_eq!(focus(app.state()), Some(keys::CHAT_SHOW));
    run(&mut app, &[Input::Press]);
    let detail = peer_detail(app.state());
    assert_eq!(detail.advertised.as_deref(), Some("Ridge Medic"));
    assert!(!detail.saved);
    assert_eq!(focus(app.state()), Some(keys::PEER_SAVE));
    run(&mut app, &[Input::Press]);
    assert!(peer_detail(app.state()).saved);
    assert_eq!(focus(app.state()), Some(keys::PEER_MESSAGE));
    // Message goes back to the chat it came from.
    run(&mut app, &[Input::Press]);
    assert_in_conversation(app.state(), RIDGE);
}

/// Every key focus reaches on the screen shown, turning both ways.
fn reachable(app: &mut impl Interface) -> Vec<FocusKey> {
    let mut passed = Vec::new();
    for step in [1, -1] {
        let mut seen = Vec::new();
        while !seen.contains(&focus(app.state())) {
            seen.push(focus(app.state()));
            run(app, &[Input::Turn(step)]);
        }
        passed.extend(seen.into_iter().flatten());
    }
    passed
}

/// Shows the page of the unsaved peer at the other end of Ridge Medic's
/// chat.
fn show_ridge(app: &mut impl Interface) -> umsh_ux_communicator::model::PeerId {
    assert_eq!(focus(app.state()), Some(keys::chat(RIDGE)));
    hold(app);
    run(app, &[Input::Press]);
    match app.state().screen() {
        Screen::Peer { peer, .. } => *peer,
        other => panic!("expected a peer, got {other:?}"),
    }
}

#[test]
fn an_unsaved_peers_page_offers_save_but_not_forget_or_pfs() {
    let mut app = app!();
    show_ridge(&mut app);
    let keys = reachable(&mut app);
    for shown in [
        keys::PEER_MESSAGE,
        keys::PEER_SAVE,
        keys::PEER_CODE,
        keys::PEER_SHARE,
        keys::PEER_ALIAS,
        keys::PEER_ROUTE,
        keys::PEER_PING,
        keys::PEER_IDENTITY,
    ] {
        assert!(keys.contains(&shown), "{shown:?} missing from {keys:?}");
    }
    for hidden in [keys::PEER_FORGET, keys::PEER_SECRECY, keys::PEER_PFS] {
        assert!(!keys.contains(&hidden), "{hidden:?} shown");
    }
}

#[test]
fn naming_an_unsaved_peer_saves_them() {
    let mut app = app!();
    let saved = app.state().peer_count();
    let peer = show_ridge(&mut app);
    turn_to(&mut app, keys::PEER_ALIAS);
    run(&mut app, &[Input::Press]);
    run(&mut app, &typed("Medic"));
    run(&mut app, &[Input::Enter]);
    assert!(peer_detail(app.state()).saved);
    assert_eq!(app.state().peer(peer).unwrap().name.as_str(), "Medic");
    assert_eq!(app.state().peer_count(), saved + 1);
    assert!(!reachable(&mut app).contains(&keys::PEER_SAVE));
}

#[test]
fn a_group_sender_opens_their_page_and_backspace_returns() {
    let mut app = app!();
    view_member(&mut app, 1);
    turn_to(&mut app, keys::MEMBER_OPEN_PEER);
    run(&mut app, &[Input::Press]);
    assert_eq!(shown_name(app.state()), "Sam");
    assert!(!peer_detail(app.state()).saved);
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Member { .. }));
    assert_eq!(focus(app.state()), Some(keys::MEMBER_OPEN_PEER));
}

#[test]
fn saving_or_forgetting_a_group_sender_from_their_page_shows_on_their_member_page() {
    let mut app = app!();
    view_member(&mut app, 1);
    let saved = |state: &State| match state.screen() {
        Screen::Member { member, .. } => member.saved,
        other => panic!("expected a member, got {other:?}"),
    };
    assert!(!saved(app.state()));
    turn_to(&mut app, keys::MEMBER_OPEN_PEER);
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::PEER_SAVE);
    run(&mut app, &[Input::Press]);
    run(&mut app, &[Input::Backspace]);
    assert!(saved(app.state()));
    assert!(!reachable(&mut app).contains(&keys::SAVE_PEER));

    turn_to(&mut app, keys::MEMBER_OPEN_PEER);
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::PEER_FORGET);
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::FORGET_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Member { .. }));
    assert!(!saved(app.state()));
}

#[test]
fn an_unsaved_peer_let_go_closes_their_page() {
    let mut app = app!();
    let peer = show_ridge(&mut app);
    app.state_mut().apply(NodeEvent::PeerRemoved(peer), 0);
    // Back where Show opened it from.
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(focus(app.state()), Some(keys::CHAT_SHOW));
}

#[test]
fn deleting_a_chat_asks_first_and_then_removes_it() {
    let mut app = app!();
    turn_to(&mut app, keys::chat(PAT));
    hold(&mut app);
    turn_to(&mut app, keys::CHAT_DELETE);
    run(&mut app, &[Input::Press]);
    assert_eq!(chat_menu(app.state()), Some(ChatMenu::ConfirmDelete(PAT)));
    assert_eq!(focus(app.state()), Some(keys::DELETE_CANCEL));
    // Cancel keeps it.
    run(&mut app, &[Input::Press]);
    assert_eq!(chat_menu(app.state()), None);
    assert!(app.state().chat(PAT).is_some());

    hold(&mut app);
    turn_to(&mut app, keys::CHAT_DELETE);
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::DELETE_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert_eq!(chat_menu(app.state()), None);
    assert!(app.state().chat(PAT).is_none());
    // The row that took its place is focused.
    let next = app.state().chats[2].id;
    assert_eq!(focus(app.state()), Some(keys::chat(next)));
}

#[test]
fn holding_the_wheel_on_a_group_opens_its_menu_to_show_it() {
    let mut app = app!();
    turn_to(&mut app, keys::chat(TRAIL_CREW));
    assert!(matches!(
        app.state().chat(TRAIL_CREW).expect("chat exists").kind,
        ChatKind::Group { .. }
    ));
    hold(&mut app);
    assert_eq!(chat_menu(app.state()), Some(ChatMenu::Open(TRAIL_CREW)));
    assert_eq!(focus(app.state()), Some(keys::CHAT_SHOW));
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Group { chat, .. } if *chat == TRAIL_CREW));
}

#[test]
fn leaving_a_group_from_its_menu_asks_first() {
    let mut app = app!();
    turn_to(&mut app, keys::chat(TRAIL_CREW));
    hold(&mut app);
    turn_to(&mut app, keys::CHAT_DELETE);
    run(&mut app, &[Input::Press]);
    assert_eq!(chat_menu(app.state()), Some(ChatMenu::ConfirmDelete(TRAIL_CREW)));
    turn_to(&mut app, keys::DELETE_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().chat(TRAIL_CREW), None);
}

#[test]
fn clearing_a_groups_messages_asks_first_and_keeps_the_chat() {
    let mut app = app!();
    turn_to(&mut app, keys::chat(TRAIL_CREW));
    hold(&mut app);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Group { chat, .. } if *chat == TRAIL_CREW));
    let messages = app.state().node.message_count(TRAIL_CREW);
    assert!(messages > 0);
    turn_to(&mut app, keys::CLEAR_MESSAGES);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::CLEAR_CANCEL));
    // Cancel keeps them.
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::CLEAR_MESSAGES));
    assert_eq!(app.state().node.message_count(TRAIL_CREW), messages);

    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::CLEAR_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().node.message_count(TRAIL_CREW), 0);
    assert!(matches!(app.state().screen(), Screen::Group { chat, .. } if *chat == TRAIL_CREW));
    // The row is gone; the next one is focused.
    assert_eq!(focus(app.state()), Some(keys::GROUP_LEAVE));
    let summary = app.state().chat(TRAIL_CREW).expect("the chat stays");
    assert!(summary.preview.is_empty());
    assert!(!summary.unread);
}

#[test]
fn clearing_a_saved_peers_messages_keeps_the_peer_and_the_chat() {
    let mut app = app!();
    turn_to(&mut app, keys::chat(PAT));
    hold(&mut app);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Peer { .. }));
    let messages = app.state().node.message_count(PAT);
    assert!(messages > 0);
    turn_to(&mut app, keys::CLEAR_MESSAGES);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::CLEAR_CANCEL));
    // Backspace is Cancel.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::CLEAR_MESSAGES));
    assert_eq!(app.state().node.message_count(PAT), messages);

    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::CLEAR_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().node.message_count(PAT), 0);
    assert!(matches!(app.state().screen(), Screen::Peer { .. }));
    assert_eq!(focus(app.state()), Some(keys::PEER_FORGET));
    assert!(app.state().chat(PAT).expect("the chat stays").preview.is_empty());
}

#[test]
fn clearing_an_unsaved_peers_messages_focuses_the_row_above() {
    let mut app = app!();
    assert_eq!(focus(app.state()), Some(keys::chat(RIDGE)));
    hold(&mut app);
    run(&mut app, &[Input::Press]);
    let detail = peer_detail(app.state());
    assert!(!detail.saved && !detail.forwards);
    assert!(app.state().node.message_count(RIDGE) > 0);
    turn_to(&mut app, keys::CLEAR_MESSAGES);
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::CLEAR_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().node.message_count(RIDGE), 0);
    // Clear is last; Refresh identity was above it.
    assert_eq!(focus(app.state()), Some(keys::PEER_IDENTITY));
    let summary = app.state().chat(RIDGE).expect("the chat stays");
    assert!(summary.preview.is_empty());
    assert_eq!(draft(app.state(), RIDGE), RIDGE_DRAFT);
}

#[test]
fn a_group_member_offers_no_clear() {
    let mut app = app!();
    view_member(&mut app, 1);
    assert!(matches!(
        app.state().screen(),
        Screen::Member {
            from: MemberFrom::Message(_),
            ..
        }
    ));
    assert_eq!(app.state().shown_messages(), 0);
}

fn actions(state: &State) -> Option<u32> {
    match state.screen() {
        Screen::Conversation { actions, .. } => *actions,
        _ => None,
    }
}

fn reply(state: &State) -> Option<u32> {
    match state.screen() {
        Screen::Conversation { reply, .. } => *reply,
        _ => None,
    }
}

fn reactions(state: &State, message: u32) -> Vec<(Reaction, u8, bool)> {
    let message = state.open_message(message).expect("the message");
    message
        .reactions
        .iter()
        .map(|r| (r.reaction, r.count, r.mine))
        .collect()
}

#[test]
fn pressing_a_message_opens_its_actions_and_backspace_closes_them() {
    let mut app = app!();
    run(&mut app, &[Input::Press, Input::Turn(-1), Input::Press]);
    assert_eq!(actions(app.state()), Some(SEE_YOU));
    assert_eq!(focus(app.state()), Some(keys::REPLY));
    // The palette is above Reply.
    run(&mut app, &[Input::Turn(-1)]);
    assert_eq!(focus(app.state()), Some(keys::MORE_REACTIONS));
    run(&mut app, &[Input::Turn(-1)]);
    assert_eq!(focus(app.state()), Some(keys::reaction(Reaction::Question)));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(actions(app.state()), None);
    assert_eq!(focus(app.state()), Some(keys::message(SEE_YOU)));
}

#[test]
fn more_reacts_with_any_emoji_from_the_picker() {
    let mut app = app!();
    let open_on_answer = [Input::Press, Input::Turn(-2), Input::Press];
    run(&mut app, &open_on_answer);
    turn_to(&mut app, keys::MORE_REACTIONS);
    run(&mut app, &[Input::Press]);
    assert_eq!(actions(app.state()), None);
    let picker = app.state().picker.as_ref().expect("the picker is open");
    assert!(picker.reacting().is_some());
    run(&mut app, &typed("fire"));
    run(&mut app, &[Input::Enter]);
    assert!(app.state().picker.is_none());
    let fire = Reaction::of("\u{1F525}");
    assert!(matches!(fire, Reaction::Emoji(_)));
    assert_eq!(
        reactions(app.state(), ANSWER),
        [(Reaction::Heart, 1, false), (fire, 1, true)]
    );

    // An emote picked there is the emote.
    run(&mut app, &[Input::Backspace, Input::Press]);
    run(&mut app, &open_on_answer[1..]);
    turn_to(&mut app, keys::MORE_REACTIONS);
    run(&mut app, &[Input::Press]);
    run(&mut app, &typed("<3"));
    run(&mut app, &[Input::Enter]);
    assert_eq!(reactions(app.state(), ANSWER), [(Reaction::Heart, 2, true)]);
}

#[test]
fn infinity_reacts_as_the_infinity_sign() {
    for cluster in ["\u{267E}\u{FE0F}", "\u{267E}", "\u{221E}"] {
        assert_eq!(Reaction::of(cluster), Reaction::Infinity);
    }
}

#[test]
fn a_reaction_is_mine_until_chosen_again_and_kept_across_opening_the_chat() {
    let mut app = app!();
    let open_on_answer = [Input::Press, Input::Turn(-2), Input::Press];
    run(&mut app, &open_on_answer);
    // Ridge Medic's heart is there already; mine joins it.
    turn_to(&mut app, keys::reaction(Reaction::Heart));
    run(&mut app, &[Input::Press]);
    assert_eq!(actions(app.state()), None);
    assert_eq!(reactions(app.state(), ANSWER), [(Reaction::Heart, 2, true)]);

    run(&mut app, &[Input::Backspace, Input::Press]);
    assert_eq!(reactions(app.state(), ANSWER), [(Reaction::Heart, 2, true)]);

    // Choosing it again withdraws it.
    run(&mut app, &open_on_answer[1..]);
    turn_to(&mut app, keys::reaction(Reaction::Heart));
    run(&mut app, &[Input::Press]);
    assert_eq!(
        reactions(app.state(), ANSWER),
        [(Reaction::Heart, 1, false)]
    );
}

#[test]
fn typing_with_the_actions_open_goes_to_the_composer() {
    let mut app = app!();
    run(&mut app, &[Input::Press, Input::Turn(-1), Input::Press]);
    run(&mut app, &typed("!"));
    assert_eq!(actions(app.state()), None);
    assert_in_conversation(app.state(), RIDGE);
    assert_eq!(draft(app.state(), RIDGE), format!("{RIDGE_DRAFT}!"));
}

#[test]
fn a_reply_is_dropped_by_backspace_before_backspace_leaves() {
    let mut app = app!();
    run(
        &mut app,
        &[Input::Press, Input::Turn(-3), Input::Press, Input::Press],
    );
    assert_eq!(reply(app.state()), Some(QUESTION));
    assert_in_conversation(app.state(), RIDGE);
    // The field is not being edited: the first Backspace drops the reply
    // and keeps the text, the next leaves.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(reply(app.state()), None);
    assert_in_conversation(app.state(), RIDGE);
    assert_eq!(draft(app.state(), RIDGE), RIDGE_DRAFT);
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
}

#[test]
fn sending_a_reply_ends_it() {
    let mut app = app!();
    run(
        &mut app,
        &[Input::Press, Input::Turn(-3), Input::Press, Input::Press],
    );
    run(&mut app, &[Input::Enter, Input::Enter]);
    assert_eq!(reply(app.state()), None);
    assert_eq!(draft(app.state(), RIDGE), "");
}

#[test]
fn details_open_from_the_actions_and_back_returns_to_the_message() {
    let mut app = app!();
    run(&mut app, &[Input::Press, Input::Turn(-3), Input::Press]);
    turn_to(&mut app, keys::DETAILS);
    run(&mut app, &[Input::Press]);
    let Screen::Details {
        message, details, ..
    } = app.state().screen()
    else {
        panic!("expected details, got {:?}", app.state().screen());
    };
    assert_eq!(*message, QUESTION);
    assert_eq!(details.rssi, Some(-97));
    assert_eq!(focus(app.state()), Some(keys::DETAIL_LIST));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::message(QUESTION)));
    assert_eq!(actions(app.state()), None);
}

/// Turns the wheel down until `key` has focus, through rows the wheel
/// scrolls a step at a time.
fn scroll_to(app: &mut impl Interface, key: FocusKey) {
    for _ in 0..32 {
        if focus(app.state()) == Some(key) {
            return;
        }
        run(app, &[Input::Turn(1)]);
    }
    panic!("never reached {key:?}: {:?}", focus(app.state()));
}

/// The details of my answer to Ridge Medic, which list the repeaters that
/// carried it.
fn answer_details(app: &mut impl Interface) -> Details {
    if !matches!(app.state().screen(), Screen::Details { .. }) {
        run(app, &[Input::Press, Input::Turn(-2), Input::Press]);
        turn_to(app, keys::DETAILS);
        run(app, &[Input::Press]);
    }
    let Screen::Details {
        message, details, ..
    } = app.state().screen()
    else {
        panic!("expected details, got {:?}", app.state().screen());
    };
    assert_eq!(*message, ANSWER);
    details.clone()
}

#[test]
fn my_messages_details_list_the_repeaters_that_carried_it() {
    let mut app = app!();
    let details = answer_details(&mut app);
    let names: Vec<&str> = details.repeaters.iter().map(|r| &*r.name).collect();
    assert_eq!(names, ["Riverbend Camp", "3w*"]);
    assert!(details.repeaters[0].address.is_some());
    assert_eq!(details.repeaters[1].address, None);
    assert_eq!(details.anonymous, 1);
    // Its caption names the first of them.
    let via = message(app.state(), ANSWER).via.expect("repeaters were heard");
    assert_eq!(via.lead.as_deref(), Some("Riverbend Camp"));
    assert_eq!(via.count, 3);

    // A known one opens as the node it is.
    scroll_to(&mut app, keys::repeater(0));
    run(&mut app, &[Input::Press]);
    assert_eq!(shown_name(app.state()), "Riverbend Camp");
}

#[test]
fn a_repeater_known_by_its_hint_is_asked_who_it_is_and_named_once_it_answers() {
    let store = store();
    let mut app = app!(store);
    let details = answer_details(&mut app);
    let hint = details.repeaters[1].hint;
    scroll_to(&mut app, keys::repeater(1));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().identifying().as_slice(), [hint]);
    // The spinner keeps the screen coming back while it waits.
    assert!(app.state().next_deadline().is_some());

    let at = store.next_deadline().expect("the answer is due");
    store.advance(at);
    input::events(&mut app, at);
    let details = answer_details(&mut app);
    assert_eq!(&*details.repeaters[1].name, "Bald Knob");
    assert!(details.repeaters[1].address.is_some());
    assert_eq!(
        message(app.state(), ANSWER).via.unwrap().lead.as_deref(),
        Some("Riverbend Camp")
    );
}

#[test]
fn a_message_to_a_peer_names_its_repeaters_then_waits_then_is_delivered() {
    let store = store();
    let mut app = app!(store);
    open_chat(&mut app, RIDGE);
    let sent = app
        .state()
        .node
        .send(RIDGE, "At the hut", None, false)
        .expect("sent");
    let mut seen = Vec::new();
    let mut now = 0;
    while let Some(at) = store.next_deadline() {
        now = at;
        store.advance(now);
        input::events(&mut app, now);
        let shown = message(app.state(), sent.id);
        let step = (shown.delivery, shown.via.map(|via| via.count));
        if seen.last() != Some(&step) {
            seen.push(step);
        }
    }
    assert!(now > 0);
    assert_eq!(
        seen,
        [
            (Delivery::Sent, None),
            (Delivery::Sent, Some(1)),
            (Delivery::Sent, Some(2)),
            (Delivery::Confirming, Some(2)),
            (Delivery::Delivered, Some(2)),
        ]
    );
}

/// Pat Okafor's last message, which went unconfirmed.
const ANTENNA: u32 = (PAT << 8) | 2;

fn message(state: &State, message: u32) -> umsh_ux_communicator::model::Message {
    state.open_message(message).expect("the message")
}

fn delivery(state: &State, message: u32) -> Delivery {
    self::message(state, message).delivery
}

fn spend_airtime(app: &mut impl Interface, wait: Option<u16>) {
    app.state_mut().apply(NodeEvent::Airtime { wait }, 0);
    app.finalize_view();
}

#[test]
fn an_unconfirmed_message_offers_retry_first() {
    let mut app = app!();
    open_chat(&mut app, PAT);
    run(&mut app, &[Input::Turn(-1)]);
    assert_eq!(focus(app.state()), Some(keys::message(ANTENNA)));
    assert_eq!(delivery(app.state(), ANTENNA), Delivery::Unconfirmed);
    // A press opens its actions, and sends nothing.
    run(&mut app, &[Input::Press]);
    assert_eq!(actions(app.state()), Some(ANTENNA));
    assert_eq!(focus(app.state()), Some(keys::RETRY));
    assert_eq!(delivery(app.state(), ANTENNA), Delivery::Unconfirmed);
    // Backspace closes them; Retry sends it again.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(actions(app.state()), None);
    assert_eq!(delivery(app.state(), ANTENNA), Delivery::Unconfirmed);
    run(&mut app, &[Input::Press, Input::Press]);
    assert_eq!(delivery(app.state(), ANTENNA), Delivery::Sending);
    assert_eq!(actions(app.state()), None);
    // On its way again, it is a message like any other.
    run(&mut app, &[Input::Press]);
    assert_eq!(actions(app.state()), Some(ANTENNA));
    // And it stays on its way when the chat opens again.
    run(
        &mut app,
        &[Input::Backspace, Input::Backspace, Input::Press],
    );
    assert_eq!(delivery(app.state(), ANTENNA), Delivery::Sending);
}

#[test]
fn deleting_an_unconfirmed_message_asks_first() {
    let mut app = app!();
    open_chat(&mut app, PAT);
    run(&mut app, &[Input::Turn(-1)]);
    assert_eq!(focus(app.state()), Some(keys::message(ANTENNA)));
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::DELETE_MESSAGE);
    run(&mut app, &[Input::Press]);
    assert_eq!(actions(app.state()), None);
    assert_eq!(unsent(app.state()), Some(ANTENNA));
    assert_eq!(focus(app.state()), Some(keys::DELETE_MESSAGE_CANCEL));
    // Cancel keeps it.
    run(&mut app, &[Input::Press]);
    assert_eq!(unsent(app.state()), None);
    assert_eq!(focus(app.state()), Some(keys::message(ANTENNA)));
    assert!(!message(app.state(), ANTENNA).deleted);

    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::DELETE_MESSAGE);
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::DELETE_MESSAGE_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert_eq!(unsent(app.state()), None);
    assert!(message(app.state(), ANTENNA).deleted);
    // What stands in for it takes no focus.
    assert_eq!(focus(app.state()), Some(keys::COMPOSER));
}

/// The fixture's chat of message states, which holds a session with
/// forward secrecy, and my message in it that went undelivered for want of
/// one.
const STATES: u32 = 7;
const SECRET: u32 = (STATES << 8) | 7;

fn unsent(state: &State) -> Option<u32> {
    match state.screen() {
        Screen::Conversation { unsent, .. } => unsent.and_then(Unsent::message),
        _ => None,
    }
}

fn forward_secret(state: &State, message: u32) -> bool {
    self::message(state, message).forward_secret
}

#[test]
fn an_undelivered_message_under_forward_secrecy_asks_before_going_without() {
    let mut app = app!();
    app.state_mut().open_chat(STATES);
    app.finalize_view();
    assert!(app.state().chat(STATES).unwrap().forward_secret);
    assert!(forward_secret(app.state(), SECRET));
    app.state_mut().retry(SECRET);
    app.finalize_view();
    assert_eq!(unsent(app.state()), Some(SECRET));
    assert_eq!(focus(app.state()), Some(keys::RESEND));
    assert_eq!(delivery(app.state(), SECRET), Delivery::Undelivered);

    // Back leaves it as it was.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(unsent(app.state()), None);
    assert_eq!(focus(app.state()), Some(keys::message(SECRET)));
    assert_eq!(delivery(app.state(), SECRET), Delivery::Undelivered);

    // Going without, it is mine like any other.
    run(&mut app, &[Input::Press, Input::Press]);
    assert_eq!(unsent(app.state()), Some(SECRET));
    turn_to(&mut app, keys::RESEND_WITHOUT_SECRECY);
    run(&mut app, &[Input::Press]);
    assert_eq!(unsent(app.state()), None);
    assert_eq!(delivery(app.state(), SECRET), Delivery::Sending);
    assert!(!forward_secret(app.state(), SECRET));
}

#[test]
fn trying_again_keeps_forward_secrecy() {
    let mut app = app!();
    app.state_mut().open_chat(STATES);
    app.finalize_view();
    app.state_mut().retry(SECRET);
    app.finalize_view();
    run(&mut app, &[Input::Press]);
    assert_eq!(unsent(app.state()), None);
    assert_eq!(delivery(app.state(), SECRET), Delivery::Sending);
    assert!(forward_secret(app.state(), SECRET));
}

/// A draft begun under forward secrecy keeps it when the session ends
/// before it is sent, and goes under it; one begun after shows what is
/// sent now.
#[test]
fn a_draft_begun_under_forward_secrecy_keeps_it() {
    let store = store();
    let mut app = app!(store);
    open_chat(&mut app, STATES);
    run(&mut app, &typed("On my way"));
    assert!(app.state().chat(STATES).unwrap().composes_secret());
    store.end_states_secrecy();
    input::events(&mut app, tick(0));
    let summary = app.state().chat(STATES).unwrap();
    assert!(!summary.forward_secret);
    assert!(summary.composes_secret(), "the draft keeps it");

    run(&mut app, &[Input::Enter]);
    let sent = messages(app.state())
        .into_iter()
        .find(|m| m.text.as_str() == "On my way")
        .expect("it was sent");
    assert!(sent.forward_secret, "and went under it");
    run(&mut app, &typed("Here"));
    assert!(!app.state().chat(STATES).unwrap().composes_secret());
}

#[test]
fn spent_airtime_keeps_the_draft_and_holds_a_retry() {
    let mut app = app!();
    open_chat(&mut app, PAT);
    spend_airtime(&mut app, Some(100));
    run(&mut app, &typed("Also the 18650s"));
    run(&mut app, &[Input::Enter]);
    assert_eq!(draft(app.state(), PAT), "Also the 18650s");
    assert_eq!(messages(app.state()).len(), 3);
    run(&mut app, &[Input::Turn(-1), Input::Press]);
    assert_eq!(delivery(app.state(), ANTENNA), Delivery::Unconfirmed);

    spend_airtime(&mut app, None);
    run(&mut app, &[Input::Press]);
    assert_eq!(delivery(app.state(), ANTENNA), Delivery::Sending);
    // The first Enter takes up the draft again; the second sends it.
    run(&mut app, &[Input::Turn(1), Input::Enter, Input::Enter]);
    assert_eq!(draft(app.state(), PAT), "");
}

/// Trail Crew, the chat the fixture's first arrival comes in.
const TRAIL_CREW: u32 = 2;

/// Takes in the fixture's next message to arrive, at `now`, as a board
/// would. Returns whether it calls for attention.
fn arrive(app: &mut impl Interface, store: &fixture::Store, now: u64) -> bool {
    assert!(store.arrive(), "an arrival left");
    input::events(app, now)
}

/// Takes in a message saying `text` that arrives in `chat` at `now`.
/// Returns whether it calls for attention.
fn arrive_in(
    app: &mut impl Interface,
    store: &fixture::Store,
    chat: u32,
    text: &str,
    now: u64,
) -> bool {
    store.arrive_in(chat, text);
    input::events(app, now)
}

#[test]
fn a_message_from_elsewhere_shows_a_banner_that_takes_no_key() {
    let store = store();
    let mut app = app!(store);
    // Typing in Ridge Medic, between "hot" and " coffee".
    run(&mut app, &[Input::Press, Input::Enter, Input::Turn(-7)]);
    assert!(arrive(&mut app, store, 1000));
    let banner = app.state().banner.expect("a banner");
    assert_eq!(banner.notice, Notice::Message(TRAIL_CREW));
    assert_eq!(app.state().chats[0].id, TRAIL_CREW);
    assert!(app.state().chats[0].unread);
    // Typing goes on where it was.
    run(&mut app, &typed("ed"));
    assert_eq!(
        draft(app.state(), RIDGE),
        "On my way, save me some hoted coffee"
    );
    // And it goes by itself.
    app.state_mut().expire(banner.until - 1);
    assert!(app.state().banner.is_some());
    app.state_mut().expire(banner.until);
    assert_eq!(app.state().banner, None);
    // Enter still sends the draft it interrupted.
    run(&mut app, &[Input::Enter]);
    assert_eq!(draft(app.state(), RIDGE), "");
}

#[test]
fn a_message_in_the_open_chat_joins_it_without_a_banner() {
    let store = store();
    let mut app = app!(store);
    open_chat(&mut app, TRAIL_CREW);
    let before = messages(app.state()).len();
    assert!(!arrive(&mut app, store, 0));
    assert_eq!(app.state().banner, None);
    assert!(!app.state().chats[0].unread);
    let shown = messages(app.state());
    assert_eq!(shown.len(), before + 1);
    assert_eq!(shown.last().unwrap().direction, Direction::Inbound);
}

#[test]
fn the_list_shows_a_message_arrive_without_a_banner() {
    let store = store();
    let mut app = app!(store);
    assert!(arrive(&mut app, store, 0));
    assert_eq!(app.state().banner, None);
    assert_eq!(app.state().chats[0].id, TRAIL_CREW);
    // Focus stays on the chat it was on.
    assert_eq!(focus(app.state()), Some(keys::chat(RIDGE)));
}

#[test]
fn a_muted_chat_does_not_call_for_attention() {
    let store = store();
    let mut app = app!(store);
    run(&mut app, &[Input::Press]);
    // The Public group is muted.
    assert!(!arrive_in(&mut app, store, 4, "Mill Creek is clear", 0));
    assert_eq!(app.state().banner, None);
    assert_eq!(app.state().chats[0].id, 4);
}

// ─── Requests ────────────────────────────────────────────────────────

/// A stranger's message opens a request, and returns it, taken in at
/// `now`; returns too whether it called for attention.
fn request_arrives(
    app: &mut impl Interface,
    store: &fixture::Store,
    text: &str,
    now: u64,
) -> (u32, bool) {
    let chat = store.request_arrives(text);
    (chat, input::events(app, now))
}

#[test]
fn a_request_calls_for_no_attention_and_sounds_softly_once() {
    let store = store();
    let mut app = app!(store);
    // Anywhere but the list, another chat's message shows a banner.
    open_chat(&mut app, RIDGE);
    let unread = app.state().unread_chats();
    let (chat, noticed) = request_arrives(&mut app, store, "Hello?", tick(1000));
    assert!(!noticed);
    assert_eq!(app.state().banner, None);
    assert_eq!(app.state_mut().take_cue(), Some(Cue::InChat));
    assert_eq!(app.state().unread_chats(), unread);
    assert!(app.state().chat(chat).is_some_and(|c| c.request));
    // A later message in it arrives as a change, and makes no sound.
    store.request_continues(chat, "Anyone?");
    assert!(!input::events(&mut app, tick(1000)));
    assert_eq!(app.state_mut().take_cue(), None);
    assert_eq!(app.state().banner, None);
}

#[test]
fn requests_while_dark_are_listed_once_and_lock_nothing() {
    let store = store();
    let mut app = app!(store);
    app.state_mut().screen_off(5000);
    request_arrives(&mut app, store, "Hello?", 5100);
    assert!(!app.state().lock.locked);
    request_arrives(&mut app, store, "Hi there", 5200);
    let requests: Vec<_> = app.state().arrived.iter().filter(|a| a.request).collect();
    assert_eq!(requests.len(), 1);
    assert_eq!(app.state().arrived.len(), 1);
    // An ordinary message still locks, and is listed beside them.
    assert!(arrive_in(&mut app, store, RIDGE, "Coffee's on", 5300));
    assert!(app.state().lock.locked);
    assert_eq!(app.state().arrived.len(), 2);
    app.finalize_view();
}

#[test]
fn requests_head_the_list_and_are_saved_or_deleted_there() {
    let store = store();
    let mut app = app!(store);
    let (first, _) = request_arrives(&mut app, store, "Hello?", tick(1000));
    let (second, _) = request_arrives(&mut app, store, "Hi there", tick(1000));
    let node = app.state().node;
    assert_eq!(node.request_count(), 2);
    assert!((0..node.chat_count()).all(|i| ![Some(first), Some(second)].contains(&node.chat_at(i))));

    // Requests heads the list, and opens them, the newest first.
    turn_to(&mut app, keys::REQUESTS);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Requests { .. }));
    assert_eq!(focus(app.state()), Some(keys::chat(second)));
    run(&mut app, &[Input::Press]);
    assert_in_conversation(app.state(), second);
    assert!(app.state().chat(second).is_some_and(|c| c.request));

    // Save takes it up: it joins the chats.
    app.state_mut().save_request();
    assert!(!input::events(&mut app, tick(1000)));
    assert!(!app.state().chat(second).unwrap().request);
    assert_eq!(app.state().node.request_count(), 1);
    app.finalize_view();

    // Delete removes the other, and with none left, the list is back.
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Requests { .. }));
    turn_to(&mut app, keys::chat(first));
    run(&mut app, &[Input::Press]);
    assert_in_conversation(app.state(), first);
    turn_to(&mut app, keys::REQUEST_DELETE);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().node.request_count(), 0);
    assert!(app.state().node.chat(first).is_none());
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    // Requests no longer heads the list.
    assert_ne!(focus(app.state()), Some(keys::REQUESTS));
}

// ─── Sounds ──────────────────────────────────────────────────────────

#[test]
fn a_direct_message_and_a_group_message_each_sound_their_own() {
    let store = store();
    let mut app = app!(store);
    assert_eq!(app.state_mut().take_cue(), None);
    assert!(arrive_in(&mut app, store, PAT, "Got it", tick(1000)));
    assert_eq!(app.state_mut().take_cue(), Some(Cue::Direct));
    assert!(arrive_in(&mut app, store, TRAIL_CREW, "Heading up", tick(1000)));
    assert_eq!(app.state_mut().take_cue(), Some(Cue::Group));
    assert_eq!(app.state_mut().take_cue(), None);
}

#[test]
fn a_muted_chat_makes_no_sound() {
    let store = store();
    let mut app = app!(store);
    // The Public group is muted.
    arrive_in(&mut app, store, 4, "Mill Creek is clear", tick(1000));
    assert_eq!(app.state_mut().take_cue(), None);
}

#[test]
fn a_message_in_the_open_chat_sounds_quietly() {
    let store = store();
    let mut app = app!(store);
    open_chat(&mut app, TRAIL_CREW);
    assert!(!arrive(&mut app, store, tick(1000)));
    assert_eq!(app.state_mut().take_cue(), Some(Cue::InChat));
}

#[test]
fn a_burst_of_messages_sounds_once_for_the_one_that_matters_most() {
    let store = store();
    let mut app = app!(store);
    store.arrive_in(TRAIL_CREW, "One");
    store.arrive_in(PAT, "Two");
    store.arrive_in(TRAIL_CREW, "Three");
    assert!(input::events(&mut app, tick(1000)));
    assert_eq!(app.state_mut().take_cue(), Some(Cue::Direct));
    assert_eq!(app.state_mut().take_cue(), None);
}

#[test]
fn a_message_sounds_as_it_is_sent_and_again_as_it_comes_out() {
    let store = store();
    let mut app = app!(store);
    app.state_mut().send(RIDGE);
    assert_eq!(app.state_mut().take_cue(), Some(Cue::Sent));
    let mut cues = Vec::new();
    while let Some(at) = store.next_deadline() {
        store.advance(at);
        input::events(&mut app, at);
        cues.extend(app.state_mut().take_cue());
    }
    assert_eq!(cues, [Cue::Delivered]);
    // One that went unconfirmed sounds unlike one delivered.
    store.settle(PAT, ANTENNA);
    input::events(&mut app, tick(1000));
    assert_eq!(app.state_mut().take_cue(), Some(Cue::Unconfirmed));
}

#[test]
fn the_mute_key_switches_sounds_anywhere() {
    let mut app = app!();
    run(&mut app, &[Input::Mute]);
    assert_eq!(app.state().node.sound_enabled(), Some(false));
    assert!(app.state().status.silent);
    // Locked too.
    app.state_mut().lock();
    app.finalize_view();
    assert!(app.state().lock.locked);
    run(&mut app, &[Input::Mute]);
    assert_eq!(app.state().node.sound_enabled(), Some(true));
    assert!(!app.state().status.silent);
}

#[test]
fn with_sounds_off_nothing_sounds_and_the_strip_says_so() {
    let store = store();
    let mut app = app!(store);
    assert!(!app.state().status.silent);
    app.state_mut().open_sounds();
    app.finalize_view();
    assert_eq!(focus(app.state()), Some(keys::SOUNDS_ENABLED));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().node.sound_enabled(), Some(false));
    assert!(app.state().status.silent);
    // Still called to attention, in silence.
    assert!(arrive_in(&mut app, store, PAT, "Got it", tick(1000)));
    assert_eq!(app.state_mut().take_cue(), None);
    app.state_mut().send(RIDGE);
    assert_eq!(app.state_mut().take_cue(), None);

    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().node.sound_enabled(), Some(true));
    assert!(!app.state().status.silent);
    assert!(arrive_in(&mut app, store, PAT, "Again", tick(1000)));
    assert_eq!(app.state_mut().take_cue(), Some(Cue::Direct));
}

#[test]
fn pressing_volume_lets_turning_change_it_and_plays_it_at_each_level() {
    let store = store();
    let mut app = app!(store);
    app.state_mut().open_sounds();
    app.finalize_view();
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::VOLUME));
    let before = app.state().node.sound_volume();
    run(&mut app, &[Input::Press]);
    assert!(app.state().adjusting_volume());
    // Turned up, louder, and heard at the new level.
    run(&mut app, &[Input::Turn(-1)]);
    assert!(app.state().node.sound_volume() > before);
    assert_eq!(app.state_mut().take_cue(), Some(Cue::Direct));
    assert_eq!(focus(app.state()), Some(keys::VOLUME));
    run(&mut app, &[Input::Turn(3)]);
    assert!(app.state().node.sound_volume() < before);
    // Pressed again, turning moves on.
    run(&mut app, &[Input::Press, Input::Turn(-1)]);
    assert!(!app.state().adjusting_volume());
    assert_eq!(focus(app.state()), Some(keys::SOUNDS_ENABLED));
}

#[test]
fn a_level_rows_arrows_change_its_own_setting_and_no_other() {
    let store = store();
    let mut app = app!(store);
    let levels = |app: &App| {
        let node = app.state().node;
        (node.brightness(), node.sound_volume())
    };
    // Brightness focused, not pressed: across, the trackball sets the
    // brightness.
    open_category(&mut app, keys::DISPLAY);
    assert_eq!(focus(app.state()), Some(keys::BRIGHTNESS));
    let (brightness, volume) = levels(&app);
    run(&mut app, &[Input::Move(Arrow::Left)]);
    assert!(levels(&app).0 < brightness);
    assert_eq!(levels(&app).1, volume);
    // And Volume's sets the volume.
    app.state_mut().open_sounds();
    app.finalize_view();
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::VOLUME));
    let (brightness, volume) = levels(&app);
    run(&mut app, &[Input::Move(Arrow::Left)]);
    assert_eq!(levels(&app).0, brightness);
    assert!(levels(&app).1 < volume);
    run(&mut app, &[Input::Move(Arrow::Right), Input::Move(Arrow::Right)]);
    assert_eq!(levels(&app).0, brightness);
    assert!(levels(&app).1 > volume);
}

/// Jo Reyes, the chat of the fixture's last arrival.
const JO: u32 = 5;

/// Locks the interface, as the lock button does, and lets it settle.
fn lock(app: &mut impl Interface) {
    app.state_mut().lock();
    app.finalize_view();
}

fn arrived(state: &State) -> Vec<(u32, String)> {
    state
        .arrived
        .iter()
        .map(|a| (a.chat, a.text.as_str().to_owned()))
        .collect()
}

#[test]
fn a_dark_panel_locks_after_a_moment_unless_it_lights_first() {
    let mut app = app!();
    app.state_mut().screen_off(10_000);
    app.state_mut().expire(10_999);
    assert!(!app.state().lock.locked);
    // Lit again in time: still unlocked.
    app.state_mut().screen_on(10_500);
    app.state_mut().expire(12_000);
    assert!(!app.state().lock.locked);
    app.state_mut().screen_off(20_000);
    assert_eq!(app.state().next_deadline(), Some(21_000));
    app.state_mut().expire(21_000);
    assert!(app.state().lock.locked);
}

/// Whether turning is part of unlocking, as it is with a wheel.
fn turning_unlocks() -> bool {
    BOARD.controls.unlock == Unlock::TurnThenPress
}

#[test]
fn five_steps_down_and_a_press_unlock_to_where_it_was() {
    if !turning_unlocks() {
        return;
    }
    let store = store();
    let mut app = app!(store);
    // Reading Ridge Medic's last message.
    run(&mut app, &[Input::Press, Input::Turn(-1)]);
    let held = focus(app.state());
    assert_eq!(held, Some(keys::message(SEE_YOU)));
    lock(&mut app);
    assert!(app.state().lock.locked);
    quick(&mut app, &[Input::Turn(4)]);
    assert!(!app.state().lock.ready());
    quick(&mut app, &[Input::Turn(1)]);
    assert!(app.state().lock.ready());
    quick(&mut app, &[Input::Press]);
    assert!(!app.state().lock.locked);
    assert!(matches!(
        app.state().screen(),
        Screen::Conversation { chat: RIDGE, .. }
    ));
    assert_eq!(focus(app.state()), held);
}

#[test]
fn a_press_before_the_steps_or_after_the_window_does_nothing() {
    if !turning_unlocks() {
        return;
    }
    let mut app = app!();
    lock(&mut app);
    quick(&mut app, &[Input::Press, Input::Turn(3), Input::Press]);
    assert!(app.state().lock.locked);
    quick(&mut app, &[Input::Turn(2)]);
    assert!(app.state().lock.ready());
    // Once the window has passed, the bar starts over.
    tick(umsh_ux_communicator::lock::UNLOCK_WINDOW_MS);
    quick(&mut app, &[Input::Press]);
    assert!(app.state().lock.locked);
    assert_eq!(app.state().lock.steps, 0);
    assert!(!app.state().lock.ready());
}

#[test]
fn turning_up_takes_steps_back() {
    if !turning_unlocks() {
        return;
    }
    let mut app = app!();
    lock(&mut app);
    quick(&mut app, &[Input::Turn(5), Input::Turn(-2)]);
    assert_eq!(app.state().lock.steps, 3);
    assert!(!app.state().lock.ready());
    quick(&mut app, &[Input::Turn(-9)]);
    assert_eq!(app.state().lock.steps, 0);
}

#[test]
fn a_press_alone_unlocks_to_where_it_was_where_turning_is_no_part() {
    if turning_unlocks() {
        return;
    }
    let mut app = app!();
    run(&mut app, &[Input::Press, Input::Turn(-1)]);
    let held = focus(app.state());
    lock(&mut app);
    // Turning neither unlocks nor counts toward it.
    quick(&mut app, &[Input::Turn(5)]);
    assert!(app.state().lock.locked);
    assert_eq!(app.state().lock.steps, 0);
    quick(&mut app, &[Input::Press]);
    assert!(!app.state().lock.locked);
    assert_eq!(focus(app.state()), held);
}

#[test]
fn keys_do_nothing_while_locked() {
    let mut app = app!();
    // Ridge Medic, its draft being written.
    run(&mut app, &[Input::Press, Input::Enter]);
    lock(&mut app);
    run(&mut app, &typed("hi"));
    run(&mut app, &[Input::Enter, Input::Backspace, Input::Space]);
    assert!(app.state().lock.locked);
    assert_eq!(draft(app.state(), RIDGE), RIDGE_DRAFT);
}

#[test]
fn messages_while_locked_are_listed_newest_first_and_call_for_attention() {
    let store = store();
    let mut app = app!(store);
    lock(&mut app);
    assert!(arrive(&mut app, store, 1000));
    assert!(arrive(&mut app, store, 2000));
    assert!(arrive(&mut app, store, 3000));
    assert_eq!(app.state().banner, None);
    assert_eq!(
        arrived(app.state()),
        [
            (JO, "Are you on the ridge yet?".to_owned()),
            (PAT, "Got the antenna. Bringing two.".to_owned()),
            (
                TRAIL_CREW,
                "Sam: Will wait 10 min at the saddle, then we head down".to_owned()
            ),
        ]
    );
    // A muted chat is listed, and calls for nothing.
    assert!(!arrive_in(&mut app, store, 4, "Mill Creek is clear", 4000));
    assert_eq!(app.state().arrived[0].chat, 4);
    // Unlocking lets them go; the chats wait at the top of the list.
    quick(&mut app, &[Input::Turn(5), Input::Press]);
    assert!(!app.state().lock.locked);
    assert!(app.state().arrived.is_empty());
    assert_eq!(app.state().chats[0].id, 4);
}

#[test]
fn a_message_just_after_going_dark_locks_at_once() {
    let store = store();
    let mut app = app!(store);
    // Reading Ridge Medic when the panel goes dark: a message there is
    // not being read.
    run(&mut app, &[Input::Press]);
    app.state_mut().screen_off(5000);
    assert!(arrive_in(&mut app, store, RIDGE, "Coffee's on", 5100));
    assert!(app.state().lock.locked);
    assert!(app.state().chats[0].unread);
    assert_eq!(arrived(app.state()), [(RIDGE, "Coffee's on".to_owned())]);
}

#[test]
fn turning_with_alt_held_while_locked_sets_brightness_not_the_bar() {
    let mut app = app!();
    let level = |app: &App| brightness_level(app.state().node.brightness());
    let before = level(&app);
    lock(&mut app);
    quick(
        &mut app,
        &[
            Input::Modifier {
                modifier: Modifier::Alt,
                down: true,
            },
            Input::Turn(-2),
            Input::Modifier {
                modifier: Modifier::Alt,
                down: false,
            },
        ],
    );
    assert_eq!(app.state().lock.steps, 0);
    assert_eq!(level(&app), before + 2);
}

#[test]
fn a_let_go_while_locked_turns_toward_unlocking_again() {
    let mut app = app!();
    let level = |app: &App| brightness_level(app.state().node.brightness());
    let before = level(&app);
    lock(&mut app);
    quick(
        &mut app,
        &[
            Input::Modifier {
                modifier: Modifier::Alt,
                down: true,
            },
            Input::LetGo,
            Input::Turn(2),
        ],
    );
    assert_eq!(level(&app), before);
    if BOARD.controls.unlock == Unlock::TurnThenPress {
        assert_eq!(app.state().lock.steps, 2);
    }
}

#[test]
fn a_group_send_ends_at_sent() {
    let mut app = app!();
    open_chat(&mut app, TRAIL_CREW);
    run(&mut app, &[Input::Enter]);
    run(&mut app, &typed("Switchbacks, 15 min out"));
    run(&mut app, &[Input::Enter]);
    let sent = messages(app.state()).pop().expect("the message sent");
    assert_eq!(sent.text.as_str(), "Switchbacks, 15 min out");
    // Multicast has no acknowledgment to wait for.
    assert_eq!(sent.delivery, Delivery::Sent);
}

/// Opens the actions of the Trail Crew message `back` from its newest, and
/// presses View member.
fn view_member(app: &mut impl Interface, back: i8) {
    open_chat(app, TRAIL_CREW);
    run(app, &[Input::Turn(-back), Input::Press]);
    turn_to(app, keys::VIEW_MEMBER);
    run(app, &[Input::Press]);
}

#[test]
fn a_member_not_yet_known_offers_to_request_their_identity() {
    let mut app = app!();
    view_member(&mut app, 2);
    let Screen::Member {
        from: MemberFrom::Message(message),
        member,
        ..
    } = app.state().screen()
    else {
        panic!("expected a member, got {:?}", app.state().screen());
    };
    let message = *message;
    assert_eq!(member.hint.as_str(), "4Fz*");
    assert_eq!(member.address, None);
    assert_eq!(focus(app.state()), Some(keys::REQUEST_IDENTITY));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::message(message)));
    assert_eq!(actions(app.state()), None);
}

#[test]
fn a_known_member_shows_their_address() {
    let mut app = app!();
    view_member(&mut app, 1);
    let Screen::Member { member, .. } = app.state().screen() else {
        panic!("expected a member, got {:?}", app.state().screen());
    };
    assert_eq!(member.sender.name.as_str(), "Sam");
    assert!(member.address.is_some());
    assert_eq!(focus(app.state()), Some(keys::MESSAGE_MEMBER));
}

#[test]
fn a_peer_message_has_no_member_to_view() {
    let mut app = app!();
    run(&mut app, &[Input::Press, Input::Turn(-3), Input::Press]);
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::DETAILS));
}

/// Member 4Fz*'s message, which others have reacted to with 👍 and ‼.
const BEHIND_YOU: u32 = (TRAIL_CREW << 8) | 1;

#[test]
fn changing_my_reaction_moves_it_between_shared_chips() {
    let mut app = app!();
    open_chat(&mut app, TRAIL_CREW);
    run(&mut app, &[Input::Turn(-2)]);
    assert_eq!(focus(app.state()), Some(keys::message(BEHIND_YOU)));
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::reaction(Reaction::ThumbsUp));
    run(&mut app, &[Input::Press]);
    assert_eq!(
        reactions(app.state(), BEHIND_YOU),
        [(Reaction::ThumbsUp, 2, true), (Reaction::Exclaim, 1, false)]
    );
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::reaction(Reaction::Exclaim));
    run(&mut app, &[Input::Press]);
    assert_eq!(
        reactions(app.state(), BEHIND_YOU),
        [(Reaction::ThumbsUp, 1, false), (Reaction::Exclaim, 2, true)]
    );
}

fn shown_member(state: &State) -> (&umsh_ux_communicator::model::Member, bool) {
    match state.screen() {
        Screen::Member {
            member, requested, ..
        } => (member, *requested),
        other => panic!("expected a member, got {other:?}"),
    }
}

#[test]
fn an_identity_that_arrives_names_the_member_everywhere() {
    let store = store();
    let mut app = app!(store);
    view_member(&mut app, 2);
    assert!(!store.answer_identity(), "nothing asked yet");
    run(&mut app, &[Input::Press]);
    assert!(shown_member(app.state()).1, "requested");
    assert!(store.answer_identity());
    input::events(&mut app, 0);

    let (member, _) = shown_member(app.state());
    assert_eq!(member.sender.name.as_str(), "Robin Hale");
    assert_eq!(member.hint.as_str(), "4FzR");
    assert!(member.address.is_some());
    assert_eq!(focus(app.state()), Some(keys::MESSAGE_MEMBER));
    let sender = app.state().open_message(BEHIND_YOU);
    assert_eq!(
        sender
            .as_ref()
            .and_then(|m| m.sender.as_ref())
            .map(|s| s.name.as_str()),
        Some("Robin Hale")
    );
}

#[test]
fn save_peer_goes_once_saved_and_message_opens_a_direct_chat() {
    let mut app = app!();
    view_member(&mut app, 1);
    turn_to(&mut app, keys::SAVE_PEER);
    run(&mut app, &[Input::Press]);
    assert!(shown_member(app.state()).0.saved);
    assert_eq!(
        app.state().peer_at(0).as_ref().map(|p| p.name.as_str()),
        Some("Sam")
    );
    assert_eq!(focus(app.state()), Some(keys::MESSAGE_MEMBER));

    run(&mut app, &[Input::Press]);
    let chat = match app.state().screen() {
        Screen::Conversation { chat, .. } => *chat,
        other => panic!("expected a conversation, got {other:?}"),
    };
    assert_eq!(app.state().chat(chat).map(|c| c.name.as_str()), Some("Sam"));
    assert_eq!(app.state().chats.first().map(|c| c.id), Some(chat));
    assert_in_conversation(app.state(), chat);
    // Back goes to the list, at the new chat's row.
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(focus(app.state()), Some(keys::chat(chat)));
}

/// Jo's invitation to Base Camp.
const INVITE: u32 = (JO << 8) | 2;

/// Opens Jo's chat and turns up to the invitation, through the tall
/// message, which the wheel scrolls through first.
fn to_invite(app: &mut impl Interface) {
    open_chat(app, JO);
    for _ in 0..20 {
        if focus(app.state()) == Some(keys::message(INVITE)) {
            return;
        }
        run(app, &[Input::Turn(-1)]);
    }
    panic!("never reached the invitation: {:?}", focus(app.state()));
}

fn joined_chat(state: &State) -> u32 {
    match state.screen() {
        Screen::Conversation { chat, .. } => *chat,
        other => panic!("expected a conversation, got {other:?}"),
    }
}

#[test]
fn an_invitation_offers_joining_first_and_join_opens_the_group() {
    let mut app = app!();
    to_invite(&mut app);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::JOIN));
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Join { .. }));
    assert_eq!(focus(app.state()), Some(keys::JOIN_GROUP));
    // Nothing is joined until Join group.
    let before = app.state().chats.len();
    run(&mut app, &[Input::Backspace]);
    assert_eq!(app.state().chats.len(), before);
    assert_eq!(focus(app.state()), Some(keys::message(INVITE)));

    run(&mut app, &[Input::Press, Input::Press, Input::Press]);
    let chat = joined_chat(app.state());
    assert_in_conversation(app.state(), chat);
    let summary = app.state().chat(chat).expect("joined");
    assert_eq!(summary.name.as_str(), "Base Camp");
    assert_eq!(
        summary.kind,
        ChatKind::Group {
            access: GroupAccess::Private
        }
    );
    assert_eq!(app.state().chats.first().map(|c| c.id), Some(chat));

    // Joining again opens the same group.
    run(&mut app, &[Input::Backspace]);
    to_invite(&mut app);
    run(&mut app, &[Input::Press, Input::Press, Input::Press]);
    assert_eq!(joined_chat(app.state()), chat);
    assert_eq!(app.state().chats.len(), before + 1);
}

#[test]
fn a_group_joined_can_be_called_something_else_here() {
    let mut app = app!();
    to_invite(&mut app);
    run(&mut app, &[Input::Press, Input::Press]);
    turn_to(&mut app, keys::JOIN_NAME);
    run(&mut app, &[Input::Press]);
    run(&mut app, &[Input::Backspace; 4]);
    run(&mut app, &typed("Hut"));
    run(&mut app, &[Input::Enter]);
    turn_to(&mut app, keys::JOIN_GROUP);
    run(&mut app, &[Input::Press]);
    let chat = joined_chat(app.state());
    assert_eq!(
        app.state().chat(chat).map(|c| c.name.as_str()),
        Some("Base Hut")
    );
}

const EMERGENCY: u32 = 6;
/// The fixture's chat of messages in every state.
const STATES_CHAT: u32 = 7;

#[test]
fn emergency_is_open_and_its_sends_end_at_sent() {
    let mut app = app!();
    open_chat(&mut app, EMERGENCY);
    let kind = app
        .state()
        .chat(EMERGENCY)
        .expect("joined from the start")
        .kind;
    assert_eq!(
        kind,
        ChatKind::Group {
            access: GroupAccess::Clear
        }
    );
    assert!(kind.is_open());
    run(&mut app, &[Input::Enter]);
    run(&mut app, &typed("Heading down"));
    run(&mut app, &[Input::Enter]);
    certify(&mut app);
    assert_eq!(
        messages(app.state()).last().map(|m| m.delivery),
        Some(Delivery::Sent)
    );
}

fn warned(state: &State) -> bool {
    matches!(
        state.screen(),
        Screen::Conversation {
            unsent: Some(Unsent::CertifyEmergency { .. }),
            ..
        }
    )
}

/// Turns from Cancel, which the warning opens on, to Certify and Send,
/// and presses it.
fn certify(app: &mut impl Interface) {
    assert!(warned(app.state()));
    assert_eq!(focus(app.state()), Some(keys::EMERGENCY_CANCEL));
    run(app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::EMERGENCY_CERTIFY));
    run(app, &[Input::Press]);
    assert!(!warned(app.state()));
}

#[test]
fn the_first_message_on_emergency_waits_on_the_warning() {
    let mut app = app!();
    open_chat(&mut app, EMERGENCY);
    let before = messages(app.state()).len();
    run(&mut app, &[Input::Enter]);
    run(&mut app, &typed("Smoke on the ridge"));
    run(&mut app, &[Input::Enter]);
    assert!(warned(app.state()));
    assert_eq!(messages(app.state()).len(), before, "nothing went");

    // Cancel, as Backspace and pressing twice in one place are, sends
    // nothing and leaves the group, keeping the draft.
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    let draft = app.state().chat(EMERGENCY).map(|c| c.draft.text().to_owned());
    assert_eq!(draft.as_deref(), Some("Smoke on the ridge"));

    open_chat(&mut app, EMERGENCY);
    assert_eq!(messages(app.state()).len(), before);
    run(&mut app, &[Input::Enter, Input::Enter]);
    certify(&mut app);
    assert_eq!(messages(app.state()).len(), before + 1);

    // Once certified, EMERGENCY is like any other group.
    run(&mut app, &[Input::Enter]);
    run(&mut app, &typed("Crew on scene"));
    run(&mut app, &[Input::Enter]);
    assert!(!warned(app.state()));
    assert_eq!(messages(app.state()).len(), before + 2);
}

/// A reaction goes on the air too, so on `EMERGENCY` it waits on the
/// warning as a message does; turning the warning down stays with the
/// message.
#[test]
fn a_reaction_on_emergency_waits_on_the_warning() {
    let mut app = app!();
    open_chat(&mut app, EMERGENCY);
    let message = messages(app.state())[1].id;
    let heart = |app: &mut _| {
        turn_to(app, keys::message(message));
        run(app, &[Input::Press]);
        turn_to(app, keys::reaction(Reaction::Heart));
        run(app, &[Input::Press]);
    };
    heart(&mut app);
    assert!(warned(app.state()));
    assert_eq!(reactions(app.state(), message), vec![], "nothing went");

    // Turned down, it goes back to the message.
    run(&mut app, &[Input::Press]);
    assert!(!warned(app.state()));
    assert!(matches!(app.state().screen(), Screen::Conversation { .. }));
    assert_eq!(focus(app.state()), Some(keys::message(message)));

    heart(&mut app);
    certify(&mut app);
    assert_eq!(
        reactions(app.state(), message),
        vec![(Reaction::Heart, 1, true)]
    );
}

/// Whether a message's actions and what a message not sent asks are open
/// together, which one popover cannot show.
fn both_open(state: &State) -> bool {
    matches!(
        state.screen(),
        Screen::Conversation {
            actions: Some(_),
            unsent: Some(_),
            ..
        }
    )
}

/// Every way a card opens over a message closes its actions first, and
/// actions never open over a card: Delete's confirmation, the choice of
/// sending without forward secrecy, and the `EMERGENCY` warning.
#[test]
fn a_card_and_a_messages_actions_never_open_together() {
    let mut app = app!();
    open_chat(&mut app, PAT);
    run(&mut app, &[Input::Turn(-1), Input::Press]);
    turn_to(&mut app, keys::DELETE_MESSAGE);
    run(&mut app, &[Input::Press]);
    assert_eq!(unsent(app.state()), Some(ANTENNA));
    assert!(!both_open(app.state()));
    // Actions asked for under the card do not open.
    app.state_mut().open_actions(ANTENNA);
    app.finalize_view();
    assert_eq!(actions(app.state()), None);
    assert_eq!(focus(app.state()), Some(keys::DELETE_MESSAGE_CANCEL));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(unsent(app.state()), None);

    // Retried from anywhere, an undelivered message under forward secrecy
    // asks in place of its actions.
    app.state_mut().open_chat(STATES);
    app.finalize_view();
    app.state_mut().open_actions(SECRET);
    app.state_mut().retry(SECRET);
    app.finalize_view();
    assert_eq!(unsent(app.state()), Some(SECRET));
    assert_eq!(actions(app.state()), None);
    assert_eq!(focus(app.state()), Some(keys::RESEND));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(unsent(app.state()), None);

    // A reaction on EMERGENCY warns in place of the actions.
    app.state_mut().open_chat(EMERGENCY);
    app.finalize_view();
    let message = messages(app.state())[1].id;
    app.state_mut().open_actions(message);
    app.state_mut().react(message, Reaction::Heart);
    app.finalize_view();
    assert!(warned(app.state()));
    assert_eq!(actions(app.state()), None);
    assert_eq!(focus(app.state()), Some(keys::EMERGENCY_CANCEL));
}

/// A message missed while the node was quiet stands in its place until
/// it is pressed, which asks for it.
#[test]
fn pressing_a_missing_message_asks_for_it() {
    let mut app = app!();
    open_chat(&mut app, STATES_CHAT);
    let missing = messages(app.state())
        .into_iter()
        .find(|m| m.presence == Presence::Missing)
        .expect("the fixture's missing message")
        .id;
    turn_to(&mut app, keys::message(missing));
    run(&mut app, &[Input::Press]);
    let asked = app
        .state()
        .open_message(missing)
        .expect("still in its place");
    assert_eq!(asked.presence, Presence::PendingRepair);
}

#[test]
fn backspace_on_the_warning_leaves_the_group() {
    let mut app = app!();
    open_chat(&mut app, EMERGENCY);
    run(&mut app, &[Input::Enter]);
    run(&mut app, &typed("Smoke"));
    run(&mut app, &[Input::Enter]);
    assert!(warned(app.state()));
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
}

#[test]
fn every_start_asks_again() {
    let mut app = app!();
    open_chat(&mut app, EMERGENCY);
    run(&mut app, &[Input::Enter]);
    run(&mut app, &typed("One"));
    run(&mut app, &[Input::Enter]);
    certify(&mut app);

    // The same node, as a restarted device's interface finds it.
    let mut restarted = app!();
    open_chat(&mut restarted, EMERGENCY);
    run(&mut restarted, &[Input::Enter]);
    run(&mut restarted, &typed("Two"));
    run(&mut restarted, &[Input::Enter]);
    assert!(warned(restarted.state()));
}

#[test]
fn only_emergency_asks() {
    let mut app = app!();
    open_chat(&mut app, RIDGE);
    run(&mut app, &[Input::Enter]);
    run(&mut app, &typed("TEST: check"));
    run(&mut app, &[Input::Enter]);
    assert!(!warned(app.state()));
}

#[test]
fn the_rail_switches_to_peers_which_open_on_add_peer() {
    let mut app = app!();
    run(&mut app, &[Input::Backspace, Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::rail(Section::Peers)));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().section, Section::Peers);
    assert_eq!(focus(app.state()), Some(keys::ADD_PEER));
    run(&mut app, &[Input::Turn(1)]);
    let first = app.state().peer_at(0).map(|p| keys::peer(p.id));
    assert_eq!(focus(app.state()), first);
    // Back on the rail, and into Chats, at its first chat.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::rail(Section::Peers)));
    run(&mut app, &[Input::Turn(-1), Input::Press]);
    assert_eq!(app.state().section, Section::Chats);
    assert_eq!(focus(app.state()), Some(keys::chat(RIDGE)));
}

#[test]
fn enter_an_address_unlocks_message_once_the_address_is_whole() {
    use umsh_ux_communicator::model::PeerEntry;
    let mut app = app!();
    open_nearby(&mut app);
    turn_to(&mut app, keys::ENTER_ADDRESS);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::EnterAddress { .. }));
    assert_eq!(focus(app.state()), Some(keys::PEER_FIELD));
    run(&mut app, &typed("7cQRwjEyMJRDQCrtkgvaKiXfJ2CrUi"));
    assert!(matches!(
        app.state().peer_entry(),
        PeerEntry::Partial {
            avatar: Some(_),
            missing: 14,
            ..
        }
    ));
    // Not whole: Enter only ends the edit, and Message cannot be reached.
    run(&mut app, &[Input::Enter, Input::Turn(1)]);
    assert!(matches!(app.state().screen(), Screen::EnterAddress { .. }));
    assert_ne!(focus(app.state()), Some(keys::MESSAGE_PEER));

    run(&mut app, &[Input::Turn(-1)]);
    run(&mut app, &typed("8pTn4kWsYbHd9e"));
    assert!(matches!(
        app.state().peer_entry(),
        PeerEntry::Complete { .. }
    ));
    run(&mut app, &[Input::Enter]);
    let chat = joined_chat(app.state());
    assert_in_conversation(app.state(), chat);
    assert_eq!(
        app.state().chat(chat).map(|c| c.name.as_str()),
        Some("7cQR")
    );
    assert_eq!(app.state().section, Section::Chats);
}

#[test]
fn enter_an_address_reads_an_invitation_and_refuses_what_is_not_an_address() {
    use umsh_ux_communicator::model::PeerEntry;
    let mut app = app!();
    open_nearby(&mut app);
    turn_to(&mut app, keys::ENTER_ADDRESS);
    run(&mut app, &[Input::Press]);
    run(
        &mut app,
        &typed("umsh:n:7cQRwjEyMJRDQCrtkgvaKiXfJ2CrUi8pTn4kWsYbHd9e"),
    );
    assert!(matches!(
        app.state().peer_entry(),
        PeerEntry::Complete { .. }
    ));
    run(&mut app, &[Input::Backspace; 51]);
    run(&mut app, &typed("0O"));
    assert_eq!(app.state().peer_entry(), PeerEntry::Invalid);
}

/// Opens Add peer from the Peers list.
fn open_nearby(app: &mut impl Interface) {
    run(app, &[Input::Backspace]);
    turn_to(app, keys::rail(Section::Peers));
    run(app, &[Input::Press]);
    turn_to(app, keys::ADD_PEER);
    run(app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
}

/// What the fixture's other holder does, and what the node then says.
fn other_holder(app: &mut impl Interface, store: &fixture::Store, step: fixture::MeetStep) {
    store.meet_peer(step);
    input::events(app, tick(100));
}

/// Whether the device listed as `id` asks us.
fn asks(state: &State, id: u32) -> bool {
    state.meet.devices.iter().any(|d| d.id == id && d.asks)
}

#[test]
fn add_peer_lists_devices_and_focuses_the_first() {
    let mut app = app!();
    open_nearby(&mut app);
    let meet = &app.state().meet;
    assert!(meet.own_color.is_some());
    assert_eq!(meet.exchange, Exchange::Idle);
    assert_eq!(meet.devices.len(), 2);
    // The first to appear.
    assert_eq!(focus(app.state()), Some(keys::nearby(1)));
    turn_to(&mut app, keys::nearby(2));
    // Leaving Add peer closes its session.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(app.state().meet.exchange, Exchange::Closed);
}

#[test]
fn a_focused_device_going_out_of_reach_moves_focus_clockwise() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    store.meet_hears(1);
    input::events(&mut app, tick(100));
    // Clockwise from the top: 2 (upper right), 3 (east), 1 (lower left).
    turn_to(&mut app, keys::nearby(3));
    store.meet_loses(3);
    input::events(&mut app, tick(100));
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    assert_eq!(focus(app.state()), Some(keys::nearby(1)));
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().meet.exchange, Exchange::Asking(d) if d.id == 1));
}

#[test]
fn an_ask_takes_focus_and_a_press_accepts_it_then_its_reveal_opens_the_code() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    turn_to(&mut app, keys::ENTER_ADDRESS);
    other_holder(&mut app, store, fixture::MeetStep::Asks);
    assert!(asks(app.state(), 1));
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    assert_eq!(focus(app.state()), Some(keys::nearby(1)));
    run(&mut app, &[Input::Press]);
    // Accepted, the radar waits for the asker to go on.
    assert!(matches!(app.state().meet.exchange, Exchange::Accepted(d) if d.id == 1));
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    other_holder(&mut app, store, fixture::MeetStep::Reveals);
    assert!(matches!(app.state().screen(), Screen::Exchange { .. }));
    assert!(matches!(
        app.state().meet.exchange,
        Exchange::Comparing { sent: false, .. }
    ));
    assert_eq!(focus(app.state()), Some(keys::SAME));
}

#[test]
fn backspace_turns_an_ask_down_and_stays() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    let before = app.state().meet.own_color;
    other_holder(&mut app, store, fixture::MeetStep::Asks);
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    assert!(!asks(app.state(), 1));
    // Declining keeps the session.
    assert_eq!(app.state().meet.own_color, before);
    assert_eq!(app.state().meet_view.grow, None);
    assert_eq!(app.state().meet_view.notice, None);
    // A second Backspace right after does not leave by surprise.
    quick(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(app.state().screens.len(), 1);
    assert_eq!(app.state().meet.exchange, Exchange::Closed);
}

#[test]
fn same_on_both_sides_opens_the_unsaved_peer_on_message() {
    let store = store();
    let mut app = app!(store);
    let saved = app.state().peer_count();
    open_nearby(&mut app);
    assert_eq!(focus(app.state()), Some(keys::nearby(1)));
    run(&mut app, &[Input::Press]);
    // Waiting stays on the radar: the code opens once there is one.
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    assert!(matches!(app.state().meet.exchange, Exchange::Asking(_)));
    other_holder(&mut app, store, fixture::MeetStep::Answers(true));
    assert!(matches!(app.state().screen(), Screen::Exchange { .. }));
    assert_eq!(focus(app.state()), Some(keys::SAME));
    run(&mut app, &[Input::Press]);
    assert!(matches!(
        app.state().meet.exchange,
        Exchange::Comparing { sent: true, .. }
    ));
    other_holder(&mut app, store, fixture::MeetStep::Same);
    assert_eq!(shown_name(app.state()), "Kit Moreno");
    assert!(!peer_detail(app.state()).saved);
    assert_eq!(focus(app.state()), Some(keys::PEER_MESSAGE));
    assert_eq!(app.state().meet.exchange, Exchange::Closed);
    assert_eq!(app.state().peer_count(), saved);
    // Back goes to the Peers list, not to Add peer.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(app.state().screens.len(), 1);
    assert_eq!(app.state().section, Section::Peers);
}

#[test]
fn different_shows_a_notice_then_reopens_under_a_new_color() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    let before = app.state().meet.own_color;
    other_holder(&mut app, store, fixture::MeetStep::Asks);
    run(&mut app, &[Input::Press]);
    other_holder(&mut app, store, fixture::MeetStep::Reveals);
    turn_to(&mut app, keys::DIFFERENT);
    run(&mut app, &[Input::Press]);
    assert_eq!(
        app.state().meet.exchange,
        Exchange::Ended(ExchangeEnd::Different)
    );
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    let notice = app.state().meet_view.notice.expect("a notice");
    assert_eq!(notice.end, ExchangeEnd::Different);
    assert_eq!(app.state().next_deadline(), Some(notice.until));
    input::expire(&mut app, notice.until);
    assert_eq!(app.state().meet_view.notice, None);
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    assert_ne!(app.state().meet.own_color, before);
    assert_eq!(
        app.state().meet_view.grow,
        Some((before.unwrap(), notice.until))
    );
}

#[test]
fn backing_out_of_the_code_returns_to_the_radar() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    other_holder(&mut app, store, fixture::MeetStep::Asks);
    run(&mut app, &[Input::Press]);
    other_holder(&mut app, store, fixture::MeetStep::Reveals);
    assert!(matches!(app.state().screen(), Screen::Exchange { .. }));
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    assert_eq!(app.state().screens.len(), 2);
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    assert_eq!(app.state().meet_view.notice, None);
}

#[test]
fn backspace_cancels_an_ask_and_stays() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().meet.exchange, Exchange::Asking(_)));
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    assert_eq!(app.state().meet_view.notice, None);
    quick(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(app.state().screens.len(), 1);
    assert_eq!(app.state().meet.exchange, Exchange::Closed);
}

#[test]
fn backing_out_after_same_returns_to_the_radar() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    run(&mut app, &[Input::Press]);
    other_holder(&mut app, store, fixture::MeetStep::Answers(true));
    assert_eq!(focus(app.state()), Some(keys::SAME));
    run(&mut app, &[Input::Press]);
    assert!(matches!(
        app.state().meet.exchange,
        Exchange::Comparing { sent: true, .. }
    ));
    // Same is gone once pressed: the screen holds focus.
    assert_eq!(focus(app.state()), Some(keys::READING));
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
}

#[test]
fn the_other_holder_backing_out_shows_a_notice() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    other_holder(&mut app, store, fixture::MeetStep::Asks);
    run(&mut app, &[Input::Press]);
    other_holder(&mut app, store, fixture::MeetStep::Leaves);
    assert_eq!(app.state().meet.exchange, Exchange::Ended(ExchangeEnd::Left));
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    let notice = app.state().meet_view.notice.expect("a notice");
    assert_eq!(notice.end, ExchangeEnd::Left);
    assert_eq!(notice.with.map(|d| d.id), Some(1));
    // A press dismisses it, and asks nothing; the attempt spent the
    // session, which opens again under a new color.
    let before = app.state().meet.own_color;
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().meet_view.notice, None);
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    assert_ne!(app.state().meet.own_color, before);
}

#[test]
fn with_nobody_nearby_focus_rests_on_my_code() {
    let store = store();
    store.meet_quiet(true);
    let mut app = app!(store);
    open_nearby(&mut app);
    assert!(app.state().meet.devices.is_empty());
    assert_eq!(focus(app.state()), Some(keys::SHOW_MY_CODE));
    store.meet_hears(1);
    input::events(&mut app, tick(100));
    assert_eq!(focus(app.state()), Some(keys::nearby(3)));
}

#[test]
fn a_turn_keeps_focus_from_a_new_device() {
    let store = store();
    store.meet_quiet(true);
    let mut app = app!(store);
    open_nearby(&mut app);
    run(&mut app, &[Input::Turn(1)]);
    assert!(app.state().meet_view.turned);
    let at = focus(app.state());
    store.meet_hears(1);
    input::events(&mut app, tick(100));
    assert_eq!(focus(app.state()), at);
}

#[test]
fn returning_from_my_code_a_new_device_takes_focus() {
    let store = store();
    store.meet_quiet(true);
    let mut app = app!(store);
    open_nearby(&mut app);
    turn_to(&mut app, keys::ENTER_ADDRESS);
    turn_to(&mut app, keys::SHOW_MY_CODE);
    assert!(app.state().meet_view.turned);
    run(&mut app, &[Input::Press]);
    assert!(!matches!(app.state().screen(), Screen::Nearby { .. }));
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    assert_eq!(focus(app.state()), Some(keys::SHOW_MY_CODE));
    assert!(!app.state().meet_view.turned);
    store.meet_hears(1);
    input::events(&mut app, tick(100));
    assert_eq!(focus(app.state()), Some(keys::nearby(3)));
}

#[test]
fn an_ask_takes_focus_once_and_a_quick_press_is_ignored() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    turn_to(&mut app, keys::ENTER_ADDRESS);
    store.meet_peer(fixture::MeetStep::Asks);
    // It calls for attention, once.
    assert!(input::events(&mut app, tick(100)));
    assert_eq!(focus(app.state()), Some(keys::nearby(1)));
    quick(&mut app, &[Input::Press]);
    assert!(asks(app.state(), 1));
    store.meet_hears(1);
    assert!(!input::events(&mut app, tick(100)));
    assert_eq!(focus(app.state()), Some(keys::nearby(1)));
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().meet.exchange, Exchange::Accepted(_)));
}

#[test]
fn a_press_held_across_the_jump_does_nothing() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    turn_to(&mut app, keys::ENTER_ADDRESS);
    input::apply(&mut app, Input::Press, tick(100));
    other_holder(&mut app, store, fixture::MeetStep::Asks);
    input::apply(&mut app, Input::Release, tick(1000));
    input::events(&mut app, tick(0));
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    assert!(asks(app.state(), 1));
}

#[test]
fn a_press_held_as_the_code_opens_does_not_send_same() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    run(&mut app, &[Input::Press]);
    input::apply(&mut app, Input::Press, tick(100));
    other_holder(&mut app, store, fixture::MeetStep::Answers(true));
    assert!(matches!(app.state().screen(), Screen::Exchange { .. }));
    input::apply(&mut app, Input::Release, tick(1000));
    input::events(&mut app, tick(0));
    assert!(matches!(
        app.state().meet.exchange,
        Exchange::Comparing { sent: false, .. }
    ));
}

#[test]
fn an_enter_too_soon_after_the_code_opens_is_ignored() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    run(&mut app, &[Input::Press]);
    other_holder(&mut app, store, fixture::MeetStep::Answers(true));
    quick(&mut app, &[Input::Enter]);
    assert!(matches!(
        app.state().meet.exchange,
        Exchange::Comparing { sent: false, .. }
    ));
    run(&mut app, &[Input::Enter]);
    assert!(matches!(
        app.state().meet.exchange,
        Exchange::Comparing { sent: true, .. }
    ));
}

#[test]
fn an_ask_before_hello_jumps_once() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    turn_to(&mut app, keys::ENTER_ADDRESS);
    store.meet_peer(fixture::MeetStep::AsksBeforeHello);
    assert!(input::events(&mut app, tick(100)));
    assert_eq!(focus(app.state()), Some(keys::nearby(3)));
    // Its Hello: the same device, listed as it was.
    store.meet_hears(1);
    assert!(!input::events(&mut app, tick(100)));
    assert!(asks(app.state(), 3));
    assert_eq!(focus(app.state()), Some(keys::nearby(3)));
}

#[test]
fn turning_away_from_an_asker_is_not_undone() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    other_holder(&mut app, store, fixture::MeetStep::Asks);
    assert_eq!(focus(app.state()), Some(keys::nearby(1)));
    turn_to(&mut app, keys::nearby(2));
    store.meet_hears(1);
    input::events(&mut app, tick(100));
    assert_eq!(focus(app.state()), Some(keys::nearby(2)));
}

#[test]
fn picking_another_device_asks_it_and_the_asker_waits() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    let before = app.state().meet.own_color;
    other_holder(&mut app, store, fixture::MeetStep::Asks);
    turn_to(&mut app, keys::nearby(2));
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().meet.exchange, Exchange::Asking(d) if d.id == 2));
    assert!(asks(app.state(), 1));
    assert_eq!(app.state().meet.own_color, before);
    assert_eq!(app.state().meet_view.notice, None);
}

#[test]
fn pressing_the_device_asked_cancels_and_stays() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().meet.exchange, Exchange::Asking(d) if d.id == 1));
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    assert_eq!(app.state().meet_view.notice, None);
}

#[test]
fn picking_another_while_asking_asks_it_instead() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::nearby(2));
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().meet.exchange, Exchange::Asking(d) if d.id == 2));
}

#[test]
fn a_key_dismisses_the_notice_and_is_not_passed_on() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    run(&mut app, &[Input::Press]);
    other_holder(&mut app, store, fixture::MeetStep::Busy);
    assert!(app.state().meet_view.notice.is_some());
    let screens = app.state().screens.len();
    run(&mut app, &[Input::Backspace]);
    assert_eq!(app.state().meet_view.notice, None);
    assert_eq!(app.state().screens.len(), screens);
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    // A second Backspace right after does not leave by surprise.
    quick(&mut app, &[Input::Backspace]);
    assert_eq!(app.state().screens.len(), screens);
    run(&mut app, &[Input::Backspace]);
    assert_eq!(app.state().screens.len(), screens - 1);
}

#[test]
fn focus_after_an_ending_moves_clockwise() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    store.meet_hears(1);
    input::events(&mut app, tick(100));
    // East, then lower left, clockwise: the exchange spent the device's
    // key, and its row went.
    turn_to(&mut app, keys::nearby(3));
    run(&mut app, &[Input::Press]);
    other_holder(&mut app, store, fixture::MeetStep::Answers(true));
    other_holder(&mut app, store, fixture::MeetStep::Leaves);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    assert_eq!(focus(app.state()), Some(keys::nearby(1)));
}

#[test]
fn an_ask_that_ends_keeps_focus_and_the_color() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    let before = app.state().meet.own_color;
    run(&mut app, &[Input::Press]);
    other_holder(&mut app, store, fixture::MeetStep::TimesOut);
    let notice = app.state().meet_view.notice.expect("a notice");
    assert_eq!(notice.end, ExchangeEnd::TimedOut);
    assert!(!notice.reopen);
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    assert_eq!(focus(app.state()), Some(keys::nearby(1)));
    input::expire(&mut app, tick(4000));
    assert_eq!(app.state().meet_view.notice, None);
    assert_eq!(app.state().meet.own_color, before);
    assert_eq!(app.state().meet_view.grow, None);
}

/// As with a node, a device that was busy no longer takes an ask from us:
/// it goes with its notice, and focus moves on.
#[test]
fn a_busy_ending_drops_the_device_and_focus_moves_on() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    let before = app.state().meet.own_color;
    run(&mut app, &[Input::Press]);
    other_holder(&mut app, store, fixture::MeetStep::Busy);
    let notice = app.state().meet_view.notice.expect("a notice");
    assert_eq!(notice.end, ExchangeEnd::Busy);
    assert_eq!(notice.with.map(|d| d.id), Some(1));
    assert!(!app.state().meet.devices.iter().any(|d| d.id == 1));
    assert_eq!(focus(app.state()), Some(keys::nearby(2)));
    assert_eq!(app.state().meet.own_color, before);
}

/// As with a node, a device whose ask was withdrawn is not asked again
/// for a moment.
#[test]
fn a_withdrawn_ask_is_not_made_again_at_once() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().meet.exchange, Exchange::Asking(d) if d.id == 1));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    store.advance(5_000);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().meet.exchange, Exchange::Asking(d) if d.id == 1));
}

/// Backspace while the radar waits on an asker we accepted backs out, and
/// Add peer opens again under a new color.
#[test]
fn backspace_while_accepted_backs_out_and_reopens() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    let before = app.state().meet.own_color;
    other_holder(&mut app, store, fixture::MeetStep::Asks);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().meet.exchange, Exchange::Accepted(_)));
    let screens = app.state().screens.len();
    run(&mut app, &[Input::Backspace]);
    assert_eq!(app.state().screens.len(), screens);
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    assert_ne!(app.state().meet.own_color, before);
    // Guarded: a second Backspace right after does not leave.
    quick(&mut app, &[Input::Backspace]);
    assert_eq!(app.state().screens.len(), screens);
}

/// Two devices that ask each other at once: a node agrees without asking
/// its holder again, and the radar waits as after an accept.
#[test]
fn crossed_asks_are_accepted_by_the_node() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    run(&mut app, &[Input::Press]);
    other_holder(&mut app, store, fixture::MeetStep::AsksFrom(1));
    assert!(matches!(app.state().meet.exchange, Exchange::Accepted(d) if d.id == 1));
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    other_holder(&mut app, store, fixture::MeetStep::Reveals);
    assert!(matches!(app.state().screen(), Screen::Exchange { .. }));
}

/// A device declined that asks again under the same key is answered by
/// the node: it does not show as asking.
#[test]
fn a_declined_device_asking_again_does_not_show() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    other_holder(&mut app, store, fixture::MeetStep::AsksFrom(1));
    turn_to(&mut app, keys::nearby(1));
    run(&mut app, &[Input::Backspace]);
    assert!(!asks(app.state(), 1));
    other_holder(&mut app, store, fixture::MeetStep::AsksFrom(1));
    assert!(!asks(app.state(), 1));
}

/// Opens Add peer with devices 1 and 2 both asking, from one refresh.
fn two_ask(app: &mut impl Interface, store: &fixture::Store) {
    open_nearby(app);
    store.meet_peer(fixture::MeetStep::AsksFrom(1));
    store.meet_peer(fixture::MeetStep::AsksFrom(2));
    assert!(input::events(app, tick(100)));
    assert!(asks(app.state(), 1) && asks(app.state(), 2));
}

#[test]
fn two_askers_hop_on_their_own_phases_and_one_is_accepted() {
    let store = store();
    let mut app = app!(store);
    two_ask(&mut app, store);
    // One chime for both.
    assert_eq!(app.state_mut().take_cue(), Some(Cue::Direct));
    assert_eq!(app.state_mut().take_cue(), None);
    let &[(_, one), (_, two)] = app.state().meet_view.askers.as_slice() else {
        panic!("two askers");
    };
    assert_ne!(one % 3000, two % 3000);
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    // Focus was on the first, which asks now: it stays.
    assert_eq!(focus(app.state()), Some(keys::nearby(1)));
    turn_to(&mut app, keys::nearby(2));
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().meet.exchange, Exchange::Accepted(d) if d.id == 2));
    // The attempt began: the other's ask ended.
    assert!(!asks(app.state(), 1));
    assert!(app.state().meet_view.askers.is_empty());
    other_holder(&mut app, store, fixture::MeetStep::Reveals);
    assert!(matches!(app.state().screen(), Screen::Exchange { .. }));
    assert!(matches!(
        app.state().meet.exchange,
        Exchange::Comparing { with, .. } if with.id == 2
    ));
}

#[test]
fn backspace_declines_the_focused_asker_and_keeps_the_color() {
    let store = store();
    let mut app = app!(store);
    two_ask(&mut app, store);
    let before = app.state().meet.own_color;
    turn_to(&mut app, keys::nearby(2));
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    assert!(asks(app.state(), 1));
    assert!(!asks(app.state(), 2));
    assert_eq!(app.state().meet.own_color, before);
    assert_eq!(app.state().meet_view.grow, None);
    assert_eq!(app.state().meet_view.notice, None);
    assert_eq!(app.state().meet_view.askers.len(), 1);
}

#[test]
fn pressing_our_own_ask_withdraws_it_while_another_asks() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    let before = app.state().meet.own_color;
    turn_to(&mut app, keys::nearby(2));
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().meet.exchange, Exchange::Asking(d) if d.id == 2));
    other_holder(&mut app, store, fixture::MeetStep::AsksFrom(1));
    // Focus jumped to the asker; back to our ask, and withdraw it.
    assert_eq!(focus(app.state()), Some(keys::nearby(1)));
    turn_to(&mut app, keys::nearby(2));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    assert!(asks(app.state(), 1));
    assert_eq!(app.state().meet.own_color, before);
    assert_eq!(app.state().meet_view.notice, None);
}

#[test]
fn our_ask_declined_shows_a_notice_once_and_keeps_the_color() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    let before = app.state().meet.own_color;
    run(&mut app, &[Input::Press]);
    other_holder(&mut app, store, fixture::MeetStep::Answers(false));
    let notice = app.state().meet_view.notice.expect("a notice");
    assert_eq!(notice.end, ExchangeEnd::NotNow);
    assert_eq!(notice.with.map(|d| d.id), Some(1));
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    input::expire(&mut app, notice.until);
    assert_eq!(app.state().meet_view.notice, None);
    assert_eq!(app.state().meet.own_color, before);
    assert_eq!(app.state().meet_view.grow, None);
    // The node still reports how the ask ended: it is not shown again.
    store.meet_hears(1);
    input::events(&mut app, tick(100));
    assert_eq!(app.state().meet_view.notice, None);
}

#[test]
fn focus_jumps_to_a_new_asker_only_off_another() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    store.meet_hears(1);
    input::events(&mut app, tick(100));
    other_holder(&mut app, store, fixture::MeetStep::AsksFrom(1));
    assert_eq!(focus(app.state()), Some(keys::nearby(1)));
    // On a device that asks already, focus stays, and the newcomer chimes.
    _ = app.state_mut().take_cue();
    store.meet_peer(fixture::MeetStep::AsksFrom(3));
    assert!(input::events(&mut app, tick(1000)));
    assert_eq!(app.state_mut().take_cue(), Some(Cue::Direct));
    assert_eq!(focus(app.state()), Some(keys::nearby(1)));
    // Off them, it jumps, and a quick press after the jump is ignored.
    turn_to(&mut app, keys::nearby(2));
    other_holder(&mut app, store, fixture::MeetStep::GivesUp(3));
    // A device that withdrew its ask asks again only after a moment.
    other_holder(&mut app, store, fixture::MeetStep::AsksFrom(3));
    assert!(!asks(app.state(), 3));
    store.advance(5_000);
    other_holder(&mut app, store, fixture::MeetStep::AsksFrom(3));
    assert_eq!(focus(app.state()), Some(keys::nearby(3)));
    quick(&mut app, &[Input::Press]);
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    assert!(asks(app.state(), 3));
}

#[test]
fn backspace_declines_before_it_lets_go_of_a_notice() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    turn_to(&mut app, keys::nearby(2));
    run(&mut app, &[Input::Press]);
    other_holder(&mut app, store, fixture::MeetStep::AsksFrom(1));
    other_holder(&mut app, store, fixture::MeetStep::Busy);
    assert!(app.state().meet_view.notice.is_some());
    assert_eq!(focus(app.state()), Some(keys::nearby(1)));
    let screens = app.state().screens.len();
    run(&mut app, &[Input::Backspace]);
    assert!(!asks(app.state(), 1));
    assert!(app.state().meet_view.notice.is_some());
    // Then the notice, then out.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(app.state().meet_view.notice, None);
    assert_eq!(app.state().screens.len(), screens);
    run(&mut app, &[Input::Backspace]);
    assert_eq!(app.state().screens.len(), screens - 1);
}

#[test]
fn each_ending_names_its_device() {
    for (step, end) in [
        (fixture::MeetStep::Busy, ExchangeEnd::Busy),
        (fixture::MeetStep::Answers(false), ExchangeEnd::NotNow),
        (fixture::MeetStep::TimesOut, ExchangeEnd::TimedOut),
    ] {
        let store = store();
        let mut app = app!(store);
        open_nearby(&mut app);
        run(&mut app, &[Input::Press]);
        other_holder(&mut app, store, step);
        let notice = app.state().meet_view.notice.expect("a notice");
        assert_eq!(notice.end, end);
        assert_eq!(notice.with.map(|d| d.id), Some(1), "{end:?}");
    }
}

#[test]
fn a_failed_setup_shows_no_notice_and_does_not_retry() {
    let store = store();
    store.fail_meet_open(true);
    let mut app = app!(store);
    open_nearby(&mut app);
    assert_eq!(
        app.state().meet.exchange,
        Exchange::Ended(ExchangeEnd::Failed)
    );
    assert!(app.state().meet_view.broken);
    assert_eq!(app.state().meet_view.notice, None);
    let later = tick(10_000);
    input::expire(&mut app, later);
    assert_eq!(
        app.state().meet.exchange,
        Exchange::Ended(ExchangeEnd::Failed)
    );
    // Backspace leaves; opening Add peer again tries again.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(app.state().screens.len(), 1);
    store.fail_meet_open(false);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().meet.exchange, Exchange::Idle);
    assert!(!app.state().meet_view.broken);
}

#[test]
fn a_crowd_turns_into_rows_and_back() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    assert_eq!(focus(app.state()), Some(keys::nearby(1)));
    // Seven, six, four: rows until fewer than four.
    for (heard, crowd) in [(5, true), (4, true), (2, true), (1, false)] {
        store.meet_hears(heard);
        input::events(&mut app, tick(100));
        assert_eq!(app.state().meet_view.crowd, crowd, "{heard}");
        assert_eq!(focus(app.state()), Some(keys::nearby(1)), "{heard}");
    }
}

/// Turns the wheel once, and returns where focus went.
fn turned(app: &mut impl Interface, step: i8) -> Option<FocusKey> {
    run(app, &[Input::Turn(step)]);
    focus(app.state())
}

#[test]
fn turning_walks_devices_clockwise_then_the_other_ways_and_wraps() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    store.meet_hears(1);
    input::events(&mut app, tick(100));
    assert!(!app.state().meet_view.crowd);
    // Clockwise from the top: 2 (upper right), 3 (east), 1 (lower left).
    assert_eq!(focus(app.state()), Some(keys::nearby(1)));
    let walked: Vec<_> = (0..6).map(|_| turned(&mut app, 1)).collect();
    assert_eq!(
        walked,
        [
            Some(keys::SHOW_MY_CODE),
            Some(keys::ENTER_ADDRESS),
            Some(keys::nearby(2)),
            Some(keys::nearby(3)),
            Some(keys::nearby(1)),
            Some(keys::SHOW_MY_CODE),
        ]
    );
    assert_eq!(turned(&mut app, -1), Some(keys::nearby(1)));
    assert!(app.state().meet_view.turned);
}

#[test]
fn crowd_turning_wraps_from_the_last_way_to_the_first_row() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    store.meet_hears(6);
    input::events(&mut app, tick(100));
    assert!(app.state().meet_view.crowd);
    let ids: Vec<_> = app.state().meet_entries().iter().map(|e| e.device.id).collect();
    assert_eq!(ids.len(), 8);
    assert_eq!(focus(app.state()), Some(keys::nearby(ids[0])));
    // Down every row, past the list's view, to the other ways.
    for &id in &ids[1..] {
        assert_eq!(turned(&mut app, 1), Some(keys::nearby(id)));
    }
    assert_eq!(turned(&mut app, 1), Some(keys::SHOW_MY_CODE));
    // The rows stay scrolled to the last, and the bar says so.
    assert_eq!(app.state().meet_view.crowd_row, 7);
    assert_eq!(turned(&mut app, 1), Some(keys::ENTER_ADDRESS));
    assert_eq!(turned(&mut app, 1), Some(keys::nearby(ids[0])));
    assert_eq!(turned(&mut app, -1), Some(keys::ENTER_ADDRESS));
    assert_eq!(app.state().meet_view.crowd_row, 0);
    assert_eq!(turned(&mut app, -1), Some(keys::SHOW_MY_CODE));
    assert_eq!(turned(&mut app, -1), Some(keys::nearby(ids[7])));
}

#[test]
fn an_ask_hops_and_an_ask_of_ours_turns_its_arc() {
    let store = store();
    let mut app = app!(store);
    open_nearby(&mut app);
    other_holder(&mut app, store, fixture::MeetStep::Asks);
    let &[(_, since)] = app.state().meet_view.askers.as_slice() else {
        panic!("one asker");
    };
    assert_eq!(app.state().next_deadline(), Some(since + 170));
    run(&mut app, &[Input::Backspace]);
    assert!(app.state().meet_view.askers.is_empty());
    turn_to(&mut app, keys::nearby(2));
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().meet.exchange, Exchange::Asking(_)));
    let step = app.state().next_deadline().expect("the arc's step");
    assert_eq!(step % 125, 0);
    assert_eq!(app.state().meet_arc_tick(step - 1), None);
    assert_eq!(app.state().meet_arc_tick(step), Some(keys::nearby_arc(2)));
    input::expire(&mut app, step);
    assert_eq!(app.state().uptime, step);
    // A dark panel does not wake for it.
    app.state_mut().dark = true;
    assert_eq!(app.state().meet_arc_tick(step + 125), None);
}

/// The name the peer's page shown is headed with.
fn shown_name(state: &State) -> String {
    match state.screen() {
        Screen::Peer { peer, .. } => state.peer(*peer).expect("the peer").name.to_string(),
        other => panic!("expected a peer, got {other:?}"),
    }
}

fn peer_detail(state: &State) -> &umsh_ux_communicator::model::PeerDetail {
    match state.screen() {
        Screen::Peer { detail, .. } => detail,
        other => panic!("expected a peer, got {other:?}"),
    }
}

/// Opens the first saved peer, Pat Okafor, from the Peers list.
fn open_pat(app: &mut impl Interface) {
    run(app, &[Input::Backspace]);
    turn_to(app, keys::rail(Section::Peers));
    run(app, &[Input::Press]);
    let pat = (0..app.state().peer_count())
        .filter_map(|index| app.state().peer_at(index))
        .find(|p| p.name.as_str() == "Pat Okafor")
        .map(|p| p.id)
        .expect("Pat is saved");
    turn_to(app, keys::peer(pat));
    run(app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::PEER_MESSAGE));
}

#[test]
fn a_saved_peer_shows_its_detail_and_messages_in_its_own_chat() {
    let mut app = app!();
    open_pat(&mut app);
    assert!(peer_detail(app.state()).address.starts_with("YmRG"));
    run(&mut app, &[Input::Press]);
    assert_in_conversation(app.state(), PAT);
}

#[test]
fn forward_secrecy_switches_and_a_ping_opens_its_screen() {
    let mut app = app!();
    open_pat(&mut app);
    turn_to(&mut app, keys::PEER_SECRECY);
    run(&mut app, &[Input::Press]);
    assert!(peer_detail(app.state()).forward_secrecy);
    run(&mut app, &[Input::Press]);
    assert!(!peer_detail(app.state()).forward_secrecy);
    turn_to(&mut app, keys::PEER_PING);
    run(&mut app, &[Input::Press]);
    assert_eq!(shown_ping(app.state()), Some(PingView::Waiting));
}

/// The PFS session page, from a peer's PFS session row: Start asks, an
/// answer makes it active, End ends it and says so, and a request that
/// goes unanswered says that instead. Automatic PFS is left alone.
#[test]
fn the_pfs_session_page_starts_and_ends_a_session() {
    use umsh_ux_communicator::model::{SecrecyOutcome, SecrecyStatus};
    let store = store();
    let mut app = app!(store);
    open_pat(&mut app);
    let Screen::Peer { peer, .. } = *app.state().screen() else {
        panic!("not on a peer");
    };
    assert_eq!(peer_detail(app.state()).secrecy, Some(SecrecyStatus::None));
    turn_to(&mut app, keys::PEER_PFS);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Pfs { .. }));
    assert_eq!(focus(app.state()), Some(keys::PFS_ACTION));
    let view = |app: &App| app.state().node.secrecy_view(peer).unwrap();

    run(&mut app, &[Input::Press]);
    assert_eq!(view(&app).status, SecrecyStatus::Starting);
    store.settle_secrecy(peer, true);
    input::events(&mut app, tick(0));
    assert_eq!(view(&app).status, SecrecyStatus::Active);
    run(&mut app, &[Input::Press]);
    let ended = view(&app);
    assert_eq!(ended.status, SecrecyStatus::None);
    assert_eq!(ended.last, Some(SecrecyOutcome::EndedHere));

    run(&mut app, &[Input::Press]);
    store.settle_secrecy(peer, false);
    input::events(&mut app, tick(0));
    assert_eq!(view(&app).last, Some(SecrecyOutcome::NoResponse));

    run(&mut app, &[Input::Backspace]);
    let detail = peer_detail(app.state());
    assert_eq!(detail.secrecy, Some(SecrecyStatus::None));
    assert!(!detail.forward_secrecy);
    assert_eq!(focus(app.state()), Some(keys::PEER_PFS));
}

#[test]
fn a_saved_peer_is_given_an_alias_where_it_stands() {
    let mut app = app!();
    open_pat(&mut app);
    let Screen::Peer { peer, .. } = *app.state().screen() else {
        panic!("not on a peer");
    };
    let name = |app: &App| app.state().peer(peer).unwrap().name.clone();
    turn_to(&mut app, keys::PEER_ALIAS);
    run(&mut app, &[Input::Press]);
    run(&mut app, &typed("Pat"));
    run(&mut app, &[Input::Enter]);
    assert_eq!(name(&app).as_str(), "Pat");
    let detail = peer_detail(app.state());
    assert_eq!(detail.alias.as_deref(), Some("Pat"));
    assert_eq!(detail.advertised.as_deref(), Some("Pat Okafor"));
    // Emptied, they go by their own name again.
    run(&mut app, &[Input::Press]);
    run(&mut app, &[Input::Backspace; 3]);
    run(&mut app, &[Input::Enter]);
    assert_eq!(name(&app).as_str(), "Pat Okafor");
    assert_eq!(peer_detail(app.state()).alias, None);
}

#[test]
fn a_saved_peer_is_asked_for_their_identity() {
    let mut app = app!();
    open_pat(&mut app);
    turn_to(&mut app, keys::PEER_IDENTITY);
    assert!(matches!(
        app.state().screen(),
        Screen::Peer {
            requested: false,
            ..
        }
    ));
    run(&mut app, &[Input::Press]);
    assert!(matches!(
        app.state().screen(),
        Screen::Peer {
            requested: true,
            ..
        }
    ));
    assert_eq!(focus(app.state()), Some(keys::PEER_IDENTITY));
}

#[test]
fn forget_asks_first_and_cancel_keeps_the_peer() {
    let mut app = app!();
    open_pat(&mut app);
    let peers = app.state().peer_count();
    turn_to(&mut app, keys::PEER_FORGET);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::FORGET_CANCEL));
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::PEER_FORGET));
    assert_eq!(app.state().peer_count(), peers);

    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::FORGET_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(app.state().peer_count(), peers - 1);
    // The row that took its place is focused.
    let next = app.state().peer_at(0).map(|p| keys::peer(p.id));
    assert_eq!(focus(app.state()), next);
}

fn radio(state: &State) -> &umsh_ux_communicator::model::RadioSettings {
    match state.screen() {
        Screen::Device {
            page: DevicePage::Radio { settings } | DevicePage::Lora { settings },
            ..
        } => settings,
        other => panic!("expected Radio or LoRa, got {other:?}"),
    }
}

/// Opens Device › Radio from the Chats list.
fn open_radio(app: &mut impl Interface) {
    open_category(app, keys::RADIO);
    assert_eq!(focus(app.state()), Some(keys::RADIO_ENABLED));
    turn_to(app, keys::LORA);
}

/// Opens Device › Radio › LoRa from the Chats list, at its Profile.
fn open_lora(app: &mut impl Interface) {
    open_radio(app);
    run(app, &[Input::Press]);
    assert!(matches!(
        app.state().screen(),
        Screen::Device {
            page: DevicePage::Lora { .. },
            ..
        }
    ));
    assert_eq!(focus(app.state()), Some(keys::PROFILE));
}

fn on_profiles(state: &State) -> bool {
    matches!(
        state.screen(),
        Screen::Device {
            page: DevicePage::Profiles,
            ..
        }
    )
}

#[test]
fn a_profile_is_chosen_from_the_list_and_backspace_cancels() {
    let mut app = app!();
    open_lora(&mut app);
    assert_eq!(radio(app.state()).profile, Profile::Vetted(0));
    run(&mut app, &[Input::Press]);
    assert!(on_profiles(app.state()));
    assert_eq!(focus(app.state()), Some(keys::profile(0)));
    run(&mut app, &[Input::Turn(1), Input::Backspace]);
    assert_eq!(radio(app.state()).profile, Profile::Vetted(0));
    assert_eq!(focus(app.state()), Some(keys::PROFILE));

    run(&mut app, &[Input::Press, Input::Turn(2), Input::Press]);
    assert_eq!(radio(app.state()).profile, Profile::Vetted(2));
    assert_eq!(focus(app.state()), Some(keys::PROFILE));
    // Opened again, the list starts at the profile chosen.
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::profile(2)));
    run(&mut app, &[Input::Backspace]);

    // Back returns to Radio's LoRa, to Radio's category, and again to the
    // rail.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::LORA));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::RADIO));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::rail(Section::Device)));
}

#[test]
fn every_profile_of_a_long_list_can_be_reached() {
    let mut app = app!();
    let count = app.state().node.profile_count();
    assert!(count > 12, "the list is longer than its window");
    open_lora(&mut app);
    run(&mut app, &[Input::Press]);
    // One detent at a time down the whole list, and past its end.
    for _ in 0..count {
        run(&mut app, &[Input::Turn(1)]);
    }
    assert_eq!(focus(app.state()), Some(keys::profile(count - 1)));
    run(&mut app, &[Input::Press]);
    assert_eq!(radio(app.state()).profile, Profile::Vetted(count - 1));
    // And from there back to the top, opened at the last.
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::profile(count - 1)));
    for _ in 0..count {
        run(&mut app, &[Input::Turn(-1)]);
    }
    assert_eq!(focus(app.state()), Some(keys::profile(0)));
}

#[test]
fn settings_no_profile_has_read_as_custom() {
    let store = store();
    let mut app = app!(store);
    open_lora(&mut app);
    store.set_custom_radio();
    input::events(&mut app, 0);
    assert_eq!(radio(app.state()).profile, Profile::Custom);
    assert_eq!(app.state().profile_name(radio(app.state())), "Custom");
    // The list has no Custom to choose: it opens at its first.
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::profile(0)));
    run(&mut app, &[Input::Turn(1), Input::Press]);
    assert_eq!(radio(app.state()).profile, Profile::Vetted(1));
}

fn on_lora_choice(state: &State) -> Option<LoraChoice> {
    match state.screen() {
        Screen::Device {
            page: DevicePage::LoraChoice { choice },
            ..
        } => Some(*choice),
        _ => None,
    }
}

#[test]
fn a_parameter_is_chosen_from_its_list_and_the_radio_reads_as_custom() {
    let mut app = app!();
    open_lora(&mut app);
    let sf = radio(app.state()).spreading_factor;
    turn_to(&mut app, keys::SPREADING_FACTOR);
    run(&mut app, &[Input::Press]);
    assert_eq!(
        on_lora_choice(app.state()),
        Some(LoraChoice::SpreadingFactor)
    );
    // The list opens at the radio's own.
    let at = SPREADING_FACTORS.iter().position(|&(s, _)| s == sf).unwrap();
    assert_eq!(focus(app.state()), Some(keys::lora_choice(at)));
    // Backspace leaves it as it was.
    run(&mut app, &[Input::Turn(1), Input::Backspace]);
    assert_eq!(radio(app.state()).spreading_factor, sf);
    assert_eq!(focus(app.state()), Some(keys::SPREADING_FACTOR));

    run(&mut app, &[Input::Press, Input::Turn(1), Input::Press]);
    assert_eq!(radio(app.state()).spreading_factor, sf + 1);
    assert_eq!(radio(app.state()).profile, Profile::Custom);
    assert_eq!(focus(app.state()), Some(keys::SPREADING_FACTOR));

    // A profile sets it back.
    turn_to(&mut app, keys::PROFILE);
    run(&mut app, &[Input::Press, Input::Press]);
    assert_eq!(radio(app.state()).profile, Profile::Vetted(0));
    assert_eq!(radio(app.state()).spreading_factor, sf);
}

/// What types `digits` into a number field on this board's keyboard.
fn digits(digits: &str) -> Vec<Input> {
    match BOARD.controls.keyboard {
        KeyboardKind::Legends => digits
            .chars()
            .map(|d| key(char::from(b"pqwertyuio"[d.to_digit(10).unwrap() as usize])))
            .collect(),
        _ => typed(digits),
    }
}

#[test]
fn frequency_is_typed_in_kilohertz() {
    let mut app = app!();
    open_lora(&mut app);
    let khz = radio(app.state()).frequency_khz;
    turn_to(&mut app, keys::FREQUENCY);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::FREQUENCY_FIELD));
    let erase = vec![Input::Backspace; khz.to_string().len()];
    run(&mut app, &erase);
    // Nothing that is a frequency: the field stays to be corrected.
    run(&mut app, &digits("0"));
    run(&mut app, &[Input::Enter]);
    assert_eq!(focus(app.state()), Some(keys::FREQUENCY_FIELD));
    run(&mut app, &digits("9"));
    run(&mut app, &[Input::Backspace, Input::Backspace]);
    run(&mut app, &digits("915125"));
    run(&mut app, &[Input::Enter]);
    assert_eq!(focus(app.state()), Some(keys::FREQUENCY));
    assert_eq!(radio(app.state()).frequency_khz, 915_125);
    assert_eq!(radio(app.state()).profile, Profile::Custom);

    // One the radio cannot tune to, it refuses, and the frequency stays.
    run(&mut app, &[Input::Press]);
    run(&mut app, &[Input::Backspace; 6]);
    run(&mut app, &digits("2400000"));
    run(&mut app, &[Input::Enter]);
    input::events(&mut app, 0);
    assert_eq!(focus(app.state()), Some(keys::FREQUENCY));
    assert_eq!(radio(app.state()).frequency_khz, 915_125);
}

#[test]
fn transmit_limit_is_chosen_from_its_list() {
    let mut app = app!();
    open_lora(&mut app);
    turn_to(&mut app, keys::TRANSMIT_LIMIT);
    run(&mut app, &[Input::Press]);
    assert_eq!(on_lora_choice(app.state()), Some(LoraChoice::TransmitLimit));
    assert_eq!(focus(app.state()), Some(keys::lora_choice(0)));
    run(&mut app, &[Input::Turn(2), Input::Press]);
    assert_eq!(radio(app.state()).transmit_limit, Some(TRANSMIT_LIMITS[2].0));
    assert_eq!(focus(app.state()), Some(keys::TRANSMIT_LIMIT));
}

#[test]
fn a_switch_flips_on_press() {
    let mut app = app!();
    open_radio(&mut app);
    turn_to(&mut app, keys::RADIO_ENABLED);
    assert!(radio(app.state()).enabled);
    run(&mut app, &[Input::Press]);
    assert!(!radio(app.state()).enabled);
    run(&mut app, &[Input::Press]);
    assert!(radio(app.state()).enabled);
}

/// Forwarding has three settings, so pressing it steps through them.
#[test]
fn forwarding_steps_through_its_settings_on_press() {
    use umsh_ux_communicator::model::Forwarding;
    let mut app = app!();
    open_radio(&mut app);
    turn_to(&mut app, keys::FORWARDING);
    assert_eq!(radio(app.state()).forwarding, Forwarding::On);
    for next in [Forwarding::Off, Forwarding::Adaptive, Forwarding::On] {
        run(&mut app, &[Input::Press]);
        assert_eq!(radio(app.state()).forwarding, next);
    }
}

#[test]
fn location_is_shared_from_the_identity() {
    let mut app = app!();
    open_category(&mut app, keys::IDENTITY);
    turn_to(&mut app, keys::SHARE_LOCATION);
    assert_eq!(app.state().node.share_location(), Some(false));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().node.share_location(), Some(true));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().node.share_location(), Some(false));
}

/// Message requests are allowed until turned off, which refuses strangers.
#[test]
fn message_requests_are_turned_off_from_the_identity() {
    let mut app = app!();
    open_category(&mut app, keys::IDENTITY);
    turn_to(&mut app, keys::MESSAGE_REQUESTS);
    assert_eq!(app.state().node.refuse_strangers(), Some(false));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().node.refuse_strangers(), Some(true));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().node.refuse_strangers(), Some(false));
}

#[test]
fn identity_is_renamed_in_place_and_shows_its_code() {
    let mut app = app!();
    open_category(&mut app, keys::IDENTITY);
    assert!(matches!(
        app.state().screen(),
        Screen::Device {
            page: DevicePage::Identity { .. },
            ..
        }
    ));
    assert_eq!(focus(app.state()), Some(keys::IDENTITY_NAME));
    let before = app.state().status.device_name.chars().count();
    run(&mut app, &[Input::Press]);
    run(&mut app, &vec![Input::Backspace; before]);
    run(&mut app, &typed("Robin"));
    run(&mut app, &[Input::Enter]);
    assert_eq!(app.state().status.device_name.as_str(), "Robin");
    // A press ends an edit as Enter does.
    run(&mut app, &[Input::Press]);
    run(&mut app, &typed("!"));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().status.device_name.as_str(), "Robin!");

    turn_to(&mut app, keys::IDENTITY_CODE);
    run(&mut app, &[Input::Press]);
    assert!(matches!(
        app.state().screen(),
        Screen::Device {
            page: DevicePage::Share {
                what: Shareable::Identity
            },
            ..
        }
    ));
    // A press goes back, as Backspace does.
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::IDENTITY_CODE));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::IDENTITY));
}

/// The name the Identity screen shows in its field.
fn identity_field(state: &State) -> &str {
    match state.screen() {
        Screen::Device {
            page: DevicePage::Identity { name },
            ..
        } => name.text(),
        _ => panic!("not on Identity"),
    }
}

/// A rename from elsewhere shows on Identity at once, and leaving Identity
/// at rest keeps it; one arriving mid-edit leaves the typing alone.
#[test]
fn identity_keeps_a_name_changed_elsewhere() {
    let store = store();
    let mut app = app!(store);
    open_category(&mut app, keys::IDENTITY);
    store.set_name("Rowan");
    input::events(&mut app, 0);
    assert_eq!(app.state().status.device_name.as_str(), "Rowan");
    assert_eq!(identity_field(app.state()), "Rowan");
    turn_to(&mut app, keys::IDENTITY_CODE);
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::IDENTITY));
    assert_eq!(app.state().status.device_name.as_str(), "Rowan");

    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::IDENTITY_NAME));
    run(&mut app, &[Input::Press]);
    run(&mut app, &typed("!"));
    store.set_name("Hazel");
    input::events(&mut app, 0);
    assert_eq!(identity_field(app.state()), "Rowan!");
    run(&mut app, &[Input::Enter]);
    assert_eq!(app.state().status.device_name.as_str(), "Rowan!");
}

/// Opens Device › Groups › Trail Crew's screen from the Chats list.
fn show_trail_crew(app: &mut impl Interface) {
    open_category(app, keys::GROUPS);
    turn_to(app, keys::chat(TRAIL_CREW));
    run(app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Group { chat, .. } if *chat == TRAIL_CREW));
    assert_eq!(focus(app.state()), Some(keys::GROUP_MESSAGE));
}

#[test]
fn a_group_is_renamed_muted_and_shared_from_its_screen() {
    let mut app = app!();
    show_trail_crew(&mut app);
    turn_to(&mut app, keys::GROUP_CODE);
    run(&mut app, &[Input::Press]);
    assert!(matches!(
        app.state().screen(),
        Screen::Device {
            page: DevicePage::Share {
                what: Shareable::Group(TRAIL_CREW)
            },
            ..
        }
    ));
    run(&mut app, &[Input::Backspace]);

    turn_to(&mut app, keys::GROUP_NAME);
    run(&mut app, &[Input::Press]);
    run(&mut app, &[Input::Backspace; 10]);
    run(&mut app, &typed("Crew"));
    run(&mut app, &[Input::Enter]);
    let name = |app: &App| app.state().chat(TRAIL_CREW).unwrap().name.clone();
    assert_eq!(name(&app).as_str(), "Crew");
    // Emptied, it goes by its own name again.
    run(&mut app, &[Input::Press]);
    run(&mut app, &[Input::Backspace; 4]);
    run(&mut app, &[Input::Enter]);
    assert_eq!(name(&app).as_str(), "Trail Crew");

    assert!(!app.state().chat(TRAIL_CREW).unwrap().muted);
    turn_to(&mut app, keys::GROUP_NOTIFICATIONS);
    run(&mut app, &[Input::Press]);
    assert!(app.state().chat(TRAIL_CREW).unwrap().muted);

    turn_to(&mut app, keys::GROUP_MESSAGE);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Conversation { chat, .. } if *chat == TRAIL_CREW));
}

#[test]
fn leaving_a_group_asks_first_and_returns_to_groups() {
    let mut app = app!();
    show_trail_crew(&mut app);
    turn_to(&mut app, keys::GROUP_LEAVE);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::LEAVE_CANCEL));
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::GROUP_LEAVE));
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::LEAVE_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().chat(TRAIL_CREW), None);
    assert!(matches!(
        app.state().screen(),
        Screen::Device {
            page: DevicePage::Groups,
            ..
        }
    ));
    let focused = focus(app.state()).and_then(keys::chat_of);
    assert!(focused.is_some_and(|chat| app.state().is_group(chat)), "{focused:?}");
}

/// Opens Device › Groups › Add group from the Chats list.
fn open_add_group(app: &mut impl Interface) {
    open_category(app, keys::GROUPS);
    assert_eq!(focus(app.state()), Some(keys::ADD_GROUP));
    run(app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::GROUP_FIELD));
}

#[test]
fn a_group_name_joins_a_public_group() {
    let mut app = app!();
    open_add_group(&mut app);
    assert_eq!(app.state().group_entry(), GroupEntry::Empty);
    run(&mut app, &typed("Ridge Runners"));
    assert_eq!(app.state().group_entry(), GroupEntry::Public);
    run(&mut app, &[Input::Enter]);
    let chat = app.state().chats[0].id;
    assert_eq!(app.state().chats[0].name.as_str(), "Ridge Runners");
    assert_eq!(
        app.state().chats[0].kind,
        ChatKind::Group {
            access: GroupAccess::Public
        }
    );
    assert_in_conversation(app.state(), chat);
}

#[test]
fn a_group_row_leaves_out_the_emoji_its_badge_shows() {
    let invitation = "umsh:gk:5BFn8YGKJ6pZR4qV3tW7mNhDrXsCxEaL9kUv2wAjT8bP?n=";
    for (encoded, name, title) in [
        ("%F0%9F%94%A5%20Hot%20Topic", "🔥 Hot Topic", "Hot Topic"),
        ("%F0%9F%94%A5", "🔥", "Fire"),
    ] {
        let mut app = app!();
        open_add_group(&mut app);
        run(&mut app, &typed(invitation));
        run(&mut app, &typed(encoded));
        run(&mut app, &[Input::Enter]);
        let chat = app.state().chats[0].clone();
        assert_eq!(chat.name.as_str(), name);
        assert_eq!(chat.title().as_ref(), title);
        // Find knows it by what its row calls it, and lights that.
        run(&mut app, &[Input::Backspace]);
        run(&mut app, &typed(&title[..3]));
        let (found, _) = app.state().found();
        let found = found
            .iter()
            .find(|f| f.kind == FoundKind::Chat(chat.id))
            .expect("found");
        assert_eq!(found.title.as_ref(), title);
    }
}

#[test]
fn an_invitation_counts_down_and_joins_a_private_group() {
    let mut app = app!();
    open_add_group(&mut app);
    run(
        &mut app,
        &typed("umsh:gk:5BFn8YGKJ6pZR4qV3tW7mNhDrXsCxEaL9kUv2wAjT"),
    );
    assert_eq!(
        app.state().group_entry(),
        GroupEntry::Partial { missing: 3 }
    );
    // Join is not there to press yet.
    run(&mut app, &[Input::Enter, Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::GROUP_FIELD));
    run(&mut app, &[Input::Press]);
    run(&mut app, &typed("8bP?n=Base%20Camp"));
    assert_eq!(app.state().group_entry(), GroupEntry::Private);
    run(&mut app, &[Input::Enter]);
    assert_eq!(app.state().chats[0].name.as_str(), "Base Camp");
    assert_in_conversation(app.state(), app.state().chats[0].id);
}

#[test]
fn a_joined_group_opens_from_the_groups_list() {
    let mut app = app!();
    show_trail_crew(&mut app);
    run(&mut app, &[Input::Press]);
    assert_in_conversation(app.state(), TRAIL_CREW);
}

/// A battery at `percent`, charging or running the board.
fn reading(percent: u8, charging: bool) -> BatteryReading {
    BatteryReading {
        percent: Some(percent),
        charge: Some(if charging {
            Charge::Charging
        } else {
            Charge::Discharging
        }),
        millivolts: None,
        gauge: None,
    }
}

#[test]
fn low_battery_says_so_once_without_taking_a_key() {
    let mut app = app!();
    // Typing in Ridge Medic.
    run(&mut app, &[Input::Press, Input::Enter]);
    app.state_mut().battery(reading(11, false), 0);
    assert!(!app.state().status.battery_low);
    app.state_mut().battery(reading(9, false), 1000);
    app.finalize_view();
    assert!(app.state().status.battery_low);
    assert_eq!(app.state().status.battery_percent, Some(9));
    let banner = app.state().banner.expect("a banner");
    assert_eq!(banner.notice, Notice::BatteryLow { percent: 9 });
    run(&mut app, &typed("!"));
    assert!(draft(app.state(), RIDGE).ends_with('!'));
    app.state_mut().expire(banner.until);
    assert_eq!(app.state().banner, None);
    // The strip keeps saying it, and wavering does not say it again.
    app.state_mut().battery(reading(11, false), 6000);
    app.state_mut().battery(reading(9, false), 7000);
    assert!(app.state().status.battery_low);
    assert_eq!(app.state().banner, None);
    // Charging ends it.
    app.state_mut().battery(reading(9, true), 8000);
    assert!(!app.state().status.battery_low);
    assert!(app.state().status.charging);
}

#[test]
fn low_battery_while_dark_marks_only_the_strip() {
    let mut app = app!();
    app.state_mut().dark = true;
    app.state_mut().battery(reading(9, false), 1000);
    assert!(app.state().status.battery_low);
    assert_eq!(app.state().banner, None);
}

#[test]
fn first_run_takes_a_name_a_profile_and_a_zone_and_ends_on_the_chats() {
    let mut app = app!();
    app.state_mut().start_setup();
    app.finalize_view();
    assert!(app.state().in_setup());
    assert_eq!(focus(app.state()), Some(keys::NAME_FIELD));
    // Backspace has nothing to go back to.
    run(&mut app, &[Input::Backspace]);
    assert!(app.state().in_setup());
    run(&mut app, &typed("Wren"));
    run(&mut app, &[Input::Enter]);
    assert_eq!(app.state().status.device_name.as_str(), "Wren");
    assert_eq!(app.state().node.device_name().as_str(), "Wren");
    assert_eq!(focus(app.state()), Some(keys::profile(0)));
    // Back to the name, and on again.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::NAME_FIELD));
    run(&mut app, &[Input::Turn(1), Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::profile(0)));
    run(&mut app, &[Input::Turn(1), Input::Press]);
    assert_eq!(app.state().node.radio().profile, Profile::Vetted(1));
    // The zone, starting on the one set.
    assert!(app.state().in_setup());
    let utc = zones::find(&Rule::UTC).unwrap();
    assert_eq!(focus(app.state()), Some(keys::zone(utc)));
    run(&mut app, &typed("pac"));
    let pacific = zones::ZONES
        .iter()
        .position(|z| z.name == "Pacific Time")
        .unwrap();
    assert_eq!(focus(app.state()), Some(keys::zone(pacific)));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().clock.zone.std_offset_min(), -480);
    // Set up, it says so, and goes on to the Chats list.
    assert!(app.state().in_setup());
    run(&mut app, &[Input::Backspace]);
    assert!(!app.state().in_setup());
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
}

/// Unlocks the way the board's control does.
fn unlock(app: &mut impl Interface) {
    if turning_unlocks() {
        quick(app, &[Input::Turn(5)]);
    }
    quick(app, &[Input::Press]);
}

#[test]
fn unlocking_a_device_not_set_up_opens_first_run_until_it_finishes() {
    let mut app = app!();
    app.state().node.set_setup_complete(false);
    lock(&mut app);
    unlock(&mut app);
    assert!(!app.state().lock.locked);
    assert!(app.state().in_setup());
    assert_eq!(focus(app.state()), Some(keys::NAME_FIELD));
    run(&mut app, &typed("Wren"));
    run(&mut app, &[Input::Enter]);
    let profile = focus(app.state());
    assert!(app.state().in_setup());
    assert_ne!(profile, Some(keys::NAME_FIELD));
    // Locked partway, it unlocks back to first run as it was left.
    lock(&mut app);
    unlock(&mut app);
    assert!(app.state().in_setup());
    assert_eq!(focus(app.state()), profile);
    // The profile as it is, and the zone as it is: set up, it says so.
    run(&mut app, &[Input::Press, Input::Press]);
    assert!(app.state().in_setup());
    assert!(app.state().node.setup_complete());
    assert_eq!(focus(app.state()), Some(keys::CONTINUE));
    // Back from there is the Chats list.
    run(&mut app, &[Input::Backspace]);
    assert!(!app.state().in_setup());
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    // Set up, it unlocks to where it was.
    let held = focus(app.state());
    lock(&mut app);
    unlock(&mut app);
    assert!(!app.state().in_setup());
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(focus(app.state()), held);
}

#[test]
fn first_run_ends_on_add_peer() {
    let mut app = app!();
    app.state().node.set_setup_complete(false);
    lock(&mut app);
    unlock(&mut app);
    run(&mut app, &typed("Wren"));
    run(&mut app, &[Input::Enter, Input::Press, Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::CONTINUE));
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Nearby { .. }));
    // Back from Add peer is the Peers list, on Add peer.
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(app.state().section, Section::Peers);
    assert_eq!(focus(app.state()), Some(keys::ADD_PEER));
}

#[test]
fn unlocking_a_device_set_up_skips_first_run() {
    let mut app = app!();
    assert!(app.state().node.setup_complete());
    lock(&mut app);
    unlock(&mut app);
    assert!(!app.state().lock.locked);
    assert!(!app.state().in_setup());
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
}

#[test]
fn typing_on_the_list_finds_and_enter_opens_the_top_result() {
    let mut app = app!();
    run(&mut app, &typed("ri"));
    assert_eq!(focus(app.state()), Some(keys::FIND_FIELD));
    assert_eq!(app.state().find_query(), Some("ri"));
    let (found, count) = app.state().found();
    // Ridge Medic; Rick Alvarez; Riverbend Camp and Ridge Runner, heard.
    assert_eq!(count, 4);
    assert_eq!(found[0].kind, FoundKind::Chat(RIDGE));
    assert_eq!(found[1].kind, FoundKind::Peer(app.state().peer_at(2).unwrap().id));
    assert_eq!(found[2].title.as_ref(), "Riverbend Camp");
    run(&mut app, &[Input::Enter]);
    assert_in_conversation(app.state(), RIDGE);
    // Find closed behind it.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(app.state().find_query(), None);
    assert_eq!(focus(app.state()), Some(keys::chat(RIDGE)));
}

#[test]
fn backspace_ends_find_and_turning_moves_into_the_results() {
    let mut app = app!();
    run(&mut app, &typed("cr"));
    // Trail Crew matches at its second word.
    assert_eq!(app.state().found().0[0].kind, FoundKind::Chat(2));
    // Press ends the edit; turning then moves into the results.
    run(&mut app, &[Input::Press, Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::found(0)));
    run(&mut app, &[Input::Press]);
    assert_in_conversation(app.state(), 2);
    run(&mut app, &[Input::Backspace]);
    // Typing again and erasing it all, then Backspace closes Find.
    run(&mut app, &typed("x"));
    assert_eq!(app.state().found().1, 0);
    run(&mut app, &[Input::Backspace, Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::FIND_FIELD));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(app.state().find_query(), None);
    assert_eq!(focus(app.state()), Some(keys::chat(RIDGE)));
}

/// Back to the rail from Find, and in again by Chats: Find is still open,
/// and focus lands in it rather than on a chat row it does not show.
#[test]
fn entering_chats_from_the_rail_with_find_open_lands_in_find() {
    let mut app = app!();
    run(&mut app, &typed("cr"));
    run(&mut app, &[Input::Press, Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::found(0)));
    run(&mut app, &[Input::Move(Arrow::Left)]);
    assert_eq!(focus(app.state()), Some(keys::rail(Section::Chats)));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().find_query(), Some("cr"));
    assert_eq!(focus(app.state()), Some(keys::found(0)));
    // Left from the field, and in again, the field it left.
    run(&mut app, &[Input::Turn(-1), Input::Move(Arrow::Left), Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::FIND_FIELD));
}

#[test]
fn shut_down_asks_first_and_then_ends_input() {
    let mut app = app!();
    open_device(&mut app);
    turn_to(&mut app, keys::SHUT_DOWN);
    // Cancel is focused, and Backspace cancels too.
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::SHUT_DOWN_CANCEL));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::SHUT_DOWN));
    assert_eq!(app.state().ending, None);

    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::SHUT_DOWN_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().ending, Some(Ending::ShuttingDown));
    // Nothing moves under the card.
    run(&mut app, &[Input::Turn(-3), Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::SHUT_DOWN));
}

#[test]
fn restart_asks_first() {
    let store = store();
    let mut app = app!(store);
    open_device(&mut app);
    turn_to(&mut app, keys::RESTART);
    // Cancel is focused, and Backspace cancels too.
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::RESTART_CANCEL));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::RESTART));
    assert_eq!(store.restarts(), 0);

    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::RESTART_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert_eq!(store.restarts(), 1);
    assert_eq!(focus(app.state()), Some(keys::RESTART));
}

#[test]
fn factory_reset_asks_twice_with_its_choices_swapped() {
    let store = store();
    let mut app = app!(store);
    open_device(&mut app);
    turn_to(&mut app, keys::FACTORY_RESET);
    // Cancel is focused, under Factory reset, and Backspace cancels too.
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::FACTORY_RESET_CANCEL));
    run(&mut app, &[Input::Turn(-1)]);
    assert_eq!(focus(app.state()), Some(keys::FACTORY_RESET_CONFIRM));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::FACTORY_RESET));

    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::FACTORY_RESET_CONFIRM);
    run(&mut app, &[Input::Press]);
    // Asked again, Cancel is where Factory reset was, and focused.
    assert_eq!(focus(app.state()), Some(keys::ERASE_CANCEL));
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::ERASE_CONFIRM));
    run(&mut app, &[Input::Turn(-1), Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::FACTORY_RESET));
    assert_eq!(store.factory_resets(), 0);

    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::FACTORY_RESET_CONFIRM);
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::ERASE_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert_eq!(store.factory_resets(), 1);
    assert_eq!(focus(app.state()), Some(keys::FACTORY_RESET));
}

/// A key of the Pager's keyboard: its letter, and its top-row digit under
/// Alt where it has one.
fn key(plain: char) -> Input {
    let alt = "qwertyuiop"
        .find(plain)
        .map(|i| char::from(b"1234567890"[i]));
    Input::Key { plain, alt }
}

fn keys_for(text: &str) -> Vec<Input> {
    text.chars()
        .map(|c| if c == ' ' { Input::Space } else { key(c) })
        .collect()
}

fn tap(modifier: Modifier) -> [Input; 2] {
    [
        Input::Modifier {
            modifier,
            down: true,
        },
        Input::Modifier {
            modifier,
            down: false,
        },
    ]
}

/// Opens Trail Crew, whose draft is empty, its composer focused.
fn open_trail_crew(app: &mut impl Interface) {
    open_chat(app, TRAIL_CREW);
    assert_eq!(draft(app.state(), TRAIL_CREW), "");
}

#[test]
fn a_message_starts_with_a_capital_and_two_quick_spaces_end_a_sentence() {
    let mut app = app!();
    open_trail_crew(&mut app);
    run(&mut app, &keys_for("on my way"));
    quick(&mut app, &[Input::Space, Input::Space]);
    assert_eq!(draft(app.state(), TRAIL_CREW), "On my way. ");
    // The period starts a sentence, so Shift is armed again.
    assert_eq!(app.state().keyboard.latches(), (Latch::Once, Latch::Off));
    run(&mut app, &keys_for("ok"));
    assert_eq!(draft(app.state(), TRAIL_CREW), "On my way. Ok");
}

#[test]
fn typed_characters_take_the_capital_and_the_period_too() {
    let mut app = app!();
    open_trail_crew(&mut app);
    for word in ["on", "my"] {
        run(&mut app, &typed(word));
        run(&mut app, &[Input::Space]);
    }
    run(&mut app, &typed("way"));
    quick(&mut app, &[Input::Space, Input::Space]);
    assert_eq!(draft(app.state(), TRAIL_CREW), "On my way. ");
    // A capital typed as one takes the armed capital's place.
    run(&mut app, &typed("Ok"));
    assert_eq!(draft(app.state(), TRAIL_CREW), "On my way. Ok");
}

#[test]
fn the_aids_stay_off_when_switched_off() {
    let mut app = app!();
    // Device › Keyboard, Capitalize sentences and Period on double space.
    open_category(&mut app, keys::KEYBOARD);
    assert_eq!(focus(app.state()), Some(keys::CAPITALIZE));
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::PERIOD);
    run(&mut app, &[Input::Press]);
    let settings = app.state().node.keyboard();
    assert!(!settings.capitalize && !settings.period && settings.light);
    run(&mut app, &[Input::Backspace, Input::Backspace]);
    turn_to(&mut app, keys::rail(Section::Chats));
    run(&mut app, &[Input::Press]);

    open_trail_crew(&mut app);
    run(&mut app, &keys_for("on"));
    quick(&mut app, &[Input::Space, Input::Space]);
    assert_eq!(draft(app.state(), TRAIL_CREW), "on  ");
}

#[test]
fn caps_lock_and_alt_type_capitals_and_symbols() {
    let mut app = app!();
    open_trail_crew(&mut app);
    // Alt then Shift is caps lock.
    run(&mut app, &tap(Modifier::Alt));
    run(&mut app, &tap(Modifier::Shift));
    assert_eq!(app.state().keyboard.latches(), (Latch::Locked, Latch::Off));
    run(&mut app, &keys_for("hut"));
    run(&mut app, &tap(Modifier::Shift));
    // Alt, once: the next key types its digit.
    run(&mut app, &tap(Modifier::Alt));
    run(&mut app, &keys_for("qq"));
    assert_eq!(draft(app.state(), TRAIL_CREW), "HUT1q");
}

#[test]
fn a_held_key_repeats_without_the_capital_or_the_period() {
    let mut app = app!();
    open_trail_crew(&mut app);
    // The capital at the start of a sentence is the press's alone.
    run(&mut app, &[key('a'), Input::Repeat, Input::Repeat]);
    assert_eq!(draft(app.state(), TRAIL_CREW), "Aaa");
    // Spaces repeated after a word never make a double space's period.
    quick(&mut app, &[Input::Space, Input::Repeat, Input::Repeat]);
    assert_eq!(draft(app.state(), TRAIL_CREW), "Aaa   ");
    // Shift held for the press keeps its repeats capitals, after it is let
    // go too: a modifier does not end the repeat.
    let shift = |down| Input::Modifier {
        modifier: Modifier::Shift,
        down,
    };
    run(&mut app, &[shift(true), key('h'), Input::Repeat, shift(false)]);
    run(&mut app, &[Input::Repeat]);
    // A one-shot Alt's symbol repeats.
    run(&mut app, &tap(Modifier::Alt));
    run(&mut app, &[key('q'), Input::Repeat]);
    assert_eq!(draft(app.state(), TRAIL_CREW), "Aaa   HHH11");
    // Any other input ends it.
    run(&mut app, &[key('x'), Input::Release, Input::Repeat]);
    assert_eq!(draft(app.state(), TRAIL_CREW), "Aaa   HHH11x");
}

#[test]
fn a_held_backspace_stops_at_the_start_of_the_text() {
    let mut app = app!();
    open_trail_crew(&mut app);
    run(&mut app, &keys_for("ab"));
    run(&mut app, &[Input::Backspace, Input::Repeat]);
    assert_eq!(draft(app.state(), TRAIL_CREW), "");
    // Held on, it neither ends the edit nor leaves the chat, as pressing
    // it again would.
    run(&mut app, &[Input::Repeat, Input::Repeat]);
    assert!(app.state().keyboard.active());
    run(&mut app, &keys_for("c"));
    assert_eq!(draft(app.state(), TRAIL_CREW), "C");
}

/// Every name and password field erases while Backspace is held, as the
/// composer does.
#[test]
fn a_held_backspace_erases_in_every_text_field() {
    let text = |app: &App| match app.state().screen() {
        Screen::Device {
            page: DevicePage::Identity { name },
            ..
        } => name.text().to_string(),
        Screen::Peer { alias, .. } => alias.text().to_string(),
        Screen::Group { name, .. } => name.text().to_string(),
        other => panic!("no field on {other:?}"),
    };
    let held = |app: &mut App| {
        run(app, &[Input::Backspace]);
        run(app, &[Input::Repeat; 40]);
        assert_eq!(text(app), "");
        // Emptied, it takes a name's capital again.
        run(app, &keys_for("ab"));
        assert_eq!(text(app), "Ab");
    };

    let mut app = app!();
    open_category(&mut app, keys::IDENTITY);
    run(&mut app, &[Input::Press]);
    held(&mut app);

    let mut app = app!();
    show_trail_crew(&mut app);
    turn_to(&mut app, keys::GROUP_NAME);
    run(&mut app, &[Input::Press]);
    held(&mut app);

    let mut app = app!();
    open_pat(&mut app);
    turn_to(&mut app, keys::PEER_ALIAS);
    run(&mut app, &[Input::Press]);
    run(&mut app, &keys_for("pat"));
    held(&mut app);

    let mut app = app!();
    open_wifi(&mut app);
    let index = nearby(app.state(), b"NETGEAR47");
    turn_to(&mut app, keys::wifi_nearby(index));
    run(&mut app, &[Input::Press]);
    run(&mut app, &keys_for("router"));
    let password = |app: &mut App| {
        let mut state = app.state_mut();
        let password = state.wifi_password_mut().expect("its sheet");
        password.text().to_string()
    };
    assert_eq!(password(&mut app), "router");
    run(&mut app, &[Input::Backspace, Input::Repeat, Input::Repeat]);
    assert_eq!(password(&mut app), "rou");
}

#[test]
fn nothing_repeats_outside_a_field_being_edited() {
    let mut app = app!();
    open_trail_crew(&mut app);
    run(&mut app, &keys_for("ab"));
    // Backspace that ends the edit does not repeat into leaving the chat.
    run(&mut app, &[Input::Backspace, Input::Backspace, Input::Backspace]);
    let shown = app.state().screens.len();
    run(&mut app, &[Input::Repeat, Input::Repeat]);
    assert_eq!(app.state().screens.len(), shown);
}

#[test]
fn repeat_delay_and_rate_are_chosen_from_their_lists() {
    let mut app = app!();
    open_category(&mut app, keys::KEYBOARD);
    turn_to(&mut app, keys::REPEAT_RATE);
    run(&mut app, &[Input::Press]);
    // On the rate in force, 20 a second.
    assert_eq!(focus(app.state()), Some(keys::repeat_choice(2)));
    run(&mut app, &[Input::Turn(2), Input::Press]);
    let repeat = app.state().node.keyboard().repeat.unwrap();
    assert_eq!(repeat.interval, 33);

    turn_to(&mut app, keys::REPEAT_DELAY);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::repeat_choice(2)));
    run(&mut app, &[Input::Turn(-2), Input::Press]);
    let repeat = app.state().node.keyboard().repeat.unwrap();
    assert_eq!((repeat.delay, repeat.interval), (0, 33));
}

/// The rows the wheel reaches on the page shown, turning down from the
/// one focused.
fn rows_reached(app: &mut impl Interface) -> Vec<Option<FocusKey>> {
    let mut reached = Vec::new();
    while !reached.contains(&focus(app.state())) {
        reached.push(focus(app.state()));
        run(app, &[Input::Turn(1)]);
    }
    reached
}

#[test]
fn a_keyboard_whose_firmware_cannot_repeat_offers_no_key_repeat() {
    use umsh_ux_communicator::model::KeyboardFirmware;
    // Only a keyboard with a controller of its own says what it runs.
    let own = BOARD.controls.keyboard == KeyboardKind::Characters;
    for (firmware, offered) in [
        (None, !own),
        (Some(KeyboardFirmware::Stock), !own),
        (Some(KeyboardFirmware::Umsh { major: 1, minor: 2 }), !own),
        (Some(KeyboardFirmware::Umsh { major: 1, minor: 3 }), true),
    ] {
        let mut app = app!();
        app.state_mut().keyboard_firmware = firmware;
        open_category(&mut app, keys::KEYBOARD);
        let reached = rows_reached(&mut app);
        assert_eq!(
            reached.contains(&Some(keys::REPEAT_DELAY)),
            offered,
            "{firmware:?}: {reached:?}"
        );
    }
}

#[test]
fn key_repeat_takes_up_what_the_keyboard_keeps() {
    use umsh_ux_communicator::model::KeyRepeat;
    let mut app = app!();
    let kept = KeyRepeat {
        delay: 750,
        interval: 40,
    };
    app.state_mut().set_key_repeat(kept);
    assert_eq!(app.state().node.keyboard().repeat, Some(kept));
    // And shows it, on a page already open.
    open_category(&mut app, keys::KEYBOARD);
    let other = KeyRepeat {
        delay: 250,
        interval: 40,
    };
    app.state_mut().set_key_repeat(other);
    let shown = match app.state().screen() {
        Screen::Device {
            page: DevicePage::Keyboard { settings },
            ..
        } => settings.repeat,
        _ => None,
    };
    assert_eq!(shown, Some(other));
}

/// The pick the open picker has focused.
fn picked(state: &State) -> Option<Pick> {
    state.picker.as_ref()?.focused(state.recents.picks())
}

#[test]
fn alt_then_space_opens_the_picker_and_a_press_types_from_it() {
    let mut app = app!();
    open_trail_crew(&mut app);
    run(&mut app, &keys_for("a"));
    run(&mut app, &tap(Modifier::Alt));
    run(&mut app, &[Input::Space]);
    // With nothing picked yet, it opens on the first symbol.
    assert_eq!(picked(app.state()), Some(Pick::Character(0)));
    run(&mut app, &[Input::Turn(2), Input::Press]);
    assert!(app.state().picker.is_none());
    let pick = Pick::Character(2).text();
    assert_eq!(pick, "#");
    assert_eq!(draft(app.state(), TRAIL_CREW), format!("A{pick}"));
    // The field is still being edited.
    run(&mut app, &keys_for("b"));
    assert_eq!(draft(app.state(), TRAIL_CREW), format!("A{pick}b"));

    // It opens next on what was picked, which the node keeps a little
    // later.
    run(&mut app, &tap(Modifier::Alt));
    run(&mut app, &[Input::Space]);
    assert_eq!(picked(app.state()), Some(Pick::Character(2)));
    let now = tick(5000);
    app.state_mut().expire(now);
    assert_eq!(app.state().node.recent_picks().as_str(), format!("{pick}\n"));
    // Backspace goes up to the tabs, and then closes it.
    run(&mut app, &[Input::Backspace]);
    assert!(app.state().picker.as_ref().unwrap().on_tabs());
    run(&mut app, &[Input::Backspace]);
    assert!(app.state().picker.is_none());

    // Space in the picker switches the keyboard light instead.
    run(&mut app, &tap(Modifier::Alt));
    run(&mut app, &[Input::Space, Input::Space]);
    assert!(app.state().picker.is_none());
    assert!(!app.state().node.keyboard().light);
    assert!(matches!(
        app.state().glance,
        Some(Glance::KeyboardLight { on: false, .. })
    ));
}

#[test]
fn the_picker_key_opens_and_closes_the_picker_and_only_while_typing() {
    let mut app = app!();
    // Nothing to type into.
    run(&mut app, &[Input::Picker]);
    assert!(app.state().picker.is_none());

    open_trail_crew(&mut app);
    run(&mut app, &keys_for("a"));
    run(&mut app, &[Input::Picker]);
    assert_eq!(picked(app.state()), Some(Pick::Character(0)));
    run(&mut app, &[Input::Picker]);
    assert!(app.state().picker.is_none());
    assert_eq!(app.state().keyboard.latches(), (Latch::Off, Latch::Off));
    run(&mut app, &keys_for("b"));
    assert_eq!(draft(app.state(), TRAIL_CREW), "Ab");

    // Locked, it does nothing, and leaves nothing behind.
    app.state_mut().lock();
    app.finalize_view();
    run(&mut app, &[Input::Picker]);
    assert!(app.state().lock.locked);
    assert!(app.state().picker.is_none());
    assert_eq!(app.state().keyboard.latches(), (Latch::Off, Latch::Off));
}

#[test]
fn letters_in_the_picker_find_by_name_and_backspace_takes_them_off() {
    let mut app = app!();
    open_trail_crew(&mut app);
    run(&mut app, &keys_for("a"));
    run(&mut app, &tap(Modifier::Alt));
    run(&mut app, &[Input::Space]);
    run(&mut app, &typed("<3"));
    assert_eq!(app.state().picker.as_ref().unwrap().filter(), "<3");
    let heart = Pick::of("\u{2764}").unwrap();
    assert_eq!(picked(app.state()), Some(heart));
    run(&mut app, &[Input::Enter]);
    // Two code points, typed whole.
    assert_eq!(draft(app.state(), TRAIL_CREW), "A\u{2764}\u{FE0F}");

    run(&mut app, &tap(Modifier::Alt));
    run(&mut app, &[Input::Space]);
    run(&mut app, &typed("zq"));
    assert_eq!(picked(app.state()), None);
    run(&mut app, &[Input::Backspace, Input::Backspace]);
    assert_eq!(app.state().picker.as_ref().unwrap().filter(), "");
    // Back on the recent picks.
    assert_eq!(picked(app.state()), Some(heart));
    run(&mut app, &[Input::Backspace, Input::Backspace]);
    assert!(app.state().picker.is_none());
}

#[test]
fn alt_and_two_quick_spaces_switch_the_keyboard_light_anywhere() {
    let mut app = app!();
    // On the Chats list, with no field: Alt+Space alone does nothing.
    run(&mut app, &tap(Modifier::Alt));
    run(&mut app, &[Input::Space]);
    assert!(app.state().picker.is_none());
    assert!(app.state().node.keyboard().light);
    // Held Alt, then one-shot Alt, each with two quick spaces.
    quick(
        &mut app,
        &[
            Input::Modifier {
                modifier: Modifier::Alt,
                down: true,
            },
            Input::Space,
            Input::Space,
            Input::Modifier {
                modifier: Modifier::Alt,
                down: false,
            },
        ],
    );
    assert!(!app.state().node.keyboard().light);
    assert!(matches!(
        app.state().glance,
        Some(Glance::KeyboardLight { on: false, .. })
    ));
    run(&mut app, &tap(Modifier::Alt));
    quick(&mut app, &[Input::Space, Input::Space]);
    assert!(app.state().node.keyboard().light);
    assert_eq!(focus(app.state()), Some(keys::chat(RIDGE)));
}

#[test]
fn a_light_the_keyboard_switched_is_recorded_without_a_glance() {
    let mut app = app!();
    app.state_mut().set_keyboard_light(false);
    assert!(!app.state().node.keyboard().light);
    assert!(app.state().glance.is_none());
    app.state_mut().set_keyboard_light(true);
    assert!(app.state().node.keyboard().light);
}

#[test]
fn turning_with_alt_held_sets_brightness() {
    let mut app = app!();
    let level = || brightness_level(app.state().node.brightness());
    let before = level();
    run(
        &mut app,
        &[
            Input::Modifier {
                modifier: Modifier::Alt,
                down: true,
            },
            Input::Turn(-2),
            Input::Modifier {
                modifier: Modifier::Alt,
                down: false,
            },
        ],
    );
    assert_eq!(brightness_level(app.state().node.brightness()), before + 2);
    assert!(
        matches!(app.state().glance, Some(Glance::Brightness { level, .. }) if level == before + 2)
    );
    // Focus did not move, and letting go of Alt armed nothing.
    assert_eq!(focus(app.state()), Some(keys::chat(RIDGE)));
    assert_eq!(app.state().keyboard.latches(), (Latch::Off, Latch::Off));
}

#[test]
fn a_let_go_after_lost_input_ends_alt_turning_and_taps_nothing() {
    let mut app = app!();
    let before = brightness_level(app.state().node.brightness());
    // Alt's own letting go was lost on the way.
    run(
        &mut app,
        &[
            Input::Modifier {
                modifier: Modifier::Alt,
                down: true,
            },
            Input::LetGo,
            Input::Turn(1),
        ],
    );
    assert_eq!(brightness_level(app.state().node.brightness()), before);
    assert_ne!(focus(app.state()), Some(keys::chat(RIDGE)));
    assert_eq!(app.state().keyboard.latches(), (Latch::Off, Latch::Off));
}

#[test]
fn a_let_go_after_lost_input_lets_go_of_a_press_without_selecting() {
    let mut app = app!();
    let screens = app.state().screens.len();
    // The wheel's coming back up was lost, and comes late.
    for input in [Input::Press, Input::LetGo, Input::Release] {
        input::apply(&mut app, input, tick(100));
    }
    assert_eq!(app.state().screens.len(), screens);
    assert_eq!(focus(app.state()), Some(keys::chat(RIDGE)));
    assert!(app.state().press.is_none());
}

#[test]
fn transmit_power_is_typed_in_symbol_lock() {
    if BOARD.controls.keyboard != KeyboardKind::Legends {
        return;
    }
    let mut app = app!();
    open_lora(&mut app);
    turn_to(&mut app, keys::TRANSMIT_POWER);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::POWER_FIELD));
    assert_eq!(app.state().keyboard.latches(), (Latch::Off, Latch::Locked));
    // The field holds 22; a key types its digit.
    run(&mut app, &[key('q')]);
    assert!(matches!(
        app.state().screen(),
        Screen::Device { page: DevicePage::TransmitPower { text }, .. } if text.text() == "221"
    ));
    // Too much for the radio: the field stays to be corrected.
    run(&mut app, &[Input::Enter]);
    assert_eq!(focus(app.state()), Some(keys::POWER_FIELD));
    assert_eq!(app.state().keyboard.latches(), (Latch::Off, Latch::Locked));
    run(
        &mut app,
        &[
            key('q'),
            Input::Backspace,
            Input::Backspace,
            Input::Backspace,
            Input::Backspace,
        ],
    );
    run(&mut app, &[key('r'), Input::Enter]);
    assert_eq!(radio(app.state()).transmit_power, 4);
    assert_eq!(focus(app.state()), Some(keys::TRANSMIT_POWER));
}

#[test]
fn transmit_power_opens_being_edited() {
    let mut app = app!();
    open_lora(&mut app);
    turn_to(&mut app, keys::TRANSMIT_POWER);
    run(&mut app, &[Input::Press]);
    assert!(app.state().keyboard.active());
    // The first Backspace erases, and does not leave.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::POWER_FIELD));
    assert!(matches!(
        app.state().screen(),
        Screen::Device { page: DevicePage::TransmitPower { text }, .. } if text.text() == "2"
    ));
    // Enter sets what is there, without first starting an edit.
    run(&mut app, &[Input::Enter]);
    assert_eq!(radio(app.state()).transmit_power, 2);
    assert_eq!(focus(app.state()), Some(keys::TRANSMIT_POWER));
}

#[test]
fn a_keyboard_with_its_own_symbols_types_transmit_power_as_it_is() {
    if BOARD.controls.keyboard != KeyboardKind::Characters {
        return;
    }
    let mut app = app!();
    open_lora(&mut app);
    turn_to(&mut app, keys::TRANSMIT_POWER);
    app.state_mut().untracked().keyboard.take_asked();
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::POWER_FIELD));
    // The keyboard is asked for Sym Lock, once; until it reports it, there
    // is none to show.
    let mut asked = || app.state_mut().untracked().keyboard.take_asked();
    assert_eq!(asked(), Some((Latch::Off, Latch::Locked)));
    assert_eq!(asked(), None);
    assert_eq!(app.state().keyboard.latches(), (Latch::Off, Latch::Off));
    // What is not part of a number types nothing.
    run(&mut app, &typed("1x "));
    assert_eq!(app.state_mut().untracked().keyboard.take_asked(), None);
    assert!(matches!(
        app.state().screen(),
        Screen::Device { page: DevicePage::TransmitPower { text }, .. } if text.text() == "221"
    ));
    // Leaving the field lets it go: erased, its edit ended, and back.
    run(&mut app, &[Input::Backspace; 5]);
    assert_ne!(focus(app.state()), Some(keys::POWER_FIELD));
    assert_eq!(
        app.state_mut().untracked().keyboard.take_asked(),
        Some((Latch::Off, Latch::Off))
    );
}

#[test]
fn a_keyboard_that_reports_its_latches_shows_them() {
    let mut app = app!();
    let report = |shift, symbol| Input::Latches { shift, symbol };
    run(&mut app, &[report(Latch::Once, Latch::Off)]);
    assert_eq!(app.state().keyboard.latches(), (Latch::Once, Latch::Off));
    run(&mut app, &[report(Latch::Off, Latch::Locked)]);
    assert_eq!(app.state().keyboard.latches(), (Latch::Off, Latch::Locked));
    // With none reported, the interface's own show again.
    run(&mut app, &[report(Latch::Off, Latch::Off)]);
    assert_eq!(app.state().keyboard.latches(), (Latch::Off, Latch::Off));
}

#[test]
fn transmit_power_takes_only_a_number() {
    // Symbol lock is the legends keyboard's: the other is just above.
    if BOARD.controls.keyboard != KeyboardKind::Legends {
        return;
    }
    let mut app = app!();
    open_lora(&mut app);
    turn_to(&mut app, keys::TRANSMIT_POWER);
    run(&mut app, &[Input::Press]);
    let tap = |modifier| {
        [
            Input::Modifier {
                modifier,
                down: true,
            },
            Input::Modifier {
                modifier,
                down: false,
            },
        ]
    };
    // Alt and Shift leave symbol lock on; what is not part of a number,
    // from a key without one, Space, or a host's keyboard, types nothing.
    run(&mut app, &tap(Modifier::Alt));
    run(&mut app, &tap(Modifier::Shift));
    assert_eq!(app.state().keyboard.latches(), (Latch::Off, Latch::Locked));
    run(
        &mut app,
        &[
            Input::Key {
                plain: 'a',
                alt: Some('*'),
            },
            Input::Space,
            Input::Character('x'),
            Input::Key {
                plain: 'f',
                alt: Some('-'),
            },
            key('w'),
        ],
    );
    assert!(matches!(
        app.state().screen(),
        Screen::Device { page: DevicePage::TransmitPower { text }, .. } if text.text() == "22-2"
    ));
}

#[test]
fn ages_count_to_the_wall_clock() {
    use umsh_ux_communicator::model::age;
    let at = Some(1_000_000);
    assert_eq!(age(at, Some(1_000_059)).as_str(), "now");
    assert_eq!(age(at, Some(1_000_060)).as_str(), "1m");
    assert_eq!(age(at, Some(1_000_000 + 3 * 3600 + 5)).as_str(), "3h");
    assert_eq!(age(at, Some(1_000_000 + 2 * 86_400)).as_str(), "2d");
    assert_eq!(age(at, Some(1_000_000 + 21 * 86_400)).as_str(), "3w");
    assert_eq!(age(at, Some(1_000_000 + 800 * 86_400)).as_str(), "2y");
    // A clock set back is not a time to come.
    assert_eq!(age(at, Some(999_000)).as_str(), "now");
    assert_eq!(age(None, Some(1_000_000)).as_str(), "");
    assert_eq!(age(at, None).as_str(), "");

    // The list's ages move on with the clock.
    let mut app = app!();
    let ridge = app.state().chat(RIDGE).expect("listed").clone();
    assert_eq!(app.state().age(&ridge).as_str(), "2m");
    let later = app.state().wall_time.map(|t| t + 60);
    app.state_mut().set_wall_time(later);
    assert_eq!(app.state().age(&ridge).as_str(), "3m");
}

#[test]
fn brightness_levels_cover_the_whole_range() {
    use umsh_ux_communicator::model::{LEVELS, brightness_at};
    assert_eq!(brightness_at(1), 0);
    assert_eq!(brightness_at(LEVELS), 255);
    for level in 1..=LEVELS {
        assert_eq!(brightness_level(brightness_at(level)), level);
    }
    assert_eq!(brightness_level(0), 1);
    assert_eq!(brightness_level(255), LEVELS);
}

#[test]
fn events_keep_one_of_each_and_overflow_to_a_resync() {
    use umsh_ux_communicator::model::EventQueue;
    let mut queue: EventQueue<4> = EventQueue::new();
    queue.push(NodeEvent::ChatChanged(1));
    queue.push(NodeEvent::Airtime { wait: Some(30) });
    queue.push(NodeEvent::ChatChanged(2));
    // The same again moves to the back, carrying what it says now.
    queue.push(NodeEvent::ChatChanged(1));
    queue.push(NodeEvent::Airtime { wait: None });
    assert_eq!(queue.pop(), Some(NodeEvent::ChatChanged(2)));
    assert_eq!(queue.pop(), Some(NodeEvent::ChatChanged(1)));
    assert_eq!(queue.pop(), Some(NodeEvent::Airtime { wait: None }));
    assert_eq!(queue.pop(), None);

    for chat in 0..5 {
        queue.push(NodeEvent::ChatChanged(chat));
    }
    assert_eq!(queue.pop(), Some(NodeEvent::Resync));
    assert!(queue.is_empty());
}

#[test]
fn a_resync_reads_everything_again_and_keeps_the_draft_being_written() {
    let mut app = app!();
    open_chat(&mut app, PAT);
    // Typing, the cursor two back from the end.
    run(&mut app, &typed("Bring"));
    run(&mut app, &[Input::Turn(-2)]);
    let before = messages(app.state()).len();
    let chats = app.state().chats.len();
    app.state_mut().apply(NodeEvent::Resync, 0);
    app.finalize_view();
    assert_in_conversation(app.state(), PAT);
    assert_eq!(draft(app.state(), PAT), "Bring");
    assert_eq!(messages(app.state()).len(), before);
    assert_eq!(app.state().chats.len(), chats);
    assert_eq!(draft(app.state(), RIDGE), RIDGE_DRAFT);
    // Typing goes on where it was.
    run(&mut app, &typed("i"));
    assert_eq!(draft(app.state(), PAT), "Briing");
}

#[test]
fn a_draft_left_unsent_is_kept_by_the_node() {
    let mut app = app!();
    open_chat(&mut app, PAT);
    run(&mut app, &typed("Back by six"));
    run(&mut app, &[Input::Press, Input::Backspace]);
    let kept = app.state().node.chat(PAT).expect("the chat");
    assert_eq!(kept.draft.text(), "Back by six");

    // Erased to nothing but a space, it is no draft.
    run(&mut app, &[Input::Press, Input::Enter]);
    run(&mut app, &[Input::Backspace; 11]);
    run(&mut app, &typed(" "));
    run(&mut app, &[Input::Press, Input::Backspace]);
    let kept = app.state().node.chat(PAT).expect("the chat");
    assert_eq!(kept.draft.text(), "");
}

#[test]
fn opening_a_chat_marks_it_read_in_the_node() {
    let mut app = app!();
    assert!(app.state().node.chat(TRAIL_CREW).expect("the chat").unread);
    open_chat(&mut app, TRAIL_CREW);
    assert!(!app.state().node.chat(TRAIL_CREW).expect("the chat").unread);
}

#[test]
fn a_message_arriving_in_the_chat_being_read_is_read() {
    let store = store();
    let mut app = app!(store);
    open_chat(&mut app, TRAIL_CREW);
    assert!(!arrive(&mut app, store, 0));
    assert!(!store.chat(TRAIL_CREW).expect("the chat").unread);
    // Taken in twice, it is shown once.
    let shown = messages(app.state());
    let (count, newest) = (shown.len(), shown.last().unwrap().id);
    app.state_mut().apply(
        NodeEvent::Arrived {
            chat: TRAIL_CREW,
            message: newest,
        },
        0,
    );
    assert_eq!(messages(app.state()).len(), count);
}

/// Whether Trail Crew is unread, as listed and as the node has it, which
/// agree.
fn trail_crew_unread(app: &impl Interface, store: &fixture::Store) -> bool {
    let listed = app.state().chat(TRAIL_CREW).expect("listed").unread;
    let kept = store.chat(TRAIL_CREW).expect("the chat").unread;
    assert_eq!(listed, kept);
    kept
}

#[test]
fn unlocking_to_a_chat_reads_what_arrived_in_it() {
    let store = store();
    let mut app = app!(store);
    open_chat(&mut app, TRAIL_CREW);
    app.state_mut().screen_off(tick(0));
    assert!(arrive_in(&mut app, store, TRAIL_CREW, "At the saddle", tick(100)));
    assert!(trail_crew_unread(&app, store));
    // Lit, it is the lock screen that shows.
    app.state_mut().screen_on(tick(100));
    app.finalize_view();
    assert!(trail_crew_unread(&app, store));
    unlock(&mut app);
    assert_in_conversation(app.state(), TRAIL_CREW);
    assert!(!trail_crew_unread(&app, store));
}

#[test]
fn a_message_behind_the_lit_lock_screen_is_not_read() {
    let store = store();
    let mut app = app!(store);
    open_chat(&mut app, TRAIL_CREW);
    lock(&mut app);
    assert!(arrive_in(&mut app, store, TRAIL_CREW, "At the saddle", tick(100)));
    assert!(trail_crew_unread(&app, store));
    unlock(&mut app);
    assert!(!trail_crew_unread(&app, store));
}

#[test]
fn returning_to_a_chat_reads_what_arrived_under_another_screen() {
    let store = store();
    let mut app = app!(store);
    open_chat(&mut app, TRAIL_CREW);
    run(&mut app, &[Input::Turn(-1), Input::Press]);
    turn_to(&mut app, keys::DETAILS);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Details { .. }));
    assert!(arrive_in(&mut app, store, TRAIL_CREW, "At the saddle", tick(100)));
    assert!(trail_crew_unread(&app, store));
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(
        app.state().screen(),
        Screen::Conversation { .. }
    ));
    assert!(!trail_crew_unread(&app, store));
}

#[test]
fn a_chat_gone_from_the_node_closes_and_its_row_gives_way() {
    let mut app = app!();
    run(&mut app, &[Input::Press, Input::Turn(-1)]);
    app.state_mut().apply(NodeEvent::ChatRemoved(RIDGE), 0);
    app.finalize_view();
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert!(app.state().conversation.is_none());
    assert!(app.state().chat(RIDGE).is_none());
    assert_eq!(focus(app.state()), Some(keys::chat(TRAIL_CREW)));
}

#[test]
fn a_chat_past_those_held_in_full_opens() {
    let store = Box::leak(Box::new(
        fixture::Store::new(&std::alloc::System).with_quiet_chats(16),
    ));
    let mut app = app!(&*store);
    let last = fixture::FIRST_QUIET;
    assert_eq!(app.state().node.chat_count(), 23);
    assert!(app.state().chat(last).is_none());

    open_chat(&mut app, last);
    assert_eq!(app.state().chats[0].id, last);
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(focus(app.state()), Some(keys::chat(last)));
}

#[test]
fn a_peer_forgotten_elsewhere_leaves_its_screen() {
    let store = store();
    let mut app = app!(store);
    open_pat(&mut app);
    let pat = app.state().peer_at(0).unwrap().id;
    store.forget_peer(pat);
    input::events(&mut app, 0);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert!(app.state().peer(pat).is_none());
    let next = app.state().peer_at(0).map(|p| keys::peer(p.id));
    assert_eq!(focus(app.state()), next);
}

#[test]
fn a_setting_refused_reads_back_as_it_stands() {
    let store = store();
    let mut app = app!(store);
    open_radio(&mut app);
    store.set_transmit_power(99);
    assert_eq!(
        store.next_event(),
        Some(NodeEvent::SettingRefused(
            umsh_ux_communicator::model::Setting::TransmitPower
        ))
    );
    assert_eq!(radio(app.state()).transmit_power, 22);
    // A setting applied elsewhere shows as it is applied.
    store.set_forwarding(umsh_ux_communicator::model::Forwarding::Off);
    input::events(&mut app, 0);
    assert_eq!(
        radio(app.state()).forwarding,
        umsh_ux_communicator::model::Forwarding::Off
    );
}

#[test]
fn an_invitation_is_its_group_link_alone() {
    let store = store();
    let invite = store.message(JO, INVITE).expect("the invitation");
    assert!(invite.text.as_str().starts_with("umsh:gk:"));
    let mut summary = store.chat(JO).expect("the chat");
    summary.preview(&invite);
    assert_eq!(summary.preview.as_str(), "Group invite: Base Camp");
}

#[test]
fn the_fixture_brings_arrivals_and_identities_on_its_own_clock() {
    let store = store();
    let mut app = app!(store);
    store.pace_arrivals(5000);
    store.advance(4999);
    assert!(!input::events(&mut app, 4999));
    store.advance(5000);
    assert!(input::events(&mut app, 5000));
    assert_eq!(app.state().chats[0].id, TRAIL_CREW);
    // The next comes a while after, by itself.
    assert!(store.next_deadline().is_some_and(|at| at > 5000));

    // An identity asked for arrives a moment after it is asked.
    let store = self::store();
    let mut app = app!(store);
    view_member(&mut app, 2);
    run(&mut app, &[Input::Press]);
    assert!(store.identity_asked());
    store.advance(6000);
    let at = store.next_deadline().expect("the identity is due");
    store.advance(at);
    input::events(&mut app, at);
    assert_eq!(
        shown_member(app.state()).0.sender.name.as_str(),
        "Robin Hale"
    );
}

/// Device › Clock, from the Chats list.
fn open_clock(app: &mut impl Interface) {
    open_category(app, keys::CLOCK);
    assert_eq!(focus(app.state()), Some(keys::CLOCK_AUTOMATIC));
}

#[test]
fn the_clock_is_set_by_hand_a_part_at_a_time() {
    let mut app = app!();
    open_clock(&mut app);
    // Automatic, Date and time is a readout and opens nothing.
    turn_to(&mut app, keys::CLOCK_TIME);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::CLOCK_TIME));
    turn_to(&mut app, keys::CLOCK_AUTOMATIC);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().clock.automatic, Some(false));
    turn_to(&mut app, keys::CLOCK_TIME);
    run(&mut app, &[Input::Press]);
    assert_eq!(
        focus(app.state()),
        Some(keys::time_part(umsh_ux_communicator::nav::Part::Month))
    );
    let before = DateParts::at(app.state().local(app.state().wall_time.unwrap()));
    // Pressed, turning changes the month; pressed again, it moves on.
    run(&mut app, &[Input::Press, Input::Turn(1), Input::Press]);
    turn_to(
        &mut app,
        keys::time_part(umsh_ux_communicator::nav::Part::Minute),
    );
    run(&mut app, &typed("05"));
    turn_to(&mut app, keys::SET_TIME);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::CLOCK_TIME));
    let after = DateParts::at(app.state().local(app.state().wall_time.unwrap()));
    assert_eq!(after.month, before.month % 12 + 1);
    assert_eq!(
        (after.day, after.hour, after.minute),
        (before.day, before.hour, 5)
    );
    assert_eq!(
        app.state().node.clock_source().map(|(source, _)| source),
        Some(ClockSource::Manual)
    );
}

#[test]
fn hours_are_written_as_the_clock_is_set_to() {
    let mut app = app!();
    open_clock(&mut app);
    turn_to(&mut app, keys::CLOCK_24H);
    run(&mut app, &[Input::Press]);
    assert!(!app.state().hour24());
    let local = app.state().local(app.state().wall_time.unwrap());
    assert!(local.time(app.state().hour24()).ends_with('M'));
}

#[test]
fn letters_narrow_the_time_zones_and_a_press_sets_one() {
    let mut app = app!();
    open_clock(&mut app);
    turn_to(&mut app, keys::CLOCK_ZONE);
    run(&mut app, &[Input::Press]);
    // No zone is called that, so the x is refused.
    run(&mut app, &typed("jx"));
    let japan = zones::ZONES
        .iter()
        .position(|z| z.name == "Japan Time")
        .unwrap();
    assert_eq!(focus(app.state()), Some(keys::zone(japan)));
    // Backspace takes back a letter before it goes back.
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Device { .. }));
    run(&mut app, &typed("jap"));
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::CLOCK_ZONE));
    assert_eq!(app.state().clock.zone, Rule::parse("JST-9").unwrap());
}

#[test]
fn a_time_is_written_in_the_offset_its_zone_kept_then() {
    let app = app!();
    app.state().node.set_zone("PST8PDT,M3.2.0,M11.1.0");
    let mut app = app;
    input::events(&mut app, 0);
    // 2026-07-01 and 2026-12-01, 20:00 UTC.
    let summer = app.state().local(1_782_936_000);
    let winter = app.state().local(1_796_155_200);
    assert_eq!(summer.time(true).as_str(), "13:00");
    assert_eq!(winter.time(true).as_str(), "12:00");
}

#[test]
fn rolling_down_and_up_the_list_moves_as_the_wheel_does() {
    let mut app = app!();
    let (first, second) = (app.state().chats[0].id, app.state().chats[1].id);
    run(&mut app, &[Input::Move(Arrow::Down)]);
    assert_eq!(focus(app.state()), Some(keys::chat(second)));
    run(&mut app, &[Input::Move(Arrow::Up)]);
    assert_eq!(focus(app.state()), Some(keys::chat(first)));
}

#[test]
fn rolling_left_from_a_list_reaches_the_rail_and_right_enters_a_section() {
    let mut app = app!();
    run(&mut app, &[Input::Move(Arrow::Left)]);
    assert_eq!(focus(app.state()), Some(keys::rail(Section::Chats)));
    run(&mut app, &[Input::Move(Arrow::Down), Input::Move(Arrow::Right)]);
    assert_eq!(app.state().section, Section::Peers);
    assert_eq!(focus(app.state()), Some(keys::ADD_PEER));
}

#[test]
fn rolling_across_a_switch_sets_it() {
    let mut app = app!();
    open_radio(&mut app);
    turn_to(&mut app, keys::RADIO_ENABLED);
    run(&mut app, &[Input::Move(Arrow::Left)]);
    assert!(!radio(app.state()).enabled);
    run(&mut app, &[Input::Move(Arrow::Right)]);
    assert!(radio(app.state()).enabled);
    run(&mut app, &[Input::Move(Arrow::Right)]);
    assert!(radio(app.state()).enabled);
    run(&mut app, &[Input::Move(Arrow::Left)]);
    assert!(!radio(app.state()).enabled);
}

#[test]
fn rolling_up_a_part_of_the_date_adds_and_across_is_done_with_it() {
    let mut app = app!();
    open_clock(&mut app);
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::CLOCK_TIME);
    run(&mut app, &[Input::Press]);
    let month =keys::time_part(umsh_ux_communicator::nav::Part::Month);
    assert_eq!(focus(app.state()), Some(month));
    let shown = |state: &State| match state.screen() {
        Screen::Device {
            page:
                DevicePage::Clock {
                    page: umsh_ux_communicator::nav::ClockPage::SetTime { parts, .. },
                },
            ..
        } => parts.month,
        other => panic!("expected the date and time, got {other:?}"),
    };
    let before = shown(app.state());
    run(
        &mut app,
        &[
            Input::Press,
            Input::Move(Arrow::Up),
            Input::Move(Arrow::Up),
            Input::Move(Arrow::Down),
        ],
    );
    assert_eq!(shown(app.state()), before % 12 + 1);
    // Across, the month is done with: rolling up no longer changes it.
    run(&mut app, &[Input::Move(Arrow::Right), Input::Move(Arrow::Up)]);
    assert_eq!(shown(app.state()), before % 12 + 1);
}

#[test]
fn the_picker_rolls_a_row_up_and_down_and_a_character_across() {
    let columns = ui::picker_geometry(&BOARD.metrics).columns;
    let mut app = app!();
    open_trail_crew(&mut app);
    run(&mut app, &typed("a"));
    run(&mut app, &tap(Modifier::Alt));
    run(&mut app, &[Input::Space]);
    assert_eq!(picked(app.state()), Some(Pick::Character(0)));
    run(&mut app, &[Input::Move(Arrow::Right)]);
    assert_eq!(picked(app.state()), Some(Pick::Character(1)));
    run(&mut app, &[Input::Move(Arrow::Down)]);
    assert_eq!(picked(app.state()), Some(Pick::Character(1 + columns)));
    run(&mut app, &[Input::Move(Arrow::Left), Input::Move(Arrow::Up)]);
    assert_eq!(picked(app.state()), Some(Pick::Character(0)));
    // At the start, across stays.
    run(&mut app, &[Input::Move(Arrow::Left)]);
    assert_eq!(picked(app.state()), Some(Pick::Character(0)));
    // Up from the first row are the tabs, rolled across from one to the
    // next, onto its first pick.
    run(&mut app, &[Input::Move(Arrow::Up), Input::Move(Arrow::Right)]);
    assert!(app.state().picker.as_ref().unwrap().on_tabs());
    assert_eq!(picked(app.state()), Some(Pick::Emoji(0)));
    run(&mut app, &[Input::Move(Arrow::Down), Input::Move(Arrow::Right)]);
    assert_eq!(picked(app.state()), Some(Pick::Emoji(1)));
}

#[test]
fn rolling_does_nothing_while_locked() {
    let mut app = app!();
    lock(&mut app);
    run(
        &mut app,
        &[
            Input::Move(Arrow::Down),
            Input::Move(Arrow::Down),
            Input::Move(Arrow::Right),
        ],
    );
    assert!(app.state().lock.locked);
    assert_eq!(app.state().lock.steps, 0);
}

#[test]
fn the_radio_turns_off_and_on_from_its_page() {
    let mut app = app!();
    open_category(&mut app, keys::RADIO);
    assert_eq!(focus(app.state()), Some(keys::RADIO_ENABLED));
    assert!(radio(app.state()).enabled);
    run(&mut app, &[Input::Press]);
    assert!(!radio(app.state()).enabled);
    assert!(!app.state().node.radio().enabled);
    run(&mut app, &[Input::Press]);
    assert!(radio(app.state()).enabled);
}

/// Device's Bluetooth, open.
fn open_bluetooth(app: &mut impl Interface) {
    open_category(app, keys::BLUETOOTH);
    assert_eq!(focus(app.state()), Some(keys::BLUETOOTH_ENABLED));
}

#[test]
fn bluetooth_turns_off_and_its_rows_go_with_it() {
    let mut app = app!();
    open_bluetooth(&mut app);
    // The readouts take no focus: the next turn passes them by.
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::PAIRING));
    turn_to(&mut app, keys::BLUETOOTH_ENABLED);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().node.bluetooth_enabled(), Some(false));
    // Nothing below the switch is left to land on.
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::BLUETOOTH_ENABLED));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().node.bluetooth_enabled(), Some(true));
}

#[test]
fn pairing_opens_shows_its_pin_and_pairings_clear_once_confirmed() {
    let mut app = app!();
    open_bluetooth(&mut app);
    turn_to(&mut app, keys::PAIRING);
    run(&mut app, &[Input::Press]);
    assert!(app.state().links.bluetooth.pairing);
    // The board reads the window open, and the PIN to give.
    app.state_mut().links.bluetooth.pin = Some(4_321);
    app.finalize_view();
    turn_to(&mut app, keys::CLEAR_PAIRINGS);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::CLEAR_PAIRINGS_CANCEL));
    // Backspace cancels, and nothing is forgotten.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::CLEAR_PAIRINGS));
    assert_eq!(app.state().links.bluetooth.paired, Some(1));
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::CLEAR_PAIRINGS_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::CLEAR_PAIRINGS));
    assert_eq!(app.state().links.bluetooth.paired, Some(0));
}

#[test]
fn gnss_shows_its_fix_while_on() {
    let mut app = app!();
    open_category(&mut app, keys::GNSS);
    // Its readouts take no focus, so turning stays on the switch.
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::GNSS_ENABLED));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().node.gnss_enabled(), Some(false));
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::GNSS_ENABLED));
}

#[test]
fn brightness_turns_while_pressed_and_auto_lock_picks_from_its_choices() {
    let mut app = app!();
    open_category(&mut app, keys::DISPLAY);
    assert_eq!(focus(app.state()), Some(keys::BRIGHTNESS));
    let level = |app: &App| brightness_level(app.state().node.brightness());
    let before = level(&app);
    // Turning moves focus until Brightness is pressed; then it brightens,
    // turned up, until pressed again.
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::AUTO_LOCK));
    run(&mut app, &[Input::Turn(-1), Input::Press, Input::Turn(-2)]);
    assert_eq!(focus(app.state()), Some(keys::BRIGHTNESS));
    assert_eq!(level(&app), before + 2);
    run(&mut app, &[Input::Press, Input::Turn(1)]);
    assert_eq!(level(&app), before + 2);
    assert_eq!(focus(app.state()), Some(keys::AUTO_LOCK));
    // Auto-Lock opens on the choice in force, and a choice goes back.
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::auto_lock_choice(1)));
    turn_to(&mut app, keys::auto_lock_choice(0));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().node.auto_lock(), 0);
    assert_eq!(focus(app.state()), Some(keys::AUTO_LOCK));
}

/// The Battery screen, open, with the board offering gauge setup.
fn battery_offering(app: &mut App, keeps_learning: bool) {
    app.state_mut().battery(
        BatteryReading {
            percent: Some(80),
            ..BatteryReading::default()
        },
        0,
    );
    app.state_mut().gauge_setup = GaugeSetup::Offered {
        keeps_learning,
        failed: false,
    };
    open_device(app);
    turn_to(app, keys::BATTERY);
    run(app, &[Input::Press]);
}

#[test]
fn gauge_setup_is_confirmed_then_handed_to_the_board_once() {
    let mut app = app!();
    battery_offering(&mut app, true);
    assert_eq!(focus(app.state()), Some(keys::GAUGE_SETUP));
    // Cancel is focused, and Backspace cancels too.
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::GAUGE_SETUP_CANCEL));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::GAUGE_SETUP));
    assert_eq!(app.state_mut().take_gauge_setup(), None);

    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::GAUGE_SETUP_RESET);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().gauge_setup, GaugeSetup::Working);
    assert_eq!(focus(app.state()), Some(keys::GAUGE_SETUP));
    assert_eq!(app.state_mut().take_gauge_setup(), Some(true));
    assert_eq!(app.state_mut().take_gauge_setup(), None);
    // Under way, it asks nothing more.
    run(&mut app, &[Input::Press]);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::Battery { confirm: false })));
}

#[test]
fn gauge_setup_that_starts_over_anyway_offers_one_choice() {
    let mut app = app!();
    battery_offering(&mut app, false);
    run(&mut app, &[Input::Press]);
    assert!(!reachable(&mut app).contains(&keys::GAUGE_SETUP_RESET));
    turn_to(&mut app, keys::GAUGE_SETUP_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state_mut().take_gauge_setup(), Some(false));
}

#[test]
fn without_an_offer_the_battery_screen_has_nothing_to_focus() {
    let mut app = app!();
    battery_offering(&mut app, true);
    run(&mut app, &[Input::Backspace]);
    app.state_mut().gauge_setup = GaugeSetup::None;
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::READING));
}

/// The Battery screen, open, with the board saying what `control` says.
fn battery_controlled(app: &mut App, control: BatteryControl) {
    app.state_mut().battery(
        BatteryReading {
            percent: Some(80),
            ..BatteryReading::default()
        },
        0,
    );
    app.state_mut().battery_control = control;
    open_device(app);
    turn_to(app, keys::BATTERY);
    run(app, &[Input::Press]);
}

/// Charging to Longer life, the profile in use.
const CONTROLLED: BatteryControl = BatteryControl {
    mode: Some(ChargeMode::Longer),
    mode_failed: false,
    mode_custom: false,
    mode_busy: false,
    profile: GaugeProfile::InUse,
    profile_busy: false,
    apply_failed: false,
    reset_failed: false,
};

#[test]
fn battery_opens_on_the_first_row_that_opens_a_page() {
    let mut app = app!();
    battery_controlled(&mut app, CONTROLLED);
    assert_eq!(focus(app.state()), Some(keys::CHARGE_LIMIT));
    let rows = reachable(&mut app);
    assert!(rows.contains(&keys::BATTERY_ADVANCED));
    assert!(!rows.contains(&keys::GAUGE_SETUP));
    run(&mut app, &[Input::Backspace]);

    // Set up gauge, offered, comes first.
    app.state_mut().gauge_setup = GaugeSetup::Offered {
        keeps_learning: true,
        failed: false,
    };
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::GAUGE_SETUP));
    run(&mut app, &[Input::Backspace]);

    // With no mode known, Advanced is first.
    app.state_mut().gauge_setup = GaugeSetup::None;
    app.state_mut().battery_control.mode = None;
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::BATTERY_ADVANCED));
    assert!(!reachable(&mut app).contains(&keys::CHARGE_LIMIT));
}

#[test]
fn a_charge_mode_chosen_is_handed_to_the_board_and_returns_to_battery() {
    let mut app = app!();
    battery_controlled(&mut app, CONTROLLED);
    run(&mut app, &[Input::Press]);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::ChargeLimit)));
    // It opens on the mode in force.
    assert_eq!(focus(app.state()), Some(keys::CHARGE_LONGER));
    // That mode asks for nothing.
    run(&mut app, &[Input::Press]);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::Battery { .. })));
    assert_eq!(app.state_mut().take_charge_mode(), None);

    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::CHARGE_FULL);
    run(&mut app, &[Input::Press]);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::Battery { .. })));
    assert_eq!(focus(app.state()), Some(keys::CHARGE_LIMIT));
    let control = app.state().battery_control;
    assert_eq!(control.mode, Some(ChargeMode::Full));
    assert!(control.mode_busy);
    assert_eq!(app.state_mut().take_charge_mode(), Some(ChargeMode::Full));
    assert_eq!(app.state_mut().take_charge_mode(), None);
    // Being written, the row opens nothing.
    run(&mut app, &[Input::Press]);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::Battery { .. })));
}

#[test]
fn a_failed_charge_mode_can_be_asked_for_again() {
    let mut app = app!();
    battery_controlled(
        &mut app,
        BatteryControl {
            mode_failed: true,
            ..CONTROLLED
        },
    );
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::CHARGE_LONGER));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state_mut().take_charge_mode(), Some(ChargeMode::Longer));
    assert!(!app.state().battery_control.mode_failed);

    // A gauge holding no single mode opens on Full charge, and either
    // mode can be asked for.
    app.state_mut().battery_control = BatteryControl {
        mode: None,
        mode_custom: true,
        ..CONTROLLED
    };
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::CHARGE_FULL));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state_mut().take_charge_mode(), Some(ChargeMode::Full));
    let control = app.state().battery_control;
    assert!(control.mode_busy && !control.mode_custom);
}

#[test]
fn reset_capacity_is_confirmed_then_handed_to_the_board_once() {
    let mut app = app!();
    battery_controlled(&mut app, CONTROLLED);
    turn_to(&mut app, keys::BATTERY_ADVANCED);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::GAUGE_PROFILE));
    turn_to(&mut app, keys::RESET_CAPACITY);
    // Cancel is focused, and Backspace cancels too.
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::RESET_CAPACITY_CANCEL));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::RESET_CAPACITY));
    assert!(!app.state_mut().take_capacity_reset());

    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::RESET_CAPACITY_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::RESET_CAPACITY));
    assert!(app.state().battery_control.profile_busy);
    assert!(app.state_mut().take_capacity_reset());
    assert!(!app.state_mut().take_capacity_reset());
    // Under way, it asks nothing more.
    run(&mut app, &[Input::Press]);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::BatteryAdvanced { confirm: false })));
}

#[test]
fn a_profile_not_in_use_offers_apply_and_no_reset() {
    let mut app = app!();
    battery_controlled(
        &mut app,
        BatteryControl {
            profile: GaugeProfile::NotInUse { custom: false },
            ..CONTROLLED
        },
    );
    turn_to(&mut app, keys::BATTERY_ADVANCED);
    run(&mut app, &[Input::Press]);
    assert!(!reachable(&mut app).contains(&keys::RESET_CAPACITY));
    run(&mut app, &[Input::Press]);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::GaugeProfile { .. })));
    assert_eq!(focus(app.state()), Some(keys::PROFILE_APPLY));
    // Over settings the firmware knows, it applies at once.
    run(&mut app, &[Input::Press]);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::GaugeProfile { confirm: false })));
    assert!(app.state().battery_control.profile_busy);
    // Not over custom settings: none were confirmed.
    assert_eq!(app.state_mut().take_profile_apply(), Some(false));
    assert_eq!(app.state_mut().take_profile_apply(), None);
    // Under way, it does nothing more.
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state_mut().take_profile_apply(), None);
}

#[test]
fn an_apply_refused_over_custom_settings_asks_the_next_time() {
    let mut app = app!();
    battery_controlled(
        &mut app,
        BatteryControl {
            profile: GaugeProfile::NotInUse { custom: false },
            ..CONTROLLED
        },
    );
    turn_to(&mut app, keys::BATTERY_ADVANCED);
    run(&mut app, &[Input::Press, Input::Press, Input::Press]);
    assert_eq!(app.state_mut().take_profile_apply(), Some(false));
    // The gauge had custom settings after all: the board fails the apply
    // and says so.
    app.state_mut().battery_control = BatteryControl {
        profile: GaugeProfile::NotInUse { custom: true },
        apply_failed: true,
        ..CONTROLLED
    };
    run(&mut app, &[]);
    assert_eq!(focus(app.state()), Some(keys::PROFILE_APPLY));
    run(&mut app, &[Input::Press]);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::GaugeProfile { confirm: true })));
    assert_eq!(focus(app.state()), Some(keys::PROFILE_APPLY_CANCEL));
    assert_eq!(app.state_mut().take_profile_apply(), None);
    turn_to(&mut app, keys::PROFILE_APPLY_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state_mut().take_profile_apply(), Some(true));
    assert!(!app.state().battery_control.apply_failed);
}

#[test]
fn applying_over_custom_settings_asks_first() {
    let mut app = app!();
    battery_controlled(
        &mut app,
        BatteryControl {
            profile: GaugeProfile::NotInUse { custom: true },
            ..CONTROLLED
        },
    );
    turn_to(&mut app, keys::BATTERY_ADVANCED);
    run(&mut app, &[Input::Press, Input::Press, Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::PROFILE_APPLY_CANCEL));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::PROFILE_APPLY));
    assert_eq!(app.state_mut().take_profile_apply(), None);
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::PROFILE_APPLY_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::PROFILE_APPLY));
    assert_eq!(app.state_mut().take_profile_apply(), Some(true));
}

#[test]
fn a_profile_in_use_or_unread_is_not_applied() {
    let mut app = app!();
    battery_controlled(&mut app, CONTROLLED);
    turn_to(&mut app, keys::BATTERY_ADVANCED);
    run(&mut app, &[Input::Press, Input::Press, Input::Press]);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::GaugeProfile { confirm: false })));
    assert_eq!(app.state_mut().take_profile_apply(), None);
    assert!(!app.state().battery_control.profile_busy);
    run(&mut app, &[Input::Backspace]);

    // Unread, it offers no Apply: nothing on the page takes focus.
    app.state_mut().battery_control.profile = GaugeProfile::Unreadable;
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::READING));
    run(&mut app, &[Input::Backspace]);
    assert!(!reachable(&mut app).contains(&keys::RESET_CAPACITY));
}

#[test]
fn battery_is_listed_once_the_board_reads_it() {
    let mut app = app!();
    app.state_mut().battery(BatteryReading::default(), 0);
    open_device(&mut app);
    let listed = |app: &mut App| {
        turn_to(app, keys::IDENTITY);
        let mut passed = Vec::new();
        while !passed.contains(&focus(app.state())) {
            passed.push(focus(app.state()));
            run(app, &[Input::Turn(1)]);
        }
        passed.contains(&Some(keys::BATTERY))
    };
    assert!(!listed(&mut app));
    app.state_mut().battery(
        BatteryReading {
            percent: None,
            charge: Some(Charge::Charged),
            millivolts: Some(4_180),
            gauge: None,
        },
        0,
    );
    app.finalize_view();
    assert!(listed(&mut app));
    turn_to(&mut app, keys::BATTERY);
    run(&mut app, &[Input::Press]);
    // Nothing on it to focus: the screen takes focus as a whole.
    assert_eq!(focus(app.state()), Some(keys::READING));
    // The voltage is news only while it is shown.
    let wavered = BatteryReading {
        millivolts: Some(4_170),
        ..app.state().battery
    };
    assert!(app.state().battery_changes(&wavered));
    // So are the gauge's readings.
    let drawn = BatteryReading {
        gauge: Some(GaugeReading {
            current_ma: Some(-150),
            ..GaugeReading::default()
        }),
        ..app.state().battery
    };
    assert!(app.state().battery_changes(&drawn));
    run(&mut app, &[Input::Backspace]);
    assert!(!app.state().battery_changes(&wavered));
    assert!(!app.state().battery_changes(&drawn));
}

#[test]
fn statistics_are_read_while_shown() {
    let mut app = app!();
    open_category(&mut app, keys::STATISTICS);
    assert_eq!(focus(app.state()), Some(keys::READING));
    // The fixture counts more traffic with each read.
    let sent = |app: &App| app.state().node.statistics().sent;
    let opened = sent(&app);
    // Turning scrolls, and focus stays with the screen.
    for _ in 0..20 {
        run(&mut app, &[Input::Turn(1)]);
    }
    assert_eq!(focus(app.state()), Some(keys::READING));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::STATISTICS));
    assert_eq!(sent(&app), opened);
    run(&mut app, &[Input::Press]);
    assert!(sent(&app) > opened);
}

#[test]
fn about_opens_credits_and_backs_out() {
    let mut app = app!();
    open_category(&mut app, keys::ABOUT);
    // Credits is all there is to focus.
    assert_eq!(focus(app.state()), Some(keys::CREDITS));
    run(&mut app, &[Input::Turn(-1)]);
    assert_eq!(focus(app.state()), Some(keys::CREDITS));
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::READING));
    for _ in 0..40 {
        run(&mut app, &[Input::Turn(1)]);
    }
    assert_eq!(focus(app.state()), Some(keys::READING));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::CREDITS));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::ABOUT));
}

/// Turns to the newest message of the conversation shown: up from the
/// composer, or down from an older message.
fn to_newest(app: &mut impl Interface) -> u32 {
    let newest = messages(app.state()).last().map(|m| m.id).expect("a message");
    for _ in 0..40 {
        let at = focus(app.state());
        if at == Some(keys::message(newest)) {
            return newest;
        }
        let turn = if at == Some(keys::COMPOSER) { -1 } else { 1 };
        run(app, &[Input::Turn(turn)]);
    }
    panic!("never reached the newest message: {:?}", focus(app.state()));
}

/// Share contact sends a saved peer's link to the chat picked, where it
/// shows as their card. Show opens their page, on Message, saved or not:
/// nothing is saved until Save peer.
#[test]
fn a_contact_is_shared_as_a_card_that_saves_nothing_by_itself() {
    let mut app = app!();
    open_pat(&mut app);
    turn_to(&mut app, keys::PEER_SHARE);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::ShareContact { .. }));
    let first = app.state().chats.first().map(|c| c.id).unwrap();
    assert_eq!(focus(app.state()), Some(keys::chat(first)));
    run(&mut app, &[Input::Press]);
    assert_in_conversation(app.state(), first);
    let card = to_newest(&mut app);
    let message = app.state().open_message(card).unwrap();
    assert!(message.text.as_str().starts_with("umsh:n:YmRG"));
    assert_eq!(message.contact().map(|c| c.name.as_str()), Some("Pat Okafor"));
    let preview = app.state().chat(first).unwrap().preview.as_str();
    assert_eq!(preview, "You: Contact: Pat Okafor");

    // A card offers Show first; Pat is saved, so it opens their page.
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::VIEW_CONTACT));
    run(&mut app, &[Input::Press]);
    assert!(peer_detail(app.state()).address.starts_with("YmRG"));

    // Forgotten, Pat's card opens what is known of them, unsaved.
    let peers = app.state().peer_count();
    turn_to(&mut app, keys::PEER_FORGET);
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::FORGET_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().peer_count(), peers - 1);
    // Forget goes back to where the page was opened from.
    assert!(matches!(app.state().screen(), Screen::Conversation { .. }));
    to_newest(&mut app);
    run(&mut app, &[Input::Press, Input::Press]);
    assert!(!peer_detail(app.state()).saved);
    assert_eq!(shown_name(app.state()), "Pat Okafor");
    assert_eq!(focus(app.state()), Some(keys::PEER_MESSAGE));
    assert_eq!(app.state().peer_count(), peers - 1);
    turn_to(&mut app, keys::PEER_SAVE);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().peer_count(), peers);
}

/// Paints a frame, as the board does whenever the app asks, which is where
/// a long list builds the rows the frame shows.
fn paint(app: &mut impl Paint) {
    app.paint_frame();
}

/// An app a board paints frames of.
trait Paint: Interface {
    fn paint_frame(&mut self);
}

thread_local! {
    /// The frame the last paint left, as the board keeps it: the engine
    /// paints only what changed into it. Each test runs on its thread, and
    /// each app's first paint is whole.
    static FRAME: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The lower half of the frame last painted: clear of the header's clock.
fn lower_half() -> Vec<u8> {
    FRAME.with_borrow(|frame| frame[frame.len() / 2..].to_vec())
}

/// The engine's frame, as the board paints it: laid out at the clock
/// first, then painted.
impl Paint for umsh_ux_communicator::dual::Dual<'_> {
    fn paint_frame(&mut self) {
        let size = BOARD.metrics.size();
        FRAME.with_borrow_mut(|frame| {
            frame.resize((size.width * size.height * 2) as usize, 0);
            let _ = self.paint(frame, size.width, size.height);
        });
    }
}

// ─── A long chat ─────────────────────────────────────────────────────────

/// The Public group, which holds the fixture's long history when asked.
const PUBLIC: u32 = 4;

fn long_store() -> &'static fixture::Store {
    Box::leak(Box::new(
        fixture::Store::new(&std::alloc::System).with_long_history(),
    ))
}

/// The keys of the long chat's rows that focus lands on, oldest first:
/// every row but those standing in for messages on their way again.
fn focusable_rows(state: &State) -> Vec<FocusKey> {
    let node = state.node;
    (0..node.rows(PUBLIC))
        .filter(|&row| {
            node.neighbor(PUBLIC, row)
                .is_some_and(|n| n.presence != Presence::PendingRepair)
        })
        .filter_map(|row| node.row_id(PUBLIC, row))
        .map(keys::message)
        .collect()
}

/// Paints the screen as it is once what the last input set moving has come
/// to rest, and once more, as a board does when a frame asks for another.
fn settle(app: &mut impl Paint) {
    app.set_time(std::time::Duration::from_millis(tick(1000)));
    paint(app);
    paint(app);
}

/// Where the focused element is on screen.
fn focus_box(app: &mut impl Interface) -> umsh_ux_communicator::dual::Rect {
    app.focus_bounds()
        .expect("the focused element is on screen")
}

/// Turns the wheel back through the long chat's messages from the composer
/// until `count` have had focus, painting each. Returns the last.
fn read_back(app: &mut impl Paint, count: usize) -> FocusKey {
    let mut seen = 0;
    let mut at = focus(app.state());
    while seen < count {
        run(app, &[Input::Turn(-1)]);
        settle(app);
        let now = focus(app.state());
        if now != at && now.is_some_and(keys::is_message) {
            seen += 1;
        }
        at = now;
    }
    at.expect("a message has focus")
}

/// However many messages in a row are deleted, among the others or the
/// newest of all, the wheel goes back past them, and down again to where
/// the chat opened.
#[test]
fn the_wheel_comes_back_down_past_many_deleted_messages() {
    for newer in [3, 0] {
        let store = long_store();
        let mut app = app!(store);
        open_chat(&mut app, PUBLIC);
        settle(&mut app);
        let rows = focusable_rows(app.state());
        let last = rows.len() - newer;
        let node = app.state().node;
        for row in 0..node.rows(PUBLIC) {
            let id = node.row_id(PUBLIC, row).unwrap();
            if rows[last - 30..last].contains(&keys::message(id)) {
                node.delete_message(PUBLIC, id);
            }
        }
        input::events(&mut app, tick(1000));
        settle(&mut app);
        let bottom = lower_half();

        let past = rows[last - 31];
        let mut turns = 0;
        while focus(app.state()) != Some(past) {
            run(&mut app, &[Input::Turn(-1)]);
            settle(&mut app);
            turns += 1;
            assert!(turns < 200, "{newer}: never past them");
        }
        // Down again, a step past the last turn that moves anything.
        let mut turns = 0;
        while focus(app.state()) != Some(keys::COMPOSER) {
            run(&mut app, &[Input::Turn(1)]);
            settle(&mut app);
            turns += 1;
            assert!(turns < 200, "{newer}: never down again");
        }
        assert!(turns > 20, "{newer}: jumped past them in {turns} turns");
        assert!(lower_half() == bottom, "{newer}: not at the end");
    }
}

/// The wheel reaches every message of a long chat, newest to oldest and
/// back, each in view as it has focus, a run on its way again with them.
#[test]
fn the_wheel_walks_a_long_chat_to_its_oldest_message_and_back() {
    let store = long_store();
    // Still far more than the history builds at once, and both runs on
    // their way again with it, in half the steps.
    store.evict_oldest(250);
    let mut app = app!(store);
    open_chat(&mut app, PUBLIC);
    settle(&mut app);
    let rows = focusable_rows(app.state());
    assert!(rows.len() > 250, "{} rows", rows.len());
    let height = BOARD.metrics.size().height as i32;
    let walk = |app: &mut App, step: i8, to: FocusKey| {
        let mut seen: Vec<FocusKey> = Vec::new();
        for _ in 0..rows.len() * 3 {
            run(app, &[Input::Turn(step)]);
            app.set_time(std::time::Duration::from_millis(tick(1000)));
            paint(app);
            let Some(at) = focus(app.state()).filter(|&key| keys::is_message(key)) else {
                continue;
            };
            if seen.last() != Some(&at) {
                let area = focus_box(app);
                let bottom = area.origin.y + area.size.height as i32;
                assert!(area.origin.y < height && bottom > 0, "{at:?} at {area:?}");
                seen.push(at);
            }
            if at == to {
                break;
            }
        }
        seen
    };
    let mut back = walk(&mut app, -1, rows[0]);
    back.reverse();
    assert_eq!(back, rows);
    let ahead = walk(&mut app, 1, *rows.last().unwrap());
    assert_eq!(ahead, rows[1..]);
}

/// A quick spin, its notches with no frame between them, ends where as
/// many slow turns do, out to the oldest message and past it, however
/// the notches come: one at a time, all at once or in bursts.
#[test]
fn a_spin_ends_where_as_many_slow_turns_do() {
    let start = || {
        let mut app = app!();
        open_chat(&mut app, STATES);
        settle(&mut app);
        app
    };
    let mut last = None;
    for notches in 1..=12i8 {
        let mut slow = start();
        for _ in 0..notches {
            run(&mut slow, &[Input::Turn(-1)]);
            settle(&mut slow);
        }
        let mut quick = start();
        run(&mut quick, &[Input::Turn(-notches)]);
        settle(&mut quick);
        assert_eq!(focus(quick.state()), focus(slow.state()), "{notches}");
        assert_eq!(focus_box(&mut quick), focus_box(&mut slow), "{notches}");
        last = focus(quick.state());
    }
    let oldest = messages(start().state())[0].id;
    assert_eq!(last, Some(keys::message(oldest)));
}

/// A glide back through a long chat measures the messages it brings into
/// view on its way, moving what lies above what it shows: it lands its
/// message where turning there one notch at a time does.
#[test]
fn a_glide_lands_on_its_message_as_rows_above_are_measured() {
    let mut slow = app!(long_store());
    open_chat(&mut slow, PUBLIC);
    settle(&mut slow);
    let from = read_back(&mut slow, 20);
    // Four messages further back, a notch at a time; a notch on a tall
    // message scrolls it rather than leaving it.
    let mut notches = 0;
    let mut reading = from;
    let mut seen = 0;
    while seen < 4 {
        run(&mut slow, &[Input::Turn(-1)]);
        settle(&mut slow);
        notches += 1;
        let now = focus(slow.state()).expect("focus");
        if now != reading {
            seen += 1;
            reading = now;
        }
    }

    let mut quick = app!(long_store());
    open_chat(&mut quick, PUBLIC);
    settle(&mut quick);
    assert_eq!(read_back(&mut quick, 20), from);
    run(&mut quick, &[Input::Turn(-notches)]);
    for _ in 0..40 {
        quick.set_time(std::time::Duration::from_millis(tick(16)));
        paint(&mut quick);
    }
    settle(&mut quick);
    assert_eq!(focus(quick.state()), Some(reading));
    assert_eq!(focus_box(&mut quick), focus_box(&mut slow));
}

/// A message arriving while the chat is read far back leaves the message
/// being read where it is on screen, as does the store letting go of the
/// oldest to make room.
#[test]
fn what_is_read_far_back_stays_put_as_messages_come_and_go() {
    let store = long_store();
    let mut app = app!(store);
    open_chat(&mut app, PUBLIC);
    settle(&mut app);
    let reading = read_back(&mut app, 40);
    let was = focus_box(&mut app);

    arrive_in(&mut app, store, PUBLIC, "Checking in from the hut", tick(1000));
    settle(&mut app);
    assert_eq!(focus(app.state()), Some(reading));
    assert_eq!(focus_box(&mut app), was);

    // Most of the history goes, the message being read with it in view.
    store.evict_oldest(450);
    input::events(&mut app, tick(1000));
    settle(&mut app);
    assert_eq!(focus(app.state()), Some(reading));
    assert_eq!(focus_box(&mut app), was);
}

/// A message arriving while the newest is read comes into view below it.
#[test]
fn a_message_arriving_at_the_end_of_a_long_chat_shows() {
    let store = long_store();
    let mut app = app!(store);
    open_chat(&mut app, PUBLIC);
    settle(&mut app);
    let newest = read_back(&mut app, 1);
    assert_eq!(Some(&newest), focusable_rows(app.state()).last());
    let was = focus_box(&mut app);
    arrive_in(&mut app, store, PUBLIC, "Checking in from the hut", tick(1000));
    settle(&mut app);
    let now = focus_box(&mut app);
    assert!(now.origin.y < was.origin.y, "{now:?} from {was:?}");
}

/// A message far back in a long chat opens its actions.
#[test]
fn a_message_far_back_opens_its_actions() {
    let mut app = app!(long_store());
    open_chat(&mut app, PUBLIC);
    settle(&mut app);
    let reading = read_back(&mut app, 60);
    let id = app
        .state()
        .node
        .row_id(
            PUBLIC,
            (0..app.state().node.rows(PUBLIC))
                .find(|&row| {
                    app.state().node.row_id(PUBLIC, row).map(keys::message) == Some(reading)
                })
                .expect("the row read"),
        )
        .unwrap();
    run(&mut app, &[Input::Press]);
    assert_eq!(actions(app.state()), Some(id));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(actions(app.state()), None);
    assert_eq!(focus(app.state()), Some(reading));
}

/// A message sent while the chat is read far back brings the history to
/// its end: the message sent is the newest, and in view once the glide
/// there has come to rest. Focus stays on the composer.
#[test]
fn sending_from_far_back_glides_to_the_newest() {
    let mut app = app!(long_store());
    open_chat(&mut app, PUBLIC);
    settle(&mut app);
    read_back(&mut app, 40);
    run(&mut app, &typed("Back at the trailhead"));
    run(&mut app, &[Input::Enter]);
    let sent = messages(app.state()).pop().expect("a message");
    assert_eq!(sent.direction, Direction::Outbound);
    assert_eq!(sent.text.as_str(), "Back at the trailhead");
    assert_eq!(focus(app.state()), Some(keys::COMPOSER));
    settle(&mut app);
    settle(&mut app);
    assert_eq!(focus(app.state()), Some(keys::COMPOSER));
    let composer = focus_box(&mut app);

    // Where the newest lies as it was drawn: a turn back from the composer
    // reaches it with no frame between.
    run(&mut app, &[Input::Turn(-1)]);
    assert_eq!(focus(app.state()), Some(keys::message(sent.id)));
    let newest = focus_box(&mut app);
    let top = (BOARD.metrics.strip + BOARD.metrics.header) as i32;
    let bottom = newest.origin.y + newest.size.height as i32;
    assert!(
        newest.origin.y >= top && bottom <= composer.origin.y,
        "{newest:?} above {composer:?}"
    );
}

/// The route on the screen shown, once it has been read.
fn shown_route(state: &State) -> Option<PeerRoute> {
    match state.screen() {
        Screen::Route { peer, .. } => state.node.peer_route(*peer),
        other => panic!("expected a route, got {other:?}"),
    }
}

/// How the latest ping on the screen shown went.
fn shown_ping(state: &State) -> Option<PingView> {
    match state.screen() {
        Screen::Ping { peer, .. } => state.node.ping_view(*peer),
        other => panic!("expected a ping, got {other:?}"),
    }
}

/// Opens the saved peer `name` from the Peers list.
fn open_peer(app: &mut impl Interface, name: &str) {
    run(app, &[Input::Backspace]);
    turn_to(app, keys::rail(Section::Peers));
    run(app, &[Input::Press]);
    let peer = (0..app.state().peer_count())
        .filter_map(|index| app.state().peer_at(index))
        .find(|p| p.name.as_str() == name)
        .map(|p| p.id)
        .expect("saved");
    turn_to(app, keys::peer(peer));
    run(app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Peer { .. }));
}

/// Opens the route to the saved peer `name`.
fn open_route_to(app: &mut impl Interface, name: &str) {
    open_peer(app, name);
    turn_to(app, keys::PEER_ROUTE);
    run(app, &[Input::Press]);
    assert!(shown_route(app.state()).is_some());
}

#[test]
fn a_route_lists_its_repeaters_and_backspace_returns_to_the_peer() {
    let mut app = app!();
    open_peer(&mut app, "Jo Reyes");
    assert_eq!(peer_detail(app.state()).route.as_deref(), Some("3 hops"));
    turn_to(&mut app, keys::PEER_ROUTE);
    run(&mut app, &[Input::Press]);
    let route = shown_route(app.state()).unwrap();
    assert_eq!(route.kind, RouteKind::Source);
    assert_eq!(route.repeaters.len(), 2);
    // The wheel stops on the repeaters, Edit route and Reset route, never
    // on this device or the peer.
    let mut stops: Vec<_> = focus(app.state()).into_iter().collect();
    for _ in 0..6 {
        run(&mut app, &[Input::Turn(1)]);
        if let Some(key) = focus(app.state())
            && !stops.contains(&key)
        {
            stops.push(key);
        }
    }
    for key in &stops {
        assert!(
            [
                keys::path(0),
                keys::path(1),
                keys::ROUTE_EDIT,
                keys::ROUTE_RESET,
                keys::READING
            ]
            .contains(key),
            "stopped on {key:?}"
        );
    }
    assert!(stops.contains(&keys::path(0)));
    assert!(stops.contains(&keys::path(1)));
    assert!(stops.contains(&keys::ROUTE_EDIT));
    assert!(stops.contains(&keys::ROUTE_RESET));
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Peer { .. }));
    assert_eq!(focus(app.state()), Some(keys::PEER_ROUTE));
}

#[test]
fn an_unknown_repeater_on_a_route_is_asked_by_way_of_those_before_it() {
    let store = store();
    let mut app = app!(store);
    open_route_to(&mut app, "Jo Reyes");
    let route = shown_route(app.state()).unwrap();
    let (nearby, unknown) = (route.repeaters[0].hint, route.repeaters[1].hint);
    assert!(route.repeaters[1].address.is_none());
    turn_to(&mut app, keys::path(1));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().identifying().as_slice(), [unknown]);
    assert_eq!(store.repeater_route().as_slice(), [nearby]);
    assert!(app.state().next_deadline().is_some());

    let at = store.next_deadline().expect("the answer is due");
    store.advance(at);
    input::events(&mut app, at);
    let route = shown_route(app.state()).unwrap();
    assert_eq!(&*route.repeaters[1].name, "Bald Knob");
    assert!(route.repeaters[1].address.is_some());
}

#[test]
fn a_known_repeater_on_a_route_opens_and_backspace_returns() {
    let mut app = app!();
    open_route_to(&mut app, "Jo Reyes");
    turn_to(&mut app, keys::path(0));
    run(&mut app, &[Input::Press]);
    assert_eq!(shown_name(app.state()), "Riverbend Camp");
    run(&mut app, &[Input::Backspace]);
    assert!(shown_route(app.state()).is_some());
    assert_eq!(focus(app.state()), Some(keys::path(0)));
}

#[test]
fn a_route_reset_is_not_learned_and_offers_a_ping() {
    let mut app = app!();
    open_route_to(&mut app, "Pat Okafor");
    assert_eq!(shown_route(app.state()).unwrap().kind, RouteKind::Direct);
    turn_to(&mut app, keys::ROUTE_RESET);
    run(&mut app, &[Input::Press]);
    let route = shown_route(app.state()).unwrap();
    assert_eq!(route.kind, RouteKind::Unknown);
    assert_eq!(route.confirmed, None);
    turn_to(&mut app, keys::ROUTE_PING);
    run(&mut app, &[Input::Press]);
    assert_eq!(shown_ping(app.state()), Some(PingView::Waiting));
    run(&mut app, &[Input::Backspace, Input::Backspace]);
    assert_eq!(peer_detail(app.state()).route.as_deref(), Some("Not learned"));
}

#[test]
fn a_route_held_by_hand_says_so_until_it_is_cleared() {
    let mut app = app!();
    open_route_to(&mut app, "Jo Reyes");
    let Screen::Route { peer, .. } = app.state().screen().clone() else {
        unreachable!()
    };
    let hints: Vec<[u8; 2]> = shown_route(app.state())
        .unwrap()
        .repeaters
        .iter()
        .map(|repeater| repeater.hint)
        .collect();
    app.state().node.hold_route(peer, &hints, 1, 3_600_000);
    input::events(&mut app, tick(0));
    let route = shown_route(app.state()).unwrap();
    assert_eq!(route.kind, RouteKind::Source);
    assert_eq!(route.repeaters.len(), 2);
    let manual = route.manual.as_ref().expect("held");
    assert_eq!(manual.flood_hops, 1);
    assert_eq!(manual.left.as_str(), "60 min left");
    assert_eq!(route_text(&route).as_str(), "Manual \u{B7} 3 hops");

    // Clear manual route stands where Reset route did, and lets it go.
    turn_to(&mut app, keys::ROUTE_RESET);
    run(&mut app, &[Input::Press]);
    let route = shown_route(app.state()).unwrap();
    assert_eq!(route.manual, None);
    run(&mut app, &[Input::Backspace]);
    assert_eq!(peer_detail(app.state()).route.as_deref(), Some("Not learned"));
}

#[test]
fn a_direct_route_held_by_hand_is_manual_and_direct() {
    let mut app = app!();
    open_route_to(&mut app, "Jo Reyes");
    let Screen::Route { peer, .. } = app.state().screen().clone() else {
        unreachable!()
    };
    app.state().node.hold_route(peer, &[], 0, 4 * 3_600_000);
    input::events(&mut app, tick(0));
    let route = shown_route(app.state()).unwrap();
    assert_eq!(route.kind, RouteKind::Direct);
    assert_eq!(route.manual.as_ref().unwrap().left.as_str(), "4 hr left");
    assert_eq!(route_text(&route).as_str(), "Manual \u{B7} Direct");
    run(&mut app, &[Input::Backspace]);
    assert_eq!(peer_detail(app.state()).route.as_deref(), Some("Manual \u{B7} Direct"));
}

/// The route being chosen on the Route screen shown.
fn route_draft(state: &State) -> RouteDraft {
    *state.route_draft().expect("a route being chosen")
}

/// Opens the editor on the route to `name`, returning the hints of the
/// route it starts from.
fn edit_route_to(app: &mut impl Interface, name: &str) -> Vec<[u8; 2]> {
    open_route_to(app, name);
    let hints = shown_route(app.state())
        .unwrap()
        .repeaters
        .iter()
        .map(|repeater| repeater.hint)
        .collect();
    turn_to(app, keys::ROUTE_EDIT);
    run(app, &[Input::Press]);
    hints
}

#[test]
fn a_route_edited_starts_from_the_route_and_saves_as_held() {
    let mut app = app!();
    let learned = edit_route_to(&mut app, "Jo Reyes");
    assert_eq!(learned.len(), 2);
    let started = route_draft(app.state());
    assert_eq!(started.hints(), &learned[..]);
    assert_eq!(started.flood, 1);
    assert!(!started.dirty);
    assert_eq!(focus(app.state()), Some(keys::path(0)));

    // A hop's menu, then Move: the wheel carries it past the next.
    run(&mut app, &[Input::Press]);
    assert_eq!(route_draft(app.state()).over, Some(EditOver::Hop(0)));
    assert_eq!(focus(app.state()), Some(keys::HOP_MOVE));
    run(&mut app, &[Input::Press]);
    assert_eq!(route_draft(app.state()).lifted, Some((0, 0)));
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(route_draft(app.state()).hints(), &[learned[1], learned[0]]);
    assert_eq!(focus(app.state()), Some(keys::path(1)));
    // Turned on past the last hop, it stays the last.
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(route_draft(app.state()).lifted, Some((1, 0)));
    run(&mut app, &[Input::Press]);
    assert_eq!(route_draft(app.state()).lifted, None);
    assert!(route_draft(app.state()).dirty);

    // Then flood: pressed, turning up floods farther; pressed, it stops.
    turn_to(&mut app, keys::ROUTE_FLOOD);
    run(&mut app, &[Input::Press, Input::Turn(-2), Input::Press]);
    assert_eq!(route_draft(app.state()).flood, 3);
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(route_draft(app.state()).flood, 3);
    // Hold for steps through its choices, never past the last.
    turn_to(&mut app, keys::ROUTE_HOLD);
    run(&mut app, &[Input::Press, Input::Turn(-9), Input::Press]);
    assert_eq!(route_draft(app.state()).hold_ms(), 24 * 3_600_000);

    turn_to(&mut app, keys::ROUTE_SAVE);
    run(&mut app, &[Input::Press]);
    assert!(app.state().route_draft().is_none());
    assert_eq!(focus(app.state()), Some(keys::ROUTE_EDIT));
    let route = shown_route(app.state()).unwrap();
    let held: Vec<[u8; 2]> = route.repeaters.iter().map(|r| r.hint).collect();
    assert_eq!(held, [learned[1], learned[0]]);
    let manual = route.manual.as_ref().expect("held");
    assert_eq!(manual.flood_hops, 3);
    assert_eq!(manual.left.as_str(), "24 hr left");
}

#[test]
fn a_route_with_every_hop_removed_saves_as_direct() {
    let mut app = app!();
    edit_route_to(&mut app, "Jo Reyes");
    for _ in 0..2 {
        run(&mut app, &[Input::Press]);
        turn_to(&mut app, keys::HOP_REMOVE);
        run(&mut app, &[Input::Press]);
    }
    assert!(route_draft(app.state()).hints().is_empty());
    assert_eq!(focus(app.state()), Some(keys::ROUTE_FLOOD));
    turn_to(&mut app, keys::ROUTE_SAVE);
    run(&mut app, &[Input::Press]);
    let route = shown_route(app.state()).unwrap();
    assert_eq!(route.kind, RouteKind::Direct);
    assert_eq!(route_text(&route).as_str(), "Manual \u{B7} Direct");
}

#[test]
fn a_lifted_hop_goes_back_where_it_was_on_backspace() {
    let mut app = app!();
    let learned = edit_route_to(&mut app, "Jo Reyes");
    run(&mut app, &[Input::Press, Input::Press, Input::Turn(1), Input::Backspace]);
    let back = route_draft(app.state());
    assert_eq!(back.hints(), &learned[..]);
    assert_eq!(back.lifted, None);
    assert!(!back.dirty);
    assert_eq!(focus(app.state()), Some(keys::path(0)));
    // Unchanged, Backspace leaves the editor for the route, asking nothing.
    run(&mut app, &[Input::Backspace]);
    assert!(app.state().route_draft().is_none());
    assert!(shown_route(app.state()).is_some());
}

#[test]
fn leaving_a_changed_route_asks_what_to_do_with_it() {
    let mut app = app!();
    edit_route_to(&mut app, "Jo Reyes");
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::HOP_REMOVE);
    run(&mut app, &[Input::Press, Input::Backspace]);
    assert_eq!(route_draft(app.state()).over, Some(EditOver::Leave));
    assert_eq!(focus(app.state()), Some(keys::LEAVE_SAVE));

    // Keep editing closes the card, the change kept.
    turn_to(&mut app, keys::LEAVE_KEEP);
    run(&mut app, &[Input::Press]);
    assert_eq!(route_draft(app.state()).over, None);
    assert_eq!(route_draft(app.state()).hints().len(), 1);

    // Discard changes leaves the route as it was.
    run(&mut app, &[Input::Backspace]);
    turn_to(&mut app, keys::LEAVE_DISCARD);
    run(&mut app, &[Input::Press]);
    assert!(app.state().route_draft().is_none());
    let route = shown_route(app.state()).unwrap();
    assert_eq!(route.manual, None);
    assert_eq!(route.repeaters.len(), 2);
}

#[test]
fn ping_along_route_pings_the_route_unsaved() {
    let store = store();
    let mut app = app!(store);
    let learned = edit_route_to(&mut app, "Jo Reyes");
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::HOP_REMOVE);
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::ROUTE_PING_ALONG);
    run(&mut app, &[Input::Press]);
    let Screen::Ping { peer, .. } = app.state().screen().clone() else {
        panic!("expected the ping");
    };
    let (to, hints, flood) = store.pinged_along().expect("pinged along the route");
    assert_eq!((to, &hints[..], flood), (peer, &learned[1..], 1));
    assert_eq!(shown_ping(app.state()), Some(PingView::Waiting));

    // Ping again goes along the route being chosen too.
    let at = store.next_deadline().expect("the answer is due");
    store.advance(at);
    input::events(&mut app, at);
    assert!(matches!(shown_ping(app.state()), Some(PingView::Reply(_))));
    turn_to(&mut app, keys::PING_AGAIN);
    run(&mut app, &[Input::Press]);
    assert_eq!(shown_ping(app.state()), Some(PingView::Waiting));
    let (_, hints, _) = store.pinged_along().expect("pinged along the route again");
    assert_eq!(&hints[..], &learned[1..]);

    // Back in the editor, nothing was saved, and the row says how it went.
    run(&mut app, &[Input::Backspace]);
    assert!(route_draft(app.state()).pinged);
    assert_eq!(focus(app.state()), Some(keys::ROUTE_PING_ALONG));
    assert_eq!(shown_route(app.state()).unwrap().manual, None);

    // Changed, the route is no longer the one pinged.
    turn_to(&mut app, keys::ROUTE_FLOOD);
    run(&mut app, &[Input::Press, Input::Turn(-1), Input::Press]);
    assert!(!route_draft(app.state()).pinged);
}

#[test]
fn a_lifted_hop_is_put_down_when_a_row_is_tapped() {
    let mut app = app!();
    let learned = edit_route_to(&mut app, "Jo Reyes");
    run(&mut app, &[Input::Press, Input::Press, Input::Turn(1)]);
    // A tap reaches Then flood without the press that puts the hop down.
    app.state_mut().press_flood();
    let tapped = route_draft(app.state());
    assert_eq!(tapped.lifted, None);
    assert_eq!(tapped.hints(), &[learned[1], learned[0]]);
    assert!(tapped.dirty);
    assert_eq!(tapped.adjusting, Some(umsh_ux_communicator::nav::Adjust::Flood));
}

#[test]
fn a_peer_forgotten_while_their_route_is_edited_closes_it() {
    let mut app = app!();
    edit_route_to(&mut app, "Jo Reyes");
    let Screen::Route { peer, .. } = app.state().screen().clone() else {
        unreachable!()
    };
    // Changed, so that Backspace would ask rather than leave.
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::HOP_REMOVE);
    run(&mut app, &[Input::Press]);
    assert!(route_draft(app.state()).dirty);
    app.state().node.forget_peer(peer);
    input::events(&mut app, tick(0));
    assert!(app.state().route_draft().is_none());
    assert_eq!(app.state().screen().peer(), None);
}

#[test]
fn a_ping_waits_then_shows_the_path_its_answer_took() {
    let store = store();
    let mut app = app!(store);
    open_peer(&mut app, "Jo Reyes");
    turn_to(&mut app, keys::PEER_PING);
    run(&mut app, &[Input::Press]);
    assert_eq!(shown_ping(app.state()), Some(PingView::Waiting));
    assert!(app.state().ping_elapsed().is_some());
    // The count and the spinner keep the screen coming back.
    assert!(app.state().next_deadline().is_some());

    let at = store.next_deadline().expect("the answer is due");
    store.advance(at);
    input::events(&mut app, at);
    let Some(PingView::Reply(reply)) = shown_ping(app.state()) else {
        panic!("no reply: {:?}", shown_ping(app.state()));
    };
    assert_eq!(reply.round_trip_ms, 1_400);
    let ways = &reply.ways;
    assert_eq!(ways.back_hops, Some(3));
    let back = |row: &&umsh_ux_communicator::model::PingRow| {
        row.back && matches!(row.stop, umsh_ux_communicator::model::Stop::Repeater(_))
    };
    assert_eq!(ways.rows.iter().filter(back).count(), 2);
    let back: Vec<_> = ways.hops.iter().filter(|hop| hop.way == Way::Back).collect();
    assert_eq!(back.len(), 3);
    assert!(back.iter().all(|hop| matches!(hop.leg, Leg::Heard(_))));
    assert!(back.iter().any(|hop| hop.heard_by == 0));
    assert_eq!(app.state().ping_elapsed(), None);
    assert_eq!(focus(app.state()), Some(keys::PING_AGAIN));

    run(&mut app, &[Input::Press]);
    assert_eq!(shown_ping(app.state()), Some(PingView::Waiting));
    let Screen::Ping { earlier, .. } = app.state().screen() else {
        panic!("not on a ping");
    };
    assert_eq!(earlier.len(), 1);
    assert_eq!(earlier[0].round_trip_ms, Some(1_400));
    assert_eq!(earlier[0].hops, Some(3));
    assert_eq!(earlier[0].out_hops, Some(3));
}

/// Pings the saved peer `name` from their page, and waits for the answer.
fn answered_ping(app: &mut impl Interface, store: &fixture::Store, name: &str) -> PingReply {
    open_peer(app, name);
    turn_to(app, keys::PEER_PING);
    run(app, &[Input::Press]);
    let at = store.next_deadline().expect("the answer is due");
    store.advance(at);
    input::events(app, at);
    match shown_ping(app.state()) {
        Some(PingView::Reply(reply)) => reply,
        other => panic!("no reply: {other:?}"),
    }
}

#[test]
fn turning_walks_the_repeaters_either_way_crossed() {
    let store = store();
    let mut app = app!(store);
    let reply = answered_ping(&mut app, store, "Jo Reyes");
    // This device, a repeater both ways crossed, one only the way out did,
    // one only the way back did, and the peer.
    let ways = &reply.ways;
    assert_eq!(ways.rows.len(), 5);
    assert_eq!((ways.rows[1].out, ways.rows[1].back), (true, true));
    assert_eq!((ways.rows[2].out, ways.rows[2].back), (true, false));
    assert_eq!((ways.rows[3].out, ways.rows[3].back), (false, true));
    assert_eq!(focus(app.state()), Some(keys::PING_AGAIN));
    // The wheel stops on the repeaters in order, never on this device, the
    // peer, or the gaps between.
    let mut stops = Vec::new();
    for _ in 0..3 {
        run(&mut app, &[Input::Turn(1)]);
        stops.extend(focus(app.state()));
    }
    assert_eq!(
        stops,
        [keys::ping_stop(1), keys::ping_stop(2), keys::ping_stop(3)]
    );
    let all = reachable(&mut app);
    for key in [keys::ping_stop(0), keys::ping_stop(4), keys::ping_gap(1)] {
        assert!(!all.contains(&key), "stopped on {key:?}");
    }
}

#[test]
fn a_known_repeater_on_a_ping_opens_and_backspace_returns() {
    let store = store();
    let mut app = app!(store);
    answered_ping(&mut app, store, "Jo Reyes");
    turn_to(&mut app, keys::ping_stop(2));
    run(&mut app, &[Input::Press]);
    assert_eq!(shown_name(app.state()), "Ridge Runner");
    run(&mut app, &[Input::Backspace]);
    assert!(shown_ping(app.state()).is_some());
    assert_eq!(focus(app.state()), Some(keys::ping_stop(2)));
}

#[test]
fn an_unknown_repeater_on_the_way_back_is_asked_by_way_of_those_before_it() {
    let store = store();
    let mut app = app!(store);
    let reply = answered_ping(&mut app, store, "Jo Reyes");
    let umsh_ux_communicator::model::Stop::Repeater(nearby) = reply.ways.rows[1].stop else {
        panic!("not a repeater");
    };
    let umsh_ux_communicator::model::Stop::Repeater(unknown) = reply.ways.rows[3].stop else {
        panic!("not a repeater");
    };
    // Only the way back crossed it, by way of the repeater both crossed;
    // not the one only the way out did.
    assert_eq!(reply.ways.before(3).as_deref(), Some(&[nearby][..]));
    assert!(app.state().node.repeater(unknown).unwrap().address.is_none());
    turn_to(&mut app, keys::ping_stop(3));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().identifying().as_slice(), [unknown]);
    assert_eq!(store.repeater_route().as_slice(), [nearby]);

    let at = store.next_deadline().expect("the answer is due");
    store.advance(at);
    input::events(&mut app, at);
    let named = app.state().node.repeater(unknown).unwrap();
    assert_eq!(&*named.name, "Bald Knob");
    assert!(named.address.is_some());
}

#[test]
fn an_unknown_repeater_past_a_lost_stretch_is_not_asked() {
    let store = store();
    store.cut_way_out(true);
    let mut app = app!(store);
    let reply = answered_ping(&mut app, store, "Jo Reyes");
    let ways = &reply.ways;
    assert!(ways.out_lost.is_some());
    let umsh_ux_communicator::model::Stop::Repeater(cut) = ways.rows[1].stop else {
        panic!("not a repeater");
    };
    // Only the way out crossed it, and that way lost what came before it.
    assert_eq!((ways.rows[1].out, ways.rows[1].back), (true, false));
    assert_eq!(ways.before(1), None);
    assert!(app.state().node.repeater(cut).unwrap().address.is_none());
    // So it takes no focus, and nothing asks who it is.
    let all = reachable(&mut app);
    assert!(!all.contains(&keys::ping_stop(1)), "stopped on it");
    assert!(all.contains(&keys::ping_stop(2)));
    app.state_mut().open_ping_stop(1);
    assert!(app.state().identifying().is_empty());
    assert_eq!(store.next_deadline(), None);
}

#[test]
fn a_plain_acknowledgment_leaves_the_way_out_unreported() {
    let store = store();
    let mut app = app!(store);
    let reply = answered_ping(&mut app, store, "Rick Alvarez");
    let ways = &reply.ways;
    assert!(reply.retried);
    assert!(!ways.out_reported);
    assert_eq!((ways.out_hops, ways.back_hops), (None, Some(3)));
    // Every repeater lies on the way back alone, and the way back lost
    // its far end to one nobody named.
    let repeaters = &ways.rows[1..ways.rows.len() - 1];
    assert!(repeaters.iter().all(|row| !row.out && row.back));
    assert_eq!(ways.back_lost.and_then(|lost| lost.unnamed), Some(1));
    assert!(ways.hops.iter().all(|hop| hop.way == Way::Back));
    assert_eq!(ways.hops[0].leg, Leg::Bridge);
    // Its repeater is still a stop; Ping again counts no way out.
    turn_to(&mut app, keys::ping_stop(1));
    turn_to(&mut app, keys::PING_AGAIN);
    run(&mut app, &[Input::Press]);
    let Screen::Ping { earlier, .. } = app.state().screen() else {
        panic!("not on a ping");
    };
    assert_eq!((earlier[0].out_hops, earlier[0].hops), (None, Some(3)));
}

#[test]
fn earlier_pings_keep_both_counts() {
    let store = store();
    let mut app = app!(store);
    answered_ping(&mut app, store, "Pat Okafor");
    for _ in 0..2 {
        turn_to(&mut app, keys::PING_AGAIN);
        run(&mut app, &[Input::Press]);
        let at = store.next_deadline().expect("the answer is due");
        store.advance(at);
        input::events(&mut app, at);
    }
    let Screen::Ping { earlier, .. } = app.state().screen() else {
        panic!("not on a ping");
    };
    assert_eq!(earlier.len(), 2);
    for ping in earlier {
        assert_eq!(
            (ping.round_trip_ms, ping.out_hops, ping.hops),
            (Some(400), Some(1), Some(1))
        );
    }
}

#[test]
fn a_ping_nobody_answers_ends_as_no_reply() {
    let store = store();
    let mut app = app!(store);
    open_peer(&mut app, "Dana Cho");
    turn_to(&mut app, keys::PEER_PING);
    run(&mut app, &[Input::Press]);
    let at = store.next_deadline().expect("the wait ends");
    store.advance(at);
    input::events(&mut app, at);
    assert_eq!(shown_ping(app.state()), Some(PingView::NoReply));
    assert_eq!(focus(app.state()), Some(keys::PING_AGAIN));
}

#[test]
fn a_peer_forgotten_while_its_ping_is_open_backs_out() {
    let store = store();
    let mut app = app!(store);
    open_route_to(&mut app, "Pat Okafor");
    turn_to(&mut app, keys::ROUTE_RESET);
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::ROUTE_PING);
    run(&mut app, &[Input::Press]);
    let Screen::Ping { peer, .. } = *app.state().screen() else {
        panic!("not on a ping");
    };
    store.forget_peer(peer);
    input::events(&mut app, 0);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert!(app.state().peer(peer).is_none());
}

/// Device › Wi-Fi, its switch focused.
fn open_wifi(app: &mut impl Interface) {
    open_category(app, keys::WIFI);
    assert_eq!(focus(app.state()), Some(keys::WIFI_ENABLED));
}

/// Where Nearby lists `ssid`.
fn nearby(state: &State, ssid: &[u8]) -> usize {
    state
        .wifi
        .nearby
        .iter()
        .position(|network| network.ssid == ssid)
        .expect("heard")
}

/// Where Saved lists `ssid`.
fn saved(state: &State, ssid: &[u8]) -> usize {
    state
        .wifi
        .saved
        .iter()
        .position(|network| network.ssid == ssid)
        .expect("saved")
}

#[test]
fn wifi_lists_the_network_in_use_then_saved_and_nearby() {
    let mut app = app!();
    open_wifi(&mut app);
    let wifi = &app.state().wifi;
    assert_eq!(wifi.current, b"Okafor-5G");
    assert_eq!(wifi.status, WifiStatus::Connected);
    // Opening it scanned; what is saved is not listed again as nearby.
    assert!(wifi.nearby.iter().any(|network| network.ssid == b"NETGEAR47"));
    assert!(!wifi.nearby.iter().any(|network| network.ssid == b"Home"));
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::WIFI_CURRENT));
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::wifi_saved(saved(app.state(), b"Home"))));
}

#[test]
fn ip_multicast_is_the_last_row_and_a_switch() {
    let mut app = app!();
    open_wifi(&mut app);
    assert_eq!(app.state().wifi.address, Some([192, 168, 1, 23]));
    assert_eq!(app.state().wifi.ip_multicast, Some(false));
    turn_to(&mut app, keys::WIFI_IP_MULTICAST);
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::WIFI_IP_MULTICAST));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().wifi.ip_multicast, Some(true));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().wifi.ip_multicast, Some(false));
}

#[test]
fn a_nearby_network_joins_once_its_password_is_typed() {
    let mut app = app!();
    open_wifi(&mut app);
    let index = nearby(app.state(), b"NETGEAR47");
    turn_to(&mut app, keys::wifi_nearby(index));
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::WIFI_PASSWORD_FIELD));
    // Too short to be a password: Enter does nothing.
    run(&mut app, &typed("router"));
    run(&mut app, &[Input::Enter]);
    assert_eq!(focus(app.state()), Some(keys::WIFI_PASSWORD_FIELD));
    run(&mut app, &typed("-47"));
    run(&mut app, &[Input::Enter]);
    let wifi = &app.state().wifi;
    assert_eq!(wifi.current, b"NETGEAR47");
    assert_eq!(wifi.status, WifiStatus::Connected);
    assert!(wifi.saved.iter().any(|network| network.ssid == b"NETGEAR47" && network.auto_join));
}

#[test]
fn an_open_network_joins_on_the_press() {
    let mut app = app!();
    open_wifi(&mut app);
    let index = nearby(app.state(), "Trailhead Café".as_bytes());
    turn_to(&mut app, keys::wifi_nearby(index));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().wifi.current, "Trailhead Café".as_bytes());
}

#[test]
fn a_wrong_password_is_named_and_its_sheet_offers_a_new_one_first() {
    let mut app = app!();
    open_wifi(&mut app);
    let index = nearby(app.state(), b"NETGEAR47");
    turn_to(&mut app, keys::wifi_nearby(index));
    run(&mut app, &[Input::Press]);
    run(&mut app, &typed("not-the-one"));
    run(&mut app, &[Input::Enter]);
    assert_eq!(app.state().wifi.status, WifiStatus::WrongPassword);
    turn_to(&mut app, keys::WIFI_CURRENT);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::WIFI_CHANGE_PASSWORD));
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::WIFI_PASSWORD_FIELD));
    run(&mut app, &typed("router-47"));
    run(&mut app, &[Input::Enter]);
    // Back on the list, joined.
    assert!(matches!(
        app.state().screen(),
        Screen::Device {
            page: DevicePage::Wifi { .. },
            ..
        }
    ));
    assert_eq!(app.state().wifi.status, WifiStatus::Connected);
}

#[test]
fn disconnect_leaves_and_a_saved_network_joins_from_its_sheet() {
    let mut app = app!();
    open_wifi(&mut app);
    turn_to(&mut app, keys::WIFI_CURRENT);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::WIFI_ACT));
    run(&mut app, &[Input::Press]);
    let wifi = &app.state().wifi;
    assert!(wifi.current.is_empty());
    assert!(!wifi.searching, "Disconnect joins nothing by itself");
    let index = saved(app.state(), b"Home");
    turn_to(&mut app, keys::wifi_saved(index));
    run(&mut app, &[Input::Press]);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().wifi.current, b"Home");
}

#[test]
fn join_automatically_turns_off_without_a_password() {
    let mut app = app!();
    open_wifi(&mut app);
    turn_to(&mut app, keys::WIFI_CURRENT);
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::WIFI_AUTO_JOIN);
    run(&mut app, &[Input::Press]);
    let index = saved(app.state(), b"Okafor-5G");
    assert!(!app.state().wifi.saved[index].auto_join);
}

#[test]
fn forgetting_a_network_asks_first() {
    let mut app = app!();
    open_wifi(&mut app);
    let index = saved(app.state(), b"Home");
    turn_to(&mut app, keys::wifi_saved(index));
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::WIFI_FORGET);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::WIFI_FORGET_CANCEL));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::WIFI_FORGET));
    assert!(app.state().wifi.saved(b"Home").is_some());
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::WIFI_FORGET_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert!(app.state().wifi.saved(b"Home").is_none());
}

#[test]
fn wifi_turned_off_is_only_its_switches() {
    let mut app = app!();
    open_wifi(&mut app);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().wifi.enabled, Some(false));
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::WIFI_IP_MULTICAST));
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::WIFI_IP_MULTICAST));
    run(&mut app, &[Input::Turn(-1), Input::Press]);
    assert_eq!(app.state().wifi.current, b"Okafor-5G");
}

/// The repeater the Neighbors screen shown lists for, and what it holds.
fn shown_listing(state: &State) -> (String, Option<umsh_ux_communicator::model::Listing>) {
    let Screen::Neighbors { repeater, .. } = state.screen() else {
        panic!("expected neighbors, got {:?}", state.screen());
    };
    (repeater.to_string(), state.node.listing(repeater))
}

/// Answers what the fixture was asked, as a board's loop wakes for it.
fn answer(app: &mut impl Interface, store: &fixture::Store) {
    let at = store.next_deadline().expect("an answer is due");
    store.advance(at);
    input::events(app, at);
}

/// Riverbend Camp's page, from the details of my answer.
fn open_riverbend(app: &mut impl Interface) {
    answer_details(app);
    scroll_to(app, keys::repeater(0));
    run(app, &[Input::Press]);
    assert_eq!(shown_name(app.state()), "Riverbend Camp");
    assert!(peer_detail(app.state()).forwards);
}

#[test]
fn neighbors_reads_nothing_until_refreshed_then_loads_more() {
    let store = store();
    let mut app = app!(store);
    open_riverbend(&mut app);
    turn_to(&mut app, keys::PEER_NEIGHBORS);
    run(&mut app, &[Input::Press]);
    // Opening asks for nothing.
    let (_, listing) = shown_listing(app.state());
    assert_eq!(listing, None);
    assert_eq!(focus(app.state()), Some(keys::NEIGHBORS_REFRESH));

    run(&mut app, &[Input::Press]);
    let (_, listing) = shown_listing(app.state());
    assert_eq!(listing.unwrap().asking, Some(ListingAsk::Top));
    // The spinner keeps the screen coming back while it waits.
    assert!(app.state().next_deadline().is_some());
    answer(&mut app, store);
    let (repeater, listing) = shown_listing(app.state());
    let listing = listing.unwrap();
    assert_eq!((listing.count, listing.total), (3, Some(5)));
    assert!(listing.more && listing.asking.is_none());
    let known = app.state().node.listed(&repeater, 1).unwrap();
    assert_eq!(known.name.as_str(), "Ridge Runner");
    assert!(known.address.is_some());

    turn_to(&mut app, keys::NEIGHBORS_MORE);
    run(&mut app, &[Input::Press]);
    assert_eq!(
        shown_listing(app.state()).1.unwrap().asking,
        Some(ListingAsk::More)
    );
    answer(&mut app, store);
    let listing = shown_listing(app.state()).1.unwrap();
    assert_eq!(listing.count, 5);
    assert!(!listing.more);
    // A known row opens its node.
    turn_to(&mut app, keys::neighbor(1));
    run(&mut app, &[Input::Press]);
    assert_eq!(shown_name(app.state()), "Ridge Runner");
}

#[test]
fn a_bare_hint_among_neighbors_is_asked_who_it_is_and_its_own_go_unanswered() {
    let store = store();
    let mut app = app!(store);
    open_riverbend(&mut app);
    turn_to(&mut app, keys::PEER_NEIGHBORS);
    run(&mut app, &[Input::Press, Input::Press]);
    answer(&mut app, store);
    let (repeater, _) = shown_listing(app.state());
    let bare = app.state().node.listed(&repeater, 0).unwrap();
    assert_eq!(bare.address, None);

    turn_to(&mut app, keys::neighbor(0));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().identifying().as_slice(), [bare.hint]);
    // Asked past the repeater that lists it, by the route held to that one.
    assert_eq!(store.neighbor_of().as_deref(), Some(repeater.as_str()));
    answer(&mut app, store);
    let named = app.state().node.listed(&repeater, 0).unwrap();
    assert_eq!(named.name.as_str(), "Bald Knob");
    assert!(named.address.is_some());

    // Bald Knob forwards too, and does not answer.
    run(&mut app, &[Input::Press]);
    assert_eq!(shown_name(app.state()), "Bald Knob");
    turn_to(&mut app, keys::PEER_NEIGHBORS);
    run(&mut app, &[Input::Press, Input::Press]);
    answer(&mut app, store);
    let listing = shown_listing(app.state()).1.unwrap();
    assert!(listing.no_answer && listing.asking.is_none());
    assert_eq!(listing.count, 0);
    assert_eq!(focus(app.state()), Some(keys::NEIGHBORS_REFRESH));
}

#[test]
fn a_walk_through_neighbors_past_the_stack_replaces_the_page_shown() {
    let store = store();
    let mut app = app!(store);
    open_riverbend(&mut app);
    turn_to(&mut app, keys::PEER_NEIGHBORS);
    run(&mut app, &[Input::Press, Input::Press]);
    answer(&mut app, store);
    let (riverbend, _) = shown_listing(app.state());
    // Bald Knob, once it is known, forwards too.
    turn_to(&mut app, keys::neighbor(0));
    run(&mut app, &[Input::Press]);
    answer(&mut app, store);
    run(&mut app, &[Input::Press]);
    assert_eq!(shown_name(app.state()), "Bald Knob");
    let full = app.state().screens.len();
    assert_eq!(full, app.state().screens.capacity());

    // Its Neighbors takes the place of its page.
    turn_to(&mut app, keys::PEER_NEIGHBORS);
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().screens.len(), full);
    let (bald_knob, _) = shown_listing(app.state());
    assert_ne!(bald_knob, riverbend);
    assert!(matches!(
        &app.state().screens[full - 2],
        Screen::Neighbors { repeater, .. } if repeater.as_str() == riverbend
    ));
    // The listing of the screen beneath is kept while others are asked.
    run(&mut app, &[Input::Press]);
    assert!(app.state().node.listing(&riverbend).is_some());
}

/// Add hop's repeater, what it finds by what is typed, and its rows.
fn shown_pick(state: &State) -> (String, String, umsh_ux_communicator::nav::PickRows) {
    let Screen::Neighbors {
        repeater,
        pick: Some(pick),
        ..
    } = state.screen()
    else {
        panic!("expected Add hop, got {:?}", state.screen());
    };
    (
        repeater.to_string(),
        pick.find.to_string(),
        state.pick_rows().expect("Add hop's rows"),
    )
}

/// The known repeaters Add hop's rows offer, in order.
fn known_rows(
    state: &State,
    rows: &umsh_ux_communicator::nav::PickRows,
) -> Vec<umsh_ux_communicator::model::KnownRepeater> {
    (0..rows.len())
        .filter_map(|index| match rows.row(index) {
            Some(PickRow::KnownAt(at, _)) => state.node.known_repeater(usize::from(at)),
            _ => None,
        })
        .collect()
}

/// Opens Add hop in the editor of the route to `name`.
fn add_hop_to(app: &mut impl Interface, name: &str) {
    edit_route_to(app, name);
    turn_to(app, keys::ROUTE_ADD);
    run(app, &[Input::Press]);
    shown_pick(app.state());
}

#[test]
fn add_hop_after_a_bare_hint_offers_known_repeaters_and_asks_along_the_route() {
    let store = store();
    let mut app = app!(store);
    let learned = {
        edit_route_to(&mut app, "Jo Reyes");
        route_draft(app.state()).hints().to_vec()
    };
    turn_to(&mut app, keys::ROUTE_ADD);
    run(&mut app, &[Input::Press]);
    // The last hop is known by its hint alone: nobody to ask.
    let (repeater, _, rows) = shown_pick(app.state());
    assert_eq!(repeater, "");
    assert_eq!(rows.row(0), Some(PickRow::Known));
    let names: Vec<_> = known_rows(app.state(), &rows)
        .iter()
        .map(|k| k.name.to_string())
        .collect();
    assert_eq!(names, ["Riverbend Camp", "Bald Knob", "Ridge Runner"]);
    // Hops already on the route are marked, and focus passes them by.
    assert!(rows.in_path(1) && rows.in_path(2) && !rows.in_path(3));
    let ridge = known_rows(app.state(), &rows)[2].hint;
    assert_eq!(focus(app.state()), Some(keys::known(ridge)));
    run(&mut app, &[Input::Turn(-1)]);
    assert_eq!(focus(app.state()), Some(keys::known(ridge)));

    // A press goes to the row with the key it was drawn with, wherever
    // the rows have since moved it.
    app.state_mut().press_sheet(1, keys::known(ridge));
    app.finalize_view();
    let (repeater, _, rows) = shown_pick(app.state());
    assert!(!repeater.is_empty());
    let draft = *app.state().pick_draft().unwrap();
    assert_eq!(draft.hints().len(), 3);
    assert!(draft.dirty);
    // Now on the route, Ridge Runner is in its path.
    let known = known_rows(app.state(), &rows);
    let ridge = known.iter().find(|k| k.name.as_str() == "Ridge Runner");
    assert!(draft.hints().contains(&ridge.unwrap().hint));
    // Opening asks nothing; Refresh asks along the route up to it.
    assert_eq!(app.state().node.listing(&repeater), None);
    assert_eq!(focus(app.state()), Some(keys::NEIGHBORS_REFRESH));
    run(&mut app, &[Input::Press]);
    assert_eq!(
        store.listing_route().as_deref(),
        Some(&learned[..]),
        "asked by way of the hops before it"
    );

    // Backspace returns to the editor with every hop added.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(route_draft(app.state()).hints().len(), 3);
    assert_eq!(focus(app.state()), Some(keys::ROUTE_ADD));
}

#[test]
fn add_hop_reads_this_devices_own_list_and_finishes_beside_the_peer() {
    let store = store();
    let mut app = app!(store);
    add_hop_to(&mut app, "Pat Okafor");
    let (repeater, _, _) = shown_pick(app.state());
    assert_eq!(repeater, app.state().node.address().as_str());
    answer(&mut app, store);
    // Pat is heard here: pinned to the top, where focus lands.
    let (_, _, rows) = shown_pick(app.state());
    assert_eq!(rows.row(1), Some(PickRow::Neighbor(1)));
    assert_eq!(rows.peer_at, Some(1));
    assert_eq!(focus(app.state()), Some(keys::neighbor(1)));
    // Finish here ends the route where it is, at Save.
    run(&mut app, &[Input::Press]);
    assert!(route_draft(app.state()).hints().is_empty());
    assert_eq!(focus(app.state()), Some(keys::ROUTE_SAVE));

    // Riverbend, then on to what Riverbend hears.
    turn_to(&mut app, keys::ROUTE_ADD);
    run(&mut app, &[Input::Press]);
    answer(&mut app, store);
    turn_to(&mut app, keys::neighbor(0));
    run(&mut app, &[Input::Press]);
    let (repeater, _, _) = shown_pick(app.state());
    let hops = app.state().pick_draft().unwrap().hints().to_vec();
    assert_eq!(hops.len(), 1);
    assert_eq!(
        app.state().node.repeater(hops[0]).unwrap().name.as_str(),
        "Riverbend Camp"
    );
    assert_eq!(
        app.state().node.known_member(&repeater).unwrap().sender.name,
        "Riverbend Camp"
    );
}

/// The hops on the route beneath Add hop, which name its screen instance.
fn hops(state: &State) -> usize {
    state.pick_draft().expect("Add hop is shown").hints().len()
}

/// Add hop is a new screen only when a hop is chosen: narrowing it,
/// refreshing it and its listing landing keep its instance, and with it
/// its scroll; a hop chosen replaces it with the next hop's.
#[test]
fn add_hop_is_a_new_screen_only_when_a_hop_is_chosen() {
    let store = store();
    let mut app = app!(store);
    add_hop_to(&mut app, "Pat Okafor");
    assert_eq!(hops(app.state()), 0);
    answer(&mut app, store);
    assert_eq!(hops(app.state()), 0);
    run(&mut app, &typed("riv"));
    assert_eq!(hops(app.state()), 0);
    run(&mut app, &[Input::Backspace; 3]);
    app.state_mut().refresh_neighbors();
    answer(&mut app, store);
    assert_eq!(hops(app.state()), 0);

    // Riverbend: the next hop's Add hop, in place of this one.
    turn_to(&mut app, keys::neighbor(0));
    run(&mut app, &[Input::Press]);
    assert_eq!(hops(app.state()), 1);
    let (repeater, find, rows) = shown_pick(app.state());
    assert!(!repeater.is_empty());
    assert_eq!(find, "");
    assert_eq!(focus(app.state()), rows.first_key());
    // It replaced the first: one Backspace is the editor.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(route_draft(app.state()).hints().len(), 1);
    assert_eq!(focus(app.state()), Some(keys::ROUTE_ADD));
}

#[test]
fn a_turn_in_add_hop_passes_a_listed_repeater_already_in_path() {
    let store = store();
    let mut app = app!(store);
    add_hop_to(&mut app, "Pat Okafor");
    answer(&mut app, store);
    // Gateway North, from this device's list, then Riverbend, known.
    turn_to(&mut app, keys::neighbor(2));
    run(&mut app, &[Input::Press]);
    let (_, _, rows) = shown_pick(app.state());
    let riverbend = known_rows(app.state(), &rows)
        .into_iter()
        .find(|k| k.name.as_str() == "Riverbend Camp")
        .expect("Riverbend is known");
    turn_to(&mut app, keys::known(riverbend.hint));
    run(&mut app, &[Input::Press]);
    let gateway = [0x4b, 0x21];
    assert_eq!(
        app.state().pick_draft().unwrap().hints(),
        &[gateway, riverbend.hint]
    );
    // Riverbend hears Gateway North, already the hop before it.
    turn_to(&mut app, keys::NEIGHBORS_REFRESH);
    run(&mut app, &[Input::Press]);
    answer(&mut app, store);
    let (_, _, rows) = shown_pick(app.state());
    let at = (0..rows.len())
        .find(|&index| rows.row(index) == Some(PickRow::Neighbor(2)))
        .expect("Gateway North is listed");
    assert!(rows.in_path(at));
    assert_eq!(rows.row(at - 1), Some(PickRow::Neighbor(1)));
    assert_eq!(rows.row(at + 1), Some(PickRow::More));
    // The wheel passes it over, either way.
    turn_to(&mut app, keys::neighbor(1));
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::NEIGHBORS_MORE));
    run(&mut app, &[Input::Turn(-1)]);
    assert_eq!(focus(app.state()), Some(keys::neighbor(1)));
}

#[test]
fn typing_in_add_hop_narrows_it_and_offers_the_hints_it_fixes() {
    let store = store();
    let mut app = app!(store);
    add_hop_to(&mut app, "Pat Okafor");
    answer(&mut app, store);

    // A word of a name narrows to it.
    run(&mut app, &typed("riv"));
    let (_, find, rows) = shown_pick(app.state());
    assert_eq!(find, "riv");
    assert_eq!(rows.found, Some(1));
    // The field heads the rows, then what matches.
    assert_eq!(rows.row(0), Some(PickRow::Field));
    assert_eq!(rows.row(2), Some(PickRow::Neighbor(0)));
    assert_eq!(rows.top(), Some(2));
    assert_eq!(focus(app.state()), Some(keys::PICK_FIELD));
    // Backspace takes back what was typed before it leaves.
    run(&mut app, &[Input::Backspace; 3]);
    let (_, find, rows) = shown_pick(app.state());
    assert_eq!((find.as_str(), rows.found), ("", None));

    // Four hex digits, which are Base58 too: read both ways, labeled.
    run(&mut app, &typed("4b21"));
    let (_, _, rows) = shown_pick(app.state());
    assert!(rows.hints.len() >= 2, "{:?}", rows.hints);
    let hex = rows.hints.len() - 1;
    assert!(rows.hints[hex].hex);
    assert_eq!(rows.hints[hex].hint, [0x4b, 0x21]);
    assert_eq!(focus(app.state()), Some(keys::PICK_FIELD));
    turn_to(&mut app, keys::hint_read(hex));
    run(&mut app, &[Input::Press]);
    let (repeater, find, _) = shown_pick(app.state());
    assert_eq!(app.state().pick_draft().unwrap().hints(), &[[0x4b, 0x21]]);
    // Known by its hint alone, the next hop has nobody to ask.
    assert_eq!((repeater.as_str(), find.as_str()), ("", ""));
}

#[test]
fn add_hop_puts_down_a_lifted_hop_first() {
    let mut app = app!();
    let learned = edit_route_to(&mut app, "Jo Reyes");
    run(&mut app, &[Input::Press, Input::Press, Input::Turn(1)]);
    assert_eq!(route_draft(app.state()).lifted, Some((1, 0)));
    // As a touch on the Add hop row would.
    app.state_mut().add_hop();
    let draft = *app.state().pick_draft().unwrap();
    assert_eq!(draft.lifted, None);
    assert_eq!(draft.hints(), &[learned[1], learned[0]]);
}

#[test]
fn add_hop_never_offers_the_peer_as_a_known_repeater() {
    let store = store();
    // Riverbend, saved as a peer, has a route of its own to edit.
    store.gather_known("", "", "");
    let riverbend = store.known_repeater(0).unwrap().address;
    let member = store.known_member(&riverbend).expect("Riverbend is known");
    store.save_peer(&member).expect("saved");
    let mut app = app!(store);
    add_hop_to(&mut app, "Riverbend Camp");
    let (_, _, rows) = shown_pick(app.state());
    let known = known_rows(app.state(), &rows);
    assert!(
        known.iter().all(|k| k.address != riverbend),
        "{:?}",
        known.iter().map(|k| k.name.as_str()).collect::<Vec<_>>()
    );
}

#[test]
fn a_peer_forgotten_while_add_hop_is_open_closes_it() {
    let mut app = app!();
    add_hop_to(&mut app, "Jo Reyes");
    let peer = app.state().screen().peer().expect("Add hop's peer");
    app.state().node.forget_peer(peer);
    input::events(&mut app, tick(0));
    assert!(app.state().pick_rows().is_none());
    assert!(app.state().route_draft().is_none());
    assert_eq!(app.state().screen().peer(), None);
}

#[test]
fn add_hop_goes_away_once_the_route_is_full() {
    let mut app = app!();
    add_hop_to(&mut app, "Pat Okafor");
    for hop in 0..15u8 {
        // Hex alone: a zero is no Base58 digit.
        run(&mut app, &typed(&format!("01{hop:02X}")));
        assert_eq!(shown_pick(app.state()).2.hints.len(), 1);
        // Enter in the field adds the top row.
        run(&mut app, &[Input::Enter]);
    }
    let draft = route_draft(app.state());
    assert_eq!(draft.hints().len(), 15);
    assert!(!draft.has_room());
    assert_eq!(focus(app.state()), Some(keys::path(14)));
    assert!((0..draft.rows()).all(|row| draft.row(row) != Some(EditRow::Add)));
}

/// Jo Reyes, as a saved peer of the fixture's.
const JO_PEER: u32 = 2;

/// Sends `text` to Jo and lets the fixture carry it to its end. Returns
/// the message.
fn sent_to_jo(app: &mut impl Interface, store: &fixture::Store, text: &str) -> u32 {
    let sent = app.state().node.send(JO, text, None, false).expect("sent");
    input::events(app, tick(0));
    while let Some(at) = store.next_deadline() {
        store.advance(at);
        input::events(app, at);
    }
    sent.id
}

/// What is open over the conversation shown.
fn over_chat(state: &State) -> Option<Unsent> {
    match state.screen() {
        Screen::Conversation { unsent, .. } => *unsent,
        screen => panic!("expected a conversation, got {screen:?}"),
    }
}

#[test]
fn a_held_route_the_flood_carries_twice_offers_the_learned_one() {
    let store = store();
    let mut app = app!(store);
    app.state()
        .node
        .hold_route(JO_PEER, &[[0x4b, 0x21]], 0, 3_600_000);
    input::events(&mut app, tick(0));
    open_chat(&mut app, JO);
    // The header says how far the route held by hand goes.
    assert_eq!(
        app.state().chat(JO).unwrap().kind,
        ChatKind::Peer {
            hops: Some(2),
            manual: true
        }
    );

    // The route misses, and the flood after carries it.
    let first = sent_to_jo(&mut app, store, "Leaving the trailhead now");
    assert_eq!(delivery(app.state(), first), Delivery::Flooded);
    assert_eq!(over_chat(app.state()), None, "once is not enough");
    sent_to_jo(&mut app, store, "Pass is clear");
    assert_eq!(over_chat(app.state()), Some(Unsent::Learned));
    assert_eq!(focus(app.state()), Some(keys::LEARNED_USE));

    // Backspace keeps the manual route, and it is not offered again.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(over_chat(app.state()), None);
    assert_eq!(focus(app.state()), Some(keys::COMPOSER));
    sent_to_jo(&mut app, store, "Still flooding");
    assert_eq!(over_chat(app.state()), None);

    // Held anew, it is offered again; Use takes the learned route.
    app.state()
        .node
        .hold_route(JO_PEER, &[[0x4b, 0x21]], 0, 3_600_000);
    input::events(&mut app, tick(0));
    sent_to_jo(&mut app, store, "Over the saddle");
    sent_to_jo(&mut app, store, "At the lake");
    assert_eq!(over_chat(app.state()), Some(Unsent::Learned));
    // What is offered is the route the floods taught.
    let learned = app.state().node.learned_route(JO_PEER).expect("offered");
    assert_eq!(learned.hops, 3);
    run(&mut app, &[Input::Press]);
    assert_eq!(over_chat(app.state()), None);
    let route = app.state().node.peer_route(JO_PEER).unwrap();
    assert_eq!((route.manual, route.hops), (None, Some(learned.hops)));
    assert!(matches!(
        app.state().chat(JO).unwrap().kind,
        ChatKind::Peer { manual: false, .. }
    ));
    // What the flood carried still says so.
    assert_eq!(delivery(app.state(), first), Delivery::Flooded);
}

/// A learned route that comes due while a message's actions are open is
/// offered once they close, from the keyboard too.
#[test]
fn the_learned_route_is_offered_once_the_actions_over_it_close() {
    let store = store();
    let mut app = app!(store);
    app.state()
        .node
        .hold_route(JO_PEER, &[[0x4b, 0x21]], 0, 3_600_000);
    input::events(&mut app, tick(0));
    open_chat(&mut app, JO);
    let first = sent_to_jo(&mut app, store, "One");
    run(&mut app, &[Input::Turn(-1), Input::Press]);
    assert_eq!(actions(app.state()), Some(first));
    sent_to_jo(&mut app, store, "Two");
    assert_eq!(over_chat(app.state()), None, "not over the actions");
    run(&mut app, &[Input::Backspace]);
    assert_eq!(actions(app.state()), None);
    assert_eq!(over_chat(app.state()), Some(Unsent::Learned));
    assert_eq!(focus(app.state()), Some(keys::LEARNED_USE));
}

/// Holds Jo's route, opens the conversation, sends a first message the
/// flood carries, and opens its actions. Returns the message.
fn actions_on_a_flood(app: &mut impl Interface, store: &fixture::Store) -> u32 {
    app.state()
        .node
        .hold_route(JO_PEER, &[[0x4b, 0x21]], 0, 3_600_000);
    input::events(app, tick(0));
    open_chat(app, JO);
    let first = sent_to_jo(app, store, "One");
    run(app, &[Input::Turn(-1), Input::Press]);
    assert_eq!(actions(app.state()), Some(first));
    sent_to_jo(app, store, "Two");
    assert_eq!(over_chat(app.state()), None, "not over the actions");
    first
}

/// Closing the actions to write, by typing or by Reply, leaves the learned
/// route waiting: the keys that follow are for the draft.
#[test]
fn the_learned_route_waits_when_the_actions_close_to_write() {
    let store = store();
    let mut app = app!(store);
    actions_on_a_flood(&mut app, store);
    run(&mut app, &typed("ok"));
    assert_eq!(over_chat(app.state()), None);
    assert_eq!(app.state().chat(JO).unwrap().draft.text(), "ok");

    let store = self::store();
    let mut app = app!(store);
    actions_on_a_flood(&mut app, store);
    run(&mut app, &[Input::Press]);
    assert_eq!(over_chat(app.state()), None, "Reply writes");
    assert_eq!(focus(app.state()), Some(keys::COMPOSER));
    run(&mut app, &typed("Sure"));
    assert_eq!(app.state().chat(JO).unwrap().draft.text(), "Sure");
    // Enter goes to the composer too.
    let store = self::store();
    let mut app = app!(store);
    actions_on_a_flood(&mut app, store);
    run(&mut app, &[Input::Enter]);
    assert_eq!(over_chat(app.state()), None, "Enter writes");
    assert_eq!(focus(app.state()), Some(keys::COMPOSER));
}

/// A learned route that comes due while the picker is open waits for it.
#[test]
fn the_learned_route_waits_for_the_picker() {
    let store = store();
    let mut app = app!(store);
    app.state()
        .node
        .hold_route(JO_PEER, &[[0x4b, 0x21]], 0, 3_600_000);
    input::events(&mut app, tick(0));
    open_chat(&mut app, JO);
    for text in ["One", "Two"] {
        app.state().node.send(JO, text, None, false).expect("sent");
    }
    // The picker opens while typing.
    run(&mut app, &typed("a"));
    run(&mut app, &[Input::Backspace, Input::Picker]);
    assert!(app.state().picker.is_some());
    while let Some(at) = store.next_deadline() {
        store.advance(at);
        input::events(&mut app, at);
    }
    assert_eq!(over_chat(app.state()), None, "not under the picker");
    // Closed, it leaves the composer being written in.
    run(&mut app, &[Input::Picker]);
    assert!(app.state().picker.is_none());
    assert_eq!(over_chat(app.state()), None);
    // Sent, the next flood the message takes offers it.
    run(&mut app, &typed("Hi"));
    run(&mut app, &[Input::Enter]);
    while let Some(at) = store.next_deadline() {
        store.advance(at);
        input::events(&mut app, at);
    }
    assert_eq!(over_chat(app.state()), Some(Unsent::Learned));
}

/// A click that takes up the composer to write in it leaves the offer
/// waiting: the keys after it are for the message.
#[test]
fn the_learned_route_waits_for_a_click_into_the_composer() {
    let store = store();
    let mut app = app!(store);
    app.state()
        .node
        .hold_route(JO_PEER, &[[0x4b, 0x21]], 0, 3_600_000);
    input::events(&mut app, tick(0));
    open_chat(&mut app, JO);
    for text in ["One", "Two"] {
        app.state().node.send(JO, text, None, false).expect("sent");
    }
    run(&mut app, &typed("On my way"));
    while let Some(at) = store.next_deadline() {
        store.advance(at);
        input::events(&mut app, at);
    }
    run(&mut app, &[Input::Enter]);
    assert_eq!(focus(app.state()), Some(keys::COMPOSER));
    run(&mut app, &[Input::Press]);
    assert_eq!(over_chat(app.state()), None);
    run(&mut app, &typed("ok"));
    assert_eq!(app.state().chat(JO).unwrap().draft.text(), "Ok");
    assert!(app.state().node.peer_route(JO_PEER).unwrap().manual.is_some());
}

/// Taken up from a message, by a letter typed there, the composer is being
/// written in even once its draft is erased: the offer waits.
#[test]
fn the_learned_route_waits_for_a_composer_taken_up_from_a_message() {
    let store = store();
    let mut app = app!(store);
    app.state()
        .node
        .hold_route(JO_PEER, &[[0x4b, 0x21]], 0, 3_600_000);
    input::events(&mut app, tick(0));
    open_chat(&mut app, JO);
    sent_to_jo(&mut app, store, "One");
    run(&mut app, &[Input::Turn(-1)]);
    assert_ne!(focus(app.state()), Some(keys::COMPOSER));
    run(&mut app, &typed("a"));
    assert!(app.state().keyboard.active(), "the letter takes it up");
    run(&mut app, &[Input::Backspace]);
    assert!(app.state().keyboard.active());
    sent_to_jo(&mut app, store, "Two");
    assert_eq!(over_chat(app.state()), None);
}

/// Locked while the composer was taken up, it comes back not being
/// written in, and what came due meanwhile is offered.
#[test]
fn the_learned_route_after_a_lock_over_the_composer() {
    let store = store();
    let mut app = app!(store);
    app.state()
        .node
        .hold_route(JO_PEER, &[[0x4b, 0x21]], 0, 3_600_000);
    input::events(&mut app, tick(0));
    open_chat(&mut app, JO);
    for text in ["One", "Two"] {
        app.state().node.send(JO, text, None, false).expect("sent");
    }
    run(&mut app, &[Input::Press]);
    assert!(app.state().keyboard.active());
    app.state_mut().lock();
    app.finalize_view();
    while let Some(at) = store.next_deadline() {
        store.advance(at);
        input::events(&mut app, at);
    }
    unlock(&mut app);
    assert!(!app.state().keyboard.active());
    assert_eq!(over_chat(app.state()), Some(Unsent::Learned));
}

/// A learned route that comes due while the wheel is down waits for it to
/// come up: the press goes where it was meant to.
#[test]
fn the_learned_route_waits_for_a_press() {
    let store = store();
    let mut app = app!(store);
    app.state()
        .node
        .hold_route(JO_PEER, &[[0x4b, 0x21]], 0, 3_600_000);
    input::events(&mut app, tick(0));
    open_chat(&mut app, JO);
    let first = sent_to_jo(&mut app, store, "One");
    run(&mut app, &[Input::Turn(-1)]);
    app.state().node.send(JO, "Two", None, false).expect("sent");
    input::apply(&mut app, Input::Press, tick(0));
    let mut now = tick(0);
    while let Some(at) = store.next_deadline() {
        store.advance(at);
        input::events(&mut app, at);
        now = at;
    }
    assert_eq!(over_chat(app.state()), None, "not under the press");
    input::apply(&mut app, Input::Release, now);
    assert_eq!(actions(app.state()), Some(first), "the press opened them");
    run(&mut app, &[Input::Backspace]);
    assert_eq!(over_chat(app.state()), Some(Unsent::Learned));
    assert!(app.state().node.peer_route(JO_PEER).unwrap().manual.is_some());
}

/// What comes due while locked is offered on unlocking; an offer taken
/// back while locked, or just before, leaves the composer focused.
#[test]
fn the_learned_route_across_the_lock() {
    let store = store();
    let mut app = app!(store);
    app.state()
        .node
        .hold_route(JO_PEER, &[[0x4b, 0x21]], 0, 3_600_000);
    input::events(&mut app, tick(0));
    open_chat(&mut app, JO);
    for text in ["One", "Two"] {
        app.state().node.send(JO, text, None, false).expect("sent");
    }
    app.state_mut().lock();
    app.finalize_view();
    while let Some(at) = store.next_deadline() {
        store.advance(at);
        input::events(&mut app, at);
    }
    assert_eq!(over_chat(app.state()), None, "not while locked");
    unlock(&mut app);
    assert!(!app.state().lock.locked);
    assert_eq!(over_chat(app.state()), Some(Unsent::Learned));
    assert_eq!(focus(app.state()), Some(keys::LEARNED_USE));

    // Locked over the offer, which the hold, let go, takes with it.
    app.state_mut().lock();
    app.finalize_view();
    app.state().node.reset_route(JO_PEER);
    input::events(&mut app, tick(0));
    unlock(&mut app);
    assert_eq!(over_chat(app.state()), None);
    assert_eq!(focus(app.state()), Some(keys::COMPOSER));

    // Taken back in the same pass of events that locks.
    app.state()
        .node
        .hold_route(JO_PEER, &[[0x4b, 0x21]], 0, 3_600_000);
    input::events(&mut app, tick(0));
    sent_to_jo(&mut app, store, "Three");
    sent_to_jo(&mut app, store, "Four");
    assert_eq!(focus(app.state()), Some(keys::LEARNED_USE));
    app.state().node.reset_route(JO_PEER);
    {
        let mut state = app.state_mut();
        while let Some(event) = state.node.next_event() {
            state.apply(event, tick(0));
        }
        state.lock();
    }
    app.finalize_view();
    unlock(&mut app);
    assert_eq!(over_chat(app.state()), None);
    assert_eq!(focus(app.state()), Some(keys::COMPOSER));
}

/// Held anew after more messages than the fixture keeps, the route is
/// offered again once the floods carry two more.
#[test]
fn the_learned_route_is_offered_again_after_many_messages() {
    let store = store();
    let mut app = app!(store);
    let hold = |app: &mut App| {
        app.state()
            .node
            .hold_route(JO_PEER, &[[0x4b, 0x21]], 0, 3_600_000);
        input::events(app, tick(0));
    };
    hold(&mut app);
    open_chat(&mut app, JO);
    for text in ["1", "2"] {
        sent_to_jo(&mut app, store, text);
    }
    run(&mut app, &[Input::Backspace]);
    for text in ["3", "4", "5", "6", "7", "8", "9", "10", "11"] {
        sent_to_jo(&mut app, store, text);
    }
    assert_eq!(over_chat(app.state()), None);
    hold(&mut app);
    sent_to_jo(&mut app, store, "12");
    assert_eq!(over_chat(app.state()), None, "once is not enough");
    sent_to_jo(&mut app, store, "13");
    assert_eq!(over_chat(app.state()), Some(Unsent::Learned));
}

/// A learned route that comes due while a draft is being written waits, so
/// no key meant for the draft answers it; it is offered once the
/// conversation is opened again, and goes with the peer.
#[test]
fn the_learned_route_waits_for_a_draft_and_goes_with_the_peer() {
    let store = store();
    let mut app = app!(store);
    app.state()
        .node
        .hold_route(JO_PEER, &[[0x4b, 0x21]], 0, 3_600_000);
    input::events(&mut app, tick(0));
    open_chat(&mut app, JO);
    for text in ["One", "Two"] {
        app.state().node.send(JO, text, None, false).expect("sent");
    }
    run(&mut app, &typed("On my wa"));
    while let Some(at) = store.next_deadline() {
        store.advance(at);
        input::events(&mut app, at);
    }
    assert_eq!(over_chat(app.state()), None, "it waits for the draft");
    run(&mut app, &typed("y"));
    assert_eq!(focus(app.state()), Some(keys::COMPOSER));

    // Opened again, the conversation offers it.
    assert!(app.state_mut().back());
    app.finalize_view();
    turn_to(&mut app, keys::chat(JO));
    run(&mut app, &[Input::Press]);
    assert_eq!(over_chat(app.state()), Some(Unsent::Learned));

    // Jo forgotten elsewhere, the offer goes with them.
    app.state().node.forget_peer(JO_PEER);
    input::events(&mut app, tick(0));
    assert_eq!(over_chat(app.state()), None);
    assert_eq!(focus(app.state()), Some(keys::COMPOSER));
}

/// Opened while the learned route is due, the conversation offers it at
/// once; the offer goes once the hold that made it is let go.
#[test]
fn the_learned_route_is_offered_on_opening_and_goes_with_its_hold() {
    let store = store();
    let mut app = app!(store);
    app.state()
        .node
        .hold_route(JO_PEER, &[[0x4b, 0x21]], 0, 3_600_000);
    input::events(&mut app, tick(0));
    open_chat(&mut app, JO);
    sent_to_jo(&mut app, store, "One");
    sent_to_jo(&mut app, store, "Two");
    run(&mut app, &[Input::Backspace]);
    // Turned down; held anew elsewhere and flooded twice more, then opened.
    run(&mut app, &[Input::Backspace]);
    app.state()
        .node
        .hold_route(JO_PEER, &[[0x4b, 0x21]], 0, 3_600_000);
    for text in ["Three", "Four"] {
        app.state().node.send(JO, text, None, false).expect("sent");
    }
    while let Some(at) = store.next_deadline() {
        store.advance(at);
        input::events(&mut app, at);
    }
    turn_to(&mut app, keys::chat(JO));
    run(&mut app, &[Input::Press]);
    assert_eq!(over_chat(app.state()), Some(Unsent::Learned));
    assert_eq!(focus(app.state()), Some(keys::LEARNED_USE));

    // Let go of elsewhere, the hold takes the offer with it.
    app.state().node.reset_route(JO_PEER);
    input::events(&mut app, tick(0));
    assert_eq!(over_chat(app.state()), None);
    assert_eq!(focus(app.state()), Some(keys::COMPOSER));
}

/// The map, opened from the rail, on its overview.
fn open_map(app: &mut impl Interface) {
    run(app, &[Input::Backspace]);
    turn_to(app, keys::rail(Section::Map));
    run(app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Map { .. }));
    assert_eq!(focus(app.state()), Some(keys::MAP));
}

fn map(state: &State) -> &umsh_ux_communicator::nav::MapView {
    state.map_view().expect("the map is shown")
}

/// The name of the node the map is on, if it is on one.
fn map_on(state: &State) -> Option<String> {
    state.map_focused().map(|placed| placed.name.as_str().to_owned())
}

#[test]
fn the_map_opens_from_the_rail_and_back_returns_to_it() {
    let mut app = app!();
    open_map(&mut app);
    let shown = map(app.state());
    assert!(shown.place.is_none() && !shown.on_move && !shown.moving);
    assert_eq!(app.state().screens.len(), 2);
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(focus(app.state()), Some(keys::rail(Section::Map)));
    assert_eq!(app.state().section, Section::Map);
}

#[test]
fn turning_steps_through_the_map_nearest_first_and_back() {
    let mut app = app!();
    open_map(&mut app);
    run(&mut app, &[Input::Turn(1)]);
    assert!(map(app.state()).on_move);
    assert_eq!(map_on(app.state()), None);
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(map_on(app.state()).as_deref(), Some("Pat Okafor"));
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(map_on(app.state()).as_deref(), Some("Jo Reyes"));
    // Either axis of a trackball steps as well.
    run(&mut app, &[Input::Move(Arrow::Right)]);
    assert_eq!(map_on(app.state()).as_deref(), Some("Riverbend Camp"));
    run(&mut app, &[Input::Move(Arrow::Up), Input::Move(Arrow::Left)]);
    assert_eq!(map_on(app.state()).as_deref(), Some("Pat Okafor"));
    run(&mut app, &[Input::Move(Arrow::Down)]);
    assert_eq!(map_on(app.state()).as_deref(), Some("Jo Reyes"));
    run(&mut app, &[Input::Turn(-1), Input::Turn(-1)]);
    assert!(map(app.state()).on_move);
    run(&mut app, &[Input::Turn(-1), Input::Turn(-1)]);
    let shown = map(app.state());
    assert!(shown.place.is_none() && !shown.on_move);
    assert_eq!(focus(app.state()), Some(keys::MAP));
    // Each node is framed with the device: closer than the overview.
    let overview = shown.frame;
    run(&mut app, &[Input::Turn(2)]);
    assert!(map(app.state()).frame.z > overview.z);
}

#[test]
fn without_a_fix_the_map_steps_by_name() {
    let mut app = app!();
    app.state_mut().links.gnss.fix = umsh_ux_communicator::model::Fix::None;
    open_map(&mut app);
    run(&mut app, &[Input::Turn(2)]);
    assert_eq!(map_on(app.state()).as_deref(), Some("Bald Knob"));
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(map_on(app.state()).as_deref(), Some("Cedar Lookout"));
}

#[test]
fn a_fix_coming_puts_the_map_nearest_first_without_reframing_it() {
    let mut app = app!();
    let links = app.state().links;
    app.state_mut().links.gnss.fix = umsh_ux_communicator::model::Fix::None;
    open_map(&mut app);
    run(&mut app, &[Input::Turn(2)]);
    assert_eq!(map_on(app.state()).as_deref(), Some("Bald Knob"));
    let frame = map(app.state()).frame;
    app.state_mut().set_links(links);
    assert_eq!(map(app.state()).frame, frame);
    assert_eq!(map_on(app.state()).as_deref(), Some("Bald Knob"));
    run(&mut app, &[Input::Turn(-9), Input::Turn(2)]);
    assert_eq!(map_on(app.state()).as_deref(), Some("Pat Okafor"));
    // Moved some way, it is put nearest first from there.
    let mut far = links;
    let pat = app.state().map_focused().unwrap().position;
    far.gnss.position = Some(((pat.0 * 1e6) as i32, (pat.1 * 1e6) as i32 + 400_000));
    app.state_mut().set_links(far);
    run(&mut app, &[Input::Turn(-9), Input::Turn(2)]);
    assert_ne!(map_on(app.state()).as_deref(), Some("Pat Okafor"));
}

#[test]
fn move_pans_with_wasd_in_either_case_zooms_with_the_wheel_and_backspace_leaves_it() {
    let mut app = app!();
    open_map(&mut app);
    let overview = map(app.state()).frame;
    run(&mut app, &[Input::Turn(1), Input::Press]);
    assert!(map(app.state()).moving);
    run(&mut app, &[Input::Character('W')]);
    let north = map(app.state()).frame;
    assert!(north.center.y < overview.center.y);
    assert_eq!(north.center.x, overview.center.x);
    run(&mut app, &[Input::Character('d'), Input::Character('S')]);
    let east = map(app.state()).frame;
    assert!(east.center.x > overview.center.x);
    assert_eq!(east.center.y, overview.center.y);
    run(&mut app, &[Input::Character('a')]);
    assert_eq!(map(app.state()).frame, overview);
    // Nothing else is typed while moving.
    run(&mut app, &[Input::Character('q')]);
    assert!(map(app.state()).filter.is_none());
    // The wheel zooms a level a step.
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(map(app.state()).frame.z, overview.z + 1);
    run(&mut app, &[Input::Turn(-2)]);
    assert_eq!(map(app.state()).frame.z, overview.z - 1);
    // Backspace leaves movement mode, framed as before, on Move.
    run(&mut app, &[Input::Character('w'), Input::Backspace]);
    let shown = map(app.state());
    assert!(!shown.moving && shown.on_move);
    assert_eq!(shown.frame, overview);
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
}

#[test]
fn a_press_in_movement_mode_focuses_the_node_under_the_crosshair() {
    let mut app = app!();
    open_map(&mut app);
    run(&mut app, &[Input::Turn(3)]);
    assert_eq!(map_on(app.state()).as_deref(), Some("Jo Reyes"));
    // Moving, the crosshair a little way from Jo.
    let jo = app.state().map_focused().unwrap().world;
    app.state_mut().zoom_map(0);
    assert!(map(app.state()).moving);
    if let Some(Screen::Map { map, .. }) = app.state_mut().screens.last_mut() {
        map.frame.center = jo;
        map.frame = map.frame.panned(6, -4);
    }
    run(&mut app, &[Input::Press]);
    let shown = map(app.state());
    assert!(!shown.moving);
    assert_eq!(map_on(app.state()).as_deref(), Some("Jo Reyes"));
}

#[test]
fn a_filter_on_a_rough_area_alone_frames_no_closer_than_its_cell() {
    let mut app = app!();
    app.state_mut().links.gnss.fix = umsh_ux_communicator::model::Fix::None;
    open_map(&mut app);
    run(&mut app, &typed("ridge"));
    let ridge = app.state().map_focused().expect("Ridge Runner is focused");
    assert_eq!(ridge.name.as_str(), "Ridge Runner");
    let width = app.state().metrics().width;
    let cap = umsh_ux_communicator::map::cell_cap(ridge.cell_m, width, ridge.position.0);
    assert!(map(app.state()).frame.z <= cap);
}

#[test]
fn a_space_typed_on_the_map_opens_no_filter() {
    let mut app = app!();
    open_map(&mut app);
    run(&mut app, &[Input::Space]);
    assert!(map(app.state()).filter.is_none());
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
}

#[test]
fn typing_filters_the_map_and_backspace_erases_before_going_back() {
    let mut app = app!();
    open_map(&mut app);
    run(&mut app, &typed("ri"));
    assert_eq!(map(app.state()).query(), "ri");
    assert_eq!(map_on(app.state()).as_deref(), Some("Riverbend Camp"));
    assert_eq!(focus(app.state()), Some(keys::MAP));
    // Turning steps through the matches alone.
    let riverbend = map(app.state()).frame;
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(map_on(app.state()).as_deref(), Some("Ridge Runner"));
    // A rough area stays out of the matches' framing until it is focused,
    // when the frame widens to take it in.
    let ridge = app.state().map_focused().unwrap().world;
    assert!(map(app.state()).frame.z < riverbend.z);
    let (x, y) = map(app.state()).frame.offset(ridge);
    assert!(x.abs() < 160 - 17 && y.abs() < 73 - 17, "({x}, {y})");
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(map_on(app.state()).as_deref(), Some("Rick Alvarez"));
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(map_on(app.state()).as_deref(), Some("Rick Alvarez"));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(map(app.state()).query(), "r");
    run(&mut app, &[Input::Backspace]);
    assert!(map(app.state()).filter.is_none());
    assert!(matches!(app.state().screen(), Screen::Map { .. }));
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
}

#[test]
fn a_peers_location_opens_the_map_on_them_and_the_stack_never_grows() {
    let mut app = app!();
    open_pat(&mut app);
    turn_to(&mut app, keys::PEER_LOCATION);
    run(&mut app, &[Input::Press]);
    assert_eq!(map_on(app.state()).as_deref(), Some("Pat Okafor"));
    assert_eq!(app.state().screens.len(), 3);
    // Their page is beneath: pressing them goes back to it.
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Peer { .. }));
    assert_eq!(app.state().screens.len(), 2);

    // From the map, their page and back by Location, to the same map.
    let mut app = app!();
    open_map(&mut app);
    run(&mut app, &[Input::Turn(2)]);
    assert_eq!(map_on(app.state()).as_deref(), Some("Pat Okafor"));
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Peer { .. }));
    assert_eq!(app.state().screens.len(), 3);
    turn_to(&mut app, keys::PEER_LOCATION);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Map { .. }));
    assert_eq!(app.state().screens.len(), 2);
    assert_eq!(map_on(app.state()).as_deref(), Some("Pat Okafor"));
    assert_eq!(focus(app.state()), Some(keys::MAP));
}

#[test]
fn holding_on_a_node_opens_its_menu() {
    let mut app = app!();
    open_map(&mut app);
    run(&mut app, &[Input::Turn(2)]);
    hold(&mut app);
    assert_eq!(map(app.state()).menu, Some(umsh_ux_communicator::nav::MapMenu::Node));
    assert_eq!(focus(app.state()), Some(keys::MAP_MESSAGE));
    // Backspace closes it, back on the node.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(map(app.state()).menu, None);
    assert_eq!(focus(app.state()), Some(keys::MAP));
    hold(&mut app);
    turn_to(&mut app, keys::MAP_PING);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Ping { .. }));
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Map { .. }));
    hold(&mut app);
    run(&mut app, &[Input::Press]);
    assert_in_conversation(app.state(), PAT);
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Map { .. }));
}

#[test]
fn a_press_on_the_overview_picks_how_recent() {
    let mut app = app!();
    open_map(&mut app);
    assert_eq!(app.state().node.placed_count(), 7);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::map_recency(1)));
    turn_to(&mut app, keys::map_recency(0));
    run(&mut app, &[Input::Press]);
    assert_eq!(map(app.state()).menu, None);
    assert_eq!(map(app.state()).recency, umsh_ux_communicator::model::Recency::Hour);
    assert_eq!(app.state().node.placed_count(), 5);
    assert_eq!(focus(app.state()), Some(keys::MAP));
    // Saved only, which leaves the menu open.
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::MAP_SAVED_ONLY);
    run(&mut app, &[Input::Press]);
    assert!(map(app.state()).saved_only);
    assert_eq!(app.state().node.placed_count(), 2);
    assert_eq!(focus(app.state()), Some(keys::MAP_SAVED_ONLY));
    // Off the map, the rail's preview shows every node again.
    run(&mut app, &[Input::Backspace, Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(app.state().node.placed_count(), 7);
}

/// With nothing placed the map stays open to look at: the card says so,
/// nothing covers the map, and Move is still offered.
#[test]
fn an_empty_map_can_still_be_moved() {
    let mut app = app!();
    open_map(&mut app);
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::map_recency(3));
    run(&mut app, &[Input::Press, Input::Press]);
    turn_to(&mut app, keys::MAP_SAVED_ONLY);
    run(&mut app, &[Input::Press, Input::Backspace]);
    assert!(map(app.state()).saved_only && map(app.state()).menu.is_none());
    for peer in 1..=3 {
        app.state().node.forget_peer(peer);
    }
    input::events(&mut app, tick(0));
    app.state_mut().apply(NodeEvent::PlacesChanged, 0);
    assert_eq!(app.state().node.placed_count(), 0);
    assert_eq!(focus(app.state()), Some(keys::MAP));
    run(&mut app, &[Input::Turn(1)]);
    assert!(map(app.state()).on_move);
    run(&mut app, &[Input::Press]);
    assert!(map(app.state()).moving);
}

#[test]
fn a_heard_node_opens_its_page_over_the_map_and_a_hint_its_listing() {
    let mut app = app!();
    open_map(&mut app);
    run(&mut app, &typed("riv"));
    assert_eq!(map_on(app.state()).as_deref(), Some("Riverbend Camp"));
    run(&mut app, &[Input::Press]);
    assert_eq!(shown_name(app.state()), "Riverbend Camp");
    assert_eq!(app.state().screens.len(), 3);
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Map { .. }));
    run(&mut app, &[Input::Backspace, Input::Backspace, Input::Backspace]);
    run(&mut app, &typed("cedar"));
    assert_eq!(map_on(app.state()).as_deref(), Some("Cedar Lookout"));
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Neighbors { .. }));
    run(&mut app, &[Input::Backspace]);
    assert!(matches!(app.state().screen(), Screen::Map { .. }));
}

/// Every map the interface asked tiles for, `None` where it asked for none.
#[derive(Default)]
struct WantedTiles(std::cell::RefCell<Vec<Option<umsh_ux_communicator::model::Wanted>>>);

impl WantedTiles {
    fn last(&self) -> Option<umsh_ux_communicator::model::Wanted> {
        self.0.borrow().last().copied().flatten()
    }

    fn ever(&self) -> bool {
        self.0.borrow().iter().any(Option::is_some)
    }
}

impl umsh_ux_communicator::model::Tiles for WantedTiles {
    fn zooms(&self) -> u32 {
        0
    }

    fn with_tile(&self, _z: u8, _x: u32, _y: u32, _paint: &mut dyn FnMut(&[u8])) -> bool {
        false
    }

    fn want(&self, view: Option<umsh_ux_communicator::model::Wanted>) {
        let mut asked = self.0.borrow_mut();
        if asked.last() != Some(&view) {
            asked.push(view);
        }
    }
}

/// The app, telling the returned recorder what tiles it wants.
fn app_wanting_tiles() -> (App, &'static WantedTiles) {
    let tiles: &'static WantedTiles = Box::leak(Box::default());
    let mut app = app!();
    app.state_mut().tiles = tiles;
    app.finalize_view();
    (app, tiles)
}

#[test]
fn the_map_asks_for_the_tiles_it_shows_and_for_none_once_left() {
    let (mut app, tiles) = app_wanting_tiles();
    // The overview beside the rail draws what has been read; it never asks.
    run(&mut app, &[Input::Backspace]);
    turn_to(&mut app, keys::rail(Section::Map));
    app.finalize_view();
    assert!(!tiles.ever());
    run(&mut app, &[Input::Press]);
    app.finalize_view();
    let frame = map(app.state()).frame;
    let wanted = tiles.last().expect("the map asks for its tiles");
    assert_eq!(wanted.z, frame.z);
    let (cx, cy) = frame.center.pixel(frame.z);
    assert_eq!((wanted.center_x, wanted.center_y), (u64::from(cx), u64::from(cy)));
    let (tx, ty) = frame.center.tile(frame.z);
    assert!((wanted.x0..=wanted.x1).contains(&tx) && (wanted.y0..=wanted.y1).contains(&ty));
    // From the column under the screen's first pixel to its last's.
    let half = u64::from(BOARD.metrics.width / 2);
    let (left, right) = (wanted.center_x - half, wanted.center_x + half - 1);
    assert_eq!(u64::from(wanted.x0), left / 256);
    assert_eq!(u64::from(wanted.x1), right / 256);
    assert_eq!((wanted.pan_x, wanted.pan_y), (0, 0));
    // A step frames a node closer, and asks for that.
    run(&mut app, &[Input::Turn(2)]);
    app.finalize_view();
    let node = map(app.state()).frame;
    assert_eq!(tiles.last().map(|w| w.z), Some(node.z));
    assert!(node.z > frame.z);
    // Over a page opened from the map, and back on the rail, none.
    run(&mut app, &[Input::Press]);
    app.finalize_view();
    assert!(app.state().map_view().is_none());
    assert_eq!(tiles.last(), None);
    run(&mut app, &[Input::Backspace]);
    app.finalize_view();
    assert!(tiles.last().is_some());
    run(&mut app, &[Input::Backspace]);
    app.finalize_view();
    assert!(matches!(app.state().screen(), Screen::Chats { .. }));
    assert_eq!(tiles.last(), None);
}

#[test]
fn a_dark_or_locked_panel_asks_for_no_tiles() {
    let (mut app, tiles) = app_wanting_tiles();
    open_map(&mut app);
    app.finalize_view();
    assert!(tiles.last().is_some());
    // Nothing is built while the panel is dark: going dark says so itself.
    app.state_mut().screen_off(tick(0));
    assert_eq!(tiles.last(), None);
    app.finalize_view();
    assert_eq!(tiles.last(), None);
    app.state_mut().screen_on(tick(0));
    app.finalize_view();
    assert!(tiles.last().is_some());
    app.state_mut().lock();
    assert_eq!(tiles.last(), None);
    app.finalize_view();
    assert_eq!(tiles.last(), None);
}

/// Tiles that arrive once asked for: the levels the card holds read at
/// once, and one tile, painted a color no map draws, after [`Self::arrive`].
#[derive(Default)]
struct ArrivingTiles(std::cell::Cell<bool>);

impl ArrivingTiles {
    fn arrive(&self) {
        self.0.set(true);
    }
}

impl umsh_ux_communicator::model::Tiles for ArrivingTiles {
    fn zooms(&self) -> u32 {
        if self.0.get() { u32::MAX } else { 0 }
    }

    fn with_tile(&self, _z: u8, _x: u32, _y: u32, paint: &mut dyn FnMut(&[u8])) -> bool {
        if !self.0.get() {
            return false;
        }
        // Pure magenta, big-endian.
        let tile = [0xF8u8, 0x1F].repeat(256 * 256);
        paint(&tile);
        true
    }

    fn want(&self, _view: Option<umsh_ux_communicator::model::Wanted>) {}
}

#[test]
fn tiles_arriving_repaint_a_map_with_nothing_on_it() {
    let tiles: &'static ArrivingTiles = Box::leak(Box::default());
    let mut app = app!();
    app.state_mut().tiles = tiles;
    open_map(&mut app);
    // Saved only, past the day, and none saved: nothing to show.
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::MAP_SAVED_ONLY);
    run(&mut app, &[Input::Press, Input::Backspace]);
    for peer in 1..=3 {
        app.state().node.forget_peer(peer);
    }
    input::events(&mut app, tick(0));
    app.state_mut().apply(NodeEvent::PlacesChanged, 0);
    app.finalize_view();
    assert_eq!(app.state().node.placed_count(), 0);
    assert_ne!(map(app.state()).recency, umsh_ux_communicator::model::Recency::Any);
    assert_eq!(focus(app.state()), Some(keys::MAP));
    let size = BOARD.metrics.size();
    let mut frame = vec![0u8; (size.width * size.height * 2) as usize];
    let mut magenta = |app: &mut App| {
        let _ = app.paint(&mut frame, size.width, size.height);
        frame.chunks(2).filter(|px| px == &[0xF8, 0x1F]).count()
    };
    assert_eq!(magenta(&mut app), 0);
    // A tile is here, but nothing about the map changed to paint it.
    tiles.arrive();
    assert_eq!(magenta(&mut app), 0);
    // Its arrival repaints the map.
    app.invalidate(keys::MAP);
    assert!(magenta(&mut app) > 0, "the tile was painted");
}

/// Saved only, and none saved: a map with nothing placed on it.
fn empty_map(app: &mut App) {
    open_map(app);
    run(app, &[Input::Press]);
    turn_to(app, keys::MAP_SAVED_ONLY);
    run(app, &[Input::Press, Input::Backspace]);
    for peer in 1..=3 {
        app.state().node.forget_peer(peer);
    }
    input::events(app, tick(0));
    app.state_mut().apply(NodeEvent::PlacesChanged, 0);
    assert_eq!(app.state().node.placed_count(), 0);
}

#[test]
fn without_a_fix_an_empty_map_looks_where_a_node_was_last_heard() {
    let mut app = app!();
    app.state_mut().links.gnss.fix = umsh_ux_communicator::model::Fix::None;
    empty_map(&mut app);
    let latest = app.state().node.latest_place().expect("a node was heard");
    let frame = map(app.state()).frame;
    assert_eq!(frame.center, latest.world);
    assert!(frame.z > 0, "{frame:?}");
}

/// A card holding the levels `zooms` names, as they become known.
#[derive(Default)]
struct Levels(std::cell::Cell<u32>);

impl umsh_ux_communicator::model::Tiles for Levels {
    fn zooms(&self) -> u32 {
        self.0.get()
    }

    fn with_tile(&self, _z: u8, _x: u32, _y: u32, _paint: &mut dyn FnMut(&[u8])) -> bool {
        false
    }

    fn want(&self, _view: Option<umsh_ux_communicator::model::Wanted>) {}
}

#[test]
fn no_map_is_shown_wider_than_the_card_holds() {
    let levels: &'static Levels = Box::leak(Box::default());
    let mut app = app!();
    app.state_mut().tiles = levels;
    app.state_mut().links.gnss.fix = umsh_ux_communicator::model::Fix::None;
    empty_map(&mut app);
    let shown = map(app.state()).frame.z;
    // The card is read: levels 3 to 14.
    levels.0.set(0x7ff8);
    assert!(app.state().tile_floor_moved());
    app.state_mut().settle_tile_floor();
    assert!(!app.state().tile_floor_moved());
    assert_eq!(map(app.state()).frame.z, shown.max(3));
    // Zooming out by hand stops there too.
    run(&mut app, &[Input::Turn(1), Input::Press]);
    assert!(map(app.state()).moving);
    app.state_mut().zoom_map(-20);
    assert_eq!(map(app.state()).frame.z, 3);
}

#[test]
fn a_card_deeper_than_the_fit_keeps_the_focused_node_in_view() {
    let levels: &'static Levels = Box::leak(Box::default());
    levels.0.set(1 << 16);
    let mut app = app!();
    app.state_mut().tiles = levels;
    open_map(&mut app);
    // The overview keeps the device in view.
    let fix = app.state().own_world().expect("the fixture has a fix");
    assert_eq!(map(app.state()).frame.z, 16);
    assert_eq!(map(app.state()).frame.center, fix);
    // A node far from the device: it, not the middle between them.
    run(&mut app, &[Input::Turn(4)]);
    let shown = app.state().map_focused().expect("a node is focused");
    let frame = map(app.state()).frame;
    assert_eq!((frame.z, frame.center), (16, shown.world));
}

#[test]
fn a_held_key_pans_the_map_and_backspace_stops_at_the_filters_end() {
    let mut app = app!();
    open_map(&mut app);
    run(&mut app, &[Input::Turn(1), Input::Press]);
    assert!(map(app.state()).moving);
    let at = |app: &App| map(app.state()).frame.center;
    let start = at(&app);
    run(&mut app, &[key('d')]);
    let once = at(&app);
    run(&mut app, &[Input::Repeat, Input::Repeat]);
    let step = once.x - start.x;
    assert!(step > 0);
    assert_eq!(at(&app).x - start.x, 3 * step, "each repeat pans");
    assert_eq!(at(&app).y, start.y);
    // Backspace leaves movement mode, and does not repeat.
    run(&mut app, &[Input::Backspace, Input::Repeat]);
    assert!(!map(app.state()).moving);
    assert!(matches!(app.state().screen(), Screen::Map { .. }));

    // A held letter types into the filter; a held Backspace erases it and
    // stops when it is gone, never leaving the map.
    run(&mut app, &[key('r'), Input::Repeat]);
    assert_eq!(map(app.state()).query(), "rr");
    run(&mut app, &[Input::Backspace]);
    for _ in 0..5 {
        run(&mut app, &[Input::Repeat]);
    }
    assert!(map(app.state()).filter.is_none());
    assert!(matches!(app.state().screen(), Screen::Map { .. }));
}

#[test]
fn panning_by_hand_says_which_way_and_zooming_clears_it() {
    let (mut app, tiles) = app_wanting_tiles();
    open_map(&mut app);
    run(&mut app, &[Input::Turn(1), Input::Press]);
    assert!(map(app.state()).moving);
    let pan = |app: &mut App| {
        app.finalize_view();
        tiles.last().map(|w| (w.pan_x, w.pan_y))
    };
    run(&mut app, &[Input::Character('d')]);
    assert_eq!(pan(&mut app), Some((1, 0)));
    run(&mut app, &[Input::Character('W')]);
    assert_eq!(pan(&mut app), Some((0, -1)));
    run(&mut app, &[Input::Character('a'), Input::Character('s')]);
    assert_eq!(pan(&mut app), Some((0, 1)));
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(pan(&mut app), Some((0, 0)));
    run(&mut app, &[Input::Character('a')]);
    assert_eq!(pan(&mut app), Some((-1, 0)));
    // Leaving movement mode frames it again: no way.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(pan(&mut app), Some((0, 0)));
}

/// The Peers list, entered from the rail.
fn open_peers(app: &mut impl Interface) {
    run(app, &[Input::Backspace]);
    turn_to(app, keys::rail(Section::Peers));
    run(app, &[Input::Press]);
}

/// What is open over the Peers list.
fn peers_menu(state: &State) -> Option<PeersMenu> {
    match state.screen() {
        Screen::Chats { peers_menu, .. } => *peers_menu,
        _ => None,
    }
}

/// The names of the Heard section's nodes, in list order.
fn heard_names(state: &State) -> Vec<String> {
    let node = state.node;
    (0..node.heard_count())
        .filter_map(|i| node.heard_at(i).and_then(|id| node.peer(id)))
        .map(|peer| peer.name.to_string())
        .collect()
}

/// The heard node called `name`.
fn heard_called(state: &State, name: &str) -> umsh_ux_communicator::model::PeerId {
    let node = state.node;
    (0..node.heard_count())
        .filter_map(|i| node.heard_at(i))
        .find(|&id| node.peer(id).is_some_and(|peer| peer.name.as_str() == name))
        .unwrap_or_else(|| panic!("{name} is not heard"))
}

#[test]
fn the_heard_section_lists_unsaved_nodes_newest_first() {
    let mut app = app!();
    open_peers(&mut app);
    assert_eq!(
        heard_names(app.state()),
        ["Riverbend Camp", "Basin Ridge", "Lena Marsh", "9Kd2"]
    );
    let saved = app.state().peer_count();
    // The Heard section starts after the last saved peer, Discover nearby
    // first.
    let last = app.state().peer_at(saved - 1).unwrap().id;
    turn_to(&mut app, keys::peer(last));
    run(&mut app, &[Input::Turn(1)]);
    assert_eq!(focus(app.state()), Some(keys::DISCOVER));
    run(&mut app, &[Input::Turn(1)]);
    let first = heard_called(app.state(), "Riverbend Camp");
    assert_eq!(focus(app.state()), Some(keys::peer(first)));
}

#[test]
fn discover_asks_once_then_waits_out_its_turn() {
    let store = store();
    let mut app = app!(store);
    open_peers(&mut app);
    turn_to(&mut app, keys::DISCOVER);
    run(&mut app, &[Input::Press]);
    assert_eq!(peers_menu(app.state()), Some(PeersMenu::Discover));
    assert_eq!(focus(app.state()), Some(keys::discover_choice(0)));
    // Backspace closes it, and nothing is sent.
    run(&mut app, &[Input::Backspace]);
    assert_eq!(peers_menu(app.state()), None);
    assert_eq!(focus(app.state()), Some(keys::DISCOVER));
    assert_eq!(app.state().node.discovery_wait(), None);
    assert_eq!(store.next_deadline(), None);

    // A second press asks everyone.
    run(&mut app, &[Input::Press, Input::Press]);
    assert_eq!(peers_menu(app.state()), None);
    assert_eq!(focus(app.state()), Some(keys::DISCOVER));
    assert_eq!(app.state().node.discovery_wait(), Some(40));
    // While it waits, Discover nearby opens nothing.
    run(&mut app, &[Input::Press]);
    assert_eq!(peers_menu(app.state()), None);
    // And the list counts down.
    assert!(app.state().next_deadline().is_some());

    answer(&mut app, store);
    answer(&mut app, store);
    assert_eq!(&heard_names(app.state())[..2], ["Ana Kaye", "Creek Gauge"]);
    let ana = heard_called(app.state(), "Ana Kaye");
    assert!(app.state().node.peer(ana).unwrap().answered);
    let riverbend = heard_called(app.state(), "Riverbend Camp");
    assert!(!app.state().node.peer(riverbend).unwrap().answered);
    assert_eq!(store.next_deadline(), None);

    // Once the wait is over, it may ask again, and answers stand out no
    // longer.
    store.advance(40_000);
    input::events(&mut app, tick(0));
    assert_eq!(app.state().node.discovery_wait(), None);
    assert!(!app.state().node.peer(ana).unwrap().answered);
    turn_to(&mut app, keys::DISCOVER);
    run(&mut app, &[Input::Press]);
    assert_eq!(peers_menu(app.state()), Some(PeersMenu::Discover));
}

#[test]
fn a_role_narrows_who_answers_discover() {
    let store = store();
    let mut app = app!(store);
    open_peers(&mut app);
    turn_to(&mut app, keys::DISCOVER);
    run(&mut app, &[Input::Press]);
    let sensors = DiscoverFilter::EACH
        .iter()
        .position(|&filter| filter == DiscoverFilter::Sensors)
        .unwrap();
    turn_to(&mut app, keys::discover_choice(sensors));
    run(&mut app, &[Input::Press]);
    answer(&mut app, store);
    assert_eq!(store.next_deadline(), None);
    assert_eq!(heard_names(app.state())[0], "Creek Gauge");
    assert!(!heard_names(app.state()).contains(&"Ana Kaye".to_string()));
}

#[test]
fn a_heard_node_opens_its_unsaved_page() {
    let mut app = app!();
    open_peers(&mut app);
    let basin = heard_called(app.state(), "Basin Ridge");
    turn_to(&mut app, keys::peer(basin));
    run(&mut app, &[Input::Press]);
    assert_eq!(shown_name(app.state()), "Basin Ridge");
    assert!(!peer_detail(app.state()).saved);
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::peer(basin)));
}

#[test]
fn holding_a_heard_node_opens_its_menu_and_save_moves_it_up() {
    let mut app = app!();
    open_peers(&mut app);
    let saved = app.state().peer_count();
    let basin = heard_called(app.state(), "Basin Ridge");
    turn_to(&mut app, keys::peer(basin));
    hold(&mut app);
    assert_eq!(peers_menu(app.state()), Some(PeersMenu::Heard(basin)));
    assert_eq!(focus(app.state()), Some(keys::HEARD_MESSAGE));
    run(&mut app, &[Input::Backspace]);
    assert_eq!(peers_menu(app.state()), None);
    assert_eq!(focus(app.state()), Some(keys::peer(basin)));

    hold(&mut app);
    turn_to(&mut app, keys::HEARD_SAVE);
    run(&mut app, &[Input::Press]);
    assert_eq!(peers_menu(app.state()), None);
    assert_eq!(app.state().peer_count(), saved + 1);
    assert!(!heard_names(app.state()).contains(&"Basin Ridge".to_string()));
    // Focus goes up with it.
    assert_eq!(focus(app.state()), Some(keys::peer(basin)));
    assert!((0..app.state().peer_count())
        .any(|i| app.state().peer_at(i).is_some_and(|p| p.id == basin)));
}

#[test]
fn a_heard_node_let_go_with_its_menu_open_leaves_focus_on_the_row_after_it() {
    let mut app = app!();
    open_peers(&mut app);
    let basin = heard_called(app.state(), "Basin Ridge");
    let lena = heard_called(app.state(), "Lena Marsh");
    turn_to(&mut app, keys::peer(basin));
    hold(&mut app);
    assert_eq!(peers_menu(app.state()), Some(PeersMenu::Heard(basin)));
    app.state().node.forget_peer(basin);
    input::events(&mut app, tick(0));
    assert_eq!(peers_menu(app.state()), None);
    assert!(!heard_names(app.state()).contains(&"Basin Ridge".to_string()));
    assert_eq!(focus(app.state()), Some(keys::peer(lena)));
}

#[test]
fn a_heard_nodes_menu_messages_it() {
    let mut app = app!();
    open_peers(&mut app);
    let lena = heard_called(app.state(), "Lena Marsh");
    turn_to(&mut app, keys::peer(lena));
    hold(&mut app);
    run(&mut app, &[Input::Press]);
    let chat = match app.state().screen() {
        Screen::Conversation { chat, .. } => *chat,
        other => panic!("expected a conversation, got {other:?}"),
    };
    assert_eq!(app.state().chat(chat).map(|c| c.name.as_str()), Some("Lena Marsh"));
}

#[test]
fn show_on_map_is_offered_only_for_a_node_that_placed_itself() {
    let mut app = app!();
    open_peers(&mut app);
    let riverbend = heard_called(app.state(), "Riverbend Camp");
    turn_to(&mut app, keys::peer(riverbend));
    hold(&mut app);
    turn_to(&mut app, keys::HEARD_MAP);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Map { .. }));
    assert_eq!(map_on(app.state()).as_deref(), Some("Riverbend Camp"));

    run(&mut app, &[Input::Backspace]);
    let basin = heard_called(app.state(), "Basin Ridge");
    turn_to(&mut app, keys::peer(basin));
    hold(&mut app);
    assert!(!reachable(&mut app).contains(&keys::HEARD_MAP));
}

// The device's limits.

use umsh_ux_communicator::limits::PinNote;
use umsh_ux_communicator::model::LimitsLevel;

const PIN: &str = "2468";

/// The app with the device limited to `level` under [`PIN`], locked, as
/// an administrator could have left it.
fn limited(level: LimitsLevel) -> (&'static fixture::Store, App) {
    let store = store();
    let mut app = app!(store);
    store.limit(level, PIN);
    input::events(&mut app, tick(0));
    (store, app)
}

/// What the PIN screen shown says under the dots.
fn pin_note(state: &State) -> PinNote {
    match state.screen() {
        Screen::Device {
            page: DevicePage::Pin { note, .. } | DevicePage::NewPin { note, .. },
            ..
        } => *note,
        other => panic!("expected the PIN screen, got {other:?}"),
    }
}

/// The PIN typed so far on the PIN screen shown.
fn pin_typed(state: &State) -> String {
    match state.screen() {
        Screen::Device {
            page: DevicePage::Pin { pin, .. } | DevicePage::NewPin { pin, .. },
            ..
        } => pin.as_str().to_string(),
        other => panic!("expected the PIN screen, got {other:?}"),
    }
}

/// Types `pin` on the PIN screen and enters it.
fn enter_pin(app: &mut impl Interface, pin: &str) {
    assert_eq!(focus(app.state()), Some(keys::PIN_PAD));
    run(app, &digits(pin));
    run(app, &[Input::Enter]);
}

fn on_device_page(state: &State, matches: impl Fn(&DevicePage) -> bool) -> bool {
    matches!(state.screen(), Screen::Device { page, .. } if matches(page))
}

#[test]
fn a_covered_category_asks_for_the_pin_and_opens_once_it_is_right() {
    let (_, mut app) = limited(LimitsLevel::Settings);
    open_device(&mut app);
    assert!(!app.state().limits_open());
    run(&mut app, &[Input::Press]);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::Pin { .. })));
    enter_pin(&mut app, "1357");
    assert_eq!(pin_note(app.state()), PinNote::Wrong);
    assert_eq!(pin_typed(app.state()), "");
    enter_pin(&mut app, PIN);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::Identity { .. })));
    assert!(app.state().limits_open());
    // Unlocked, the others open at once.
    run(&mut app, &[Input::Backspace]);
    turn_to(&mut app, keys::RADIO);
    run(&mut app, &[Input::Press]);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::Radio { .. })));
}

#[test]
fn what_the_limits_leave_free_opens_without_the_pin() {
    let (_, mut app) = limited(LimitsLevel::Settings);
    open_category(&mut app, keys::DISPLAY);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::Display { .. })));
}

#[test]
fn the_pin_takes_digits_alone_and_backspace_erases_then_leaves() {
    let (_, mut app) = limited(LimitsLevel::Settings);
    open_device(&mut app);
    run(&mut app, &[Input::Press]);
    run(&mut app, &digits("12"));
    run(&mut app, &typed("a"));
    assert_eq!(pin_typed(app.state()), "12");
    // Too short to be a PIN: nothing is asked.
    run(&mut app, &[Input::Enter]);
    assert_eq!(pin_note(app.state()), PinNote::None);
    run(&mut app, &[Input::Backspace, Input::Backspace]);
    assert_eq!(pin_typed(app.state()), "");
    run(&mut app, &[Input::Backspace]);
    assert_eq!(focus(app.state()), Some(keys::IDENTITY));
}

#[test]
fn wrong_pins_past_the_free_tries_wait() {
    let (store, mut app) = limited(LimitsLevel::Settings);
    open_device(&mut app);
    run(&mut app, &[Input::Press]);
    for _ in 0..4 {
        enter_pin(&mut app, "1111");
        assert_eq!(pin_note(app.state()), PinNote::Wrong);
    }
    // The fifth starts a wait, and says so.
    enter_pin(&mut app, "1111");
    assert_eq!(pin_note(app.state()), PinNote::Wait);
    assert!(store.unlock_wait() > 0);
    // Even the right one waits.
    enter_pin(&mut app, PIN);
    assert_eq!(pin_note(app.state()), PinNote::Wait);
    assert!(store.limits().is_some_and(|l| !l.unlocked));
}

#[test]
fn locking_closes_what_the_limits_cover_and_they_are_back() {
    let (store, mut app) = limited(LimitsLevel::Settings);
    open_device(&mut app);
    turn_to(&mut app, keys::RADIO);
    run(&mut app, &[Input::Press]);
    enter_pin(&mut app, PIN);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::Radio { .. })));
    app.state_mut().lock();
    assert!(!matches!(app.state().screen(), Screen::Device { .. }));
    assert!(store.limits().is_some_and(|l| !l.unlocked));
    assert!(!app.state().limits_open());
}

#[test]
fn factory_reset_asks_for_the_pin_then_asks_as_ever() {
    let (store, mut app) = limited(LimitsLevel::Settings);
    open_device(&mut app);
    turn_to(&mut app, keys::FACTORY_RESET);
    run(&mut app, &[Input::Press]);
    enter_pin(&mut app, PIN);
    assert_eq!(focus(app.state()), Some(keys::FACTORY_RESET_CANCEL));
    assert_eq!(store.factory_resets(), 0);
}

#[test]
fn gauge_setup_asks_for_the_pin_while_limited() {
    let (_, mut app) = limited(LimitsLevel::Settings);
    app.state_mut().battery(
        BatteryReading {
            percent: Some(80),
            ..BatteryReading::default()
        },
        0,
    );
    app.state_mut().gauge_setup = GaugeSetup::Offered {
        keeps_learning: true,
        failed: false,
    };
    open_device(&mut app);
    turn_to(&mut app, keys::BATTERY);
    run(&mut app, &[Input::Press]);
    run(&mut app, &[Input::Press]);
    enter_pin(&mut app, PIN);
    assert_eq!(focus(app.state()), Some(keys::GAUGE_SETUP_CANCEL));
    // Locked again before confirming, it is withdrawn, the readings kept.
    app.state_mut().lock();
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::Battery { confirm: false })));
    assert_eq!(app.state_mut().take_gauge_setup(), None);
}

#[test]
fn charge_limit_and_advanced_ask_for_the_pin_while_limited() {
    use umsh_ux_communicator::nav::Guarded;
    let (_, mut app) = limited(LimitsLevel::Settings);
    battery_controlled(&mut app, CONTROLLED);
    run(&mut app, &[Input::Press]);
    assert!(on_device_page(app.state(), |p| matches!(
        p,
        DevicePage::Pin {
            then: Guarded::ChargeLimit,
            ..
        }
    )));
    assert_eq!(Guarded::ChargeLimit.title(), "Battery");
    enter_pin(&mut app, PIN);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::ChargeLimit)));
    // Locked again, it closes, Battery kept.
    app.state_mut().lock();
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::Battery { .. })));
    app.finalize_view();
    unlock(&mut app);

    turn_to(&mut app, keys::BATTERY_ADVANCED);
    run(&mut app, &[Input::Press]);
    assert!(on_device_page(app.state(), |p| matches!(
        p,
        DevicePage::Pin {
            then: Guarded::BatteryAdvanced,
            ..
        }
    )));
    enter_pin(&mut app, PIN);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::BatteryAdvanced { .. })));
    // The profile's page, under it, closes with it.
    run(&mut app, &[Input::Press]);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::GaugeProfile { .. })));
    app.state_mut().lock();
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::Battery { .. })));
}

#[test]
fn limiting_without_a_pin_sets_one_typed_twice() {
    let store = store();
    let mut app = app!(store);
    open_category(&mut app, keys::LIMITS);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::Limits)));
    assert_eq!(focus(app.state()), Some(keys::limits_level(LimitsLevel::Off)));
    turn_to(&mut app, keys::limits_level(LimitsLevel::Settings));
    run(&mut app, &[Input::Press]);
    enter_pin(&mut app, "1234");
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::NewPin { first: Some(_), .. })));
    // Typed differently, it starts again from the second.
    enter_pin(&mut app, "4321");
    assert_eq!(pin_note(app.state()), PinNote::Differ);
    enter_pin(&mut app, "1234");
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::Limits)));
    assert_eq!(store.limits_pin().as_str(), "1234");
    let limits = store.limits().unwrap();
    assert_eq!(limits.level, LimitsLevel::Settings);
    // Limited from here, they hold at once: changing them again asks.
    assert!(!limits.unlocked);
    turn_to(&mut app, keys::limits_level(LimitsLevel::Off));
    run(&mut app, &[Input::Press]);
    enter_pin(&mut app, "1234");
    assert_eq!(store.limits().unwrap().level, LimitsLevel::Off);
}

#[test]
fn change_pin_asks_for_the_old_one_first_while_locked() {
    let (store, mut app) = limited(LimitsLevel::Settings);
    open_category(&mut app, keys::LIMITS);
    enter_pin(&mut app, PIN);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::Limits)));
    turn_to(&mut app, keys::CHANGE_PIN);
    run(&mut app, &[Input::Press]);
    enter_pin(&mut app, "97531");
    enter_pin(&mut app, "97531");
    assert_eq!(store.limits_pin().as_str(), "97531");
    assert_eq!(store.limits().unwrap().level, LimitsLevel::Settings);
}

#[test]
fn administrators_are_added_from_the_saved_peers_and_removed_asked() {
    let store = store();
    let mut app = app!(store);
    open_category(&mut app, keys::LIMITS);
    turn_to(&mut app, keys::ADMINISTRATORS);
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::ADD_ADMIN));
    run(&mut app, &[Input::Press]);
    let first = app.state().peer_at(0).unwrap().id;
    assert_eq!(focus(app.state()), Some(keys::admin_pick(first)));
    run(&mut app, &[Input::Press]);
    assert_eq!(store.admin_count(), 1);
    assert_eq!(store.admin_at(0).unwrap().peer, Some(first));
    assert_eq!(focus(app.state()), Some(keys::admin(0)));
    run(&mut app, &[Input::Press]);
    assert_eq!(focus(app.state()), Some(keys::REMOVE_ADMIN_CANCEL));
    turn_to(&mut app, keys::REMOVE_ADMIN_CONFIRM);
    run(&mut app, &[Input::Press]);
    assert_eq!(store.admin_count(), 0);
    assert_eq!(focus(app.state()), Some(keys::ADD_ADMIN));
}

#[test]
fn supervised_shows_only_saved_peers_and_their_chats() {
    let (_, mut app) = limited(LimitsLevel::Supervised);
    let state = app.state();
    // Ridge Medic's chat is with a peer not saved.
    assert!(!state.chat_shown(RIDGE));
    assert!(state.chat_shown(PAT));
    assert!((0..state.shown_chat_count()).all(|i| state.shown_chat_at(i) != Some(RIDGE)));
    assert_eq!(state.shown_heard_count(), 0);
    turn_to(&mut app, keys::chat(PAT));
    assert!(!reachable(&mut app).contains(&keys::chat(RIDGE)));
    open_peers(&mut app);
    let keys = reachable(&mut app);
    assert!(!keys.contains(&keys::DISCOVER), "{keys:?}");
    assert!(keys.contains(&keys::ADD_PEER));
}

#[test]
fn supervised_offers_nothing_that_reaches_an_unsaved_peer() {
    let store = store();
    let mut app = app!(store);
    let peer = show_ridge(&mut app);
    store.limit(LimitsLevel::Supervised, PIN);
    input::events(&mut app, tick(0));
    let keys = reachable(&mut app);
    for hidden in [
        keys::PEER_MESSAGE,
        keys::PEER_SAVE,
        keys::PEER_ALIAS,
        keys::PEER_PING,
        keys::PEER_IDENTITY,
    ] {
        assert!(!keys.contains(&hidden), "{hidden:?} shown");
    }
    assert!(keys.contains(&keys::PEER_CODE));
    assert!(!app.state().can_reach(peer));
}

#[test]
fn supervised_saves_a_peer_met_in_person() {
    let (store, mut app) = limited(LimitsLevel::Supervised);
    let saved = app.state().peer_count();
    open_nearby(&mut app);
    run(&mut app, &[Input::Press]);
    other_holder(&mut app, store, fixture::MeetStep::Answers(true));
    run(&mut app, &[Input::Press]);
    other_holder(&mut app, store, fixture::MeetStep::Same);
    assert_eq!(shown_name(app.state()), "Kit Moreno");
    assert_eq!(app.state().meet.exchange, Exchange::Closed);
    assert_eq!(focus(app.state()), Some(keys::PEER_SAVE));
    run(&mut app, &[Input::Press]);
    assert_eq!(app.state().peer_count(), saved + 1);
}

#[test]
fn supervised_asks_the_pin_to_forget_a_saved_peer() {
    let (store, mut app) = limited(LimitsLevel::Supervised);
    turn_to(&mut app, keys::chat(PAT));
    hold(&mut app);
    run(&mut app, &[Input::Press]);
    turn_to(&mut app, keys::PEER_FORGET);
    run(&mut app, &[Input::Press]);
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::Pin { .. })));
    enter_pin(&mut app, PIN);
    assert_eq!(focus(app.state()), Some(keys::FORGET_CANCEL));
    assert!(store.limits().unwrap().unlocked);
}

/// Enters [`PIN`] on Limits, from wherever the app is, and leaves Limits.
fn unlock_by_hand(app: &mut impl Interface) {
    app.state_mut().open_limits();
    for digit in PIN.chars() {
        app.state_mut().type_pin(digit);
    }
    app.state_mut().submit_pin();
    input::events(app, tick(0));
    assert!(on_device_page(app.state(), |p| matches!(p, DevicePage::Limits)));
    app.state_mut().back();
}

#[test]
fn locking_at_supervised_closes_a_chat_with_a_peer_not_saved() {
    let (_, mut app) = limited(LimitsLevel::Supervised);
    unlock_by_hand(&mut app);
    app.state_mut().open_chat(RIDGE);
    assert!(matches!(
        app.state().screen(),
        Screen::Conversation { chat: RIDGE, .. }
    ));
    app.state_mut().lock();
    assert!(
        !matches!(app.state().screen(), Screen::Conversation { .. }),
        "{:?}",
        app.state().screen()
    );
    // Not opened again while locked.
    app.state_mut().open_chat(RIDGE);
    assert!(!matches!(app.state().screen(), Screen::Conversation { .. }));
}

#[test]
fn locking_at_supervised_closes_the_menu_of_a_chat_it_hides() {
    let (_, mut app) = limited(LimitsLevel::Supervised);
    unlock_by_hand(&mut app);
    turn_to(&mut app, keys::chat(RIDGE));
    hold(&mut app);
    assert_eq!(chat_menu(app.state()), Some(ChatMenu::Open(RIDGE)));
    app.state_mut().lock();
    assert_eq!(chat_menu(app.state()), None);
}

#[test]
fn a_lock_between_asking_and_confirming_withdraws_a_factory_reset() {
    let (store, mut app) = limited(LimitsLevel::Settings);
    open_device(&mut app);
    turn_to(&mut app, keys::FACTORY_RESET);
    run(&mut app, &[Input::Press]);
    enter_pin(&mut app, PIN);
    assert_eq!(focus(app.state()), Some(keys::FACTORY_RESET_CANCEL));
    app.state_mut().lock();
    assert!(matches!(
        app.state().screen(),
        Screen::Chats { confirm: None, .. }
    ));
    assert_eq!(store.factory_resets(), 0);
}

#[test]
fn supervised_shares_a_contact_only_into_chats_shown() {
    let (_, mut app) = limited(LimitsLevel::Supervised);
    turn_to(&mut app, keys::chat(PAT));
    hold(&mut app);
    run(&mut app, &[Input::Press]);
    assert!(matches!(app.state().screen(), Screen::Peer { .. }));
    app.state_mut().share_contact();
    input::events(&mut app, tick(0));
    assert!(matches!(app.state().screen(), Screen::ShareContact { .. }));
    assert!(!reachable(&mut app).contains(&keys::chat(RIDGE)));
    app.state_mut().send_contact(RIDGE);
    assert!(matches!(app.state().screen(), Screen::ShareContact { .. }));
}
