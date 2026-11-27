//! The card a Buoyant screen's choices open in, and what a member's screen
//! asks before it clears its messages.

use buoyant::event::{Key, KeyResponse};
use buoyant::focus::FocusKey;
use buoyant::view::Lazy;
use buoyant::view::prelude::*;
use embedded_graphics::pixelcolor::Rgb565;
use heapless::String;

use crate::board::Metrics;
use crate::model::State;
use crate::nav::{Ask, keys};
use crate::{font, icon, theme};

/// A choice in a card, and the room its check mark takes.
const CHOICE: u32 = 34;
/// A card's least margin from the screen's edges.
const CARD_MARGIN: u32 = 10;
const CHECK: u32 = 26;

/// Choices in a card `width` wide, or as wide as the screen leaves, over
/// the middle of the screen at its `alignment`. Backspace does `cancel`.
pub(super) fn card<V: View<Rgb565, State>>(
    m: &'static Metrics,
    choices: V,
    width: u32,
    alignment: HorizontalAlignment,
    cancel: fn(&mut State),
) -> impl View<Rgb565, State> + use<V> {
    choices
        .padding(Edges::Vertical, 5)
        .frame()
        .with_width(width.min(m.width - 2 * CARD_MARGIN))
        .background(Alignment::Center, Lazy::new((), card_back))
        .padding(Edges::Horizontal, CARD_MARGIN)
        .flex_infinite_width(alignment)
        .flex_infinite_height(VerticalAlignment::Center)
        .on_key(move |key, s: &mut State| match key {
            Key::Backspace => {
                cancel(s);
                KeyResponse::Handled
            }
            _ => KeyResponse::Ignored,
        })
}

/// A card's shadow, fill, and edge. Built each time it is drawn
/// ([`Lazy`]), as a card's choices are.
fn card_back((): &()) -> impl View<Rgb565, ()> + use<> {
    ZStack::new((
        RoundedRectangle::new(12)
            .foreground_color(Rgb565::new(0, 0, 0))
            .offset(1, 3),
        RoundedRectangle::new(12).foreground_color(theme::MENU),
        RoundedRectangle::new(12)
            .stroked(1)
            .foreground_color(theme::MENU_LINE),
    ))
}

/// One of a card's choices. `checked` marks the current one of choices that
/// show which is current; `None` leaves no room for the mark.
pub(super) fn choice(
    m: &'static Metrics,
    text: String<48>,
    key: FocusKey,
    act: fn(&mut State),
    color: Rgb565,
    checked: Option<bool>,
) -> impl View<Rgb565, State> + use<> {
    Button::new(act, move |button: ButtonState| {
        Lazy::new(
            ChoiceLook {
                text: text.clone(),
                color,
                checked,
                focused: button.is_focused(),
                m,
            },
            choice_look,
        )
    })
    .focus_key(key)
}

/// How a peer's or channel's screen removes what it shows: its label, the
/// keys of its confirmation's choices, and what it does.
#[derive(Clone, Copy)]
pub(super) struct Removal {
    pub label: &'static str,
    pub confirm: FocusKey,
    pub cancel: FocusKey,
    pub act: fn(&mut State),
}

/// The confirmation a peer's, member's, or channel's screen asks for, as
/// wide as `width`: `removal`, of what is called `name`, where the screen
/// has one, or clearing `messages`; then Cancel, which is focused.
// Kept out of line, as `row` is, against the Xtensa back end's failure.
#[inline(never)]
pub(super) fn ask_card(
    m: &'static Metrics,
    asked: Ask,
    removal: Option<Removal>,
    name: &str,
    messages: usize,
    width: u32,
) -> impl View<Rgb565, State> + use<> {
    let mut text: String<48> = String::new();
    let (key, cancel, act) = match (asked, removal) {
        (Ask::Remove, Some(removal)) => {
            _ = core::fmt::write(&mut text, format_args!("{} {name}", removal.label));
            (removal.confirm, removal.cancel, removal.act)
        }
        (Ask::Clear, _) | (Ask::Remove, None) => {
            let noun = if messages == 1 { "message" } else { "messages" };
            _ = core::fmt::write(&mut text, format_args!("Clear {messages} {noun}"));
            (
                keys::CLEAR_CONFIRM,
                keys::CLEAR_CANCEL,
                State::clear_messages as fn(&mut State),
            )
        }
    };
    card(
        m,
        VStack::new((
            choice(m, text, key, act, theme::RED, None),
            choice(
                m,
                String::try_from("Cancel").unwrap_or_default(),
                cancel,
                State::cancel_ask,
                theme::TEXT,
                None,
            ),
        ))
        .with_spacing(0),
        width,
        HorizontalAlignment::Center,
        State::cancel_ask,
    )
}

/// A card's choice, as [`choice`] draws it.
#[derive(Clone)]
struct ChoiceLook {
    text: String<48>,
    color: Rgb565,
    checked: Option<bool>,
    focused: bool,
    m: &'static Metrics,
}

/// A choice's look. Built each time it is drawn ([`Lazy`]): kept in the
/// view tree, each card's choices would be compiled into every pass over
/// it.
fn choice_look(look: &ChoiceLook) -> impl View<Rgb565, ()> + use<> {
    let focused = look.focused;
    let face = if focused { &font::BOLD } else { &font::REGULAR };
    HStack::new((
        look.checked.map(|checked| {
            checked
                .then(|| {
                    Image::new(&icon::CHECK)
                        .as_template()
                        .foreground_color(theme::ACCENT)
                })
                .frame()
                .with_width(CHECK)
        }),
        super::line(look.text.clone(), face, look.m.body, look.color),
    ))
    .with_spacing(0)
    .hint_background_color(if focused { theme::FOCUS } else { theme::MENU })
    // The check mark's column brings its own margin.
    .padding(Edges::Leading, if look.checked.is_some() { 6 } else { 11 })
    .flex_infinite_width(HorizontalAlignment::Leading)
    .frame()
    .with_height(CHOICE - 2)
    .background(
        Alignment::Center,
        focused.then(|| {
            ZStack::new((
                RoundedRectangle::new(7).foreground_color(theme::FOCUS),
                RoundedRectangle::new(7)
                    .stroked(2)
                    .foreground_color(theme::ACCENT),
            ))
        }),
    )
    .padding(Edges::Horizontal, 5)
    .padding(Edges::Bottom, 2)
}
