//! An avatar drawn from its [`AvatarStyle`]: the tinted outline with the
//! lettering centered over it.

use buoyant::view::Lazy;
use buoyant::view::prelude::*;
use embedded_graphics::pixelcolor::Rgb565;

use crate::avatar::{AvatarStyle, Lettering};

/// `style` at `size` pixels across.
///
/// Built from the style each time it is drawn ([`Lazy`]): kept in the
/// render trees, every avatar's lettering would be held there again as
/// text.
pub fn view<C>(style: &AvatarStyle, size: u32) -> impl View<Rgb565, C> + use<C> {
    Lazy::new((style.clone(), size), look)
}

fn look((style, size): &(AvatarStyle, u32)) -> impl View<Rgb565, ()> + use<> {
    let size = *size;
    let letters = style.letters(size);
    let line = |s: &str, offset: i32| {
        Text::new(Lettering::try_from(s).unwrap_or_default(), letters.face)
            .with_font_size(letters.size)
            .foreground_color(style.text)
            .offset(0, offset)
    };
    let [first, second] = letters.lines;
    ZStack::new((
        style
            .outline
            .mask(size)
            .map(|mask| Image::new(mask).as_template().foreground_color(style.fill)),
        ZStack::new((
            line(first, letters.down[0]),
            (!second.is_empty()).then(|| line(second, letters.down[1])),
        ))
        .hint_background_color(style.fill),
    ))
    .frame()
    .with_height(size)
    .with_width(size)
}
