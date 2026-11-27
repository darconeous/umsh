//! Gamma test: a gray square on a field of alternating black and lit rows.
//! Seen from far enough away that its rows blur, the field is half its
//! lit rows' light; turned until the square disappears into it, the
//! square is too. The first field's rows are white. Pressing lights the
//! next field's rows at the square's level, so each field is half the one
//! before: 50%, 25%, and so on down to 0.8% of white, the square naming
//! the panel's gamma at each.

use buoyant::event::{Key, KeyResponse};
use buoyant::focus::BoundaryBehavior;
use buoyant::view::prelude::*;
use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::Rectangle;

use super::conversation::header;
use crate::display_settings::{GammaTest, gray};
use crate::model::State;
use crate::nav::keys;
use crate::qr::Owned;
use crate::{font, theme};

/// Around the field, and between it and its caption.
const MARGIN: u32 = 6;

/// The field, its square, and what the square's level is in gamma.
pub fn view(state: &State, test: GammaTest) -> impl View<Rgb565, State> + use<> {
    let m = state.metrics();
    let height = m.below_strip() - m.header - m.body - 3 * MARGIN;
    let chart = Chart {
        test,
        width: (m.width - 2 * MARGIN) as u16,
        height: height as u16,
    };
    VStack::new((
        header(m, "Gamma", None, None),
        Button::new(State::next_gamma_field, move |_| {
            VStack::new((
                Image::new(Owned(chart.clone())),
                super::line(test.caption(), &font::REGULAR, m.body, theme::TEXT),
            ))
            .with_spacing(MARGIN)
            .padding(Edges::All, MARGIN)
            .flex_infinite_width(HorizontalAlignment::Center)
            .content_shape(Rectangle)
        })
        .focus_key(keys::GAMMA_CHART),
    ))
    .with_spacing(0)
    .bound_focus(BoundaryBehavior::Stop)
    .on_key(|key, s: &mut State| match key {
        Key::Backspace => {
            s.back();
            KeyResponse::Handled
        }
        _ => KeyResponse::Ignored,
    })
}

/// The field, with the square in its middle.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Chart {
    test: GammaTest,
    width: u16,
    height: u16,
}

impl OriginDimensions for Chart {
    fn size(&self) -> Size {
        Size::new(u32::from(self.width), u32::from(self.height))
    }
}

impl ImageDrawable for Chart {
    type Color = Rgb565;

    fn draw<D: DrawTarget<Color = Rgb565>>(&self, target: &mut D) -> Result<(), D::Error> {
        let width = u32::from(self.width);
        let height = u32::from(self.height);
        target.fill_solid(&Rectangle::new(Point::zero(), self.size()), Rgb565::BLACK)?;
        let lit = gray(self.test.rows);
        for y in (0..height).step_by(2) {
            target.fill_solid(
                &Rectangle::new(Point::new(0, y as i32), Size::new(width, 1)),
                lit,
            )?;
        }
        let square = Size::new(width / 3, height / 2);
        let origin = Point::new(
            ((width - square.width) / 2) as i32,
            ((height - square.height) / 2) as i32,
        );
        target.fill_solid(&Rectangle::new(origin, square), self.test.color())
    }

    fn draw_sub_image<D: DrawTarget<Color = Rgb565>>(
        &self,
        target: &mut D,
        area: &Rectangle,
    ) -> Result<(), D::Error> {
        self.draw(
            &mut target
                .translated(-area.top_left)
                .clipped(&Rectangle::new(area.top_left, area.size)),
        )
    }
}
