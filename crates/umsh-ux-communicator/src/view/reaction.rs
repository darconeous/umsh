//! A reaction, as the glyph it is drawn with: Details lists who reacted
//! with it, and the conversation offers and shows it.

use super::Ui;
use crate::font;
use crate::model::Reaction;

/// `reaction` as its emoji, set beside text `size` pixels to the em.
pub(crate) fn face(ui: &mut Ui, reaction: Reaction, size: u32) {
    ui.text(reaction.face()).font(&font::REGULAR, size).lines(1);
}
