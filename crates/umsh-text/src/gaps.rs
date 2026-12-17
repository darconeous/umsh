//! Where a message that came in part is missing some of itself.
//!
//! The body of such a message is the text that came, with [`GAP_MARK`]
//! standing in for each run of missing fragments. It reads sensibly as it
//! is, wherever only text will do. [`Gaps`] says which marks those are, so
//! a sender's own `…` is never taken for one.

use crate::model::FRAGMENT_COUNT_MAX;

/// What stands in a body's text where part of it is missing.
pub const GAP_MARK: &str = "…";

/// The most gaps a message can have: every other fragment missing.
pub const GAPS_MAX: usize = FRAGMENT_COUNT_MAX as usize / 2;

const UNAVAILABLE: u16 = 1 << 15;

/// One run of missing fragments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gap {
    /// Where its [`GAP_MARK`] begins in the body, in octets.
    pub at: u16,
    /// The sender reported all of it unavailable, so asking for it brings
    /// nothing.
    pub unavailable: bool,
}

/// The gaps in one body, in order.
///
/// Empty for a message here whole, and for one whose gaps are nowhere in
/// its text: a body that had no room for them, or one stored before gaps
/// were told apart from it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gaps {
    packed: [u16; GAPS_MAX],
    len: u8,
}

impl Gaps {
    /// Adds a gap after the others. Returns whether it was taken: it must
    /// come after the last, and there must be room.
    pub fn push(&mut self, gap: Gap) -> bool {
        let len = usize::from(self.len);
        if len == GAPS_MAX
            || gap.at & UNAVAILABLE != 0
            || self.iter().last().is_some_and(|last| last.at >= gap.at)
        {
            return false;
        }
        self.packed[len] = gap.at | if gap.unavailable { UNAVAILABLE } else { 0 };
        self.len += 1;
        true
    }

    pub fn iter(&self) -> impl Iterator<Item = Gap> + '_ {
        self.packed().iter().map(|&packed| Gap {
            at: packed & !UNAVAILABLE,
            unavailable: packed & UNAVAILABLE != 0,
        })
    }

    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The gaps as they are stored, one number each.
    pub fn packed(&self) -> &[u16] {
        &self.packed[..usize::from(self.len)]
    }

    /// The gaps [`packed`](Self::packed) gave, or `None` when these are not
    /// any body's.
    pub fn from_packed(packed: impl IntoIterator<Item = u16>) -> Option<Self> {
        let mut gaps = Self::default();
        packed
            .into_iter()
            .all(|packed| {
                gaps.push(Gap {
                    at: packed & !UNAVAILABLE,
                    unavailable: packed & UNAVAILABLE != 0,
                })
            })
            .then_some(gaps)
    }

    /// The same gaps, each reported unavailable.
    pub fn all_unavailable(mut self) -> Self {
        for packed in &mut self.packed[..usize::from(self.len)] {
            *packed |= UNAVAILABLE;
        }
        self
    }

    /// Nothing that is missing can still be had from the sender. Not so
    /// when where the gaps are is unknown.
    pub fn is_settled(&self) -> bool {
        !self.is_empty() && self.iter().all(|gap| gap.unavailable)
    }

    /// The text `body` begins with, before anything is missing. Empty when
    /// where the gaps are is unknown.
    pub fn lead<'a>(&self, body: &'a str) -> &'a str {
        self.iter()
            .next()
            .and_then(|gap| body.get(..usize::from(gap.at)))
            .unwrap_or_default()
    }

    /// `body` taken apart at its gaps. Spaces and line breaks next to a gap
    /// are left out.
    pub fn pieces<'a>(&'a self, body: &'a str) -> Pieces<'a> {
        Pieces {
            rest: body,
            at: 0,
            gaps: self.packed(),
            torn: false,
            gap: None,
        }
    }
}

/// A stretch of a body taken apart at its gaps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Piece<'a> {
    Text(&'a str),
    Gap { unavailable: bool },
}

/// The pieces of a body; see [`Gaps::pieces`]. Two gaps never come
/// without text between them.
#[derive(Clone, Debug)]
pub struct Pieces<'a> {
    rest: &'a str,
    /// Where `rest` begins in the body.
    at: usize,
    gaps: &'a [u16],
    /// A gap has been given, so what text is left follows one.
    torn: bool,
    /// The gap just before `rest`, until it is given: whether it is
    /// unavailable.
    gap: Option<bool>,
}

impl<'a> Iterator for Pieces<'a> {
    type Item = Piece<'a>;

    fn next(&mut self) -> Option<Piece<'a>> {
        let blank = |c: char| c.is_ascii_whitespace();
        if self.gap.is_none() {
            let mut text = self.text();
            if self.torn {
                text = text.trim_start_matches(blank);
            }
            if self.gap.is_some() {
                text = text.trim_end_matches(blank);
            }
            if !text.is_empty() {
                return Some(Piece::Text(text));
            }
        }
        let mut unavailable = self.gap.take()?;
        // Gaps with nothing shown between them are one, which can still be
        // had while any of it can.
        loop {
            let mut ahead = self.clone();
            if !ahead.text().trim_matches(blank).is_empty() {
                break;
            }
            let Some(next) = ahead.gap.take() else {
                break;
            };
            unavailable &= next;
            *self = ahead;
        }
        self.torn = true;
        Some(Piece::Gap { unavailable })
    }
}

impl<'a> Pieces<'a> {
    /// The text up to the next gap, which is left in `gap`.
    fn text(&mut self) -> &'a str {
        while let Some((&packed, gaps)) = self.gaps.split_first() {
            self.gaps = gaps;
            let at = usize::from(packed & !UNAVAILABLE);
            // One that is not where a mark stands is none of this body's.
            let Some((text, rest)) = at
                .checked_sub(self.at)
                .and_then(|at| self.rest.split_at_checked(at))
                .and_then(|(text, rest)| Some((text, rest.strip_prefix(GAP_MARK)?)))
            else {
                continue;
            };
            self.at = at + GAP_MARK.len();
            self.rest = rest;
            self.gap = Some(packed & UNAVAILABLE != 0);
            return text;
        }
        core::mem::take(&mut self.rest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gaps(gaps: &[(u16, bool)]) -> Gaps {
        let mut out = Gaps::default();
        for &(at, unavailable) in gaps {
            assert!(out.push(Gap { at, unavailable }));
        }
        out
    }

    fn pieces<'a>(gaps: &'a Gaps, body: &'a str) -> heapless::Vec<Piece<'a>, 17> {
        gaps.pieces(body).collect()
    }

    const GAP: Piece<'static> = Piece::Gap { unavailable: false };
    const LOST: Piece<'static> = Piece::Gap { unavailable: true };

    #[test]
    fn a_body_comes_apart_at_its_gaps() {
        let body = "one … three…";
        let gaps = gaps(&[(4, false), (13, true)]);
        assert_eq!(
            pieces(&gaps, body),
            [Piece::Text("one"), GAP, Piece::Text("three"), LOST]
        );
        assert_eq!(gaps.lead(body), "one ");
    }

    #[test]
    fn a_gap_may_come_first() {
        let gaps = gaps(&[(0, true)]);
        assert_eq!(pieces(&gaps, "…tail"), [LOST, Piece::Text("tail")]);
        assert_eq!(gaps.lead("…tail"), "");
    }

    #[test]
    fn a_typed_ellipsis_is_text() {
        let gaps = gaps(&[(9, false)]);
        assert_eq!(pieces(&gaps, "well… no…"), [Piece::Text("well… no…")]);
        let gaps = Gaps::from_packed([10]).unwrap();
        assert_eq!(pieces(&gaps, "well… no…"), [Piece::Text("well… no"), GAP]);
    }

    #[test]
    fn a_body_with_no_gaps_is_one_piece() {
        let none = Gaps::default();
        assert_eq!(pieces(&none, " as it is "), [Piece::Text(" as it is ")]);
        assert_eq!(pieces(&none, ""), []);
        assert_eq!(none.lead("as it is"), "");
        assert!(!none.is_settled());
    }

    #[test]
    fn gaps_with_only_space_between_are_one() {
        let gaps = gaps(&[(1, false), (5, true)]);
        assert_eq!(
            pieces(&gaps, "a… …b"),
            [Piece::Text("a"), GAP, Piece::Text("b")]
        );
        let gaps = Gaps::from_packed([1 | UNAVAILABLE, 5, 9 | UNAVAILABLE]).unwrap();
        assert_eq!(pieces(&gaps, "a… … …"), [Piece::Text("a"), GAP]);
        let gaps = gaps.all_unavailable();
        assert_eq!(pieces(&gaps, "a… … …"), [Piece::Text("a"), LOST]);
    }

    #[test]
    fn a_gap_that_is_not_at_a_mark_is_passed_over() {
        let off = gaps(&[(1, false), (2, false), (500, false)]);
        assert_eq!(
            pieces(&off, "a…b"),
            [Piece::Text("a"), GAP, Piece::Text("b")]
        );
        let off = gaps(&[(2, false)]);
        assert_eq!(pieces(&off, "a…b"), [Piece::Text("a…b")]);
        assert_eq!(off.lead("a…b"), "");
    }

    #[test]
    fn gaps_survive_packing() {
        let some = gaps(&[(0, true), (700, false), (2_600, true)]);
        assert_eq!(Gaps::from_packed(some.packed().iter().copied()), Some(some));
        assert!(!some.is_settled());
        assert!(some.all_unavailable().is_settled());
        assert_eq!(Gaps::from_packed([5, 5]), None);
        assert_eq!(Gaps::from_packed(1..=9), None);
    }
}
