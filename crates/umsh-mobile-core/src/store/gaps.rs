//! Where a stored message that came in part is missing some of itself.
//!
//! The body holds the text that came, with a mark where a part is missing,
//! and the `gaps` column says which marks those are; see
//! [`umsh_text::gaps`].

use rusqlite::{Connection, params};
use umsh_text::gaps::{GAP_MARK, Gap, Gaps};

/// The version whose step ends in [`unmark`].
pub(super) const GAPS_VERSION: i64 = 39;

/// What the `gaps` column holds for `gaps`.
pub(super) fn column(gaps: &Gaps) -> Option<Vec<u8>> {
    (!gaps.is_empty()).then(|| {
        gaps.packed()
            .iter()
            .flat_map(|packed| packed.to_be_bytes())
            .collect()
    })
}

/// The gaps the column holds; none for a value that is not any.
pub(super) fn read(column: Option<Vec<u8>>) -> Gaps {
    let (pairs, []) = column.as_deref().unwrap_or_default().as_chunks::<2>() else {
        return Gaps::default();
    };
    Gaps::from_packed(pairs.iter().map(|pair| u16::from_be_bytes(*pair))).unwrap_or_default()
}

/// Take the markers builds before [`GAPS_VERSION`] wrote out of the bodies
/// of messages that came in part, leaving gaps. A body whose markers do not
/// match the parts it is missing is left as it reads: some are its sender's
/// own words. So is a row that does not read as one, which must not keep the
/// database from opening.
pub(super) fn unmark(connection: &Connection) -> rusqlite::Result<()> {
    let rows = connection
        .prepare(
            "SELECT rowid, body, present_fragments, fragment_count, ifnull(finalized, 0)
            FROM chat_message
            WHERE complete = 0 AND deleted = 0
                AND present_fragments IS NOT NULL AND fragment_count BETWEEN 2 AND 16",
        )?
        .query_map([], |row| {
            let rowid: i64 = row.get(0)?;
            let read = || -> rusqlite::Result<_> {
                let body: String = row.get(1)?;
                Ok(unmarked(&body, row.get(2)?, row.get(3)?, row.get(4)?))
            };
            Ok(read()
                .ok()
                .flatten()
                .map(|(body, gaps)| (rowid, body, gaps)))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut update =
        connection.prepare("UPDATE chat_message SET body = ?, gaps = ? WHERE rowid = ?")?;
    for (rowid, body, gaps) in rows.into_iter().flatten() {
        update.execute(params![body, column(&gaps), rowid])?;
    }
    Ok(())
}

/// The markers a body could hold, by whether more of it could still come,
/// and whether each says the sender no longer has the part.
fn markers(finalized: bool) -> [(&'static str, bool); 2] {
    let absent = if finalized { "[MISSING]" } else { "[PENDING]" };
    [(absent, false), ("[UNAVAILABLE]", true)]
}

/// Neighboring markers, which stood for one run of missing parts.
#[derive(Clone, Copy)]
struct Run {
    start: usize,
    end: usize,
    unavailable: bool,
}

/// `body` with its markers taken out, and where they were, when they match
/// the parts missing from `present` of `count`.
fn unmarked(body: &str, present: u16, count: u8, finalized: bool) -> Option<(String, Gaps)> {
    let mut marked = runs(body, markers(finalized))?;
    let came = |index: u8| present & (1 << index) != 0;
    let starts_missing = !came(0);
    let ends_missing = !came(count - 1);
    let missing = (0..count)
        .filter(|&index| !came(index) && (index == 0 || came(index - 1)))
        .count();
    let first = marked.first()?.start;
    let last = marked.last()?.end;
    if (starts_missing && first != 0) || (ends_missing && last != body.len()) {
        return None;
    }
    if marked.len() != missing {
        // Those at the ends are placed by where they are. The rest could be
        // anyone's, unless none is wanted.
        let ends = usize::from(starts_missing) + usize::from(ends_missing);
        if marked.len() < missing || missing != ends {
            return None;
        }
        let end = marked.len() - usize::from(ends_missing);
        marked.drain(usize::from(starts_missing)..end);
    }
    let mut text = String::with_capacity(body.len());
    let mut gaps = Gaps::default();
    let mut from = 0;
    for run in marked {
        text.push_str(&body[from..run.start]);
        let taken = gaps.push(Gap {
            at: u16::try_from(text.len()).ok()?,
            unavailable: run.unavailable,
        });
        if !taken {
            return None;
        }
        text.push_str(GAP_MARK);
        from = run.end;
    }
    text.push_str(&body[from..]);
    Some((text, gaps))
}

/// The runs of markers in `body`, in order. `None` when two of a kind stand
/// together: one run of missing parts never wrote that, so one of them is
/// the sender's.
fn runs(body: &str, markers: [(&'static str, bool); 2]) -> Option<Vec<Run>> {
    let mut runs: Vec<Run> = Vec::new();
    let mut previous = "";
    let mut at = 0;
    while at < body.len() {
        let rest = &body[at..];
        let Some((marker, unavailable)) = markers
            .into_iter()
            .find(|(marker, _)| rest.starts_with(marker))
        else {
            at += rest.chars().next().map_or(1, char::len_utf8);
            continue;
        };
        let end = at + marker.len();
        match runs.last_mut() {
            Some(run) if run.end == at => {
                if previous == marker {
                    return None;
                }
                run.end = end;
                run.unavailable &= unavailable;
            }
            _ => runs.push(Run {
                start: at,
                end,
                unavailable,
            }),
        }
        previous = marker;
        at = end;
    }
    Some(runs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(body: &str, present: u16, count: u8) -> Option<(String, Vec<(u16, bool)>)> {
        unmarked(body, present, count, true).map(|(body, gaps)| {
            let gaps = gaps.iter().map(|gap| (gap.at, gap.unavailable)).collect();
            (body, gaps)
        })
    }

    fn some(body: &str, gaps: &[(u16, bool)]) -> Option<(String, Vec<(u16, bool)>)> {
        Some((body.to_owned(), gaps.to_vec()))
    }

    #[test]
    fn markers_that_match_the_missing_parts_come_out() {
        assert_eq!(of("one [MISSING]", 0b01, 2), some("one …", &[(4, false)]));
        assert_eq!(
            of("a[MISSING]c[UNAVAILABLE]", 0b0101, 4),
            some("a…c…", &[(1, false), (5, true)])
        );
        assert_eq!(
            of("[UNAVAILABLE]tail", 0b10, 2),
            some("…tail", &[(0, true)])
        );
    }

    #[test]
    fn neighbors_stand_for_one_run() {
        assert_eq!(
            of("a[MISSING][UNAVAILABLE][MISSING]z", 0b10001, 5),
            some("a…z", &[(1, false)])
        );
    }

    #[test]
    fn a_marker_someone_wrote_stays_where_it_can_be_told() {
        // The part missing is the last, and so is its marker.
        assert_eq!(
            of("I wrote [MISSING] here[MISSING]", 0b01, 2),
            some("I wrote [MISSING] here…", &[(22, false)])
        );
        // A body nothing more could come of never held this marker.
        assert_eq!(
            of("it says [PENDING][MISSING]", 0b01, 2),
            some("it says [PENDING]…", &[(17, false)])
        );
        assert_eq!(
            unmarked("one [PENDING]", 0b01, 2, false).map(|(body, _)| body),
            Some("one …".to_owned())
        );
    }

    #[test]
    fn a_body_whose_markers_cannot_be_told_apart_is_left() {
        // One part is missing from the middle, and there are two markers.
        assert_eq!(of("a [MISSING] b [MISSING] c", 0b101, 3), None);
        assert_eq!(of("a[MISSING][MISSING]", 0b01, 2), None);
        // The last part is missing, and nothing at the end says so.
        assert_eq!(of("a [MISSING] b", 0b01, 2), None);
        assert_eq!(of("no marker", 0b01, 2), None);
    }

    #[test]
    fn the_column_reads_back_what_it_was_given() {
        let (_, gaps) = unmarked("a[MISSING]c[UNAVAILABLE]", 0b0101, 4, true).unwrap();
        assert_eq!(read(column(&gaps)), gaps);
        assert_eq!(column(&Gaps::default()), None);
        assert_eq!(read(None), Gaps::default());
        assert_eq!(read(Some(vec![1])), Gaps::default());
    }
}
