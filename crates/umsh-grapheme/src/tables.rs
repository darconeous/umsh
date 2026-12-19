//! The table interface used by the upstream grapheme cursor.
pub use grapheme::is_incb_linker;

pub mod grapheme {
    include!("ranges.rs");

    pub fn grapheme_category(ch: char) -> (u32, u32, GraphemeCat) {
        let cp = ch as u32;
        // The 399 Hangul blocks start with LV followed by 27 LVT syllables.
        if (0xac00..=0xd7a3).contains(&cp) {
            let start = cp - (cp - 0xac00) % 28;
            return if cp == start {
                (start, start, GC_LV)
            } else {
                (start + 1, start + 27, GC_LVT)
            };
        }

        // The upper 20 bits hold the first scalar, then 8 bits of span
        // and 4 bits indexing the category. The cursor caches these bounds.
        let i = RANGES.partition_point(|&entry| entry >> 12 <= cp);
        if i != 0 {
            let entry = RANGES[i - 1];
            let lo = entry >> 12;
            let hi = lo + ((entry >> 4) & 255);
            if cp <= hi {
                return (lo, hi, CATEGORIES[(entry & 15) as usize]);
            }
        }
        // An apparent gap can span the Hangul block. Cache only this scalar.
        (cp, cp, GC_Any)
    }
}

pub mod derived_property {
    use super::grapheme::*;

    // In Unicode 17 these sets differ only by the linkers and ZWNJ.
    // The regeneration check compares them for every Unicode scalar.
    #[allow(non_snake_case)]
    pub fn InCB_Extend(ch: char) -> bool {
        matches!(grapheme_category(ch).2, GC_Extend | GC_ZWJ)
            && ch != '\u{200c}'
            && !is_incb_linker(ch)
    }
}
