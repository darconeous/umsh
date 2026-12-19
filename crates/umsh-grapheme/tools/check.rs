//! Compare the checked-in ARM implementation to the upstream Unicode data.
#[allow(dead_code)]
#[path = "../src/upstream/grapheme.rs"]
mod grapheme;
#[path = "../src/tables.rs"]
mod tables;

fn main() {
    for ch in char::MIN..=char::MAX {
        let (lo, hi, cat) = tables::grapheme::grapheme_category(ch);
        let reference = upstream_tables::grapheme::grapheme_category(ch).2;
        assert_eq!(cat as u8, reference as u8, "{ch:?}");
        assert!((lo..=hi).contains(&(ch as u32)));
        for bound in [lo, hi] {
            let end = char::from_u32(bound).unwrap();
            assert_eq!(tables::grapheme::grapheme_category(end), (lo, hi, cat));
        }
        assert_eq!(
            tables::derived_property::InCB_Extend(ch),
            upstream_tables::derived_property::InCB_Extend(ch),
            "{ch:?}"
        );
        assert_eq!(
            tables::is_incb_linker(ch),
            upstream_tables::is_incb_linker(ch)
        );
    }

    for &(s, expected) in vectors::TEST_SAME {
        check_clusters(s, expected);
    }
    for &(s, extended, _) in vectors::TEST_DIFF {
        check_clusters(s, extended);
    }
    println!(
        "Matched all Unicode scalars and {} extended grapheme vectors",
        vectors::TEST_SAME.len() + vectors::TEST_DIFF.len()
    );
}

fn check_clusters(s: &str, expected: &[&str]) {
    let iter = grapheme::new_graphemes(s, true);
    assert!(iter.clone().eq(expected.iter().copied()), "{s:?}");
    assert!(iter.rev().eq(expected.iter().rev().copied()), "{s:?}");
}
