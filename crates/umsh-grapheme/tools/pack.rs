//! Regenerate the ARM tables from unicode-segmentation's compiled tables.rs.
use upstream_tables::grapheme::{GraphemeCat::*, grapheme_category};

fn main() {
    assert_eq!(upstream_tables::UNICODE_VERSION, (17, 0, 0));
    let mut categories = [None; 16];
    let mut linkers = Vec::new();
    let mut ranges = Vec::new();
    for ch in char::MIN..=char::MAX {
        let cp = ch as u32;
        let cat = grapheme_category(ch).2;
        categories[cat as usize] = Some(cat);
        if upstream_tables::is_incb_linker(ch) {
            linkers.push(cp);
        }
        // Hangul syllables follow a regular 28-code-point pattern.
        if matches!(cat, GC_Any | GC_LV | GC_LVT) {
            continue;
        }

        // Pack the first scalar, inclusive span and category into 20/8/4 bits.
        assert!(cp < 1 << 20);
        if let Some((lo, hi, prev)) = ranges.last_mut()
            && *prev == cat
            && *hi + 1 == cp
            && cp - *lo <= 255
        {
            *hi = cp;
        } else {
            ranges.push((cp, cp, cat));
        }
    }

    println!("// Generated from unicode-segmentation 1.13.3 (Unicode 17.0) by tools/pack.rs.");
    println!("// See upstream/ for the license and tools/ for regeneration and verification.");
    println!("#[allow(non_camel_case_types)]\n#[derive(Clone, Copy, PartialEq, Eq, Debug)]");
    println!("pub enum GraphemeCat {{");
    for cat in categories {
        println!("    {:?},", cat.unwrap());
    }
    println!("}}\npub use GraphemeCat::*;");
    println!("const CATEGORIES: [GraphemeCat; 16] = [");
    for cat in categories {
        println!("    {:?},", cat.unwrap());
    }
    println!("];\npub fn is_incb_linker(ch: char) -> bool {{");
    println!("    matches!(ch as u32,");
    for cp in linkers {
        println!("        | 0x{cp:x}");
    }
    println!("    )\n}}");
    println!("static RANGES: [u32; {}] = [", ranges.len());
    for chunk in ranges.chunks(8) {
        print!("    ");
        for (idx, &(lo, hi, cat)) in chunk.iter().enumerate() {
            let word = (lo << 12) | ((hi - lo) << 4) | cat as u32;
            if idx > 0 {
                print!(" ");
            }
            print!("0x{word:08x},");
        }
        println!();
    }
    println!("];");
}
