//! The PNG decoder against the fixtures from `scripts/map_tile_fixtures.py`,
//! whose pixel formulas are repeated here.

mod common;

use common::*;
use umsh_map_tiles::Missing;

fn pal_color(i: usize) -> (u8, u8, u8) {
    ((i * 37) as u8, (i * 91 + 40) as u8, (i * 13 + 7) as u8)
}

fn pal_index(x: usize, y: usize, n: usize) -> usize {
    (x * 7 + y * 3) % n
}

fn paper() -> u16 {
    rgb565(PAPER.r, PAPER.g, PAPER.b)
}

#[test]
fn palette_at_every_depth() {
    for d in [1, 2, 4, 8] {
        let n = 1 << d;
        let name = format!("pal{d}");
        let img = decode(&fixture(&name)).unwrap();
        check(&name, &img, |x, y| {
            let (r, g, b) = pal_color(pal_index(x, y, n));
            rgb565(r, g, b)
        });
    }
}

#[test]
fn gray_at_every_depth() {
    for d in [1, 2, 4, 8] {
        let n = 1usize << d;
        let name = format!("gray{d}");
        let img = decode(&fixture(&name)).unwrap();
        check(&name, &img, |x, y| {
            let g = ((x * 5 + y) % n * 255 / (n - 1)) as u8;
            rgb565(g, g, g)
        });
    }
}

#[test]
fn palette_trns_composites_over_paper() {
    let img = decode(&fixture("pal8_trns")).unwrap();
    check("pal8_trns", &img, |x, y| {
        let i = pal_index(x, y, 256);
        let (r, g, b) = pal_color(i);
        let a = if i < 200 { (i * 29) as u8 } else { 255 };
        over(r, g, b, a)
    });
    // Fully transparent entries are the paper itself.
    assert!((0..256).any(|x| pal_index(x, 0, 256) == 0));
    assert_eq!(pixel(&img, 0, 0), paper());
}

#[test]
fn short_palette_draws_black_past_its_end() {
    let img = decode(&fixture("pal8_short")).unwrap();
    check("pal8_short", &img, |x, y| {
        let i = pal_index(x, y, 256);
        if i < 100 {
            let (r, g, b) = pal_color(i);
            rgb565(r, g, b)
        } else {
            0
        }
    });
}

#[test]
fn gray_trns_key_is_paper() {
    let img = decode(&fixture("gray8_trns")).unwrap();
    check("gray8_trns", &img, |x, y| {
        let v = ((x * 5 + y) % 256) as u8;
        if v == 77 { paper() } else { rgb565(v, v, v) }
    });
}

#[test]
fn gray_alpha() {
    let img = decode(&fixture("gray_alpha8")).unwrap();
    check("gray_alpha8", &img, |x, y| {
        over(x as u8, x as u8, x as u8, y as u8)
    });
}

#[test]
fn rgb_and_its_trns_key() {
    let img = decode(&fixture("rgb8")).unwrap();
    check("rgb8", &img, |x, y| rgb565(x as u8, y as u8, (x ^ y) as u8));
    let img = decode(&fixture("rgb8_trns")).unwrap();
    check("rgb8_trns", &img, |x, y| {
        if (x, y) == (10, 20) {
            paper()
        } else {
            rgb565(x as u8, y as u8, (x ^ y) as u8)
        }
    });
}

#[test]
fn rgba() {
    let img = decode(&fixture("rgba8")).unwrap();
    check("rgba8", &img, |x, y| {
        over(x as u8, (255 - y) as u8, (x + y) as u8, (x * 2 + y) as u8)
    });
}

#[test]
fn split_idat_and_ancillary_chunks() {
    assert_eq!(
        decode(&fixture("pal8_split")).unwrap(),
        decode(&fixture("pal8")).unwrap()
    );
}

#[test]
fn rejected_kinds() {
    for (name, cause) in [
        ("jpeg", Missing::NotPng),
        ("rgb16", Missing::SixteenBit),
        ("interlaced", Missing::Interlaced),
        ("size128", Missing::WrongSize),
        ("bad_filter", Missing::Corrupt),
        ("no_plte", Missing::Corrupt),
    ] {
        assert_eq!(decode(&fixture(name)), Err(cause), "{name}");
    }
}

#[test]
fn corrupt_compressed_data() {
    // Flip a byte in the Adler-32 at the end of the zlib stream: the last
    // IDAT's data ends 16 bytes from the end (its CRC, then IEND).
    let mut file = fixture("pal8");
    let n = file.len();
    file[n - 17] ^= 0x55;
    assert_eq!(decode(&file), Err(Missing::Corrupt));
}

#[test]
fn truncated_files() {
    for name in ["pal4", "pal8_split", "rgb8"] {
        let file = fixture(name);
        let data_end = file.len() - 16;
        let mut cut = 0;
        while cut < data_end {
            assert_eq!(
                decode(&file[..cut]),
                Err(Missing::Truncated),
                "{name} cut at {cut}"
            );
            cut += 1 + cut / 7;
        }
        assert_eq!(decode(&file[..data_end - 1]), Err(Missing::Truncated));
        // The image is complete once the zlib stream is; CRC and IEND are
        // not needed.
        assert_eq!(decode(&file[..data_end]), decode(&file));
    }
}

#[test]
fn streams_across_any_split() {
    for name in ["pal1", "pal8_split", "gray_alpha8", "rgba8"] {
        let file = fixture(name);
        let whole = decode(&file).unwrap();
        for size in [1, 2, 3, 7, 61, 512, 4096] {
            for rows in [1, 5, 256] {
                let (img, _) = decode_split(&file, || size, rows).unwrap();
                assert!(img == whole, "{name}: pieces of {size}, {rows} rows");
            }
        }
        // Irregular pieces from a fixed generator.
        let mut seed = 0x2545_F491u32;
        let (img, _) = decode_split(
            &file,
            || {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                (seed % 700) as usize
            },
            3,
        )
        .unwrap();
        assert!(img == whole, "{name}: irregular pieces");
    }
}

#[test]
fn stops_after_the_row_budget() {
    let file = fixture("pal8");
    let (img, yields) = decode_split(&file, || usize::MAX, 4).unwrap();
    // 256 rows, 4 per call: at least 63 stops before the last call.
    assert!(yields >= 63, "{yields} yields");
    assert_eq!(img, decode(&file).unwrap());
}

#[test]
fn decoder_is_reused_across_tiles() {
    use umsh_map_tiles::png::{Decoder, Status};
    let mut d = Decoder::new();
    let mut out = vec![0u8; umsh_map_tiles::TILE_BYTES];
    for name in ["rgba8", "jpeg", "pal2", "bad_filter", "gray8"] {
        d.start(PAPER);
        let file = fixture(name);
        let got = d.feed(&file, &mut out, 256).map(|p| p.status);
        match decode(&file) {
            Ok(img) => {
                assert_eq!(got, Ok(Status::Done), "{name}");
                assert!(out == img, "{name}");
            }
            Err(cause) => assert_eq!(got, Err(cause), "{name}"),
        }
    }
}
