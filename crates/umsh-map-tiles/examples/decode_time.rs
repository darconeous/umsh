//! Decoder memory and host decode time:
//! `cargo run --release -p umsh-map-tiles --example decode_time [FILE.png]...`
//! (defaults to the palette and RGB fixtures).

use std::time::Instant;

use umsh_map_tiles::TILE_BYTES;
use umsh_map_tiles::png::{Decoder, Paper, SCRATCH_BYTES, Status};

fn main() {
    let inflater = size_of::<miniz_oxide::inflate::core::DecompressorOxide>();
    println!("DecompressorOxide {inflater} B");
    println!("Decoder struct    {} B", size_of::<Decoder>());
    println!("inflate scratch   {SCRATCH_BYTES} B");
    println!("row buffers       {} B", 2 * 256 * 4);
    println!("decoded tile      {TILE_BYTES} B");

    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/");
    let mut files: Vec<String> = std::env::args().skip(1).collect();
    if files.is_empty() {
        files = ["pal8", "pal4", "rgb8"]
            .map(|n| format!("{dir}{n}.png"))
            .into();
    }
    let paper = Paper {
        r: 0xF0,
        g: 0xE8,
        b: 0xD8,
    };
    let mut d = Decoder::new();
    let mut out = vec![0u8; TILE_BYTES];
    for path in files {
        let file = std::fs::read(&path).unwrap();
        let runs = 200;
        let start = Instant::now();
        for _ in 0..runs {
            d.start(paper);
            // 512-byte reads, 16 rows per step, as a card would feed it.
            'tile: for piece in file.chunks(512) {
                let mut piece = piece;
                while !piece.is_empty() {
                    let p = d.feed(piece, &mut out, 16).unwrap();
                    piece = &piece[p.consumed..];
                    if p.status == Status::Done {
                        break 'tile;
                    }
                }
            }
            assert!(d.is_done());
        }
        let per = start.elapsed() / runs;
        println!("{path}: {} B, {per:?} per tile", file.len());
    }
}
