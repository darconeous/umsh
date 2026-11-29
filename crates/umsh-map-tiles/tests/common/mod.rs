#![allow(dead_code)]

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use umsh_map_tiles::png::{Decoder, Paper, Status};
use umsh_map_tiles::{Missing, TILE_BYTES};

pub const PAPER: Paper = Paper {
    r: 0xF0,
    g: 0xE8,
    b: 0xD8,
};

pub fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}.png", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// Run a future to completion, counting the times it was pending.
pub fn block_on<F: Future>(f: F) -> (F::Output, usize) {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    let mut pending = 0;
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return (v, pending);
        }
        pending += 1;
    }
}

/// Decode `file` fed in pieces of the sizes `split` yields, converting at
/// most `rows` rows per feed. Returns the image and the number of yields.
pub fn decode_split(
    file: &[u8],
    mut split: impl FnMut() -> usize,
    rows: usize,
) -> Result<(Vec<u8>, usize), Missing> {
    let mut d = Decoder::new();
    let mut out = vec![0u8; TILE_BYTES];
    d.start(PAPER);
    let mut yields = 0;
    let mut at = 0;
    while at < file.len() {
        let end = (at + split().max(1)).min(file.len());
        let mut piece = &file[at..end];
        at = end;
        while !piece.is_empty() {
            let before = d.rows_done();
            let p = d.feed(piece, &mut out, rows)?;
            assert!(d.rows_done() - before <= rows.max(1), "row budget exceeded");
            piece = &piece[p.consumed..];
            match p.status {
                Status::Done => return Ok((out, yields)),
                Status::Yield => yields += 1,
                Status::NeedInput => assert!(piece.is_empty()),
            }
        }
    }
    d.finish().map(|()| (out, yields))
}

pub fn decode(file: &[u8]) -> Result<Vec<u8>, Missing> {
    decode_split(file, || usize::MAX, 256).map(|(img, _)| img)
}

pub fn rgb565(r: u8, g: u8, b: u8) -> u16 {
    ((r as u16 >> 3) << 11) | ((g as u16 >> 2) << 5) | (b as u16 >> 3)
}

pub fn over(r: u8, g: u8, b: u8, a: u8) -> u16 {
    let mix =
        |f: u8, p: u8| ((f as u32 * a as u32 + p as u32 * (255 - a as u32) + 127) / 255) as u8;
    rgb565(mix(r, PAPER.r), mix(g, PAPER.g), mix(b, PAPER.b))
}

pub fn pixel(img: &[u8], x: usize, y: usize) -> u16 {
    let i = (y * 256 + x) * 2;
    u16::from_be_bytes([img[i], img[i + 1]])
}

/// Compare a decoded image with `expect(x, y)`, reporting the first miss.
pub fn check(name: &str, img: &[u8], expect: impl Fn(usize, usize) -> u16) {
    for y in 0..256 {
        for x in 0..256 {
            let (got, want) = (pixel(img, x, y), expect(x, y));
            assert_eq!(
                got, want,
                "{name}: pixel ({x}, {y}) is {got:#06x}, want {want:#06x}"
            );
        }
    }
}
