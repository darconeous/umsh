//! A streaming PNG decoder for map tiles.
//!
//! The decoder takes the file in whatever pieces the store reads and writes a
//! 256×256 RGB565 (big-endian) image. It accepts palette and gray at 1, 2, 4
//! and 8 bits, gray+alpha, RGB and RGBA at 8 bits, and `tRNS`; transparency is
//! composited over a [`Paper`] color. 16-bit, interlaced and non-256×256 images
//! are refused at the header, before any data is inflated.
//!
//! The compressed stream inflates into one scratch buffer the size of the
//! whole filtered image (the non-wrapping mode of `miniz_oxide`, so the
//! inflater never has to keep a window of its own). Each row is unfiltered
//! into a two-row buffer, leaving the scratch untouched for later
//! back-references, and converted as soon as it is complete. [`Decoder::feed`]
//! stops after a row budget, so a caller sharing an executor can yield.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::mem::MaybeUninit;

use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::inflate_flags::{
    TINFL_FLAG_HAS_MORE_INPUT, TINFL_FLAG_PARSE_ZLIB_HEADER,
    TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
};
use miniz_oxide::inflate::core::{DecompressorOxide, decompress_with_limit};

use crate::{Missing, TILE_BYTES, TILE_SIZE};

const SIGNATURE: [u8; 8] = *b"\x89PNG\r\n\x1a\n";

/// Bytes in the longest filtered row: a filter byte and 256 RGBA pixels.
const MAX_ROW: usize = TILE_SIZE * 4;

/// Bytes in the inflate scratch: every filtered row of the largest image,
/// plus one byte so a stream with too much data shows itself.
pub const SCRATCH_BYTES: usize = TILE_SIZE * (1 + MAX_ROW) + 1;

/// The color transparent pixels are composited over.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Paper {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

/// What [`Decoder::feed`] stopped for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    /// Every input byte was used; feed the next piece of the file.
    NeedInput,
    /// The row budget ran out; call again with the unconsumed input.
    Yield,
    /// The image is complete; the rest of the file is not needed.
    Done,
}

/// The result of one [`Decoder::feed`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Progress {
    /// Input bytes used. Bytes past this are fed again.
    pub consumed: usize,
    pub status: Status,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Signature,
    ChunkHeader,
    ChunkBody,
    ChunkCrc,
    Done,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Ihdr,
    Plte,
    Trns,
    Idat,
    Iend,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Color {
    Gray,
    Rgb,
    Palette,
    GrayAlpha,
    Rgba,
}

/// A resumable PNG decoder. Build one and reuse it for every tile.
pub struct Decoder {
    inflater: Box<DecompressorOxide>,
    /// Filtered rows as inflated; never modified, since later matches copy
    /// from it.
    scratch: Vec<u8>,
    /// Two unfiltered rows: the current one and the one above it.
    rows: Vec<u8>,
    paper: Paper,

    phase: Phase,
    /// Bytes of the signature, chunk header or CRC read so far.
    got: usize,
    header: [u8; 8],
    kind: Kind,
    remaining: u32,
    chunks: u32,

    ihdr: [u8; 13],
    plte: [u8; 768],
    plte_len: usize,
    trns: [u8; 256],
    trns_len: usize,

    color: Color,
    depth: u8,
    /// Filtered row length, filter byte included.
    stride: usize,
    /// Bytes per complete pixel for filtering, at least 1.
    filter_bpp: usize,
    /// Pixel lookup for palette and gray: sample → RGB565 over paper.
    lut: [u16; 256],
    /// The RGB `tRNS` key, when there is one.
    rgb_key: Option<[u8; 3]>,
    started_data: bool,

    out_pos: usize,
    rows_done: usize,
    inflated: bool,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    /// A decoder with its inflater and scratch on the heap.
    ///
    /// The inflater (about 10.5 KB) is allocated first and then initialized
    /// through the pointer, so an optimized build never stages it on the
    /// stack.
    pub fn new() -> Self {
        let mut inflater = Box::<DecompressorOxide>::new_uninit();
        // `DecompressorOxide::default` is `#[inline(always)]` and nothing but
        // constant stores, which optimization turns into a fill of the
        // allocation.
        write_default(&mut inflater);
        // SAFETY: `write_default` initialized it.
        let inflater = unsafe { inflater.assume_init() };
        Decoder {
            inflater,
            scratch: vec![0; SCRATCH_BYTES],
            rows: vec![0; 2 * MAX_ROW],
            paper: Paper { r: 0, g: 0, b: 0 },
            phase: Phase::Done,
            got: 0,
            header: [0; 8],
            kind: Kind::Other,
            remaining: 0,
            chunks: 0,
            ihdr: [0; 13],
            plte: [0; 768],
            plte_len: 0,
            trns: [0; 256],
            trns_len: 0,
            color: Color::Gray,
            depth: 8,
            stride: 0,
            filter_bpp: 1,
            lut: [0; 256],
            rgb_key: None,
            started_data: false,
            out_pos: 0,
            rows_done: 0,
            inflated: false,
        }
    }

    /// Start a new tile, compositing transparency over `paper`.
    pub fn start(&mut self, paper: Paper) {
        self.inflater.init();
        self.paper = paper;
        self.phase = Phase::Signature;
        self.got = 0;
        self.kind = Kind::Other;
        self.remaining = 0;
        self.chunks = 0;
        self.plte_len = 0;
        self.trns_len = 0;
        self.rgb_key = None;
        self.started_data = false;
        self.out_pos = 0;
        self.rows_done = 0;
        self.inflated = false;
        // Row 0 is unfiltered against a row of zeros.
        self.rows.fill(0);
    }

    /// Rows of the current tile written so far.
    pub fn rows_done(&self) -> usize {
        self.rows_done
    }

    /// Whether the current tile is complete.
    pub fn is_done(&self) -> bool {
        self.phase == Phase::Done && self.rows_done == TILE_SIZE
    }

    /// The file ended: the tile is complete, or it is [`Missing::Truncated`].
    pub fn finish(&self) -> Result<(), Missing> {
        if self.is_done() {
            Ok(())
        } else {
            Err(Missing::Truncated)
        }
    }

    /// Decode from the next piece of the file into `out` (at least
    /// [`TILE_BYTES`]), converting at most `row_budget` rows (at least one)
    /// before returning [`Status::Yield`].
    ///
    /// Rows already written stay in `out`; the rest of `out` is left as it was.
    pub fn feed(
        &mut self,
        input: &[u8],
        out: &mut [u8],
        row_budget: usize,
    ) -> Result<Progress, Missing> {
        assert!(out.len() >= TILE_BYTES, "tile output is too small");
        let mut budget = row_budget.max(1);
        let mut pos = 0;
        loop {
            if self.phase == Phase::Done {
                return Ok(Progress {
                    consumed: pos,
                    status: Status::Done,
                });
            }
            if pos == input.len() {
                return Ok(Progress {
                    consumed: pos,
                    status: Status::NeedInput,
                });
            }
            let avail = &input[pos..];
            match self.phase {
                Phase::Signature => {
                    let n = avail.len().min(SIGNATURE.len() - self.got);
                    if avail[..n] != SIGNATURE[self.got..self.got + n] {
                        return Err(Missing::NotPng);
                    }
                    self.got += n;
                    pos += n;
                    if self.got == SIGNATURE.len() {
                        self.got = 0;
                        self.phase = Phase::ChunkHeader;
                    }
                }
                Phase::ChunkHeader => {
                    let n = avail.len().min(8 - self.got);
                    self.header[self.got..self.got + n].copy_from_slice(&avail[..n]);
                    self.got += n;
                    pos += n;
                    if self.got == 8 {
                        self.got = 0;
                        self.begin_chunk()?;
                    }
                }
                Phase::ChunkBody => {
                    let n = avail.len().min(self.remaining as usize);
                    let used = match self.kind {
                        Kind::Idat => {
                            let (used, yielded) = self.inflate(&avail[..n], out, &mut budget)?;
                            self.remaining -= used as u32;
                            pos += used;
                            if self.remaining == 0 {
                                self.phase = Phase::ChunkCrc;
                            }
                            if self.rows_done == TILE_SIZE && self.inflated {
                                self.phase = Phase::Done;
                                continue;
                            }
                            if yielded {
                                return Ok(Progress {
                                    consumed: pos,
                                    status: Status::Yield,
                                });
                            }
                            continue;
                        }
                        Kind::Ihdr => {
                            let at = 13 - self.remaining as usize;
                            self.ihdr[at..at + n].copy_from_slice(&avail[..n]);
                            n
                        }
                        Kind::Plte => {
                            self.plte[self.plte_len..self.plte_len + n]
                                .copy_from_slice(&avail[..n]);
                            self.plte_len += n;
                            n
                        }
                        Kind::Trns => {
                            self.trns[self.trns_len..self.trns_len + n]
                                .copy_from_slice(&avail[..n]);
                            self.trns_len += n;
                            n
                        }
                        Kind::Iend | Kind::Other => n,
                    };
                    self.remaining -= used as u32;
                    pos += used;
                    if self.remaining == 0 {
                        self.end_chunk()?;
                    }
                }
                Phase::ChunkCrc => {
                    // CRCs are not checked: the zlib Adler-32 covers the
                    // image data, and a damaged palette only miscolors.
                    let n = avail.len().min(4 - self.got);
                    self.got += n;
                    pos += n;
                    if self.got == 4 {
                        self.got = 0;
                        self.phase = Phase::ChunkHeader;
                    }
                }
                Phase::Done => unreachable!(),
            }
        }
    }

    fn begin_chunk(&mut self) -> Result<(), Missing> {
        let len = u32::from_be_bytes([
            self.header[0],
            self.header[1],
            self.header[2],
            self.header[3],
        ]);
        let kind = match &self.header[4..8] {
            b"IHDR" => Kind::Ihdr,
            b"PLTE" => Kind::Plte,
            b"tRNS" => Kind::Trns,
            b"IDAT" => Kind::Idat,
            b"IEND" => Kind::Iend,
            _ => Kind::Other,
        };
        if len > 0x7FFF_FFFF || (self.chunks == 0) != (kind == Kind::Ihdr) {
            return Err(Missing::Corrupt);
        }
        let fits = match kind {
            Kind::Ihdr => len == 13,
            Kind::Plte => {
                len.is_multiple_of(3)
                    && self.plte_len + len as usize <= self.plte.len()
                    && !self.started_data
            }
            Kind::Trns => self.trns_len + len as usize <= self.trns.len() && !self.started_data,
            _ => true,
        };
        if !fits {
            return Err(Missing::Corrupt);
        }
        if kind == Kind::Idat && !self.started_data {
            self.prepare_data()?;
        }
        if kind == Kind::Iend {
            // A complete image is done before its IEND.
            return Err(Missing::Corrupt);
        }
        self.chunks += 1;
        self.kind = kind;
        self.remaining = len;
        self.phase = Phase::ChunkBody;
        if len == 0 {
            self.end_chunk()?;
        }
        Ok(())
    }

    fn end_chunk(&mut self) -> Result<(), Missing> {
        if self.kind == Kind::Ihdr {
            self.read_header()?;
        }
        self.phase = Phase::ChunkCrc;
        Ok(())
    }

    fn read_header(&mut self) -> Result<(), Missing> {
        let h = &self.ihdr;
        let width = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
        let height = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
        let (depth, color, compression, filter, interlace) = (h[8], h[9], h[10], h[11], h[12]);
        let (color, depths): (Color, &[u8]) = match color {
            0 => (Color::Gray, &[1, 2, 4, 8, 16]),
            2 => (Color::Rgb, &[8, 16]),
            3 => (Color::Palette, &[1, 2, 4, 8]),
            4 => (Color::GrayAlpha, &[8, 16]),
            6 => (Color::Rgba, &[8, 16]),
            _ => return Err(Missing::Corrupt),
        };
        if !depths.contains(&depth) || compression != 0 || filter != 0 || interlace > 1 {
            return Err(Missing::Corrupt);
        }
        if width as usize != TILE_SIZE || height as usize != TILE_SIZE {
            return Err(Missing::WrongSize);
        }
        if depth == 16 {
            return Err(Missing::SixteenBit);
        }
        if interlace != 0 {
            return Err(Missing::Interlaced);
        }
        let channels = match color {
            Color::Gray | Color::Palette => 1,
            Color::GrayAlpha => 2,
            Color::Rgb => 3,
            Color::Rgba => 4,
        };
        let bits = channels * depth as usize;
        self.color = color;
        self.depth = depth;
        self.stride = 1 + (TILE_SIZE * bits).div_ceil(8);
        self.filter_bpp = (bits / 8).max(1);
        Ok(())
    }

    /// Ready the pixel conversion once the chunks before the data are in.
    fn prepare_data(&mut self) -> Result<(), Missing> {
        self.started_data = true;
        let paper = self.paper;
        match self.color {
            Color::Palette => {
                if self.plte_len == 0 {
                    return Err(Missing::Corrupt);
                }
                let entries = self.plte_len / 3;
                for (i, slot) in self.lut.iter_mut().enumerate() {
                    *slot = if i < entries {
                        let a = if i < self.trns_len { self.trns[i] } else { 255 };
                        let p = &self.plte[i * 3..i * 3 + 3];
                        over(p[0], p[1], p[2], a, paper)
                    } else {
                        // Out of range of the palette: opaque black.
                        0
                    };
                }
            }
            Color::Gray => {
                let max = (1u16 << self.depth) - 1;
                let key =
                    (self.trns_len == 2).then(|| u16::from_be_bytes([self.trns[0], self.trns[1]]));
                for v in 0..=max {
                    let g = (v as u32 * 255 / max as u32) as u8;
                    self.lut[v as usize] = if key == Some(v) {
                        rgb565(paper.r, paper.g, paper.b)
                    } else {
                        rgb565(g, g, g)
                    };
                }
            }
            Color::Rgb => {
                if self.trns_len == 6 {
                    let t = &self.trns;
                    // An 8-bit image's key is in the low byte of each sample;
                    // a key with a high byte matches nothing.
                    if t[0] == 0 && t[2] == 0 && t[4] == 0 {
                        self.rgb_key = Some([t[1], t[3], t[5]]);
                    }
                }
            }
            Color::GrayAlpha | Color::Rgba => {}
        }
        Ok(())
    }

    /// Inflate IDAT bytes and convert the rows they complete. Returns the
    /// input used and whether the row budget ran out.
    fn inflate(
        &mut self,
        data: &[u8],
        out: &mut [u8],
        budget: &mut usize,
    ) -> Result<(usize, bool), Missing> {
        let total = self.stride * TILE_SIZE;
        let mut used = 0;
        loop {
            self.convert_rows(out, budget)?;
            if self.inflated {
                if self.rows_done == TILE_SIZE {
                    // Anything after the stream ends is not needed.
                    return Ok((data.len(), false));
                }
                if *budget == 0 {
                    return Ok((used, true));
                }
                continue;
            }
            if *budget == 0 {
                return Ok((used, true));
            }
            if used == data.len() {
                return Ok((used, false));
            }
            // Inflate no more than the rows this call may still convert. On
            // the last stretch, allow the spare byte so excess data shows.
            let rows_end = self.rows_done + *budget;
            let limit = if rows_end >= TILE_SIZE {
                total + 1
            } else {
                rows_end * self.stride
            };
            let (status, consumed, written) = decompress_with_limit(
                &mut self.inflater,
                &data[used..],
                &mut self.scratch[..total + 1],
                self.out_pos,
                limit - self.out_pos,
                TINFL_FLAG_PARSE_ZLIB_HEADER
                    | TINFL_FLAG_HAS_MORE_INPUT
                    | TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
            );
            used += consumed;
            self.out_pos += written;
            if self.out_pos > total {
                return Err(Missing::Corrupt);
            }
            match status {
                TINFLStatus::Done => {
                    if self.out_pos != total {
                        return Err(Missing::Corrupt);
                    }
                    self.inflated = true;
                }
                TINFLStatus::NeedsMoreInput | TINFLStatus::HasMoreOutput => {}
                _ => return Err(Missing::Corrupt),
            }
        }
    }

    /// Unfilter and convert every complete row, within the budget.
    fn convert_rows(&mut self, out: &mut [u8], budget: &mut usize) -> Result<(), Missing> {
        while *budget > 0
            && self.rows_done < TILE_SIZE
            && self.out_pos >= (self.rows_done + 1) * self.stride
        {
            self.convert_row(out)?;
            self.rows_done += 1;
            *budget -= 1;
        }
        Ok(())
    }

    fn convert_row(&mut self, out: &mut [u8]) -> Result<(), Missing> {
        let y = self.rows_done;
        let len = self.stride - 1;
        let raw = &self.scratch[y * self.stride..(y + 1) * self.stride];
        let (a, b) = self.rows.split_at_mut(MAX_ROW);
        let (cur, prev) = if y.is_multiple_of(2) { (a, b) } else { (b, a) };
        let cur = &mut cur[..len];
        unfilter(raw[0], &raw[1..], cur, &prev[..len], self.filter_bpp)?;

        let line = &mut out[y * TILE_SIZE * 2..(y + 1) * TILE_SIZE * 2];
        let paper = self.paper;
        match self.color {
            Color::Palette | Color::Gray => {
                let d = self.depth as usize;
                if d == 8 {
                    for (px, &v) in line.chunks_exact_mut(2).zip(cur.iter()) {
                        px.copy_from_slice(&self.lut[v as usize].to_be_bytes());
                    }
                } else {
                    let mask = (1u8 << d) - 1;
                    for (i, px) in line.chunks_exact_mut(2).enumerate() {
                        let bit = i * d;
                        let v = (cur[bit / 8] >> (8 - d - bit % 8)) & mask;
                        px.copy_from_slice(&self.lut[v as usize].to_be_bytes());
                    }
                }
            }
            Color::GrayAlpha => {
                for (px, s) in line.chunks_exact_mut(2).zip(cur.chunks_exact(2)) {
                    px.copy_from_slice(&over(s[0], s[0], s[0], s[1], paper).to_be_bytes());
                }
            }
            Color::Rgb => {
                let key = self.rgb_key;
                for (px, s) in line.chunks_exact_mut(2).zip(cur.chunks_exact(3)) {
                    let c = if key == Some([s[0], s[1], s[2]]) {
                        rgb565(paper.r, paper.g, paper.b)
                    } else {
                        rgb565(s[0], s[1], s[2])
                    };
                    px.copy_from_slice(&c.to_be_bytes());
                }
            }
            Color::Rgba => {
                for (px, s) in line.chunks_exact_mut(2).zip(cur.chunks_exact(4)) {
                    px.copy_from_slice(&over(s[0], s[1], s[2], s[3], paper).to_be_bytes());
                }
            }
        }
        Ok(())
    }
}

#[inline(always)]
fn write_default(slot: &mut MaybeUninit<DecompressorOxide>) {
    slot.write(DecompressorOxide::default());
}

/// Undo one row's filter. `prev` is the unfiltered row above (zeros for the
/// first row).
fn unfilter(kind: u8, raw: &[u8], cur: &mut [u8], prev: &[u8], bpp: usize) -> Result<(), Missing> {
    match kind {
        0 => cur.copy_from_slice(raw),
        1 => {
            cur[..bpp].copy_from_slice(&raw[..bpp]);
            for i in bpp..cur.len() {
                cur[i] = raw[i].wrapping_add(cur[i - bpp]);
            }
        }
        2 => {
            for i in 0..cur.len() {
                cur[i] = raw[i].wrapping_add(prev[i]);
            }
        }
        3 => {
            for i in 0..bpp {
                cur[i] = raw[i].wrapping_add(prev[i] / 2);
            }
            for i in bpp..cur.len() {
                let avg = ((cur[i - bpp] as u16 + prev[i] as u16) / 2) as u8;
                cur[i] = raw[i].wrapping_add(avg);
            }
        }
        4 => {
            for i in 0..bpp {
                // With a and c zero, Paeth picks b.
                cur[i] = raw[i].wrapping_add(prev[i]);
            }
            for i in bpp..cur.len() {
                let p = paeth(cur[i - bpp], prev[i], prev[i - bpp]);
                cur[i] = raw[i].wrapping_add(p);
            }
        }
        _ => return Err(Missing::Corrupt),
    }
    Ok(())
}

#[inline(always)]
fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = a as i16 + b as i16 - c as i16;
    let pa = (p - a as i16).abs();
    let pb = (p - b as i16).abs();
    let pc = (p - c as i16).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// Pack 8-bit channels as RGB565.
#[inline(always)]
pub fn rgb565(r: u8, g: u8, b: u8) -> u16 {
    ((r as u16 >> 3) << 11) | ((g as u16 >> 2) << 5) | (b as u16 >> 3)
}

/// Blend one channel of `fg` with alpha `a` over `bg`, rounded.
#[inline(always)]
pub fn blend(fg: u8, bg: u8, a: u8) -> u8 {
    let a = a as u32;
    ((fg as u32 * a + bg as u32 * (255 - a) + 127) / 255) as u8
}

/// A color with alpha over the paper, as RGB565.
#[inline(always)]
fn over(r: u8, g: u8, b: u8, a: u8, paper: Paper) -> u16 {
    match a {
        255 => rgb565(r, g, b),
        0 => rgb565(paper.r, paper.g, paper.b),
        _ => rgb565(
            blend(r, paper.r, a),
            blend(g, paper.g, a),
            blend(b, paper.b, a),
        ),
    }
}
