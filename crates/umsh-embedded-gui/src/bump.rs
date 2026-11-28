//! The frame's bump arena: text and handler captures, copied in as a frame
//! is built and freed all at once when the frame is dropped.
//!
//! Chunks never move once allocated, so a pointer into one stays good for
//! as long as the arena is not [`reset`](Bump::reset). Nothing put here is
//! ever dropped: only `Copy` values and bytes go in.

use alloc::alloc::{Layout, alloc, dealloc};
use alloc::vec::Vec;
use core::ptr::NonNull;

/// Every chunk is aligned to this; nothing more strictly aligned goes in.
pub(crate) const ALIGN: usize = 16;

struct Chunk {
    ptr: NonNull<u8>,
    size: usize,
}

pub(crate) struct Bump {
    chunks: Vec<Chunk>,
    /// Bytes used in the last chunk.
    used: usize,
    /// The size of the first chunk, and the least any later one has.
    chunk_size: usize,
}

// The arena owns its chunks outright; the pointers are never shared outside
// a frame that is itself owned by one engine.
unsafe impl Send for Bump {}

impl Bump {
    pub(crate) const fn new(chunk_size: usize) -> Self {
        Self {
            chunks: Vec::new(),
            used: 0,
            chunk_size,
        }
    }

    /// Bytes taken from the arena since the last reset: what was handed
    /// out, with the padding that aligned it and the space left at the end
    /// of each chunk but the last. One chunk this size holds them all.
    pub(crate) fn footprint(&self) -> usize {
        match self.chunks.split_last() {
            Some((_, earlier)) => earlier.iter().map(|c| c.size).sum::<usize>() + self.used,
            None => 0,
        }
    }

    /// Frees everything but the first chunk, which is kept for the next
    /// frame. Where the frame took more than the first chunk, that chunk
    /// is traded for one that holds the whole frame, so that a frame like
    /// it allocates nothing more; if none can be had, the first stays.
    pub(crate) fn reset(&mut self) {
        let needed = self.footprint();
        while self.chunks.len() > 1 {
            let chunk = self.chunks.pop().unwrap();
            // SAFETY: allocated in `grow` with this layout.
            unsafe { dealloc(chunk.ptr.as_ptr(), Self::layout(chunk.size)) };
        }
        self.used = 0;
        let Some(first) = self.chunks.first() else {
            return;
        };
        if needed <= first.size {
            return;
        }
        let old = self.chunks.pop().unwrap();
        if self.grow(needed).is_some() {
            // SAFETY: allocated in `grow` with this layout.
            unsafe { dealloc(old.ptr.as_ptr(), Self::layout(old.size)) };
            self.chunk_size = self.chunks[0].size;
        } else {
            self.chunks.push(old);
        }
    }

    /// The layout a stored chunk was allocated with: `grow` checked it.
    fn layout(size: usize) -> Layout {
        Layout::from_size_align(size, ALIGN).unwrap()
    }

    /// `len` bytes aligned to `align`, or `None` where no memory could be
    /// had. `align` is at most [`ALIGN`].
    pub(crate) fn alloc(&mut self, len: usize, align: usize) -> Option<NonNull<u8>> {
        debug_assert!(align <= ALIGN && align.is_power_of_two());
        if len == 0 {
            // A dangling, aligned pointer: never read through for a ZST.
            return NonNull::new(core::ptr::without_provenance_mut(align));
        }
        if let Some(last) = self.chunks.last() {
            let start = self.used.next_multiple_of(align);
            if let Some(end) = start.checked_add(len)
                && end <= last.size
            {
                self.used = end;
                // SAFETY: within the chunk.
                return Some(unsafe { last.ptr.add(start) });
            }
        }
        self.grow(len)?;
        let last = self.chunks.last()?;
        self.used = len;
        Some(last.ptr)
    }

    /// Adds a chunk of at least `at_least` bytes, or `None` where no layout
    /// that size exists or no memory could be had.
    fn grow(&mut self, at_least: usize) -> Option<()> {
        let size = self
            .chunk_size
            .max(at_least)
            .max(ALIGN)
            .checked_next_multiple_of(ALIGN)?;
        let layout = Layout::from_size_align(size, ALIGN).ok()?;
        // SAFETY: the layout has a nonzero size.
        let ptr = NonNull::new(unsafe { alloc(layout) })?;
        self.chunks.push(Chunk { ptr, size });
        Some(())
    }

    /// Copies `bytes` in.
    pub(crate) fn copy_bytes(&mut self, bytes: &[u8]) -> Option<NonNull<u8>> {
        let ptr = self.alloc(bytes.len(), 1)?;
        // SAFETY: freshly allocated, `bytes.len()` long, not overlapping.
        unsafe {
            ptr.as_ptr()
                .copy_from_nonoverlapping(bytes.as_ptr(), bytes.len())
        };
        Some(ptr)
    }

    /// Moves `value` in. `T` is `Copy`, so it never needs dropping.
    /// A `T` aligned more strictly than [`ALIGN`] does not compile.
    pub(crate) fn put<T: Copy>(&mut self, value: T) -> Option<NonNull<T>> {
        const {
            assert!(
                align_of::<T>() <= ALIGN,
                "captured value too strictly aligned"
            );
        }
        let ptr = self.alloc(size_of::<T>(), align_of::<T>())?.cast::<T>();
        // SAFETY: freshly allocated for a `T`.
        unsafe { ptr.as_ptr().write(value) };
        Some(ptr)
    }
}

impl Drop for Bump {
    fn drop(&mut self) {
        for chunk in self.chunks.drain(..) {
            // SAFETY: allocated in `grow` with this layout.
            unsafe { dealloc(chunk.ptr.as_ptr(), Self::layout(chunk.size)) };
        }
    }
}

/// Text kept in a frame: bytes in its arena, or a string with no end.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Str {
    ptr: NonNull<u8>,
    len: usize,
}

impl Str {
    pub(crate) const EMPTY: Self = Self {
        ptr: NonNull::dangling(),
        len: 0,
    };

    pub(crate) const fn from_static(text: &'static str) -> Self {
        Self {
            // SAFETY: a str's pointer is never null.
            ptr: unsafe { NonNull::new_unchecked(text.as_ptr().cast_mut()) },
            len: text.len(),
        }
    }

    /// # Safety
    ///
    /// `ptr` must hold `len` bytes of UTF-8 for as long as the `Str` is
    /// read.
    pub(crate) const unsafe fn from_raw(ptr: NonNull<u8>, len: usize) -> Self {
        Self { ptr, len }
    }

    /// # Safety
    ///
    /// The arena it was copied into must not have been reset or dropped.
    pub(crate) unsafe fn get<'a>(self) -> &'a str {
        // SAFETY: as the caller promises; the bytes were copied from a str.
        unsafe {
            core::str::from_utf8_unchecked(core::slice::from_raw_parts(self.ptr.as_ptr(), self.len))
        }
    }

    pub(crate) const fn len(self) -> usize {
        self.len
    }
}

/// A `fmt::Write` that formats straight into a [`Bump`], growing the one
/// string as it goes when it is the arena's last allocation.
pub(crate) struct BumpWriter<'a> {
    bump: &'a mut Bump,
    start: Option<NonNull<u8>>,
    len: usize,
    failed: bool,
}

impl<'a> BumpWriter<'a> {
    pub(crate) fn new(bump: &'a mut Bump) -> Self {
        Self {
            bump,
            start: None,
            len: 0,
            failed: false,
        }
    }

    /// What was written, or `None` where memory ran out.
    pub(crate) fn finish(self) -> Option<Str> {
        if self.failed {
            return None;
        }
        Some(match self.start {
            // SAFETY: `len` bytes of UTF-8 were written from `start`.
            Some(start) => unsafe { Str::from_raw(start, self.len) },
            None => Str::EMPTY,
        })
    }
}

impl core::fmt::Write for BumpWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if self.failed || s.is_empty() {
            return Ok(());
        }
        // Extend in place where the string is the last thing in its chunk
        // and the chunk has room.
        if let (Some(start), Some(last)) = (self.start, self.bump.chunks.last()) {
            let end = self.bump.used;
            // SAFETY: both within the same chunk when the string is last.
            let is_last = unsafe { start.add(self.len) } == unsafe { last.ptr.add(end) };
            if is_last && end + s.len() <= last.size {
                // SAFETY: within the chunk, after the string.
                unsafe {
                    last.ptr
                        .add(end)
                        .as_ptr()
                        .copy_from_nonoverlapping(s.as_ptr(), s.len());
                }
                self.bump.used += s.len();
                self.len += s.len();
                return Ok(());
            }
        }
        // Otherwise move what there is, and the new piece, somewhere with
        // room for both.
        let Some(new) = self.bump.alloc(self.len + s.len(), 1) else {
            self.failed = true;
            return Ok(());
        };
        // SAFETY: `new` holds `len + s.len()` bytes; the old string is in an
        // earlier allocation, which never overlaps a fresh one.
        unsafe {
            if let Some(start) = self.start {
                new.as_ptr()
                    .copy_from_nonoverlapping(start.as_ptr(), self.len);
            }
            new.as_ptr()
                .add(self.len)
                .copy_from_nonoverlapping(s.as_ptr(), s.len());
        }
        self.start = Some(new);
        self.len += s.len();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt::Write;

    #[test]
    fn strings_survive_growth() {
        let mut bump = Bump::new(32);
        let mut kept = Vec::new();
        for i in 0..100 {
            let mut w = BumpWriter::new(&mut bump);
            write!(w, "row {i} of many, many rows").unwrap();
            kept.push((i, w.finish().unwrap()));
        }
        for (i, s) in kept {
            assert_eq!(
                unsafe { s.get() },
                alloc::format!("row {i} of many, many rows")
            );
        }
    }

    #[test]
    fn sizes_past_any_layout_are_refused() {
        for chunk_size in [usize::MAX, usize::MAX - 15, isize::MAX as usize + 1] {
            let mut bump = Bump::new(chunk_size);
            assert!(bump.copy_bytes(b"value").is_none());
            assert!(bump.put(7u64).is_none());
        }
        let mut bump = Bump::new(64);
        bump.copy_bytes(b"x").unwrap();
        assert!(bump.alloc(usize::MAX, 1).is_none());
        assert!(bump.alloc(usize::MAX - 8, 1).is_none());
        assert_eq!(unsafe { *bump.put(7u8).unwrap().as_ptr() }, 7);
    }

    #[test]
    fn the_footprint_counts_padding_and_the_ends_of_chunks() {
        let mut bump = Bump::new(32);
        assert_eq!(bump.footprint(), 0);
        bump.copy_bytes(b"x").unwrap();
        bump.put(7u64).unwrap();
        assert_eq!(bump.footprint(), 16);
        // Past the first chunk: its last 16 bytes are left behind.
        bump.copy_bytes(&[0; 20]).unwrap();
        assert_eq!(bump.chunks.len(), 2);
        assert_eq!(bump.footprint(), 32 + 20);
        bump.reset();
        assert_eq!(bump.footprint(), 0);
    }

    #[test]
    fn a_frame_that_outgrew_the_arena_fits_the_next_time() {
        let frame = |bump: &mut Bump| {
            for i in 0..10u8 {
                bump.copy_bytes(&[i; 7]).unwrap();
                bump.put(u32::from(i)).unwrap();
            }
            bump.chunks.len()
        };
        let mut bump = Bump::new(32);
        assert!(frame(&mut bump) > 1);
        let needed = bump.footprint();
        bump.reset();
        assert_eq!(bump.chunks.len(), 1);
        assert!(bump.chunks[0].size >= needed);
        assert_eq!(frame(&mut bump), 1);
        // A frame that fits keeps the chunk it has.
        let size = bump.chunks[0].size;
        bump.reset();
        bump.copy_bytes(b"small").unwrap();
        bump.reset();
        assert_eq!((bump.chunks.len(), bump.chunks[0].size), (1, size));
    }

    #[test]
    fn values_are_aligned() {
        let mut bump = Bump::new(64);
        bump.copy_bytes(b"x").unwrap();
        let p = bump.put(7u64).unwrap();
        assert_eq!(p.as_ptr() as usize % align_of::<u64>(), 0);
        assert_eq!(unsafe { *p.as_ptr() }, 7);
    }
}
