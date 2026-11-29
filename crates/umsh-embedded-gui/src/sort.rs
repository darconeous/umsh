//! One small sort for the whole engine.
//!
//! Each `slice::sort*` call instantiates its own copy of the standard
//! library's sort, several kilobytes apiece. The engine's sorts all fit a
//! `u64` key (two `u32`s, the more significant first), so they share this
//! heapsort instead.

/// Two `u32`s as one key that orders as the pair `(high, low)` does.
pub(crate) const fn pair(high: u32, low: u32) -> u64 {
    ((high as u64) << 32) | low as u64
}

/// The pair a [`pair`] key was made from.
pub(crate) const fn unpair(key: u64) -> (u32, u32) {
    ((key >> 32) as u32, key as u32)
}

/// Sorts `keys` ascending. Not stable: make keys unique where order among
/// equals matters.
#[inline(never)]
pub(crate) fn sort(keys: &mut [u64]) {
    let len = keys.len();
    for start in (0..len / 2).rev() {
        sift_down(keys, start, len);
    }
    for end in (1..len).rev() {
        keys.swap(0, end);
        sift_down(keys, 0, end);
    }
}

fn sift_down(keys: &mut [u64], mut root: usize, end: usize) {
    loop {
        let mut child = 2 * root + 1;
        if child >= end {
            return;
        }
        if child + 1 < end && keys[child] < keys[child + 1] {
            child += 1;
        }
        if keys[root] >= keys[child] {
            return;
        }
        keys.swap(root, child);
        root = child;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn sorts_like_the_standard_library() {
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        for len in 0..70 {
            let mut keys: Vec<u64> = (0..len)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    // Few distinct values, so equal keys are common.
                    seed % 23
                })
                .collect();
            let mut expected = keys.clone();
            expected.sort_unstable();
            sort(&mut keys);
            assert_eq!(keys, expected, "{len} keys");
        }
    }

    #[test]
    fn pairs_order_as_tuples() {
        assert!(pair(1, 0) > pair(0, u32::MAX));
        assert!(pair(2, 3) < pair(2, 4));
        assert_eq!(unpair(pair(7, u32::MAX)), (7, u32::MAX));
    }
}
