# Grapheme boundaries

Bare-metal ARM firmware carries the grapheme cursor from
[unicode-segmentation 1.13.3](https://crates.io/crates/unicode-segmentation/1.13.3)
in `src/upstream/` with its copyright and licenses. The cursor reads the
same Unicode 17 properties through `src/tables.rs`. Its table packs short
ranges into four bytes each and computes Hangul syllable classes directly.
Other targets use the published crate. Unit tests run the embedded cursor
alongside the published implementation.

The maintenance tool applies `tools/checked-slices.patch` to the upstream
cursor. Using `str::get` with a fixed panic message preserves UTF-8 and
bounds checks without linking the full string index error formatter.
Review this patch when updating the cursor.

## Updating Unicode

Keep the Cargo pin, cursor and generated data together. Normal builds use
the committed files and require no generation step. From this directory,
point the maintenance tool at an unpacked copy of the pinned Cargo crate.

```sh
sh tools/tables.sh ~/.cargo/registry/src/index.crates.io-*/unicode-segmentation-1.13.3
```

The tool checks the vendored files and regenerates the table in a temporary
directory. It compares the properties and cache bounds for every Unicode
scalar and exercises the upstream grapheme break vectors in both directions.
For an upgrade, review the upstream changes and the Unicode version and
bit-width assumptions in `tools/pack.rs` and `src/tables.rs`. Update the
version in the manifest, generator and these instructions. Pass `--write`
after the source path to replace the cursor, notices and generated ranges.
Run `cargo test -p umsh-grapheme` and rebuild the nRF52 images.
