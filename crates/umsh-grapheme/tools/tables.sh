#!/bin/sh
# Run from any directory with the path to the unpacked, pinned Cargo source.
set -eu
upstream=$(cd "${1:?usage: tables.sh path-to-unicode-segmentation [--write]}" && pwd)
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rustc --edition=2018 --crate-type=lib --crate-name upstream_tables -O \
    "$upstream/src/tables.rs" --out-dir "$tmp"
rustc --edition=2018 --crate-type=lib --crate-name vectors \
    "$upstream/tests/testdata/mod.rs" --out-dir "$tmp"
rustc --edition=2024 -O tools/pack.rs --extern upstream_tables -L "$tmp" -o "$tmp/pack"
"$tmp/pack" > "$tmp/ranges.rs"
patch -s -F 0 -o "$tmp/grapheme.rs" "$upstream/src/grapheme.rs" < tools/checked-slices.patch
if [ "${2:-}" = --write ]; then
    cp "$tmp/ranges.rs" src/ranges.rs
    cp "$tmp/grapheme.rs" "$upstream"/LICENSE-* "$upstream/COPYRIGHT" src/upstream/
fi
cmp "$tmp/ranges.rs" src/ranges.rs
for name in COPYRIGHT LICENSE-APACHE LICENSE-MIT; do
    cmp "$upstream/$name" "src/upstream/$name"
done
cmp "$tmp/grapheme.rs" src/upstream/grapheme.rs
rustc --edition=2024 -O tools/check.rs --extern upstream_tables --extern vectors \
    -L "$tmp" -o "$tmp/check"
"$tmp/check"
