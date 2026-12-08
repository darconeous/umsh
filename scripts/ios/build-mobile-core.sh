#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
build_root="$repo_root/target/ios-mobile-core"
generated_dir="$build_root/generated"
headers_dir="$build_root/headers"
artifact_dir="$repo_root/packages/UMSHMobileCore/Artifacts"
swift_dir="$repo_root/packages/UMSHMobileCore/Sources/UMSHMobileCore"

rm -rf "$generated_dir" "$headers_dir"
mkdir -p "$generated_dir" "$headers_dir" "$artifact_dir" "$swift_dir"

CARGO_TARGET_DIR="$build_root/host" cargo build \
    --manifest-path "$repo_root/Cargo.toml" \
    --release \
    -p umsh-mobile-core

cargo run \
    --manifest-path "$repo_root/Cargo.toml" \
    -p umsh-uniffi-bindgen \
    -- generate \
    --library "$build_root/host/release/libumsh_mobile_core.dylib" \
    --language swift \
    --out-dir "$generated_dir"

cp "$generated_dir/UMSHMobileCoreFFI.h" "$headers_dir/"
cp "$generated_dir/UMSHMobileCoreFFI.modulemap" "$headers_dir/module.modulemap"
# UniFFI's Swift template emits trailing spaces on some declaration lines.
# Normalize them so regenerated bindings remain repository-clean.
sed 's/[[:space:]]*$//' "$generated_dir/UMSHMobileCore.swift" > "$generated_dir/UMSHMobileCore.normalized.swift"

CARGO_TARGET_DIR="$build_root/rust" cargo build \
    --manifest-path "$repo_root/Cargo.toml" \
    --release \
    -p umsh-mobile-core \
    --target aarch64-apple-ios

CARGO_TARGET_DIR="$build_root/rust" cargo build \
    --manifest-path "$repo_root/Cargo.toml" \
    --release \
    -p umsh-mobile-core \
    --target aarch64-apple-ios-sim

# Assemble the xcframework outside the package, then rename it into place.
# Xcode re-resolves a local package whenever its files change; resolving
# while the binary target is missing or half-copied leaves it reporting
# "Missing package product" until its package caches are reset.
staged="$build_root/UMSHMobileCoreFFI.xcframework"
retired="$build_root/UMSHMobileCoreFFI.xcframework.old"
rm -rf "$staged" "$retired"
device_slice="$staged/ios-arm64"
simulator_slice="$staged/ios-arm64-simulator"
mkdir -p "$device_slice/Headers" "$simulator_slice/Headers"
cp "$build_root/rust/aarch64-apple-ios/release/libumsh_mobile_core.a" "$device_slice/"
cp "$build_root/rust/aarch64-apple-ios-sim/release/libumsh_mobile_core.a" "$simulator_slice/"
cp "$headers_dir/UMSHMobileCoreFFI.h" "$headers_dir/module.modulemap" "$device_slice/Headers/"
cp "$headers_dir/UMSHMobileCoreFFI.h" "$headers_dir/module.modulemap" "$simulator_slice/Headers/"

cp "$repo_root/scripts/ios/UMSHMobileCoreFFI.xcframework.Info.plist" "$staged/Info.plist"
plutil -lint "$staged/Info.plist"

# rename(2) cannot replace a non-empty directory, so the old copy steps
# aside first; the gap between the two renames is a few microseconds.
xcframework="$artifact_dir/UMSHMobileCoreFFI.xcframework"
if [ -e "$xcframework" ]; then
    mv "$xcframework" "$retired"
fi
mv "$staged" "$xcframework"
mv "$generated_dir/UMSHMobileCore.normalized.swift" "$swift_dir/UMSHMobileCore.swift"
rm -rf "$retired"

echo "Built packages/UMSHMobileCore/Artifacts/UMSHMobileCoreFFI.xcframework"
