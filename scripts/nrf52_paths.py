"""Generate compact, unambiguous Rust source paths for nRF52 panic records."""

from __future__ import annotations

from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

TARGET = "thumbv7em-none-eabihf"


def source_prefixes(metadata, boards):
    """Use one map for all boards so Cargo can reuse compiled dependencies."""
    root = Path(metadata["workspace_root"])
    packages = {p["id"]: p for p in metadata["packages"]}
    graph = {n["id"]: n["dependencies"] for n in metadata["resolve"]["nodes"]}
    images = {"firmware-" + board for board in boards}
    pending = [key for key, p in packages.items() if p["name"] in images]
    used = set()
    while pending:
        key = pending.pop()
        if key not in used:
            used.add(key)
            pending.extend(graph[key])

    counts = Counter(packages[key]["name"] for key in used)
    prefixes = {}
    for key in used:
        package = packages[key]
        name = package["name"]
        src = Path(package["manifest_path"]).parent / "src"
        label = name if counts[name] == 1 else name + "-" + package["version"]
        # rustc names workspace files relative to the workspace root.
        if src.is_relative_to(root):
            src = src.relative_to(root)
            if label.startswith("umsh-"):
                label = "u/" + label[5:]
        prefixes[str(src)] = label
    if len(set(prefixes.values())) != len(prefixes):
        raise ValueError("ambiguous crate names in nRF52 source map")

    # All five manifests point at the same binary entry point.
    for board in boards:
        prefixes[f"firmware/{board}/../nrf52-tracker/src"] = "nrf52"
    return prefixes


def main():
    metadata = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--format-version=1", "--filter-platform", TARGET,
    ]))
    cargo = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
    # Keep the home directory out of paths outside a crate's src tree.
    # rustc applies the last matching prefix, so put specific rules last.
    roots = [
        *sorted((cargo / "registry/src").glob("*/")),
        cargo / "git/checkouts",
        sysroot / "lib/rustlib/src/rust",
    ]
    flags = [f"--remap-path-prefix={path}/=" for path in roots]
    prefixes = source_prefixes(metadata, sys.argv[1:])
    flags.extend(f"--remap-path-prefix={src}={label}" for src, label in sorted(prefixes.items()))

    # Publish the complete file at once, including for concurrent make invocations.
    out = Path("target/nrf52-paths.toml")
    out.parent.mkdir(exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=out.parent, mode="w", encoding="utf-8", delete=False) as tmp:
        print(f"[target.{TARGET}]", file=tmp)
        print("rustflags =", json.dumps(flags, ensure_ascii=False, indent=2), file=tmp)
    os.replace(tmp.name, out)


if __name__ == "__main__":
    main()
