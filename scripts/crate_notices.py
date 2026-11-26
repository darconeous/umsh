#!/usr/bin/env python3
"""Write the open-source crates a UMSH build ships, by license.

Two lists, each committed and read by its build:

- the communicator images (the default): Device › About › Credits shows
  `crates/umsh-ux-communicator/crates.txt`, read by the firmware build.
  Needs the `esp` toolchain, as building the images does.
- the Android app (`--android`): About UMSH › Open-source licenses shows
  `apps/android/app/src/main/assets/notices/rust-crates.txt`, the crates
  `umsh-mobile-core` links on `aarch64-linux-android`. Needs only Cargo
  (no Android target or NDK), so the Gradle build runs no Python.

Each line is a license expression, a colon, and the crates under it:

    MIT OR Apache-2.0: aead, aes, ...

The crates are what `cargo tree` says each build links (no build scripts,
no proc macros), by name. UMSH's own crates are left out: the UMSH entry
covers them.

usage: crate_notices.py [--android] [--check]

--check exits 1 when the committed list is not what this would write.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class Build:
    """One shipped build: where `cargo tree` runs, for what, and where its list goes."""

    def __init__(self, target, trees, out, make_target):
        self.target = target
        # (directory, extra `cargo tree` arguments) for each image it links.
        self.trees = trees
        self.out = out
        self.make_target = make_target


COMMUNICATOR = Build(
    target="xtensa-esp32s3-none-elf",
    trees=[(ROOT / "firmware-esp32" / "firmware" / image, []) for image in ("tlora-pager", "tdeck")],
    out=ROOT / "crates" / "umsh-ux-communicator" / "crates.txt",
    make_target="crate-notices",
)

# The phones ship arm64 and x86_64; the dependency graph is the same for both.
ANDROID = Build(
    target="aarch64-linux-android",
    trees=[(ROOT, ["-p", "umsh-mobile-core"])],
    out=ROOT / "apps" / "android" / "app" / "src" / "main" / "assets" / "notices" / "rust-crates.txt",
    make_target="android-crate-notices",
)

# Crates whose manifest names a license file rather than an expression:
# what the file says.
LICENSE_FILES = {
    # The crate is MIT OR Apache-2.0; its fonts come from U8g2.
    "u8g2-fonts": "(MIT OR Apache-2.0) AND LicenseRef-U8g2",
}

# Licenses first in a choice, as most crates give them.
FIRST = ("MIT", "Apache-2.0")

LINE = re.compile(r"^(?P<name>\S+) v\S+(?P<source> \(.*\))?\|(?P<license>.*?)(?: \(\*\))?$")


def linked(build, directory, arguments):
    """The (name, source, license) of every crate the tree in `directory` links."""
    out = subprocess.run(
        [
            "cargo",
            "tree",
            *arguments,
            "--target",
            build.target,
            "--edges",
            "normal,no-proc-macro",
            "--prefix",
            "none",
            "--format",
            "{p}|{l}",
        ],
        cwd=directory,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    for line in out.splitlines():
        m = LINE.match(line)
        if not m:
            raise SystemExit(f"crate_notices: unexpected `cargo tree` line: {line!r}")
        yield m["name"], (m["source"] or "").strip(" ()"), m["license"].strip()


def canonical(expression):
    """`expression` with `/` read as OR and a choice's terms in one order."""
    terms = [t.strip() for t in re.split(r"\s+OR\s+|/", expression)]
    if any(" " in t or "(" in t for t in terms):
        return expression
    rank = {t: i for i, t in enumerate(FIRST)}
    terms.sort(key=lambda t: (rank.get(t, len(FIRST)), t))
    return " OR ".join(terms)


def notices(build):
    licenses = {}
    for directory, arguments in build.trees:
        for name, source, license in linked(build, directory, arguments):
            # A path source is this repository's own.
            if source.startswith("/"):
                continue
            license = license or LICENSE_FILES.get(name)
            if not license:
                raise SystemExit(f"crate_notices: {name} names no license; add it to LICENSE_FILES")
            licenses.setdefault(canonical(license), set()).add(name)
    # Most crates first, then by license.
    groups = sorted(licenses.items(), key=lambda g: (-len(g[1]), g[0]))
    return "".join(f"{license}: {', '.join(sorted(names))}\n" for license, names in groups)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--android", action="store_true", help="the Android app's list, not the communicator's")
    parser.add_argument("--check", action="store_true", help="fail if the committed list is stale")
    args = parser.parse_args()
    build = ANDROID if args.android else COMMUNICATOR
    text = notices(build)
    if args.check:
        if not build.out.exists() or build.out.read_text() != text:
            print(f"{build.out.relative_to(ROOT)} is stale: run `make {build.make_target}`", file=sys.stderr)
            return 1
        return 0
    build.out.parent.mkdir(parents=True, exist_ok=True)
    build.out.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
