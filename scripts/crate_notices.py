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

The communicator's list has one line per license expression, a colon, and
the crates under it:

    MIT OR Apache-2.0: aead, aes, ...

The app has room for the texts a binary distribution must carry, so its
list is in the notices file's shape instead: sections between `=====`
rules, each a license expression, the crates under it, and the license
text they ship (their own file, so each copyright line is kept). Crates
that ship the same text under the same expression share a section. Of a
choice, the first license in MIT, BSD, Apache-2.0 order whose text the
crate ships is the one it is used under; Apache-2.0 points at the copy
the notices file carries, and MPL-2.0 says where the source is.

The crates are what `cargo tree` says each build links (no build scripts,
no proc macros), by name, and for the communicator the crates whose code
it carries copied in (`INCORPORATED`). UMSH's own crates are left out: the
UMSH entry covers them.

usage: crate_notices.py [--android] [--check]

--check exits 1 when the committed list is not what this would write.
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class Build:
    """One shipped build: where `cargo tree` runs, for what, and where its list goes."""

    def __init__(self, target, trees, out, make_target, texts=False):
        self.target = target
        # Whether the list carries each crate's license text (the app's).
        self.texts = texts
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
    texts=True,
)

# Crates whose manifest names a license file rather than an expression:
# what the file says.
LICENSE_FILES = {
    # The crate's code. Its fonts are U8g2's, each under its own terms: the
    # ones the screens draw with are credited beside the crates.
    "u8g2-fonts": "MIT OR Apache-2.0",
}

# Crates whose code the communicator images carry, copied into this
# repository's own crates rather than linked, so `cargo tree` cannot see
# them: name → license. `umsh-embedded-gui` holds code derived from Buoyant
# (its LICENSE-BUOYANT).
INCORPORATED = {
    "buoyant": "MIT OR Apache-2.0",
}

# Licenses first in a choice, as most crates give them.
FIRST = ("MIT", "Apache-2.0")

LINE = re.compile(r"^(?P<name>\S+) v(?P<version>\S+)(?P<source> \(.*\))?\|(?P<license>.*?)(?: \(\*\))?$")


def linked(build, directory, arguments):
    """The (name, version, source, license) of every crate the tree in `directory` links."""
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
            # CI sets CARGO_TERM_COLOR=always, which would wrap the `(*)`
            # marker in escapes that LINE cannot strip.
            "--color",
            "never",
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
        yield m["name"], m["version"], (m["source"] or "").strip(" ()"), m["license"].strip()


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
        for name, _, source, license in linked(build, directory, arguments):
            # A path source is this repository's own.
            if source.startswith("/"):
                continue
            license = license or LICENSE_FILES.get(name)
            if not license:
                raise SystemExit(f"crate_notices: {name} names no license; add it to LICENSE_FILES")
            licenses.setdefault(canonical(license), set()).add(name)
    for name, license in INCORPORATED.items():
        licenses.setdefault(canonical(license), set()).add(name)
    # Most crates first, then by license.
    groups = sorted(licenses.items(), key=lambda g: (-len(g[1]), g[0]))
    return "".join(f"{license}: {', '.join(sorted(names))}\n" for license, names in groups)


# The notices file's section rule (`LicenseNotices` on Android splits at it).
RULE = "=" * 79

# Of a choice, the license a crate is used under: the first whose text it ships.
PREFERRED = ("MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "MPL-2.0")

# A license's own text, and the words that show a file is it.
TEXT_FILES = {
    "MIT": (re.compile(r"(?i)^licen[cs]e(-mit)?(\.(md|txt))?$"), "Permission is hereby granted"),
    "BSD-2-Clause": (re.compile(r"(?i)^licen[cs]e(-bsd)?(\.(md|txt))?$"), "Redistribution and use"),
    "BSD-3-Clause": (re.compile(r"(?i)^licen[cs]e(-bsd)?(\.(md|txt))?$"), "Redistribution and use"),
}

APACHE_NOTE = "Used under the Apache License, Version 2.0, reproduced in the notices above."


def packages(directory, target):
    """Each registry crate's (name, version) → its `cargo metadata` package."""
    meta = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--filter-platform", target],
            cwd=directory,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    return {(p["name"], p["version"]): p for p in meta["packages"]}


def tidy(text):
    """`text` with trailing spaces gone, no line the notices file would read as its rule, and no blank ends."""
    lines = [line.rstrip() for line in text.replace("\r\n", "\n").split("\n")]
    lines = ["-" * len(line) if re.fullmatch(r"=+", line) else line for line in lines]
    return "\n".join(lines).strip("\n")


def used_text(name, package, expression):
    """The license text `name` ships for the license it is used under, or what stands in for one."""
    terms = [t.strip() for t in re.split(r"\s+OR\s+|/", expression)]
    directory = Path(package["manifest_path"]).parent
    files = sorted(p for p in directory.iterdir() if p.is_file())
    for license in sorted(terms, key=lambda t: PREFERRED.index(t) if t in PREFERRED else len(PREFERRED)):
        if license in TEXT_FILES:
            pattern, words = TEXT_FILES[license]
            for path in files:
                if pattern.match(path.name):
                    text = path.read_text(errors="replace")
                    if words in text:
                        return tidy(text)
        elif license.startswith("Apache-2.0"):
            notice = next((p for p in files if p.name.upper().startswith("NOTICE")), None)
            return APACHE_NOTE + ("\n\n" + tidy(notice.read_text(errors="replace")) if notice else "")
        elif license == "MPL-2.0":
            where = package.get("repository") or f"https://crates.io/crates/{name}"
            return (
                "Used, unmodified, under the Mozilla Public License, Version 2.0 "
                f"(https://mozilla.org/MPL/2.0/). Source: {where} ({package['version']})."
            )
    raise SystemExit(f"crate_notices: {name} {package['version']} ships no text for {expression}")


def texts(build):
    """The app's list: each expression, its crates, and the license text they ship."""
    sections = {}
    for directory, arguments in build.trees:
        index = packages(directory, build.target)
        for name, version, source, license in linked(build, directory, arguments):
            if source.startswith("/"):
                continue
            license = license or LICENSE_FILES.get(name)
            if not license:
                raise SystemExit(f"crate_notices: {name} names no license; add it to LICENSE_FILES")
            expression = canonical(license)
            text = used_text(name, index[(name, version)], expression)
            sections.setdefault((expression, text), set()).add(name)
    # By expression, most crates first, then by the first crate's name.
    ordered = sorted(sections.items(), key=lambda s: (s[0][0], -len(s[1]), sorted(s[1])[0]))
    out = "Rust crates\n"
    for (expression, text), names in ordered:
        out += f"\n{RULE}\n\n{expression}\n{', '.join(sorted(names))}\n\n{text}\n"
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--android", action="store_true", help="the Android app's list, not the communicator's")
    parser.add_argument("--check", action="store_true", help="fail if the committed list is stale")
    args = parser.parse_args()
    build = ANDROID if args.android else COMMUNICATOR
    text = texts(build) if build.texts else notices(build)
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
