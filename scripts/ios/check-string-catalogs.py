#!/usr/bin/env python3
"""Fail if the committed iOS string catalogs are missing strings, or still
hold ones the code no longer uses.

    scripts/ios/export-localizations.sh && scripts/ios/check-string-catalogs.py

The export brings the catalogs in the working tree up to date with the code;
this compares them with the ones in HEAD. It compares the strings rather than
the files because Xcode versions write the same catalog differently, and CI's
Xcode is not necessarily the one that wrote the commit.
"""

import json
import subprocess
import sys


def git(*arguments):
    return subprocess.run(
        ["git", *arguments], check=True, capture_output=True, encoding="utf-8"
    ).stdout


def live_strings(catalog):
    """The strings the code uses. Xcode keeps a translated one after its last
    use, marked stale."""
    return {
        key
        for key, entry in json.loads(catalog)["strings"].items()
        if entry.get("extractionState") != "stale"
    }


def main():
    root = git("rev-parse", "--show-toplevel").strip()
    paths = git("-C", root, "ls-tree", "-r", "--name-only", "HEAD", "apps/ios").split("\n")
    catalogs = [path for path in paths if path.endswith(".xcstrings")]
    if not catalogs:
        sys.exit("No string catalogs under apps/ios")

    stale = False
    for path in catalogs:
        committed = live_strings(git("-C", root, "show", f"HEAD:{path}"))
        with open(f"{root}/{path}", encoding="utf-8") as file:
            current = live_strings(file.read())
        if committed == current:
            continue
        stale = True
        print(f"{path} is out of date:")
        for key in sorted(current - committed):
            print(f"  missing: {json.dumps(key, ensure_ascii=False)}")
        for key in sorted(committed - current):
            print(f"  unused:  {json.dumps(key, ensure_ascii=False)}")

    if stale:
        sys.exit("Run `make ios-strings` and commit the catalogs.")
    print("The string catalogs are up to date.")


if __name__ == "__main__":
    main()
