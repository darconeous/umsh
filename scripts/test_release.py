#!/usr/bin/env python3
"""Tests for the one-off half of release.py: python3 scripts/test_release.py"""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import release


def quietly(function, *args):
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(io.StringIO()):
        return function(*args)


class OneOff(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = os.path.join(scratch.name, "firmware")
        self.scratch = scratch.name
        self.publish("2026.12.28", ["heltec-v3"])

    def publish(self, version, boards):
        directory = os.path.join(self.root, version)
        os.makedirs(directory)
        release.write_json(os.path.join(directory, "manifest.json"), {
            "schema_version": 1,
            "release": {"version": version, "tag": f"fw-{version}",
                        "date": "2026-12-27", "channel": "preview"},
            "boards": [{"id": board, "files": []} for board in boards],
        })
        self.assertEqual(quietly(release.index_mirror, self.root, 3), 0)

    def stage(self, version, board="heltec-v4"):
        directory = os.path.join(self.scratch, version)
        os.makedirs(directory)
        with open(os.path.join(directory, f"umsh-{board}-{version}.bin"), "wb") as fh:
            fh.write(version.encode())
        self.assertEqual(
            quietly(release.stage_one_off, board, version, directory), 0)
        return directory

    def manifest(self, *where):
        with open(os.path.join(self.root, *where, "manifest.json")) as fh:
            return json.load(fh)

    def one_offs(self):
        return sorted(os.listdir(os.path.join(self.root, release.ONE_OFF)))

    def test_joins_the_current_manifest_only(self):
        before = self.manifest("2026.12.28")
        staged = self.stage("2026.12.28-4-gabc")
        self.assertEqual(quietly(release.add_one_off, "heltec-v4", self.root, staged), 0)

        manifest = self.manifest()
        self.assertEqual(manifest["release"]["version"], "2026.12.28")
        self.assertEqual([b["id"] for b in manifest["boards"]],
                         ["heltec-v3", "heltec-v4"])
        entry = manifest["boards"][1]
        self.assertEqual(entry["release"]["version"], "2026.12.28-4-gabc")
        path = entry["files"][0]["path"]
        served = os.path.join(self.root, os.path.relpath(path, "/firmware"))
        self.assertEqual(release.sha256_of(served), entry["files"][0]["sha256"])
        self.assertEqual(self.manifest("2026.12.28"), before)

    def test_a_second_build_replaces_the_first(self):
        for version in ("2026.12.28-4-gabc", "2026.12.28-5-gdef"):
            staged = self.stage(version)
            self.assertEqual(quietly(release.add_one_off, "heltec-v4", self.root, staged), 0)
        self.assertEqual(self.one_offs(), ["umsh-heltec-v4-2026.12.28-5-gdef.bin"])
        self.assertEqual(len(self.manifest()["boards"]), 2)

    def test_a_board_the_release_ships_is_refused(self):
        before = self.manifest()
        staged = self.stage("2026.12.28-4-gabc", board="heltec-v3")
        self.assertEqual(quietly(release.add_one_off, "heltec-v3", self.root, staged), 1)
        self.assertEqual(self.manifest(), before)

    def test_another_board_s_build_is_refused(self):
        before = self.manifest()
        staged = self.stage("2026.12.28-4-gabc")
        self.assertEqual(quietly(release.add_one_off, "tdeck", self.root, staged), 1)
        self.assertEqual(self.manifest(), before)

    def test_the_next_release_removes_it(self):
        staged = self.stage("2026.12.28-4-gabc")
        quietly(release.add_one_off, "heltec-v4", self.root, staged)
        self.publish("2027.01.01", ["heltec-v3", "heltec-v4"])
        self.assertFalse(os.path.exists(os.path.join(self.root, release.ONE_OFF)))
        self.assertTrue(all("release" not in b for b in self.manifest()["boards"]))


if __name__ == "__main__":
    unittest.main()
