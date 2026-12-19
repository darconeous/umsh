"""Source names shared by the nRF52 builds."""

import unittest

from nrf52_paths import source_prefixes


class SourcePrefixTests(unittest.TestCase):
    def test_board_graph_keeps_versions_and_skips_unrelated_crates(self):
        packages = []
        nodes = []

        def package(name, version, directory, *dependencies):
            key = f"{name}@{version}"
            packages.append({
                "name": name,
                "version": version,
                "id": key,
                "manifest_path": directory + "/Cargo.toml",
            })
            nodes.append({"id": key, "dependencies": list(dependencies)})

        package("firmware-a", "1", "/repo/firmware/a", "umsh-text@1", "heapless@1")
        package("firmware-b", "1", "/repo/firmware/b", "umsh-text@1", "heapless@2")
        package("umsh-text", "1", "/repo/crates/umsh-text", "unicode@1")
        package("heapless", "1", "/registry/heapless-1")
        package("heapless", "2", "/registry/heapless-2")
        package("unicode", "1", "/git/checkouts/unicode-hash/abcdefg")
        package("unicode", "2", "/registry/unicode-2")
        metadata = {
            "workspace_root": "/repo",
            "packages": packages,
            "resolve": {"nodes": nodes},
        }
        paths = source_prefixes(metadata, ["a", "b"])
        self.assertEqual(paths["crates/umsh-text/src"], "u/text")
        self.assertEqual(paths["/registry/heapless-1/src"], "heapless-1")
        self.assertEqual(paths["/registry/heapless-2/src"], "heapless-2")
        self.assertEqual(paths["/git/checkouts/unicode-hash/abcdefg/src"], "unicode")
        self.assertNotIn("/registry/unicode-2/src", paths)
        for board in ("a", "b"):
            self.assertEqual(paths[f"firmware/{board}/../nrf52-tracker/src"], "nrf52")


if __name__ == "__main__":
    unittest.main()
