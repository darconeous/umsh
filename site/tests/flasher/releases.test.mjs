import assert from "node:assert/strict";
import test from "node:test";

import { boardRelease, manifestBoard } from "../../static/flasher/releases.js";

const release = { version: "2026.12.28", date: "2026-12-27" };
const own = { version: "2026.12.28-4-g1a2b3c4d5", date: "2026-12-29" };
const manifest = { release, boards: [{ id: "heltec-v3" }, { id: "heltec-v4", release: own }] };

test("a board has the release's version unless it carries its own", () => {
  assert.deepEqual(boardRelease(manifest, manifestBoard(manifest, "heltec-v3")), release);
  assert.deepEqual(boardRelease(manifest, manifestBoard(manifest, "heltec-v4")), own);
});
