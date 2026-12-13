import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import manifest from "../package.json" with { type: "json" };

const main = fileURLToPath(new URL("../dist/main.js", import.meta.url));
test("CLI entry handles help, version and unknown commands", () => {
  for (const [arg, status, pattern] of [
    ["--help", 0, /wallet-cli/], ["--version", 0, new RegExp(`^${RegExp.escape(manifest.version)}\\s*$`)], ["unknown", 2, /command/i],
  ]) {
    const result = spawnSync(process.execPath, [main, arg], { encoding: "utf8" });
    assert.equal(result.status, status);
    assert.match(status === 0 ? result.stdout : result.stderr, pattern);
    // Early Node 24 releases emit this warning when node:sqlite is loaded.
    assert.doesNotMatch(result.stderr, /ExperimentalWarning: SQLite/);
  }
});
