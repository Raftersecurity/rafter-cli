import fs from "fs";
import os from "os";
import path from "path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { untrustedStoredPaths } from "../src/commands/agent/install-hook.js";

// install-hook says at install time when the hook will not run the stored
// rafter: the hook only runs a stored file that you or root own and that nobody
// else can change. Shared expectations with
// python/tests/test_install_hook_runtime_trust.py.

let dir: string;
const uid = process.getuid?.();

function file(name: string, mode: number): string {
  const f = path.join(dir, name);
  fs.writeFileSync(f, "#!/bin/sh\n");
  fs.chmodSync(f, mode);
  return f;
}

beforeEach(() => { dir = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-trust-")); });
afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

describe.skipIf(process.platform === "win32")("untrustedStoredPaths", () => {
  it("names a runtime others can change", () => {
    const runtime = file("node", 0o777);
    const entry = file("index.js", 0o644);
    expect(untrustedStoredPaths({ runtime, runtime2: "", entry })).toEqual([{ file: runtime, reason: "others can change it" }]);
  });

  it("names an entry others can change", () => {
    const runtime = file("node", 0o755);
    const entry = file("index.js", 0o666);
    expect(untrustedStoredPaths({ runtime, runtime2: "", entry })).toEqual([{ file: entry, reason: "others can change it" }]);
  });

  it("is satisfied by a second usable runtime", () => {
    const runtime = file("node", 0o777);
    const runtime2 = file("node2", 0o755);
    const entry = file("index.js", 0o644);
    expect(untrustedStoredPaths({ runtime, runtime2, entry })).toEqual([]);
  });

  it.skipIf(uid === 0)("names a file owned by someone else", () => {
    const runtime = file("node", 0o755);
    const entry = file("index.js", 0o644);
    expect(untrustedStoredPaths({ runtime, runtime2: "", entry }, process.platform, (uid ?? 0) + 1)).toEqual([
      { file: runtime, reason: "it is not yours or root's" },
      { file: entry, reason: "it is not yours or root's" },
    ]);
  });

  it("says nothing on Windows, where Git Bash has no such check", () => {
    const runtime = file("node", 0o777);
    expect(untrustedStoredPaths({ runtime, runtime2: "", entry: "" }, "win32")).toEqual([]);
  });
});
