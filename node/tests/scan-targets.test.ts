import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { execFileSync, execSync, spawn } from "child_process";
import fs from "fs";
import http from "http";
import os from "os";
import path from "path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

/**
 * `rafter run` / `rafter get` against a local server, in both runtimes: every
 * case spawns the Node and the Python CLI, requires the same request, stdout,
 * stderr and exit code from the two, then checks them. Git state is real: a
 * bare "GitHub" repository reached over a stand-in ssh command, so origin keeps
 * its github.com URL.
 *
 * Branch scans are pinned to tests/fixtures/branch-scan-golden.json. To record
 * it again from another checkout (built, with its own dist/):
 * SCAN_GOLDEN_FROM=<checkout> vitest run tests/scan-targets.test.ts
 */

const REPO_ROOT = path.resolve(__dirname, "../..");
const GOLDEN = path.join(__dirname, "fixtures/branch-scan-golden.json");
const RECORD_FROM = process.env.SCAN_GOLDEN_FROM;
const REAL_HOME = process.env.RAFTER_TEST_REAL_HOME || os.homedir();

let userSite = "";
let pythonAvailable = false;
try {
  userSite = execSync('python3 -c "import site; print(site.getusersitepackages())"', { encoding: "utf-8", env: { ...process.env, HOME: REAL_HOME } }).trim();
  execSync('python3 -c "import typer"', { stdio: "ignore", env: { ...process.env, PYTHONPATH: userSite } });
  pythonAvailable = true;
} catch { /* skipped below */ }

/** `raw` is sent instead of `body` when the point is what JSON.stringify cannot write. */
type Reply = { status?: number; body?: any; raw?: string; headers?: Record<string, string> };
interface Case {
  args: string[];
  cwd?: string;
  env?: Record<string, string>;
  post?: Reply;
  polls?: Reply[];
}
interface Result {
  body: string | null;
  gets: number;
  key?: unknown;
  stdout: string;
  stderr: string;
  exit: number | null;
}

let root: string;
let server: http.Server;
let port: number;
let nextRun = 0;
const runs = new Map<string, { c: Case; body: string | null; gets: number; key?: unknown }>();
const dir: Record<string, string> = {};
const sha: Record<string, string> = {};
const FEATURE = "fix/a+b#1@x";

const GIT_ENV = () => ({
  PATH: process.env.PATH!,
  HOME: path.join(root, "home"),
  GIT_CEILING_DIRECTORIES: root,
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_SSH_COMMAND: `sh ${path.join(root, "ssh.sh")}`,
  GIT_SSH_VARIANT: "simple",
  GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t", GIT_AUTHOR_DATE: "2026-01-01T00:00:00Z",
  GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t", GIT_COMMITTER_DATE: "2026-01-01T00:00:00Z",
});

function git(cwd: string, ...args: string[]): string {
  return execFileSync("git", args, { cwd, env: GIT_ENV(), stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
}

function commit(cwd: string, text: string): string {
  fs.writeFileSync(path.join(cwd, "f.txt"), `${text}\n`);
  git(cwd, "add", "f.txt");
  git(cwd, "commit", "-qm", text);
  return git(cwd, "rev-parse", "HEAD");
}

beforeAll(async () => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rafter-targets-")));
  for (const d of ["home", "outside", "remotes/acme"]) fs.mkdirSync(path.join(root, d), { recursive: true });
  // `ssh <host> "git-upload-pack 'acme/app.git'"` runs here instead of on the host.
  fs.writeFileSync(path.join(root, "ssh.sh"), `for last; do :; done\ncd ${root}/remotes && eval "$last"\n`);
  git(root, "init", "-q", "--bare", "-b", "main", "remotes/acme/app.git");

  const clone = (dir.clone = path.join(root, "clone"));
  git(root, "clone", "-q", "git@github.com:acme/app.git", clone);
  git(clone, "checkout", "-qB", "main");
  sha.c1 = commit(clone, "c1");
  sha.c2 = commit(clone, "c2");
  sha.c3 = commit(clone, "c3");
  git(clone, "push", "-q", "origin", "main");
  git(clone, "checkout", "-qb", FEATURE);
  sha.pushed = commit(clone, "pushed");
  git(clone, "push", "-q", "origin", FEATURE);
  sha.unpushed = commit(clone, "not pushed");
  git(clone, "branch", "local-only");
  dir.detached = path.join(root, "detached");
  git(clone, "worktree", "add", "-q", "--detach", dir.detached, sha.c3);
  dir.localOnly = path.join(root, "local-only");
  git(clone, "worktree", "add", "-q", dir.localOnly, "local-only");
  dir.shallow = path.join(root, "shallow");
  git(root, "clone", "-q", "--depth", "1", "git@github.com:acme/app.git", dir.shallow);
  sha.shallowLocal = commit(dir.shallow, "shallow local");
  dir.gitlab = path.join(root, "gitlab");
  git(root, "init", "-q", "-b", "main", dir.gitlab);
  git(dir.gitlab, "remote", "add", "origin", "https://gitlab.com/acme/app.git");
  // A tag with the current branch's name, on another commit.
  dir.tagged = path.join(root, "tagged");
  git(root, "clone", "-q", "-b", FEATURE, "git@github.com:acme/app.git", dir.tagged);
  git(dir.tagged, "tag", FEATURE, sha.c1);
  git(dir.tagged, "tag", "v1", sha.c2);
  // More remote branches than fit in execFileSync's default buffer.
  dir.many = path.join(root, "many");
  git(root, "clone", "-q", "git@github.com:acme/app.git", dir.many);
  const refs = Array.from({ length: 20_000 }, (_, i) => `${sha.c3} refs/remotes/origin/team/some-quite-long-branch-name-to-fill-the-buffer-${i + 10_000}`);
  fs.writeFileSync(path.join(dir.many, ".git/packed-refs"), `# pack-refs with: peeled fully-peeled sorted \n${refs.join("\n")}\n`);
  git(dir.many, "tag", MANY_BRANCH, sha.c1);
  git(clone, "tag", "wip", sha.unpushed);
  dir.outside = path.join(root, "outside");
  const event = (name: string, number: number, repo: string) =>
    fs.writeFileSync(path.join(root, name), JSON.stringify({ pull_request: { number, head: { repo: { full_name: repo } } } }));
  event("event.json", 31, "Acme/App");
  event("fork.json", 32, "theirs/app");

  server = http.createServer((req, res) => {
    const run = runs.get(req.url!.split("/")[1]);
    // Something else on the machine may probe open ports.
    if (!run) return void res.writeHead(404).end();
    run.key = req.headers["x-api-key"];
    let raw = "";
    req.on("data", (d) => (raw += d));
    req.on("end", () => {
      let reply: Reply | undefined;
      if (req.method === "POST") {
        run.body = raw;
        reply = run.c.post ?? { body: { success: true, scan_id: "s1" } };
      } else {
        const polls = run.c.polls ?? [];
        reply = polls[Math.min(run.gets++, polls.length - 1)];
      }
      res.writeHead(reply?.status ?? 200, { "content-type": "application/json", ...reply?.headers });
      res.end(reply?.raw ?? JSON.stringify(reply?.body ?? {}));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  port = (server.address() as any).port;
}, 120_000);

afterAll(() => {
  server?.close();
  fs.rmSync(root, { recursive: true, force: true });
});

type Runtime = "node" | "python";

/** Register a run with the server and return how to start the CLI for it. */
function launch(runtime: Runtime, c: Case, from = REPO_ROOT) {
  const id = `r${nextRun++}`;
  const state = { c, body: null as string | null, gets: 0, key: undefined as unknown };
  runs.set(id, state);
  const [command, ...pre] = runtime === "node" ? ["node", path.join(from, "node/dist/index.js")] : ["python3", "-m", "rafter_cli"];
  const env = {
    ...GIT_ENV(),
    RAFTER_API_KEY: "test-key",
    RAFTER_API_URL: `http://127.0.0.1:${port}/${id}/`,
    PYTHONPATH: [path.join(from, "python"), userSite].join(path.delimiter),
    PYTHONIOENCODING: "utf-8",
    COLUMNS: "1000",
    ...c.env,
  };
  return { state, command, args: [...pre, ...c.args], cwd: c.cwd ?? dir.outside, env };
}

function run(runtime: Runtime, c: Case, from = REPO_ROOT): Promise<Result> {
  const { state, command, args, cwd, env } = launch(runtime, c, from);
  const child = spawn(command, args, { cwd, env, stdio: ["ignore", "pipe", "pipe"] });
  let stdout = "";
  let stderr = "";
  child.stdout.setEncoding("utf-8").on("data", (d) => (stdout += d));
  child.stderr.setEncoding("utf-8").on("data", (d) => (stderr += d));
  return new Promise((done) => child.on("close", (exit) => done({ body: state.body, gets: state.gets, key: state.key, stdout, stderr, exit })));
}

/** Drop what differs by design: the Node spinner's lines and symbols. */
function plainStatus(stderr: string): string {
  return stderr
    .split("\n")
    .filter((l) => l !== "- Submitting scan" && l !== "✖ Request failed")
    .map((l) => l.replace(/^✔ /, "").replace("Scan completed!", "Scan completed"))
    .join("\n");
}

const parsed = (s: string) => {
  try { return JSON.parse(s); } catch { return s; }
};

/** Run both CLIs, require the same outcome, and return it. */
async function both(c: Case): Promise<Omit<Result, "body"> & { body: any }> {
  const [node, python] = await Promise.all([run("node", c), run("python", c)]);
  const norm = (r: Result) => ({ ...r, body: r.body && JSON.parse(r.body), stdout: parsed(r.stdout), stderr: plainStatus(r.stderr) });
  expect(norm(python)).toEqual(norm(node));
  return { ...norm(node), stdout: node.stdout };
}

// CI installs Python for this suite; a skip there would hide half of it.
const describeBoth = pythonAvailable || process.env.CI ? describe : describe.skip;
it.runIf(process.env.CI)("has the Python CLI's dependencies", () => expect(pythonAvailable).toBe(true));
const TIMEOUT = 300_000;
const MANY_BRANCH = "team/some-quite-long-branch-name-to-fill-the-buffer-10000";

// ── Requests ───────────────────────────────────────────────────────────

const started = (extra = {}): Reply => ({ body: { success: true, scan_id: "s1", kind: "commits", units: [], ...extra } });
const eventFile = (name = "event.json") => ({ GITHUB_EVENT_NAME: "pull_request", GITHUB_EVENT_PATH: path.join(root, name) });
const ACTIONS = { GITHUB_ACTIONS: "true", GITHUB_REPOSITORY: "acme/app", GITHUB_REF_NAME: "31/merge", GITHUB_REF: "refs/pull/31/merge" };

describeBoth("scan targets: the request", () => {
  const app = { repository_name: "acme/app", scan_mode: "fast" };
  const cases: [string, () => Case, () => Record<string, unknown>, RegExp?][] = [
    ["--pr number", () => ({ args: ["--pr", "42"], cwd: dir.clone }), () => ({ ...app, pull_request: 42 }), /^Repo auto-detected: acme\/app \(note/],
    ["--pr URL names the repository", () => ({ args: ["--pr", "https://github.com/other/lib/pull/7/files"], cwd: dir.clone }), () => ({ ...app, repository_name: "other/lib", pull_request: 7 })],
    ["--pr auto from the event", () => ({ args: ["--pr", "auto"], env: { ...ACTIONS, GITHUB_REF: "", GITHUB_EVENT_PATH: path.join(root, "event.json") } }), () => ({ ...app, pull_request: 31 })],
    ["--pr auto from the ref", () => ({ args: ["--pr", "auto"], env: ACTIONS }), () => ({ ...app, pull_request: 31 })],
    ["--base, head from the checkout, local head ahead", () => ({ args: ["--base", "main"], cwd: dir.clone }), () => ({ ...app, diff: { base: "main", head: FEATURE } }),
      /Note: local fix\/a\+b#1@x differs from origin\/fix\/a\+b#1@x; the scan covers the pushed commit [0-9a-f]{7}\./],
    ["branches from the workflow", () => ({ args: ["--base", "main"], cwd: dir.detached, env: { ...ACTIONS, ...eventFile(), GITHUB_HEAD_REF: FEATURE, GITHUB_BASE_REF: "main" } }), () => ({ ...app, diff: { base: "main", head: FEATURE } })],
    ["CI_REPOSITORY with a GitHub checkout", () => ({ args: ["--base", "main"], cwd: dir.clone, env: { GITHUB_REPOSITORY: "", CI_REPOSITORY: "acme/app", GITHUB_HEAD_REF: "" } }), () => ({ ...app, diff: { base: "main", head: FEATURE } })],
    ["HEAD's branch, not the tag of its name", () => ({ args: ["--base", "main"], cwd: dir.tagged }), () => ({ ...app, diff: { base: "main", head: FEATURE } })],
    ["refs/heads/ and refs/tags/ as typed", () => ({ args: ["--base", "refs/tags/v1", "--head", `refs/heads/${FEATURE}`], cwd: dir.tagged }), () => ({ ...app, diff: { base: "refs/tags/v1", head: `refs/heads/${FEATURE}` } })],
    ["refs/heads/ in a range", () => ({ args: ["--range", `refs/tags/v1..refs/heads/${FEATURE}`], cwd: dir.tagged }), () => ({ ...app, range: { base: sha.c2, head: sha.pushed } })],
    ["a commit on thousands of remote branches", () => ({ args: ["--commit", "HEAD"], cwd: dir.many }), () => ({ ...app, commits: [sha.c3] })],
    ["a --repo URL, without its credentials", () => ({ args: ["-r", "https://u:hunter2@github.com/acme/app.git", "--pr", "3"] }), () => ({ ...app, pull_request: 3 })],
    ["empty --provider and --repo-url", () => ({ args: ["-r", "acme/app", "--pr", "3", "--provider", "", "--repo-url", ""] }), () => ({ ...app, pull_request: 3 })],
    ["a zero-padded number", () => ({ args: ["-r", "acme/app", "--pr", `${"0".repeat(22)}5`] }), () => ({ ...app, pull_request: 5 })],
    ["origin/ is dropped", () => ({ args: ["--base", "origin/main", "--head", `origin/${FEATURE}`], cwd: dir.detached }), () => ({ ...app, diff: { base: "main", head: FEATURE } })],
    ["a short SHA as --base", () => ({ args: ["--base", sha.c1.slice(0, 8), "--head", "main"], cwd: dir.clone }), () => ({ ...app, diff: { base: sha.c1, head: "main" } })],
    ["branches outside a checkout go as typed", () => ({ args: ["-r", "acme/app", "--base", "origin/x", "--head", "y+z"] }), () => ({ ...app, diff: { base: "origin/x", head: "y+z" } })],
    ["branches offline", () => ({ args: ["--base", "main", "--head", "local-only"], cwd: dir.clone, env: { GIT_SSH_COMMAND: "false" } }), () => ({ ...app, diff: { base: "main", head: "local-only" } })],
    ["one --commit, GITHUB_REF_NAME set, token", () => ({ args: ["--commit", sha.c2.slice(0, 7), "--github-token", "tok"], cwd: dir.clone, env: { GITHUB_REF_NAME: "main", GITHUB_HEAD_REF: "x" } }),
      () => ({ ...app, commits: [sha.c2], github_token: "tok" })],
    ["repeated --commit, deduplicated in order", () => ({ args: ["--commit", sha.c3, "--commit", "main~2", "--commit", sha.c3.slice(0, 9)], cwd: dir.clone }), () => ({ ...app, commits: [sha.c3, sha.c1] })],
    ["a full SHA a shallow clone lacks", () => ({ args: ["--commit", sha.c1], cwd: dir.shallow }), () => ({ ...app, commits: [sha.c1] })],
    ["a full SHA a shallow clone cannot place", () => ({ args: ["--commit", sha.shallowLocal], cwd: dir.shallow }), () => ({ ...app, commits: [sha.shallowLocal] })],
    ["--repo naming another repository, full SHA", () => ({ args: ["-r", "other/x", "--commit", sha.unpushed], cwd: dir.clone }), () => ({ ...app, repository_name: "other/x", commits: [sha.unpushed] })],
    ["--range", () => ({ args: ["--range", `${sha.c1.slice(0, 7)}..origin/main`, "-m", "plus"], cwd: dir.clone }), () => ({ ...app, scan_mode: "plus", range: { base: sha.c1, head: sha.c3 } })],
  ];

  it.each(cases)("%s", async (_name, c, body, stderr) => {
    const spec = c();
    const r = await both({ post: started({ scans_charged: 2 }), ...spec, args: ["run", "--skip-interactive", ...spec.args] });
    expect(r.exit).toBe(0);
    expect(r.body).toEqual(body());
    expect(r.stderr).toContain("Scan ID: s1\nScans charged: 2\n");
    if (stderr) expect(r.stderr).toMatch(stderr);
  }, TIMEOUT);

  it("names skipped merges when nobody waits for the result", async () => {
    const r = await both({ args: ["run", "-r", "acme/app", "--range", `${A}..${B}`, "--skip-interactive", "--quiet"], post: started({ skipped_merges: [B] }) });
    expect(r.stderr).toMatch(/^1 merge commit\(s\) were not scanned on their own: bbbbbbbbbbbb\./);
  }, TIMEOUT);

  it("rafter scan and rafter scan remote take the same flags", async () => {
    for (const cmd of [["scan"], ["scan", "remote"]]) {
      for (const [flags, body] of [
        [["--pr", "4"], { pull_request: 4 }],
        [["--base", "x", "--head", "y"], { diff: { base: "x", head: "y" } }],
        [["--commit", A, "--commit", B], { commits: [A, B] }],
        [["--range", "x..y"], { range: { base: "x", head: "y" } }],
      ] as [string[], object][]) {
        const r = await both({ args: [...cmd, "-r", "acme/app", ...flags, "--skip-interactive"], post: started() });
        expect(r.body).toEqual({ ...app, ...body });
      }
      const gated = { args: [...cmd, "-r", "acme/app", "--pr", "4", "--quiet", "--fail-on", "high"], post: started(), polls: [{ body: done({ partial: true }) }] };
      expect((await both(gated)).exit).toBe(6);
      expect((await both({ ...gated, args: [...gated.args, "--allow-partial"] })).exit).toBe(0);
      expect((await both({ ...gated, polls: [{ body: done({ introduced: [found({ severity: "error" })] }) }] })).exit).toBe(1);
    }
  }, TIMEOUT);

  it("sends the key without surrounding whitespace, and never prints one it cannot send", async () => {
    for (const args of [["run", "-r", "acme/app", "--pr", "4", "--quiet"], ["run", "-r", "a/b", "-b", "m", "--quiet"]]) {
      for (const runtime of ["node", "python"] as const) {
        const c = { args, post: started(), polls: [{ body: done({ markdown: "m" }) }] };
        const padded = await run(runtime, { ...c, env: { RAFTER_API_KEY: " hunter2\n" } });
        expect([padded.exit, padded.key]).toEqual([0, "hunter2"]);
        for (const key of ["hunter2\u2026", "\ufeffhunter2", "hunter2\u001c"]) {
          const unsendable = await run(runtime, { ...c, env: { RAFTER_API_KEY: key } });
          expect({ ...unsendable, stderr: unsendable.stderr.split(" that cannot be sent")[0] }).toEqual({ body: null, gets: 0, key: undefined, stdout: "", stderr: "The API key contains characters", exit: 1 });
        }
      }
    }
  }, TIMEOUT);
});

describeBoth("scan targets: refused before any request, exit 2", () => {
  const cases: [string, () => Case, RegExp][] = [
    ["two targets", () => ({ args: ["--pr", "1", "--range", "a..b"] }), /only one of .*\(got --pr, --range\)/],
    ["a target with --branch", () => ({ args: ["--pr", "1", "-b", "main"] }), /only one of .*\(got --pr, --branch\)/],
    ["--fail-on without a target", () => ({ args: ["-r", "a/b", "-b", "main", "--fail-on", "high"] }), /--fail-on and --allow-partial need/],
    ["--allow-partial without a target", () => ({ args: ["-r", "a/b", "-b", "main", "--allow-partial"] }), /--fail-on and --allow-partial need/],
    ["an unknown --fail-on", () => ({ args: ["--pr", "1", "--fail-on", "HIGH"] }), /--fail-on takes .*not "HIGH"/],
    ["--fail-on without waiting", () => ({ args: ["--pr", "1", "--fail-on", "low", "--skip-interactive"] }), /cannot be used with --skip-interactive/],
    ["--pr that is not a number", () => ({ args: ["--pr", "1x"], cwd: dir.clone }), /--pr takes a pull request number/],
    ["--pr zero", () => ({ args: ["--pr", "0"], cwd: dir.clone }), /--pr takes a pull request number/],
    ["a GitLab URL", () => ({ args: ["--pr", "https://gitlab.com/a/b/-/merge_requests/3"], cwd: dir.clone }), /GitHub pull requests only/],
    ["a PR URL and another --repo", () => ({ args: ["-r", "acme/app", "--pr", "https://github.com/a/b/pull/3"] }), /--pr names a\/b, but --repo names acme\/app/],
    ["--pr auto outside Actions", () => ({ args: ["--pr", "auto"], cwd: dir.clone, env: { GITHUB_REF: "refs/pull/3/merge" } }), /only inside GitHub Actions/],
    ["--pr auto on a push", () => ({ args: ["--pr", "auto"], env: { ...ACTIONS, GITHUB_REF: "refs/heads/main" } }), /found no pull request/],
    ["--pr auto for another repository", () => ({ args: ["--pr", "auto", "-r", "other/x"], env: ACTIONS }), /reads a pull request of acme\/app, but --repo names other\/x/],
    ["a GitLab checkout", () => ({ args: ["--pr", "3"], cwd: dir.gitlab }), /GitHub repositories only, not gitlab/],
    ["no repository", () => ({ args: ["--pr", "3"] }), /Pass --repo <owner\/repo>/],
    ["no --base", () => ({ args: ["--head", "main"], cwd: dir.clone }), /--base is required/],
    ["a detached HEAD and no --head", () => ({ args: ["--base", "main"], cwd: dir.detached }), /detached HEAD\)\. Pass --head/],
    ["no --head for another repository", () => ({ args: ["-r", "other/x", "--base", "main"], cwd: dir.clone }), /not a checkout of other\/x/],
    ["the same base and head", () => ({ args: ["--base", "main", "--head", "origin/main"], cwd: dir.clone }), /both "main"/],
    ["a head branch that was never pushed", () => ({ args: ["--base", "main", "--head", "local-only"], cwd: dir.clone }), /"local-only" does not exist on the remote/],
    ["a fork's branch in a workflow", () => ({ args: ["--base", "main"], cwd: dir.clone, env: { ...ACTIONS, ...eventFile("fork.json"), GITHUB_HEAD_REF: "develop" } }), /branch "develop" is in theirs\/app, not acme\/app\. Use --pr auto/],
    ["a workflow's branch, repository unknown", () => ({ args: ["--base", "main"], cwd: dir.clone, env: { ...ACTIONS, ...eventFile("none.json"), GITHUB_HEAD_REF: FEATURE } }), /Cannot tell which repository .*Use --pr auto/],
    ["workflow branches for another repository", () => ({ args: ["-r", "other/x", "--base", "main"], env: { ...ACTIONS, ...eventFile(), GITHUB_HEAD_REF: "x" } }), /not a checkout of other\/x/],
    ["a workflow base for another repository", () => ({ args: ["-r", "other/x", "--head", "main"], env: { ...ACTIONS, GITHUB_BASE_REF: "x" } }), /--base is required/],
    ["an empty --fail-on", () => ({ args: ["--pr", "1", "--fail-on", ""] }), /--fail-on takes .*not ""/],
    ["--fail-on before remote", () => ({ args: ["scan", "--fail-on", "high", "remote", "--pr", "5"] }), /^Put --fail-on after "remote"\.$/m],
    ["--base and --head before remote", () => ({ args: ["scan", "--base", "x", "--head", "y", "remote", "-r", "a/b", "-b", "m"] }), /^Put --base, --head after "remote"\.$/m],
    ["targets before remote", () => ({ args: ["scan", "--pr", "5", "--commit", A, "--allow-partial", "remote", "-r", "a/b", "-b", "m"] }), /^Put --pr, --commit, --allow-partial after "remote"\.$/m],
    ["a target before local", () => ({ args: ["scan", "--range", "a..b", "local"] }), /^Put --range after "local"\.$/m],
    ["two --pr", () => ({ args: ["--pr", "5", "--pr", "6"] }), /^--pr was given more than once\.$/m],
    ["two --base", () => ({ args: ["--base", "x", "--base", "y"] }), /^--base was given more than once\.$/m],
    ["two --head", () => ({ args: ["--base", "x", "--head", "y", "--head", "z"] }), /^--head was given more than once\.$/m],
    ["two --range", () => ({ args: ["--range", "x..y", "--range", "y..z"] }), /^--range was given more than once\.$/m],
    ["two --fail-on", () => ({ args: ["--pr", "5", "--fail-on", "high", "--fail-on", "never"] }), /^--fail-on was given more than once\.$/m],
    ["--format sarif", () => ({ args: ["-r", "acme/app", "--pr", "5", "-f", "sarif"] }), /--format takes json or md .*, not "sarif"/],
    ["a commit that is a branch and a tag", () => ({ args: ["--commit", `${FEATURE}~0`], cwd: dir.tagged }), /is both a branch and a tag\. Pass the full SHA, or refs\/heads\/fix/],
    ["a range end that is a branch and a tag", () => ({ args: ["--range", `origin/main..${FEATURE}`], cwd: dir.tagged }), /is both a branch and a tag/],
    ["a head that is a branch and a tag", () => ({ args: ["--base", "main", "--head", FEATURE], cwd: dir.tagged }), /is both a branch and a tag/],
    ["a tag and a branch that exists only on the remote", () => ({ args: ["--commit", MANY_BRANCH], cwd: dir.many }), /is both a branch and a tag/],
    ["one branch, written two ways", () => ({ args: ["--base", "refs/heads/main", "--head", "main"], cwd: dir.clone }), /so there is nothing to compare/],
    ["a base that is a tag", () => ({ args: ["--base", "v1", "--head", "main"], cwd: dir.tagged }), /pass refs\/tags\/v1\./],
    ["HEAD as --head", () => ({ args: ["-r", "acme/app", "--base", "main", "--head", "HEAD"] }), /--head takes a branch name or a full SHA, not "HEAD"/],
    ["@ as --base", () => ({ args: ["--base", "@"], cwd: dir.clone }), /--base takes a branch name or a full SHA, not "@"/],
    ["a GitLab checkout and CI_REPOSITORY", () => ({ args: ["--pr", "3", "--repo-url", ""], cwd: dir.gitlab, env: { CI_REPOSITORY: "acme/app" } }), /GitHub repositories only, not gitlab/],
    ["a workflow on another server", () => ({ args: ["-r", "acme/app", "--pr", "3"], env: { ...ACTIONS, GITHUB_SERVER_URL: "https://ghe.example.com" } }), /runs on another server/],
    ["a PR number out of range", () => ({ args: ["--pr", "2147483648"], cwd: dir.clone }), /--pr takes a pull request number/],
    ["a PR number out of range in the ref", () => ({ args: ["--pr", "auto"], env: { ...ACTIONS, GITHUB_REF: "refs/pull/99999999999/merge" } }), /found no pull request/],
    ["a PR URL with a dot owner", () => ({ args: ["--pr", "https://github.com/../x/pull/3"] }), /--pr takes a pull request number/],
    ["a --repo with a dot name", () => ({ args: ["-r", "acme/..", "--pr", "3"] }), /must be owner\/repo/],
    ["credentials in a bad --pr URL", () => ({ args: ["--pr", "https://u:hunter2@github.com/a/b/pull/x"] }), /not "https:\/\/\*\*\*@github\.com\/a\/b\/pull\/x"/],
    ["credentials in --repo", () => ({ args: ["-r", "https://u:hunter2@github.com/acme/app", "--commit", "abc1234"] }), /Outside a checkout of acme\/app,/],
    ["an unpushed commit", () => ({ args: ["--commit", sha.c1, "--commit", sha.unpushed.slice(0, 8)], cwd: dir.clone }), /is not on any remote branch you have fetched/],
    ["a short SHA a shallow clone lacks", () => ({ args: ["--commit", sha.c1.slice(0, 7)], cwd: dir.shallow }), /in this shallow clone\. Run `git fetch --unshallow`/],
    ["a local commit in a shallow clone", () => ({ args: ["--commit", "HEAD"], cwd: dir.shallow }), /Cannot tell whether commit [0-9a-f]{12} is on the remote/],
    ["a short SHA of another repository", () => ({ args: ["-r", "other/x", "--commit", sha.c2.slice(0, 7)], cwd: dir.clone }), /not a full commit SHA\. Outside a checkout of other\/x/],
    ["a commit git would read as an option", () => ({ args: ["--commit=--output=x"], cwd: dir.clone }), /"--output=x" is not a commit/],
    ["a head git would read as an option", () => ({ args: ["--base", "main", "--head=-x"], cwd: dir.clone }), /"-x" is not a commit/],
    ["a head git would read as a pattern", () => ({ args: ["--base", "main", "--head", "fix/*"], cwd: dir.clone }), /"fix\/\*" is not a commit or branch/],
    ["a three-dot range", () => ({ args: ["--range", "main...x"], cwd: dir.clone }), /use --base and --head/],
    ["a range from a new branch's push", () => ({ args: ["--range", `${"0".repeat(40)}..${sha.c3}`], cwd: dir.clone }), /creates a branch\. Use --base/],
    ["a new branch's push, SHA-256", () => ({ args: ["-r", "acme/app", "--range", `${"0".repeat(64)}..${"a".repeat(64)}`] }), /creates a branch\. Use --base/],
    ["a one-sided range", () => ({ args: ["--range", "main.."], cwd: dir.clone }), /--range takes <base>\.\.<head>/],
  ];

  it.each(cases)("%s", async (_name, c, stderr) => {
    const spec = c();
    const r = await both({ ...spec, args: spec.args[0] === "scan" ? spec.args : ["run", ...spec.args] });
    expect(r.stderr).toMatch(stderr);
    expect(r.stderr).not.toContain("hunter2");
    expect({ exit: r.exit, body: r.body, stdout: r.stdout }).toEqual({ exit: 2, body: null, stdout: "" });
  }, TIMEOUT);

  // Typer reports an extra argument itself, in its own words.
  it("an extra argument", async () => {
    for (const cmd of [["run"], ["scan"], ["scan", "remote"]]) {
      for (const runtime of ["node", "python"] as const) {
        const r = await run(runtime, { args: [...cmd, "-r", "acme/app", "--commit", A, B] });
        expect([r.exit, r.body]).toEqual([2, null]);
      }
    }
  }, TIMEOUT);
});

// ── Replies to the submit ──────────────────────────────────────────────

describeBoth("scan targets: what the server answers", () => {
  const cases: [string, Reply, number, RegExp][] = [
    ["old server, 400", { status: 400, body: { error: "Missing required fields." } }, 1, /does not support pull request and commit scans yet\. Nothing was scanned/],
    ["target scans off, 501", { status: 501, body: { error: "off", code: "TARGET_SCANS_UNAVAILABLE" } }, 1, /does not support pull request and commit scans yet\. Nothing was scanned/],
    ["a 200 without a kind", { body: { success: true, scan_id: "s9" } }, 1, /started scan s9, but not as a pull request/],
    ["nothing to scan", { status: 400, body: { error: "No commits.", code: "NOTHING_TO_SCAN" } }, 2, /\(NOTHING_TO_SCAN\): No commits\.\nNo scan ran, so this is not a clean result/],
    ["the code in error_code", { status: 404, body: { error: "No such PR.", error_code: "PR_NOT_FOUND" } }, 2, /Scan refused \(PR_NOT_FOUND\): No such PR\./],
    ["token required", { status: 401, body: { error: "Private.", code: "GITHUB_TOKEN_REQUIRED" } }, 2, /Private\.\nPass --github-token/],
    ["GitHub down", { status: 502, body: { error: "Try later.", code: "GITHUB_UNAVAILABLE" } }, 1, /HTTP 502, GITHUB_UNAVAILABLE\): Try later\./],
    ["rate limited", { status: 429, body: { error: "Too many commit-scan requests." } }, 1, /HTTP 429\): Too many commit-scan requests\./],
    ["429 that mentions the quota", { status: 429, body: { error: "This does not use your quota." } }, 1, /HTTP 429\): This does not use your quota\./],
    ["429 for the quota", { status: 429, body: { error: "Used up.", code: "QUOTA_EXCEEDED" } }, 3, /Quota exhausted/],
    ["429 with an empty body", { status: 429, body: {} }, 3, /Quota exhausted/],
    ["branches with no common history", { status: 422, body: { error: "No merge base.", code: "NO_COMMON_HISTORY" } }, 2, /No merge base\./],
    ["words in error.message", { status: 500, body: { error: { message: "Nested words." } } }, 1, /HTTP 500\): Nested words\./],
    ["a redirect", { status: 302, body: {}, headers: { location: "https://other.example/x" } }, 1, /redirected to https:\/\/other\.example\/x, and Rafter does not follow/],
    ["a page that is not JSON", { raw: "<html>Log in</html>" }, 1, /no scan id/],
    ["over quota", { status: 403, body: { error: "This request needs 3 Fast scans.", scan_mode: "fast" } }, 3, /^This request needs 3 Fast scans\./],
    ["over quota, by code", { status: 403, body: { error: "This request needs 3 scans.", code: "QUOTA_EXCEEDED" } }, 3, /^This request needs 3 scans\./],
    ["unknown repository", { status: 404, body: { error: "No such repository.", code: "REPO_NOT_FOUND" } }, 2, /No such repository\./],
    ["credentials in a name", { status: 400, body: { error: "That name holds a credential.", code: "CREDENTIAL_IN_REF" } }, 2, /holds a credential\./],
    ["read-only key", { status: 403, body: { error: "Required scope: read-and-scan" } }, 4, /only has read access/],
    ["control characters", { status: 400, body: { error: "a\u001b[31mb\u202ec\u061c\u200b\ufeff\u{e0041}\nd", code: "INVALID_REF" } }, 2, /: a\[31mbc d\n$/],
  ];

  it.each(cases)("%s", async (_name, post, exit, stderr) => {
    const r = await both({ args: ["run", "-r", "acme/app", "--pr", "5", "--quiet"], post });
    expect(r.stderr).toMatch(stderr);
    expect({ exit: r.exit, gets: r.gets, stdout: r.stdout }).toEqual({ exit, gets: 0, stdout: "" });
  }, TIMEOUT);

  it("prints scans_charged only when it is a whole number", async () => {
    for (const [charged, said] of [["2.0", "Scans charged: 2\n"], ["true", ""], ["1.5", ""]]) {
      const post = { raw: `{"scan_id":"s1","kind":"diff","scans_charged":${charged}}` };
      expect((await both({ args: ["run", "-r", "acme/app", "--pr", "5", "--skip-interactive"], post })).stderr).toBe(`Scan ID: s1\n${said}`);
    }
  }, TIMEOUT);
});

// ── Results ────────────────────────────────────────────────────────────

const A = "a".repeat(40);
const B = "b".repeat(40);
const unit = (status = "completed", partial = false) => ({ sha: A, role: "head", status, partial });
const compared = (comparison: unknown = "compared") => ({ base: B, head: A, comparison });
const found = (extra = {}) => ({ rule_id: "r1", severity: "warning", file_path: "a.go", line_start: 3, title: "t", introduced_in: A, ...extra });
const unconfirmed = (extra = {}) => found({ severity: "error", unconfirmed: true, ...extra });
const done = (extra = {}) => ({ status: "completed", partial: false, kind: "pull_request", pr_number: 5, units: [unit()], comparisons: [compared()], introduced: [], resolved: [], ...extra });
/** The summary counts a package upgrade once; the lists name each vulnerability. */
const upgrade = () => {
  const introduced = ["CVE-1", "CVE-2", "CVE-3"].map((rule_id) => found({ rule_id, category: "dependency", file_path: "package-lock.json" }));
  return done({ introduced, vulnerabilities: introduced, comparison_summary: { introduced: 1, resolved: 0, suppressed: 0, moved: 0 } });
};

describeBoth("scan targets: exit codes", () => {
  const cases: [string, any, string[], number, RegExp?][] = [
    ["introduced, no --fail-on", done({ introduced: [found({ severity: "error" })] }), [], 0],
    ["warning meets medium", done({ introduced: [found()] }), ["--fail-on", "medium"], 1, /1 introduced finding\(s\) at or above --fail-on medium/],
    ["warning is below error", done({ introduced: [found()] }), ["--fail-on", "error"], 0],
    ["error may be critical", done({ introduced: [found({ severity: "error" })] }), ["--fail-on", "critical"], 1],
    ["the label is more precise", done({ introduced: [found({ severity: "error", severity_label: "HIGH" })] }), ["--fail-on", "critical"], 0],
    ["an unknown severity counts", done({ introduced: [found({ severity: "odd" })] }), ["--fail-on", "critical"], 1],
    ["an unknown label counts, whatever the severity", done({ introduced: [found({ severity: "note", severity_label: "severe" })] }), ["--fail-on", "critical"], 1],
    ["info is a note", done({ introduced: [found({ severity: "note", severity_label: "INFO" })] }), ["--fail-on", "medium"], 0],
    ["only resolved and suppressed", done({ resolved: [found({ severity: "error" })], suppressed: [found({ severity: "error" })] }), ["--fail-on", "low"], 0, /1 finding\(s\) in this change are suppressed/],
    ["moved findings and skipped merges", done({ kind: "range", moved: [found({ severity: "error" })], skipped_merges: [B] }), ["--fail-on", "low"], 0, /1 merge commit\(s\) were not scanned/],
    ["code resolved later in the range", done({ kind: "range", introduced: [found({ category: "code", resolved_in: B })] }), ["--fail-on", "low"], 0],
    ["a dependency resolved by a later commit", done({ kind: "commits", introduced: [found({ category: "dependency", resolved_in: B })] }), ["--fail-on", "low"], 0],
    ["a secret resolved later", done({ kind: "range", introduced: [found({ category: "secret", resolved_in: B })] }), ["--fail-on", "low"], 1],
    ["resolved later, no category", done({ kind: "range", introduced: [found({ resolved_in: B })] }), ["--fail-on", "low"], 1],
    ["resolved later, unknown category", done({ kind: "range", introduced: [found({ category: "Code", resolved_in: B })] }), ["--fail-on", "low"], 1],
    ["resolved_in outside a range", done({ introduced: [found({ category: "code", resolved_in: B })] }), ["--fail-on", "low"], 1],

    ["partial", done({ partial: true }), [], 6, /Do not treat this result as clean\.\nAn incomplete scan .*Pass --allow-partial/],
    ["partial, --fail-on never", done({ partial: true }), ["--fail-on", "never"], 6],
    ["partial, --fail-on high", done({ partial: true }), ["--fail-on", "high"], 6],
    ["partial, allowed", done({ partial: true }), ["--allow-partial"], 0, /Do not treat this result as clean/],
    ["partial, allowed, --fail-on high", done({ partial: true }), ["--fail-on", "high", "--allow-partial"], 0],
    ["partial with a failing finding", done({ partial: true, introduced: [found()] }), ["--fail-on", "medium"], 1],
    ["partial with a failing finding, allowed", done({ partial: true, introduced: [found()] }), ["--fail-on", "medium", "--allow-partial"], 1],
    ["partial in another type", done({ partial: "true" }), [], 6],
    ["partial null", done({ partial: null }), [], 6],
    ["only the warning code says partial", done({ warning_code: "SCAN_PARTIAL" }), [], 6],
    ["only missing_scanners says partial", done({ missing_scanners: ["sast"] }), [], 6, /did not finish: sast\. Do not treat this result as clean\.\nAn incomplete scan .*Pass --allow-partial to accept it\.\n$/],
    ["missing_scanners on a unit, and repeated", done({ missing_scanners: ["sast"], units: [{ ...unit(), missing_scanners: ["sast", "s\u001b[1mca"] }] }), [], 6, /did not finish: sast, s\[1mca\. .*\n.*Pass --allow-partial/],
    ["missing_scanners only on a unit", done({ units: [{ ...unit(), missing_scanners: ["sca"] }] }), [], 6, /did not finish: sca\./],
    ["missing_scanners, nothing compared", done({ partial: true, missing_scanners: ["sast"], comparisons: [compared("not_scanned")] }), [], 6, /did not finish: sast\. .*\nNothing in this change was compared \(exit 6\)\.\n$/],
    ["a partial unit", done({ units: [unit("completed", true)] }), [], 6],
    ["a unit that is not completed", done({ units: [unit(), unit("failed")] }), [], 6],
    ["no units", done({ units: undefined }), [], 6],
    ["units that are not a list", done({ units: { 0: unit() } }), [], 6],
    ["no comparisons", done({ comparisons: undefined }), [], 6],
    ["an empty comparisons list", done({ comparisons: [] }), [], 6],
    ["a comparison that is not compared", done({ comparisons: [compared(), compared("partial")] }), [], 6],
    ["a comparison that does not say", done({ comparisons: [compared(), { base: B, head: A }] }), [], 6],
    ["some commits failed", done({ status: "failed", error_code: "UNITS_FAILED", error: "Some failed.", units: [unit(), unit("failed")], comparisons: [compared(), compared("not_scanned")] }), [], 6, /Scan failed \(UNITS_FAILED\): Some failed\./],
    ["some commits failed, allowed", done({ status: "failed", units: [unit(), unit("failed")], comparisons: [compared(), compared("not_scanned")] }), ["--allow-partial"], 0],
    ["an unknown status", done({ status: "cancelled" }), [], 6],
    ["no status", done({ status: undefined }), ["--fail-on", "high"], 6],
    ["one partial comparison", done({ comparisons: [compared("partial")] }), ["--fail-on", "high"], 6, /Pass --allow-partial to accept it/],
    ["one partial comparison, allowed", done({ comparisons: [compared("partial")] }), ["--fail-on", "high", "--allow-partial"], 0],
    ["one partial comparison, failing finding, allowed", done({ comparisons: [compared("partial")], introduced: [found()] }), ["--fail-on", "medium", "--allow-partial"], 1],
    ["nothing compared, allowed", done({ comparisons: [compared("not_scanned"), compared("odd"), compared(null)] }), ["--allow-partial"], 6, /clean\.\nNothing in this change was compared \(exit 6\)\.\n$/],
    ["no comparisons, allowed", done({ comparisons: undefined }), ["--fail-on", "high", "--allow-partial"], 6, /Nothing in this change was compared \(/],
    ["no head commit completed, allowed", done({ units: [{ ...unit(), role: "base" }, unit("failed")] }), ["--allow-partial"], 6, /Nothing in this change was compared \(/],

    ["only unconfirmed findings", done({ introduced: [unconfirmed()] }), ["--fail-on", "low"], 6, /^1 finding\(s\) are unconfirmed: .*\n.*\nAn incomplete scan .*Pass --allow-partial/],
    ["only unconfirmed findings, no --fail-on", done({ introduced: [unconfirmed()] }), [], 6],
    ["only unconfirmed findings, allowed", done({ introduced: [unconfirmed()] }), ["--fail-on", "low", "--allow-partial"], 0, /1 finding\(s\) are unconfirmed/],
    ["a confirmed finding beside an unconfirmed one, allowed", done({ introduced: [unconfirmed(), found()] }), ["--fail-on", "medium", "--allow-partial"], 1, /\n1 introduced finding\(s\) at or above/],
    ["a confirmed finding below the level, allowed", done({ introduced: [unconfirmed(), found()] }), ["--fail-on", "high", "--allow-partial"], 0],
    ["an unconfirmed resolved finding", done({ resolved: [unconfirmed()] }), ["--fail-on", "low"], 6, /1 finding\(s\) are unconfirmed/],
    ["unconfirmed findings, nothing compared, allowed", done({ introduced: [unconfirmed()], comparisons: [compared("not_scanned")] }), ["--fail-on", "low", "--allow-partial"], 6, /Nothing in this change was compared \(/],
    ["unconfirmed findings, a partial comparison, allowed", done({ introduced: [unconfirmed()], comparisons: [compared("partial")] }), ["--fail-on", "low", "--allow-partial"], 0],
    ["unconfirmed as anything but true", done({ introduced: [found({ unconfirmed: "true" })] }), ["--fail-on", "medium"], 1],

    ["no list of what was introduced", done({ introduced: undefined }), ["--fail-on", "high", "--allow-partial"], 6, /does not list every introduced finding/],
    ["a cut-off list", done({ comparison_summary: { introduced: 9 } }), ["--fail-on", "high"], 6, /does not list every introduced finding/],
    ["one package upgrade that brings three vulnerabilities", upgrade(), [], 0, /^$/],
    ["the same, --fail-on above them", upgrade(), ["--fail-on", "high"], 0, /^$/],
    ["the same, --fail-on at their level", upgrade(), ["--fail-on", "medium"], 1, /3 introduced finding\(s\) at or above/],
    ["findings the summary says are not there", done({ introduced: [found()], comparison_summary: { introduced: 0 } }), ["--fail-on", "high"], 6],
    ["a moderate finding", done({ introduced: [found({ severity: "moderate" })] }), ["--fail-on", "high"], 0],
    ["a count that is not a number", done({ comparison_summary: { introduced: "0" } }), [], 6],
    ["vulnerabilities that disagree", done({ vulnerabilities: [found()] }), [], 6],
    ["vulnerabilities that agree", done({ vulnerabilities: [], comparison_summary: { introduced: 0 } }), ["--fail-on", "low"], 0],

    ["a failure with no units", { status: "failed", kind: "pull_request", units: [], error: "Boom.", retryable: true }, ["--fail-on", "high", "--allow-partial"], 1, /Scan failed: Boom\.\nThis failure is retryable/],
    ["a failure with no units but a finding", { status: "failed", kind: "diff", introduced: [found()] }, ["--fail-on", "medium"], 1, /1 introduced finding\(s\) at or above/],
    ["nothing to scan, found while polling", { status: "failed", error_code: "NOTHING_TO_SCAN", error: "No commits." }, [], 2, /not a clean result/],
  ];

  it.each(cases)("%s", async (_name, body, flags, exit, stderr) => {
    const r = await both({ args: ["run", "-r", "acme/app", "--pr", "5", "--quiet", "-f", "json", ...flags], post: started(), polls: [{ body }] });
    expect(r.exit).toBe(exit);
    expect(JSON.parse(r.stdout)).toEqual(JSON.parse(JSON.stringify(body)));
    if (stderr) expect(r.stderr).toMatch(stderr);
  }, TIMEOUT);

  it("an incomplete scan exits 6 in every format and from rafter get", async () => {
    for (const cmd of [["run", "-r", "acme/app", "--pr", "5"], ["get", "s1"], ["get", "s1", "--interactive"]]) {
      for (const format of ["md", "json"]) {
        for (const quiet of [[], ["--quiet"]]) {
          const r = await both({ args: [...cmd, "-f", format, ...quiet], post: started(), polls: [{ body: done({ partial: true }) }] });
          expect([cmd[0], format, quiet, r.exit]).toEqual([cmd[0], format, quiet, 6]);
          expect(r.stderr).toContain("Do not treat this result as clean.");
          expect(r.stderr).toContain(cmd[0] === "run" ? "Pass --allow-partial" : "scan again with --allow-partial");
        }
      }
    }
  }, TIMEOUT);

  it("get passes another format through, and says the exit code does not judge it", async () => {
    const body = { version: "2.1.0", runs: [{ results: [], properties: { kind: "pull_request", partial: true } }] };
    const r = await both({ args: ["get", "s1", "-f", "sarif", "--quiet"], polls: [{ body }] });
    expect([r.exit, JSON.parse(r.stdout)]).toEqual([0, body]);
    expect(r.stderr).toBe("The exit code does not judge this result: use --format json or md for that.\n");
    expect((await both({ args: ["get", "s1", "-f", "sarif"], polls: [{ body: { status: "failed", kind: "diff", error: "Boom." } }] })).exit).toBe(1);
  }, TIMEOUT);

  it("get exits 0 for a complete scan and for one still in progress", async () => {
    expect((await both({ args: ["get", "s1"], polls: [{ body: done({ introduced: [found({ severity: "error" })] }) }] })).exit).toBe(0);
    expect((await both({ args: ["get", "s1"], polls: [{ body: { status: "processing", kind: "diff", units: [unit("pending")], comparisons: [compared("pending")] } }] })).exit).toBe(0);
    // An older reply may not name the kind.
    const r = await both({ args: ["get", "s1"], polls: [{ body: { status: "completed", introduced: [found()], units: [unit("failed")] } }] });
    expect([r.exit, r.stdout]).toEqual([6, expect.stringContaining("1 introduced")]);
  }, TIMEOUT);

  it("reads 1.0 as a count, and not a number JSON cannot carry", async () => {
    const reply = (n: string) => ({ raw: JSON.stringify(done({ introduced: [found()] })).replace(/}$/, `,"comparison_summary":{"introduced":${n}}}`) });
    const exit = async (n: string) => (await both({ args: ["run", "-r", "acme/app", "--pr", "5", "--quiet"], post: started(), polls: [reply(n)] })).exit;
    expect([await exit("1.0"), await exit("1.5"), await exit("1e400"), await exit("true"), await exit("NaN")]).toEqual([0, 6, 6, 6, 1]);
  }, TIMEOUT);

  it("a poll answer that is not a JSON object is an error", async () => {
    for (const raw of ["<html>Log in</html>", "null", "[]"]) {
      for (const args of [["get", "s1"], ["run", "-r", "acme/app", "--pr", "5", "--quiet"]]) {
        const r = await both({ args, post: started(), polls: [{ raw }] });
        expect([r.exit, r.stdout]).toEqual([1, ""]);
        expect(r.stderr).toContain("it is not a JSON object");
      }
    }
  }, TIMEOUT);

  it("strips control characters from poll errors and the status", async () => {
    const poll = (...polls: Reply[]) => both({ args: ["run", "-r", "acme/app", "--pr", "5"], post: started(), polls });
    expect((await poll({ status: 400, body: { error: "\u001b[2Jboom" } })).stderr).toContain("HTTP 400 — [2Jboom");
    expect((await poll({ status: 500, body: { error: "\u001b[2Jboom" } }, { body: done() })).stderr).toContain("(HTTP 500 — [2Jboom); retrying");
    expect((await poll({ body: done({ status: "odd\n0 introduced\u001b[m" }) })).stderr).toContain("Scan status: odd 0 introduced[m\n");
  }, TIMEOUT);
});

describeBoth("scan targets: markdown", () => {
  const md = async (body: any, cmd = ["get", "s1"]) => both({ args: [...cmd, "--quiet"], post: started(), polls: [{ body }] });

  it("leads with the target, the counts and the coverage", async () => {
    const body = done({
      kind: "range",
      pr_number: undefined,
      base: { ref: "main", sha: B },
      head: { ref: A, sha: A },
      summary: { errors: 50, warnings: 0, notes: 0 },
      comparison_summary: { introduced: 2, resolved: 1, suppressed: 1 },
      introduced: [found({ severity: "error", severity_label: "critical", title: "x\u001b[2J|\ny" }), found({ introduced_in: B, resolved_in: A, file_path: null })],
      resolved: [found({ resolved_in: A })],
      suppressed: [found({ line_start: null, suppressed_in: A })],
      moved: [found()],
      skipped_merges: [B, A],
    });
    const r = await md(body);
    expect(r.exit).toBe(0);
    expect(r.stdout).toBe(`# Rafter scan: main (bbbbbbbbbbbb)..aaaaaaaaaaaa

2 introduced, 1 resolved, 1 suppressed by .rafter.yml or a code comment.

This covers only the change. It is not a scan of the whole repository.

1 finding(s) moved to another place, which is neither introduced nor resolved.

2 merge commit(s) were not scanned on their own: bbbbbbbbbbbb, aaaaaaaaaaaa. Use --base and --head to cover changes made in a merge.

| Commit | Role | Status |
|---|---|---|
| aaaaaaaaaaaa | head | COMPLETED |

## Introduced in aaaaaaaaaaaa

- **critical** r1 a.go:3: x[2J| y

## Introduced in bbbbbbbbbbbb

- **warning** r1: t (resolved later in aaaaaaaaaaaa)

## Resolved

- **warning** r1 a.go:3: t (in aaaaaaaaaaaa)

## Suppressed by .rafter.yml or a code comment

- **warning** r1 a.go: t (in aaaaaaaaaaaa)
`);
    expect((await md(body, ["run", "-r", "acme/app", "--range", `${B}..${A}`])).stdout).toBe(r.stdout);
  }, TIMEOUT);

  it("says that a finding moved out of sight is not fixed", async () => {
    const moved = [
      found({ file_path: "tests/a.go", moved_from: "src/a\u001b.go", moved_in: A, no_longer_reported: true }),
      found({ moved_from: "b.go", no_longer_reported: false }),
      found({ moved_from: "c.go" }),
    ];
    const notice = "1 finding(s) in this change moved to where scans do not report them, such as a tests folder. That does not fix them.\n";
    const body = done({ moved, comparison_summary: { introduced: 0, resolved: 0, suppressed: 0, moved: 3 } });
    const r = await md(body);
    expect(r.exit).toBe(0);
    expect(r.stdout).toContain(`3 finding(s) moved to another place, which is neither introduced nor resolved.\n\n${notice}`);
    expect(r.stdout.split("## Moved to where scans do not report them\n\n")[1]).toBe("- **warning** r1 tests/a.go:3: t (was in src/a.go) (in aaaaaaaaaaaa)\n");
    expect(r.stderr).toBe(notice);
    expect((await md({ ...body, markdown: "# Server" })).stderr).toBe(notice);
    expect((await md(done({ moved: moved.slice(1) }))).stdout).not.toContain("do not report");
  }, TIMEOUT);

  it("never shows an incomplete scan as clean", async () => {
    const r = await md(done({ units: [unit("completed", true), { ...unit("failed"), sha: B }] }));
    expect(r.stdout).toContain("# Rafter scan: pull request #5\n\n0 introduced, 0 resolved, 0 suppressed by .rafter.yml or a code comment (INCOMPLETE).");
    expect(r.stdout).toContain("do not treat this result as clean");
    expect(r.stdout).toContain("| aaaaaaaaaaaa | head | PARTIAL |\n| bbbbbbbbbbbb | head | FAILED |");
    expect((await md({ status: "completed", kind: "diff" })).stdout).toContain("unknown introduced, unknown resolved");
  }, TIMEOUT);

  it("puts the incomplete notice above the server's markdown, and ignores a blank one", async () => {
    const r = await md(done({ partial: true, markdown: "# No issues" }));
    expect(r.stdout).toMatch(/^\*\*Not all of the change was scanned completely\. .*\*\*\n\n# No issues\n$/);
    expect((await md(done({ markdown: " \n" }))).stdout).toContain("# Rafter scan: pull request #5");
    expect((await md({ ...done({ status: "processing" }), markdown: "# No issues" })).stdout).toContain("Status: processing.");
  }, TIMEOUT);

  it("marks unconfirmed findings and counts them in the headline", async () => {
    const r = await md(done({ kind: "range", introduced: [unconfirmed(), unconfirmed({ resolved_in: B }), found()], resolved: [unconfirmed({ resolved_in: A })] }));
    expect(r.exit).toBe(6);
    expect(r.stdout).toContain("\n3 introduced (2 unconfirmed), 1 resolved (1 unconfirmed), 0 suppressed by .rafter.yml or a code comment (INCOMPLETE).\n");
    expect(r.stdout).toContain(`
- **error** r1 a.go:3: t (unconfirmed: may be an older finding)
- **error** r1 a.go:3: t (resolved later in bbbbbbbbbbbb) (unconfirmed: may be an older finding)
- **warning** r1 a.go:3: t

## Resolved

- **error** r1 a.go:3: t (in aaaaaaaaaaaa) (unconfirmed)
`);
    expect(r.stderr).toContain("3 finding(s) are unconfirmed");
  }, TIMEOUT);

  it("a clean, complete result with the server's markdown passes --fail-on", async () => {
    const body = done({ markdown: "# No new findings", comparison_summary: { introduced: 0, resolved: 0, suppressed: 0, moved: 0 }, skipped_merges: [] });
    const r = await md(body, ["run", "-r", "acme/app", "--pr", "5", "--fail-on", "low"]);
    expect([r.exit, r.stdout, r.stderr]).toEqual([0, "# No new findings\n", ""]);
  }, TIMEOUT);

  it("shows the larger of a count and its list", async () => {
    const body = done({ introduced: [found()], suppressed: [found()], comparison_summary: { introduced: 0, resolved: 4, suppressed: 0 } });
    const r = await md(body);
    expect(r.stdout).toContain("1 introduced, 4 resolved, 1 suppressed by .rafter.yml or a code comment (INCOMPLETE).");
    expect(r.stderr).toContain("1 finding(s) in this change are suppressed");
  }, TIMEOUT);

  it("prints the server's markdown, and says when there are no results yet", async () => {
    const r = await md(done({ markdown: "# From\tthe server\u001b[0m\nok", suppressed: [found()], skipped_merges: [A] }));
    expect(r.stdout).toBe("# From\tthe server[0m\nok\n");
    expect(r.stderr).toContain("1 finding(s) in this change are suppressed by .rafter.yml or a code comment.\n1 merge commit(s) were not scanned on their own: aaaaaaaaaaaa.");
    expect((await md({ status: "processing", kind: "commits", label: "3 commits" })).stdout).toBe("# Rafter scan: 3 commits\n\nStatus: processing. There are no results yet.\n");
  }, TIMEOUT);
});

// ── MCP tools ──────────────────────────────────────────────────────────

describeBoth("scan targets: MCP tools", () => {
  /** Call one tool on both servers and require the same request and answer. */
  async function call(name: string, args: Record<string, unknown>, c: Partial<Case> = {}) {
    const results = await Promise.all((["node", "python"] as const).map(async (runtime) => {
      const { state, ...params } = launch(runtime, { post: started(), ...c, args: ["mcp", "serve"] });
      const client = new Client({ name: "test", version: "1.0.0" });
      await client.connect(new StdioClientTransport({ ...params, stderr: "ignore" }), { timeout: 60_000 });
      const r: any = await client.callTool({ name, arguments: args }, undefined, { timeout: 60_000 });
      await client.close();
      // Node wraps an error in JSON; FastMCP prefixes it with the tool name.
      const text: string = r.content[0].text.replace(/^Error executing tool \w+: /, "");
      const answer = parsed(text);
      return { body: state.body && JSON.parse(state.body), error: r.isError ? answer?.error ?? answer : null, answer: r.isError ? null : answer };
    }));
    expect(results[1]).toEqual(results[0]);
    return results[0];
  }
  const app = { repository_name: "acme/app", scan_mode: "fast" };
  const repository = "acme/app";

  it.each<[string, Record<string, unknown>, Record<string, unknown>]>([
    ["branch", { branch: "main" }, { branch_name: "main" }],
    ["pull_request, plus", { pull_request: 9, mode: "plus" }, { scan_mode: "plus", pull_request: 9 }],
    ["base and head", { base: "main", head: "x" }, { diff: { base: "main", head: "x" } }],
    ["commits", { commits: [A, B, A] }, { commits: [A, B] }],
    ["range", { range: "v1..v2" }, { range: { base: "v1", head: "v2" } }],
    ["branch, the rest null", { branch: "null", mode: null, pull_request: null, base: null, head: null, commits: null, range: null }, { branch_name: "null" }],
  ])("remote_scan %s returns the reply without waiting", async (_name, args, body) => {
    const r = await call("remote_scan", { repository, ...args });
    expect(r).toEqual({ body: { ...app, ...body }, error: null, answer: started().body });
  }, TIMEOUT);

  it("remote_scan refuses bad targets and gated Plus scans before any request", async () => {
    const policy = path.join(root, "gated");
    fs.mkdirSync(policy);
    fs.writeFileSync(path.join(policy, ".rafter.yml"), "version: '1'\nscan:\n  plus_requires_approval: true\n");
    for (const [args, error, cwd] of [
      [{}, /exactly one of .*got none/],
      [{ branch: "main", pull_request: 1 }, /exactly one of .*got branch, pull_request/],
      [{ base: "main" }, /Pass both base and head/],
      [{ pull_request: true }, /pull_request must be a number/],
      [{ pull_request: "5" }, /pull_request must be a number/],
      [{ branch: "" }, /branch must be a non-empty string/],
      [{ range: 5 }, /range must be a non-empty string/],
      [{ commits: `["${A}"]` }, /commits must be a non-empty list/],
      [{ commits: ["abc1234"] }, /not a full commit SHA/],
      [{ pull_request: 1, mode: "slow" }, /mode must be fast or plus/],
      [{ pull_request: 1, mode: "plus" }, /approval is required/, policy],
      [{ branch: "main", mode: "plus" }, /approval is required/, policy],
    ] as [Record<string, unknown>, RegExp, string?][]) {
      const r = await call("remote_scan", { repository, ...args }, { cwd });
      expect(r.error).toMatch(error);
      expect(r.body).toBeNull();
    }
  }, TIMEOUT);

  it("remote_scan sends RAFTER_GITHUB_TOKEN", async () => {
    const r = await call("remote_scan", { repository, pull_request: 1 }, { env: { RAFTER_GITHUB_TOKEN: "tok" } });
    expect(r.body).toEqual({ ...app, pull_request: 1, github_token: "tok" });
  }, TIMEOUT);

  it("neither tool returns a key it cannot send", async () => {
    for (const [name, args] of [["remote_scan", { repository, pull_request: 1 }], ["remote_scan_get", { scan_id: "s1" }]] as [string, object][]) {
      const r = await call(name, { ...args }, { env: { RAFTER_API_KEY: "hunter2\u2026" } });
      expect(r.error).toMatch(/^The API key contains characters/);
      expect(r.error).not.toContain("hunter2");
    }
    const padded = await call("remote_scan", { repository, pull_request: 1 }, { env: { RAFTER_API_KEY: "hunter2\n" } });
    expect(padded.error).toBeNull();
  }, TIMEOUT);

  it("reports an answer that is not JSON, and a redirect", async () => {
    const raw = "<html>";
    expect((await call("remote_scan", { repository, branch: "main" }, { post: { raw } })).error).toMatch(/not JSON/);
    expect((await call("remote_scan_get", { scan_id: "s1" }, { polls: [{ raw }] })).error).toMatch(/not a JSON object/);
    expect((await call("remote_scan_get", { scan_id: 5 } as any)).error).toMatch(/scan_id must be a non-empty string/);
    expect((await call("remote_scan", { repository, pull_request: 1 }, { post: { status: 302, headers: { location: "https://other.example" } } })).error).toMatch(/redirected to https:\/\/other\.example/);
  }, TIMEOUT);

  it("remote_scan_get strips control characters from an error it gives up on", async () => {
    const poll = { status: 429, body: { error: "\u001b[2Jslow" }, headers: { "retry-after": "0" } };
    expect((await call("remote_scan_get", { scan_id: "s1" }, { polls: [poll] })).error).toMatch(/server: HTTP 429 — \[2Jslow$/);
  }, TIMEOUT);

  it("remote_scan reports an old server and a refusal", async () => {
    expect((await call("remote_scan", { repository, pull_request: 1 }, { post: { status: 400, body: { error: "Missing required fields." } } })).error).toMatch(/does not support/);
    expect((await call("remote_scan", { repository, pull_request: 1 }, { post: { body: { scan_id: "s2" } } })).error).toMatch(/started scan s2, but not/);
  }, TIMEOUT);

  it("remote_scan_get returns the payload, or says the scan does not exist", async () => {
    const body = done({ introduced: [found()] });
    expect((await call("remote_scan_get", { scan_id: "s1" }, { polls: [{ body }] })).answer).toEqual(body);
    expect((await call("remote_scan_get", { scan_id: "s1" }, { polls: [{ status: 404, body: {} }] })).error).toBe("Scan 's1' not found");
  }, TIMEOUT);
});

// ── Branch scans stay as they were ─────────────────────────────────────

const GOLDEN_CASES: Record<string, () => Case> = {
  "explicit branch, markdown": () => ({ args: ["run", "-r", "acme/app", "-b", "main"], polls: [{ body: { status: "completed", markdown: "# ok\u001b[0m" } }] }),
  "quiet json, token, plus": () => ({ args: ["run", "-r", "acme/app", "-b", "main", "--quiet", "-f", "json", "-m", "plus", "--github-token", "tok"], polls: [{ body: { status: "completed", vulnerabilities: [] } }] }),
  "detected branch, local HEAD ahead": () => ({ args: ["run"], cwd: dir.clone, polls: [{ body: { status: "completed", markdown: "m" } }] }),
  "detected branch, never pushed": () => ({ args: ["scan"], cwd: dir.localOnly }),
  "repository and branch from the workflow": () => ({ args: ["scan", "remote", "--skip-interactive"], env: { GITHUB_REPOSITORY: "acme/app", GITHUB_REF_NAME: "main", GITHUB_HEAD_REF: "x", GITHUB_BASE_REF: "y" } }),
  "detached HEAD": () => ({ args: ["run"], cwd: dir.detached }),
  "GitLab": () => ({ args: ["run", "--skip-interactive", "--quiet"], cwd: dir.gitlab, env: { GITHUB_REF_NAME: "main" } }),
  "partial": () => ({ args: ["run", "-r", "a/b", "-b", "m"], polls: [{ body: { status: "completed", partial: true, missing_scanners: ["x"] } }] }),
  "failed": () => ({ args: ["run", "-r", "a/b", "-b", "m", "-f", "json"], polls: [{ body: { status: "failed", error_code: "E", error: "why", retryable: true } }] }),
  "waits": () => ({ args: ["run", "-r", "a/b", "-b", "m"], polls: [{ body: { status: "processing" } }, { body: { status: "completed", markdown: "m" } }] }),
  "waits, then fails": () => ({ args: ["get", "s1", "--interactive"], polls: [{ body: { status: "queued" } }, { body: { status: "failed", error: "why" } }] }),
  "unknown status": () => ({ args: ["run", "-r", "a/b", "-b", "m"], polls: [{ body: { status: "odd" } }] }),
  "429": () => ({ args: ["run", "-r", "a/b", "-b", "m"], post: { status: 429, body: { error: "slow down" } } }),
  "429 quiet": () => ({ args: ["run", "-r", "a/b", "-b", "m", "--quiet"], post: { status: 429, body: {} } }),
  "403 quota": () => ({ args: ["run", "-r", "a/b", "-b", "m"], post: { status: 403, body: { scan_mode: "fast", limit: 5, remaining: 0 } } }),
  "403": () => ({ args: ["run", "-r", "a/b", "-b", "m", "--quiet"], post: { status: 403, body: { error: "no" } } }),
  "400 with a target code": () => ({ args: ["run", "-r", "a/b", "-b", "m"], post: { status: 400, body: { error: "Missing required fields.", code: "INVALID_REF" } } }),
  "get, no markdown": () => ({ args: ["get", "s1"], polls: [{ body: { status: "completed", summary: {} } }] }),
  "get, failed": () => ({ args: ["get", "s1", "-f", "json"], polls: [{ body: { status: "failed", error: "why" } }] }),
};

describeBoth("branch scans match the recorded request, output and exit code", () => {
  const golden = RECORD_FROM ? {} : JSON.parse(fs.readFileSync(GOLDEN, "utf-8"));

  it.each(Object.keys(GOLDEN_CASES))("%s", async (name) => {
    const c = GOLDEN_CASES[name]();
    const [node, python] = await Promise.all([run("node", c, RECORD_FROM), run("python", c, RECORD_FROM)]);
    if (RECORD_FROM) golden[name] = { node, python };
    else expect({ node, python }).toMatchObject(golden[name]);
  }, TIMEOUT);

  if (RECORD_FROM) afterAll(() => fs.writeFileSync(GOLDEN, `${JSON.stringify(golden, null, 2)}\n`));
});
