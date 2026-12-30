# Rafter CLI Command Spec

## Overview

Rafter is the security toolkit for developers. Stable output contracts mean any developer can classify outcomes (clean / findings / retryable error / fatal error) and act without reading prose.

For local JSON fields, examples, and runtime differences, see the
[JSON Output Reference](JSON_SCHEMAS.md). Backend-dependent sections are
marked as pending there.

**Free forever for individuals and open source.** No account required. No telemetry. All local security features (secret scanning, policy enforcement, pre-commit hooks, audit logging, MCP server) work without an API key, without network access, and without usage limits.

The CLI follows UNIX principles:

- **Scan results** go to **stdout** — consistent JSON structure, pipe-friendly
- **Status messages** go to **stderr**
- **Exit codes** are a **stable contract** — documented semantics across versions
- **Deterministic** — same inputs produce the same findings for a given CLI version
- **Side effects are explicit** — config and audit logs write to `~/.rafter/`; some commands (e.g. `ci init`, `policy export`) accept `--output` to write files
- **No exfiltration** — no code leaves your machine unless you explicitly use the remote API. For a remote scan, the clone is deleted when the scan ends and the report keeps code snippets

## Exit Codes

### Remote Commands (`rafter run`, `rafter get`, `rafter usage`)

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | General error |
| 2 | Scan not found (HTTP 404) |
| 3 | Quota exhausted (HTTP 429 **on scan submit**, or 403 scan-mode limit) |
| 4 | Insufficient scope / forbidden (HTTP 403) |
| 5 | Paid Plus scan refused — approval required (`scan.plus_requires_approval` on) and no `--yes`/`RAFTER_CONFIRM=1`/interactive confirmation |
| 7 | Scan not started: a [limit on remote scans](#limits-on-remote-scans) is reached |

### Local Secret Scan (`rafter secrets`)

| Code | Meaning |
|------|---------|
| 0 | Clean — no secrets detected |
| 1 | Findings — one or more secrets detected |
| 2 | Runtime error — path not found, not a git repo, invalid ref |

### Sites Commands (`rafter sites create|scan|list|get`)

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | General error (HTTP 400/401/500, or an invalid `--sections` value, or unsupported `--format md`) |
| 2 | Not found (HTTP 404) — site not found, or not owned by this account (deliberately not distinguished) |
| 3 | Quota / rate limited (HTTP 429) |
| 4 | Insufficient scope / forbidden (HTTP 403) — the Sites API returns 403 for both wrong API-key scope and plan/site limits; the only signal is the free-text `error` message |
| 7 | Site scan not started (`create`, `scan`): a [limit on remote scans](#limits-on-remote-scans) is reached |

### Docs (`rafter docs list`, `rafter docs show`)

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | General error (read failure, URL fetch failure with no cache) |
| 2 | Selector did not match any configured doc |
| 3 | No docs configured in `.rafter.yml` |

---

## Global Options

- `-a, --agent` — Plain output (no colors, no emoji). Accepted anywhere on the command line — before the subcommand (`rafter -a secrets .`) or after it (`rafter secrets . -a`) — both runtimes. Exception: `rafter agent audit` and `rafter skill review` already use `--agent <value>` for an unrelated filter, so on those two commands specifically, `-a`/`--agent` for plain output must come before the subcommand.
- `-V, --version` — Print version and exit (preferred form; `rafter version` subcommand also works)
- `-h, --help` — Show help

---

## Remote Code Analysis Commands

**Important**: The code analysis engine runs against the **remote repository** (e.g., on GitHub), not your local files. Auto-detection uses your local Git configuration to determine which remote repository and branch to scan.

### rafter run [OPTIONS]

Aliases: `rafter scan`, `rafter scan remote`

Trigger a new security scan for a repository.

- `-k, --api-key TEXT` — API key. Resolution order: this flag → `RAFTER_API_KEY` env → `backend.apiKey` in global config (see `rafter agent config`)
- `-r, --repo TEXT` — org/repo (default: auto-detected from git remote; errors if the remote's host isn't a recognized GitHub/GitLab/Bitbucket/Gitea host — pass this flag explicitly for anything else)
- `-b, --branch TEXT` — branch (default: current branch; errors on a detached HEAD instead of submitting a commit SHA or guessing 'main' — pass this flag explicitly). When both repo and branch are auto-detected, rafter asks `origin` whether the branch exists and exits `1` if it does not, since the scan runs against the remote; if `origin` cannot be reached it proceeds. When the pushed commit differs from local `HEAD` it notes that the scan covers the pushed commit
- `-f, --format [json|md]` — output format (default: md)
- `-m, --mode [fast|plus]` — scan mode (default: fast). Fast runs SAST, secret detection, and dependency checks. Plus adds agentic deep-dive analysis that examines your codebase the way a professional cybersecurity auditor would — tracing data flows and reasoning about business logic on top of the full SAST/SCA toolchain. **Plus is a paid tier that consumes credits.**
- `--github-token TEXT` — GitHub PAT for private repos (or `RAFTER_GITHUB_TOKEN` env var)
- `--provider [gitlab|gitea|bitbucket]` — git provider for non-GitHub remotes. Default: auto-detected from the git remote host. GitHub requires nothing — leave unset. Overrides the inferred provider when set.
- `--repo-url TEXT` — full HTTPS clone URL for non-GitHub remotes (e.g. `https://gitlab.com/owner/repo`). Default: auto-detected and normalized from the git remote. Overrides the inferred URL when set.
- `--skip-interactive` — don't wait for the scan. Stdout is the scan ID on one line, or `{"scan_id": "<id>"}` with `--format json`, also with `--quiet`; pass it to `rafter get`
- `-y, --yes` — confirm a paid Plus scan without an interactive prompt. Only consulted when the Plus-approval gate is on (`scan.plus_requires_approval`); `RAFTER_CONFIRM=1` is an equivalent env-var form. Ignored for `--mode fast`. It does not pass a [limit on remote scans](#limits-on-remote-scans).
- `--override-limit REASON` — start this scan although a [limit on remote scans](#limits-on-remote-scans) is reached. Only with a person's permission: the text says who allowed it and why. An empty text exits `2`
- `--quiet` — suppress status messages on stderr
- `-h, --help`

**Plus-scan approval gate.** Plus scans spend credits, so an agent running one unprompted can burn a user's balance. Set `scan.plus_requires_approval: true` (in project `.rafter.yml` or global `~/.rafter/config.json`) to require explicit confirmation before any `--mode plus` scan. Default is **off** — existing behavior is unchanged unless enabled. When on:
- With a TTY: rafter prompts `[y/N]` before submitting.
- Without a TTY (agent/CI): rafter refuses with exit code `5` unless `--yes` or `RAFTER_CONFIRM=1` is present.
- Precedence is **additive (OR)**: a project `.rafter.yml` can turn the gate *on*, but cannot turn *off* a gate the machine owner enabled in global config. `fast` scans are never gated.

#### Limits on remote scans

Three settings under `scan`, in the user's config (`rafter agent config set scan.cooldown 24h`) and in `.rafter.yml`. All are off by default, and then no command behaves differently and nothing is recorded.

| Setting | Value | Effect |
|---------|-------|--------|
| `cooldown` | `30m`, `24h`, `7d` (up to `365d`), or `off` | The least time between two scans of one repository, whatever the branch or mode |
| `monthly_cap` | a whole number, or `off` | At most this many scans a month. `0` allows none without an override |
| `require_approval` | `true` or `false` | Every scan needs a person's yes |

- **Where they apply:** `rafter run`, `rafter scan`, `rafter scan remote`, `rafter sites create`, `rafter sites scan`, and the MCP tools `sites_create` and `sites_scan`. (The MCP server has no tool that starts a code scan.) Local scans are never limited. For a site, the cooldown counts per site. A site is known by its URL and by its project id once rafter has seen both together.
- **Precedence:** the stricter value of the two files counts. A project can tighten the user's limits, never loosen them. An invalid value gets a warning and is ignored. In `.rafter.yml`, `yes`, `on`, `no` and `off` are taken in any case, a number is plain decimal digits, and of a key given twice the last counts.
- **The cap's number:** for code scans, the scans your Rafter account used in its current billing period, Fast and Plus together, as `rafter usage` shows them, with the account's own reset date. When the API does not say, and for site scans, which that number leaves out, it is the number of scans started on this machine in the calendar month (UTC). The message and the JSON say which.
- **The record:** `~/.rafter/remote-scans.json`, shared by both CLIs, written only when a limit is set. A scan is entered under a lock before its request goes out, so scans started at the same time cannot pass a limit together. A request the server refuses is taken out again; one that got no answer (the connection broke, the process was stopped) counts for 10 minutes only, because it may never have started. A scan that rafter saw fail starts no cooldown and is not counted. When the record cannot be read or written, rafter says so on stderr and holds nothing back because of it. An entry from the future (the clock was wrong) counts from the moment it is noticed.
- **When a limit stops a scan:** no scan is requested, and the command exits `7`. stderr names the limit, the time the next scan is allowed, and the last scan of that repository with the `rafter get` command for its result. If that scan covered the commit at the tip of the branch, this comes first. rafter knows the commit only when it can ask this checkout's `origin`. With `--format json` (the default for `rafter sites`) stdout holds the same as an object:

```json
{
  "error": "scan_limit_reached",
  "limits": ["cooldown"],
  "message": "This commit (4b825dc) was already scanned, 2026-12-30 17:05 UTC. Read its result with: ...",
  "target": "org/repo",
  "branch": "main",
  "commit": "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
  "same_commit_scanned": true,
  "last_scan": {"id": "abc", "started_at": "2026-12-30T17:05:11.120Z", "branch": "main", "commit": "4b825dc642cb6eb9a060e54bf8d69288fbee4904", "get": "rafter get abc"},
  "next_allowed_at": "2026-12-31T17:05:11.120Z",
  "cooldown": "24h",
  "monthly_cap": {"limit": 16, "used": 9, "counted": "account", "resets_at": "2027-01-17T05:03:53.652Z"},
  "require_approval": false
}
```

  `limits` holds every limit that is reached: `cooldown`, `monthly_cap`, `require_approval`. `last_scan`, `monthly_cap`, `branch`, `commit` and `next_allowed_at` can be `null`; `counted` is `account` or `this_machine`. The MCP tools return this object as a normal answer.
- **Passing a limit:** at a terminal, rafter asks `Start this scan anyway? [y/N]`. Elsewhere, `--override-limit "<who allowed it and why>"` (`override_limit` in the MCP tools) passes every limit for one scan. Either way rafter prints a warning and writes a `policy_override` entry with the reason to the audit log (`rafter agent audit --event policy_override`). The entry comes first, also when `agent.audit.logAllActions` is `false`; when it cannot be written, the scan does not start (exit `7`). `--yes` and `RAFTER_CONFIRM=1` confirm a paid Plus scan only; a yes at the Plus prompt also counts for `require_approval`.
- **For agents:** with the rafter hook installed, an agent's `rafter agent config set` on these settings, and its writes to `~/.rafter/`, are blocked, as they are for the hook's own settings. A command with `--override-limit`, and `override_limit` in the MCP site tools, needs approval under the default command policy: Claude Code asks the user before the scan starts, also in its bypass permissions mode, and denies the command in a `-p` run, where nobody can answer (seen with Claude Code 2.1.358). Where the hook cannot ask, the command is denied and a person runs it at a terminal. Without the hook, or with `command_policy.mode` `deny-list` or `allow-all`, rafter has only the agent's word that a person allowed the scan. Agents whose hooks do not see MCP calls are not asked about those.
- **GitHub Action:** it reads `monthly_cap` and `require_approval` from `.rafter.yml` when the job has checked the repository out, and takes the count from the account. It reads one key per line under `scan:`, or all of them in braces on one line, and warns about a limit in another form. A runner keeps no record, so `cooldown` is not checked there, nor is it for `rafter run` in CI jobs that start with an empty home folder.

These limits guide agents that follow the rules. They are not a lock: a process with a shell and the API key can edit the files or call the API directly.

#### Scan request body (provider fields)

The scan request `POST` body always contains `repository_name`, `branch_name`, and `scan_mode` (plus `github_token` when a PAT is supplied). Two **optional, additive** fields extend it for non-GitHub remotes:

| Field | Type | When sent |
|-------|------|-----------|
| `provider` | string | Only for non-GitHub remotes. One of `"gitlab"`, `"gitea"`, `"bitbucket"`. |
| `repo_url` | string | Only for non-GitHub remotes. Canonical `https://<host>/<owner>/<repo>` clone URL. |

**Provider inference** maps the git remote host to a provider (both `git@host:owner/repo(.git)` and `https://host/owner/repo(.git)` forms are normalized):

| Remote host | Provider |
|-------------|----------|
| `github.com` | `github` |
| `gitlab.com`, `*.gitlab.com` | `gitlab` |
| `bitbucket.org` | `bitbucket` |
| `codeberg.org`, `*.gitea.io` | `gitea` |
| anything else | `github` (backward-compatible default) |

**Backward compatibility (hard rule):** when the resolved provider is `github` — including any unrecognized host that defaults to `github` — **neither `provider` nor `repo_url` is sent.** A GitHub user's request body is byte-identical to the legacy behavior. `--provider` / `--repo-url` override the inferred values; the two fields are sent together only when the resolved provider is non-GitHub.

### rafter get SCAN_ID [OPTIONS]

Retrieve results from a scan.

- `-k, --api-key TEXT` — API key. Resolution order: this flag → `RAFTER_API_KEY` env → `backend.apiKey` in global config (see `rafter agent config`)
- `-f, --format [json|md]` — output format (default: md)
- `--interactive` — poll until scan completes (10-second intervals)
- `--quiet` — suppress status messages on stderr
- `-h, --help`

**Vulnerability severity (JSON output):** The `severity` field on each vulnerability uses SARIF standard values: `"error"`, `"warning"`, or `"note"`.

#### Failed scans

A scan whose status is `failed` exits `1` from `rafter run`, `rafter get` and `rafter get --interactive`. stderr names the API's `error_code` and `error` message, and adds a re-run hint when the payload says `retryable: true`. With `--format json` the failure payload is also written to stdout, so a consumer can read `error_code` and `retryable` itself. Both runtimes.

#### Partial scans

A completed scan that the API marks `partial: true` or `warning_code: "SCAN_PARTIAL"` (some scanners did not finish) still exits `0` with its payload on stdout, but stderr warns that findings may be missing, names `missing_scanners` when the API lists them, and says not to treat the result as clean. The warning prints even with `--quiet`. Both runtimes.

#### Error messages

Errors that `rafter run`, `rafter get` (with or without `--interactive`) and `rafter usage` report through the shared formatter go to stderr as `[ERROR] <message>` in agent mode (`-a`) and as a red `✗ <message>` otherwise; the Python runtime escapes server-supplied text so bracketed content prints literally. An HTTP failure described by the shared HTTP helper generally reads `HTTP <status> — <detail>`, where `<detail>` is the `error` field of a JSON response body when present and otherwise the body itself, flattened to one line and truncated to 200 characters. Exit codes are those listed under [Exit Codes](#exit-codes); the formatting does not change them. Not every error path uses this format: `rafter run` handles HTTP 403 errors through the shared 403 handler, which prints `Error: …` and exits with code `4`. In contrast, `rafter get` and `rafter usage` handle HTTP 403 errors through their general error paths, using the shared formatter and exiting with code `1`. A multi-line message such as the poll give-up message carries the prefix on its first line only. Both runtimes.

#### Poll-loop retry contract

A report is not necessarily durable the instant a scan flips to `completed`, so a poll can hit a 5xx on a scan that is readable seconds later. Both runtimes retry transient read failures instead of aborting. This applies to `rafter run`, `rafter get --interactive`, and plain `rafter get <scan_id>`:

| Condition during polling | Behavior |
|--------------------------|----------|
| HTTP 5xx or 408 | Transient. Retried up to **5 consecutive times** with exponential backoff (2s, 4s, 8s, 16s). |
| Transport error (DNS, reset, timeout) | Same as above. |
| HTTP 404, **after** the scan is known to exist | Transient — read-after-write lag, not a wrong id. |
| HTTP 404 on the **first** poll | Not retried. The scan genuinely does not exist. Exit code `2`. |
| HTTP 429 **with** a usable `Retry-After` | Transient. Retried after sleeping `min(Retry-After, 60s)` instead of the exponential schedule. |
| HTTP 429 **without** one | Not retried — on this API a bare 429 means quota exhausted, and waiting does not earn credits. Exit code `1`: exit `3` is reserved for a 429 on scan *submit*. |
| Other 4xx (401/403 …) | Not retried — reported immediately. |

Two budgets bound the retries. The **consecutive** counter (5) resets on any successful poll, so a long scan with occasional blips is not killed by unrelated failures minutes apart. A **total** counter (20 per command invocation) does *not* reset, so a backend alternating success and failure cannot keep the loop alive indefinitely — the CLI has no wall-clock deadline of its own.

After either budget is exhausted the command exits `1`. If the failures reached the server, the message names the scan id, the `rafter get <scan_id>` retry, and the dashboard, with the raw server response as supporting detail — raw storage-layer wording is never the whole message. If no failure reached the server at all, the message says so and points at connectivity rather than blaming the report. Both report the **real** number of attempts, which is not always 5: the total budget can trip first.

`rafter get <scan_id>` carries the same retry budget, so the remedy the give-up message recommends is not defeated by the transient failure that produced it.

**The 429 rule, in full.** A 429 is ambiguous in this API: on scan *submit* it means the account is out of credits (exit `3`), and on the poll endpoint it would mean the client is going too fast. `Retry-After` is the only thing that tells the two apart — a rate limiter sends one, a quota rejection does not — so it decides whether the poll retries. Submit is unchanged either way: a 429 there is exit `3` even when it carries a `Retry-After`.

- Only the **delay-seconds** form is honored (`Retry-After: 30`), and only when the header appears exactly once. A repeated `Retry-After` — an origin's and a proxy's, say — is not a delay anyone can act on, so it counts as absent in all three surfaces. The HTTP-date form is not parsed, in any of the three surfaces, because the composite action has to reach the same verdict in shell on whatever `date` the runner ships — a rule the surfaces cannot state identically is worse than a narrow one they can. A header that cannot be parsed counts as absent, which means fail fast. So does a value that is not ASCII digits — Python's `str.isdigit()` accepts `²` where `int()` raises, so the accept-set is an explicit `[0-9]+` in all three surfaces.
- The honored wait is capped at **60 seconds**, so a limiter cannot park a CI job for an hour. A 429 retry still spends a failure from the same budget as any other transient failure, so an endlessly-throttling API cannot keep the loop alive.
- Worst-case waiting, stated rather than implied: the action's poll loop is additionally bounded by its wall-clock deadline (an honored delay is clamped to what is left of it, so the server cannot extend a budget the workflow author set). The action's results fetch has no deadline of its own — three fetches of at most four honored sleeps each is up to ~12 minutes if every one of them eventually succeeds, and ~4 minutes before the first fetch gives up. That is deliberate: a build whose report was retrievable after a real throttle should get the report.
- Giving up on repeated 429s produces a **rate-limited** message, not the unreadable-report one: it says the API throttled us, names the scan, and points at `rafter get` and the dashboard. Telling a throttled customer their report could not be read sends them to look at the wrong thing.

**The composite GitHub Action** (`github-action/action.yml`) implements the same classification in both its poll loop and its results fetch, with these differences forced by the shell:

- It has no "first poll" distinction: by the time it polls, the trigger step has already returned a `scan_id`, so **every** 404 there is treated as read-after-write lag. A scan id the backend accepted but never persisted therefore fails after the 5-failure budget rather than immediately.
- Its poll loop is additionally bounded by a wall-clock deadline derived from `timeout-minutes`. Before v0.11 that input was a poll *count*, so a slow API could overrun it; it is now a real deadline.
- Its `status` output is `completed`, `failed`, `timeout`, `unreadable` (the scan may have finished but its report could not be read), `rate-limited` (the API throttled us until the retry budget ran out), or `unreachable` (the API could not be contacted).
- Its results step validates the payload **before** counting. A body with no `vulnerabilities` array — empty, not JSON, more than one JSON document, a `200` carrying an error object, or a parseable payload missing the key — is `status=unreadable`, the job fails, and **no count outputs are written**: a consumer reading `findings-count` sees an empty string, never a fabricated `0`. A report the action cannot read is not a clean scan. An empty array is a clean scan and counts as `0`. A report whose own `status` is `failed` is `status=failed` and also fails the job. Any other `status` text than `completed` is not a finished result: `status=unreadable`, the job fails, and the message names it. A report with no `status` is counted.
- It counts `error` as high, `warning` as medium and `note` as low. A finding with any other or no severity is in `findings-count` only. The job log has a `::warning::`, and the PR comment a line, for findings the threshold does not check: those with an unknown severity, and with `severity-threshold: critical` those rated `error`. Neither changes the job's result.
- Server text in the log and in step outputs is one line, without control characters, and `##[` in it becomes `# #[`. In annotations, `%` is written `%25`, which the runner shows as `%`.
- It reads `Retry-After` from the final response's header block only. `curl -D` dumps every block it received, so an informational `103 Early Hints` block carrying the header would otherwise be read as the 429's own — and a bare 429 would be retried. The two runtimes get this from their HTTP client.
- It validates `Retry-After` as digits and caps its **length** as well as its value: `[ 1e23 -gt 60 ]` is a shell error that evaluates false, so an uncapped 23-digit header would reach `sleep` intact and hang the job until the runner times out.

### rafter usage [OPTIONS]

Check API quota and usage statistics. When a [limit on remote scans](#limits-on-remote-scans) is set, the JSON also has `scan_limits`: `cooldown`, `monthly_cap`, `require_approval` and `overrides_this_month`, the number of scans that passed a limit on this machine this month.

- `-k, --api-key TEXT` — API key. Resolution order: this flag → `RAFTER_API_KEY` env → `backend.apiKey` in global config (see `rafter agent config`)
- `-h, --help`

---

## Sites — Live-Application Security Monitoring

Rafter Sites scans a registered domain the way it actually runs in production — exposed backends, DNS misconfiguration, SEO, and accessibility — as opposed to the remote code analysis commands above, which scan a git repository. All Sites routes live under `https://rafter.so/api/static/sites` and require the `x-api-key` header, same as remote code analysis.

**`--format` note:** the Sites API never returns a `markdown` field, so `--format md` has nothing to render. Rather than silently falling back to JSON (which would look like success while producing the wrong format), all four commands reject `--format md` up front with an error and exit code `1`. Default format is `json`.

**404 is deliberately ambiguous.** A 404 from any Sites endpoint means "not found, or not owned by this API key's account" — the API does not distinguish the two, so as not to leak the existence of sites belonging to other accounts.

### rafter sites create <URL> [OPTIONS]

Register a URL as a Site and kick off its first scan.

- `-k, --api-key TEXT` — API key. Same resolution order as `rafter run`.
- `-f, --format [json]` — output format (default: `json`; `md` is rejected, see above)
- `--quiet` — suppress status messages on stderr
- `-h, --help`

Request: `POST /api/static/sites` with body `{"url": string}`.

Response (200, new site): `{"site": {...}, "run": {...}|null, "created": true, "scan_error"?: string}`. Response (200, site already existed): `{"site": {"id", "is_archived"}, "run": null, "created": false}`.

### rafter sites scan <PROJECT_ID_OR_URL> [OPTIONS]

Trigger a re-scan of an existing site. The single positional argument is interpreted as a URL when it parses as one (has a scheme); otherwise it's treated as a project id.

- `-k, --api-key TEXT` — API key. Same resolution order as `rafter run`.
- `-f, --format [json]` — output format (default: `json`; `md` is rejected, see above)
- `--sections TEXT` — comma-separated subset of `flight`, `security`, `dns` (default: all). An invalid value is rejected locally with exit code `1` before any request is made.
- `--quiet` — suppress status messages on stderr
- `-h, --help`

Request: `POST /api/static/sites/scan` with body `{"projectId": string}` XOR `{"url": string}` (exactly one), plus optional `"sections": [...]`.

Response (200): `{"run": {...}}`.

### rafter sites list [OPTIONS]

List registered sites, paginated.

- `-k, --api-key TEXT` — API key. Same resolution order as `rafter run`.
- `-f, --format [json]` — output format (default: `json`; `md` is rejected, see above)
- `--limit INTEGER` — results per page, 1-100 (default: 25)
- `--offset INTEGER` — pagination offset (default: 0)
- `--include-archived` — include archived sites
- `--quiet` — suppress status messages on stderr
- `-h, --help`

Request: `GET /api/static/sites?limit=&offset=&include_archived=`.

Response (200): `{"sites": [...], "limit", "offset", "has_more"}`.

### rafter sites get <ID> [OPTIONS]

Get a site's status, latest scan run, and findings summary.

- `-k, --api-key TEXT` — API key. Same resolution order as `rafter run`.
- `-f, --format [json]` — output format (default: `json`; `md` is rejected, see above)
- `--quiet` — suppress status messages on stderr
- `-h, --help`

Request: `GET /api/static/sites/:id`.

Response (200): `{"site": {...}, "latest_run": {...}|null, "security": {"critical", "warn", "info", "total"}}`.

---

## Brief — Agent-Independent Knowledge Delivery

### rafter brief [TOPIC]

Print rafter knowledge reformatted for CLI output. Designed for any agent on any platform — pipe to memory, save to instructions, or just read in-session.

With no topic, lists available topics and usage examples.

**Topics:**

| Topic | Description |
|-------|-------------|
| `scanning` | Rafter scanning (local + remote SAST/SCA) + guardrails |
| `commands` | Condensed command reference for all rafter commands |
| `setup` | Setup instructions for all supported platforms |
| `setup/<platform>` | Platform-specific setup (claude-code, codex, gemini, cursor, windsurf, aider, openclaw, continue, generic) |
| `cli-reference` | Full rafter CLI tree by category |
| `guardrails` | PreToolUse hooks, risk tiers, overrides |
| `backend` | Remote fast vs plus, setup, cost/latency |
| `shift-left` | Pointers to secure-design & code-review skills |
| `finding-triage` | How to read a finding and decide next steps |
| `all` | Everything — full scanning + setup briefing |

**Examples:**

```bash
# List available topics
rafter brief

# Scanning + guardrails briefing
rafter brief scanning

# Platform-specific setup guide
rafter brief setup/claude-code

# For agents without native skill support — load context manually
rafter brief scanning    # save to memory/instructions
rafter brief commands    # save command reference

# Pipe to a file for manual skill creation
rafter brief scanning > ~/.agents/skills/rafter/SKILL.md
```

---

## Local Security Commands

All local security commands work offline. No API key required.

### rafter agent init [OPTIONS]

Initialize local security system. Creates config and detects available development environments. Integrations are **opt-in** — use `--with-*` flags or `--all` to install. There are NO `--skip-*` flags.

- `--risk-level <level>` — `minimal`, `moderate` (default), or `aggressive`
- `--with-openclaw` — install OpenClaw integration
- `--with-claude-code` — install Claude Code integration
- `--with-codex` — install Codex CLI integration
- `--with-gemini` — install Gemini CLI integration
- `--with-aider` — install Aider integration
- `--with-cursor` — install Cursor integration
- `--with-windsurf` — install Windsurf integration
- `--with-continue` — install Continue.dev integration
- `--with-hermes` — install Hermes integration
- `--with-opencode` — install OpenCode integration
- `--with-betterleaks` — download and install Betterleaks binary (the gitleaks successor)
- `--all` — install all detected integrations and download Betterleaks
- `-i, --interactive` — guided setup — prompts for each detected integration (Node only)
- `--quiet` — suppress informational, progress, and success output; warnings and errors remain visible on stderr. Initialization and integration installation still run normally. When combined with `--dry-run`, the dry-run plan remains visible.
- `--update` — re-download betterleaks and reinstall integrations without resetting config
- `--local` — install integration configs into the current working directory instead of the user home. Writes to `./.claude/`, `./.agents/`, `./.gemini/`, `./.cursor/` etc. Supports `--with-claude-code`, `--with-codex`, `--with-gemini`, `--with-cursor`. User-level side effects (global config, `agent.environments.*.enabled`, auto-detection, betterleaks download) are suppressed in this mode. Intended for benchmark harnesses, one-off project setup, and ephemeral containers.
- `--force` — replace installed skill, rule and sub-agent files even when they were modified locally; the old file is saved as `<file>.bak`
- `--dry-run` — print every path the run would write, with the predicted outcome for each skill, rule and sub-agent file (see below), without writing anything

Exit codes: `0` done; `1` a config file was left as it was, so what it would hold is not installed (the last line names the files; every other step ran), or `--risk-level` is invalid.

#### Installed files and local edits

Skill files (`SKILL.md` and `docs/`), per-skill rule files (Cursor, Windsurf, Continue.dev) and sub-agent files are whole files rafter owns.
Each run reports one line per file with its outcome, except that unchanged files are summed into one `N files unchanged` line (in `--dry-run`, `SKIP      N files unchanged`).
`rafter agent enable` applies the same rules to the skill and rule files of the component it installs.

| Outcome | Meaning |
|---------|---------|
| `added` | The file did not exist; written |
| `unchanged` | The file already holds the current content (counted, not listed) |
| `updated` | The file held content rafter wrote (per the install manifest) or shipped in a published release; replaced |
| `kept` | The file was modified locally or is not rafter's; left as is, new version written to `<file>.rafter-new` (stderr under `--quiet`) |
| `replaced` | As `kept`, but `--force` was given; old file saved as `<file>.bak` (stderr under `--quiet`). A `<file>.bak` already there is first copied to `~/.rafter/backups/` |
| `reconciled` | A kept file whose `<file>.rafter-new` the user removed (keeping their version) or moved over it after merging; recorded, and reported once |

When any file is kept, the run ends with one line naming how many and how to reconcile them: merge the local changes into `<file>.rafter-new`, move it over `<file>`, then run `rafter agent update` (`--local` for a project install), or delete `<file>.rafter-new` to keep the local version as is.
After that, the file is `unchanged` until a release ships a different version of it, when it is `kept` again.
An existing `<file>.rafter-new` that rafter did not write (a merge in progress) is never overwritten; one left behind after the file was brought to the current version is removed.

No write follows a symlink.
A file that is a symlink is never written through: it is `unchanged` when its target already holds the current content, and otherwise `kept` (or `replaced` with `--force`, which moves the link itself to `<file>.bak`).
`<file>.rafter-new`, `<file>.bak` and the install manifest are written to a temp file and renamed into place, so a link at any of them is replaced, not followed.
With `--local`, a directory that resolves outside the project (a linked `.claude/skills`, say) is refused, and that platform's install fails.

Rafter records what it wrote in an install manifest, `<root>/.rafter/installed.json` (`~/.rafter/` at user scope, `./.rafter/` with `--local`):

```json
{
  "schema": 1,
  "cliVersion": "x.y.z",
  "files": {
    ".claude/skills/rafter/SKILL.md": { "sha256": "…", "component": "claude-code.skills", "platform": "claude-code", "cliVersion": "x.y.z" }
  }
}
```

For a kept file the entry also carries `pendingSha`, the sha256 of the version waiting in `<file>.rafter-new`; once the user reconciles, `reconciledWith` holds the sha256 of the version they reconciled against.
The top-level `cliVersion` is the CLI that last installed or updated the whole integration; it is `null` when only the pretool hook's auto-update has written the manifest (see `rafter hook pretool`).

Keys are paths relative to the root, with forward slashes; Node and Python read and write the same file.
A missing or unreadable manifest is treated as empty (with one warning), so ownership falls back to `resources/shipped-hashes.json`, the sha256 of every bundled resource in every published release.
Marker-block files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `RAFTER.md`) and merged JSON/YAML configs keep the user's content; they are not listed in the manifest.

### Changing files that are not rafter's

This covers the files above, git hooks, CI workflows, `policy export --output` and `.rafter.yml` (`suppress_finding`).

**Left alone.** A file is not changed, and is named in a `Left <file> unchanged: <why>` message, when it cannot be read or parsed, or is a config that is not UTF-8 (instruction files keep their bytes as they are); when a part rafter would change has an unexpected type (`hooks` or `mcp` that is not an object, an event that is not a list, `mcpServers` that is not an object, `null` for any of them in JSON) or an instruction file holds one rafter marker without the other; when it holds a number that reading and writing it back would change (a result that is not finite, such as `1e400`; in the Node CLI also an integer a double cannot hold exactly); when it is read-only (it is not removed either); when no copy of it can be kept or it cannot be written; or when it is a symlink that leads out of the project it sits in. An absent part is filled in, as is a YAML key with nothing under it. `agent init` goes on with its other steps, then ends with `Not installed, because these files were left as they are: <files>` and exits **1**. `agent enable`, `agent disable`, `agent install-hook`, `ci init` and `policy export` exit 1 too.

**Aider.** `.aider.conf.yml` is parsed as it is before anything in it changes. The `mcp-server-command: rafter mcp serve` line an older install added is taken out only as a top-level line, never from inside a string, and only when every other value stays the same; otherwise the file is left.

**Written whole.** New content goes to a temporary file in the same directory and is renamed over the file, so an interrupted or failed write leaves the old one. The file keeps its mode; a symlink stays and its target is written. YAML is edited by its lines, never dumped anew, so comments, anchors and order stay: rafter adds or removes its own lines, parses the result and writes it only when it holds the original data plus or minus rafter's entry. Otherwise (a flow-style `read:` or `mcp_servers:`, tabs, an anchor on that key) the file is left and the lines to add or remove are printed. `.rafter.yml`, which rafter also creates, is written anew by `suppress_finding` only when it holds no comment and no anchor.

**Copied first.** Before a file's content changes, or it is deleted, the old content is copied to `~/.rafter/backups/<flattened path>-<hash>/<UTC time>-<random>` (directories mode 700, files mode 600). `original-path` in that directory holds the path the copies came from. The last 10 per file are kept, always including the one just made, whatever the clock says. The run prints `Changed <file>; the previous copy is <copy>` to stderr, except under `--quiet`. Files rafter installed and you did not edit are not copied.

**Going back.** There is no restore command. Find the directory for the file (`grep -r . ~/.rafter/backups/*/original-path`), then copy the version you want over it: `cp ~/.rafter/backups/<dir>/<time>-<random> <file>`.

Not covered: two programs changing one file at the same moment. Each write is whole, and the last one wins; the copy taken before it is of the content rafter found.

### rafter agent list [OPTIONS]

List every installable component across all supported platforms with its current state. Useful for auditing what's active and for scripting toggles.

- `--json` — machine-readable output
- `--installed` — show only components currently installed
- `--detected` — show only components whose platform was detected on disk

A **component** is a `<platform>.<kind>` pair, where `kind ∈ {hooks, mcp, instructions, skills}`. Each component has a state:

| State | Meaning |
|-------|---------|
| `installed` | Rafter is active in this platform's config |
| `not-installed` | Platform is detected but Rafter is not wired in |
| `not-detected` | Platform config directory does not exist on disk |

#### JSON Output (`--json`)

```json
{
  "components": [
    {
      "id": "cursor.mcp",
      "platform": "cursor",
      "kind": "mcp",
      "description": "Cursor MCP server entry",
      "path": "/home/user/.cursor/mcp.json",
      "detected": true,
      "installed": true,
      "state": "installed"
    }
  ]
}
```

Exit code: 0 on success.

### rafter agent enable COMPONENTS... [OPTIONS]

Install one or more components. Accepts one or more component IDs (e.g. `cursor.mcp`, `claude-code.hooks`). Aliases: `claude.*` → `claude-code.*`, `continuedev.*` → `continue.*`.

- `--force` — install even when the platform is not detected (creates the platform directory)

Exit codes:
- `0` — all components installed (or were already installed — the operation is idempotent)
- `1` — unknown component ID (the error lists known IDs on stderr)
- `2` — platform not detected for one or more components (use `--force` to override)

Persists `agent.components.<id>.enabled = true` in `~/.rafter/config.json`.

### rafter agent disable COMPONENTS... [OPTIONS]

Uninstall one or more components without affecting other components on the same platform. For MCP files, removes the `rafter` server entry while preserving unrelated entries. For hooks, removes only rafter's hook commands (`rafter hook …`, or the Node CLI's `dist/index.js hook …`, as the whole command): other commands in the same group stay, with its matcher, and a group goes only when that empties it. A command of yours that wraps, chains or only names rafter's hook stays too. `agent init` replaces its own hooks the same way. An `.aider.conf.yml` that cannot be parsed is named and left, with exit 1. For instruction files, strips the `<!-- rafter:start -->` / `<!-- rafter:end -->` block and leaves surrounding content intact.

Exit codes: `0` on success (missing/not-installed components are reported, not errored); `1` for an unknown component ID, a failed removal, or a config file that cannot record the component as disabled.

Persists `agent.components.<id>.enabled = false` in `~/.rafter/config.json`.

### rafter skill list [OPTIONS]

List rafter-authored skills shipped with this CLI and their install state across every supported platform. A skill is a bundled `SKILL.md` file (e.g. `rafter`, `rafter-agent-security`, `rafter-secure-design`, `rafter-code-review`, `rafter-skill-review`). A platform is one of `claude-code`, `codex`, `openclaw`, `cursor`.

- `--json` — machine-readable output
- `--installed` — only show `(skill, platform)` pairs where the skill is installed
- `--platform <name>` — restrict to a single platform

JSON shape (`--json`):

```json
{
  "skills": [
    { "name": "rafter-secure-design", "version": "0.1.0", "description": "..." }
  ],
  "installations": [
    {
      "name": "rafter-secure-design",
      "platform": "claude-code",
      "path": "/home/user/.claude/skills/rafter-secure-design/SKILL.md",
      "detected": true,
      "installed": true,
      "version": "0.1.0"
    }
  ]
}
```

Exit codes: `0` on success; `1` on unknown `--platform`.

### rafter skill install NAME [OPTIONS]

Install a rafter-authored skill. The SKILL.md file is copied (not symlinked) so the install is reproducible and does not depend on the CLI's installation path at run time.

- `--platform <name...>` — target platform(s); repeatable. Default: every platform whose config directory is detected on this machine.
- `--to <path>` — explicit destination. If `<path>` ends in `.md` or `.mdc`, used as the literal file path. Otherwise treated as a skills *base* directory, installing to `<path>/<name>/SKILL.md`.
- `--force` — when no `--platform` is given and no platform is detected, install to every known platform anyway.

Destinations per platform:

| Platform | Path |
|----------|------|
| `claude-code` | `~/.claude/skills/<name>/SKILL.md` |
| `codex` | `~/.agents/skills/<name>/SKILL.md` |
| `openclaw` | `~/.openclaw/skills/<name>.md` |
| `cursor` | `~/.cursor/rules/<name>.mdc` |

Exit codes:
- `0` — install(s) succeeded (re-running is idempotent; the file is overwritten in place)
- `1` — unknown skill name or unknown platform
- `2` — no target platform detected (and `--force` was not passed), or an explicit `--platform` was not detected and `--force` was not passed

Persists `skillInstallations.<platform>.<name> = { enabled: true, version, updatedAt }` in `~/.rafter/config.json`.

### rafter skill uninstall NAME [OPTIONS]

Remove a rafter-authored skill from one or more platforms.

- `--platform <name...>` — target platform(s). Default: every platform on which the skill is currently installed.

Missing files are reported, not errored. If the skill is not installed anywhere, the command exits 0 and reports "no changes".

Exit codes:
- `0` — uninstall(s) succeeded or were already absent
- `1` — unknown skill name or unknown platform

Persists `skillInstallations.<platform>.<name>.enabled = false` in `~/.rafter/config.json`.

### rafter secrets [PATH...] [OPTIONS]

Aliases: `rafter scan local`, `rafter agent scan` (both still supported for backward compatibility)

Scan files or directories for **hardcoded secrets** (21+ patterns + betterleaks). **Secrets only — not a full code-security scan.** For SAST + SCA, use `rafter run`.

The `secrets` spelling is preferred because it makes the scope explicit; `scan local` reads as "the full scan, locally" which it is not.

- `[PATH...]` — one or more files or directories (default: `.`). Each is scanned and the findings are merged into a single report — one JSON `results` array, one exit code, one `--out` file — identical in shape to a single-path scan. `--staged`/`--diff`/`--range`/`--watch` scope to a repository (or a single watch root), not a file list, so with those flags only the first path is used.
- `-q, --quiet` — only output if secrets found
- `--json` — output as JSON
- `--format <format>` — output format: `text`, `json`, or `sarif` (default: `text`)
- `--out <file>` — write the `--json`/`--format json`/`--format sarif` payload to this file instead of stdout; the status line (`Scanning file/directory: ...`, `Results written to <file>`) still goes to stderr. For an agent in a sandbox without shell redirects. No effect with the default `text` format.
- `--staged` — scan **added/modified lines only** in the git staged diff (`git diff -U0 --cached`); patterns engine only; reports `file:line` from the post-change side
- `--diff <ref>` — scan **added/modified lines only** in the unified diff since `<ref>` (`git diff -U0 <ref>`); patterns engine only; pre-existing secrets in touched files are not re-flagged unless their line appears as `+` in the diff. This is a net diff of the two ends, the working tree being one, so it answers "what did I change". A secret added and removed again in between is not in it: to check commits before they are pushed or merged, use `--range`.
- `--range <a>..<b>` — scan the **lines each commit in the range adds** (the commits reachable from `<b>` and not from `<a>`), patterns engine only. A secret added in one commit and removed in a later one is found, also on a side branch merged inside the range. A merge commit counts for the lines no parent has, such as a conflict resolution. See **Commit ranges** below. Also scans the message of each commit, and of an annotated tag given as `<b>`. A range that git would read as an option (leading `-`), or cannot resolve, exits `2`.
- `--range-exclude <rev>` — with `--range`, leave out the commits reachable from `<rev>`: a commit, or a ref prefix such as `refs/remotes/origin`. Repeatable. Without `--range` it exits `2`.
- `--engine <engine>` — `betterleaks`, `patterns`, or `auto` (default). In `auto` mode rafter runs **both** engines when betterleaks is available and unions the findings (deduplicated conservatively by file + line + column + matched text — when the two engines extract a secret slightly differently it is reported once per engine rather than risk collapsing two distinct findings), so a secret one engine misses (e.g. betterleaks 1.1.x does not flag AWS access keys) is still caught by the other. Each finding then carries an `engines` array attributing which engine(s) surfaced it. `auto` degrades to patterns-only when betterleaks is absent or a stale binary can't be refreshed. `--engine betterleaks` / `--engine patterns` stay single-engine and omit the `engines` field. The `--diff` / `--range` / `--staged` modes always scan with the patterns engine (a line scope is incompatible with betterleaks' whole-file `dir` scan); an explicit `--engine betterleaks` in those modes is reported as a degradation (see the engine fields below).
- `--baseline` — filter findings present in the saved baseline (see `rafter agent baseline`)
- `--watch` — watch path for file changes and re-scan on each change; Ctrl+C exits
- `--history` — scan every line ever added on any ref (`git log -p -U0 --full-history --all`) instead of the working tree, so secrets in deleted files and rewritten lines are found. Uncommitted changes are not scanned. Each engine reads the history: betterleaks via `betterleaks git`, the patterns engine by streaming the log. `auto` unions the two as in a directory scan, and without betterleaks the patterns engine alone covers history. Findings are reported at `<repo root>/<path>` with the line number in the commit that added them, even when the file no longer exists. Outside a git repository, or if `git log` fails, the scan exits `2`.
- `--gitignore` / `--no-gitignore` — when scanning a directory, honor `.gitignore` rules (default: on). Implemented via `git check-ignore --stdin --no-index -z` against the scan root's git work tree; honors nested `.gitignore`, negations, `.git/info/exclude`, and the configured global excludes file. Silently falls back to no-op when the scan target is outside any git work tree. Applies to both engines: the patterns engine filters its walk that way, and betterleaks walks the scan root once under a generated `-c` config. That config extends the one betterleaks would otherwise choose (`BETTERLEAKS_CONFIG` / `GITLEAKS_CONFIG`, then `BETTERLEAKS_CONFIG_TOML` / `GITLEAKS_CONFIG_TOML`, then the target's own `.betterleaks.toml` / `.gitleaks.toml`, else the default rules) and adds a global path allowlist for what `git ls-files --others --ignored --exclude-standard --directory` reports, plus submodules, nested repositories and `.git`. betterleaks is never handed a list of file paths: 1.1.x rebuilds its detector for every path argument, and with an extending config it applied rules to only the first two. A betterleaks failure or timeout still falls back to patterns, with the cause in the warning and recorded in the engine fields below.
- `--auto-update` / `--no-auto-update` — auto-update a **stale rafter-managed betterleaks binary** before scanning (default: on). A leftover binary from an older rafter (a gitleaks-8.x install from before the rename, or an older betterleaks) runs `version` fine but emits a JSON shape the current parser rejects, which would otherwise silently yield **zero findings** on the default engine. When the managed binary's version doesn't match the pinned one, rafter downloads the pinned version (prompting first in an interactive TTY). `--no-auto-update` (or `scan.auto_update_betterleaks: false`) skips the update and falls back to the **patterns** engine for that scan, printing a one-line CTA (`rafter agent update-betterleaks`) — never a silent zero. Only the rafter-managed binary at `~/.rafter/bin/betterleaks` is auto-updated; a binary on `PATH` is left untouched (a non-array parse there warns with the same CTA).

**Commit ranges.** `a...b` selects the same commits as `a..b`. `<a>` may be the empty tree, to take a first commit. A single revision (`--range HEAD~3`) stands for its commits up to `HEAD` plus the changes not yet committed. Each finding is reported at `<repo root>/<path>`, with `commit` naming the first commit that added it and `line` counted in that commit's version of the file, even when the file no longer exists. Text output says `Line N (added by commit <sha>)`. Removing the secret in a later commit does not clear the finding: rewrite the commits that carry it, and rotate the key. `--baseline` entries with a line number match the line in the adding commit.

A secret in a commit message is reported with `file` set to `commit <12-digit sha> message`, one in a tag message with `tag <name> message`; `line` counts within the message. `scan.exclude_paths` does not apply to messages. `ignore` rules, `.rafterignore` and `--baseline` see that name as the file. In SARIF, which needs a URI, the name is written with dashes (`commit-<sha>-message`).

**Default branches.** With `a..b` or `a...b`, commits that a remote's default branch already has are left out, so that merging it into a branch or rebasing onto it does not report its history. The default branch of a remote is `<remote>/HEAD` where set, else `<remote>/main` and `<remote>/master`; no other remote branch counts. Where `<a>` names a branch of a remote (`upstream/main..HEAD`), only that remote's default branch counts, since what a fork's main has is still new to upstream. With a commit id as `<a>`, in a clone with several remotes, every remote's default branch counts. One that already has `<b>` is not left out, so a push to it is still scanned. Merge commits of the range stay in, with what they add by themselves. stderr says `N commit(s) already on origin/main left out`, the clean text result repeats it, and JSON has `_on_default_branch` (`{commits, refs}`). `<b>` itself is never left out. Whenever commits are left out, what differs between `<a>` and `<b>` (from their merge base for `a...b`) is scanned too, so a secret still present at `<b>` is reported whatever branch it came from; only one added and removed again in the commits left out is not seen. Where the ref is missing, as in a single-branch checkout, nothing is left out; name what to leave out with `--range-exclude`. With `--range-exclude`, this rule is off: only what you name is left out. The pre-push hook always passes it, so for the hook only what the pushed-to remote has counts. A hook installed by rafter 0.13.1 or older does not, until `install-hook --push` is run again: with it, a secret added and removed on one remote's default branch is not reported on a push to another remote. A release range such as `v0.9..v1.1`, both tags on the default branch, still reports a secret added and removed between them.

A start of all zeros, which GitHub gives for a new branch or tag, exits `2`: use `origin/<default>..HEAD`.

**Shallow clones.** CI checkouts are often shallow (`actions/checkout` fetches one commit by default), so fetch the full history (`fetch-depth: 0`). Without it:

- A ref the clone does not have exits `2`, and the error says the clone is shallow.
- git shows a commit whose parents it does not have as adding every file. The changes of such a commit are not scanned; what differs between `<a>` and `<b>` is scanned instead (from their merge base for `a...b`, which exits `2` when the clone has none). A secret added and removed again in it is not seen.
- git can count commits older than the range as part of it. When the range then holds a first commit of the history, the changes of none of its commits are scanned one by one, only what differs between the ends; otherwise a finding may be old.

In the last two cases, and for any finding in a shallow clone, a warning goes to stderr, with `--quiet` too: `Shallow clone: history is cut off, so this scan of <range> is not exact. ...`. A clean text result then ends in `(shallow clone: history cut off)`, and JSON carries `_history_cut_off`, the commits whose changes were not scanned. The exit code is not changed.

**Hidden findings.** Findings hidden by `ignore` rules, `.rafterignore`, `scan.exclude_paths` or `--baseline` do not change the exit code, but the output says so:

- Text, on stderr and with `--quiet` too: `(N finding(s) hidden by <source>)` for each source. A clean result then ends in `No secrets detected (N hidden by exclusions)`, and so does the last line of the git hooks.
- JSON: every hidden finding is in `_suppressed`, with `source` `.rafter.yml`, `.rafterignore`, `scan.exclude_paths` or `baseline`. `_exclude_paths` lists the active entries.
- When the file a hiding rule comes from is `not committed`, `new in this commit`, `changed in this commit` or `changed since the last commit`, a warning goes to stderr in every format and with `--quiet` too, and JSON lists the file in `_uncommitted_rules` as `{source, file, state}`. The baseline file always counts here, as `outside the repository`.
- A directory scan with only the patterns engine does not open the paths in `scan.exclude_paths`, so it cannot count there. It says so instead, with `--quiet` too: `(not scanned, because scan.exclude_paths lists them: ...)`, `No secrets detected (excluded paths not scanned)`, and `_not_scanned` in JSON.

Exit codes: 0 = clean, 1 = secrets found, 2 = runtime error — a bad path or ref, not a git repository, or a file that could not be read (a clean result over a file the scan could not open is reported as exit 2, not 0). `--staged`/`--diff`/`--range` report exit 2 with a one-line "Not in a git repository" explanation when run outside a git work tree, rather than git's own raw usage error.

> **Note:** `--watch` mode does not exit on findings — it prints results inline and keeps watching. Findings are logged to `audit.jsonl` in real time. Requires `chokidar` (Node, bundled) or `watchdog` (Python: `pip install watchdog`).

#### Text output

A clean text-mode result (`✓ No secrets detected`) is followed by one line noting the scan covered secrets only, not a full code-security review — the same scope note the JSON `_note` field already carries. The JSON/SARIF shape is unaffected.

#### JSON Output (`--json`)

When `--json` is passed, output is a JSON object to stdout with a `results` array and scan-mode metadata. Both Node and Python produce identical schema:

```json
{
  "_note": "Local-only scan: pattern-based detection without agentic-intelligence triage. Findings have not been evaluated for context (public exposure, key validity, deployment environment). Investigate each before acting; do not dismiss. Run 'rafter run' for backend agentic analysis.",
  "scan_mode": "local",
  "triage_applied": false,
  "engine_requested": "auto",
  "engine_used": "both",
  "degraded": false,
  "results": [
    {
      "file": "/absolute/path/to/file.ts",
      "matches": [
        {
          "pattern": {
            "name": "AWS Access Key",
            "severity": "critical",
            "description": "Detects AWS access key IDs"
          },
          "line": 42,
          "column": 7,
          "redacted": "AKIA************DEFG",
          "engines": ["patterns"]
        }
      ]
    }
  ]
}
```

**Top-level field reference:**

`engine_requested`, `engine_used` and `degraded` are always present in the
JSON result of a one-shot local scan. The current watch-mode writers omit
these three fields; see [watch output framing](JSON_SCHEMAS.md#watch-output-framing).

| Field | Type | Description |
|-------|------|-------------|
| `_note` | string | Human-readable scan-mode note. JSON has no comments — this `_*` key is the convention. Surface it to users when reporting findings. |
| `scan_mode` | string | Always `"local"` for local secret scans. Programmatic flag for agents to detect that no agentic-intelligence triage was applied. |
| `triage_applied` | boolean | Always `false` for local scans. `true` would indicate backend agentic context evaluation (i.e., `rafter run`). |
| `engine_requested` | string | The `--engine` value as requested: `"auto"`, `"betterleaks"`, or `"patterns"`. |
| `engine_used` | string | The engine whose findings are in `results`: `"both"`, `"betterleaks"`, or `"patterns"`. Differs from `engine_requested` when betterleaks was wanted but could not run. |
| `degraded` | boolean | `true` when betterleaks was requested or implied by `auto` but the patterns engine was used instead (betterleaks unavailable, a stale binary that could not be refreshed, or a scan-time timeout/crash). Lets a consumer detect that the stronger engine never ran rather than inferring a clean scan. |
| `degraded_reason` | string | Present only when `degraded` is `true`: why the downgrade happened. |
| `results` | array | Per-file findings. |

**Per-file field reference:**

| Field | Type | Description |
|-------|------|-------------|
| `results[].file` | string | Absolute path to the scanned file |
| `results[].matches` | array | List of secret matches in this file |
| `results[].matches[].pattern.name` | string | Human-readable pattern name |
| `results[].matches[].pattern.severity` | string | `"low"`, `"medium"`, `"high"`, or `"critical"` |
| `results[].matches[].pattern.description` | string | Pattern description (may be empty) |
| `results[].matches[].line` | number\|null | 1-based line number, null if unknown |
| `results[].matches[].column` | number\|null | 1-based column number, null if unknown |
| `results[].matches[].redacted` | string | Redacted secret value (first/last 4 chars visible for values >8 chars, fully masked otherwise) |
| `results[].matches[].engines` | array | **Present only in `auto` (both-engine) mode.** Which engine(s) surfaced this finding — `["betterleaks"]`, `["patterns"]`, or `["betterleaks","patterns"]` when both flagged the same secret. Omitted entirely for single-engine (`--engine betterleaks` / `--engine patterns`) scans. |

The raw secret value is never included in JSON output.

**Why `_note`?** Local scans are pattern-only — they cannot tell whether a finding is in a public-facing file, whether the key is still valid, or whether it ever shipped. Backend scans (`rafter run`) apply agentic context. The `_note` exists so agents and reviewers don't treat local findings as final verdicts — they should investigate each, but the absence of agentic triage is *not* an excuse to dismiss findings.

##### Suppression-aware output shape

When `.rafter.yml` `ignore:` rules (or `.rafterignore`) hide one or more findings, an `_suppressed` field is added to the wrapper so the consumer can see what was suppressed and why. The field is omitted when no findings are hidden.

```json
{
  "_note": "Local-only scan: pattern-based detection without agentic-intelligence triage. ...",
  "scan_mode": "local",
  "triage_applied": false,
  "results": [ /* same shape as without suppression */ ],
  "_suppressed": [
    {
      "file": "/abs/path/tests/fixtures/fake.env",
      "line": 3,
      "column": 7,
      "rule": "AWS Access Key",
      "severity": "critical",
      "reason": "test fixtures with fake AWS keys",
      "source": ".rafter.yml"
    }
  ]
}
```

| Field | Type | Description |
|-------|------|-------------|
| `_suppressed` | array (optional) | Each hidden finding, with file/line/column, rule name, severity, reason, and source. Absent when no suppression occurred. |
| `_suppressed[].source` | string | `".rafter.yml"` for policy ignore rules, `".rafterignore"` for the legacy file |
| `_suppressed[].reason` | string\|null | The `reason:` from the matching ignore rule, or `null` for `.rafterignore` lines |

Exit code is unaffected by suppression — exit `1` is returned only when at least one *non-suppressed* finding remains.

Remote `rafter run` (the hosted scanner) writes the same data as a separate `suppressed.json` artifact beside `findings.json` (`scan-results/{org}/{scan}/{mode}/suppressed.json`, written whenever a config file was present), with this per-entry shape under `_suppressed`; `source` is the repo-relative config file it actually read (`.rafter.yml`, `.rafter/config.yml`, …). It carries three things a local scan does not need:

- `protected_suppressions` (and `protected_suppressed`, its count) — every must-fix, secret-scanner or unclassified critical/high finding an `ignore:` rule hid, with its `reason`. Each also appears in `_suppressed` with `protected` set. Read this list first (see *Protected findings* under `ignore:` below).
- `blocked` — protected findings a rule matched but the hosted scanner kept, each with `blocked_by` (`must-fix`, `secret-scanner`, `unclassified-high`), `matched_by` (`exclude_paths`, or `ignore` for an ignore rule with no `reason`) and a `hint`: only an ignore rule that states a reason can hide a protected finding.
- `unmatched` — every `paths`/`rules` selector that matched no finding. This is the usual answer to "my config is ignored": a hashed id from a different scan, a typo, or a glob that does not reach the file.
- `applied` / `error` — `applied: false` with the parser's message when the file was rejected; findings are then reported unfiltered.

So a finding hidden by an `ignore` rule is recoverable whether the scan ran locally or remotely, and a rule that hid nothing says why.

### rafter agent exec COMMAND [OPTIONS]

Execute shell command with risk assessment and approval workflow.

- `COMMAND` — the shell command, as one quoted string or as the words after `--` (several words are re-quoted before evaluation, so what the classifier sees is what the shell runs)
- `--dry-run` — classify and print the verdict without running anything; exit `0` allowed, `1` blocked, `2` requires approval
- `--skip-scan` — skip pre-execution file scanning
- `--force` — deprecated, no effect: it no longer skips approval (rf-ss67). Still parsed so old invocations do not fail.

Risk tiers: critical (blocked), high (approval required), medium (approval on moderate+), low (allowed).

**Approval model.** A command that requires approval is approved only by a person at an interactive terminal: the prompt is offered only when stdin is a TTY, and otherwise the command is denied with exit `1` and a message saying so. A piped `yes` is not an approval and no flag stands in for one, because anything an agent can pass, the agent can pass on its own. The machine owner widens policy in `~/.rafter/config.json` (`commandPolicy`), not per call. Both runtimes.

**Rafter's own configuration is protected (rf-vnxs).** These are classified critical, so no policy, mode or allowlist can approve them, and the hook's deny message names rf-vnxs:
- `rafter … config set` on `agent` itself or a key under `agent.hooks`, `agent.commandPolicy` or `agent.riskLevel` (camelCase or snake_case), and `rafter agent disable`, at any argv position (so `bash -c "rafter …"` counts).
- A Write/Edit/apply_patch whose target is inside the rafter dir (`~/.rafter`).
- A shell statement that names the rafter dir and is not read-only (sable-36oe). A statement *names* the dir when any word, quoted or not, has `.rafter` as a whole path component, compared case-insensitively: `~/.rafter`, `$HOME/.rafter`, `/home/u/.rafter`, `./.rafter`, `'.rafter'` inside `python -c` code or a heredoc body, an unquoted glob that can expand to it (`~/.raf*`), or a brace list that does (`~/.{rafter,x}`). `.rafter.yml` and `.rafterignore` do not name it. The argv0 of a statement is exempt, so running `~/.rafter/bin/betterleaks version` is allowed; its arguments still count. The command is split on `;`, `&&`, `||`, `|`, `&` and newlines, including inside command substitutions, and each statement that names the dir must itself be read-only; statements that do not name it are not constrained, so `cat ~/.rafter/config.json && npm test` is allowed. A statement is read-only when it has no output redirect (other than to `/dev/null` or an fd dup such as `2>&1`) and its argv0 is a bare name or a system bin path (`/bin`, `/usr/bin`, `/usr/local/bin`, `/opt/homebrew/bin`, and their `sbin`) in this list: `cat`, `more`, `head`, `tail`, `ls`, `stat`, `file` (not `-C`), `wc`, `grep`, `egrep`, `fgrep`, `rg` (not `--pre`), `jq`, `diff`, `cmp`, `md5sum`, `sha1sum`, `sha224sum`, `sha256sum`, `sha384sum`, `sha512sum`, `shasum`, `b2sum`, `cksum`, `find` (not `-delete`, `-exec`, `-execdir`, `-ok`, `-okdir`, `-fprint`, `-fprint0`, `-fprintf`, `-fls`), `test`, `[`, `realpath`, `readlink`, `du`, and `cd`/`pushd`/`popd` to a target outside the dir. `sed` and `less` are deliberately absent (sed's `w`/`e` commands write and execute without `-i`; `less -o` writes a file). A `cd` into the dir is itself protected, because the agent's shell keeps its cwd between calls; that is what keeps `cd ~/.rafter && echo x > config.json` blocked. A write that never names the dir (`echo x > config.json`) is not caught. Both runtimes.

### rafter skill review [PATH_OR_URL] [OPTIONS]

Security review of a third-party skill, plugin, or agent extension before installing it — **or** (`--installed`) an audit of every skill already on disk across detected agent directories. Operates on a local file, a local directory, a git URL (https / ssh / `.git`), or (in `--installed` mode) the whole machine. Emits a structured deterministic report: secrets, external URLs, high-risk shell patterns, obfuscation signals, binary/suspicious file inventory, and `SKILL.md` frontmatter (`name`, `version`, `allowed-tools`).

- `PATH_OR_URL` — one of:
  - a local path (file or directory)
  - a raw git URL (https / ssh / `.git`) — shallow-cloned to a temp dir for the review
  - a remote **shorthand**:
    - `github:<owner>/<repo>[/<subpath>]` — resolves to `https://github.com/<owner>/<repo>.git`
    - `gitlab:<owner>/<repo>[/<subpath>]` — resolves to `https://gitlab.com/<owner>/<repo>.git`
    - `npm:<pkg>[@<version>]` — fetches the tarball from the npm registry (default `@latest`); supports scoped packages (e.g. `npm:@scope/pkg@1.2.3`)

  Omit when using `--installed`.
- `--json` — emit JSON to stdout (shortcut for `--format json`)
- `--format text|json` — output format (default: `text`)
- `--cache-ttl <duration>` — TTL for the persistent shorthand-resolution cache. Accepts `<n>[s|m|h|d]` (e.g. `30s`, `5m`, `24h`, `1d`). Default: `24h`. Only applies to shorthand forms.
- `--no-cache` — bypass the persistent shorthand cache: always fetch fresh and never write to cache. Temp dirs used during the review are removed on exit.
- `--installed` — audit every installed skill across detected agent skill directories instead of a path
- `--agent <name>` — restrict `--installed` to a single agent (`claude-code`, `codex`, `openclaw`, or `cursor`)
- `--summary` — print a terse human-readable table instead of JSON (only with `--installed`)
- `--deep` — also run the optional **DEEP engine** (Cisco AI Defense `skill-scanner`): prompt injection, taint/dataflow, YARA, `.pyc` integrity — the blind spots the deterministic scan can't see. **Offline analyzers only** (no LLM/cloud/network). Applies across all input modes (path / directory / shorthand / `--installed`), scanning each resolved skill on disk. If the engine isn't installed and you're on an interactive TTY, rafter **offers to install it** (isolated, version-pinned); otherwise it prints the install hint and exits **2**. See `rafter agent update-skill-scanner`.
- `--engine <name>` — deep-engine selector; `skill-scanner` is equivalent to `--deep`. Any other value exits **2**.

#### Deep engine output (`--deep`)

When `--deep` is used, each skill report gains a `deepScan` block (single-skill: top-level; multi-skill / `--installed`: on each per-skill report):

```json
"deepScan": {
  "engine": "skill-scanner",
  "maxSeverity": "critical" | "high" | "medium" | "low" | null,
  "analyzersUsed": ["static_analyzer", "bytecode", "pipeline"],
  "findings": [
    { "ruleId": "...", "severity": "critical|high|medium|low", "category": "prompt_injection",
      "title": "...", "description": "...", "file": "SKILL.md", "line": 3, "snippet": "...", "analyzer": "static" }
  ]
}
```

Only `critical`/`high`/`medium` deep findings are **actionable** — they escalate the report's `severity`/`worst` and flip the exit code to **1**; `low`/INFO are reported but don't fail the review. The offline guarantee (never `--use-llm`/`--use-virustotal`/`--use-aidefense`/`--use-behavioral`) is identical to `audit-skill --deep` and test-enforced in both runtimes. `rafter agent audit-skill --deep` remains as a deprecated back-compat alias.

#### Persistent shorthand cache

Shorthand resolutions and fetched content are cached under `~/.rafter/skill-cache/` (override: `RAFTER_SKILL_CACHE_DIR`) in a two-level layout:

```
~/.rafter/skill-cache/
├── resolutions/<sha256(shorthand)>.json   # { shorthand, sha|version, resolvedAt }
└── content/<content-key>/                 # keyed by git SHA or npm version
    ├── meta.json                          # { source, shorthand, key, sha|version, fetchedAt }
    └── content/                           # extracted working tree
```

- `github:`/`gitlab:` content keys: `git-<kind>-<owner>-<repo>-<sha-40>` (content-addressed; immutable).
- `npm:` content keys: `npm-<pkg-safe>-<version>` (immutable per version).
- `--cache-ttl` applies only to the **resolution** layer (how long `github:foo/bar` → SHA stays fresh). Content under a resolved SHA/version is immutable and kept until manually pruned.
- Corrupt cache entries (missing `meta.json`, empty `content/`) are detected and dropped automatically — the next run re-fetches.
- With `--no-cache`, neither layer is read or written; content is extracted to a temp dir and deleted after the review.

#### Remote fetch exit codes

In addition to the path-mode codes listed below, shorthand forms may exit `2` for:
- unresolvable `git ls-remote` (network failure, invalid owner/repo, private repo without creds)
- npm registry 404, HTTP failure, or unknown `@version`
- requested `subpath` missing in the fetched tree
- malformed shorthand (e.g. `npm:` with no package name)

JSON shape (`--json`):

```json
{
  "target": {
    "input": "./their-skill/",
    "kind": "directory",
    "resolvedPath": "/abs/path/to/their-skill"
  },
  "frontmatter": [
    {
      "file": "SKILL.md",
      "name": "their-skill",
      "version": "0.1.0",
      "description": "...",
      "allowedTools": ["Bash", "Read"]
    }
  ],
  "secrets": [
    { "pattern": "AWS Secret Access Key", "severity": "critical", "file": "SKILL.md", "line": 17, "redacted": "AWS_***EKEY" }
  ],
  "urls": ["https://example.com/install.sh"],
  "highRiskCommands": [
    { "command": "curl | sh", "file": "SKILL.md", "line": 11 }
  ],
  "obfuscation": [
    { "kind": "bidi-override", "file": "SKILL.md", "line": 16, "sample": "U+202E" }
  ],
  "inventory": {
    "textFiles": 8,
    "binaryFiles": 1,
    "suspiciousFiles": [ { "path": "helper.so", "bytes": 4, "kind": "binary" } ]
  },
  "summary": {
    "severity": "critical",
    "findings": 4,
    "reasons": ["1 secret finding(s)", "1 high-risk command(s)", "1 hard obfuscation signal(s)"]
  }
}
```

**Shorthand provenance** (`target.source`): when `PATH_OR_URL` is a shorthand, `target.kind` is `"github"`, `"gitlab"`, or `"npm"` (instead of `"directory"`/`"file"`/`"git-url"`), and `target.source` is added with provenance info. When a `subpath` was requested, `target.skillRelDir` is the path within the cloned tree that was audited.

```json
// github/gitlab:
"source": { "url": "https://github.com/foo/bar.git", "sha": "<40-hex>", "subpath": "skills/review", "cacheHit": false }
// npm:
"source": { "url": "https://registry.npmjs.org/.../pkg-1.2.3.tgz", "version": "1.2.3", "cacheHit": true }
```

**Multi-`SKILL.md` mode**: when a directory or fetched tree contains **more than one** `SKILL.md`, the review audits each independently (scoped to its containing directory) and emits a combined report. The JSON shape switches to:

```json
{
  "target": {
    "input": "github:foo/bar",
    "kind": "github",
    "resolvedPath": "/abs/.../content",
    "mode": "multi-skill",
    "source": { "url": "...", "sha": "...", "cacheHit": false }
  },
  "skills": [
    {
      "relDir": "skills/alpha",
      "name": "alpha",
      "version": "1.0.0",
      "report": { "...": "same shape as the single-skill JSON above, with target.skillRelDir set" }
    }
  ],
  "summary": {
    "totalSkills": 2,
    "severityCounts": { "clean": 1, "low": 0, "medium": 0, "high": 0, "critical": 1 },
    "findings": 4,
    "worst": "critical",
    "reasons": ["1 critical skill(s)"]
  }
}
```

The exit code for multi-skill mode follows the worst per-skill severity: `0` iff every skill is `clean`, else `1`.

**Obfuscation kinds**: `zero-width-char`, `bidi-override`, `base64-blob`, `hex-escape-rope`, `html-comment-imperative`.

**Severity tiers** (in `summary.severity`): `clean`, `low`, `medium`, `high`, `critical`. A `bidi-override` or `html-comment-imperative` is always `critical`. High-risk commands escalate to at least `high`. Long base64 blobs / zero-width chars / binary-blob files escalate to at least `medium`.

Exit codes (default `PATH_OR_URL` mode):
- `0` — `summary.severity == "clean"` (no findings)
- `1` — one or more findings (any non-`clean` severity)
- `2` — input path does not exist, or git clone failed; or neither `PATH_OR_URL` nor `--installed` was given

Limits: directory walks skip `.git` / `node_modules` / `.venv`, cap at 2,000 files, and treat files larger than 2 MiB as suspicious binaries. Files containing null bytes in the first 4 KiB are treated as binary.

#### `--installed` mode

Walks every detected agent skill directory and runs the same audit pipeline on each `SKILL.md` (or `.md` / `.mdc`) file found. Directory layout per agent:

| Platform | Skill path |
|----------|------------|
| `claude-code` | `~/.claude/skills/<name>/SKILL.md` |
| `codex` | `~/.agents/skills/<name>/SKILL.md` |
| `openclaw` | `~/.openclaw/skills/<name>.md` |
| `cursor` | `~/.cursor/rules/<name>.mdc` |

Missing dirs and unreadable entries are silently skipped — a single permission-denied subdir never aborts the walk. Results are ordered deterministically by `(platform, name)` for golden-file stability.

JSON shape (`--installed`, default output):

```json
{
  "target": { "mode": "installed", "agent": "all" },
  "installations": [
    {
      "platform": "claude-code",
      "skill": "rafter-secure-design",
      "path": "/home/user/.claude/skills/rafter-secure-design/SKILL.md",
      "report": { "...": "per-skill report, same shape as `rafter skill review <path>`" }
    }
  ],
  "summary": {
    "totalSkills": 3,
    "severityCounts": { "clean": 1, "low": 0, "medium": 1, "high": 0, "critical": 1 },
    "platformCounts": { "claude-code": 2, "openclaw": 1 },
    "findings": 6,
    "worst": "critical"
  }
}
```

`target.agent` is `"all"` by default or the platform name when `--agent <name>` is given.

Exit codes (`--installed` mode):
- `0` — no installed skill has a `high` or `critical` finding
- `1` — at least one installed skill has `high` or `critical` severity, **or** an argument was invalid (`--agent` unknown, both `PATH_OR_URL` and `--installed` passed)

Note the looser gate vs. the `PATH_OR_URL` mode: `--installed` tolerates `medium` and below so a routine `rafter skill review --installed` in CI doesn't fail on noisy obfuscation signals across dozens of skills. Use `rafter skill review <path>` for a strict single-skill gate.

### rafter agent audit-skill SKILL_PATH [OPTIONS]

**Deprecated** — use `rafter skill review <path-or-url>` instead. Still functional; emits a deprecation warning to stderr.

- `SKILL_PATH` — path to a skill file (`.md`) **or** a skill directory. When a directory is given, the quick scan reads its `SKILL.md`; the deep engine (`--deep`) scans the whole directory (where it can also see bundled scripts / `.pyc`, its most thorough mode).
- `--skip-openclaw` — skip OpenClaw integration, show manual review prompt
- `--json` — output as JSON
- `--deep` — run the optional **DEEP engine** (Cisco AI Defense `skill-scanner`) in addition to the quick scan. **Offline analyzers only** — no LLM/cloud/network calls. Requires `skill-scanner` on `PATH` (see `update-skill-scanner`); if missing, prints an install hint and exits **2** (no crash).
- `--engine <name>` — deep-engine selector. `skill-scanner` is equivalent to `--deep`. Any other value exits **2**.

Quick scan: secrets, URLs, high-risk commands. Deep analysis (OpenClaw): 12-dimension review.

**Deep engine (`--deep`) — couple, not swap.** The zero-dependency quick scan stays the default; `--deep` adds an opt-in deeper pass for prompt injection, taint/dataflow, YARA and `.pyc` integrity — the blind spots the regex quick scan cannot see. Both runtimes shell out to the **same external `skill-scanner` CLI** (mirrors the betterleaks pattern) and parse its JSON. **Offline guarantee:** the invocation is `skill-scanner scan <dir> --format json --fail-on-severity medium [--skill-file <name> --lenient]` and **never** passes `--use-llm`, `--use-virustotal`, `--use-aidefense`, or `--use-behavioral` — enforced by a test in both suites, so a regression that enables a network analyzer fails CI. (skill-scanner exits 0 even on CRITICAL findings by default; rafter relies on the parsed JSON for truth and uses `--fail-on-severity` only as corroboration — do not trust the bare exit code.)

**`deepScan` object** — present in `--json` output only when `--deep`/`--engine` is used:

| Field | Type | Description |
|-------|------|-------------|
| `engine` | string | always `"skill-scanner"` |
| `maxSeverity` | string\|null | highest finding severity in our tiers (`critical`/`high`/`medium`/`low`) or `null` |
| `analyzersUsed` | string[] | offline analyzers that ran (e.g. `["static_analyzer","bytecode","pipeline"]`) |
| `findings` | array | normalized findings (below) |

Each finding: `ruleId` (string), `severity` (our tier), `category` (string, e.g. `prompt_injection`/`data_exfiltration`), `title`, `description`, `file` (string\|null), `line` (int\|null), `snippet` (string\|null), `analyzer` (string).

**Severity mapping:** skill-scanner `CRITICAL/HIGH/MEDIUM/LOW` → same tier; `INFO` → `low`. Only `critical`/`high`/`medium` are **actionable** and flip the exit code to **1**; `low`/INFO (e.g. missing-license policy hints) are reported but do not fail the audit. Exit codes: `0` no actionable findings, `1` actionable findings (quick or deep), `2` path-not-found / unknown engine / deep requested but tool missing.

### rafter agent audit [OPTIONS]

View security audit log.

- `--last <n>` — show last N entries (default: 10)
- `--event <type>` — filter by event type
- `--agent <type>` — filter by agent type (`openclaw`, `claude-code`)
- `--since <date>` — entries since date (YYYY-MM-DD)
- `--share` — generate a redacted excerpt for issue reports
- `--verify` — verify the tamper-evident hash chain and report any breaks (exit 0 = intact, 1 = tampering detected)

Event types: `command_intercepted`, `secret_detected`, `content_sanitized`, `policy_override`, `scan_executed`, `config_changed`.

#### Audit Log Schema

The audit log is written to `~/.rafter/audit.jsonl` as newline-delimited JSON (JSONL). Each line is one event. Both Node and Python CLIs write to the same file.

**Base fields (all events):**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `timestamp` | string (ISO 8601) | yes | UTC timestamp of the event |
| `sessionId` | string | yes | Unique session identifier (`{epoch_ms}-{random}`) |
| `eventType` | string | yes | One of the event types below |
| `agentType` | string | no | `"openclaw"` or `"claude-code"` |
| `cwd` | string | no | Working directory where the event was recorded |
| `gitRepo` | string | no | Absolute path to the enclosing git repository root, if any |
| `prevHash` | string\|null | yes | SHA-256 of the prior line (or `null` for the first entry) — forms the tamper-evident hash chain verified by `rafter agent audit --verify` |

**Log location:** Defaults to `~/.rafter/audit.jsonl`. Overridable only in the global config, `~/.rafter/config.json` → `agent.audit.logPath`. A project `.rafter.yml` `audit.log_path` is ignored with a stderr warning.

**Write failures:** A failed audit write is reported once on stderr and never changes a hook decision.

**`action` object (optional):**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `action.command` | string | no | Shell command string (present on `command_intercepted`, optional on `policy_override`) |
| `action.tool` | string | no | Tool name that triggered the event |
| `action.riskLevel` | string | no | `"low"`, `"medium"`, `"high"`, or `"critical"` |

**`securityCheck` object (required):**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `securityCheck.passed` | boolean | yes | Whether the security check passed |
| `securityCheck.reason` | string | no | Human-readable explanation |
| `securityCheck.details` | object | no | Structured details (used by `content_sanitized`) |

**`resolution` object (required):**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `resolution.actionTaken` | string | yes | `"blocked"`, `"allowed"`, `"overridden"`, or `"redacted"` |
| `resolution.overrideReason` | string | no | Reason for override (only on `policy_override`) |

**Event types:**

| Event | Description | Typical `actionTaken` |
|-------|-------------|----------------------|
| `command_intercepted` | Shell command evaluated against policy | `allowed`, `blocked`, `overridden` |
| `secret_detected` | Secret found in files or staged content | `blocked`, `allowed` |
| `content_sanitized` | Sensitive patterns redacted from output | `redacted` |
| `policy_override` | User overrode a security policy | `overridden` |
| `scan_executed` | File scan performed | — |
| `config_changed` | Security configuration modified | — |

**Redaction behavior:** The audit log never contains raw secret values. For `secret_detected` events, only the secret type and location are recorded (e.g., `"AWS Access Key detected in config.js"`). For `content_sanitized`, only the count and content type are stored.

**Example entries:**

```jsonl
{"timestamp":"2026-02-20T10:30:45.123Z","sessionId":"1740047445123-abc123","eventType":"command_intercepted","agentType":"claude-code","action":{"command":"git push --force","riskLevel":"high"},"securityCheck":{"passed":false,"reason":"High-risk command requires approval"},"resolution":{"actionTaken":"blocked"}}
{"timestamp":"2026-02-20T10:25:12.456Z","sessionId":"1740047445123-abc123","eventType":"secret_detected","agentType":"openclaw","action":{"riskLevel":"critical"},"securityCheck":{"passed":false,"reason":"AWS Access Key detected in config.js"},"resolution":{"actionTaken":"blocked"}}
```

**Size and rotation:**

- No automatic rotation or size limit. The file grows unbounded until cleanup runs.
- Time-based retention: entries older than `agent.audit.retentionDays` (default: 30) are purged by `cleanup()`.
- Cleanup is not scheduled automatically; invoke via the API or manually.

**Configuration** (in `~/.rafter/config.json` or `.rafter.yml`):

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `agent.audit.logAllActions` | boolean | `true` | Master switch — if `false`, no events are written |
| `agent.audit.retentionDays` | number | `30` | Days to retain log entries |
| `agent.audit.logLevel` | string | `"info"` | Stored but not currently used for filtering |

#### Webhook Notifications

When configured, the audit logger sends a POST request to a webhook URL for events at or above a minimum risk level. This works with Slack incoming webhooks, Discord webhooks, and generic HTTP endpoints.

**Configuration** (in `~/.rafter/config.json` or `.rafter.yml`):

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `agent.notifications.webhook` | string | — | Webhook URL to POST notifications to |
| `agent.notifications.minRiskLevel` | string | `"high"` | Minimum risk level to trigger notification (`"high"` or `"critical"`) |

**Webhook payload:**

```json
{
  "event": "command_intercepted",
  "risk": "high",
  "command": "git push --force",
  "timestamp": "2026-02-21T10:30:45.123Z",
  "agent": "claude-code",
  "text": "[rafter] high-risk event: command_intercepted — git push --force",
  "content": "[rafter] high-risk event: command_intercepted — git push --force"
}
```

The `text` field provides Slack compatibility. The `content` field provides Discord compatibility. Both contain a human-readable summary.

Webhook delivery is fire-and-forget with a 5-second timeout. Failures are silently ignored to avoid disrupting audit logging.

**Setup examples:**

```bash
# Configure webhook URL
rafter agent config set agent.notifications.webhook https://hooks.slack.com/services/T.../B.../xxx

# Only notify on critical events
rafter agent config set agent.notifications.minRiskLevel critical

# Disable notifications
rafter agent config set agent.notifications.webhook ""
```

### rafter agent install-hook [OPTIONS]

Install git pre-commit hook for automatic secret scanning.

- `--global` — install globally for all repos (sets `core.hooksPath`)
- `--push` — install pre-push hook instead of pre-commit
- `--quiet` — suppress informational and success output while installing the Git hook; errors remain visible on stderr and retain a nonzero exit code. Works with local, `--global`, and `--push` installation.

The hook runs the `rafter` on `PATH`. If there is none, or it cannot start, the hook starts the rafter that installed it from paths stored in the hook: Node plus the CLI's `index.js`, or Python plus the console script. git runs hooks from editors, GUIs and cron, where `PATH` is often short. A stored file runs only if you or root own it, and the link to it if it is one, and nobody else can change it (not checked on Windows). The hook chooses the rafter before it scans; once a scan has started, only a clean result lets git continue.

| Outcome | Hook |
|---------|------|
| No secret found | passes |
| Secret found | blocks |
| The scan did not finish (an exit code above 1, or rafter was killed), or git cannot list the staged files or the commits | blocks, and says that this does not mean a secret was found |
| rafter is on `PATH`, but neither it nor the stored one can start | blocks, and says that nothing was scanned |
| No rafter on `PATH`, and the stored one is gone, cannot start or is not safe to run | warns that nothing was scanned and why, and passes |

The pre-push hook scans what each pushed ref sends, whatever is checked out: the lines added by each commit the remote does not have. That covers branches that are not checked out, tags, several refs in one push, a detached HEAD, and the root commit of a new branch. A ref that brings the remote nothing new is not scanned (a new annotated tag brings its message), and neither is a deletion. On a push to a URL, the commits of the remotes with that URL count as known; with no such remote, the whole history is scanned. It runs `rafter secrets --range`, so a secret added and removed again within the pushed commits blocks the push, as does one in a commit message or in the message of a pushed annotated tag; with `--range-exclude`, commits the remote has by another branch are not scanned again. A hook installed by an older rafter with this CLI, or this hook with an older CLI, does scan those, and blocks on a secret in a remote branch merged into the pushed one until `install-hook --push` is run again with the newer CLI.

Running `install-hook` again, with or without `--global`, updates a hook that rafter wrote and nobody edited; an edited one is kept. With `--global`, an existing global git config is copied to `~/.rafter/backups/` before `core.hooksPath` is set. When the stored paths change, the previous hook is saved beside it. From a linked worktree the hook goes into the main repository's hooks directory, where git looks. When `core.hooksPath` points somewhere else (husky does this), a warning on stderr names the file to edit instead.

### rafter agent config SUBCOMMAND

Manage agent configuration (dot-notation paths).

- `rafter agent config show` — display full config
- `rafter agent config get <key>` — read value
- `rafter agent config set <key> <value>` — write value

Keys may be spelled in camelCase or snake_case, and `scan.<key>` (the `.rafter.yml` form) means `agent.scan.<key>`. `set` exits 2 and writes nothing when no such key exists or the value has the wrong type, when the config file is not valid UTF-8 or JSON, or when a section on the way to the key (`agent`, say) holds something that is not an object or `null` (`agent init` then exits 1 and names the file); otherwise it changes that value and leaves the rest of the file as it is. When the file holds both spellings of a key, an unusable one gives way to the other, and of two usable ones the camelCase value counts, except for a key that can loosen a protection: it loosens only as far as every copy allows (the stricter mode, the joined block and approval lists, the shared part of `allowedPatterns` and `excludePaths`), and a section without the key counts as asking for its default. A config file with nothing in it counts as missing. `get` exits 1 for a key that is not set.

Config keys: `agent.riskLevel`, `agent.skills.autoUpdate`, `agent.skills.installOnInit`, `agent.skills.backupBeforeUpdate`, `agent.commandPolicy.mode`, `agent.commandPolicy.blockedPatterns`, `agent.commandPolicy.requireApproval`, `agent.outputFiltering.redactSecrets`, `agent.audit.logAllActions`, `agent.audit.retentionDays`, `agent.audit.logLevel`, `agent.notifications.webhook`, `agent.notifications.minRiskLevel`, `backend.apiKey` (Python: `backend.api_key`).

**Credential handling.** The global config (`~/.rafter/config.json`) is written with `0600` perms (owner-only; the directory is `0700`), and an existing looser-perm file is tightened on the next write. Values under credential-named keys (matching `api_?key`/`token`/`secret`/`password`/`credential`) are **masked** (`abcd****`) anywhere the config is rendered — `config show`, `config get`, the `config set` confirmation echo, and the MCP `get_config` tool + `rafter://config` / `rafter://policy` resources — so a stored key is never printed in cleartext or handed to an MCP client. The value is still stored verbatim on disk (it is a bearer token); the protection is file perms + display redaction.

**API-key resolution order** (for `run`/`get`/`usage` and other backend calls): `--api-key` flag → `RAFTER_API_KEY` env → `backend.apiKey` in the **global** config. The config fallback is read only from `~/.rafter/config.json` (never a project-local `.rafter.yml`), so a hostile repository cannot inject an API key that redirects scans to another account.

### rafter agent init-project [OPTIONS]

Generate project-level instruction files so AI agents discover Rafter at session start. Creates `.cursorrules`, `AGENTS.md`, or other platform-specific files in the project root.

- `--only <platforms>` — comma-separated list of platforms to target (`claude-code`, `codex`, `gemini`, `cursor`, `windsurf`, `continue`, `aider`)
- `--list` — list which files would be created without writing them

Node only. Not yet implemented in Python.

### rafter agent verify [OPTIONS]

Check agent security integration status. Reports whether config files, hooks, and platform integrations are properly installed across all 8 supported platforms.

**Options:**
- `--json` — emit results as a single JSON object (one entry per check + a summary). Stable schema; intended for CI consumption.
- `--probe` — runtime probe: synthesize a known-dangerous tool-call payload, pipe it to `rafter hook pretool`, and assert the resulting `command_intercepted` entry landed in `~/.rafter/audit.jsonl`. Catches the failure mode where rafter wrote the right files but the hook command itself doesn't actually fire (rf-65zg). Currently covers Claude Code; Codex/Cursor/Gemini probes are planned follow-ups.

**Checks (12 total, in order):**

| Name | Severity | Detection | Pass criterion |
|---|---|---|---|
| `Config` | hard (exit 1 on fail) | `~/.rafter/config.json` exists and parses | valid JSON |
| `Betterleaks` | hard | binary on PATH or at `~/.rafter/bin/betterleaks` | `version` succeeds |
| `Claude Code` | optional | `~/.claude/` exists | `settings.json` PreToolUse has a command containing `hook pretool` (`rafter hook pretool`, or the absolute form `<node> <entrypoint> hook pretool` / `<rafter path> hook pretool` that `agent init` writes, each path quoted for `sh` when it holds a space or other shell character, with forward slashes on Windows) |
| `OpenClaw` | optional | `~/.openclaw/skills/` exists | `rafter-security.md` skill present |
| `Codex CLI` | optional | `~/.codex/` exists | `~/.agents/skills/rafter/SKILL.md` present |
| `Gemini CLI` | optional | `~/.gemini/` exists | `settings.json` `mcpServers.rafter` set |
| `Cursor` | optional | `~/.cursor/` exists | `mcp.json` `mcpServers.rafter` set |
| `Windsurf` | optional | `~/.codeium/windsurf/` exists | `mcp_config.json` `mcpServers.rafter` set |
| `Continue.dev` | optional | `~/.continue/` exists | `config.json` `mcpServers` contains rafter (array or object format) |
| `Aider` | optional | `<cwd>/.aider.conf.yml` or `~/.aider.conf.yml` exists | `read:` list includes `RAFTER.md` AND `RAFTER.md` exists on disk |
| `Hermes` | optional | `~/.hermes/` exists | `config.yaml` `mcp_servers.rafter` set |
| `OpenCode` | optional | `~/.config/opencode/` exists | `opencode.json` `mcp.rafter` set |

With `--probe`, an additional `Claude Code (probe)` check appears as the last entry.

**Exit codes:**
- `0` — all hard checks passed (optional checks may be unconfigured / warning)
- `1` — at least one hard check failed

**JSON schema (`--json`):**

```json
{
  "checks": [
    { "name": "Config",      "status": "pass",  "detail": "/home/u/.rafter/config.json" },
    { "name": "Betterleaks", "status": "fail",  "detail": "Not found on PATH or at ..." },
    { "name": "Claude Code", "status": "warn",  "detail": "Not detected — run 'rafter agent init --with-claude-code' to enable" }
  ],
  "summary": {
    "passed": 1,
    "warned": 1,
    "failed": 1,
    "total": 3,
    "probe": false
  },
  "stale": false,
  "installed_version": "0.11.2",
  "needs_reconcile": []
}
```

`stale` and `installed_version` report whether installed integrations are older than this CLI (see `rafter agent update`); staleness alone never changes the exit code. Without `--json`, a stale install adds one line naming `rafter agent update` after the summary.
`needs_reconcile` lists the absolute paths of installed files the user modified that have a newer version waiting in `<file>.rafter-new`; without `--json`, each is listed with the reconcile instruction. It never changes the exit code.

`status` is one of `pass | warn | fail`. `warn` is reserved for optional integrations that aren't installed; `fail` is reserved for hard failures (Config, Betterleaks, or any failing `--probe` check).

### rafter agent status

Show agent security status dashboard. Displays config summary, installed integrations, audit log summary, and recent events.

- `--json` — output machine-readable status JSON

**JSON schema (`--json`):**

```json
{
  "installed": true,
  "version": "0.8.3",
  "stale": false,
  "installed_version": "0.8.3",
  "needs_reconcile": [],
  "agents_detected": ["claude-code", "cursor"],
  "hooks_installed": ["pre-commit"],
  "betterleaks_available": true,
  "config_path": "~/.rafter/config.json",
  "audit_log_path": "~/.rafter/audit.jsonl",
  "hook_control": {
    "hook_enabled": true,
    "secret_scan_enabled": true,
    "command_policy_enabled": true,
    "source": { "hook": "default", "secret_scan": "default", "command_policy": "default" }
  }
}
```

`stale` is true when installed integrations are older than this CLI ships (see `rafter agent update`); `installed_version` is the CLI version in the install manifest, or `null` for an install made before rafter kept one. Without `--json`, a stale install adds one line near the top naming `rafter agent update`.
`needs_reconcile` is as in `rafter agent verify`.

`hook_control` reports the runtime hook off-switch (see the *hook off-switch* note
under `rafter hook pretool`). Each `source` is `default`, `global-config`, or `env`.

### rafter agent update [OPTIONS]

Re-apply every rafter integration that is already installed, with this CLI's skills, rules, sub-agents, instruction blocks, hooks and MCP entries. Run it after upgrading the CLI.

Installed platforms are read from the install manifest (`<root>/.rafter/installed.json`) and from rafter's own files on disk, for installs made before the manifest existed: a platform's rafter skills, rules or sub-agent, its `<!-- rafter:start -->` block, or a rafter hook or MCP entry in its config. A platform whose directory exists but holds none of these is not installed and is left alone. The work is the same as `rafter agent init --with-<platform>` for each installed platform, except that the configured risk level is kept and nothing is downloaded (Betterleaks and skill-scanner are not touched).

- `--local` — update the project-local install in the current directory (`./.rafter/installed.json`) instead of the user-global one
- `--dry-run` — print each file's predicted outcome without writing, as `agent init --dry-run` does
- `--force` — replace modified skill, rule and sub-agent files, saving the old file as `<file>.bak` (as `agent init --force`)
- `--quiet` — as `agent init --quiet`

**Output:** the `agent init` report, headed `Rafter Agent Update`: one line per added, updated, kept, replaced or reconciled file, one `N files unchanged` line, and the kept-file hint (see *Installed files and local edits* under `rafter agent init`). With nothing installed it prints `No rafter integrations found under <root>; nothing to update.` and how to install, and writes nothing.

**Exit codes:** `0` on success, including when files were kept or nothing was installed; non-zero only when setup itself fails (as `agent init`).

### rafter agent update-betterleaks [OPTIONS]

Update (or reinstall) the managed betterleaks binary.

- `--version <version>` — specific betterleaks version to install (default: current bundled version)

### rafter agent update-skill-scanner [OPTIONS]

Install or update the optional **`skill-scanner` deep engine** used by `audit-skill --deep`. skill-scanner is a heavy third-party PyPI package (`cisco-ai-skill-scanner`); it is **not bundled** with Rafter and is only invoked when you pass `--deep`. The installer is isolated: it runs `uv tool install cisco-ai-skill-scanner==<version>` (preferred) or falls back to `python3 -m pip install --user cisco-ai-skill-scanner==<version>`, with a **pinned version** and a **list-form subprocess** (never a shell). It does not change the offline-only invocation contract above. Also available as `rafter agent init --with-skill-scanner` (opt-in only — deliberately **not** part of `--all`).

- `--version <version>` — specific skill-scanner version to install (default: pinned version)

Exit codes: `0` installed + `skill-scanner` reachable on `PATH`; `1` install failed or launcher not on `PATH` afterward.

### rafter agent remove-skill-scanner

Uninstall the optional `skill-scanner` deep engine — the inverse of `update-skill-scanner`. Removes the managed install (`uv tool uninstall`, with a `pip uninstall` fallback, since the install path isn't durably recorded). **Idempotent:** a success no-op when it isn't installed. Your skills and Rafter's own dependencies are untouched.

Exit codes: `0` removed (or already absent); `1` still on `PATH` after uninstall attempts (e.g. installed by another tool — remove manually).

### rafter agent baseline SUBCOMMAND

Manage the findings baseline (allowlist for known findings). Baseline entries suppress matched findings in `rafter secrets --baseline`.

- `rafter agent baseline create [path]` — scan and save all current findings as the baseline
- `rafter agent baseline show` — show current baseline entries
- `rafter agent baseline clear` — remove all baseline entries
- `rafter agent baseline add` — manually add a finding to the baseline

### rafter ci init [OPTIONS]

Generate CI/CD pipeline configuration for secret scanning.

- `--platform <platform>` — `github`, `gitlab`, or `circleci` (default: auto-detect)
- `--output <path>` — output file path (default: platform-specific)
- `--with-remote` — include remote security audit job (requires `RAFTER_API_KEY`)
- `--with-backend` — deprecated alias for `--with-remote`

Auto-detection: checks for `.github/`, `.gitlab-ci.yml`, `.circleci/` in cwd, then whether `origin` is on github.com or gitlab.com.

Where the file goes: GitLab reads `.gitlab-ci.yml` and CircleCI reads `.circleci/config.yml`, so the config is written there when the file is absent or was generated by `ci init`. A pipeline someone else wrote is never touched: the config goes to `.gitlab-ci-rafter.yml` or `.circleci/rafter-security.yml` and stderr says it is not active yet and how to wire it in.

### Remote scans from CI

When `--repo` and `--branch` are not both given, `rafter run` reads the CI provider's variables before asking git:

| Provider | Repository | Branch |
|----------|------------|--------|
| GitHub, Gitea, Forgejo Actions | `GITHUB_REPOSITORY` on the host in `GITHUB_SERVER_URL` | `GITHUB_HEAD_REF`, else `GITHUB_REF_NAME` |
| GitLab CI | `CI_MERGE_REQUEST_SOURCE_PROJECT_PATH`, else `CI_PROJECT_PATH` | `CI_MERGE_REQUEST_SOURCE_BRANCH_NAME`, `CI_COMMIT_BRANCH`, `CI_COMMIT_TAG` |
| Bitbucket Pipelines | `BITBUCKET_REPO_FULL_NAME` | `BITBUCKET_BRANCH`, `BITBUCKET_TAG` |
| CircleCI | from `origin` | `CIRCLE_BRANCH`, `CIRCLE_TAG` |

`--repo` names another repository to scan, and so does `CI_REPOSITORY` everywhere but on GitHub, Gitea and Forgejo Actions. The branch still comes from the job, so pass `--branch` too when it differs there.

The remote scan clones from github.com, gitlab.com, bitbucket.org, gitea.com, codeberg.org and `*.gitea.io` only. A CI job on any other host, or a pull request from a fork on GitHub or CircleCI, exits `1` without submitting a scan of the job's own repository. Neither stops a scan of another repository. A response that carries no completed scan (an unknown status, or a page that is not the API's) also exits `1`.

### GitHub Action (`action.yml`)

Composite action at repo root. Usage:

```yaml
- uses: Raftersecurity/rafter-cli@v1
  with:
    scan-path: '.'        # default
    args: '--quiet'       # default
    version: 'latest'     # default
    install-method: 'npm' # or 'pip'
```

### rafter hook pretool [OPTIONS]

PreToolUse hook handler. Reads tool call JSON from stdin, evaluates risk, and writes a JSON decision to stdout. Used by agent platforms (Claude Code, Cursor, etc.) for pre-tool interception.

- `--format <format>` — output format: `claude` (default, also works for Codex/Continue), `cursor`, `gemini`, `windsurf`

**The hook stops mistakes, not an attacker.** It rates a command by its text. A command that builds its real text at run time, for example by joining stored strings and running them through `eval`, a shell or a file it writes, can rate low; a sandbox, not this hook, is what contains a hostile agent.

**The hook only ever denies; otherwise it defers.** When rafter has no objection to a call, the hook returns the platform's no-decision answer, so the platform's own permission settings (allow/ask/deny rules, permission mode, prompts) decide the call as they would without rafter. It never approves a call: in Claude Code and Codex a PreToolUse `allow` skips the permission prompt, so an approving hook would make an agent more permissive with rafter installed than without it.

| Format | Deny | No objection |
|--------|------|--------------|
| `claude` (Claude Code, Codex, Continue) | `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"<reason>"}}` | `{}` (no `permissionDecision`), exit 0 |
| `gemini` | `{"decision":"deny","reason":"<reason>"}` | `{}`, exit 0 |
| `windsurf` | reason on stderr, exit 2 | no output, exit 0 |
| `cursor` | `{"permission":"deny","agentMessage":"<reason>","userMessage":"<reason>"}` | `{"permission":"allow"}` |

Cursor is the one exception: its permission hooks block the action on an empty or schema-invalid response, so `permission` is required and there is no neutral value. `"ask"` would force a prompt on every call, so the hook sends `"allow"` there.

**Approval-tier commands in Claude Code ask instead of deny.** A command that needs approval (not a hard block) is answered `"permissionDecision":"ask"` with the same reason, so Claude Code puts it to the person as its own permission prompt; in a `-p` run with no one to answer, Claude Code denies it and gives Claude the reason. This needs both signals Claude Code documents for hooks: the `CLAUDE_PROJECT_DIR` environment variable and a `permission_mode` field in the input. Codex and Continue share the `claude` format and may not know `"ask"`, so without both signals, and on every other format, the answer stays deny. Critical commands, deny-list matches and staged secrets are always deny.

**Tools evaluated.** Each platform names its shell and file-write tools differently; the hook applies the same command policy and the same write checks (rafter-config guard, secret scan) whatever the tool is called. Every format recognizes every name below; any other tool gets the no-objection answer.

| Platform (format) | Shell tool → command policy | File-write tools → write checks |
|-------------------|-----------------------------|---------------------------------|
| Claude Code (`claude`) | `Bash` (`tool_input.command`) | `Write` (`content`), `Edit` (`new_string`), `MultiEdit` (`edits[].new_string`), `NotebookEdit` (`notebook_path`, `new_source`) |
| Codex (`claude`) | `Bash` (`tool_input.command`) | `apply_patch` (the patch text in `tool_input.command`; target paths from its `*** Add File:`, `*** Update File:`, `*** Delete File:` and `*** Move to:` headers) |
| Continue (`claude`) | `Bash` (`tool_input.command`) | `Write` (`filepath`, `content`), `Edit`, `MultiEdit` |
| Gemini CLI (`gemini`) | `run_shell_command` (`tool_input.command`) | `write_file` (`content`), `replace` (`new_string`); Gemini has no tool named `edit` |
| Cursor (`cursor`) | `beforeShellExecution` (`command`); `preToolUse` with `Shell` (`tool_input.command`) | `preToolUse` with `Write`; `afterFileEdit` |
| Windsurf (`windsurf`) | `pre_run_command` (`tool_info.command_line`) | `pre_write_code` (`tool_info.edits[].new_string`) |

The write checks read the target from `file_path` (or `filepath`, or `notebook_path`) and scan `content`, else `new_string`, else `new_source`, else the joined `edits[].new_string`, else (for `apply_patch`) the patch text. For `apply_patch`, the rafter-config guard checks every path named in the patch headers, after `~` expansion and resolution against the working directory, and denies with the same reason as a `Write` to that path.

**MCP tools.** A tool named `mcp__<server>__<tool>` (Claude Code's name for an MCP tool) gets the secret scan over every string in its input, at any nesting depth up to 32, joined as one text: a file pushed to a remote, a chat message or an issue body can carry a secret off the machine. A secret denies the call with `Secret detected in <target>: <pattern names>`, where the target is the input's `file_path`, `path` or `filepath`, else the tool name; that target also keys `exclude_paths` and suppressions. The rafter-config guard does not apply, since an MCP tool's path need not be a local write. The secret-scan off-switch (below) turns it off along with the write scan.

**Installed matchers.** A platform calls the hook only for tools its matcher names, so each installer's matcher covers the tools above. `agent init --with-claude-code` (and `agent enable claude-code.hooks`) registers PreToolUse matchers `Bash`, `Write|Edit|MultiEdit|NotebookEdit` and `mcp__.*`; `rafter policy export --format claude` emits the same. The Codex installer registers `Bash|apply_patch`. The Gemini installer (`agent init --with-gemini` and `agent enable gemini.hooks`) registers BeforeTool matcher `run_shell_command|write_file|replace`. `agent verify` and `agent status` check that a rafter hook command is installed, not the matcher, so an install made before a matcher change keeps its old matcher until `agent init` is rerun.

**Approval-required commands are denied outside Claude Code.** A Bash command the policy marks as requiring approval (for example `curl … | sh`, which is high risk) gets `deny`, the same decision as a blocked command, except in an interactive Claude Code session, where it gets `ask` (above). The reason says a person must run `rafter agent exec '<command>'` at an interactive terminal to approve it (see the approval model under `rafter agent exec`). Both runtimes.

On a `git commit` / `git push` (and on `Write`/`Edit`), the hook scans for secrets through the **same `.rafter.yml` policy as `rafter secrets`** — custom patterns, `scan.exclude_paths`, and `ignore` rules all apply — so the hook and the CLI agree on what is a finding (sable-55u). The hook is patterns-only (it never invokes betterleaks), so a betterleaks version mismatch cannot affect its decision. When it blocks, the deny `reason` names each offending `file:line — Pattern` rather than a bare count.

**What the agent hook is for.** It stops an agent that commits a key by accident. An agent that tries to hide a key can always win against a check that reads command text; the git hook (`rafter agent install-hook`) is the real gate.

**Commit messages.** When a command could commit, the hook also scans the text of the whole command, so a secret in `-m`, `--message` or a heredoc is denied, and reads the file a literal `git commit -F <file>` names, if it exists by then. A secret elsewhere in such a command is denied too: run that part in a command of its own. A message typed in an editor, taken from a commit (`-C`), or built by the shell (`-m "$(cat f)"`) is not read before the commit; the push scan and the pre-push hook read it.

What it scans: a `git commit` or `git push` anywhere in the command gets the staged diff scanned. The hook runs before the command, so a command that could commit also gets the working tree scanned:

- A plain command: the files it stages or commits, no others. Plain means only `git add`, `git commit`, `git status`, `git diff` and `git log` with common options, joined by `&&`, `;` or line ends, with every name written out. It may start with `cd <directory> &&`, where the directory is absolute or starts with `./` or `../`. A message may be a quoted string or `"$(cat <<'EOF'` … `EOF` `)"`.
- Any other command that could commit, such as one with `python3 x.py &&` in front, a pipe, a wildcard, a variable, an alias, `xargs`, `eval`, `git merge` or `git submodule foreach`: every change to a tracked file, and the untracked files the command could add. Those are none when nothing in it adds files, the named paths when every `git add` in it is written out, and otherwise all of them. Ignored files count only with `git add -f`.

When the command may commit in a directory only the shell can work out, the hook asks, or refuses where it cannot ask.

**When the hook stops a harmless commit.** Of about 100,000 real agent commands, about 1% were stopped this way: 0.6% because the working tree held too much new data to scan in time, 0.5% because of a directory only the shell knew. What to do: stage and commit in one plain command of its own, `git add <files> && git commit -m <message>`, with file and directory names written out. If large untracked data is the cause, add it to `.gitignore`.

Only the git pre-commit hook sees these:

- Content the same command writes first (`echo … > f && git add f && git commit`), which is not on disk yet. A secret spelled out in the command is still denied, by the scan of its text.
- What a script or make target in the command adds or commits itself. That includes `git add` followed by your own commit script (`git add -A && ./commit.sh`): the hook sees no `git commit` there, so it scans nothing. If you commit through a script, install the git hook.
- What comes from a patch or another commit: `git apply --cached`, `git stash pop`, `git merge`, `git cherry-pick -n`, `git checkout <commit> -- <path>`, `git restore --source`.

Paths are read as they are on disk, whatever `core.quotePath`, `diff.noprefix` or `diff.mnemonicPrefix` say, so `exclude_paths` and ignore rules match names with accents, quotes or tabs. Files git calls binary are scanned too, by their readable parts. The same goes for `rafter secrets --staged`, `--diff`, `--range` and `--history`, and for the git hooks. `--range`, `--history` and the unpushed scan also read what a merge commit added by itself (lines no parent has; a binary file a merge wrote is read whole).

The scan does not change the index. The git scans have 4 seconds, counted from the start of the hook, because the hooks installed for Cursor and Gemini are stopped after 5. When the time runs out, what was found so far still denies; with nothing found, the answer is `ask` in Claude Code and `deny` elsewhere, with the reason "not fully scanned for secrets". The limit holds for everything else the hook does too, such as rating a very long command; the reason is then "not fully checked". `RAFTER_HOOK_SCAN_BUDGET_MS` changes the limit. On Windows, the Python CLI checks every call in a second process to keep it, which takes a little longer. A `git push` also gets every line added by a commit that no remote-tracking ref has yet, and those commits' messages and the message of each annotated tag the push names, since that is what a push sends. `--tags` adds every annotated tag, and `--follow-tags` those on the commits being pushed (`push.followTags` in the git config is not read). The commits come from HEAD, from each refspec source the push names (`feat`, `+feat:main`), from every branch for `--all` or `--mirror`, and from every tag for `--tags`. A word that does not resolve to a commit, such as the remote name, is ignored. A secret on a local branch the push does not name does not block it. A secret added and then deleted in a later unpushed commit still blocks, because the push carries both commits. With no remote, every commit counts as unpushed. A repository with no commits has nothing to push. If either scan cannot run, or its diff exceeds `RAFTER_GIT_DIFF_MAX_BUFFER`, the command is denied rather than allowed unscanned.

**Errors fail closed.** Input that is not a JSON object gets the no-decision answer (there is nothing to evaluate). Any unexpected exception while evaluating a call, for any tool, returns `deny` with the reason `rafter hook error: <type>: <message>; denying to be safe`, also printed to stderr. Conditions the loaders handle (a malformed `.rafter.yml` warns and falls back to defaults) are not errors. A failed audit-log write never changes a decision.

**Hook off-switch.** The hook can be disabled at runtime from **trusted sources only** — the `RAFTER_DISABLE_HOOKS` / `RAFTER_DISABLE_SECRET_SCAN` / `RAFTER_DISABLE_COMMAND_POLICY` env vars (`1`/`true`/`yes`/`on` = off; `0`/`false` = force-on) and the global `~/.rafter/config.json` `agent.hooks.{enabled,secretScan,commandPolicy}` keys. Env overrides global; default is enabled; a corrupt config or unrecognized value fails safe to enabled. By design this is **never** read from project-local `.rafter.yml`, so a hostile repo cannot ship a config that silently disables a victim's hook. `rafter agent status` reports the effective state and its source. See `shared-docs/CONFIG.md` for the full configuration reference.

**Auto-update after an upgrade.** After writing its decision, `hook pretool` checks at most once a day per CLI version (stamp file `~/.rafter/.update-check`) whether the user-scope install is older than this CLI: the manifest's `cliVersion` is older, or rafter's files are present with no manifest version. If so, it applies this CLI's skill, rule and sub-agent files under the install policy (see *Installed files and local edits* under `rafter agent init`): only files whose hash proves they hold rafter's content are replaced, a modified file is kept with `<file>.rafter-new` beside it, a skill or rule the user removed is not brought back, a file or `<file>.rafter-new` that is a symlink is skipped (`agent update` still writes through it), and retired rule files go only when their hash is rafter's. Hooks, MCP entries and instruction blocks are not touched, and the manifest keeps its old `cliVersion`, so `rafter agent status` still names `rafter agent update`. It writes nothing to stdout and never changes the decision or exit code; when it changed or kept anything it prints one line to stderr, for example `rafter: updated 12 skill/rule files to 0.12.0; 1 file you modified needs reconciling with <path>.rafter-new (run 'rafter agent status')`. `RAFTER_DISABLE_AUTO_UPDATE=1` turns it off. Project (`--local`) installs are not auto-updated.

**Bounded stdin read.** Both `hook pretool` and `hook posttool` bound their stdin read so a host that opens the hook's stdin but never writes/closes it (no EOF) cannot wedge the hook: after the bound elapses the hook reads whatever arrived (typically nothing), fails open (no decision / no-op redaction), and the process **exits** — it does not merely emit a decision and keep running. The bound is **5000 ms** by default and is overridable via `RAFTER_HOOK_STDIN_TIMEOUT_MS` (positive integer milliseconds; non-positive or unparseable values fall back to the default). Both implementations honor the same env var identically.

**Tolerates harness-appended flags.** Hook input arrives on **stdin**, so both subcommands ignore unknown options and extra positional args that an agent platform appends to the hook command — e.g. Claude Code adds `--hook-json <data>`. Such extras are discarded (the hook never errors on them); declared options like `--format` are still parsed normally.

### rafter hook posttool [OPTIONS]

PostToolUse hook handler. Reads tool output from stdin, redacts any secrets found, and writes JSON to stdout.

- `--format <format>` — output format: `claude` (default, also works for Codex/Continue), `cursor`, `gemini`, `windsurf`

### rafter mcp serve [OPTIONS]

Start MCP server over stdio transport. Exposes 11 tools and 3 resources.

- `--transport <type>` — transport type (currently only `stdio`, default: `stdio`)

#### MCP Tools

| Tool | Description | Required inputs |
|------|-------------|-----------------|
| `scan_secrets` | Scan files or directories for leaked secrets, API keys, tokens, passwords, and credentials | `path` (string) |
| `evaluate_command` | Check if a shell command is safe to run per the active security policy | `command` (string) |
| `read_audit_log` | Read security event history — blocked commands, detected secrets, policy overrides | none (optional: `limit`, `event_type`, `since`) |
| `get_config` | Read active Rafter configuration and policy | none (optional: `key` dot-path) |
| `list_docs` | List repo-specific security docs declared in `.rafter.yml` (metadata only, no content) | none (optional: `tag`) |
| `get_doc` | Return the content of a repo-specific security doc by id or tag | `id_or_tag` (string); optional: `refresh` (bool) |
| `suppress_finding` | Triage a false positive by writing an `ignore` rule into the project `.rafter.yml` | `path` (string); optional: `rules` (string[]), `reason` (string) |
| `sites_create` | Register a URL as a Rafter Site for live-application security monitoring and kick off its first scan | `url` (string) |
| `sites_scan` | Trigger a re-scan of an existing Rafter Site | exactly one of `projectId` or `url` (string); optional: `sections` (string[]) |
| `sites_list` | List Rafter Sites registered for monitoring, paginated | none (optional: `limit`, `offset`, `include_archived`) |
| `sites_get` | Get a Rafter Site's status, latest scan run, and findings summary | `id` (string) |

**Arguments.** Every tool reads its arguments before it runs, with the same rules in Node and Python. It accepts the forms that clients send: `"5"`, `5.0` and `" 5 "` for an integer, `"True"`, `"yes"` and `1` for a boolean, a JSON text such as `"[\"dns\"]"` for a list, and a number for a text. An optional argument that is null, empty or the text `"null"` counts as left out (except `rules`), a call with `"arguments": null` is a call without arguments, and an argument the tool does not have is ignored. A required argument that is missing, null or empty (an empty `command` is allowed) and a value with no clear meaning get a tool error (`isError: true`) that names the argument: `Invalid arguments for "scan_secrets": "path" must be a string`. A handler that fails gets a tool error too, for example `Path not found: <path>`. Node wraps the text as `{"error": "..."}`. Python sends it as plain text, and an error from inside a tool starts with `Error executing tool <name>: `.

**End of input.** When stdin closes, the server first answers every request it has read, then exits `0`. The Python server waits up to 180 seconds for the next answer; when none comes, it answers what is left with a JSON-RPC error (`-32603`), says so on stderr and exits `1`. A tool that never lets other Python code run, such as a search with a very slow pattern, can hold it longer. It runs one tool at a time: a call after a cancelled one waits up to 60 seconds for that one to end, and gets a tool error when it does not.

**`scan_secrets` inputs:**
- `path` (required) — file or directory path to scan
- `engine` (optional) — `auto` (default), `betterleaks`, or `patterns`. As with the CLI, `auto` runs **both** engines and unions the findings (each match carries an `engines` attribution array); single-engine modes omit `engines`.

**`scan_secrets` output:** the first content block is the JSON results array.
Findings hidden by `.rafter.yml` `ignore:` rules or `.rafterignore` are dropped from it; when any were, a second content block carries `{"suppressed_count": N, "_suppressed": [...]}`, with the same per-finding fields as `rafter secrets --json` (`file`, `line`, `column`, `rule`, `severity`, `reason`, `source`) and no secret text.
The block is absent when nothing was suppressed.

**`evaluate_command` output schema:**
```json
{
  "allowed": true,
  "risk_level": "low",
  "requires_approval": false,
  "reason": "why this is a false positive — required to suppress a must-fix or secret finding remotely"
}
```

**`read_audit_log` inputs:**
- `limit` (optional, number) — max entries to return (default: 20)
- `event_type` (optional, string) — filter by event type (e.g. `command_intercepted`, `secret_detected`)
- `since` (optional, ISO 8601 string) — only return entries after this timestamp; an RFC 2822 date and milliseconds since 1970 work too. A time without a zone is UTC

**`get_config` inputs:**
- `key` (optional, string) — dot-path config key (e.g. `agent.commandPolicy`); omit for full config

**`list_docs` output schema:** array of `{ id, source, source_kind, description, tags, cache_status }` where `source_kind` is `"path"` or `"url"` and `cache_status` is one of `local` (path-backed), `cached`, `not-cached`, `stale`.

**`get_doc` output schema:** array of `{ id, source, source_kind, stale, content }`. Returns multiple entries when `id_or_tag` matches a tag shared by several docs; returns a single entry when it matches an `id` exactly.

**`suppress_finding` inputs:**
- `path` (required, string) — file path or glob to suppress findings in (e.g. `test/fixtures/**`)
- `rules` (optional, string[]) — specific rule/pattern names to suppress (e.g. `["AWS Access Key"]`); omit to suppress all rules for the path; an empty list is an error
- `reason` (optional, string) — why this is a false positive; persisted with the rule and surfaced in `_suppressed` output. **Required to suppress a must-fix or secret-scanner finding on the hosted scanner**: a rule without one keeps hiding ordinary findings but is held at the floor for protected ones — always give one.

**`suppress_finding` output schema:** `{ ok, file, action, entry, suppression_count }` where `action` is `"created"` (new `.rafter.yml` written), `"appended"` (rule added to an existing file), or `"updated"` (an existing rule with the same path+rules scope had its reason refreshed). `entry` is the persisted ignore rule `{ paths, rules?, reason? }`. The tool resolves the existing policy file via the loader's precedence; if none exists it creates a canonical `.rafter.yml` at the git root. It never appends a duplicate rule for the same path+rules scope.

**Sites tools** (`sites_create`, `sites_scan`, `sites_list`, `sites_get`) call the same `https://rafter.so/api/static/sites*` backend as the `rafter sites` CLI commands below — see that section for request/response shapes and error semantics. Unlike CLI commands, these tools have no `--api-key` flag: the key resolves from `RAFTER_API_KEY` or the stored `backend.apiKey` config value. A missing or rejected key returns a normal tool error (`isError: true`) rather than exiting the process, so one tool call failing never takes the rest of the MCP server down.

**`sites_scan` inputs:** exactly one of `projectId` or `url` is required — providing both, or neither, is a tool error. `sections` (optional, string[]) restricts the scan to a subset of `flight`, `security`, `dns`; omit to run all.

#### MCP Resources

| URI | MIME type | Description |
|-----|-----------|-------------|
| `rafter://config` | `application/json` | Current Rafter configuration (`~/.rafter/config.json`) |
| `rafter://policy` | `application/json` | Active security policy — merged `.rafter.yml` + global config |
| `rafter://docs` | `application/json` | Repo-specific security docs declared in `.rafter.yml` (metadata only, no content) |

`rafter://policy` returns the result of merging the project-level `.rafter.yml` (if present) over the global config. It reflects the effective policy that `evaluate_command` and `scan_secrets` enforce.

`rafter://docs` returns the same array shape as the `list_docs` tool. Use `get_doc` to retrieve actual content.

### rafter policy export [OPTIONS]

Export Rafter policy for agent platforms.

- `--format <format>` — target format: `claude` or `codex`
- `--output <path>` — write to file instead of stdout

### rafter docs list [OPTIONS]

List repo-specific security docs declared under `docs:` in `.rafter.yml`. Never performs network I/O — for URL-backed docs, reports cache status only.

- `--tag <tag>` — filter to docs whose tags include this value
- `--json` — output as JSON

Human-readable output format:
```
<id>  <source>[ (cached|stale|not-cached)][ [tag1, tag2]][ — <description>]
```

JSON output (array):
```json
[
  {
    "id": "secure-coding",
    "source": "docs/security/secure.md",
    "source_kind": "path",
    "description": "Internal secure-coding rules",
    "tags": ["owasp", "internal"],
    "cache_status": "local"
  }
]
```

Exit codes: `0` on success, `3` if no docs configured.

### rafter docs show <ID_OR_TAG> [OPTIONS]

Print the content of a doc. If the argument exactly matches a doc `id`, prints that doc. Otherwise, any doc whose `tags` include the argument is concatenated with separator headers.

- `--refresh` — force re-fetch for URL-backed docs (bypass cache)
- `--json` — output as JSON array of `{ id, source, source_kind, stale, content }`

Behavior for URL docs:
- On cache hit within TTL, reads from cache.
- On miss or expired, fetches and updates cache.
- On network failure with a stale cache present, returns stale content and prints a warning to stderr.
- On network failure with no cache, exits `1`.

Exit codes: `0` ok, `1` fetch/read error, `2` selector did not match, `3` no docs configured.

### rafter notify [SCAN_ID] [OPTIONS]

Post scan results to Slack or Discord channels via webhooks.

- `[SCAN_ID]` — scan ID to fetch and post results for
- `-w, --webhook <url>` — webhook URL (Slack or Discord)
- `-k, --api-key <key>` — API key for fetching scan results
- `-p, --platform <platform>` — force platform: `slack`, `discord`, or `generic`
- `--quiet` — suppress status messages
- `--dry-run` — print payload without posting

### rafter report [INPUT] [OPTIONS]

Generate a standalone HTML security report from scan results.

- `[INPUT]` — path to the JSON output of `rafter secrets --json` (default: read from stdin); a bare array of its `results` is also accepted
- `-o, --output <path>` — output file path (default: stdout)
- `--title <title>` — report title (default: "Rafter Security Report")

Remote scan results (`rafter run`/`rafter get --format json`) are rejected with exit `2`; render those with `rafter get <scan_id> --format md`. Both runtimes.

### rafter gates [PATH] [OPTIONS]

Map a codebase's security gates for an audit: the functions whose names say they decide whether something is allowed, ranked by likely security weight, and "twin" groups of gates that implement the same contract, with the guard calls each twin makes. Static and local: regex over source lines, no network, no LLM. It is a reading list, not a set of findings. Both runtimes produce byte-identical output for the same tree.

- `[PATH]` — directory or single file to map (default: `.`)
- `--json` — machine-readable output (schema below)
- `--limit <n>` — number of ranked gates to output, text and JSON (default: `60`); twins are computed from all gates
- `--no-gitignore` — do not honor `.gitignore`

**Files.** Go, Python, JavaScript, TypeScript, Java and Ruby (`.go .py .js .jsx .mjs .cjs .ts .tsx .mts .cts .java .rb`). Skipped: the `rafter secrets` default excludes (`node_modules`, `vendor`, `dist`, `build`, virtualenvs, ...), hidden directories, test, docs and example directories (`test`, `tests`, `__tests__`, `spec`, `testdata`, `fixtures`, `mocks`, `e2e`, `docs`, `examples`, `samples`, `third_party`, `generated`, ...), test files (`*_test.go`, `test_*.py`, `*.test.ts`, `*.spec.js`, `*Test.java`, `*_spec.rb`, ...), generated files (`*.pb.go`, `*_pb2.py`, `*.min.js`, `*.d.ts`, or a `DO NOT EDIT` / `@generated` marker in the first five lines), files over 1 MiB, definition lines over 400 characters, files whose gate bodies add up to more than 2,000,000 characters (many unclosed definitions: data, not code; the largest real file seen reads 312,000), file names that are not valid UTF-8, and names made only of leading dots and an extension (`..py`, as Python's `splitext` reads them), and anything `.gitignore` excludes. Work is linear in file size, so a hostile tree cannot stall the map. Text is read as UTF-8 with a leading BOM dropped; whitespace means ASCII whitespace, and lengths and sort order count code points.

**Gates.** A definition (function, method, or a class/struct/type) is a gate when its name's first word is a deciding verb (`authorize`, `authenticate`, `allow`, `permit`, `deny`, `can`, `verify`, `enforce`, `guard`, `check`, `validate`, `ensure`, `require`, `match`, `sanitize`, `escape`, `clean`, `safe`, ...), it is `is*` followed by a state such as `Allowed`, `Valid`, `Trusted`, `Safe`, `Admin` or `Owner`, `has*` followed by `Permission`, `Role`, `Scope` or `Access`, it ends in `match`/`matches`/`matcher`, or it contains a role word (`middleware`, `guard`, `interceptor`, `authorizer`, `authenticator`, `verifier`, `sanitizer`, ...). Names starting with an accessor or plumbing word (`get`, `set`, `load`, `create`, `parse`, `render`, ...) are never gates. A type is a gate only through a role word. `score` adds the name's verb or role weight, security tokens in the name (`authoriz`, `authent`, `permission`, `acl`, `policy`, `token`, `session`, `password`, ..., capped at 6), and 2 when a directory or the file name is security-ish (`auth`, `acl`, `policy`, `session`, `token`, `oauth`, `jwt`, `crypto`, `tls`, `middleware`, `security`, `access`, ...). The weights are heuristics and may change between versions. Gates sort by score, then file, then line.

**Twins.** Function and method gates group by a key derived from the name: words are lowercased and joined with case and separators ignored; version suffixes (`V2`, `_2`), `async`/`sync`/`impl` markers, a leading `do`, and backend words (`ldap`, `sql`, `redis`, `local`, `memory`, `http`, ...) are dropped, as is a word at either end of the name that also names the file or its directory. A name prefixed with `a` for its async variant (`acheck_password`) joins the unprefixed group. A key reduced to one weak verb (`check`, `validate`, `ensure`) is not grouped. Groups of 2 to 8 members are reported. For each member, calls in its body are sorted into guard categories by the called name, lowercased with underscores removed: `escape`, `normalize`, `containment`, `constant_time`, `expiry`, `authz`, `authn`, `limit`, `verify`, `validate`, `check`. A group is **flagged** when a category appears in one member and not in another. Flagged groups sort first, by the weight of their missing categories (escape, normalize, containment, constant-time compare and expiry above authz, authn and limit, above verify, validate and check), then by the highest member score.

**Text output** (stdout): a stats line, the ranked gates as `score  file:line  signature` (signature truncated to 90 characters), up to 10 flagged twin groups with each member's guard calls and the categories it lacks, then up to 8 other twin groups. It is sized for an agent to read (a few KB).

**JSON output** (`--json`, stdout; this example is `--limit 1`):

```json
{
  "stats": {
    "files_scanned": 4,
    "gates_found": 5,
    "gates_shown": 1,
    "twin_groups": 1,
    "flagged_groups": 1
  },
  "gates": [
    {
      "file": "auth/authz.go",
      "line": 3,
      "name": "Authorize",
      "kind": "method",
      "language": "go",
      "score": 9,
      "signature": "func (a *Authorizer) Authorize(user string, action string) bool {"
    }
  ],
  "twins": [
    {
      "key": "authenticate",
      "flagged": true,
      "missing": ["escape"],
      "members": [
        {
          "file": "backends/ldap.py",
          "line": 1,
          "name": "authenticate",
          "guards": { "escape": ["escape_filter_chars"] },
          "lacks": []
        },
        {
          "file": "backends/local.py",
          "line": 1,
          "name": "authenticate",
          "guards": {},
          "lacks": ["escape"]
        }
      ]
    }
  ]
}
```

- `file` — path relative to `[PATH]` (or to the file's directory when `[PATH]` is a file), `/`-separated
- `kind` — `function`, `method` or `type`; `language` — `go`, `python`, `javascript`, `typescript`, `java` or `ruby`
- `gates` — at most `--limit` entries; `stats.gates_found` counts all of them
- `twins` — all groups, flagged first; `missing` lists the guard categories some member lacks, in category order; `guards` maps each category a member calls to the sorted called names

When no file is scanned, a warning goes to stderr; the map still prints.

**Exit codes:** `0` on success, whatever is found; `2` when `[PATH]` does not exist or `--limit` is not a positive integer.

### rafter issues create SUBCOMMAND

GitHub Issues integration — create issues from scan findings or natural text.

#### rafter issues create from-scan [OPTIONS]

Create GitHub issues from scan results.

- `--scan-id <id>` — remote scan ID to create issues from
- `--from-local <path>` — path to local scan JSON (from `rafter secrets --format json`)
- `-r, --repo <repo>` — target GitHub repo (`org/repo`)
- `-k, --api-key <key>` — Rafter API key (required with `--scan-id`)
- `--no-dedup` — skip deduplication check (create even if matching issue exists)
- `--dry-run` — show issues that would be created without actually creating them
- `--quiet` — suppress status messages

**A scan payload without a `vulnerabilities` array is an error, not zero findings.** With `--scan-id`, a response that has no `vulnerabilities` list — the scan is still `processing`, it `failed`, the body is not JSON, or it is an error object — exits `1` with a message on stderr that names the scan id and `rafter get <scan_id>`. It never prints "No findings to create issues for". An empty list is a legitimate clean result. Both runtimes.

#### rafter issues create from-text [OPTIONS]

Create a GitHub issue from natural language text (stdin, file, or inline).

- `-r, --repo <repo>` — target GitHub repo (`org/repo`)
- `-t, --text <text>` — inline text to convert to an issue
- `-f, --file <path>` — read text from file
- `--title <title>` — override extracted title
- `--labels <labels>` — comma-separated labels to add
- `--dry-run` — show parsed issue without creating it
- `--quiet` — suppress status messages

### rafter completion <shell>

Generate shell completion scripts.

- `<shell>` — shell type: `bash`, `zsh`, or `fish`

### rafter counters show [OPTIONS]

Print the local usage counters. Nothing leaves this machine: rafter has no code that uploads them.

- `--json` — output the report object below to stdout
- `--days <n>` — days to include, today (UTC) and the `n - 1` days before it; integer 1 to 7, default 7

Exit codes: `0` success; `2` invalid `--days` (message on stderr: `Error: --days must be an integer from 1 to 7`).

JSON shape (key order is stable; `runtime` is `node` or `python`, `runtime_major` its major version, `os` is `process.platform` / `sys.platform`):

```json
{
  "schema": 1,
  "notice": "Nothing leaves this machine: these counts are stored locally and rafter has no code to upload them.",
  "cli_version": "0.11.3",
  "runtime": "node",
  "runtime_major": 22,
  "os": "linux",
  "enabled": true,
  "enabled_source": "default",
  "store": "~/.rafter/usage",
  "days": 7,
  "since": "2026-10-23",
  "counters": {
    "unknown_command": { "unknown_command:scna": 1 },
    "unknown_option": {},
    "command": { "command:hook.pretool:exit:0": 41, "command:root:exit:1": 1 },
    "hook": { "hook:shell:allow:low": 39, "hook:shell:deny:critical": 2 },
    "scan_engine": {},
    "scan_fallback": {},
    "scan_duration": {},
    "error_class": {}
  },
  "skills": [
    { "name": "rafter", "platform": "claude-code", "installed_version": "0.6.0", "current_version": "0.7.0", "stale": true }
  ]
}
```

- `enabled_source`: `default`, `config` (`agent.usage.enabled` in `~/.rafter/config.json`), `env:RAFTER_USAGE_COUNTERS` or `env:DO_NOT_TRACK`.
- `counters` always has all eight families; each maps full counter keys to counts summed over the window, sorted by key.
- `skills` lists each installed rafter skill (bundled skill × platform), plus `rafter-security` on `openclaw` when `agent.skills.installedVersion` is set. `stale` is true when the installed `version` differs from the version this CLI ships, or the skill's `rafter_cli_version` frontmatter differs from the running CLI. Paths are not reported.
- The store is always shown as the literal `~/.rafter/usage`, never an expanded home path.

Text output (without `--json`) prints the same fields, then each non-empty family under a heading, then the skills.

### rafter counters clear

Delete `~/.rafter/usage`. Prints one line to stdout; exit code `0`. The `clear` invocation itself is not counted.

### Local usage counters

**Store.** `~/.rafter/usage/<YYYY-MM-DD>.json` (UTC date), one flat object: `"schema": 1` plus `"<counter key>": <count>`. Directory mode `0700`, files `0600`, written by temp file + rename. Files older than 7 days are deleted on the first write of each day.

**When counts are written.** Recorders add to an in-memory buffer; the process writes it once at exit, after the command result is known. Two rafter processes that exit at the same moment can lose one another's increments (the last rename wins); a file is never left half-written, and an unreadable or malformed file is replaced. A failure to count never changes a command's output or exit code, and the counters never write to stdout.

**Keys.** Allowlist: `shared-docs/usage-counters.json`, embedded identically in both runtimes. A key is a family name and `:`-separated parts; a key with any part outside the allowlist is dropped, both when written and when read.

| Family | Key | Recorded |
|---|---|---|
| `unknown_command` | `unknown_command:<token>` | The CLI rejects an unknown subcommand. `<token>` is the first unknown token if it passes the token rule below, else `other`. Arguments after it are never read. |
| `unknown_option` | `unknown_option:<--name>` | The CLI rejects an unknown option. `<--name>` is the name before any `=` if it passes the token rule below, else `other`. The value is never read. |
| `command` | `command:<path>:exit:<0\|1\|2\|other>` | Every invocation, at exit. `<path>` is the resolved command from the CLI's registered command tree joined with `.` (`secrets`, `agent.scan`, `hook.pretool`; `root` when no subcommand ran), never argv; a path with any name not in the tree is `other`. |
| `hook` | `hook:<shell\|write\|other>:<allow\|deny\|defer\|ask\|error>:<low\|medium\|high\|critical\|none>` | Each `rafter hook pretool` decision. `error` is a fail-closed deny after an internal error. The risk tier is the command-policy tier for shell tools (`none` when command policy is off), `critical` for a blocked write to rafter's own config, else `none`. |
| `scan_engine` | `scan_engine:<requested>:<used>` | Each local `rafter secrets` / `rafter scan local` / `rafter agent scan` of a path (not `--staged`, `--diff`, `--range` or `--watch`). Values: `auto`, `betterleaks`, `patterns`, `both`. |
| `scan_fallback` | `scan_fallback:<missing\|timeout\|error\|stale\|other>` | That scan wanted betterleaks and fell back to patterns. The reason text is mapped to the enum and not stored. |
| `scan_duration` | `scan_duration:<used>:<lt1s\|1-5s\|5-30s\|30-120s\|gt120s>` | That scan's wall time, bucketed. |
| `error_class` | `error_class:<path>:<Class>` | An uncaught error. `<Class>` is the error's class name if it matches `^([A-Z][A-Za-z0-9]{0,29})?(Error\|Exception\|Exit\|Interrupt)$`, else `other`. Messages and stack traces are never read. |

**Token rule** (unknown commands and options). A token is kept only if it matches its pattern (`^[a-z][a-z-]{0,31}$` for commands, `^--[a-z][a-z-]{0,31}$` for options) and either:

1. it is within optimal-string-alignment (restricted Damerau-Levenshtein) distance 2 of a registered command name, or of a registered long option name for options; or
2. every `-`-separated part (after the leading `--` for options) is a word that appears in the CLI's own registered command and option names.

The names and words are derived at runtime from the CLI's own command tree; there is no hand-maintained list. So `scna` (near `scan`), `scan-secrets` (both words are registered) and `--jsn` (near `--json`) are kept, while a project or client name such as `acme-payroll` is recorded as `other`. A short token (three letters or fewer) is often within distance 2 of a short command such as `ci` or `get`, so it is kept.

Both runtimes apply the same rule to their own trees. Two framework differences are normalized: Python leaves out typer's `--install-completion` / `--show-completion` (Node offers completion as a command), and counts a click on/off pair (`--x/--no-x`) as `--no-x` alone, which is how Node registers it. The trees otherwise match except for `rafter agent init-project` (with `--list`, `--only`), which only Node has; tokens matched only through those names can be kept by Node and recorded as `other` by Python.

Never recorded: working directory, file paths, repo names or roots, branch names, command lines (including commands the hook evaluated), secrets, finding contents, error messages, usernames, hostnames. There is no install id and no network code.

**Setting.** `agent.usage.enabled` in `~/.rafter/config.json`; default `true`. Only the global config is read; a project `.rafter.yml` cannot set it. `rafter agent config set agent.usage.enabled false` turns it off.

**Kill switches** (override the config): `RAFTER_USAGE_COUNTERS` set to `0`, `false` or `off`; `DO_NOT_TRACK` set to any non-empty value other than `0` or `false`. `RAFTER_USAGE_COUNTERS=1` does not override a config `false`. When counting is off, nothing is written; `rafter counters show` still reads existing files.

### Pre-Commit Framework (`.pre-commit-hooks.yaml`)

Integration with [pre-commit](https://pre-commit.com/):

```yaml
repos:
  - repo: https://github.com/Raftersecurity/rafter-cli
    rev: v0.8.2
    hooks:
      - id: rafter-scan           # Node.js
      # - id: rafter-scan-python  # Python alternative
```

---

## Policy File (`.rafter.yml`)

Project-level security policy. Placed in project root; CLI walks from cwd to git root.

```yaml
version: "1"
risk_level: moderate
command_policy:
  mode: approve-dangerous
  blocked_patterns: ["rm -rf /"]
  require_approval: ["npm publish"]
  # Positive allowlist: force a known-safe command to `low` and skip the
  # approval prompt, without lowering the global risk level. Unanchored
  # regex. blocked_patterns always wins; a `critical` command is never
  # allowlistable; and a match does not apply when the command contains a
  # statement separator (`&&`, `||`, `;`, `|`, `&`, or a NEWLINE), so "git push" cannot wave through
  # `rm -rf / && git push`.
  allowed_patterns: ["git push --force-with-lease"]
scan:
  exclude_paths: ["vendor/", "third_party/"]
  custom_patterns:
    - name: "Internal API Key"
      regex: "INTERNAL_[A-Z0-9]{32}"
      severity: critical
  # Default: true. Set false to stop rafter from auto-updating a stale managed
  # betterleaks binary at scan time (e.g. in CI that provisions its own binary);
  # rafter then falls back to the patterns engine instead. Equivalent to passing
  # --no-auto-update on every scan. See `rafter secrets --no-auto-update`.
  auto_update_betterleaks: true
  # Default: false. Set true to require explicit confirmation before a paid
  # `rafter run --mode plus` scan (which consumes credits). When on, Plus
  # refuses in a non-interactive/agent context unless `--yes` or
  # `RAFTER_CONFIRM=1` is present, and prompts when a TTY is attached. Additive
  # (OR) with the global config: a project file can turn this ON but never OFF.
  plus_requires_approval: false
  # Default: off. Limits on remote scans; the stricter of this file and the
  # user's config counts. See "Limits on remote scans".
  cooldown: 24h
  monthly_cap: 16
  require_approval: false
ignore:
  - paths: ["tests/fixtures/**", "*.example.env"]
    rules: ["AWS Access Key", "Generic API Key"]
    reason: "test fixtures with fake credentials"
  - paths: ["docs/**"]
    reason: "documentation examples"
audit:
  retention_days: 90
  log_level: info
docs:
  - id: secure-coding                 # optional — defaults to basename(path) without extension, or sha256(url)[:8]
    path: docs/security/secure.md     # exactly one of { path, url } is required
    description: Internal secure-coding rules
    tags: [owasp, internal]
  - id: app-threat-model
    url: https://internal.example.com/threat-model.md
    description: Application threat model
    tags: [threat-model]
    cache:
      ttl_seconds: 86400              # optional, default 86400; only valid with url
```

Precedence: policy file overrides `~/.rafter/config.json`. Arrays replace, not append.

**Docs validation rules:**
- Each entry must have exactly one of `path` or `url` — both or neither is skipped with a warning.
- Duplicate `id`s are skipped with a warning (first one wins).
- `tags` must be a list of strings if present.
- `cache.ttl_seconds` must be a positive number and is only valid for `url` entries.

**Unknown keys** — at the top level, in a section, or in an entry of `ignore`, `custom_patterns` or `docs` — are not read by the CLI, which says so on stderr. Results, stdout and exit codes do not change:

```
Warning: Unknown policy key "scan.exclude_path" — the rafter CLI ignores it. Did you mean "scan.exclude_paths"?
Warning: Unknown policy key "scan.ignore" — the rafter CLI ignores it. Did you mean the top-level key "ignore"?
Warning: Unknown policy key "ignore[0].severity" — the rafter CLI ignores it.
```

The suggestion appears when a known key of that section is spelled almost the same, or when another section has a key with that name. At most 20 unknown keys are listed per file. Each policy warning prints once for as long as the file does not change, and control characters in it are written as `\uXXXX`. The agent hooks (`rafter hook`) leave unknown keys out. `description` in a `custom_patterns` entry is accepted as a note.

**URL caching:** URL-backed docs are cached at `~/.rafter/docs-cache/` keyed by `sha256(url)[:32]`. Default TTL is 86400 seconds. On network failure, a stale cached copy is served and a warning is printed. `docs list` never fetches; `docs show` fetches on miss/expired or when `--refresh` is set.

**Ignore rules (`ignore:`):** suppress findings without removing them from the audit trail. Each entry needs `paths:` (a non-empty list of globs); `reason:` is optional but is what lets the hosted scanner hide a must-fix or secret-scanner finding (write one anyway — the same file is read by both engines); `rules:` is optional (omitting it suppresses every rule on the matched paths) and `reason:` is surfaced verbatim in the JSON `_suppressed` output. First entry that matches wins, so put more specific entries earlier.

These rules are honored identically by the **local** CLI engines (Node and Python) and by the **remote `rafter run`** backend — they read the same `.rafter.yml` (and `.rafter/config.yml`) `ignore:` block. The legacy `.rafterignore` file is read by the local engines only; the remote backend does not read it, so suppress remote findings with `.rafter.yml` `ignore:`. The matching contract is fixed and the same on every engine:

*Path globs (`paths:`)* — gitignore/minimatch semantics:
- A bare pattern with no `/` (e.g. `*.env`) matches against the file **basename** anywhere in the tree (so it matches `config/.env`).
- `*` matches any run of characters **within a single path segment** — it does **not** cross `/`. So `src/*.json` matches `src/a.json` but **not** `src/sub/a.json`.
- `**` matches across segments (it **does** cross `/`). Use it for recursive matches: `tests/fixtures/**`.
- `?` matches exactly one non-`/` character.
- A relative glob (no leading `/`, not starting with `**`) is auto-anchored to match **anywhere** along the absolute scan path, so `tests/fixtures/**` matches `/abs/project/tests/fixtures/foo`.
- Path matching is case-sensitive.

*Rule selectors (`rules:`)* — each entry matches a finding when it equals (case-insensitively) **either** the finding's rule **name/title** (e.g. `AWS Access Key`) **or** its **rule id** — the hashed `R-XXXXX` id the hosted report and PR comment show (e.g. `R-6D5E2`) or the scanner-native id (`rules.autogrep.json.vuln-…`); the hosted scanner accepts all three. Use the name for local pattern findings and either id for remote SAST/SCA findings. Non-existent selectors are harmless (they just never match); on a remote scan they are listed in `suppressed.json` under `unmatched`.

*Key spelling* — every engine accepts the camelCase keys shown here and the hosted scanner's snake_case (`exclude_paths`) alike; if a mapping carries both spellings of a key, snake_case wins on every engine.

*`reason:` is required to hide a protected finding* — on the hosted scanner an `ignore:` rule may hide a **must-fix**, **secret-scanner**, or unclassified **critical/high** finding on any scan (default branch or PR head alike) **only if it carries a non-empty `reason`**; the reason is the price. A rule without one (a blank reason counts as none) is not an error: it still suppresses ordinary findings, and for a protected finding it matches it is held at the floor — the finding stays in the report and `suppressed.json` lists it under `blocked` with `blocked_by` and a hint to add a reason. Every protected suppression that does go through is written to `suppressed.json` twice — in `_suppressed` with `protected` set to `must-fix`, `secret-scanner` or `unclassified-high`, and in the top-level `protected_suppressions` list with a count — so it cannot go unnoticed. The accepted trade (decision sb-d5ld, 2026-09-08): a committer can hide a planted secret in the same PR that suppresses it; it is visible in the diff and in the audit trail. `scan.excludePaths` cannot hide a protected finding at all, because it carries no reason slot: such matches are listed under `blocked` with a hint to use an ignore rule. Suppression is the project's decision on both sides; it is a separate surface from `commandPolicy`, which the global config may bound.

---

## Usage Examples

### Remote Code Analysis

```bash
# Run scan, auto-detect repo/branch
rafter run

# Scan specific repo
rafter scan --repo myorg/myrepo --branch main

# Get results as JSON
rafter get SCAN_ID --format json

# Pipe to jq
rafter get SCAN_ID --format json | jq '.vulnerabilities[] | select(.severity=="error")'

# Count vulnerabilities
rafter get SCAN_ID --format json | jq '.vulnerabilities | length'

# Save to file
rafter get SCAN_ID > scan_results.json

# CSV export
rafter get SCAN_ID --format json --quiet | jq -r '.vulnerabilities[] | [.severity, .rule_id, .file_path, .line_start] | @csv'

# CI gate
if rafter get SCAN_ID --format json | jq -e '.vulnerabilities | length > 0'; then
    echo "Vulnerabilities found!" && exit 1
fi
```

### Quiet Mode

```bash
# Suppress status messages, get just data
rafter get SCAN_ID --quiet | jq '.scan_id'

# Capture output in variable
scan_data=$(rafter run --quiet)
```

### Error Handling

```bash
if rafter get SCAN_ID; then
    echo "Scan found"
else
    case $? in
        2) echo "Scan not found" ;;
        3) echo "Quota exhausted or scan limit reached" ;;
        4) echo "Forbidden — check API key scope" ;;
        *) echo "Other error" ;;
    esac
fi
```

### Local Security

```bash
# Full setup
rafter agent init

# Scan for secrets
rafter secrets .
rafter secrets --staged --quiet  # CI-friendly

# Aliases still work (deprecated)
# rafter scan local .   — deprecated, use rafter secrets
# rafter agent scan .   — deprecated, use rafter secrets

# Pre-commit hook
rafter agent install-hook --global

# Safe command execution
rafter agent exec "git push origin main"

# Audit a skill before installing
rafter agent audit-skill untrusted-skill.md

# View security log
rafter agent audit --last 20

# Configure
rafter agent config set agent.riskLevel aggressive
```

---

## Notes

- API key: provided via `--api-key` flag, `RAFTER_API_KEY` env var, or a key stored in the global `~/.rafter/config.json`. A `.env` file in the working directory is never read for `RAFTER_*` settings
- Git auto-detection works in CI (supports `GITHUB_REPOSITORY`, `GITHUB_REF_NAME`, `CI_REPOSITORY`, `CI_COMMIT_BRANCH`, `CI_BRANCH`)
- Remote code analysis targets the remote repository, not local files
- All scan data to stdout, all status messages to stderr
- `--quiet` suppresses stderr; stdout is unaffected
- Agent commands are available in both Node and Python implementations
