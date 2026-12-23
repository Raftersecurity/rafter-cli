# Rafter CLI Reference

Full command tree for the `rafter` CLI. Commands group by concern: **scanning**, **agent** (local security primitives), **hook** (platform bridges), **policy**, **ci**, **mcp**, **docs/brief**, **notify**, **report**.

Global flags:
- `-a, --agent` — plain output (no colors/emoji) for AI consumers. Works before or after the subcommand name.
- `--version`, `version` — print version.

Exit codes (consistent across commands):
- `0` — success / no findings
- `1` — findings detected OR general error
- `2` — invalid input / scan not found

All scan commands write results as JSON on stdout and status on stderr; safe to pipe.

---

## Scanning

### `rafter run [opts]` · `rafter scan [opts]` · `rafter scan remote [opts]`

Trigger a remote security scan on a GitHub repo. Auto-detects current repo/branch.

When to reach for it:
- "Is this branch safe to merge?"
- Pre-deploy / post-dependency-update gating.
- Any request for SAST, SCA, or "security audit" of a repo.

Key options: `--repo org/repo`, `--branch <name>`, `--mode fast|plus`, `--format json|md`, `--api-key <key>`, `--github-token <pat>` (private repos), `--skip-interactive`, `--quiet`.

Example: `rafter run --repo myorg/api --branch feature/auth --mode plus --format json`

To scan only what a change introduces and resolves (GitHub only; needs a server that supports it), pass one of these instead of `--branch`:
- `--pr <number|url|auto>`: a pull request (`auto` inside GitHub Actions).
- `--base <branch|sha> --head <branch|sha>`: one branch relative to another. `--head` defaults to the current branch.
- `--commit <rev>` (repeatable): each commit relative to its parent.
- `--range <base..head>`: each commit in a range.

With any of them, `--fail-on critical|high|medium|low` exits `1` on an introduced finding at or above the level. An incomplete scan exits `6`, with or without it, and is not a clean result (`--allow-partial` accepts gaps). The result says nothing about the rest of the repository.

Example: `rafter run --pr 42 --fail-on high`

### `rafter secrets [path...]`

Local secret scan. Deterministic, offline, no API key. Dual-engine: Betterleaks binary if present, built-in regex fallback (21+ patterns). Accepts one or more paths; findings merge into a single report.

When: pre-commit, pre-push, fast first pass before remote scan, air-gapped envs.

Useful flags: `--history` (scan git history with Betterleaks), `--format json`, `--out <file>` (write JSON/SARIF to a file instead of stdout — for a sandbox with no shell redirects), `--quiet`.

Example: `rafter secrets . --format json`
Example (several paths, writing to a file): `rafter secrets src/ infra/ --json --out findings.json`

(Back-compat aliases: `rafter scan local` and `rafter agent scan`. Prefer `rafter secrets`.)

### `rafter get <scan-id>`

Retrieve results of a previously triggered remote scan.

When: after `rafter run --skip-interactive`, or when a scan id was shown and you need the report.

Example: `rafter get scan_abc123xyz --format json`

### `rafter usage`

Show API quota / usage for `RAFTER_API_KEY`.

When: before firing multiple remote scans, or when the user asks about limits.

---

## Agent (Local Security Primitives)

### `rafter agent exec -- <command>`

Classify and optionally run a shell command through Rafter's risk tiers (critical / high / medium / low).

When: any time a destructive-looking command is about to be executed by an agent. Use `--dry-run` to classify without running: exit 0 = allowed, 1 = blocked, 2 = needs a person's approval. Without `--dry-run`, a command that needs approval is only ever approved by a person at an interactive terminal; from an agent's shell it is denied.

Example: `rafter agent exec --dry-run -- rm -rf $WORK_DIR`

### `rafter agent audit [opts]`

View audit log entries — the local JSONL trail of hook decisions and security-relevant events (not a code or directory scan). Filter with `--last <n>`, `--event <type>`, `--agent <type>`, `--since <date>`, `--repo <pattern>`, `--cwd <pattern>`. Use `--verify` to check the hash chain for tampering, `--share` to generate a redacted excerpt for issue reports.

When: postmortems ("why did this command run?"), confirming the audit trail is intact.

### `rafter agent audit-skill <path>` (deprecated)

Deprecated alias for `rafter skill review <path>` — emits a stderr warning and forwards to it. Use `rafter skill review` directly; see Skill Management below.

### `rafter agent status` · `rafter agent verify`

`status`: dump config, hook state, betterleaks availability, audit log location.
`verify`: sanity-check installation; exit non-zero if anything is broken.

### `rafter agent init [--with-<platform>]`

Install rafter skills and/or hooks into a supported agent (`claude-code`, `codex`, `gemini`, `cursor`, `windsurf`, `aider`, `openclaw`, `continue`). See `rafter brief setup/<platform>`.

### `rafter agent init-project`

Scaffold `.rafter.yml` and a baseline for the current repo.

### `rafter agent install-hook`

Install a pre-commit hook that runs `rafter secrets --staged` before every commit.

### `rafter agent config [get|set|list]`

Read/write Rafter config (global `~/.rafter/config.yml` and local `.rafter.yml`).

### `rafter agent baseline`

Snapshot current findings so only *new* ones fail future scans.

### `rafter agent instruction-block`

Emit a ready-to-paste instruction block for an agent's system prompt.

### `rafter agent update`

Bring every installed rafter skill, rule, instruction block, hook and MCP entry up to this CLI's version. The pretool hook already refreshes unmodified skill and rule files once a day after an upgrade.
A file you or the user edited is kept, and the new version is written beside it as `<file>.rafter-new`; `rafter agent status` lists each one.
To reconcile: merge the local changes into `<file>.rafter-new`, move it over `<file>`, then run `rafter agent update` (or delete `<file>.rafter-new` to keep the local version as is).

### `rafter agent update-betterleaks`

Download / upgrade the Betterleaks binary Rafter uses for local scans.

---

## Skill Management

### `rafter skill review [path-or-url]`

Security review of a skill / plugin / extension before installing it — the real pre-install vetting command. Accepts a local path, git URL, or shorthand (`github:`, `gitlab:`, `npm:`); `--installed` reviews every skill already installed on this machine instead of a path.

When: vetting a third-party skill, MCP server, or CLI plugin before install, or auditing what's already installed.

Example: `rafter skill review github:someorg/some-skill` · `rafter skill review --installed --summary`

### `rafter skill list`

List rafter-authored skills and their install state per platform.

### `rafter skill install <name>` · `rafter skill uninstall <name>`

Install or remove a rafter-authored skill (e.g. `rafter`, `rafter-secure-design`) to/from detected platforms or an explicit path.

---

## Hooks (Agent Platform Bridges)

### `rafter hook pretool`

Stdin → JSON pretool event from an agent (e.g. Claude Code). Classifies the pending tool call and returns approve/block with reasoning.

### `rafter hook posttool`

Stdin → JSON posttool event. Logs to audit trail, optionally post-scans written files for secrets.

See `docs/guardrails.md` for how these plug into Claude Code / other platforms.

---

## Policy

### `rafter policy export [--format yml|json]`

Emit the effective merged policy (defaults + global + `.rafter.yml`).

### `rafter policy validate <file>`

Lint a policy file. Non-zero exit on invalid structure.

---

## CI

### `rafter ci init [--provider github|gitlab|circle|...]`

Generate a CI workflow that runs `rafter scan` on PR + main, with sensible defaults (caching, JSON artifact, comment-on-PR where supported).

---

## MCP

### `rafter mcp serve`

Start the Rafter MCP server over stdio. Exposes:
- Tools: `scan_secrets`, `evaluate_command`, `read_audit_log`, `get_config`, `remote_scan`, `remote_scan_get`
- Resources: `rafter://config`, `rafter://policy`

Use from any MCP-capable client (Gemini, Cursor, Windsurf, Aider, Continue.dev). See `rafter brief setup/<platform>`.

---

## Knowledge / Meta

### `rafter brief [topic]`

Print rafter knowledge for any agent. Topics include: `security`, `scanning`, `commands`, `pricing`, `setup`, `setup/<platform>`, `all`, plus sub-doc topics (`cli-reference`, `guardrails`, `backend`, `shift-left`, `finding-triage`).

### `rafter notify --scan-id <id> --to <slack|discord-webhook>`

Post a scan summary to Slack or Discord.

### `rafter report --scan-id <id> [--out report.html]`

Generate a self-contained HTML security report for sharing.

### `rafter issues sync --scan-id <id>`

Open / update GitHub Issues from scan findings (one issue per rule).

### `rafter completion <bash|zsh|fish>`

Emit shell completion script.

---

## Quick Decision Table

| User intent | Command |
|---|---|
| Fast secret check locally | `rafter secrets .` |
| Full repo security review | `rafter run` (then `rafter get <id>`) |
| "Is this command safe?" | `rafter agent exec --dry-run -- <cmd>` |
| "Is this skill safe to install?" | `rafter skill review <path-or-url>` |
| Add pre-commit protection | `rafter agent install-hook` |
| Wire up CI | `rafter ci init` |
| Connect an agent | `rafter agent init --with-<platform>` |
| Share a report | `rafter report --scan-id <id>` |
