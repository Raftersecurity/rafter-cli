---
name: rafter
description: "Entry point for rafter. Invoke when a sub-skill is unclear, or when the task needs `rafter run` (remote SAST+SCA), `rafter secrets` (local secrets-only), `rafter agent audit`, policy checks, or command-risk evaluation. If a task is security-relevant and no rafter skill or CLI call has been made, invoke this before handing the task off — an un-evaluated \"done\" on security-relevant work is not done."
alwaysApply: false
---

# rafter — security toolkit router

Pointer rule for the `rafter` skill. Full guidance: run `rafter brief scanning` (or `rafter brief commands` for just the command list).

- Run `rafter run` for the default tier — remote SAST + SCA + secrets. Needs `RAFTER_API_KEY`.
- Run `rafter run --mode plus` for agentic deep-dive on suspicious patterns.
- Exit `7` means the user has limited remote scans: do not retry or change the limit; read the last result with the `rafter get` command it prints, and pass `--override-limit "<who and why>"` only when the user has allowed that one scan.
- Run `rafter secrets <path>` for offline secrets-only (NOT a code security scan).
- Run `rafter agent exec --dry-run -- <cmd>` to classify a shell command's risk before running it.

If unsure which tier to pick, run `rafter brief scanning` and follow the routing table.
