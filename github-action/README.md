# Rafter Security Scan - GitHub Action (Cloud)

Run [Rafter](https://rafter.so) security scans on your GitHub repositories. Finds vulnerabilities, secrets, and misconfigurations in your code.

> **Looking for local-only scanning?** The [root action](../action.yml) (`Raftersecurity/rafter-cli@v1`) runs secret scanning locally with no API key required.

## Features

- Scans on push and pull request events
- Posts findings as PR comments with severity breakdown
- Uploads SARIF to GitHub Code Scanning (appears in Security tab)
- Report-only by default — opt into CI gating with `severity-threshold`
- Fast and Plus scan modes

## Quick Start

```yaml
name: Security Scan
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  actions: read           # Required for SARIF upload in private repositories
  security-events: write  # Required for SARIF upload
  pull-requests: write    # Required for PR comments

jobs:
  rafter:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Raftersecurity/rafter-cli/github-action@main
        with:
          api-key: ${{ secrets.RAFTER_API_KEY }}
```

## Inputs

| Input | Description | Default |
|-------|-------------|---------|
| `api-key` | Your Rafter API key (required) | — |
| `scan-mode` | `fast` or `plus` | `fast` |
| `severity-threshold` | Fail if findings at this level or above: `critical`, `high`, `medium`, `low`, `none`. Default `none` so first installs don't break builds — set to `high` once the baseline is triaged. See [How severities are counted](#how-severities-are-counted). | `none` |
| `allow-partial` | What to do when `severity-threshold` is set and a scan did not finish completely. `false` fails the check, `true` accepts the scan. Unset: the check still passes, with an error annotation; a coming release will fail it. | unset |
| `override-limit` | Start the scan although `scan.monthly_cap` or `scan.require_approval` in the checked-out `.rafter.yml` stops it. Say who allowed it and why; the log shows it. Without it such a job is `status: skipped`, or fails when `severity-threshold` is set. | unset |
| `comment-on-pr` | Post results as PR comment | `true` |
| `upload-sarif` | Upload SARIF to GitHub Code Scanning | `true` |
| `timeout-minutes` | Max wait time for scan completion | `10` |
| `rafter-url` | API base URL (for self-hosted) | `https://rafter.so` |

## Outputs

| Output | Description |
|--------|-------------|
| `scan-id` | The Rafter scan ID |
| `partial` | `true` when some scanners did not finish, so findings may be missing. Empty otherwise |
| `findings-count` | Total findings. Empty, never `0`, when the report could not be read (see `status`) |
| `critical-count` | Findings rated `critical`. Findings rated `error` are in `high-count` |
| `high-count` | High severity findings |
| `medium-count` | Medium severity findings |
| `low-count` | Low severity findings |
| `status` | `completed`, `skipped`, `failed`, `timeout`, `unreadable` (the scan may have finished but its report could not be read or parsed), or `unreachable` (the API could not be contacted). Count outputs are only written when `completed` |

## Examples

### Enforce in CI (recommended after first scan)

The default install is report-only — findings show up in PR comments and the Security tab but won't fail the check. Once you've triaged the baseline, opt into blocking:

```yaml
- uses: Raftersecurity/rafter-cli/github-action@main
  with:
    api-key: ${{ secrets.RAFTER_API_KEY }}
    severity-threshold: high      # fail on critical/high
```

### Plus scan without PR comments

```yaml
- uses: Raftersecurity/rafter-cli/github-action@main
  with:
    api-key: ${{ secrets.RAFTER_API_KEY }}
    scan-mode: plus
    comment-on-pr: 'false'
```

### Use scan results in subsequent steps

```yaml
- uses: Raftersecurity/rafter-cli/github-action@main
  id: rafter
  with:
    api-key: ${{ secrets.RAFTER_API_KEY }}

- run: echo "Found ${{ steps.rafter.outputs.findings-count }} issues"
```

## How severities are counted

Rafter rates a finding `error`, `warning` or `note`. The action counts these as high, medium and low.

- `error` is the rating of the most serious findings, critical ones included, so use `severity-threshold: high` to fail on them. With `severity-threshold: critical` they pass, with a warning in the log and a line in the PR comment.
- A finding with an unknown or missing severity is in `findings-count` but in no severity count, and no threshold checks it. The log has a warning and the PR comment says how many there are.

## PR comments

Each run posts a new comment and then deletes the action's own earlier ones; other comments stay, also when they quote it. If the comment cannot be posted, the previous one stays and the job goes on with a warning. GitHub limits the length of a comment, so a very long report is cut and the comment says so; the `rafter-security-results` artifact has the complete report. Commenting does not need a checkout.

## Setup

1. Get your API key from [rafter.so/account](https://rafter.so/account)
2. Add it as a repository secret named `RAFTER_API_KEY`
3. Add the workflow file to `.github/workflows/`

## Fork and Dependabot pull requests

GitHub gives these runs no secrets, and Rafter cannot read a fork's branches. With `severity-threshold: none` (the default) the action passes with a `NOT SCANNED` warning and `status: skipped`. With a threshold set it fails, so a fork is not a way past the check. To skip the job instead:

```yaml
if: github.actor != 'dependabot[bot]' && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)
```

## Permissions

The action needs these GitHub token permissions:

- `contents: read` — checkout code
- `security-events: write` — upload SARIF (if `upload-sarif` is enabled)
- `pull-requests: write` — post PR comments (if `comment-on-pr` is enabled)
