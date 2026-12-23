# Rafter Security Scan - GitHub Action (Cloud)

Run [Rafter](https://rafter.so) security scans on your GitHub repositories. Finds vulnerabilities, secrets, and misconfigurations in your code.

> **Looking for local-only scanning?** The [root action](../action.yml) (`Raftersecurity/rafter-cli@v0`) runs secret scanning locally with no API key required.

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
| `severity-threshold` | Fail if findings at this level or above: `critical`, `high`, `medium`, `low`, `none`. Default `none` so first installs don't break builds — set to `high` once the baseline is triaged. | `none` |
| `comment-on-pr` | Post results as PR comment | `true` |
| `upload-sarif` | Upload SARIF to GitHub Code Scanning | `true` |
| `timeout-minutes` | How many minutes to wait for the scan. If it takes longer the step fails, but the scan goes on. See [Large repositories](#large-repositories) | `35` |
| `rafter-url` | API base URL (for self-hosted) | `https://rafter.so` |

## Outputs

| Output | Description |
|--------|-------------|
| `scan-id` | The Rafter scan ID |
| `findings-count` | Total findings. Empty, never `0`, when the report could not be read (see `status`) |
| `critical-count` | Critical severity findings |
| `high-count` | High severity findings |
| `medium-count` | Medium severity findings |
| `low-count` | Low severity findings |
| `status` | `completed`, `failed`, `timeout`, `unreadable` (the scan may have finished but its report could not be read or parsed), or `unreachable` (the API could not be contacted). Count outputs are only written when `completed` |

## Examples

### Enforce in CI (recommended after first scan)

The default install is report-only — findings show up in PR comments and the Security tab but won't fail the check. Once you've triaged the baseline, opt into blocking:

```yaml
- uses: Raftersecurity/rafter-cli/github-action@main
  with:
    api-key: ${{ secrets.RAFTER_API_KEY }}
    severity-threshold: high      # fail on critical/high
```

### Block PRs with critical findings only

```yaml
- uses: Raftersecurity/rafter-cli/github-action@main
  with:
    api-key: ${{ secrets.RAFTER_API_KEY }}
    severity-threshold: critical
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

### Large repositories

A repository with thousands of code files can take up to 30 minutes to scan, so the action waits 35 minutes by default. Versions before this change wait 10. If your workflow is pinned to one of them, set the limit yourself:

```yaml
- uses: Raftersecurity/rafter-cli/github-action@<your pinned version>
  with:
    api-key: ${{ secrets.RAFTER_API_KEY }}
    timeout-minutes: 35
```

If the job sets its own `timeout-minutes`, keep that one higher, or GitHub cancels the job before the action stops waiting.

## Setup

1. Get your API key from [rafter.so/dashboard/settings](https://rafter.so/dashboard/settings)
2. Add it as a repository secret named `RAFTER_API_KEY`
3. Add the workflow file to `.github/workflows/`

## Permissions

The action needs these GitHub token permissions:

- `contents: read` — checkout code
- `security-events: write` — upload SARIF (if `upload-sarif` is enabled)
- `pull-requests: write` — post PR comments (if `comment-on-pr` is enabled)
