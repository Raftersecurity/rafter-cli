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
| `timeout-minutes` | Max wait time for scan completion | `10` |
| `rafter-url` | API base URL (for self-hosted) | `https://rafter.so` |
| `scan-target` | `branch` scans the whole branch. `pull-request` scans only what the pull request changes. `auto` scans the pull request on `pull_request` and `pull_request_target` events and the branch on every other event. See [Scan only the pull request](#scan-only-the-pull-request). | `branch` |
| `allow-partial` | Set to `true` to accept a pull request scan that did not finish completely. By default an incomplete scan fails the check when `severity-threshold` is set. | `false` |

## Outputs

| Output | Description |
|--------|-------------|
| `scan-id` | The Rafter scan ID |
| `findings-count` | Total findings. Empty, never `0`, when the report could not be read (see `status`) |
| `critical-count` | Critical severity findings |
| `high-count` | High severity findings |
| `medium-count` | Medium severity findings |
| `low-count` | Low severity findings |
| `introduced-count` | Pull request scans only: findings the pull request introduces |
| `resolved-count` | Pull request scans only: findings the pull request resolves |
| `suppressed-count` | Pull request scans only: findings the pull request hides through `.rafter.yml` or a code comment. Empty when the server's count is unusable. Never changes whether the check passes |
| `unconfirmed-count` | Pull request scans only: findings that may be older than the pull request, because part of the scan did not finish. No other count includes them |
| `incomplete` | Pull request scans only: `true` when the scan does not cover the whole pull request, otherwise `false` |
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

### Scan only the pull request

By default the action scans the whole branch, so the check can fail on findings that were there before the pull request. With `scan-target: auto`, pull requests are checked only for what they introduce, and pushes still get a whole-branch scan:

```yaml
on:
  pull_request:
  push:
    branches: [main]

# permissions and job as in Quick Start

- uses: Raftersecurity/rafter-cli/github-action@main
  with:
    api-key: ${{ secrets.RAFTER_API_KEY }}
    scan-target: auto
    severity-threshold: high      # fail when the pull request introduces critical/high
```

In a pull request scan:

- `findings-count`, the severity counts and `severity-threshold` cover only findings the pull request introduces. Older findings do not fail the check.
- A finding whose exact severity is unknown fails every threshold except `none`. `findings-count` includes it, even when no severity count does.
- If part of the scan does not finish, or the pull request changes while the scan runs, `incomplete` is `true`, the PR comment says so, and the check fails when `severity-threshold` is set. With `none` the run only warns.
- When part of a scan does not finish, Rafter may not know whether a finding is new. The PR comment lists such findings apart, marked "unconfirmed: may be an older finding". They do not count toward `severity-threshold`, but any of them makes the scan incomplete.
- `allow-partial: 'true'` accepts an incomplete scan when `severity-threshold` is set. The run still warns and the comment still says the scan is incomplete. The check still fails on a finding at or above `severity-threshold`, when nothing in the pull request was compared, and when the pull request got a new commit after the run started.
- SARIF is uploaded under its own category, so it does not close alerts from branch scans. Nothing is uploaded when the scan is incomplete, the SARIF report is missing or leaves out introduced findings, or the event is not `pull_request`.
- If the Rafter server does not support pull request scans, the action fails. It does not scan the branch instead.
- The run log shows how many scans were charged.

**Pull requests from forks and Dependabot:** GitHub does not give repository secrets to `pull_request` workflows that run for a fork or for Dependabot, so `RAFTER_API_KEY` is empty and the scan fails. To skip those runs, add this to the job:

```yaml
if: github.actor != 'dependabot[bot]' && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)
```

> **Warning:** Do not check out or run the pull request's code in a `pull_request_target` workflow. That workflow has your secrets, and the code could read them.

### Use scan results in subsequent steps

```yaml
- uses: Raftersecurity/rafter-cli/github-action@main
  id: rafter
  with:
    api-key: ${{ secrets.RAFTER_API_KEY }}

- run: echo "Found ${{ steps.rafter.outputs.findings-count }} issues"
```

## Setup

1. Get your API key from [rafter.so/dashboard/settings](https://rafter.so/dashboard/settings)
2. Add it as a repository secret named `RAFTER_API_KEY`
3. Add the workflow file to `.github/workflows/`

## Permissions

The action needs these GitHub token permissions:

- `contents: read` — checkout code
- `security-events: write` — upload SARIF (if `upload-sarif` is enabled)
- `pull-requests: write` — post PR comments (if `comment-on-pr` is enabled)
