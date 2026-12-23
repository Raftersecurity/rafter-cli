"""Tests for rafter scan remote / rafter run — the remote backend scan flow.

Covers:
- _do_remote_scan: success, error codes, skip-interactive, github-token, quiet mode
- _handle_scan_status_interactive: completed, polling, 404, failure, non-200
"""
from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import typer
import pytest

from rafter_cli.commands.backend import _do_remote_scan, _handle_scan_status_interactive
from rafter_cli.utils.api import (
    EXIT_GENERAL_ERROR,
    EXIT_INCOMPLETE,
    EXIT_INSUFFICIENT_SCOPE,
    EXIT_QUOTA_EXHAUSTED,
    EXIT_SUCCESS,
)


# ── Helpers ─────────────────────────────────────────────────────────────


def _mock_response(status_code: int, text: str = "", json_body=None) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    if json_body is not None:
        resp.json.return_value = json_body
    else:
        resp.json.return_value = {}
    return resp


# ── _do_remote_scan ─────────────────────────────────────────────────────


class TestDoRemoteScan:
    """Unit tests for the core remote scan trigger function."""

    @patch("rafter_cli.commands.backend.api_post")
    @patch("rafter_cli.commands.backend.detect_repo", return_value=("owner/repo", "main", "github", "https://github.com/owner/repo"))
    def test_github_body_omits_provider_and_repo_url(self, _mock_repo, mock_post):
        """A github remote produces a body with NO provider/repo_url (byte-identical to today)."""
        mock_post.return_value = _mock_response(200, json_body={"scan_id": "s-abc"})

        _do_remote_scan(
            repo="owner/repo",
            branch="main",
            api_key="test-key",
            fmt="json",
            skip_interactive=True,
            quiet=True,
            mode="fast",
        )

        _, kwargs = mock_post.call_args
        body = kwargs["json"]
        # Byte-identical shape: exactly these keys, nothing more.
        assert body == {
            "repository_name": "owner/repo",
            "branch_name": "main",
            "scan_mode": "fast",
        }
        assert "provider" not in body
        assert "repo_url" not in body

    @patch("rafter_cli.commands.backend.api_post")
    @patch("rafter_cli.commands.backend.detect_repo", return_value=("owner/repo", "main", "github", "https://github.com/owner/repo"))
    def test_explicit_provider_github_still_omits(self, _mock_repo, mock_post):
        """An explicit --provider github still omits provider/repo_url."""
        mock_post.return_value = _mock_response(200, json_body={"scan_id": "s-abc"})

        _do_remote_scan(
            repo="owner/repo",
            branch="main",
            api_key="test-key",
            fmt="json",
            skip_interactive=True,
            quiet=True,
            provider="github",
            repo_url="https://github.com/owner/repo",
        )

        _, kwargs = mock_post.call_args
        body = kwargs["json"]
        assert "provider" not in body
        assert "repo_url" not in body

    @pytest.mark.parametrize(
        "provider, repo, repo_url",
        [
            ("gitlab", "group/project", "https://gitlab.com/group/project"),
            ("bitbucket", "team/repo", "https://bitbucket.org/team/repo"),
        ],
    )
    @patch("rafter_cli.commands.backend.api_post")
    @patch("rafter_cli.commands.backend.detect_repo", return_value=("owner/repo", "main", "github", "https://github.com/owner/repo"))
    def test_flag_provider_sends_provider_and_repo_url(
        self, _mock_repo, mock_post, provider, repo, repo_url
    ):
        """--provider <non-github> + --repo-url are sent together for a non-github remote."""
        mock_post.return_value = _mock_response(200, json_body={"scan_id": "s-abc"})

        _do_remote_scan(
            repo=repo,
            branch="main",
            api_key="test-key",
            fmt="json",
            skip_interactive=True,
            quiet=True,
            provider=provider,
            repo_url=repo_url,
        )

        _, kwargs = mock_post.call_args
        body = kwargs["json"]
        assert body["provider"] == provider
        assert body["repo_url"] == repo_url

    @patch("rafter_cli.commands.backend.api_post")
    @patch("rafter_cli.commands.backend.detect_repo", return_value=("group/project", "main", None, None))
    def test_provider_without_any_repo_url_is_omitted(self, _mock_repo, mock_post):
        """A resolved provider with no repo_url anywhere can't send the pair; stays backward-compatible."""
        mock_post.return_value = _mock_response(200, json_body={"scan_id": "s-abc"})

        # Explicit repo/branch → detect_repo infers nothing; provider given but
        # no repo_url from flag or inference → the pair must be omitted.
        _do_remote_scan(
            repo="group/project",
            branch="main",
            api_key="test-key",
            fmt="json",
            skip_interactive=True,
            quiet=True,
            provider="gitlab",
            repo_url=None,
        )

        _, kwargs = mock_post.call_args
        body = kwargs["json"]
        assert "provider" not in body
        assert "repo_url" not in body

    # Auto-detected branch: keep the remote-branch lookup off the network.
    @patch("rafter_cli.commands.backend.remote_branch_sha", new=lambda *a, **k: False)
    @patch("rafter_cli.commands.backend.api_post")
    @patch(
        "rafter_cli.commands.backend.detect_repo",
        return_value=("group/project", "main", "gitlab", "https://gitlab.com/group/project"),
    )
    def test_inferred_gitlab_provider_flows_into_body(self, _mock_repo, mock_post):
        """An auto-detected gitlab remote sends provider + repo_url with no explicit flags."""
        mock_post.return_value = _mock_response(200, json_body={"scan_id": "s-abc"})

        _do_remote_scan(
            repo=None,
            branch=None,
            api_key="test-key",
            fmt="json",
            skip_interactive=True,
            quiet=True,
        )

        _, kwargs = mock_post.call_args
        body = kwargs["json"]
        assert body["repository_name"] == "group/project"
        assert body["provider"] == "gitlab"
        assert body["repo_url"] == "https://gitlab.com/group/project"

    # Auto-detected branch: keep the remote-branch lookup off the network.
    @patch("rafter_cli.commands.backend.remote_branch_sha", new=lambda *a, **k: False)
    @patch("rafter_cli.commands.backend.api_post")
    @patch(
        "rafter_cli.commands.backend.detect_repo",
        return_value=("group/project", "main", "gitlab", "https://gitlab.com/group/project"),
    )
    def test_explicit_flag_overrides_inferred_provider(self, _mock_repo, mock_post):
        """An explicit --provider/--repo-url wins over the inferred values."""
        mock_post.return_value = _mock_response(200, json_body={"scan_id": "s-abc"})

        _do_remote_scan(
            repo=None,
            branch=None,
            api_key="test-key",
            fmt="json",
            skip_interactive=True,
            quiet=True,
            provider="bitbucket",
            repo_url="https://bitbucket.org/group/project",
        )

        _, kwargs = mock_post.call_args
        body = kwargs["json"]
        assert body["provider"] == "bitbucket"
        assert body["repo_url"] == "https://bitbucket.org/group/project"

    @patch("rafter_cli.commands.backend.api_post")
    @patch("rafter_cli.commands.backend.detect_repo", return_value=("owner/repo", "main", "github", "https://github.com/owner/repo"))
    def test_includes_github_token(self, _mock_repo, mock_post):
        """GitHub token is included in POST body when provided."""
        mock_post.return_value = _mock_response(200, json_body={"scan_id": "s-abc"})

        _do_remote_scan(
            repo="owner/repo",
            branch="main",
            api_key="test-key",
            fmt="json",
            skip_interactive=True,
            quiet=True,
            github_token="ghp_test123",
        )

        _, kwargs = mock_post.call_args
        assert kwargs["json"]["github_token"] == "ghp_test123"

    @patch("rafter_cli.commands.backend.api_post")
    @patch("rafter_cli.commands.backend.detect_repo", return_value=("owner/repo", "main", "github", "https://github.com/owner/repo"))
    def test_plus_mode(self, _mock_repo, mock_post):
        """scan_mode=plus is sent when mode='plus'."""
        mock_post.return_value = _mock_response(200, json_body={"scan_id": "s-abc"})

        _do_remote_scan(
            repo="owner/repo",
            branch="main",
            api_key="test-key",
            fmt="json",
            skip_interactive=True,
            quiet=True,
            mode="plus",
        )

        _, kwargs = mock_post.call_args
        assert kwargs["json"]["scan_mode"] == "plus"

    @patch("rafter_cli.commands.backend.api_post")
    @patch("rafter_cli.commands.backend.detect_repo", return_value=("owner/repo", "main", "github", "https://github.com/owner/repo"))
    def test_prints_scan_id_when_not_quiet(self, _mock_repo, mock_post, capsys):
        """Scan ID is printed to stderr when not quiet."""
        mock_post.return_value = _mock_response(200, json_body={"scan_id": "s-xyz"})

        _do_remote_scan(
            repo="owner/repo",
            branch="main",
            api_key="test-key",
            fmt="json",
            skip_interactive=True,
            quiet=False,
        )

        err = capsys.readouterr().err
        assert "s-xyz" in err

    # Auto-detected branch: keep the remote-branch lookup off the network.
    @patch("rafter_cli.commands.backend.remote_branch_sha", new=lambda *a, **k: False)
    @patch("rafter_cli.commands.backend.api_post")
    @patch("rafter_cli.commands.backend.detect_repo", return_value=("owner/repo", "main", "github", "https://github.com/owner/repo"))
    def test_auto_detect_message_when_not_explicit(self, _mock_repo, mock_post, capsys):
        """Auto-detection message prints when repo/branch not explicitly provided."""
        mock_post.return_value = _mock_response(200, json_body={"scan_id": "s-abc"})

        _do_remote_scan(
            repo=None,  # triggers auto-detect message
            branch=None,
            api_key="test-key",
            fmt="json",
            skip_interactive=True,
            quiet=False,
        )

        err = capsys.readouterr().err
        assert "auto-detected" in err.lower()

    @patch("rafter_cli.commands.backend.api_post")
    @patch("rafter_cli.commands.backend.detect_repo", return_value=("owner/repo", "main", "github", "https://github.com/owner/repo"))
    def test_429_raises_quota_exhausted(self, _mock_repo, mock_post):
        """HTTP 429 → exit code 3 (quota exhausted)."""
        mock_post.return_value = _mock_response(429, "quota exhausted")

        with pytest.raises(typer.exceptions.Exit) as exc_info:
            _do_remote_scan(
                repo="owner/repo",
                branch="main",
                api_key="test-key",
                fmt="json",
                skip_interactive=True,
                quiet=True,
            )
        assert exc_info.value.exit_code == EXIT_QUOTA_EXHAUSTED

    @patch("rafter_cli.commands.backend.api_get")
    @patch("rafter_cli.commands.backend.api_post")
    @patch("rafter_cli.commands.backend.detect_repo", return_value=("owner/repo", "main", "github", "https://github.com/owner/repo"))
    def test_429_with_retry_after_still_raises_quota_exhausted(
        self, _mock_repo, mock_post, mock_get
    ):
        """sable-96ex — the poll loop now retries a 429 when the server says
        when to come back. SUBMIT deliberately does not: a 429 here means the
        account is out of credits, and no amount of waiting changes that. The
        asymmetry is the point, so it is pinned rather than left to be "made
        consistent"."""
        resp = _mock_response(429, "quota exhausted")
        resp.headers = {"Retry-After": "30"}
        mock_post.return_value = resp

        with pytest.raises(typer.exceptions.Exit) as exc_info:
            _do_remote_scan(
                repo="owner/repo",
                branch="main",
                api_key="test-key",
                fmt="json",
                skip_interactive=True,
                quiet=True,
            )
        assert exc_info.value.exit_code == EXIT_QUOTA_EXHAUSTED
        mock_get.assert_not_called()  # no polling, no retry

    @patch("rafter_cli.commands.backend.api_post")
    @patch("rafter_cli.commands.backend.detect_repo", return_value=("owner/repo", "main", "github", "https://github.com/owner/repo"))
    def test_403_scope_raises_insufficient_scope(self, _mock_repo, mock_post, capsys):
        """HTTP 403 with scope keyword → exit code 4."""
        mock_post.return_value = _mock_response(
            403,
            '{"error": "Required scope: read-and-scan."}',
            json_body={},
        )

        with pytest.raises(typer.exceptions.Exit) as exc_info:
            _do_remote_scan(
                repo="owner/repo",
                branch="main",
                api_key="test-key",
                fmt="json",
                skip_interactive=True,
                quiet=True,
            )
        assert exc_info.value.exit_code == EXIT_INSUFFICIENT_SCOPE

    @patch("rafter_cli.commands.backend.api_post")
    @patch("rafter_cli.commands.backend.detect_repo", return_value=("owner/repo", "main", "github", "https://github.com/owner/repo"))
    def test_403_quota_raises_quota_exhausted(self, _mock_repo, mock_post, capsys):
        """HTTP 403 with scan_mode body → exit code 3 (quota)."""
        mock_post.return_value = _mock_response(
            403, "", json_body={"scan_mode": "plus", "limit": 5, "used": 5}
        )

        with pytest.raises(typer.exceptions.Exit) as exc_info:
            _do_remote_scan(
                repo="owner/repo",
                branch="main",
                api_key="test-key",
                fmt="json",
                skip_interactive=True,
                quiet=True,
            )
        assert exc_info.value.exit_code == EXIT_QUOTA_EXHAUSTED

    @patch("rafter_cli.commands.backend.api_post")
    @patch("rafter_cli.commands.backend.detect_repo", return_value=("owner/repo", "main", "github", "https://github.com/owner/repo"))
    def test_401_raises_general_error(self, _mock_repo, mock_post):
        """HTTP 401 → exit code 1 (general error)."""
        mock_post.return_value = _mock_response(401, "invalid api key")

        with pytest.raises(typer.exceptions.Exit) as exc_info:
            _do_remote_scan(
                repo="owner/repo",
                branch="main",
                api_key="bad_key",
                fmt="json",
                skip_interactive=True,
                quiet=True,
            )
        assert exc_info.value.exit_code == EXIT_GENERAL_ERROR

    @patch("rafter_cli.commands.backend.api_post")
    @patch("rafter_cli.commands.backend.detect_repo", return_value=("owner/repo", "main", "github", "https://github.com/owner/repo"))
    def test_500_raises_general_error(self, _mock_repo, mock_post):
        """HTTP 500 → exit code 1 (general error)."""
        mock_post.return_value = _mock_response(500, "internal server error")

        with pytest.raises(typer.exceptions.Exit) as exc_info:
            _do_remote_scan(
                repo="owner/repo",
                branch="main",
                api_key="test-key",
                fmt="json",
                skip_interactive=True,
                quiet=True,
            )
        assert exc_info.value.exit_code == EXIT_GENERAL_ERROR

    @patch("rafter_cli.commands.backend.detect_repo")
    def test_detect_repo_failure_raises_general_error(self, mock_detect):
        """RuntimeError from detect_repo → exit code 1."""
        mock_detect.side_effect = RuntimeError("Could not auto-detect")

        with pytest.raises(typer.exceptions.Exit) as exc_info:
            _do_remote_scan(
                repo=None,
                branch=None,
                api_key="test-key",
                fmt="json",
                skip_interactive=True,
                quiet=True,
            )
        assert exc_info.value.exit_code == EXIT_GENERAL_ERROR

    @patch("rafter_cli.commands.backend._handle_scan_status_interactive")
    @patch("rafter_cli.commands.backend.api_post")
    @patch("rafter_cli.commands.backend.detect_repo", return_value=("owner/repo", "main", "github", "https://github.com/owner/repo"))
    def test_calls_status_handler_when_not_skip_interactive(
        self, _mock_repo, mock_post, mock_status
    ):
        """When skip_interactive=False, _handle_scan_status_interactive is called."""
        mock_post.return_value = _mock_response(200, json_body={"scan_id": "s-abc"})
        mock_status.return_value = 0

        _do_remote_scan(
            repo="owner/repo",
            branch="main",
            api_key="test-key",
            fmt="json",
            skip_interactive=False,
            quiet=True,
        )

        mock_status.assert_called_once_with(
            "s-abc",
            {"x-api-key": "test-key", "Content-Type": "application/json"},
            "json",
            True,
        )

    @patch("rafter_cli.commands.backend._handle_scan_status_interactive")
    @patch("rafter_cli.commands.backend.api_post")
    @patch("rafter_cli.commands.backend.detect_repo", return_value=("owner/repo", "main", "github", "https://github.com/owner/repo"))
    def test_skip_interactive_does_not_call_status_handler(
        self, _mock_repo, mock_post, mock_status
    ):
        """When skip_interactive=True, _handle_scan_status_interactive is NOT called."""
        mock_post.return_value = _mock_response(200, json_body={"scan_id": "s-abc"})

        _do_remote_scan(
            repo="owner/repo",
            branch="main",
            api_key="test-key",
            fmt="json",
            skip_interactive=True,
            quiet=True,
        )

        mock_status.assert_not_called()

    @patch("rafter_cli.commands.backend.api_post")
    @patch("rafter_cli.commands.backend.detect_repo", return_value=("owner/repo", "main", "github", "https://github.com/owner/repo"))
    def test_sends_api_key_header(self, _mock_repo, mock_post):
        """x-api-key header is set correctly."""
        mock_post.return_value = _mock_response(200, json_body={"scan_id": "s-abc"})

        _do_remote_scan(
            repo="owner/repo",
            branch="main",
            api_key="my-secret-key",
            fmt="json",
            skip_interactive=True,
            quiet=True,
        )

        _, kwargs = mock_post.call_args
        assert kwargs["headers"]["x-api-key"] == "my-secret-key"


# ── _handle_scan_status_interactive ─────────────────────────────────────


class TestHandleScanStatusInteractive:
    """Unit tests for the polling/status handler."""

    @patch("rafter_cli.commands.backend.api_get")
    def test_completed_immediately(self, mock_get):
        """Scan already completed on first poll → return success."""
        mock_get.return_value = _mock_response(
            200, json_body={"status": "completed", "markdown": "# Clean"}
        )

        result = _handle_scan_status_interactive(
            "s1", {"x-api-key": "k"}, "md", True
        )
        assert result == EXIT_SUCCESS
        assert mock_get.call_count == 1

    @patch("rafter_cli.commands.backend.api_get")
    def test_completed_outputs_markdown(self, mock_get, capsys):
        """Completed scan outputs markdown to stdout."""
        mock_get.return_value = _mock_response(
            200, json_body={"status": "completed", "markdown": "# Results\nNo issues"}
        )

        _handle_scan_status_interactive("s1", {"x-api-key": "k"}, "md", True)
        out = capsys.readouterr().out
        assert "# Results" in out

    @patch("rafter_cli.commands.backend.api_get")
    def test_completed_outputs_json(self, mock_get, capsys):
        """Completed scan outputs JSON to stdout."""
        response_data = {"status": "completed", "findings": []}
        mock_get.return_value = _mock_response(200, json_body=response_data)

        _handle_scan_status_interactive("s1", {"x-api-key": "k"}, "json", True)
        out = capsys.readouterr().out
        assert json.loads(out) == response_data

    @patch("rafter_cli.commands.backend.api_get")
    def test_failed_status_raises_general_error(self, mock_get):
        """Status 'failed' → exit code 1."""
        mock_get.return_value = _mock_response(
            200, json_body={"status": "failed"}
        )

        with pytest.raises(typer.exceptions.Exit) as exc_info:
            _handle_scan_status_interactive("s1", {"x-api-key": "k"}, "md", True)
        assert exc_info.value.exit_code == EXIT_GENERAL_ERROR

    @pytest.mark.parametrize(
        "status, markdown",
        [
            ("queued", "ok"),
            ("pending", "done"),
        ],
    )
    @patch("rafter_cli.commands.backend.time.sleep")
    @patch("rafter_cli.commands.backend.api_get")
    def test_polls_non_terminal_status_then_completed(
        self, mock_get, mock_sleep, status, markdown
    ):
        """Queued/pending → poll → completed."""
        mock_get.side_effect = [
            _mock_response(200, json_body={"status": status}),
            _mock_response(200, json_body={"status": "completed", "markdown": markdown}),
        ]

        result = _handle_scan_status_interactive(
            "s1", {"x-api-key": "k"}, "md", True
        )
        assert result == EXIT_SUCCESS
        assert mock_get.call_count == 2
        mock_sleep.assert_called_with(10)

    @patch("rafter_cli.commands.backend.time.sleep")
    @patch("rafter_cli.commands.backend.api_get")
    def test_polls_processing_then_failed(self, mock_get, mock_sleep):
        """Processing → poll → failed."""
        mock_get.side_effect = [
            _mock_response(200, json_body={"status": "processing"}),
            _mock_response(200, json_body={"status": "failed"}),
        ]

        with pytest.raises(typer.exceptions.Exit) as exc_info:
            _handle_scan_status_interactive("s1", {"x-api-key": "k"}, "md", True)
        assert exc_info.value.exit_code == EXIT_GENERAL_ERROR

    @patch("rafter_cli.commands.backend.time.sleep")
    @patch("rafter_cli.commands.backend.api_get")
    def test_failed_scan_says_why_and_hands_payload_to_json(self, mock_get, mock_sleep, capsys):
        failed = {
            "status": "failed",
            "error_code": "SCAN_STALLED",
            "error": "The scan stopped sending progress updates. Please re-run the scan.",
            "retryable": True,
        }
        mock_get.side_effect = [
            _mock_response(200, json_body={"status": "processing"}),
            _mock_response(200, json_body=failed),
        ]

        with pytest.raises(typer.exceptions.Exit) as exc_info:
            _handle_scan_status_interactive("s1", {"x-api-key": "k"}, "json", False)
        assert exc_info.value.exit_code == EXIT_GENERAL_ERROR
        out, err = capsys.readouterr()
        assert "SCAN_STALLED" in err
        assert "stopped sending progress updates" in err
        assert "rafter run" in err
        assert json.loads(out)["error_code"] == "SCAN_STALLED"

    @patch("rafter_cli.commands.backend.api_get")
    def test_completed_partial_scan_warns_even_when_quiet(self, mock_get, capsys):
        partial = {
            "status": "completed", "partial": True, "warning_code": "SCAN_PARTIAL",
            "missing_scanners": ["opengrep_rafter"], "vulnerabilities": [],
        }
        mock_get.return_value = _mock_response(200, json_body=partial)

        result = _handle_scan_status_interactive("s1", {"x-api-key": "k"}, "json", True)
        assert result == EXIT_SUCCESS
        out, err = capsys.readouterr()
        assert "SCAN_PARTIAL" in err
        assert "opengrep_rafter" in err
        assert json.loads(out)["partial"] is True

    def test_partial_warning_tolerates_non_string_scanner_names(self, capsys):
        from rafter_cli.commands.backend import _warn_if_partial

        _warn_if_partial({"partial": True, "missing_scanners": ["opengrep_rafter", 7, None]})
        assert "opengrep_rafter, 7, None" in capsys.readouterr().err

    @patch("rafter_cli.commands.backend.time.sleep")
    @patch("rafter_cli.commands.backend.api_get")
    def test_multiple_polls_before_completion(self, mock_get, mock_sleep):
        """Multiple polls before scan completes."""
        mock_get.side_effect = [
            _mock_response(200, json_body={"status": "queued"}),
            _mock_response(200, json_body={"status": "processing"}),
            _mock_response(200, json_body={"status": "processing"}),
            _mock_response(200, json_body={"status": "completed", "markdown": "done"}),
        ]

        result = _handle_scan_status_interactive(
            "s1", {"x-api-key": "k"}, "md", True
        )
        assert result == EXIT_SUCCESS
        assert mock_get.call_count == 4
        assert mock_sleep.call_count == 3

    @patch("rafter_cli.commands.backend.api_get")
    def test_waiting_message_in_non_quiet_mode(self, mock_get, capsys):
        """Status messages print to stderr in non-quiet mode."""
        mock_get.return_value = _mock_response(
            200, json_body={"status": "completed", "markdown": "done"}
        )

        _handle_scan_status_interactive("s1", {"x-api-key": "k"}, "md", False)
        err = capsys.readouterr().err
        assert "completed" in err.lower()

    @patch("rafter_cli.commands.backend.api_get")
    def test_quiet_mode_suppresses_stderr(self, mock_get, capsys):
        """Quiet mode suppresses status messages on stderr."""
        mock_get.return_value = _mock_response(
            200, json_body={"status": "completed", "markdown": "done"}
        )

        _handle_scan_status_interactive("s1", {"x-api-key": "k"}, "md", True)
        err = capsys.readouterr().err
        # Should NOT print "Scan completed!" in quiet mode
        assert "completed" not in err.lower()

    @patch("rafter_cli.commands.backend.api_get")
    def test_passes_format_param_to_api(self, mock_get):
        """format param is passed to the API."""
        mock_get.return_value = _mock_response(
            200, json_body={"status": "completed", "findings": []}
        )

        _handle_scan_status_interactive("s1", {"x-api-key": "k"}, "json", True)
        _, kwargs = mock_get.call_args
        assert kwargs["params"]["format"] == "json"

    @patch("rafter_cli.commands.backend.api_get")
    def test_passes_scan_id_param_to_api(self, mock_get):
        """scan_id param is passed to the API."""
        mock_get.return_value = _mock_response(
            200, json_body={"status": "completed", "findings": []}
        )

        _handle_scan_status_interactive("my-scan-id", {"x-api-key": "k"}, "json", True)
        _, kwargs = mock_get.call_args
        assert kwargs["params"]["scan_id"] == "my-scan-id"


# ── Live API integration tests ──────────────────────────────────────────

import os

API_KEY = os.environ.get("RAFTER_API_KEY")


@pytest.mark.skipif(not API_KEY, reason="RAFTER_API_KEY not set")
class TestLiveAPI:
    """Integration tests against the live Rafter API."""

    def test_trigger_scan_and_check_status(self):
        """Trigger a scan and verify we get a scan_id back."""
        import requests as real_requests

        resp = real_requests.post(
            "https://rafter.so/api/static/scan",
            headers={"x-api-key": API_KEY, "Content-Type": "application/json"},
            json={
                "repository_name": "raftersecurity/rafter-cli",
                "branch_name": "main",
                "scan_mode": "fast",
            },
            timeout=(10, 30),
        )

        assert resp.status_code == 200
        data = resp.json()
        assert "scan_id" in data
        scan_id = data["scan_id"]

        # Check status
        status_resp = real_requests.get(
            "https://rafter.so/api/static/scan",
            headers={"x-api-key": API_KEY},
            params={"scan_id": scan_id, "format": "json"},
            timeout=(10, 30),
        )

        assert status_resp.status_code == 200
        assert status_resp.json()["status"] in (
            "queued", "pending", "processing", "completed", "failed"
        )


# sable-aytn — a PR/commit scan exits on what the change introduced, and an
# incomplete result is never read as clean.
_UNIT = lambda status, partial=False: {"sha": "a" * 40, "role": "head", "status": status, "partial": partial}
_WARNING = {"rule_id": "r1", "severity": "warning", "file_path": "a.go", "line_start": 3, "title": "t", "introduced_in": "a" * 40}


@pytest.mark.parametrize("data,fail_on,allow_partial,expected", [
    ({"status": "completed", "units": [_UNIT("completed")], "introduced": [_WARNING]}, "warning", False, EXIT_GENERAL_ERROR),
    ({"status": "completed", "units": [_UNIT("completed")], "introduced": [_WARNING]}, "error", False, EXIT_SUCCESS),
    ({"status": "completed", "partial": True, "units": [_UNIT("completed", True)], "introduced": []}, "error", False, EXIT_INCOMPLETE),
    ({"status": "completed", "partial": True, "units": [_UNIT("completed", True)], "introduced": []}, "error", True, EXIT_SUCCESS),
    ({"status": "failed", "error_code": "UNITS_FAILED", "units": [_UNIT("completed"), _UNIT("failed")], "introduced": []}, "error", False, EXIT_INCOMPLETE),
], ids=["warning-fail-on-warning", "warning-fail-on-error", "partial", "partial-allowed", "units-failed"])
@patch("rafter_cli.commands.backend.api_get")
def test_commit_scan_exit_codes(mock_get, data, fail_on, allow_partial, expected, capsys):
    mock_get.return_value = _mock_response(200, json_body=data)
    with pytest.raises(click.exceptions.Exit) as exc:
        _handle_scan_status_interactive("s1", {"x-api-key": "k"}, "md", True, {"fail_on": fail_on, "allow_partial": allow_partial})
    assert exc.value.exit_code == expected
    assert "| Commit | Role | Status |" in capsys.readouterr().out


@patch("rafter_cli.commands.backend.api_post")
def test_pr_url_sends_pull_request_on_that_repo_without_branch(mock_post):
    mock_post.return_value = _mock_response(200, json_body={"scan_id": "scan-pr"})
    _do_remote_scan(repo=None, branch=None, api_key="k", fmt="json", skip_interactive=True, quiet=True,
                    pr="https://github.com/acme/app/pull/42")
    body = mock_post.call_args.kwargs["json"]
    assert body["repository_name"] == "acme/app" and body["pull_request"] == 42
    assert "branch_name" not in body
