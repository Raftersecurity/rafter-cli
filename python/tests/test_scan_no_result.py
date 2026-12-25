"""A response that is not a finished scan must never exit 0."""
from unittest.mock import patch

import pytest
import requests
import typer

from rafter_cli.commands import backend


def _response(body: str) -> requests.Response:
    resp = requests.Response()
    resp.status_code = 200
    resp._content = body.encode()
    return resp


@pytest.mark.parametrize("body", ['{"status": "cancelled"}', "<html>maintenance</html>"])
def test_no_result_exits_1(body):
    with patch.object(backend, "api_get", return_value=_response(body)), patch.object(backend.time, "sleep"):
        with pytest.raises(typer.Exit) as exc:
            backend._handle_scan_status_interactive("s1", {}, "json", True)
    assert exc.value.exit_code == 1


@pytest.mark.parametrize("failure", [requests.ConnectionError("no route"), _response("<html></html>")])
def test_submit_that_starts_no_scan_exits_1(failure):
    with patch.object(backend, "api_post", side_effect=[failure]):
        with pytest.raises(typer.Exit) as exc:
            backend._do_remote_scan("o/r", "main", "k", "json", False, True)
    assert exc.value.exit_code == 1
