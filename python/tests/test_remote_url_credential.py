"""CI checkouts carry a token in the remote URL; an error must not print it."""
from __future__ import annotations

import pytest

from rafter_cli.utils.git import parse_remote


@pytest.mark.parametrize("url", [
    "https://oauth2:s3cr3t-token@git.corp.example/g/p.git",
    "https://s3cr3t-token@git.corp.example/p",
    "HTTPS://oauth2:s3cr3t-token@git.corp.example:8443/g/p.git",
    "git+https://oauth2:s3cr3t-token@git.corp.example/g/p.git",
    "https://me@corp.example:s3cr3t-token@git.corp.example/g/p.git",
    "s3cr3t-token@git.corp.example:g/p.git",
])
def test_error_never_repeats_the_credential(url):
    with pytest.raises(RuntimeError) as exc:
        parse_remote(url)
    assert "git.corp.example" in str(exc.value)
    assert "s3cr3t-token" not in str(exc.value)


def test_a_remote_without_a_credential_prints_unchanged():
    with pytest.raises(RuntimeError, match=r"https://git\.corp\.example/g/p@v1\.git"):
        parse_remote("https://git.corp.example/g/p@v1.git")


def test_a_self_hosted_server_is_not_told_to_pass_repo():
    """--repo alone would have scanned github.com."""
    with pytest.raises(RuntimeError, match=r"self-hosted server, `rafter secrets \.`"):
        parse_remote("https://git.corp.example/g/p.git")
