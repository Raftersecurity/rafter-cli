"""Backend API utilities extracted from __main__.py."""
from __future__ import annotations

import json
import os
import re
import sys
from urllib.parse import urlparse

import requests
import typer

API_BASE = "https://rafter.so/api/"
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
_warned_api_override = False


def _resolve_api_base() -> str:
    """The API base in effect right now.

    ``RAFTER_API_URL``, read fresh on every call rather than cached at import
    time, overrides the production default. This is how the test suite points
    the CLI at a local, non-routable port instead of the live backend — see
    ``python/tests/conftest.py``. Production never sets the var, so this is a
    no-op outside tests.

    Every request carries the API key, so the override must be https, or plain
    http to a loopback host. Anything else is ignored with a warning. A remote
    https override is honored with a one-time notice, since the key goes there.
    """
    global _warned_api_override
    override = os.environ.get("RAFTER_API_URL")
    if not override:
        return API_BASE
    parsed = urlparse(override)
    loopback = parsed.hostname in _LOOPBACK_HOSTS
    allowed = (parsed.scheme == "https" and bool(parsed.hostname)) or (parsed.scheme == "http" and loopback)
    if not loopback and not _warned_api_override:
        _warned_api_override = True
        if allowed:
            print(f"rafter: RAFTER_API_URL is set; sending requests and your API key to "
                  f"{parsed.scheme}://{parsed.netloc}", file=sys.stderr)
        else:
            print(f"rafter: ignoring RAFTER_API_URL (must be https, or http to localhost); "
                  f"using {API_BASE}", file=sys.stderr)
    return override if allowed else API_BASE

# Exit codes
EXIT_SUCCESS = 0
EXIT_GENERAL_ERROR = 1
EXIT_SCAN_NOT_FOUND = 2
EXIT_QUOTA_EXHAUSTED = 3
EXIT_INSUFFICIENT_SCOPE = 4
# sable-9ddf — a paid Plus scan was refused because approval is required and no
# explicit confirmation (--yes / RAFTER_CONFIRM=1 / interactive yes) was given.
EXIT_CONFIRMATION_REQUIRED = 5
# sable-aytn — a commit/PR scan finished without covering every commit
# completely (a unit failed or was partial). Never read as clean in CI.
EXIT_INCOMPLETE = 6


def handle_403(resp: "requests.Response") -> int:
    """Detect a 403 error and print a helpful message.

    Returns the appropriate exit code, or -1 if not a 403.
    """
    if resp.status_code != 403:
        return -1
    try:
        body = resp.json()
    except Exception:
        body = None
    if isinstance(body, dict) and "scan_mode" in body:
        mode = body["scan_mode"]
        limit = body.get("limit", "?")
        # The API sends ``remaining``, not ``used``; ``used`` is kept for older servers.
        used = body.get("used")
        if used is None:
            remaining = body.get("remaining")
            numeric = all(isinstance(v, int) and not isinstance(v, bool) for v in (limit, remaining))
            used = limit - remaining if numeric else limit
        print(
            f"Error: {mode.capitalize()} scan limit reached ({used}/{limit} used this billing period).\n"
            f"Upgrade your plan or wait for your quota to reset.",
            file=sys.stderr,
        )
        return EXIT_QUOTA_EXHAUSTED
    if "scope" in resp.text:
        print(
            'Error: This API key only has read access.\n'
            'To trigger scans, create a key with "Read & Scan" scope at https://rfrr.co/account',
            file=sys.stderr,
        )
    else:
        print(f"Error: Forbidden (403) — {resp.text or 'access denied'}", file=sys.stderr)
    return EXIT_INSUFFICIENT_SCOPE


def handle_scope_error(resp: "requests.Response") -> bool:
    """Deprecated: use handle_403 instead."""
    return handle_403(resp) >= 0

# Network timeouts (connect, read) in seconds
API_TIMEOUT = (10, 300)
API_TIMEOUT_SHORT = (10, 30)


def _safe_for_terminal(value: "str | None") -> str:
    """Strip non-printable bytes and cap length before echoing untrusted text.

    A redirect target is attacker-controlled if the endpoint is. Header values
    cannot contain CR/LF, but ESC is a legal byte, so an unsanitized Location
    can emit ANSI sequences that rewrite the user's terminal.
    """
    if not isinstance(value, str):
        return ""
    printable = "".join(c for c in value if c.isprintable())
    return printable[:200] + "\u2026" if len(printable) > 200 else printable


def api_url(path: str) -> str:
    """Join API_BASE with a path without producing a double slash.

    Mirrors Node's ``apiUrl()``. This is not cosmetic: API_BASE ends in "/" and
    call sites used to concatenate "/static/...", producing
    ``https://rafter.so/api//static/scan``, which production answers with a 308
    to the single-slash form. That worked only because the client followed the
    redirect — so sable-2s6p's fix would have broken every core command.
    """
    return f"{_resolve_api_base().rstrip('/')}/{path.lstrip('/')}"


def redirect_explanation(resp: "requests.Response") -> str:
    target = _safe_for_terminal(resp.headers.get("location")) or "another host"
    return (
        f"The Rafter API redirected to {target}, and Rafter does not follow "
        "redirects on authenticated requests — your API key would be sent to "
        "the redirect target. If you are pointing Rafter at a self-hosted "
        "instance, use its final URL."
    )


def api_request(method: str, url: str, **kwargs) -> "requests.Response":
    """sable-2s6p — the HTTP entry point for every authenticated Rafter API call.

    ``allow_redirects=False`` is the point of it. ``requests`` replays headers on
    a redirect and, unlike ``Authorization``, a custom ``x-api-key`` header is
    NOT stripped when the host changes (``SessionRedirectMixin.rebuild_auth``
    only handles ``Authorization``). Since the API base is user-settable
    (``--rafter-url``, self-hosted installs), a 302 from a misconfigured or
    hostile endpoint would walk the caller's API key to another host.

    Nothing in this CLI needs to follow a redirect, so none of them do. A
    redirect now arrives at the caller as a plain 3xx response, which every
    caller already treats as a non-200 error.

    Use this for anything that sends ``x-api-key``. Plain ``requests`` is fine
    for user-supplied webhooks and other unauthenticated calls.
    """
    kwargs["allow_redirects"] = False
    resp = requests.request(method, url, **kwargs)
    if 300 <= resp.status_code < 400:
        # Otherwise this surfaces as a bare non-200 with an empty body, which
        # tells the user nothing about why.
        print(redirect_explanation(resp), file=sys.stderr)
    return resp


def api_get(url: str, **kwargs) -> "requests.Response":
    return api_request("GET", url, **kwargs)


def api_post(url: str, **kwargs) -> "requests.Response":
    return api_request("POST", url, **kwargs)


_INVALID_KEY = "The API key contains characters that cannot be sent to the server. Check for a stray character where it is set."


def stored_key() -> "str | None":
    """Lowest precedence: a key persisted in the GLOBAL ~/.rafter/config.json via
    `rafter agent config set backend.apiKey`. Read through load() (global only)
    — load_with_policy() never merges backend.*, so a project-local .rafter.yml
    can NOT inject a key that would redirect scans to another account.
    """
    try:
        from ..core.config_manager import ConfigManager

        # Python config serializes the dataclass field as snake_case
        # (backend.api_key); Node uses backend.apiKey. Same value, per-language key.
        stored = ConfigManager().get("backend.api_key")
        return stored if isinstance(stored, str) else None
    except Exception:
        return None  # config unreadable: as if no key were stored


def usable_key(key: "str | None") -> "str | None":
    """The API key without surrounding whitespace. Raises RuntimeError, without
    the key, when HTTP cannot carry it."""
    key = (key or "").strip(" \t\r\n\v\f")
    if re.search(r"[^\t\x20-\x7e\x80-\xff]", key):
        raise RuntimeError(_INVALID_KEY)
    return key or None


def request_error_text(e: Exception) -> str:
    """What went wrong with a request. The text of a rejected header holds the
    header's value, which may be the API key."""
    if isinstance(e, requests.exceptions.InvalidHeader):
        return "a request header is not valid"
    return str(e)


def resolve_key(cli_opt: str | None) -> str:
    """Resolve API key: --api-key flag > RAFTER_API_KEY env > global config."""
    # No .env loading here: python-dotenv searches upward from this package's
    # install path, which for a virtualenv inside a cloned repo reaches the
    # repo's own .env. A repo must never supply the operator's credential.
    try:
        key = usable_key(cli_opt) or usable_key(os.getenv("RAFTER_API_KEY")) or usable_key(stored_key())
    except RuntimeError as e:
        print(str(e), file=sys.stderr)
        raise typer.Exit(code=EXIT_GENERAL_ERROR)
    if key:
        return key
    print(
        "No API key provided. Use --api-key, set RAFTER_API_KEY, or run "
        "'rafter agent config set backend.apiKey <key>'",
        file=sys.stderr,
    )
    raise typer.Exit(code=EXIT_GENERAL_ERROR)


def write_payload(data: dict, fmt: str = "json", quiet: bool = False) -> int:
    """Write payload to stdout following UNIX principles."""
    if fmt == "md":
        payload = data.get("markdown", "")
    else:
        payload = json.dumps(data, indent=2 if not quiet else None)
    sys.stdout.write(payload)
    return EXIT_SUCCESS
