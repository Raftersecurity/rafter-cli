"""Git utility functions."""
from __future__ import annotations

import re
import subprocess
from urllib.parse import urlsplit


def _run(cmd: list[str], cwd: str | None = None) -> str:
    return subprocess.check_output(
        cmd, text=True, stderr=subprocess.DEVNULL, cwd=cwd
    ).strip()


def get_git_root(cwd: str | None = None) -> str | None:
    """Return the git repository root, or None if not in a repo.

    ``cwd`` resolves the root relative to a given directory (sable-lu0j),
    not the process cwd — needed to discover a policy for a scan target in
    another tree. Ignored when it is not an existing directory.
    """
    import os

    run_cwd = cwd if cwd and os.path.isdir(cwd) else None
    try:
        return _run(["git", "rev-parse", "--show-toplevel"], cwd=run_cwd)
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


def is_inside_repo() -> bool:
    try:
        return _run(["git", "rev-parse", "--is-inside-work-tree"]) == "true"
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False


def remote_branch_sha(branch: str, cwd: str | None = None) -> str | None | bool:
    """Look up ``branch`` on the ``origin`` remote.

    Returns the remote commit SHA, ``None`` when the remote answered and has
    no such branch, or ``False`` when it could not be asked (offline, auth
    failure, timeout). Callers treat ``False`` as unknown and carry on.
    """
    import os

    try:
        out = subprocess.run(
            ["git", "ls-remote", "--exit-code", "--heads", "origin", f"refs/heads/{branch}"],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=15,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if out.returncode == 2:  # --exit-code: no matching ref on the remote
        return None
    if out.returncode != 0:
        return False
    return out.stdout.split()[0] if out.stdout.split() else False


def branch_from_env() -> str | None:
    """The branch or tag a CI provider names in its environment, if any."""
    import os

    for name in (
        "GITHUB_HEAD_REF", "GITHUB_REF_NAME", "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME",
        "CI_COMMIT_BRANCH", "CI_COMMIT_TAG", "BITBUCKET_BRANCH", "BITBUCKET_TAG",
        "CIRCLE_BRANCH", "CIRCLE_TAG", "CI_BRANCH",
    ):
        if os.getenv(name):
            return os.getenv(name)
    return None


_LOCAL_SCAN_HINT = "Use `rafter secrets .` to scan the checked-out files on the runner."


def _hosted_checkout(host: str, repo: str) -> tuple[str, str | None, str | None]:
    """(repo, provider, repo_url) for a CI checkout, or an error for a host
    the Rafter backend cannot clone from."""
    provider = _known_provider_for_host(host)
    if provider is None:
        raise RuntimeError(
            f"Rafter's remote scan cannot reach repositories on {host!r}. It clones from "
            "github.com, gitlab.com, bitbucket.org, gitea.com and codeberg.org only. "
            f"{_LOCAL_SCAN_HINT}"
        )
    if provider == "github":
        return repo, None, None
    return repo, provider, f"https://{host}/{repo}"


def _fork_error() -> RuntimeError:
    return RuntimeError(
        "This pull request comes from a fork. Rafter's remote scan reads branches of the "
        f"base repository and cannot see the fork's code. {_LOCAL_SCAN_HINT}"
    )


def _is_fork_pull_request() -> bool:
    import json
    import os

    path = os.getenv("GITHUB_EVENT_PATH")
    if not path:
        return False
    try:
        with open(path, encoding="utf-8") as fh:
            head = json.load(fh)["pull_request"]["head"]["repo"]["full_name"]
    except (OSError, ValueError, KeyError, TypeError):
        return False
    return head != os.getenv("GITHUB_REPOSITORY")


def _ci_checkout(need_branch: bool) -> tuple[str | None, str | None, str | None, str | None]:
    """(repo, branch, provider, repo_url) as the CI provider describes the build.

    CI checkouts are usually detached, and a pull request's ref name is a merge
    ref that no branch carries, so the provider's variables are read before git
    is asked.
    """
    import os

    env = os.getenv
    if env("GITHUB_REPOSITORY"):
        if need_branch and env("GITHUB_HEAD_REF") and _is_fork_pull_request():
            raise _fork_error()
        host = urlsplit(env("GITHUB_SERVER_URL") or "").hostname or "github.com"
        repo, provider, url = _hosted_checkout(host, env("GITHUB_REPOSITORY"))
        return repo, branch_from_env(), provider, url
    if env("GITLAB_CI") and env("CI_PROJECT_PATH"):
        repo, provider, url = _hosted_checkout(
            env("CI_SERVER_HOST") or "gitlab.com",
            env("CI_MERGE_REQUEST_SOURCE_PROJECT_PATH") or env("CI_PROJECT_PATH"),
        )
        branch = (
            env("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME")
            or env("CI_COMMIT_BRANCH")
            or env("CI_COMMIT_TAG")
        )
        return repo, branch, provider, url
    if env("BITBUCKET_REPO_FULL_NAME"):
        repo, provider, url = _hosted_checkout("bitbucket.org", env("BITBUCKET_REPO_FULL_NAME"))
        return repo, env("BITBUCKET_BRANCH") or env("BITBUCKET_TAG"), provider, url
    if env("CIRCLECI"):
        if need_branch and env("CIRCLE_PR_NUMBER"):
            raise _fork_error()
        return None, env("CIRCLE_BRANCH") or env("CIRCLE_TAG"), None, None
    return env("CI_REPOSITORY"), branch_from_env(), None, None


def safe_branch() -> str:
    """Return the current branch name.

    Raises RuntimeError on a detached HEAD (or when there is no HEAD at
    all, e.g. an empty repo) instead of falling back to a commit SHA or a
    hardcoded default branch. Neither is a real branch: a SHA is guaranteed
    to 404 as a "branch" on the backend, and a hardcoded default is a guess
    that is often wrong and, even when right, doesn't reflect what is
    actually checked out.
    """
    try:
        return _run(["git", "symbolic-ref", "--quiet", "--short", "HEAD"])
    except subprocess.CalledProcessError:
        raise RuntimeError(
            "Could not determine the current branch (detached HEAD or no "
            "commits yet). Please pass --branch explicitly."
        )


_SCHEME_RE = re.compile(r"^(https?|ssh)://", re.IGNORECASE)


def _split_remote(url: str) -> tuple[str, str] | None:
    """Split a git remote URL into (host, 'owner/repo').

    Handles 'https://[user[:token]@]host[:port]/owner/repo(.git)' (and
    http, ssh), and the scp-like '[user@]host:owner/repo(.git)'. Returns
    None when it can't be parsed into host + slug.

    Uses urlsplit (not a blanket ':' -> '/' substitution) so that a colon
    inside userinfo -- 'https://user:token@host/...', a real shape for
    CI-embedded credentials -- is never mistaken for the scp host:path
    separator. Getting this wrong is a security bug, not just a parsing
    one: the naive substitution let 'https://github.com:x@evil.com/a/b'
    read as host 'github.com' (an allowed host) with the real host,
    evil.com, silently discarded.
    """
    if _SCHEME_RE.match(url):
        parsed = urlsplit(url)
        host = parsed.hostname
        if not host:
            return None
        rest = f"{host}{parsed.path}"
    elif ":" in url:
        # scp-like: '[user@]host:owner/repo(.git)'. The user (if any) is
        # whatever precedes the LAST '@' before this colon.
        head, _, path = url.partition(":")
        host = head.rsplit("@", 1)[-1]
        if not host or "/" in host:
            return None
        rest = f"{host}/{path}"
    else:
        # No scheme, no ':' -- e.g. a bare filesystem path. Treated
        # opaquely: the leading segment stands in for "host" below, so it
        # is rejected unless it happens to equal a real host (it never
        # will for a real filesystem path).
        rest = url

    if rest.endswith(".git"):
        rest = rest[:-4]
    parts = [p for p in rest.split("/") if p]
    if len(parts) < 3:  # need host + owner + repo
        return None
    host = parts[0]
    # GitLab projects nest under subgroups, so the whole path names the project.
    slug = "/".join(parts[1:] if _known_provider_for_host(host) == "gitlab" else parts[-2:])
    return host, slug


def _known_provider_for_host(host: str) -> str | None:
    """Map a git remote host to a provider we actually recognize.

    Unlike provider_for_host, returns None for a host we don't recognize
    instead of defaulting to 'github' -- used where guessing is not safe.
    """
    host = host.lower()
    if host == "github.com":
        return "github"
    if host == "gitlab.com" or host.endswith(".gitlab.com"):
        return "gitlab"
    if host == "bitbucket.org":
        return "bitbucket"
    if host in ("codeberg.org", "gitea.com") or host.endswith(".gitea.io"):
        return "gitea"
    return None


def _without_credential(url: str) -> str:
    """A remote URL fit to print: CI checkouts carry their token in it."""
    return re.sub(r"^([a-z][a-z0-9+.-]*://)?[^/]*@", r"\1", url, flags=re.IGNORECASE)


def parse_remote(url: str) -> str:
    """Parse a git remote URL into 'owner/repo' format.

    Raises RuntimeError when the remote's host isn't one we recognize.
    Blindly slicing the last two path segments of an arbitrary URL (the
    old behavior) manufactures a wrong slug for anything that isn't
    GitHub/GitLab/Bitbucket/Gitea shaped -- e.g. an Azure DevOps remote
    ('.../org/proj/_git/repo') becomes '_git/repo', and a bare filesystem
    remote becomes '<parent-dir>/<repo>'. The backend turns that slug into
    an invalid clone URL and 404s, burning a paid scan.
    """
    parts = _split_remote(url)
    if parts is None:
        raise RuntimeError(
            f"Could not determine owner/repo from git remote {_without_credential(url)!r}. "
            "Please pass --repo and --branch explicitly."
        )
    host, slug = parts
    if _known_provider_for_host(host) is None:
        raise RuntimeError(
            f"Unsupported git remote host {host!r} (from {_without_credential(url)!r}). "
            "Remote scans reach github.com, gitlab.com, bitbucket.org, gitea.com and codeberg.org only. "
            "For a self-hosted server, `rafter secrets .` scans the files locally. "
            "If this remote is an alias for one of those hosts, pass --repo and --branch."
        )
    return slug


def provider_for_host(host: str) -> str:
    """Map a git remote host to a provider.

    'github' is the backward-compatible default for any host we don't
    recognize — a GitHub user's request is unaffected, and unknown
    self-hosted hosts fall back to the legacy behavior. (Only used for the
    additive provider/repo_url fields; parse_remote uses the stricter
    _known_provider_for_host and rejects what this would silently default.)
    """
    return _known_provider_for_host(host) or "github"


def infer_remote(url: str) -> tuple[str, str | None]:
    """Infer (provider, repo_url) from a git remote URL.

    repo_url is a canonical 'https://<host>/<owner>/<repo>' clone URL.
    Falls back to ('github', None) when the URL can't be parsed.
    """
    parts = _split_remote(url)
    if parts is None:
        return "github", None
    host, slug = parts
    return provider_for_host(host), f"https://{host}/{slug}"


def detect_repo(
    repo: str | None = None,
    branch: str | None = None,
) -> tuple[str, str, str | None, str | None]:
    """Auto-detect repo slug and branch from git or CI env vars.

    Returns (repo_slug, branch, provider, repo_url). provider/repo_url are
    inferred from the git remote when the slug is auto-detected, else None.
    Raises RuntimeError if detection fails.
    """
    ci_repo = ci_branch = ci_provider = ci_url = None
    if not (repo and branch):
        ci_repo, ci_branch, ci_provider, ci_url = _ci_checkout(not branch)
    repo_slug = repo or ci_repo
    branch_name = branch or ci_branch
    # The CI host describes the CI repository, not one named with --repo.
    provider: str | None = None if repo else ci_provider
    repo_url: str | None = None if repo else ci_url

    if repo_slug and branch_name:
        return repo_slug, branch_name, provider, repo_url

    if not is_inside_repo():
        raise RuntimeError(
            "Could not auto-detect Git repository. "
            "Please pass --repo and --branch explicitly."
        )

    if not repo_slug:
        try:
            remote_url = _run(["git", "remote", "get-url", "origin"])
        except subprocess.CalledProcessError:
            raise RuntimeError(
                "Could not auto-detect Git repository. "
                "Please pass --repo and --branch explicitly."
            )
        repo_slug = parse_remote(remote_url)
        provider, repo_url = infer_remote(remote_url)

    if not branch_name:
        branch_name = safe_branch()

    return repo_slug, branch_name, provider, repo_url
