#!/usr/bin/env python3
"""Run a composite action.yml the way the GitHub runner does, and trace it.

Usage: run-action.py ACTION_DIR WORK_DIR CONTEXT_JSON

Executes the real `run:` blocks: expands `${{ }}` in the script text and in
`env:`, evaluates every `if:`, and passes step outputs along. A `uses:` step is
recorded with its inputs and not run. `gh` is a stub that records its arguments
and any comment body, and `sleep` returns at once. Like the real one, `gh pr`
fails outside a git repository unless GH_REPO is set.

CONTEXT_JSON is {"inputs": {...}, "github": {...}}; an input left out takes its
default. "checkout": false runs the steps in an empty workspace, and
"comment_fails": true makes `gh pr comment` fail. Prints {"exit", "steps",
"outputs", "gh", "comment", "files"} as JSON.
"""
import json
import os
import re
import shutil
import subprocess
import sys

import yaml

TOKEN = re.compile(r"\s*(?:('(?:[^']|'')*')|(&&|\|\||==|!=|[()])|([A-Za-z_][\w.-]*))")


def evaluate(expression, context):
    """The subset of the expression language action.yml uses."""
    parts, position = [], 0
    expression = expression.strip()
    while position < len(expression):
        match = TOKEN.match(expression, position)
        if not match:
            raise SystemExit(f"cannot evaluate expression: {expression!r}")
        position = match.end()
        literal, operator, name = match.groups()
        if literal:
            parts.append(repr(literal[1:-1].replace("''", "'")))
        elif operator:
            parts.append({"&&": " and ", "||": " or "}.get(operator, operator))
        else:
            value = context
            for key in name.split("."):
                value = value.get(key) if isinstance(value, dict) else None
            parts.append(repr("" if value is None else str(value)))
    return eval("".join(parts), {"__builtins__": {}})


def expand(text, context):
    return re.sub(r"\$\{\{(.*?)\}\}",
                  lambda m: str(evaluate(m.group(1), context)), str(text))


def read(path):
    with open(path, encoding="utf-8", errors="surrogateescape") as handle:
        return handle.read()


def write_stub(path, body):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("#!/usr/bin/env bash\n" + body)
    os.chmod(path, 0o755)


GH_STUB = """printf '%s\\n' "$*" >> "$GH_LOG"
if [ "$1" = "pr" ]; then
  if [ -z "${GH_REPO:-}" ] && ! git rev-parse --git-dir >/dev/null 2>&1; then
    echo "failed to run git: fatal: not a git repository (or any of the parent directories): .git"
    exit 1
  fi
  if [ -n "${GH_COMMENT_FAILS:-}" ]; then echo "HTTP 502"; exit 1; fi
fi
if [ "$1" = "api" ] && [ "$2" != "-X" ]; then printf '111\\n222\\n'; fi
while [ $# -gt 0 ]; do
  if [ "$1" = "--body-file" ]; then cp "$2" "$GH_LOG.body"; fi
  shift
done
"""


def main():
    action_dir, work, given = os.path.abspath(sys.argv[1]), sys.argv[2], json.loads(sys.argv[3])
    action = yaml.safe_load(read(os.path.join(action_dir, "action.yml")))

    if os.path.exists(work):
        shutil.rmtree(work)
    temp, stubs, workspace = (os.path.join(work, name) for name in ("temp", "bin", "workspace"))
    for directory in (temp, stubs, workspace):
        os.makedirs(directory)
    if given.get("checkout", True):
        subprocess.run(["git", "init", "-q", workspace], check=True)
    write_stub(os.path.join(stubs, "gh"), GH_STUB)
    write_stub(os.path.join(stubs, "sleep"), "exit 0\n")
    gh_log = os.path.join(work, "gh.log")

    inputs = {name: spec.get("default", "") for name, spec in action["inputs"].items()}
    inputs.update(given["inputs"])
    context = {
        "inputs": inputs,
        "github": {**given["github"], "action_path": action_dir, "token": "gh-token"},
        "runner": {"temp": temp},
        "steps": {},
    }

    trace, exit_code = [], 0
    for index, step in enumerate(action["runs"]["steps"]):
        if "if" in step and not evaluate(step["if"], context):
            continue
        record = {"name": step["name"]}
        trace.append(record)
        if "uses" in step:
            record["uses"] = step["uses"]
            record["with"] = {k: expand(v, context) for k, v in step.get("with", {}).items()}
            continue
        script = os.path.join(work, f"step{index}.sh")
        output = os.path.join(work, f"output{index}")
        with open(script, "w", encoding="utf-8") as handle:
            handle.write(expand(step["run"], context))
        open(output, "w", encoding="utf-8").close()
        env = {**os.environ, "GITHUB_OUTPUT": output, "GH_LOG": gh_log, "GH_REPO": "",
               "GH_COMMENT_FAILS": "1" if given.get("comment_fails") else "",
               "GIT_CEILING_DIRECTORIES": os.path.abspath(work),
               "PATH": stubs + os.pathsep + os.environ["PATH"]}
        env.update({k: expand(v, context) for k, v in step.get("env", {}).items()})
        done = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", script],
                              env=env, cwd=workspace, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=300)
        record["exit"] = done.returncode
        record["log"] = done.stdout.decode("utf-8", "replace")
        record["output"] = read(output)
        if "id" in step:
            values = dict(line.split("=", 1) for line in record["output"].splitlines())
            context["steps"][step["id"]] = {"outputs": values}
        if done.returncode:
            exit_code = done.returncode
            break

    print(json.dumps({
        "exit": exit_code,
        "steps": trace,
        "outputs": {k: expand(v["value"], context) for k, v in action["outputs"].items()},
        "gh": read(gh_log) if os.path.exists(gh_log) else "",
        "comment": read(gh_log + ".body") if os.path.exists(gh_log + ".body") else None,
        "files": {name: read(os.path.join(temp, name)) for name in sorted(os.listdir(temp))},
    }))


if __name__ == "__main__":
    main()
