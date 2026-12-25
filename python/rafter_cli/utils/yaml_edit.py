"""Change a YAML file by its lines, so comments and order stay. Twin of node/src/utils/yaml-edit.ts.

Each edit is checked by parsing it: the answer must be the data the caller
wants. When no edit passes, the file is dumped anew only if it has no comment
to lose.
"""
from __future__ import annotations

import re
from typing import Any

import yaml

_COMMENT = re.compile(r"(^|\s)#", re.MULTILINE)


def _block(lines: list[str], key: str) -> tuple[int, int] | None:
    """(line of ``key:``, line after its last content) for a top-level block."""
    head = re.compile(rf"^{re.escape(key)}:\s*(#.*)?$")
    start = next((i for i, l in enumerate(lines) if head.match(l.rstrip("\r\n"))), None)
    if start is None:
        return None
    end = start + 1
    for i in range(start + 1, len(lines)):
        text = lines[i].strip()
        if not text or text.startswith("#"):
            continue
        if not (lines[i][0] in " \t" or text.startswith("- ") or text == "-"):
            break
        end = i + 1
    return start, end


def _indent(lines: list[str], span: tuple[int, int]) -> str | None:
    for line in lines[span[0] + 1 : span[1]]:
        if line.strip() and not line.strip().startswith("#"):
            return line[: len(line) - len(line.lstrip())]
    return None


def _without_child(lines: list[str], span: tuple[int, int], child: str) -> list[str]:
    """``lines`` less one entry of the block: ``child:`` and what is under it,
    or the list item ``child``."""
    indent = _indent(lines, span)
    if indent is None:
        return lines
    out, skipping = list(lines[: span[0] + 1]), False
    for line in lines[span[0] + 1 : span[1]]:
        depth, text = len(line) - len(line.lstrip()), line.strip()
        if skipping and (not text or depth > len(indent)):
            continue
        skipping = depth == len(indent) and re.match(
            rf"(-\s+)?['\"]?{re.escape(child)}['\"]?(:|\s*(#.*)?$)", text
        ) is not None
        if not skipping:
            out.append(line)
    if len(out) == span[0] + 1:
        out.pop()  # the block is empty, so its key goes too
    return out + lines[span[1] :]


def _candidates(text: str, before: dict, after: dict):
    """Texts that might hold ``after``, one changed top-level key at a time."""
    newline = "\r\n" if "\r\n" in text else "\n"
    changed = [k for k in {*before, *after} if before.get(k) != after.get(k) or (k in before) != (k in after)]
    if len(changed) != 1:
        return
    key = changed[0]
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith(("\n", "\r")):
        lines[-1] += newline
    span = _block(lines, key)
    old, new = before.get(key), after.get(key)

    def dump(value: Any) -> list[str]:
        return yaml.safe_dump(value, sort_keys=False, default_flow_style=False).splitlines()

    if isinstance(new, list) and (old is None or (isinstance(old, list) and new[: len(old)] == old)):
        added: Any = new[len(old or []) :]
    elif isinstance(new, dict) and (old is None or isinstance(old, dict)):
        added = {k: v for k, v in new.items() if (old or {}).get(k) != v}
    else:
        added = None

    if added:
        if key not in before:
            yield "".join(lines) + newline.join(dump({key: added})) + newline
        elif span:
            indent = _indent(lines, span)
            if indent is None:
                indent = "" if isinstance(added, list) else "  "
            base = lines
            if isinstance(added, dict):
                for child in added:
                    base = _without_child(base, _block(base, key) or span, child)
                span2 = _block(base, key)
                if span2 is None:
                    yield "".join(base) + newline.join(dump({key: new})) + newline
                    return
                span = span2
            block = [f"{indent}{l}{newline}" for l in dump(added)]
            yield "".join(base[: span[1]] + block + base[span[1] :])
    if span:
        if isinstance(old, list) and isinstance(new or [], list):
            gone = [x for x in old if x not in (new or [])]
        elif isinstance(old, dict) and isinstance(new or {}, dict):
            gone = [k for k in old if k not in (new or {})]
        else:
            gone = []
        base = lines
        for child in gone:
            found = _block(base, key)
            if found:
                base = _without_child(base, found, str(child))
        if gone:
            yield "".join(base)


def edit_yaml(text: str, after: dict) -> str | None:
    """``text`` changed to hold ``after``; None when that would lose a comment."""
    bom = "\ufeff" if text.startswith("\ufeff") else ""
    body = text[len(bom) :]
    try:
        before = yaml.safe_load(body) or {}
    except yaml.YAMLError:
        return None
    if before == after:
        return text
    if not body.strip():
        return bom + yaml.safe_dump(after, sort_keys=False, default_flow_style=False)
    for candidate in _candidates(body, before, after):
        try:
            if (yaml.safe_load(candidate) or {}) == after:
                return bom + candidate
        except yaml.YAMLError:
            continue
    if _COMMENT.search(body):
        return None
    return bom + yaml.safe_dump(after, sort_keys=False, default_flow_style=False)
