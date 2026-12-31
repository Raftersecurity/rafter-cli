"""Change a YAML file by its lines, so comments and order stay. Twin of node/src/utils/yaml-edit.ts.

Each edit is checked by parsing it: the answer must be the data the caller
wants. A file no edit passes for is not rewritten by dumping it.
"""
from __future__ import annotations

import re
from typing import Any

import yaml

#: What dumping a file would lose: a comment or an anchor.
_LOST_BY_DUMPING = re.compile(r"(^|\s)(#|&[^\s])", re.MULTILINE)
_TAB_INDENT = re.compile(r"^ *\t", re.MULTILINE)


class _UniqueKeys(yaml.SafeLoader):
    """PyYAML keeps the last of two equal keys; js-yaml refuses them, and so here."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key, _ in node.value:
            if isinstance(key, yaml.ScalarNode) and key.tag != "tag:yaml.org,2002:merge":
                if (key.tag, key.value) in seen:
                    raise yaml.constructor.ConstructorError(None, None, f"duplicated key {key.value!r}", key.start_mark)
                seen.add((key.tag, key.value))
        return super().construct_mapping(node, deep)


def load_yaml(text: str) -> Any:
    return yaml.load(text, Loader=_UniqueKeys)  # a SafeLoader


def dump(value: Any) -> str:
    return yaml.safe_dump(value, sort_keys=False, default_flow_style=False, allow_unicode=True)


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
            if text.startswith("#"):
                out.append(line)
            continue
        skipping = depth == len(indent) and re.match(
            rf"(-\s+)?['\"]?{re.escape(child)}['\"]?(:|\s*(#.*)?$)", text
        ) is not None
        if not skipping:
            out.append(line)
    if len(out) == span[0] + 1 and "#" not in out[-1]:
        out.pop()  # the block is empty, so its key goes too, unless it says something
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

    if isinstance(new, list) and (old is None or (isinstance(old, list) and new[: len(old)] == old)):
        added: Any = new[len(old or []) :]
    elif isinstance(new, dict) and (old is None or isinstance(old, dict)):
        added = {k: v for k, v in new.items() if (old or {}).get(k) != v}
    else:
        added = None

    if added:
        if key not in before:
            yield "".join(lines) + newline.join(dump({key: added}).splitlines()) + newline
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
                    yield "".join(base) + newline.join(dump({key: new}).splitlines()) + newline
                    return
                span = span2
            block = [f"{indent}{l}{newline}" for l in dump(added).splitlines()]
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


def edit_yaml(text: str, after: dict, *, may_dump: bool = False) -> str | None:
    """``text`` changed to hold ``after``; None when its lines cannot be edited to.

    ``may_dump`` is for a file rafter also creates: it may be written anew when
    there is no comment or anchor in it.
    """
    bom = "\ufeff" if text.startswith("\ufeff") else ""
    body = text[len(bom) :]
    try:
        before = load_yaml(body) or {}
    except yaml.YAMLError:
        return None
    if before == after:
        return text
    if not body.strip():
        return bom + dump(after)
    if not _TAB_INDENT.search(body):
        for candidate in _candidates(body, before, after):
            try:
                got = load_yaml(candidate) or {}
                # A key kept for its comment stays, with nothing under it.
                if {k: v for k, v in got.items() if not (v is None and k in before and k not in after)} == after:
                    return bom + candidate
            except yaml.YAMLError:
                continue
    if may_dump and not _LOST_BY_DUMPING.search(body):
        return bom + dump(after)
    return None


def by_hand(before: dict, after: dict) -> str:
    """What to change by hand to get from ``before`` to ``after``."""
    add, remove = {}, []
    for key in {*before, *after}:
        old, new = before.get(key), after.get(key)
        if old == new and (key in before) == (key in after):
            continue
        if isinstance(new, dict):
            old = old if isinstance(old, dict) else {}
            changed = {k: v for k, v in new.items() if old.get(k) != v}
            remove += [f"{key}: {k}" for k in old if k not in new]
        elif isinstance(new, list):
            old = old if isinstance(old, list) else [old] if old else []
            changed = [v for v in new if v not in old]
            remove += [f"{key}: {v}" for v in old if v not in new]
        elif new is None:
            changed = None
            remove.append(str(key))
        else:
            changed = new
        if changed:
            add[key] = changed
    parts = []
    if add:
        parts.append("Add these lines by hand:\n" + dump(add).rstrip("\n"))
    if remove:
        parts.append("Remove these by hand: " + ", ".join(remove))
    return "\n".join(parts)
