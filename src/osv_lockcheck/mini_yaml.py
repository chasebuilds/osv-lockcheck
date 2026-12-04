"""A tiny block-YAML reader, just enough for pnpm-lock.yaml.

Supports block mappings, block sequences of scalars, quoted keys and
scalars. Flow collections (`{...}`, `[...]`) come back as raw strings and
block scalars (`|`, `>`) are skipped: pnpm only uses them for data this
tool does not read.
"""

from __future__ import annotations


def _unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        inner = s[1:-1]
        return inner.replace("''", "'") if s[0] == "'" else inner.replace('\\"', '"')
    return s


def _strip_comment(s: str) -> str:
    quote = None
    for i, ch in enumerate(s):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
    return s.rstrip()


def _split_key(content: str) -> tuple[str, str] | None:
    if content[0] in "'\"":
        q = content[0]
        i = 1
        while i < len(content):
            if content[i] == q:
                if q == "'" and content[i + 1 : i + 2] == "'":
                    i += 2
                    continue
                break
            i += 1
        rest = content[i + 1 :]
        if rest.startswith(":"):
            return _unquote(content[: i + 1]), rest[1:].strip()
        return None
    idx = content.find(": ")
    if idx == -1:
        if content.endswith(":"):
            return content[:-1].strip(), ""
        return None
    return content[:idx].strip(), content[idx + 2 :].strip()


def load(text: str):
    lines = []
    for raw in text.splitlines():
        if raw.strip() in ("---", "...") or not raw.strip() or raw.lstrip().startswith("#"):
            continue
        content = _strip_comment(raw)
        if content.strip():
            lines.append((len(content) - len(content.lstrip(" ")), content.strip()))
    if not lines:
        return {}
    obj, _ = _block(lines, 0, lines[0][0])
    return obj


def _scalar(v: str):
    return _unquote(v) if v not in ("~", "null") else None


def _block(lines, i, indent):
    if lines[i][1].startswith("- ") or lines[i][1] == "-":
        out = []
        while i < len(lines) and lines[i][0] == indent and lines[i][1].startswith("-"):
            out.append(_scalar(lines[i][1][1:].strip()))
            i += 1
            while i < len(lines) and lines[i][0] > indent:
                i += 1
        return out, i
    out: dict = {}
    while i < len(lines) and lines[i][0] == indent:
        kv = _split_key(lines[i][1])
        i += 1
        if kv is None:
            continue
        key, val = kv
        if val in ("|", ">", "|-", ">-", "|+", ">+"):
            while i < len(lines) and lines[i][0] > indent:
                i += 1
            out[key] = ""
        elif val == "":
            if i < len(lines) and lines[i][0] > indent:
                out[key], i = _block(lines, i, lines[i][0])
            elif i < len(lines) and lines[i][0] == indent and lines[i][1].startswith("- "):
                out[key], i = _block(lines, i, indent)
            else:
                out[key] = None
        else:
            out[key] = _scalar(val)
    return out, i
