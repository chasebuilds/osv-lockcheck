"""Lockfile parsers.

Each parser returns a list of Package records with ecosystem, name, version,
direct/transitive relation and the shortest dependency path from the project
root. Where a lockfile does not record which packages are direct, the parser
reads the manifest beside it (pyproject.toml, Pipfile, package.json); if that
is missing, packages that nothing else depends on are treated as direct.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections import deque
from pathlib import Path

from . import mini_yaml
from .matching import normalize_name
from .models import Package

ROOT = "(root)"

LOCKFILE_NAMES = {
    "poetry.lock": "poetry",
    "uv.lock": "uv",
    "Pipfile.lock": "pipfile",
    "package-lock.json": "npm",
    "npm-shrinkwrap.json": "npm",
    "pnpm-lock.yaml": "pnpm",
    "yarn.lock": "yarn",
}
SKIP_DIRS = {
    "node_modules",
    ".git",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".tox",
    ".nox",
    "site-packages",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
}


class LockfileError(ValueError):
    pass


def kind_of(path: Path) -> str | None:
    if path.name in LOCKFILE_NAMES:
        return LOCKFILE_NAMES[path.name]
    if re.fullmatch(r"requirements.*\.txt", path.name, re.I):
        return "requirements"
    return None


def find_lockfiles(root: Path) -> list[Path]:
    if root.is_file():
        return [root] if kind_of(root) else []
    found = []
    for p in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts[:-1]):
            continue
        if p.is_file() and kind_of(p):
            found.append(p)
    return found


def parse_file(path: Path, kind: str | None = None) -> list[Package]:
    kind = kind or kind_of(path)
    text = path.read_text(encoding="utf-8-sig")
    fn = {
        "requirements": parse_requirements,
        "poetry": parse_poetry,
        "uv": parse_uv,
        "pipfile": parse_pipfile,
        "npm": parse_package_lock,
        "pnpm": parse_pnpm,
        "yarn": parse_yarn,
    }.get(kind or "")
    if fn is None:
        raise LockfileError(f"unsupported lockfile: {path.name}")
    pkgs = fn(text, path.parent)
    _locate_lines(pkgs, text, kind)
    return pkgs


# ---------------------------------------------------------------- helpers


def _paths_from_graph(graph: dict[str, list[str]], roots: list[str]) -> dict[str, list[str]]:
    """BFS from the roots; returns node -> shortest root-first path of nodes."""
    paths: dict[str, list[str]] = {}
    q: deque[str] = deque()
    for r in roots:
        if r not in paths:
            paths[r] = [r]
            q.append(r)
    while q:
        node = q.popleft()
        for child in graph.get(node, []):
            if child not in paths:
                paths[child] = paths[node] + [child]
                q.append(child)
    return paths


def _orphans(graph: dict[str, list[str]], nodes: list[str]) -> list[str]:
    depended = {c for kids in graph.values() for c in kids}
    return [n for n in nodes if n not in depended]


def _build(
    ecosystem: str,
    nodes: dict[str, tuple[str, str, bool]],
    graph: dict[str, list[str]],
    direct: list[str] | None,
) -> list[Package]:
    """nodes: id -> (name, version, dev). direct: ids of direct deps, or None if unknown."""
    roots = direct if direct is not None else _orphans(graph, list(nodes))
    paths = _paths_from_graph(graph, roots)
    direct_set = set(roots)
    out = []
    for nid, (name, version, dev) in nodes.items():
        path = [nodes[p][0] for p in paths.get(nid, [nid]) if p in nodes]
        if nid in direct_set:
            rel = "direct" if direct is not None else "unknown"
        elif nid in paths:
            rel = "transitive"
        else:
            rel = "unknown"
        out.append(Package(ecosystem, name, version, rel, path or [name], dev=dev))
    return out


_LINE_PATTERNS = {
    "requirements": r"^\s*{n}\s*(\[|=|~|>|<|!|;|@|$)",
    "poetry": r'^name\s*=\s*"{n}"',
    "uv": r'^name\s*=\s*"{n}"',
    "pipfile": r'^\s*"{n}"\s*:',
    "npm": r'"(?:[^"]*/)?node_modules/{n}"\s*:',
    "pnpm": r"^\s*['\"]?/?{n}[@/]",
    "yarn": r'^"?{n}@',
}


def _locate_lines(pkgs: list[Package], text: str, kind: str) -> None:
    lines = text.splitlines()
    for p in pkgs:
        pat = re.compile(_LINE_PATTERNS[kind].format(n=re.escape(p.name)), re.I)
        hits = [i for i, ln in enumerate(lines) if pat.search(ln)]
        best = None
        for span in (1, 3):
            best = next((i for i in hits if p.version and p.version in " ".join(lines[i : i + span])), None)
            if best is not None:
                break
        if best is None and hits:
            best = hits[0]
        p.line = (best or 0) + 1


def _pep508_name(spec: str) -> str | None:
    m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", spec)
    return m.group(1) if m else None


def _load_toml(path: Path) -> dict:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, tomllib.TOMLDecodeError):
        return {}


def _load_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}


# ---------------------------------------------------------- requirements.txt

_REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")


def parse_requirements(text: str, base: Path | None = None) -> list[Package]:
    """Pinned `==`/`===` lines are packages; anything else is flagged unpinned.

    pip-compile `# via` comments, when present, give direct/transitive and paths.
    """
    entries: list[tuple[str, str | None]] = []
    via: dict[str, list[str]] = {}
    current: str | None = None
    in_via = False
    logical = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped.startswith("#"):
            body = stripped.lstrip("#").strip()
            if current and body.startswith("via"):
                rest = body[3:].strip()
                in_via = not rest
                if rest:
                    via.setdefault(current, []).append(rest)
            elif current and in_via and body:
                via.setdefault(current, []).append(body)
            continue
        in_via = False
        code, _, comment = raw.partition(" #")
        if code.rstrip().endswith("\\"):
            logical += code.rstrip()[:-1] + " "
            continue
        line = (logical + code).strip()
        logical = ""
        if not line or line.startswith("-"):
            continue
        if " @ " in line.split(";")[0]:
            name = _pep508_name(line)
            if name:
                entries.append((name, None))
                current = name
            continue
        line = re.sub(r"\s--hash[= ]\S+", "", line).split(";", 1)[0].strip()
        m = _REQ.match(line)
        if not m:
            continue
        name, spec = m.group(1), m.group(3).strip()
        pin = re.fullmatch(r"===?\s*([^\s,*]+)", spec)
        entries.append((name, pin.group(1) if pin else None))
        current = name
        comment = comment.strip()
        if comment.startswith("via "):
            via.setdefault(name, []).extend(c.strip() for c in comment[4:].split(","))

    eco = "PyPI"
    norm = {normalize_name(eco, n): n for n, _ in entries}
    if not via:
        return [Package(eco, n, v, "direct", [n]) for n, v in entries]
    graph: dict[str, list[str]] = {}
    roots = []
    for n, _ in entries:
        key = normalize_name(eco, n)
        parents = via.get(n, [])
        if not parents or any(p.startswith("-r") or p.startswith("-c") or "(" in p for p in parents):
            roots.append(key)
        for p in parents:
            pk = normalize_name(eco, _pep508_name(p) or p)
            if pk in norm:
                graph.setdefault(pk, []).append(key)
    nodes = {normalize_name(eco, n): (n, v, False) for n, v in entries}
    pkgs = _build(eco, nodes, graph, roots)
    return pkgs


# ---------------------------------------------------------------- poetry.lock


def _pyproject_direct(base: Path | None) -> list[str] | None:
    if base is None or not (base / "pyproject.toml").is_file():
        return None
    data = _load_toml(base / "pyproject.toml")
    names: list[str] = []
    poetry = data.get("tool", {}).get("poetry", {})
    names += list(poetry.get("dependencies", {}))
    names += list(poetry.get("dev-dependencies", {}))
    for group in poetry.get("group", {}).values():
        names += list(group.get("dependencies", {}))
    project = data.get("project", {})
    specs = list(project.get("dependencies", []))
    for extra in project.get("optional-dependencies", {}).values():
        specs += extra
    for group in data.get("dependency-groups", {}).values():
        specs += [s for s in group if isinstance(s, str)]
    names += [n for n in (_pep508_name(s) for s in specs) if n]
    return [normalize_name("PyPI", n) for n in names if n.lower() != "python"]


def parse_poetry(text: str, base: Path | None = None) -> list[Package]:
    data = tomllib.loads(text)
    nodes, graph = {}, {}
    for pkg in data.get("package", []):
        key = normalize_name("PyPI", pkg["name"])
        dev = pkg.get("category") == "dev"
        nodes[key] = (pkg["name"], str(pkg["version"]), dev)
        graph[key] = [normalize_name("PyPI", d) for d in pkg.get("dependencies", {})]
    direct = _pyproject_direct(base)
    if direct is not None:
        direct = [d for d in direct if d in nodes]
    return _build("PyPI", nodes, graph, direct)


# ------------------------------------------------------------------- uv.lock


def parse_uv(text: str, base: Path | None = None) -> list[Package]:
    data = tomllib.loads(text)
    nodes, graph, roots = {}, {}, []

    def dep_keys(pkg: dict) -> list[str]:
        deps = list(pkg.get("dependencies", []))
        for table in ("optional-dependencies", "dev-dependencies"):
            for group in pkg.get(table, {}).values():
                deps += group
        return [normalize_name("PyPI", d["name"]) for d in deps if "name" in d]

    for pkg in data.get("package", []):
        key = normalize_name("PyPI", pkg["name"])
        source = pkg.get("source", {})
        if any(k in source for k in ("editable", "virtual")) or "version" not in pkg:
            roots += dep_keys(pkg)
            continue
        nodes[key] = (pkg["name"], str(pkg["version"]), False)
        graph[key] = dep_keys(pkg)
    return _build("PyPI", nodes, graph, [r for r in roots if r in nodes] if roots else None)


# -------------------------------------------------------------- Pipfile.lock


def parse_pipfile(text: str, base: Path | None = None) -> list[Package]:
    data = json.loads(text)
    direct: set[str] | None = None
    if base is not None and (base / "Pipfile").is_file():
        pf = _load_toml(base / "Pipfile")
        direct = {normalize_name("PyPI", n) for section in ("packages", "dev-packages") for n in pf.get(section, {})}
    out = []
    for section, dev in (("default", False), ("develop", True)):
        for name, info in data.get(section, {}).items():
            spec = str(info.get("version", "")) if isinstance(info, dict) else ""
            pin = re.fullmatch(r"===?\s*(\S+)", spec)
            if direct is None:
                rel = "unknown"
            else:
                rel = "direct" if normalize_name("PyPI", name) in direct else "transitive"
            out.append(Package("PyPI", name, pin.group(1) if pin else None, rel, [name], dev=dev))
    return out


# ------------------------------------------------------ package-lock.json v2/3


def _pl_name(location: str) -> str:
    idx = location.rfind("node_modules/")
    return location[idx + len("node_modules/") :] if idx != -1 else location


def _pl_parent(location: str) -> str | None:
    if not location:
        return None
    idx = location.rfind("/node_modules/")
    if idx != -1:
        return location[:idx]
    return ""


def parse_package_lock(text: str, base: Path | None = None) -> list[Package]:
    data = json.loads(text)
    packages = data.get("packages")
    if not isinstance(packages, dict):
        raise LockfileError("package-lock.json v1 is not supported (needs lockfileVersion 2 or 3)")

    def resolve(frm: str, dep: str) -> str | None:
        loc: str | None = frm
        while loc is not None:
            cand = f"{loc}/node_modules/{dep}" if loc else f"node_modules/{dep}"
            if cand in packages:
                target = packages[cand]
                return target.get("resolved") if target.get("link") else cand
            loc = _pl_parent(loc)
        return None

    def deps_of(info: dict) -> list[str]:
        names: list[str] = []
        for table in ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies"):
            names += list(info.get(table, {}))
        return names

    nodes = {}
    for loc, info in packages.items():
        if "node_modules/" in loc and not info.get("link") and "version" in info:
            nodes[loc] = (info.get("name") or _pl_name(loc), str(info["version"]), bool(info.get("dev")))
    graph = {
        loc: [k for k in (resolve(loc, d) for d in deps_of(info)) if k in nodes]
        for loc, info in packages.items()
        if not info.get("link")
    }
    # The root and any workspace members (non node_modules locations) are the project.
    direct = [k for loc, kids in graph.items() if "node_modules/" not in loc for k in kids]
    pkgs = _build("npm", nodes, graph, direct)
    return pkgs


# ------------------------------------------------------------- pnpm-lock.yaml


def _pnpm_strip_peer(s: str) -> str:
    return re.split(r"[(_]", s, maxsplit=1)[0]


def _pnpm_key(key: str, major: int) -> tuple[str, str] | None:
    k = _pnpm_strip_peer(key.lstrip("/"))
    if major < 6:
        if "/" not in k:
            return None
        name, ver = k.rsplit("/", 1)
    else:
        at = k.rfind("@")
        if at <= 0:
            return None
        name, ver = k[:at], k[at + 1 :]
    return name, ver


def parse_pnpm(text: str, base: Path | None = None) -> list[Package]:
    data = mini_yaml.load(text) or {}
    try:
        major = int(float(str(data.get("lockfileVersion", "6")).strip("'\"")))
    except ValueError:
        major = 6

    def ref_to_id(name: str, ref) -> str | None:
        if isinstance(ref, dict):
            ref = ref.get("version")
        if not ref:
            return None
        ref = str(ref)
        if ref.startswith(("link:", "file:", "workspace:")):
            return None
        if ref.startswith("/") or (ref.find("@") > 0 and not ref[0].isdigit()):
            parsed = _pnpm_key(ref, major)
            return f"{parsed[0]}@{parsed[1]}" if parsed else None
        return f"{name}@{_pnpm_strip_peer(ref)}"

    nodes: dict[str, tuple[str, str, bool]] = {}
    graph: dict[str, list[str]] = {}
    sections = [data.get("packages") or {}, data.get("snapshots") or {}]
    for section in sections:
        for key, info in section.items():
            parsed = _pnpm_key(key, major)
            if not parsed:
                continue
            nid = f"{parsed[0]}@{parsed[1]}"
            info = info if isinstance(info, dict) else {}
            if nid not in nodes:
                nodes[nid] = (parsed[0], parsed[1], str(info.get("dev")).lower() == "true")
            kids = graph.setdefault(nid, [])
            for table in ("dependencies", "optionalDependencies"):
                for dname, ref in (info.get(table) or {}).items():
                    cid = ref_to_id(dname, ref)
                    if cid and cid not in kids:
                        kids.append(cid)

    importers = data.get("importers") or {".": data}
    direct = []
    for imp in importers.values():
        if not isinstance(imp, dict):
            continue
        for table in ("dependencies", "devDependencies", "optionalDependencies"):
            for dname, ref in (imp.get(table) or {}).items():
                cid = ref_to_id(dname, ref)
                if cid in nodes:
                    direct.append(cid)
    for nid in graph:
        graph[nid] = [k for k in graph[nid] if k in nodes]
    return _build("npm", nodes, graph, direct)


# ------------------------------------------------------------- yarn.lock v1


def _yarn_spec_name(spec: str) -> str:
    at = spec.rfind("@")
    return spec[:at] if at > 0 else spec


def parse_yarn(text: str, base: Path | None = None) -> list[Package]:
    if "__metadata:" in text:
        raise LockfileError("yarn berry (v2+) lockfiles are not supported; only yarn.lock v1")
    entries: list[dict] = []
    by_spec: dict[str, int] = {}
    cur: dict | None = None
    sub: str | None = None
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        if indent == 0 and line.endswith(":"):
            specs = [s.strip().strip('"') for s in line[:-1].split(",")]
            cur = {"specs": specs, "version": None, "deps": []}
            for s in specs:
                by_spec[s] = len(entries)
            entries.append(cur)
            sub = None
        elif cur is None:
            continue
        elif indent == 2:
            if line.endswith(":"):
                sub = line[:-1]
                continue
            sub = None
            m = re.match(r'"?version"?\s+"?([^"\s]+)"?', line)
            if m:
                cur["version"] = m.group(1)
        elif indent >= 4 and sub in ("dependencies", "optionalDependencies"):
            m = re.match(r'"?((?:@[^/\s"]+/)?[^\s"]+)"?\s+"?([^"]*)"?', line)
            if m:
                cur["deps"].append(f"{m.group(1)}@{m.group(2)}")

    nodes, graph = {}, {}
    for i, e in enumerate(entries):
        if e["version"] is None:
            continue
        nid = str(i)
        nodes[nid] = (_yarn_spec_name(e["specs"][0]), e["version"], False)
        graph[nid] = [str(by_spec[d]) for d in e["deps"] if d in by_spec]
    direct = None
    if base is not None and (base / "package.json").is_file():
        manifest = _load_json(base / "package.json")
        direct = []
        for table in ("dependencies", "devDependencies", "optionalDependencies"):
            for name, rng in (manifest.get(table) or {}).items():
                idx = by_spec.get(f"{name}@{rng}")
                if idx is not None and str(idx) in nodes:
                    direct.append(str(idx))
    # Merge identical name@version entries that yarn keeps under different ranges.
    return _dedupe_packages(_build("npm", nodes, graph, direct))


def _dedupe_packages(pkgs: list[Package]) -> list[Package]:
    rank = {"direct": 0, "transitive": 1, "unknown": 2}
    best: dict[tuple[str, str | None], Package] = {}
    for p in pkgs:
        k = (p.name, p.version)
        if k not in best or (rank[p.relation], len(p.path)) < (rank[best[k].relation], len(best[k].path)):
            best[k] = p
    return list(best.values())
