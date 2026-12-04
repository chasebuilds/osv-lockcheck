"""Match a package version against OSV records.

Implements the OSV range evaluation for ECOSYSTEM and SEMVER ranges
(introduced, fixed, last_affected, limit) plus exact `versions[]` lists.
GIT ranges are ignored: lockfiles pin registry versions, not commits.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

from .versions import try_parse

_MIN = object()  # introduced "0": below every version


def normalize_name(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name


@dataclass
class RangeResult:
    affected: bool
    fixed: list[str] = field(default_factory=list)
    last_affected: list[str] = field(default_factory=list)


def _cmp_key(v):
    return (0,) if v is _MIN else (1, v)


def _lt(a, b) -> bool:
    if a is _MIN:
        return b is not _MIN
    if b is _MIN:
        return False
    return a < b


def evaluate_range(rng: dict, ecosystem: str, version: str) -> RangeResult:
    rtype = rng.get("type", "ECOSYSTEM")
    if rtype not in ("ECOSYSTEM", "SEMVER"):
        return RangeResult(False)
    v = try_parse(ecosystem, version, rtype)
    if v is None:
        return RangeResult(False)

    parsed: list[tuple[str, object, str]] = []
    limits = []
    fixed_all, last_all = [], []
    for ev in rng.get("events", []):
        for kind in ("introduced", "fixed", "last_affected", "limit"):
            if kind not in ev:
                continue
            raw = str(ev[kind])
            pv = _MIN if kind == "introduced" and raw == "0" else try_parse(ecosystem, raw, rtype)
            if pv is None:
                continue
            if kind == "limit":
                limits.append(pv)
                continue
            parsed.append((kind, pv, raw))
            if kind == "fixed":
                fixed_all.append((pv, raw))
            elif kind == "last_affected":
                last_all.append((pv, raw))

    # Events at the same version: introduced first, then the closing events.
    order = {"introduced": 0, "fixed": 1, "last_affected": 2}
    parsed.sort(key=lambda e: (_cmp_key(e[1]), order[e[0]]))

    affected = False
    for kind, pv, _ in parsed:
        if kind == "introduced":
            if not _lt(v, pv):
                affected = True
        elif kind == "fixed":
            if not _lt(v, pv):
                affected = False
        elif kind == "last_affected":
            if _lt(pv, v):
                affected = False
    if affected and limits and not any(_lt(v, lim) for lim in limits):
        affected = False

    if not affected:
        return RangeResult(False)
    return RangeResult(
        True,
        fixed=[raw for pv, raw in sorted(fixed_all, key=lambda x: x[0]) if _lt(v, pv)],
        last_affected=[raw for pv, raw in sorted(last_all, key=lambda x: x[0]) if not _lt(pv, v)],
    )


@dataclass
class MatchResult:
    vuln_id: str
    fixed: list[str]
    last_affected: list[str]


def match_record(record: dict, ecosystem: str, name: str, version: str) -> MatchResult | None:
    """Return a MatchResult if `record` affects ecosystem/name@version."""
    if record.get("withdrawn"):
        return None
    want = normalize_name(ecosystem, name)
    pv = try_parse(ecosystem, version)
    hit = False
    fixed: list[str] = []
    last: list[str] = []
    for aff in record.get("affected", []):
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem", "").split(":")[0] != ecosystem:
            continue
        if normalize_name(ecosystem, pkg.get("name", "")) != want:
            continue
        for listed in aff.get("versions") or []:
            lv = try_parse(ecosystem, listed)
            if (lv is not None and pv is not None and lv == pv) or listed == version:
                hit = True
                break
        for rng in aff.get("ranges") or []:
            res = evaluate_range(rng, ecosystem, version)
            if res.affected:
                hit = True
                fixed.extend(res.fixed)
                last.extend(res.last_affected)
    if not hit:
        return None
    return MatchResult(record.get("id", "?"), _dedupe(fixed), _dedupe(last))


def _dedupe(items: list[str]) -> list[str]:
    seen: dict[str, None] = {}
    for i in items:
        seen.setdefault(i, None)
    return list(seen)


def is_affected(records: list[dict], ecosystem: str, name: str, version: str) -> bool:
    return any(match_record(r, ecosystem, name, version) for r in records)


def minimal_upgrade(records: list[dict], ecosystem: str, name: str, version: str) -> str | None:
    """Smallest fixed version above `version` that clears every record given.

    Candidates are the `fixed` events of the records; each is re-checked
    against all records, so a fix for one advisory that is still inside
    another advisory's range is skipped.
    """
    current = try_parse(ecosystem, version)
    candidates = []
    for r in records:
        for aff in r.get("affected", []):
            for rng in aff.get("ranges") or []:
                for ev in rng.get("events", []):
                    if "fixed" in ev:
                        pv = try_parse(ecosystem, str(ev["fixed"]))
                        if pv is not None and (current is None or current < pv):
                            candidates.append((pv, str(ev["fixed"])))
    for _, raw in sorted(set(candidates), key=lambda x: x[0]):
        if not is_affected(records, ecosystem, name, raw):
            return raw
    return None


# ---- CVSS v3.x base score (enough to rank by severity) ----

_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    try:
        parts = dict(p.split(":", 1) for p in vector.split("/")[1:])
        changed = parts["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[parts["PR"]]
        c, i, a = (_W["CIA"][parts[k]] for k in ("C", "I", "A"))
        iss = 1 - (1 - c) * (1 - i) * (1 - a)
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        exploit = 8.22 * _W["AV"][parts["AV"]] * _W["AC"][parts["AC"]] * pr * _W["UI"][parts["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    total = 1.08 * (impact + exploit) if changed else impact + exploit
    return _roundup(min(total, 10.0))


def severity_label(score: float | None) -> str:
    if score is None:
        return "UNRATED"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


_LABELS = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "LOW": "LOW"}


def record_severity(record: dict) -> tuple[str, float | None]:
    """(label, cvss score) from CVSS v3 vectors, else the database label."""
    score = None
    for sev in record.get("severity") or []:
        if str(sev.get("type", "")).startswith("CVSS_V3"):
            s = cvss3_score(sev.get("score", ""))
            if s is not None:
                score = max(score or 0.0, s)
    if score is not None:
        return severity_label(score), score
    label = str((record.get("database_specific") or {}).get("severity", "")).upper()
    for aff in record.get("affected", []):
        label = label or str((aff.get("database_specific") or {}).get("severity", "")).upper()
    return _LABELS.get(label, "UNRATED"), None
