"""Scan pipeline: lockfiles -> packages -> matches -> signals -> ranked findings."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

from . import reach as reach_mod
from . import signals as sig
from .matching import match_record, minimal_upgrade, record_severity
from .models import Finding, Package
from .parsers import LockfileError, find_lockfiles, parse_file
from .versions import try_parse

TIERS = ["KEV", "EPSS", "CRITICAL", "HIGH", "MEDIUM", "LOW", "REST"]
EPSS_THRESHOLD = 0.1
SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
ID_PREFERENCE = ("GHSA-", "PYSEC-", "CVE-", "MAL-")


@dataclass
class ScanResult:
    root: str
    mode: str
    lockfiles: list[dict] = field(default_factory=list)
    packages: list[Package] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    signals_source: str = "none"

    @property
    def unpinned(self) -> list[Package]:
        return [p for p in self.packages if not p.pinned]

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "mode": self.mode,
            "signals_source": self.signals_source,
            "reachability_note": reach_mod.NOTE,
            "lockfiles": self.lockfiles,
            "summary": summarize(self),
            "findings": [f.to_dict() for f in self.findings],
            "unpinned": [p.to_dict() for p in self.unpinned],
        }


def tier_of(f: Finding) -> str:
    if f.kev:
        return "KEV"
    if f.epss is not None and f.epss >= EPSS_THRESHOLD:
        return "EPSS"
    return f.severity if f.severity in TIERS else "REST"


def sort_key(f: Finding):
    return (TIERS.index(f.tier), -(f.epss or 0.0), -(f.cvss or 0.0), f.package.name, f.id)


def preferred_id(ids: list[str]) -> str:
    for prefix in ID_PREFERENCE:
        hits = sorted(i for i in ids if i.startswith(prefix))
        if hits:
            return hits[0]
    return sorted(ids)[0]


def group_by_alias(records: list[dict]) -> list[list[dict]]:
    """Merge records that share an id or alias (e.g. PYSEC + GHSA for one CVE)."""
    groups: list[tuple[set[str], list[dict]]] = []
    for rec in records:
        keys = {rec["id"], *rec.get("aliases", [])}
        merged = [g for g in groups if g[0] & keys]
        new_keys, new_recs = set(keys), [rec]
        for g in merged:
            new_keys |= g[0]
            new_recs = g[1] + new_recs
            groups.remove(g)
        groups.append((new_keys, new_recs))
    return [g[1] for g in groups]


def fail_hit(findings: list[Finding], level: str) -> bool:
    if level == "none":
        return False
    if level == "any":
        return bool(findings)
    allowed = {"kev": {"KEV"}, "high": {"KEV", "EPSS", "CRITICAL", "HIGH"}}[level]
    return any(f.tier in allowed for f in findings)


def summarize(res: ScanResult) -> dict:
    counts = {t: 0 for t in TIERS}
    for f in res.findings:
        counts[f.tier] += 1
    return {
        "lockfiles": len(res.lockfiles),
        "packages": len(res.packages),
        "unpinned": len(res.unpinned),
        "vulnerable_packages": len({(f.package.ecosystem, f.package.name, f.package.version) for f in res.findings}),
        "findings": len(res.findings),
        "by_tier": counts,
    }


class OfflineSource:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self._meta: dict[str, dict] = {}

    def records(self, pkgs: list[Package]) -> list[list[dict]]:
        from .store import records_for

        cache: dict[tuple[str, str], list[dict]] = {}
        out = []
        for p in pkgs:
            key = (p.ecosystem, p.name)
            if key not in cache:
                cache[key] = records_for(self.conn, p.ecosystem, p.name)
            out.append(cache[key])
        return out

    def meta(self, vid: str, rec: dict) -> dict:
        if vid not in self._meta:
            row = self.conn.execute("SELECT summary, severity, cvss FROM vulns WHERE id = ?", (vid,)).fetchone()
            self._meta[vid] = {"summary": row[0], "severity": row[1], "cvss": row[2]} if row else {}
        return self._meta[vid]


class OnlineSource:
    def __init__(self):
        from .online import VulnCache

        self.cache = VulnCache()

    def records(self, pkgs: list[Package]) -> list[list[dict]]:
        from .online import query_ids

        return [[self.cache.get(v) for v in ids] for ids in query_ids(pkgs)]

    def meta(self, vid: str, rec: dict) -> dict:
        label, score = record_severity(rec)
        return {"summary": (rec.get("summary") or rec.get("details") or "")[:300], "severity": label, "cvss": score}


def _vkey(ecosystem: str, v: str):
    pv = try_parse(ecosystem, v)
    return (0, pv, "") if pv is not None else (1, None, v)


def findings_for(pkg: Package, records: list[dict], source, trust_source: bool = False) -> list[Finding]:
    matched = []
    for rec in records:
        m = match_record(rec, pkg.ecosystem, pkg.name, pkg.version or "")
        if m is None and trust_source and not rec.get("withdrawn"):
            matched.append((rec, [], []))  # the API said it matches; keep it
        elif m is not None:
            matched.append((rec, m.fixed, m.last_affected))
    if not matched:
        return []
    # Check candidates against every advisory for the package, so the upgrade
    # does not walk into a range that skips the current version.
    upgrade = minimal_upgrade(records, pkg.ecosystem, pkg.name, pkg.version or "")
    by_id = {r["id"]: (r, fx, la) for r, fx, la in matched}
    out = []
    for group in group_by_alias([r for r, _, _ in matched]):
        ids = sorted(r["id"] for r in group)
        aliases = sorted({a for r in group for a in [r["id"], *r.get("aliases", [])]})
        pid = preferred_id(ids)
        metas = [source.meta(r["id"], r) for r in group]
        best = max(metas, key=lambda m: (SEV_RANK.get(m.get("severity"), 0), m.get("cvss") or 0))
        fixed = sorted({x for r in group for x in by_id[r["id"]][1]}, key=lambda v: _vkey(pkg.ecosystem, v))
        last = sorted({x for r in group for x in by_id[r["id"]][2]})
        out.append(
            Finding(
                package=pkg,
                id=pid,
                ids=ids,
                aliases=[a for a in aliases if a != pid],
                summary=next((m["summary"] for m in metas if m.get("summary")), ""),
                severity=best.get("severity") or "UNRATED",
                cvss=best.get("cvss"),
                fixed=fixed,
                last_affected=last,
                upgrade=upgrade,
            )
        )
    return out


def scan(
    root: Path,
    conn: sqlite3.Connection | None = None,
    online: bool = False,
    reach: bool = True,
) -> ScanResult:
    root = root.resolve()
    res = ScanResult(root=root.name, mode="online" if online else "offline")
    base = root if root.is_dir() else root.parent
    for lf in find_lockfiles(root):
        rel = lf.relative_to(base).as_posix()
        try:
            pkgs = parse_file(lf)
        except (LockfileError, ValueError) as exc:
            res.lockfiles.append({"path": rel, "error": str(exc)})
            continue
        for p in pkgs:
            p.source = rel
        res.lockfiles.append({"path": rel, "ecosystem": pkgs[0].ecosystem if pkgs else "", "packages": len(pkgs)})
        res.packages.extend(pkgs)

    pinned = [p for p in res.packages if p.pinned]
    if online:
        source = OnlineSource()
    elif conn is not None:
        source = OfflineSource(conn)
    else:
        raise RuntimeError("no local database; run `osv-lockcheck sync` or pass --online")

    # Query each distinct (ecosystem, name, version) once.
    uniq: dict[tuple[str, str, str], Package] = {}
    for p in pinned:
        uniq.setdefault((p.ecosystem, p.name.lower(), p.version or ""), p)
    recs_by_key = dict(zip(uniq, source.records(list(uniq.values()))))

    imports_cache: dict[Path, set[str]] = {}
    for p in pinned:
        records = recs_by_key[(p.ecosystem, p.name.lower(), p.version or "")]
        found = findings_for(p, records, source, trust_source=online)
        if found and reach and p.ecosystem == "PyPI":
            proj = (base / p.source).parent
            if proj not in imports_cache:
                imports_cache[proj] = reach_mod.collect_imports(proj)
            for f in found:
                f.reach = reach_mod.label(p, imports_cache[proj])
        res.findings.extend(found)

    cves = [c for f in res.findings for c in f.cves]
    lookup: dict[str, sig.Signal] = {}
    if conn is not None and sig.has_signals(conn):
        lookup = sig.lookup(conn, cves)
        row = conn.execute("SELECT value FROM meta WHERE key = 'signals'").fetchone()
        res.signals_source = json.loads(row[0])["source"]
    elif online and cves:
        lookup = sig.lookup_online(cves)
        res.signals_source = "live"
    for f in res.findings:
        for c in f.cves:
            s = lookup.get(c)
            if not s:
                continue
            if s.kev:
                f.kev, f.kev_date, f.ransomware = True, f.kev_date or s.kev_date, f.ransomware or s.ransomware
            if s.epss is not None and (f.epss is None or s.epss > f.epss):
                f.epss, f.epss_pct = s.epss, s.epss_pct
        f.tier = tier_of(f)
    res.findings.sort(key=sort_key)
    return res
