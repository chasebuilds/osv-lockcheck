"""Output formats: text table, JSON, SARIF 2.1.0 (HTML lives in html_report)."""

from __future__ import annotations

import hashlib
import json

from . import __version__
from .reach import NOTE
from .scan import ScanResult, summarize

LEVEL = {"KEV": "error", "EPSS": "error", "CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}
DEFAULT_SCORE = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.0}


def _fmt_epss(v: float | None) -> str:
    return "-" if v is None else f"{v:.3f}"


def table(res: ScanResult) -> str:
    s = summarize(res)
    lines = [
        f"osv-lockcheck {__version__}  mode={res.mode}  signals={res.signals_source}",
        f"{s['lockfiles']} lockfile(s), {s['packages']} packages, {s['findings']} finding(s) "
        f"in {s['vulnerable_packages']} package(s), {s['unpinned']} unpinned",
        "",
    ]
    for lf in res.lockfiles:
        if "error" in lf:
            lines.append(f"! {lf['path']}: {lf['error']}")
    rows = [("TIER", "PACKAGE", "ID", "SEV", "EPSS", "FIXED", "UPGRADE", "DEP", "REACH*", "LOCKFILE")]
    for f in res.findings:
        p = f.package
        rows.append(
            (
                f.tier,
                f"{p.name}@{p.version}",
                f.id,
                f.severity if f.cvss is None else f"{f.severity} {f.cvss:.1f}",
                _fmt_epss(f.epss),
                ", ".join(f.fixed[:2]) or ("none" if not f.last_affected else f"> {f.last_affected[-1]}"),
                f.upgrade or "-",
                p.relation,
                f.reach,
                f"{p.source}:{p.line}",
            )
        )
    if len(rows) > 1:
        widths = [min(max(len(r[i]) for r in rows), 40) for i in range(len(rows[0]))]
        for r in rows:
            lines.append("  ".join(c[:40].ljust(w) for c, w in zip(r, widths)).rstrip())
    else:
        lines.append("No known vulnerabilities in pinned packages.")
    if res.unpinned:
        lines += ["", "Unpinned (not checked, pin with == to scan):"]
        lines += [f"  {p.name}  ({p.source}:{p.line})" for p in res.unpinned]
    if any(f.reach != "n/a" for f in res.findings):
        lines += ["", f"* REACH is a {NOTE}."]
    return "\n".join(lines)


def to_json(res: ScanResult) -> str:
    return json.dumps(res.to_dict(), indent=2)


def sarif(res: ScanResult) -> dict:
    rules: list[dict] = []
    index: dict[str, int] = {}
    results = []
    for f in res.findings:
        if f.id not in index:
            index[f.id] = len(rules)
            score = f.cvss if f.cvss is not None else DEFAULT_SCORE.get(f.severity)
            props: dict = {"tags": ["security", "vulnerability", "dependency"]}
            if score is not None:
                props["security-severity"] = f"{score:.1f}"
            rules.append(
                {
                    "id": f.id,
                    "name": f.id.replace("-", ""),
                    "shortDescription": {"text": (f.summary or f.id)[:200]},
                    "fullDescription": {"text": f.summary or f.id},
                    "helpUri": f"https://osv.dev/vulnerability/{f.id}",
                    "help": {
                        "text": f"Aliases: {', '.join(f.aliases) or 'none'}. See https://osv.dev/vulnerability/{f.id}"
                    },
                    "properties": props,
                }
            )
        p = f.package
        fix = f"upgrade to {f.upgrade}" if f.upgrade else "no fixed version published"
        fp = hashlib.sha256(f"{p.source}|{p.ecosystem}|{p.name}|{p.version}|{f.id}".encode()).hexdigest()[:32]
        results.append(
            {
                "ruleId": f.id,
                "ruleIndex": index[f.id],
                "level": LEVEL.get(f.tier, "note"),
                "message": {"text": f"{p.name}@{p.version} ({p.relation}) is affected by {f.id} [{f.tier}]: {fix}."},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": p.source},
                            "region": {"startLine": max(1, p.line)},
                        }
                    }
                ],
                "partialFingerprints": {"osvLockcheck/v1": fp},
                "properties": {
                    "ecosystem": p.ecosystem,
                    "package": p.name,
                    "version": p.version,
                    "tier": f.tier,
                    "kev": f.kev,
                    "epss": f.epss,
                    "cvss": f.cvss,
                    "fixed": f.fixed,
                    "upgrade": f.upgrade,
                    "dependencyPath": p.path,
                    "reachabilityHint": f.reach,
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "osv-lockcheck",
                        "version": __version__,
                        "informationUri": "https://github.com/chasebuilds/osv-lockcheck",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def to_sarif(res: ScanResult) -> str:
    return json.dumps(sarif(res), indent=2)
