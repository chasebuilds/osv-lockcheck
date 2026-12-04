"""Command line: osv-lockcheck sync | scan <path> | explain <vuln-id>."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from . import __version__, store
from . import signals as sig

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def _db_path(args) -> Path:
    return Path(args.cache_dir or store.default_cache_dir()) / "osv.sqlite"


def cmd_sync(args) -> int:
    db = _db_path(args)
    conn = store.connect(db)
    t0 = time.time()
    report = {"db": str(db), "ecosystems": []}
    for eco in args.ecosystem:
        report["ecosystems"].append(store.sync_ecosystem(conn, eco, db.parent, keep_zip=args.keep_zip))
    if args.signals != "none":
        print(f"signals: fetching ({args.signals})", file=sys.stderr)
        report["signals"] = sig.sync_signals(conn, args.signals)
    conn.execute("VACUUM")
    conn.close()
    report["db_bytes"] = db.stat().st_size
    report["seconds"] = round(time.time() - t0, 1)
    report["peak_rss_mb"] = round(store.peak_rss_mb() or 0, 1)
    print(json.dumps(report, indent=2))
    return EXIT_OK


def cmd_scan(args) -> int:
    from . import report
    from .html_report import render
    from .scan import fail_hit, scan

    target = Path(args.path)
    if not target.exists():
        print(f"error: {target} does not exist", file=sys.stderr)
        return EXIT_ERROR
    conn = None
    db = _db_path(args)
    if db.exists():
        conn = store.connect(db)
    if not args.online:
        if conn is None:
            print("error: no local OSV database. Run `osv-lockcheck sync` first, or use --online.", file=sys.stderr)
            return EXIT_ERROR
    try:
        res = scan(target, conn=conn, online=args.online, reach=not args.no_reach)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if not args.online and conn is not None:
        missing = {p.ecosystem for p in res.packages} - store.synced_ecosystems(conn)
        if missing:
            print(f"warning: no synced data for {', '.join(sorted(missing))}; run sync for it", file=sys.stderr)
    out = {
        "table": report.table,
        "json": report.to_json,
        "sarif": report.to_sarif,
        "html": render,
    }[args.format](res)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
        print(f"wrote {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(out + "\n")
    if not res.lockfiles:
        print("warning: no supported lockfiles found", file=sys.stderr)
    return EXIT_FINDINGS if fail_hit(res.findings, args.fail_on) else EXIT_OK


def cmd_explain(args) -> int:
    rec = None
    db = _db_path(args)
    if not args.online and db.exists():
        rec = store.vuln_meta(store.connect(db), args.vuln_id)
    if rec is None and args.online:
        from . import net
        from .matching import record_severity

        raw = net.get_json(f"https://api.osv.dev/v1/vulns/{args.vuln_id}")
        label, score = record_severity(raw)
        rec = {
            "id": raw["id"],
            "aliases": raw.get("aliases", []),
            "summary": raw.get("summary") or "",
            "severity": label,
            "cvss": score,
            "published": raw.get("published"),
            "modified": raw.get("modified"),
            "withdrawn": raw.get("withdrawn"),
            "refs": [r["url"] for r in raw.get("references", [])[:6]],
            "packages": [
                {
                    "ecosystem": a["package"]["ecosystem"],
                    "name": a["package"]["name"],
                    "ranges": a.get("ranges", []),
                    "versions": len(a.get("versions", [])),
                }
                for a in raw.get("affected", [])
                if a.get("package")
            ],
        }
    if rec is None:
        print(f"{args.vuln_id}: not in the local database (try --online)", file=sys.stderr)
        return EXIT_ERROR
    cves = [a for a in [rec["id"], *rec["aliases"]] if a.startswith("CVE-")]
    signals = {}
    if db.exists():
        conn = store.connect(db)
        if sig.has_signals(conn):
            signals = {c: vars(s) for c, s in sig.lookup(conn, cves).items()}
    if args.json:
        print(json.dumps({**rec, "signals": signals}, indent=2))
        return EXIT_OK
    print(f"{rec['id']}  [{rec['severity']}{'' if rec['cvss'] is None else ' ' + str(rec['cvss'])}]")
    if rec.get("withdrawn"):
        print(f"WITHDRAWN {rec['withdrawn']}")
    print(rec["summary"])
    print(f"aliases: {', '.join(rec['aliases']) or 'none'}")
    print(f"published {rec.get('published')}, modified {rec.get('modified')}")
    for c, s in signals.items():
        print(f"{c}: KEV={'yes' if s['kev'] else 'no'}  EPSS={s['epss'] if s['epss'] is not None else '-'}")
    for p in rec["packages"]:
        print(f"- {p['ecosystem']}/{p['name']}:")
        for r in p["ranges"]:
            evs = ", ".join(f"{k} {v}" for e in r.get("events", []) for k, v in e.items())
            print(f"    {r.get('type')}: {evs}")
        if p["versions"]:
            print(f"    plus {p['versions']} listed versions")
    for u in rec["refs"]:
        print(f"  {u}")
    print(f"https://osv.dev/vulnerability/{rec['id']}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="osv-lockcheck", description=__doc__)
    ap.add_argument("--version", action="version", version=f"osv-lockcheck {__version__}")
    ap.add_argument(
        "--cache-dir", help="where the SQLite index lives (default: user cache dir, or $OSV_LOCKCHECK_CACHE)"
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("sync", help="download OSV data (and KEV/EPSS) into the local index")
    s.add_argument("--ecosystem", nargs="+", default=["PyPI", "npm"], choices=["PyPI", "npm"])
    s.add_argument(
        "--signals",
        default="official",
        choices=["official", "kev-radar", "none"],
        help="exploit signal source: CISA KEV + FIRST EPSS feeds, kev-radar's priority.json, or none",
    )
    s.add_argument("--keep-zip", action="store_true", help="keep the downloaded all.zip files")
    s.set_defaults(func=cmd_sync)

    c = sub.add_parser("scan", help="scan a lockfile or a directory of lockfiles")
    c.add_argument("path")
    c.add_argument("--online", action="store_true", help="query api.osv.dev instead of the local index")
    c.add_argument("--format", "-f", default="table", choices=["table", "json", "sarif", "html"])
    c.add_argument("--output", "-o", help="write to this file instead of stdout")
    c.add_argument(
        "--fail-on",
        default="none",
        choices=["none", "kev", "high", "any"],
        help="exit 1 if a finding at this level exists (high = KEV, EPSS>=0.1, or CVSS high/critical)",
    )
    c.add_argument("--no-reach", action="store_true", help="skip the Python import-grep hint")
    c.set_defaults(func=cmd_scan)

    e = sub.add_parser("explain", help="show one advisory from the local index")
    e.add_argument("vuln_id")
    e.add_argument("--online", action="store_true")
    e.add_argument("--json", action="store_true")
    e.set_defaults(func=cmd_explain)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return EXIT_ERROR
    except OSError as exc:  # network and disk errors
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
