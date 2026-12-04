"""Compare offline matching (local index) with the OSV API for the demo lockfiles.

Needs the network and a synced index. Run once by hand:

    python scripts/agreement.py examples

Prints a Markdown table. Comparison is on raw OSV ids, before alias grouping.
"""

from __future__ import annotations

import sys
from pathlib import Path

from osv_lockcheck import store
from osv_lockcheck.matching import match_record
from osv_lockcheck.online import query_ids
from osv_lockcheck.parsers import find_lockfiles, parse_file


def main(root: str) -> int:
    conn = store.connect(store.default_cache_dir() / "osv.sqlite")
    base = Path(root)
    rows, notes = [], []
    tot = {"pkgs": 0, "api": 0, "off": 0, "same": 0, "missed": 0, "extra": 0}
    for lf in find_lockfiles(base):
        pkgs = [p for p in parse_file(lf) if p.pinned]
        online = query_ids(pkgs)
        api_n = off_n = same = missed = extra = 0
        for p, api_ids in zip(pkgs, online):
            recs = store.records_for(conn, p.ecosystem, p.name)
            off = {r["id"] for r in recs if match_record(r, p.ecosystem, p.name, p.version)}
            api = set(api_ids)
            api_n += len(api)
            off_n += len(off)
            same += len(api & off)
            missed += len(api - off)
            extra += len(off - api)
            for vid in sorted(api - off):
                notes.append(f"missed {p.name}@{p.version} {vid}")
            for vid in sorted(off - api):
                notes.append(f"extra  {p.name}@{p.version} {vid}")
        rel = lf.relative_to(base).as_posix()
        rows.append((rel, len(pkgs), api_n, off_n, same, missed, extra))
        for k, v in zip(tot, (len(pkgs), api_n, off_n, same, missed, extra)):
            tot[k] += v
    print("| Lockfile | Packages | OSV API ids | Offline ids | Same | Missed | Extra |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    for r in rows:
        print("| " + " | ".join(str(x) for x in r) + " |")
    print("| **Total** | " + " | ".join(str(v) for v in tot.values()) + " |")
    if notes:
        print("\n" + "\n".join(notes))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "examples"))
