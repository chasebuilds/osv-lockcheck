"""Exploit signals: CISA KEV and FIRST EPSS, keyed by CVE.

Two sources:
  * "official": the CISA KEV JSON feed and the full daily EPSS CSV (streamed).
  * "kev-radar": the public kev-radar `data/priority.json`, which already joins
    KEV and EPSS. It only lists KEV entries and the top EPSS percentile, so a
    CVE missing from it means "not in KEV, EPSS not in the top band".
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import sqlite3
from dataclasses import dataclass

from . import net

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EPSS_API = "https://api.first.org/data/v1/epss"
KEV_RADAR_URL = "https://chasebuilds.github.io/kev-radar/data/priority.json"


@dataclass
class Signal:
    kev: bool = False
    kev_date: str | None = None
    ransomware: bool = False
    epss: float | None = None
    epss_pct: float | None = None


def load_kev(conn: sqlite3.Connection, feed: dict) -> int:
    rows = [
        (v["cveID"], v.get("dateAdded"), int(str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"))
        for v in feed.get("vulnerabilities", [])
        if v.get("cveID")
    ]
    conn.execute("DELETE FROM kev")
    conn.executemany("INSERT OR REPLACE INTO kev VALUES (?,?,?)", rows)
    return len(rows)


def load_epss_csv(conn: sqlite3.Connection, text_stream) -> int:
    conn.execute("DELETE FROM epss")
    n = 0
    batch = []
    for row in csv.reader(line for line in text_stream if not line.startswith("#")):
        if not row or row[0] == "cve":
            continue
        try:
            batch.append((row[0], float(row[1]), float(row[2])))
        except (IndexError, ValueError):
            continue
        if len(batch) >= 20000:
            conn.executemany("INSERT OR REPLACE INTO epss VALUES (?,?,?)", batch)
            n += len(batch)
            batch.clear()
    conn.executemany("INSERT OR REPLACE INTO epss VALUES (?,?,?)", batch)
    return n + len(batch)


def load_kev_radar(conn: sqlite3.Connection, rows: list[dict]) -> tuple[int, int]:
    conn.execute("DELETE FROM kev")
    conn.execute("DELETE FROM epss")
    kev = [(r["id"], r.get("a"), int(bool(r.get("rw")))) for r in rows if r.get("k")]
    epss = [(r["id"], r["e"], r.get("pc")) for r in rows if r.get("e") is not None]
    conn.executemany("INSERT OR REPLACE INTO kev VALUES (?,?,?)", kev)
    conn.executemany("INSERT OR REPLACE INTO epss VALUES (?,?,?)", epss)
    return len(kev), len(epss)


def sync_signals(conn: sqlite3.Connection, source: str = "official") -> dict:
    if source == "kev-radar":
        kev, epss = load_kev_radar(conn, net.get_json(KEV_RADAR_URL))
    else:
        kev = load_kev(conn, net.get_json(KEV_URL))
        with net.open_url(EPSS_URL, timeout=300) as r:
            epss = load_epss_csv(conn, io.TextIOWrapper(gzip.GzipFile(fileobj=r), encoding="utf-8"))
    conn.execute("INSERT OR REPLACE INTO meta VALUES ('signals', ?)", (json.dumps({"source": source}),))
    conn.commit()
    return {"source": source, "kev": kev, "epss": epss}


def has_signals(conn: sqlite3.Connection) -> bool:
    return conn.execute("SELECT 1 FROM meta WHERE key = 'signals'").fetchone() is not None


def lookup(conn: sqlite3.Connection, cves: list[str]) -> dict[str, Signal]:
    out: dict[str, Signal] = {}
    for cve in set(cves):
        s = Signal()
        row = conn.execute("SELECT date_added, ransomware FROM kev WHERE cve = ?", (cve,)).fetchone()
        if row:
            s.kev, s.kev_date, s.ransomware = True, row[0], bool(row[1])
        row = conn.execute("SELECT score, percentile FROM epss WHERE cve = ?", (cve,)).fetchone()
        if row:
            s.epss, s.epss_pct = row
        out[cve] = s
    return out


def lookup_online(cves: list[str]) -> dict[str, Signal]:
    """Live lookups for --online scans with no synced signals."""
    out = {c: Signal() for c in set(cves)}
    if not out:
        return out
    kev = {v["cveID"]: v for v in net.get_json(KEV_URL).get("vulnerabilities", [])}
    ids = sorted(out)
    for i in range(0, len(ids), 50):
        data = net.get_json(f"{EPSS_API}?cve={','.join(ids[i : i + 50])}")
        for row in data.get("data", []):
            s = out.get(row.get("cve"))
            if s:
                s.epss, s.epss_pct = float(row["epss"]), float(row["percentile"])
    for cve, s in out.items():
        if cve in kev:
            s.kev, s.kev_date = True, kev[cve].get("dateAdded")
            s.ransomware = str(kev[cve].get("knownRansomwareCampaignUse", "")).lower() == "known"
    return out
