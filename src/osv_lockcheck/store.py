"""Local SQLite index of OSV data plus KEV/EPSS signals.

`sync` streams each ecosystem's all.zip to disk in chunks, then reads the
JSON entries out of the zip one at a time, so peak RAM stays at one record
plus a batch of rows, whatever the zip size.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import time
import zipfile
from pathlib import Path

from . import net
from .matching import normalize_name, record_severity

OSV_BUCKET = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
MAX_ZIP_BYTES = 300 * 1024 * 1024
SCHEMA = """
CREATE TABLE IF NOT EXISTS vulns (
  id TEXT PRIMARY KEY, aliases TEXT, summary TEXT, severity TEXT, cvss REAL,
  published TEXT, modified TEXT, withdrawn TEXT, refs TEXT
);
CREATE TABLE IF NOT EXISTS affected (
  ecosystem TEXT, name TEXT, vuln_id TEXT, ranges TEXT, versions TEXT
);
CREATE INDEX IF NOT EXISTS affected_pkg ON affected (ecosystem, name);
CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY, date_added TEXT, ransomware INTEGER);
CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY, score REAL, percentile REAL);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


def default_cache_dir() -> Path:
    env = os.environ.get("OSV_LOCKCHECK_CACHE")
    if env:
        return Path(env)
    if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / "osv-lockcheck"
    return Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "osv-lockcheck"


def connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.executescript(SCHEMA)
    return conn


def _log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def index_record(conn: sqlite3.Connection, rec: dict, ecosystem: str) -> int:
    """Insert one OSV record. Returns the number of affected rows written."""
    vid = rec.get("id")
    if not vid:
        return 0
    label, score = record_severity(rec)
    refs = [r.get("url") for r in rec.get("references", [])[:6] if r.get("url")]
    conn.execute(
        "INSERT OR REPLACE INTO vulns VALUES (?,?,?,?,?,?,?,?,?)",
        (
            vid,
            json.dumps(rec.get("aliases", []), separators=(",", ":")),
            (rec.get("summary") or rec.get("details") or "")[:300],
            label,
            score,
            rec.get("published"),
            rec.get("modified"),
            rec.get("withdrawn"),
            json.dumps(refs, separators=(",", ":")),
        ),
    )
    rows = []
    for aff in rec.get("affected", []):
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem", "").split(":")[0] != ecosystem or not pkg.get("name"):
            continue
        ranges = [r for r in aff.get("ranges", []) if r.get("type") in ("ECOSYSTEM", "SEMVER")]
        rows.append(
            (
                ecosystem,
                normalize_name(ecosystem, pkg["name"]),
                vid,
                json.dumps(ranges, separators=(",", ":")),
                json.dumps(aff.get("versions", []), separators=(",", ":")),
            )
        )
    conn.executemany("INSERT INTO affected VALUES (?,?,?,?,?)", rows)
    return len(rows)


def index_zip(conn: sqlite3.Connection, zip_path: Path, ecosystem: str) -> int:
    n = 0
    with zipfile.ZipFile(zip_path) as zf:
        names = [i for i in zf.infolist() if i.filename.endswith(".json")]
        total = len(names)
        for i, info in enumerate(names, 1):
            with zf.open(info) as fh:
                try:
                    rec = json.load(fh)
                except ValueError:
                    continue
            index_record(conn, rec, ecosystem)
            n += 1
            if i % 5000 == 0:
                conn.commit()
                _log(f"  {ecosystem}: indexed {i}/{total}")
    conn.commit()
    return n


def sync_ecosystem(conn: sqlite3.Connection, ecosystem: str, cache_dir: Path, keep_zip: bool = False) -> dict:
    url = OSV_BUCKET.format(eco=ecosystem)
    size = net.content_length(url)
    if size and size > MAX_ZIP_BYTES:
        _log(f"{ecosystem}: all.zip is {size / 1e6:.0f} MB, over the {MAX_ZIP_BYTES / 1e6:.0f} MB cap; skipped")
        return {"ecosystem": ecosystem, "skipped": True, "zip_bytes": size}
    zip_path = cache_dir / f"{ecosystem}-all.zip"
    _log(f"{ecosystem}: downloading {size / 1e6 if size else 0:.0f} MB")
    t0 = time.time()
    net.download(url, zip_path)
    _log(f"{ecosystem}: indexing")
    conn.execute("DELETE FROM affected WHERE ecosystem = ?", (ecosystem,))
    n = index_zip(conn, zip_path, ecosystem)
    conn.execute(
        "INSERT OR REPLACE INTO meta VALUES (?, ?)",
        (f"synced:{ecosystem}", json.dumps({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "records": n})),
    )
    conn.commit()
    zip_bytes = zip_path.stat().st_size
    if not keep_zip:
        zip_path.unlink()
    return {"ecosystem": ecosystem, "records": n, "zip_bytes": zip_bytes, "seconds": round(time.time() - t0, 1)}


def records_for(conn: sqlite3.Connection, ecosystem: str, name: str) -> list[dict]:
    """Rebuild slim OSV records (only this package's affected entries)."""
    rows = conn.execute(
        "SELECT a.vuln_id, a.ranges, a.versions, v.aliases, v.withdrawn FROM affected a "
        "JOIN vulns v ON v.id = a.vuln_id WHERE a.ecosystem = ? AND a.name = ?",
        (ecosystem, normalize_name(ecosystem, name)),
    ).fetchall()
    recs: dict[str, dict] = {}
    for vid, ranges, versions, aliases, withdrawn in rows:
        rec = recs.setdefault(vid, {"id": vid, "aliases": json.loads(aliases), "withdrawn": withdrawn, "affected": []})
        rec["affected"].append(
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "ranges": json.loads(ranges),
                "versions": json.loads(versions),
            }
        )
    return list(recs.values())


def vuln_meta(conn: sqlite3.Connection, vid: str) -> dict | None:
    row = conn.execute("SELECT * FROM vulns WHERE id = ?", (vid,)).fetchone()
    if not row:
        return None
    cols = [d[0] for d in conn.execute("SELECT * FROM vulns LIMIT 0").description]
    d = dict(zip(cols, row))
    d["aliases"] = json.loads(d["aliases"] or "[]")
    d["refs"] = json.loads(d["refs"] or "[]")
    d["packages"] = [
        {"ecosystem": e, "name": n, "ranges": json.loads(r), "versions": len(json.loads(v))}
        for e, n, r, v in conn.execute(
            "SELECT ecosystem, name, ranges, versions FROM affected WHERE vuln_id = ?", (vid,)
        )
    ]
    return d


def synced_ecosystems(conn: sqlite3.Connection) -> set[str]:
    return {k.split(":", 1)[1] for (k,) in conn.execute("SELECT key FROM meta WHERE key LIKE 'synced:%'")}


def peak_rss_mb() -> float | None:
    """Peak resident memory of this process, in MB."""
    try:
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes

            class PMC(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            pmc = PMC()
            pmc.cb = ctypes.sizeof(PMC)
            k32 = ctypes.windll.kernel32
            k32.GetCurrentProcess.restype = wintypes.HANDLE
            psapi = ctypes.windll.psapi
            psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PMC), wintypes.DWORD]
            if psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
                return pmc.PeakWorkingSetSize / 1e6
            return None
        import resource

        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return peak / 1e6 if sys.platform == "darwin" else peak / 1e3
    except Exception:  # noqa: BLE001 - diagnostics only
        return None
