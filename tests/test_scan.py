"""End-to-end offline scan, ranking, SARIF/JSON/HTML output and CLI exit codes. No network."""

import io
import json
import zipfile

import pytest

from osv_lockcheck import signals, store
from osv_lockcheck.cli import main
from osv_lockcheck.html_report import render
from osv_lockcheck.models import Finding, Package
from osv_lockcheck.report import sarif, table
from osv_lockcheck.scan import group_by_alias, scan, sort_key, tier_of

CRIT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
MED = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"


def osv(vid, eco, name, events, aliases=(), sev=None, **extra):
    r = {
        "id": vid,
        "aliases": list(aliases),
        "summary": f"{name} issue {vid}",
        "affected": [
            {"package": {"ecosystem": eco, "name": name}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}
        ],
        **extra,
    }
    if sev:
        r["severity"] = [{"type": "CVSS_V3", "score": sev}]
    return r


RECORDS = {
    "PyPI": [
        osv("PYSEC-1", "PyPI", "requests", [{"introduced": "0"}, {"fixed": "2.20.0"}], ["CVE-2018-1", "GHSA-r1"], MED),
        osv("GHSA-r1", "PyPI", "requests", [{"introduced": "0"}, {"fixed": "2.20.0"}], ["CVE-2018-1"], MED),
        osv("GHSA-j1", "PyPI", "jinja2", [{"introduced": "0"}, {"fixed": "2.10.1"}], ["CVE-2019-2"], CRIT),
        osv("GHSA-j2", "PyPI", "jinja2", [{"introduced": "0"}, {"fixed": "2.11.3"}], ["CVE-2020-3"]),
        osv("GHSA-old", "PyPI", "jinja2", [{"introduced": "0"}], withdrawn="2020-01-01T00:00:00Z"),
        osv(
            "GHSA-u1",
            "PyPI",
            "urllib3",
            [{"introduced": "0"}, {"fixed": "1.24.2"}],
            ["CVE-2019-4"],
            database_specific={"severity": "HIGH"},
        ),
    ],
    "npm": [
        osv("GHSA-l1", "npm", "lodash", [{"introduced": "0"}, {"fixed": "4.17.19"}], ["CVE-2020-5"]),
        osv("GHSA-m1", "npm", "minimist", [{"introduced": "0"}, {"fixed": "0.2.1"}], ["CVE-2020-6"], MED),
    ],
}


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "cache" / "osv.sqlite"
    conn = store.connect(path)
    for eco, recs in RECORDS.items():
        for r in recs:
            store.index_record(conn, r, eco)
        conn.execute("INSERT INTO meta VALUES (?, '{}')", (f"synced:{eco}",))
    signals.load_kev(
        conn,
        {
            "vulnerabilities": [
                {"cveID": "CVE-2020-5", "dateAdded": "2021-01-01", "knownRansomwareCampaignUse": "Unknown"}
            ]
        },
    )
    signals.load_epss_csv(
        conn, io.StringIO("#model_version:v1\ncve,epss,percentile\nCVE-2019-4,0.5,0.97\nCVE-2018-1,0.01,0.5\n")
    )
    conn.execute("INSERT INTO meta VALUES ('signals', '{\"source\": \"official\"}')")
    conn.commit()
    return conn, path


@pytest.fixture
def project(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "requirements.txt").write_text("requests==2.19.1\njinja2==2.10\nurllib3==1.24.1\nflask>=1\n")
    (proj / "app.py").write_text("import requests\nfrom jinja2 import Template\n")
    (proj / "web").mkdir()
    (proj / "web" / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"lodash": "4.17.15", "mkdirp": "0.5.1"}},
                    "node_modules/lodash": {"version": "4.17.15"},
                    "node_modules/mkdirp": {"version": "0.5.1", "dependencies": {"minimist": "0.0.8"}},
                    "node_modules/minimist": {"version": "0.0.8"},
                },
            }
        )
    )
    return proj


def test_scan_finds_ranks_and_groups(db, project):
    conn, _ = db
    res = scan(project, conn=conn)
    got = [(f.package.name, f.id, f.tier) for f in res.findings]
    assert got == [
        ("lodash", "GHSA-l1", "KEV"),
        ("urllib3", "GHSA-u1", "EPSS"),
        ("jinja2", "GHSA-j1", "CRITICAL"),
        ("requests", "GHSA-r1", "MEDIUM"),  # same CVSS as minimist, higher EPSS
        ("minimist", "GHSA-m1", "MEDIUM"),
        ("jinja2", "GHSA-j2", "REST"),
    ]
    req = next(f for f in res.findings if f.package.name == "requests")
    assert req.ids == ["GHSA-r1", "PYSEC-1"]  # PYSEC + GHSA merged on alias
    assert req.reach == "imported directly"
    assert req.upgrade == "2.20.0"
    jinja = [f for f in res.findings if f.package.name == "jinja2"]
    assert {f.upgrade for f in jinja} == {"2.11.3"}  # clears both jinja2 advisories
    assert all("GHSA-old" not in f.ids for f in res.findings)  # withdrawn
    urllib3 = next(f for f in res.findings if f.package.name == "urllib3")
    assert urllib3.reach == "not imported"
    minimist = next(f for f in res.findings if f.package.name == "minimist")
    assert minimist.package.path == ["mkdirp", "minimist"] and minimist.reach == "n/a"
    assert [p.name for p in res.unpinned] == ["flask"]
    assert "REACH is a heuristic" in table(res)


def test_tier_rules():
    pkg = Package("PyPI", "x", "1")
    base = dict(package=pkg, ids=["A"], aliases=[], summary="", fixed=[], last_affected=[])
    f_kev = Finding(id="A", severity="LOW", cvss=None, kev=True, **base)
    f_epss = Finding(id="B", severity="LOW", cvss=None, epss=0.1, **base)
    f_low_epss = Finding(id="C", severity="CRITICAL", cvss=9.8, epss=0.09, **base)
    f_none = Finding(id="D", severity="UNRATED", cvss=None, **base)
    for f in (f_kev, f_epss, f_low_epss, f_none):
        f.tier = tier_of(f)
    assert [f.tier for f in (f_kev, f_epss, f_low_epss, f_none)] == ["KEV", "EPSS", "CRITICAL", "REST"]
    assert sorted([f_none, f_low_epss, f_epss, f_kev], key=sort_key) == [f_kev, f_epss, f_low_epss, f_none]


def test_group_by_alias_is_transitive():
    recs = [
        {"id": "A", "aliases": ["CVE-1"]},
        {"id": "B", "aliases": ["CVE-2"]},
        {"id": "C", "aliases": ["CVE-1", "CVE-2"]},
    ]
    assert len(group_by_alias(recs)) == 1


def test_sarif_structure(db, project):
    conn, _ = db
    doc = sarif(scan(project, conn=conn))
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert run["tool"]["driver"]["name"] == "osv-lockcheck"
    assert len({r["id"] for r in rules}) == len(rules)
    for res in run["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in {"error", "warning", "note"}
        loc = res["locations"][0]["physicalLocation"]
        assert not loc["artifactLocation"]["uri"].startswith("/") and ":" not in loc["artifactLocation"]["uri"]
        assert loc["region"]["startLine"] >= 1
        assert res["partialFingerprints"]["osvLockcheck/v1"]
    lodash = next(r for r in run["results"] if r["ruleId"] == "GHSA-l1")
    assert (
        lodash["level"] == "error"
        and lodash["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "web/package-lock.json"
    )
    crit = next(r for r in rules if r["id"] == "GHSA-j1")
    assert crit["properties"]["security-severity"] == "9.8"


def test_html_report_embeds_data_safely(db, project):
    conn, _ = db
    res = scan(project, conn=conn)
    res.findings[0].summary = "</script><b>x</b>"
    html = render(res)
    assert html.startswith("<!doctype html>")
    assert "__DATA__" not in html
    assert "</script><b>" not in html
    assert "backdrop-filter" in html
    head, _, body = html.partition("</head>")
    assert head.count("<style>") == 1 and head.count("</style>") == 1  # all CSS inside the one style block
    assert ".tier.KEV" in head.split("</style>")[0]


def test_cli_exit_codes(db, project, capsys):
    _, path = db
    cache = str(path.parent)
    assert main(["--cache-dir", cache, "scan", str(project), "--fail-on", "kev", "-f", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["by_tier"]["KEV"] == 1
    assert main(["--cache-dir", cache, "scan", str(project / "requirements.txt"), "--fail-on", "kev"]) == 0
    assert main(["--cache-dir", cache, "scan", str(project / "requirements.txt"), "--fail-on", "high"]) == 1
    assert main(["--cache-dir", cache, "scan", str(project / "requirements.txt")]) == 0
    assert main(["--cache-dir", cache, "scan", str(project / "nope")]) == 2
    capsys.readouterr()
    assert main(["--cache-dir", cache, "explain", "GHSA-j1"]) == 0
    assert "CRITICAL" in capsys.readouterr().out


def test_cli_without_db_errors(tmp_path, project):
    assert main(["--cache-dir", str(tmp_path / "empty"), "scan", str(project)]) == 2


def test_index_zip_streams_entries(tmp_path):
    zpath = tmp_path / "all.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        for r in RECORDS["PyPI"]:
            zf.writestr(f"{r['id']}.json", json.dumps(r))
        zf.writestr("broken.json", "{not json")
    conn = store.connect(tmp_path / "x.sqlite")
    assert store.index_zip(conn, zpath, "PyPI") == len(RECORDS["PyPI"])
    recs = store.records_for(conn, "PyPI", "Jinja2")
    assert {r["id"] for r in recs} == {"GHSA-j1", "GHSA-j2", "GHSA-old"}
    meta = store.vuln_meta(conn, "GHSA-j1")
    assert meta["severity"] == "CRITICAL" and meta["cvss"] == 9.8


def test_kev_radar_loader(tmp_path):
    conn = store.connect(tmp_path / "s.sqlite")
    kev, epss = signals.load_kev_radar(
        conn,
        [
            {"id": "CVE-1", "k": True, "a": "2024-01-01", "rw": True, "e": 0.9, "pc": 0.99},
            {"id": "CVE-2", "k": False, "e": 0.2, "pc": 0.95},
        ],
    )
    assert (kev, epss) == (1, 2)
    got = signals.lookup(conn, ["CVE-1", "CVE-2", "CVE-3"])
    assert got["CVE-1"].kev and got["CVE-1"].ransomware
    assert not got["CVE-2"].kev and got["CVE-2"].epss == 0.2
    assert got["CVE-3"].epss is None
