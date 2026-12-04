"""Range matching against small hand-written OSV records."""

from osv_lockcheck.matching import (
    cvss3_score,
    evaluate_range,
    match_record,
    minimal_upgrade,
    record_severity,
)


def rec(vid, eco, name, ranges=None, versions=None, **extra):
    return {
        "id": vid,
        "affected": [{"package": {"ecosystem": eco, "name": name}, "ranges": ranges or [], "versions": versions or []}],
        **extra,
    }


def rng(*events, kind="ECOSYSTEM"):
    return {"type": kind, "events": list(events)}


def hit(record, eco, name, version):
    return match_record(record, eco, name, version) is not None


def test_introduced_fixed():
    r = rec("X-1", "PyPI", "requests", [rng({"introduced": "0"}, {"fixed": "2.20.0"})])
    assert hit(r, "PyPI", "requests", "2.19.1")
    assert hit(r, "PyPI", "requests", "0.1")
    assert not hit(r, "PyPI", "requests", "2.20.0")
    assert not hit(r, "PyPI", "requests", "2.31.0")
    assert match_record(r, "PyPI", "requests", "2.19.1").fixed == ["2.20.0"]


def test_name_normalization_pypi():
    r = rec("X-1", "PyPI", "Jinja2", [rng({"introduced": "0"}, {"fixed": "2.10.1"})])
    assert hit(r, "PyPI", "jinja2", "2.10")
    assert hit(r, "PyPI", "JINJA_2".replace("_", ""), "2.10")
    r2 = rec("X-2", "PyPI", "python-dateutil", [rng({"introduced": "0"}, {"fixed": "9"})])
    assert hit(r2, "PyPI", "Python_Dateutil", "1.0")


def test_last_affected_is_inclusive():
    r = rec("X-2", "npm", "minimist", [rng({"introduced": "1.0.0"}, {"last_affected": "1.2.5"}, kind="SEMVER")])
    assert hit(r, "npm", "minimist", "1.2.5")
    assert hit(r, "npm", "minimist", "1.0.0")
    assert not hit(r, "npm", "minimist", "1.2.6")
    assert not hit(r, "npm", "minimist", "0.9.0")
    m = match_record(r, "npm", "minimist", "1.2.0")
    assert m.fixed == [] and m.last_affected == ["1.2.5"]


def test_multiple_ranges_and_reintroduction():
    r = rec(
        "X-3",
        "npm",
        "lodash",
        [
            rng({"introduced": "0"}, {"fixed": "4.17.12"}, kind="SEMVER"),
            rng({"introduced": "4.17.15"}, {"fixed": "4.17.19"}, kind="SEMVER"),
        ],
    )
    assert hit(r, "npm", "lodash", "4.17.11")
    assert not hit(r, "npm", "lodash", "4.17.12")
    assert not hit(r, "npm", "lodash", "4.17.14")
    assert hit(r, "npm", "lodash", "4.17.15")
    assert not hit(r, "npm", "lodash", "4.17.21")


def test_events_within_one_range_any_order():
    # introduced/fixed pairs in one range, listed out of order
    r = rng({"fixed": "2.0.0"}, {"introduced": "3.0.0"}, {"introduced": "1.0.0"}, {"fixed": "3.1.0"}, kind="SEMVER")
    assert evaluate_range(r, "npm", "1.5.0").affected
    assert not evaluate_range(r, "npm", "2.5.0").affected
    assert evaluate_range(r, "npm", "3.0.5").affected
    assert not evaluate_range(r, "npm", "3.1.0").affected


def test_limit_event():
    r = rng({"introduced": "0"}, {"limit": "2.0.0"}, kind="SEMVER")
    assert evaluate_range(r, "npm", "1.9.9").affected
    assert not evaluate_range(r, "npm", "2.0.0").affected


def test_versions_list_only():
    r = rec("X-4", "PyPI", "pyyaml", versions=["5.1", "5.3"])
    assert hit(r, "PyPI", "PyYAML", "5.3")
    assert hit(r, "PyPI", "pyyaml", "5.3.0")  # PEP 440 equality
    assert not hit(r, "PyPI", "pyyaml", "5.2")


def test_withdrawn_advisory_is_ignored():
    r = rec("X-5", "PyPI", "flask", [rng({"introduced": "0"})], withdrawn="2024-01-01T00:00:00Z")
    assert not hit(r, "PyPI", "flask", "1.0")


def test_wrong_ecosystem_or_git_range_ignored():
    r = rec("X-6", "npm", "requests", [rng({"introduced": "0"})])
    assert not hit(r, "PyPI", "requests", "1.0")
    g = rec("X-7", "PyPI", "requests", [{"type": "GIT", "repo": "x", "events": [{"introduced": "0"}]}])
    assert not hit(g, "PyPI", "requests", "1.0")


def test_prerelease_semver_edges():
    r = rec("X-8", "npm", "pkg", [rng({"introduced": "2.0.0-rc.1"}, {"fixed": "2.0.0"}, kind="SEMVER")])
    assert hit(r, "npm", "pkg", "2.0.0-rc.2")
    assert not hit(r, "npm", "pkg", "2.0.0-beta.9")
    assert not hit(r, "npm", "pkg", "2.0.0")


def test_pep440_prerelease_and_post():
    r = rec("X-9", "PyPI", "django", [rng({"introduced": "3.0"}, {"fixed": "3.0.1"})])
    assert not hit(r, "PyPI", "django", "3.0rc1")
    assert hit(r, "PyPI", "django", "3.0.post1")


def test_minimal_upgrade_clears_all():
    a = rec("A", "PyPI", "jinja2", [rng({"introduced": "0"}, {"fixed": "2.10.1"})])
    b = rec("B", "PyPI", "jinja2", [rng({"introduced": "0"}, {"fixed": "2.11.3"})])
    c = rec("C", "PyPI", "jinja2", [rng({"introduced": "2.11.0"}, {"fixed": "3.1.4"})])
    # 2.10.1 still hit by B, 2.11.3 still hit by C, 3.1.4 clears everything
    assert minimal_upgrade([a, b, c], "PyPI", "jinja2", "2.10") == "3.1.4"
    assert minimal_upgrade([a, b], "PyPI", "jinja2", "2.10") == "2.11.3"
    no_fix = rec("D", "PyPI", "jinja2", [rng({"introduced": "0"})])
    assert minimal_upgrade([a, no_fix], "PyPI", "jinja2", "2.10") is None


def test_cvss3_scores_match_reference():
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert cvss3_score("CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N") == 5.9
    assert cvss3_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert cvss3_score("garbage") is None


def test_record_severity_prefers_vector_then_label():
    r = {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
    assert record_severity(r) == ("CRITICAL", 9.8)
    assert record_severity({"database_specific": {"severity": "MODERATE"}}) == ("MEDIUM", None)
    assert record_severity({}) == ("UNRATED", None)
