from pathlib import Path

import pytest

from osv_lockcheck import mini_yaml
from osv_lockcheck.parsers import LockfileError, find_lockfiles, parse_file, parse_package_lock, parse_yarn

FX = Path(__file__).parent / "fixtures"


def by_name(pkgs):
    return {(p.name, p.version): p for p in pkgs}


def test_find_lockfiles_sees_every_fixture():
    names = sorted(p.relative_to(FX).as_posix() for p in find_lockfiles(FX))
    assert names == [
        "npm2/package-lock.json",
        "npm3/package-lock.json",
        "pipfile/Pipfile.lock",
        "pnpm6/pnpm-lock.yaml",
        "pnpm9/pnpm-lock.yaml",
        "poetry/poetry.lock",
        "req/requirements.txt",
        "reqvia/requirements.txt",
        "uv/uv.lock",
        "yarn/yarn.lock",
    ]


def test_requirements_pins_and_unpinned():
    pkgs = parse_file(FX / "req/requirements.txt")
    got = {p.name: p.version for p in pkgs}
    assert got["requests"] == "2.19.1"
    assert got["Jinja2"] == "2.10"  # extras and markers stripped
    assert got["urllib3"] == "1.24.1"
    assert got["certifi"] == "2018.4.16"  # hash continuation lines joined
    for unpinned in ("flask", "django", "numpy", "mypkg"):
        assert got[unpinned] is None
    assert all(p.ecosystem == "PyPI" and p.relation == "direct" for p in pkgs)
    assert next(p for p in pkgs if p.name == "urllib3").line == 4


def test_requirements_pip_compile_via_gives_paths():
    pkgs = {p.name: p for p in parse_file(FX / "reqvia/requirements.txt")}
    assert pkgs["flask"].relation == "direct"
    assert pkgs["werkzeug"].relation == "direct"  # via -r and via flask
    assert pkgs["markupsafe"].relation == "transitive"
    assert pkgs["markupsafe"].path == ["flask", "jinja2", "markupsafe"]


def test_poetry_uses_pyproject_for_direct():
    pkgs = {p.name: p for p in parse_file(FX / "poetry/poetry.lock")}
    assert pkgs["requests"].relation == "direct"
    assert pkgs["PyYAML"].relation == "direct"  # dev group counts
    assert pkgs["urllib3"].relation == "transitive"
    assert pkgs["urllib3"].path == ["requests", "urllib3"]
    assert pkgs["urllib3"].version == "1.23"


def test_uv_skips_project_and_tracks_extras():
    pkgs = {p.name: p for p in parse_file(FX / "uv/uv.lock")}
    assert "demo" not in pkgs
    assert pkgs["jinja2"].relation == "direct"
    assert pkgs["pyyaml"].relation == "direct"  # optional extra of the project
    assert pkgs["markupsafe"].path == ["jinja2", "markupsafe"]


def test_pipfile_lock_sections():
    pkgs = {p.name: p for p in parse_file(FX / "pipfile/Pipfile.lock")}
    assert pkgs["requests"].relation == "direct"
    assert pkgs["urllib3"].relation == "transitive"
    assert pkgs["pytest"].dev and pkgs["pytest"].version == "3.0.0"
    assert pkgs["gitpkg"].version is None


def test_package_lock_v3_nested_resolution():
    pkgs = parse_file(FX / "npm3/package-lock.json")
    m = by_name(pkgs)
    assert m[("minimist", "0.0.8")].path == ["mkdirp", "minimist"]
    assert m[("minimist", "0.0.8")].relation == "transitive"
    assert m[("minimist", "1.2.0")].path == ["@babel/core", "minimist"]
    assert m[("@babel/core", "7.0.0")].dev
    assert m[("lodash", "4.17.15")].relation == "direct"
    assert m[("minimist", "1.2.0")].line == 16


def test_package_lock_v2():
    m = by_name(parse_file(FX / "npm2/package-lock.json"))
    assert m[("qs", "6.5.1")].path == ["express", "qs"]


def test_package_lock_v1_rejected():
    with pytest.raises(LockfileError):
        parse_package_lock('{"lockfileVersion": 1, "dependencies": {}}')


def test_pnpm_v6():
    m = by_name(parse_file(FX / "pnpm6/pnpm-lock.yaml"))
    assert m[("express", "4.16.0")].relation == "direct"
    assert not m[("express", "4.16.0")].dev
    assert m[("qs", "6.5.1")].path == ["express", "qs"]
    assert m[("@types/node", "18.0.0")].dev


def test_pnpm_v9_snapshots_and_peer_suffix():
    m = by_name(parse_file(FX / "pnpm9/pnpm-lock.yaml"))
    assert set(m) == {("react-dom", "16.0.0"), ("react", "16.0.0"), ("loose-envify", "1.4.0")}
    assert m[("loose-envify", "1.4.0")].relation == "transitive"


def test_yarn_v1():
    m = by_name(parse_file(FX / "yarn/yarn.lock"))
    assert m[("lodash", "4.17.11")].relation == "direct"
    assert m[("@scope/pkg", "1.0.2")].relation == "direct"
    assert m[("minimist", "1.2.0")].path == ["@scope/pkg", "minimist"]


def test_yarn_berry_rejected():
    with pytest.raises(LockfileError):
        parse_yarn('__metadata:\n  version: 6\n"a@npm:1": \n  version: 1.0.0\n')


def test_mini_yaml_subset():
    doc = mini_yaml.load(
        "a: 1\n'b:c': \"two\"  # comment\nlist:\n  - x\n  - 'y'\nnested:\n  k: {flow: map}\n  empty:\n"
        "block: |\n  text\n  more\nz: end\n"
    )
    assert doc == {
        "a": "1",
        "b:c": "two",
        "list": ["x", "y"],
        "nested": {"k": "{flow: map}", "empty": None},
        "block": "",
        "z": "end",
    }
