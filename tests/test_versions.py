"""Property tests for the comparators, using seeded random generation (no extra deps)."""

import functools
import random

import pytest
from packaging.version import Version

from osv_lockcheck.versions import SemVer, try_parse

N = 600


def gen_semver(rng: random.Random) -> str:
    core = ".".join(str(rng.choice([0, 1, 2, 10, rng.randint(0, 30)])) for _ in range(3))
    if rng.random() < 0.4:
        ids = [rng.choice(["alpha", "beta", "rc", "0", "1", "2", "11", "x-y"]) for _ in range(rng.randint(1, 3))]
        core += "-" + ".".join(ids)
    if rng.random() < 0.2:
        core += "+build." + str(rng.randint(0, 9))
    return core


def ref_key(text: str):
    """Independent reference ordering for semver 2.0, built from tuples."""
    main, _, _build = text.partition("+")
    core, _, pre = main.partition("-")
    nums = tuple(int(x) for x in core.split("."))
    if not pre:
        return (nums, 1, ())
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return (nums, 0, ids)


def gen_pep440(rng: random.Random) -> str:
    s = ".".join(str(rng.randint(0, 12)) for _ in range(rng.randint(1, 3)))
    r = rng.random()
    if r < 0.2:
        s += rng.choice(["a", "b", "rc"]) + str(rng.randint(0, 3))
    elif r < 0.3:
        s += f".post{rng.randint(0, 2)}"
    elif r < 0.4:
        s += f".dev{rng.randint(0, 2)}"
    if rng.random() < 0.1:
        s = f"{rng.randint(1, 2)}!" + s
    return s


@pytest.fixture
def rng():
    return random.Random(1234)


def test_semver_matches_reference_order(rng):
    for _ in range(N):
        a, b = gen_semver(rng), gen_semver(rng)
        ka, kb = ref_key(a), ref_key(b)
        va, vb = SemVer(a), SemVer(b)
        assert (va < vb) == (ka < kb), (a, b)
        assert (va == vb) == (ka == kb), (a, b)


def test_semver_total_order_properties(rng):
    vals = [SemVer(gen_semver(rng)) for _ in range(120)]
    for a in vals:
        assert not a < a
        for b in vals:
            assert (a < b) + (b < a) + (a == b) == 1  # trichotomy
    for _ in range(N):
        a, b, c = rng.sample(vals, 3)
        if a < b and b < c:
            assert a < c  # transitivity


def test_semver_sort_is_consistent(rng):
    texts = [gen_semver(rng) for _ in range(200)]
    ours = sorted(texts, key=SemVer)
    ref = sorted(texts, key=ref_key)
    assert [ref_key(t) for t in ours] == [ref_key(t) for t in ref]


def test_semver_known_cases():
    chain = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.1",
        "1.1.0",
        "2.0.0",
    ]
    for lo, hi in zip(chain, chain[1:]):
        assert SemVer(lo) < SemVer(hi)
    assert SemVer("1.0.0+a") == SemVer("1.0.0+b")
    assert SemVer("v1.2") == SemVer("1.2.0")
    with pytest.raises(ValueError):
        SemVer("not.a.version")


def test_pep440_comparator_properties(rng):
    vals = [try_parse("PyPI", gen_pep440(rng)) for _ in range(150)]
    assert all(v is not None for v in vals)
    for _ in range(N):
        a, b, c = rng.sample(vals, 3)
        assert (a < b) + (b < a) + (a == b) == 1
        if a < b and b < c:
            assert a < c
        assert (a <= b) == (not b < a)


def test_pep440_known_cases():
    chain = ["1.0.dev0", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.0.1", "1!0.1"]
    vals = [try_parse("PyPI", v) for v in chain]
    assert vals == sorted(vals)
    assert try_parse("PyPI", "1.0") == try_parse("PyPI", "1.0.0")
    assert try_parse("PyPI", "garbage-version") is None


def test_pep440_sorting_matches_packaging(rng):
    texts = [gen_pep440(rng) for _ in range(200)]
    cmp = functools.cmp_to_key(
        lambda x, y: (try_parse("PyPI", x) > try_parse("PyPI", y)) - (try_parse("PyPI", x) < try_parse("PyPI", y))
    )
    assert [Version(t) for t in sorted(texts, key=cmp)] == sorted(Version(t) for t in texts)
