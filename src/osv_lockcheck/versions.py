"""Version parsing and comparison.

PEP 440 comes from `packaging` (the only runtime dependency). npm semver is
implemented here, following semver 2.0.0 precedence rules.
"""

from __future__ import annotations

import re
from functools import total_ordering

from packaging.version import InvalidVersion, Version

_SEMVER = re.compile(
    r"^\s*[v=]*\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?"
    r"(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?\s*$"
)


@total_ordering
class SemVer:
    """npm-style semantic version. Build metadata is ignored for ordering."""

    __slots__ = ("major", "minor", "patch", "pre", "build")

    def __init__(self, text: str):
        m = _SEMVER.match(text)
        if not m:
            raise ValueError(f"invalid semver: {text!r}")
        self.major, self.minor, self.patch = (int(g or 0) for g in m.group(1, 2, 3))
        pre = m.group(4)
        self.pre: tuple[int | str, ...] = tuple(int(p) if p.isdigit() else p for p in pre.split(".")) if pre else ()
        self.build = m.group(5) or ""

    def _core(self) -> tuple[int, int, int]:
        return (self.major, self.minor, self.patch)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return self._core() == other._core() and self.pre == other.pre

    def __hash__(self) -> int:
        return hash((self._core(), self.pre))

    def __lt__(self, other: SemVer) -> bool:
        if self._core() != other._core():
            return self._core() < other._core()
        # A release outranks any prerelease of the same core version.
        if not self.pre or not other.pre:
            return bool(self.pre) and not other.pre
        for a, b in zip(self.pre, other.pre):
            if a == b:
                continue
            a_num, b_num = isinstance(a, int), isinstance(b, int)
            if a_num and b_num:
                return a < b
            if a_num != b_num:
                return a_num  # numeric identifiers sort before alphanumeric ones
            return str(a) < str(b)
        return len(self.pre) < len(other.pre)

    def __repr__(self) -> str:
        s = f"{self.major}.{self.minor}.{self.patch}"
        if self.pre:
            s += "-" + ".".join(str(p) for p in self.pre)
        return f"SemVer({s!r})"


def parse_pep440(text: str) -> Version:
    return Version(text)


def parse_version(ecosystem: str, text: str, range_type: str = "ECOSYSTEM"):
    """Return a comparable version object, or raise ValueError."""
    if range_type == "SEMVER" or ecosystem == "npm":
        return SemVer(text)
    if ecosystem == "PyPI":
        try:
            return Version(text)
        except InvalidVersion as exc:
            raise ValueError(str(exc)) from exc
    raise ValueError(f"unsupported ecosystem {ecosystem!r}")


def try_parse(ecosystem: str, text: str, range_type: str = "ECOSYSTEM"):
    try:
        return parse_version(ecosystem, text, range_type)
    except ValueError:
        if range_type == "SEMVER" and ecosystem == "PyPI":
            return try_parse(ecosystem, text)
        return None


def versions_equal(ecosystem: str, a: str, b: str) -> bool:
    va, vb = try_parse(ecosystem, a), try_parse(ecosystem, b)
    if va is None or vb is None:
        return a.strip() == b.strip()
    return va == vb
