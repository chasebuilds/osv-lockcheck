from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class Package:
    ecosystem: str  # "PyPI" or "npm"
    name: str
    version: str | None  # None when the lockfile does not pin it
    relation: str = "unknown"  # direct | transitive | unknown
    path: list[str] = field(default_factory=list)  # root-first dependency chain
    source: str = ""  # lockfile path, relative to the scan root
    line: int = 1
    dev: bool = False

    @property
    def pinned(self) -> bool:
        return self.version is not None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Finding:
    package: Package
    id: str  # preferred id of the alias group
    ids: list[str]  # every raw OSV id that matched (before alias grouping)
    aliases: list[str]
    summary: str
    severity: str  # CRITICAL/HIGH/MEDIUM/LOW/UNRATED
    cvss: float | None
    fixed: list[str]
    last_affected: list[str]
    kev: bool = False
    kev_date: str | None = None
    ransomware: bool = False
    epss: float | None = None
    epss_pct: float | None = None
    tier: str = "REST"
    reach: str = "n/a"
    upgrade: str | None = None  # minimal version that clears every finding for this package

    @property
    def cves(self) -> list[str]:
        return sorted({a for a in [self.id, *self.aliases] if a.startswith("CVE-")})

    def to_dict(self) -> dict:
        d = asdict(self)
        d["cves"] = self.cves
        return d
