"""--online mode: the keyless OSV API (querybatch + per-vuln fetch)."""

from __future__ import annotations

import time

from . import net
from .models import Package

QUERYBATCH = "https://api.osv.dev/v1/querybatch"
QUERY = "https://api.osv.dev/v1/query"
VULN = "https://api.osv.dev/v1/vulns/{id}"
BATCH = 500
PAUSE = 0.25


def query_ids(pkgs: list[Package]) -> list[list[str]]:
    """Vuln ids for each package, in input order. Batched and paced."""
    results: list[list[str]] = []
    for i in range(0, len(pkgs), BATCH):
        chunk = pkgs[i : i + BATCH]
        queries = [{"package": {"ecosystem": p.ecosystem, "name": p.name}, "version": p.version} for p in chunk]
        resp = net.post_json(QUERYBATCH, {"queries": queries})
        for q, res in zip(queries, resp.get("results", [])):
            ids = [v["id"] for v in res.get("vulns", [])]
            token = res.get("next_page_token")
            while token:
                time.sleep(PAUSE)
                page = net.post_json(QUERY, {**q, "page_token": token})
                ids += [v["id"] for v in page.get("vulns", [])]
                token = page.get("next_page_token")
            results.append(ids)
        time.sleep(PAUSE)
    return results


class VulnCache:
    def __init__(self) -> None:
        self._cache: dict[str, dict] = {}

    def get(self, vid: str) -> dict:
        if vid not in self._cache:
            self._cache[vid] = net.get_json(VULN.format(id=vid))
            time.sleep(0.05)
        return self._cache[vid]
