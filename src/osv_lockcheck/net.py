"""Small stdlib HTTP helpers with retries. Nothing here runs during tests."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import __version__

UA = f"osv-lockcheck/{__version__} (+https://github.com/chasebuilds/osv-lockcheck)"


def _request(url: str, data: bytes | None = None, method: str | None = None) -> urllib.request.Request:
    headers = {"User-Agent": UA}
    if data is not None:
        headers["Content-Type"] = "application/json"
    return urllib.request.Request(url, data=data, headers=headers, method=method)


def open_url(url: str, data: bytes | None = None, method: str | None = None, tries: int = 4, timeout: int = 60):
    for attempt in range(tries):
        try:
            return urllib.request.urlopen(_request(url, data, method), timeout=timeout)
        except urllib.error.HTTPError as exc:
            if exc.code not in (429, 500, 502, 503, 504) or attempt == tries - 1:
                raise
        except urllib.error.URLError:
            if attempt == tries - 1:
                raise
        time.sleep(2**attempt)
    raise RuntimeError("unreachable")


def content_length(url: str) -> int | None:
    try:
        with open_url(url, method="HEAD") as r:
            v = r.headers.get("Content-Length")
            return int(v) if v else None
    except (urllib.error.URLError, ValueError):
        return None


def download(url: str, dest: Path, chunk: int = 1 << 20) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    with open_url(url, timeout=300) as r, open(tmp, "wb") as fh:
        while True:
            block = r.read(chunk)
            if not block:
                break
            fh.write(block)
    tmp.replace(dest)


def get_json(url: str):
    with open_url(url) as r:
        return json.load(r)


def post_json(url: str, payload: dict):
    body = json.dumps(payload).encode()
    with open_url(url, data=body, method="POST") as r:
        return json.load(r)
