"""Reachability HINT for Python projects.

This greps the project's own .py files for `import x` / `from x import y`.
It is NOT call-graph reachability: an import does not mean the vulnerable
function is called, and a missing import does not prove it never runs
(plugins, entry points, dynamic imports and transitive use all slip past).
"""

from __future__ import annotations

import re
from pathlib import Path

from .matching import normalize_name
from .models import Package
from .parsers import SKIP_DIRS

NOTE = "heuristic: grep of the project's own imports, not call-graph reachability"

# Distributions whose import name differs from the PyPI name.
IMPORT_NAMES = {
    "pyyaml": ["yaml"],
    "beautifulsoup4": ["bs4"],
    "pillow": ["PIL"],
    "scikit-learn": ["sklearn"],
    "python-dateutil": ["dateutil"],
    "opencv-python": ["cv2"],
    "opencv-python-headless": ["cv2"],
    "protobuf": ["google.protobuf"],
    "attrs": ["attr", "attrs"],
    "pyjwt": ["jwt"],
    "pycryptodome": ["Crypto"],
    "pycryptodomex": ["Cryptodome"],
    "python-jose": ["jose"],
    "pyopenssl": ["OpenSSL"],
    "msgpack-python": ["msgpack"],
    "python-multipart": ["multipart"],
    "setuptools": ["setuptools", "pkg_resources"],
    "typing-extensions": ["typing_extensions"],
    "markupsafe": ["markupsafe"],
    "jinja2": ["jinja2"],
    "werkzeug": ["werkzeug"],
    "python-dotenv": ["dotenv"],
    "pyserial": ["serial"],
    "pymysql": ["pymysql"],
    "psycopg2-binary": ["psycopg2"],
    "google-cloud-storage": ["google.cloud.storage"],
}

_IMPORT = re.compile(r"^\s*import\s+([\w., ]+)")
_FROM = re.compile(r"^\s*from\s+([\w.]+)\s+import\b")
MAX_FILES = 5000


def collect_imports(root: Path) -> set[str]:
    """Dotted module names imported anywhere under root (plus every prefix)."""
    found: set[str] = set()
    count = 0
    for py in root.rglob("*.py"):
        if any(part in SKIP_DIRS or part.startswith(".") for part in py.relative_to(root).parts[:-1]):
            continue
        count += 1
        if count > MAX_FILES:
            break
        try:
            text = py.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line in text.splitlines():
            names: list[str] = []
            if m := _FROM.match(line):
                names = [m.group(1)]
            elif m := _IMPORT.match(line):
                names = [part.strip().split(" as ")[0].strip() for part in m.group(1).split(",")]
            for n in names:
                bits = n.split(".")
                for i in range(1, len(bits) + 1):
                    found.add(".".join(bits[:i]))
    return found


def import_names(dist: str) -> list[str]:
    key = normalize_name("PyPI", dist)
    return IMPORT_NAMES.get(key, [key.replace("-", "_")])


def label(pkg: Package, imported: set[str]) -> str:
    if pkg.ecosystem != "PyPI":
        return "n/a"
    lowered = {i.lower() for i in imported}
    if any(name.lower() in lowered for name in import_names(pkg.name)):
        return "imported directly"
    if pkg.relation == "transitive":
        return "only transitive"
    return "not imported"
