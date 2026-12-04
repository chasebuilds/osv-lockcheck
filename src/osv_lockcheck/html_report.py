"""Self-contained frosted-glass HTML report (one file, data embedded)."""

from __future__ import annotations

import json
import time
from importlib import resources

from .scan import ScanResult


def render(res: ScanResult) -> str:
    data = res.to_dict()
    data["generated"] = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    blob = json.dumps(data, separators=(",", ":")).replace("</", "<\\/").replace("<!--", "<\\!--")
    template = resources.files("osv_lockcheck").joinpath("report_template.html").read_text(encoding="utf-8")
    return template.replace("__DATA__", blob, 1)
