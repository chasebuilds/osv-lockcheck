"""Tiny demo app so the reachability hint has something to grep."""

import requests
import yaml
from jinja2 import Template


def render(url: str) -> str:
    data = yaml.safe_load(requests.get(url, timeout=5).text)
    return Template("{{ d }}").render(d=data)
