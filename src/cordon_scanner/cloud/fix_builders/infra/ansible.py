"""Ansible: the versions a Galaxy server (Galaxy NG, Automation Hub) lists for a collection, from its v3 API, paged (up to 20
pages of 100; a next link must stay on the server and on the same collection). A `requirements.yml` carries no checksum,
so the payload is empty."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder

NAME = re.compile(r"^[a-z0-9_]{1,100}\.[a-z0-9_]{1,100}$")
VERSION = re.compile(r"^[0-9][0-9A-Za-z.+-]{0,63}$")
INDEX = "/api/v3/plugin/ansible/content/published/collections/index"


class AnsibleBuilder(RunnerBuilder):
    ecosystem = "ansible"

    def versions(self, name: str) -> dict[str, Any]:
        if not NAME.match(name):
            raise BuildRefused("not a Galaxy collection name (namespace.name)")
        namespace, _, short = name.partition(".")
        site = urllib.parse.urlsplit(self.registry.base)
        origin = f"{site.scheme}://{site.netloc}"
        listing = f"{INDEX}/{namespace}/{short}/versions/"
        url = f"{origin}{listing}?limit=100"
        out: dict[str, Any] = {}
        for _page in range(20):
            document = self.read_json(url)
            for entry in document.get("data") or []:
                version = str(entry.get("version", "")) if isinstance(entry, dict) else ""
                if VERSION.match(version):
                    out[version] = None
            following = (document.get("links") or {}).get("next")
            if not following:
                return out
            link = urllib.parse.urlsplit(str(following))
            if link.scheme or link.netloc or not link.path.startswith(listing):
                raise BuildRefused("the server pointed the listing at another collection")
            url = f"{origin}{following}"
        return out

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        return {}
