"""NuGet: the SHA-512 of a version's package (a lockfile's content hash) and both versions' dependency groups, from the feed's
v3 service index and registration. The hash is computed from the package itself, read from the feed with the feed's
credential: a private feed has no public catalogue to read it from."""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import re
import urllib.parse
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
MOST_PACKAGE = 256 << 20


class NugetBuilder(RunnerBuilder):
    ecosystem = "nuget"

    def document(self, url: str) -> dict[str, Any]:
        raw = self.read(url)
        if raw[:2] == b"\x1f\x8b":
            raw = gzip.GzipFile(fileobj=io.BytesIO(raw)).read(32 << 20)
        return self._json(raw)

    def _json(self, raw: bytes) -> dict[str, Any]:
        import json

        try:
            document = json.loads(raw)
        except ValueError:
            raise BuildRefused(
                f"{self.registry.host} answered with something that is not JSON"
            ) from None
        if not isinstance(document, dict):
            raise BuildRefused(
                f"{self.registry.host} answered with something that is not a JSON object"
            )
        return document

    def own(self, url: Any) -> str:
        """An address the feed's own documents give, kept only when it is on the feed's host."""
        text = str(url or "")
        if urllib.parse.urlsplit(text).netloc.lower() != self.registry.host or not text.startswith(
            "https://"
        ):
            raise BuildRefused(f"the feed's document points outside {self.registry.host}")
        return text

    def registration(self) -> str:
        base = self.registry.base
        index = self.document(base if base.endswith("index.json") else f"{base}/index.json")
        kinds = [
            r
            for r in index.get("resources") or []
            if isinstance(r, dict) and str(r.get("@type", "")).startswith("RegistrationsBaseUrl")
        ]
        kinds.sort(
            key=lambda r: (
                "semver2" not in str(r.get("@type", "")).lower()
                and "3.6.0" not in str(r.get("@type", ""))
            )
        )
        if not kinds:
            raise BuildRefused(f"{self.registry.host} publishes no registration resource")
        return self.own(kinds[0].get("@id")).rstrip("/")

    @staticmethod
    def lowest(text: str) -> str:
        """The lower bound a NuGet range names: `[1.0,2.0)` is 1.0, `(1.0]` is 1.0."""
        if text.startswith(("[", "(")):
            text = text[1:].lstrip()
        text = text.split(",", 1)[0].rstrip()
        if text.endswith(("]", ")")):
            text = text[:-1].rstrip()
        return text

    def versions(self, name: str) -> dict[str, Any]:
        if not NAME.match(name):
            raise BuildRefused("not a NuGet package id")
        root = self.registration()
        index = self.document(f"{root}/{urllib.parse.quote(name.lower(), safe='')}/index.json")
        out: dict[str, Any] = {}
        for page in (index.get("items") or [])[:50]:
            if not isinstance(page, dict):
                continue
            items = page.get("items")
            if items is None and page.get("@id"):
                items = self.document(self.own(page["@id"])).get("items")
            for leaf in items or []:
                entry = leaf.get("catalogEntry") if isinstance(leaf, dict) else None
                if not isinstance(entry, dict) or entry.get("listed") is False:
                    continue
                content = leaf.get("packageContent") or entry.get("packageContent")
                if not content:
                    continue
                dependencies = []
                for group in entry.get("dependencyGroups") or []:
                    for dependency in (
                        (group.get("dependencies") or []) if isinstance(group, dict) else []
                    ):
                        lowest = self.lowest(str(dependency.get("range", "")))
                        dependencies.append(
                            f"{group.get('targetFramework', '')}|{dependency.get('id')}:{lowest}"
                        )
                out[str(entry.get("version"))] = {
                    "content": str(content),
                    "dependencies": sorted(dependencies),
                }
        return out

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        package = self.read(self.own(found[target]["content"]), "application/octet-stream")
        if len(package) > MOST_PACKAGE:
            raise BuildRefused("the package is larger than a fix reads")
        digest = base64.b64encode(hashlib.sha512(package).digest()).decode()
        return {
            "content_hash": digest,
            "dependencies_from": (found.get(current) or {}).get("dependencies"),
            "dependencies_to": found[target]["dependencies"],
        }
