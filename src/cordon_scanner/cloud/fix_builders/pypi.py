"""PyPI: the sha256 of every file of a version, from the registry's JSON simple index (PEP 691). A registry that serves only
the HTML index is refused with that reason."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_!-]{0,63}$")


class PypiBuilder(RunnerBuilder):
    ecosystem = "pypi"

    @staticmethod
    def version_of(filename: str, name: str) -> str | None:
        """The version a wheel or an sdist file name carries."""
        stem = (
            re.sub(r"(\.tar\.gz|\.zip|\.tar\.bz2)$", "", filename)
            if not filename.endswith(".whl")
            else filename
        )
        if filename.endswith(".whl"):
            parts = stem.split("-")
            return parts[1] if len(parts) >= 5 else None
        head, _, version = stem.rpartition("-")
        same = re.sub(r"[-_.]+", "-", head).lower() == re.sub(r"[-_.]+", "-", name).lower()
        return version if same and VERSION.match(version) else None

    def versions(self, name: str) -> dict[str, Any]:
        if len(name) > 255 or not NAME.match(name):
            raise BuildRefused("not a Python package name")
        normalised = re.sub(r"[-_.]+", "-", name).lower()
        document = self.read_json(
            f"{self.registry.base}/simple/{urllib.parse.quote(normalised)}/",
            "application/vnd.pypi.simple.v1+json",
        )
        if not isinstance(document.get("files"), list):
            raise BuildRefused(f"{self.registry.host} did not answer with the JSON simple index")
        out: dict[str, list[str]] = {}
        for entry in document["files"]:
            if not isinstance(entry, dict) or entry.get("yanked"):
                continue
            version = self.version_of(str(entry.get("filename", "")), name)
            digest = (
                (entry.get("hashes") or {}).get("sha256")
                if isinstance(entry.get("hashes"), dict)
                else None
            )
            if version and isinstance(digest, str) and SHA256.match(digest):
                out.setdefault(version, []).append(digest)
        return out

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        return {"hashes": sorted(set(found[target]))}
