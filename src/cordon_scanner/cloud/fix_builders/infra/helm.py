"""Helm: the versions a chart repository lists for a chart: from the repository's `index.yaml` (an https address, read with the
repository's credential) or, for an `oci://` repository, from the registry's tags of `<path>/<chart>`. A `Chart.lock` records
the chart's version and a digest computed from the files themselves, so the fix carries no values. The index is read as Helm
writes it (two-space indent, list items at the key's indent), never as general YAML."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused
from cordon_scanner.cloud.fix_builders.infra.oci import OciBuilder

NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")
VERSION = re.compile(r"^[0-9][0-9A-Za-z.+_-]{0,63}$")


class HelmBuilder(OciBuilder):
    ecosystem = "helm"

    def oci_repository(self, name: str) -> str | None:
        parts = urllib.parse.urlsplit(self.source)
        if parts.scheme != "oci":
            return None
        path = parts.path.strip("/")
        return f"{path}/{name}" if path else name

    def versions(self, name: str) -> dict[str, Any]:
        if not NAME.match(name):
            raise BuildRefused("not a chart name")
        repository = self.oci_repository(name)
        if repository is not None:
            return {t.replace("_", "+"): None for t in self.tags(repository) if VERSION.match(t)}
        index = self.read(
            f"{self.registry.base.rstrip('/')}/index.yaml", "application/x-yaml"
        ).decode("utf-8", "replace")
        return dict.fromkeys(self.index_versions(index, name))

    @staticmethod
    def index_versions(text: str, name: str) -> list[str]:
        if re.search(r"(?m)(?:^|[\s:\[,-])[&*][A-Za-z0-9_-]+", text):
            raise BuildRefused("the repository's index uses YAML anchors, which Helm never writes")
        found: list[str] = []
        entries = chart = False
        for line in text.splitlines():
            if re.match(r"^\S", line):
                entries = line.rstrip() == "entries:"
                chart = False
            elif entries and re.match(r"^  \S", line) and not line.startswith("  - "):
                chart = line.strip() in (f"{name}:", f'"{name}":', f"'{name}':")
            elif entries and chart:
                version = re.match(r"^    version:\s*[\"']?([^\"'\s#]+)[\"']?\s*$", line)
                if version and VERSION.match(version.group(1)):
                    found.append(version.group(1))
        if not found:
            raise BuildRefused("the repository does not list this chart")
        return found

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        return {}
