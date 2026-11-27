"""Terraform: a provider's versions (with the platforms each has) or a module's versions from a registry's v1 API, and for a
provider move the hashes a `.terraform.lock.hcl` entry holds for the version moved to: `zh:` for every platform's zip, from
the release's checksums file, and `h1:` (Go's directory hash of the zip's files) for the common platforms, from the zip
itself, read from the registry with the registry's credential. A module is pinned by version alone (an empty payload)."""

from __future__ import annotations

import base64
import hashlib
import io
import re
import urllib.parse
import zipfile
from typing import Any, ClassVar

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder

PART = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
VERSION = re.compile(r"^[0-9][0-9A-Za-z.+-]{0,63}$")
MOST_ZIP = 256 << 20


class TerraformBuilder(RunnerBuilder):
    ecosystem = "terraform"
    #: The platforms a lock entry gets an `h1:` hash for (the others get `zh:` hashes from the checksums file).
    PLATFORMS: ClassVar[tuple[tuple[str, str], ...]] = (
        ("linux", "amd64"),
        ("linux", "arm64"),
        ("darwin", "amd64"),
        ("darwin", "arm64"),
        ("windows", "amd64"),
    )

    def __init__(self, registry: Any) -> None:
        super().__init__(registry)
        self.package = ""

    def versions(self, name: str) -> dict[str, Any]:
        parts = name.split("/")
        if len(parts) not in (2, 3) or not all(PART.match(p) for p in parts):
            raise BuildRefused(
                "not a Terraform provider (namespace/type) or module (namespace/name/provider)"
            )
        self.package = name
        base = self.registry.base.rstrip("/")
        if len(parts) == 2:
            document = self.read_json(f"{base}/v1/providers/{name}/versions")
            out: dict[str, Any] = {}
            for entry in document.get("versions") or []:
                version = str(entry.get("version", "")) if isinstance(entry, dict) else ""
                if VERSION.match(version):
                    platforms = (
                        entry.get("platforms") if isinstance(entry.get("platforms"), list) else []
                    )
                    out[version] = [
                        (str(p.get("os")), str(p.get("arch")))
                        for p in platforms
                        if isinstance(p, dict)
                    ]
            return out
        document = self.read_json(f"{base}/v1/modules/{name}/versions")
        modules = document.get("modules") if isinstance(document.get("modules"), list) else []
        listed = (
            modules[0].get("versions") if modules and isinstance(modules[0], dict) else None
        ) or []
        return {
            str(v["version"]): None
            for v in listed
            if isinstance(v, dict) and VERSION.match(str(v.get("version", "")))
        }

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        if found[target] is None:
            return {}
        namespace, _, kind = self.package.partition("/")
        wanted = [p for p in self.PLATFORMS if p in [tuple(x) for x in found[target]]]
        if not wanted:
            raise BuildRefused("the release has none of the platforms a lock entry is hashed for")
        base = f"{self.registry.base.rstrip('/')}/v1/providers/{namespace}/{kind}/{target}/download"
        documents = {p: self.read_json(f"{base}/{p[0]}/{p[1]}") for p in wanted}
        sums_url = str(documents[wanted[0]].get("shasums_url", ""))
        sums: dict[str, str] = {}
        for line in (
            self.read(self.own(sums_url), "text/plain").decode("utf-8", "replace").splitlines()
        ):
            digest, _, filename = line.strip().partition("  ")
            if re.fullmatch(r"[0-9a-f]{64}", digest) and filename.endswith(".zip"):
                sums[filename] = digest
        hashes = {f"zh:{digest}" for digest in sums.values()}
        for os_name, arch in wanted:
            filename = f"terraform-provider-{kind}_{target}_{os_name}_{arch}.zip"
            document = documents[(os_name, arch)]
            if sums.get(filename) != document.get("shasum"):
                raise BuildRefused("the registry's download does not match the release's checksums")
            archive = self.read(self.own(str(document.get("download_url", ""))), "application/zip")
            if len(archive) > MOST_ZIP or hashlib.sha256(archive).hexdigest() != sums[filename]:
                raise BuildRefused("the downloaded provider does not match its checksum")
            hashes.add(self.dir_hash(archive))
        return {"hashes": sorted(hashes)}

    def own(self, url: str) -> str:
        """An address in the registry's answer, kept to the registry's own host (a relative one is read on it)."""
        parts = urllib.parse.urlsplit(url)
        site = urllib.parse.urlsplit(self.registry.base)
        if parts.scheme or parts.netloc:
            if (
                parts.scheme != "https"
                or parts.netloc.lower() != site.netloc.lower()
                or parts.fragment
            ):
                raise BuildRefused("the registry's answer points at another host")
            return url
        if not url.startswith("/") or ".." in url.split("?")[0].split("/"):
            raise BuildRefused("the registry's answer holds an address that is not on the registry")
        return f"{site.scheme}://{site.netloc}{url}"

    @staticmethod
    def dir_hash(archive: bytes) -> str:
        """`h1:` of a zip: the SHA-256 of the sorted lines `<sha256 of file>  <name>` of its files (Go's dirhash)."""
        try:
            with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
                names = sorted(n for n in zipped.namelist() if not n.endswith("/"))
                lines = []
                for member in names:
                    if "\n" in member:
                        raise BuildRefused("a file name in the provider holds a newline")
                    lines.append(f"{hashlib.sha256(zipped.read(member)).hexdigest()}  {member}\n")
        except (zipfile.BadZipFile, KeyError, RuntimeError):
            raise BuildRefused("the provider archive could not be read") from None
        return "h1:" + base64.b64encode(hashlib.sha256("".join(lines).encode()).digest()).decode()
