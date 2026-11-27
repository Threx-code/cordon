"""Gradle (`gradle build`, `gradle test`, ...): every artifact held to the sha256 in the project's dependency verification
metadata, scanned, and then Gradle run with verification strict.

Gradle resolves while it configures and runs: plugins and the build's own dependencies are fetched and, for a plugin, loaded
as soon as they arrive. So the resolve cannot be Gradle's. What Cordon checks is `gradle/verification-metadata.xml`, which
names every component and the sha256 of each of its files (`gradle.lockfile` pins versions and carries no hash, so it is
not enough). Each listed file is fetched from Maven Central, held to its sha256, and scanned before Gradle runs; Gradle then
runs with `--dependency-verification=strict`, which refuses any file whose bytes are not the ones listed, so what Gradle
loads is what Cordon scanned. A project with no such file, a component with no sha256, trusted artifacts (which Gradle does
not verify) and a plugin repository other than Maven Central are refused."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.sources.install.plan import InstallPlan, InstallRefused, PackageFile

if TYPE_CHECKING:
    from collections.abc import Sequence


class GradlePlanner:
    CENTRAL: ClassVar[str] = "https://repo.maven.apache.org/maven2"
    METADATA: ClassVar[str] = "gradle/verification-metadata.xml"
    MOST_BYTES: ClassVar[int] = 16 << 20
    SEGMENT: ClassVar[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,199}")
    FILE: ClassVar[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,255}")
    SHA256: ClassVar[re.Pattern[str]] = re.compile(r"[0-9a-f]{64}")
    #: Commands that resolve and fetch nothing.
    INERT: ClassVar[frozenset[str]] = frozenset(
        {
            "--version",
            "-v",
            "--help",
            "-h",
            "-?",
            "--stop",
            "--status",
            "help",
            "tasks",
            "wrapper",
            "init",
            "clean",
        }
    )
    NS: ClassVar[str] = "{https://schema.gradle.org/dependency-verification}"

    @classmethod
    def installs(cls, args: Sequence[str]) -> bool:
        return not cls.INERT & set(args) and any(not a.startswith("-") for a in args)

    @classmethod
    def strict(cls, args: Sequence[str]) -> list[str]:
        """The command line with verification strict; a person's own `--dependency-verification` (or `-F`) other than
        strict is refused, since it would let Gradle load bytes nobody scanned."""
        out = list(args)
        for index, arg in enumerate(out):
            value = None
            if arg.startswith("--dependency-verification="):
                value = arg.split("=", 1)[1]
            elif arg in ("--dependency-verification", "-F") and index + 1 < len(out):
                value = out[index + 1]
            elif arg.startswith("-F") and len(arg) > 2:
                value = arg[2:]
            if value is not None and value != "strict":
                raise InstallRefused(
                    f"--dependency-verification={value} lets Gradle load files nobody checked: "
                    "run with strict verification, which is what Cordon sets"
                )
        if any(a.startswith("--dependency-verification") or a == "-F" for a in out):
            return out
        return ["--dependency-verification=strict", *out]

    @classmethod
    def plan(cls, project: Path) -> InstallPlan:
        path = project / cls.METADATA
        if not path.is_file():
            raise InstallRefused(
                f"no {cls.METADATA} here: Cordon checks Gradle against the sha256 of every artifact that file lists "
                "(gradle.lockfile pins versions and carries no hash). Generate it where you trust the dependencies "
                "(`gradle --write-verification-metadata sha256 help`), then run this again"
            )
        if path.stat().st_size > cls.MOST_BYTES:
            raise InstallRefused(f"{cls.METADATA} is larger than Cordon reads")
        return InstallPlan("gradle", cls.files(path.read_text(encoding="utf-8", errors="replace")))

    @classmethod
    def files(cls, text: str) -> list[PackageFile]:
        if re.search(r"<!(?:DOCTYPE|ENTITY)", text, re.IGNORECASE):
            raise InstallRefused(
                f"{cls.METADATA} declares a DOCTYPE or an entity: Cordon does not read it"
            )
        try:
            root = ET.fromstring(text)  # noqa: S314 - no DTD, refused above
        except ET.ParseError:
            raise InstallRefused(f"{cls.METADATA} is not well-formed XML") from None
        if root.find(f"{cls.NS}configuration/{cls.NS}trusted-artifacts") is not None:
            raise InstallRefused(
                f"{cls.METADATA} lists trusted artifacts, which Gradle does not verify: Cordon cannot hold them to a hash"
            )
        out: list[PackageFile] = []
        for component in root.iterfind(f"{cls.NS}components/{cls.NS}component"):
            group, name, version = (component.get(k, "") for k in ("group", "name", "version"))
            if not (
                cls.SEGMENT.fullmatch(group)
                and cls.SEGMENT.fullmatch(name)
                and cls.SEGMENT.fullmatch(version)
            ):
                raise InstallRefused(
                    "a component in the verification metadata has a name Cordon cannot read"
                )
            for artifact in component.iterfind(f"{cls.NS}artifact"):
                out.append(cls.package_file(group, name, version, artifact))
        return out

    @classmethod
    def package_file(cls, group: str, name: str, version: str, artifact: ET.Element) -> PackageFile:
        filename = artifact.get("name", "")
        if not cls.FILE.fullmatch(filename) or ".." in filename:
            raise InstallRefused(f"{group}:{name}:{version} lists a file name Cordon cannot read")
        sums = [e.get("value", "") for e in artifact.iterfind(f"{cls.NS}sha256")]
        if len(sums) != 1 or not cls.SHA256.fullmatch(sums[0]):
            raise InstallRefused(
                f"{group}:{name}:{version} {filename} has no sha256 in the verification metadata"
            )
        relative = f"{group.replace('.', '/')}/{name}/{version}/{filename}"
        return PackageFile(
            "maven",
            f"{group}:{name}",
            version,
            f"{cls.CENTRAL}/{relative}",
            "sha256",
            bytes.fromhex(sums[0]),
            separator=":",
        )


__all__ = ["GradlePlanner"]
