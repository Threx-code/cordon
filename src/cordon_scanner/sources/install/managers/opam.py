"""opam (`opam install`, `opam upgrade`, `opam reinstall`): every package the project's lock pins, fetched from its source address and
held to the checksum the package's opam file carries, scanned before opam builds it.

opam builds a package as soon as it has fetched it: its `build` and `install` commands run. The project's `<name>.opam.locked`
pins each dependency to an exact version (`"name" {= "version"}`); the repository's opam file for that version
(`packages/<name>/<name>.<version>/opam`) names the source (`url { src ... checksum [...] }`) and its sha256. Cordon reads the
opam file from the repository opam itself reads (`$OPAM_REPOSITORY`, else `~/.opam/repo/default`), fetches each source,
holds it to its sha256, scans it, and places the scanned bytes in opam's download cache under their checksum, where opam
finds them: opam checks the same checksum, so what it builds is what Cordon scanned. A dependency pinned by a git commit,
and one whose opam file carries no sha256, are refused (nothing pins their bytes); a project with no lock is refused."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.sources.install.plan import InstallPlan, InstallRefused, PackageFile

if TYPE_CHECKING:
    from collections.abc import Sequence


class OpamPlanner:
    LOADS: ClassVar[frozenset[str]] = frozenset({"install", "upgrade", "reinstall"})
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$")
    VERSION: ClassVar[re.Pattern[str]] = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+~_-]{0,63}$")
    PIN: ClassVar[re.Pattern[str]] = re.compile(r'"([^"/\s]+)"\s+"([^"]+)"')
    SHA256: ClassVar[re.Pattern[str]] = re.compile(r"^sha256=([0-9a-f]{64})$")

    @classmethod
    def installs(cls, args: Sequence[str]) -> bool:
        words = [a for a in args if not a.startswith("-")]
        return (
            bool(words)
            and words[0] in cls.LOADS
            and "--help" not in args
            and "--show-actions" not in args
        )

    @staticmethod
    def repository() -> Path:
        return Path(os.environ.get("OPAM_REPOSITORY") or Path.home() / ".opam" / "repo" / "default")

    @staticmethod
    def cache() -> Path:
        """opam's download cache: `$OPAMROOT/download-cache`, `~/.opam` by default."""
        return Path(os.environ.get("OPAMROOT") or Path.home() / ".opam") / "download-cache"

    @classmethod
    def lock(cls, project: Path) -> Path:
        found = sorted(project.glob("*.opam.locked"))
        if not found:
            raise InstallRefused(
                "no <name>.opam.locked here: opam builds each package as it fetches it, so Cordon checks the packages a lock "
                "pins. Create one where you trust the dependencies (`opam lock`), then run this again"
            )
        return found[0]

    @classmethod
    def block(cls, text: str, key: str) -> str:
        """The bracketed list of a top-level field (`depends: [ ... ]`), without its comments."""
        match = re.search(rf"(?ms)^{re.escape(key)}:\s*\[(.*?)^\]", text)
        return re.sub(r"(?m)^\s*#.*$", "", match.group(1)) if match else ""

    @classmethod
    def pins(cls, text: str) -> dict[str, str]:
        """`name.version -> address` of the lock's `pin-depends`; a pin by git is refused (nothing pins its bytes)."""
        out: dict[str, str] = {}
        for name, address in cls.PIN.findall(cls.block(text, "pin-depends")):
            if address.startswith(("git+", "git://")) or address.split("#")[0].endswith(".git"):
                raise InstallRefused(
                    f"{name} is pinned to a git source in the lock: Cordon checks packages by the checksum their opam file "
                    "carries, and nothing pins the bytes of a git pin"
                )
            out[name] = address
        return out

    @classmethod
    def packages(cls, text: str) -> list[tuple[str, str]]:
        """Every `(name, version)` the lock pins exactly."""
        out: list[tuple[str, str]] = []
        for name, version in re.findall(
            r'"([^"]+)"\s*\{[^}]{0,300}?=\s*"([^"]+)"', cls.block(text, "depends")
        ):
            if not (cls.NAME.match(name) and cls.VERSION.match(version)):
                raise InstallRefused(f"the lock names a package opam does not: {name!r}")
            out.append((name, version))
        return out

    @classmethod
    def source(
        cls, repository: Path, name: str, version: str, pinned: str | None = None
    ) -> PackageFile | None:
        """The package's source as its opam file in the repository names it, or None for a package with no `url` (the
        compiler's virtual `base-*` packages)."""
        path = repository / "packages" / name / f"{name}.{version}" / "opam"
        if not path.is_file() and name.startswith("base-") and version.startswith("base"):
            return None  # the compiler's own packages live in the switch, not the repository
        if not path.is_file():
            raise InstallRefused(
                f"the repository {repository} has no opam file for {name}.{version}: run `opam update`"
            )
        text = path.read_text(encoding="utf-8", errors="replace")
        block = re.search(r"(?ms)^url\s*\{(.*?)^\}", text)
        if block is None:
            return None
        src = re.search(r'src:\s*"([^"]+)"', block.group(1))
        sums = re.search(r"checksum:\s*\[(.*?)\]", block.group(1), re.DOTALL)
        if src is None or sums is None:
            raise InstallRefused(
                f"{name}.{version}: the opam file's url section has no source or checksum"
            )
        if not src.group(1).startswith("https://"):
            raise InstallRefused(
                f"{name}.{version} is fetched from {src.group(1)[:60]!r}: not an https address"
            )
        if pinned is not None and pinned != src.group(1):
            raise InstallRefused(
                f"{name}.{version} is pinned to {pinned[:80]!r}, not the source its opam file names: Cordon cannot hold "
                "that address to a checksum"
            )
        for entry in re.findall(r'"([^"]+)"', sums.group(1)):
            found = cls.SHA256.match(entry)
            if found:
                return PackageFile(
                    "opam",
                    name,
                    version,
                    src.group(1),
                    "sha256",
                    bytes.fromhex(found.group(1)),
                    separator=".",
                )
        raise InstallRefused(f"{name}.{version} has no sha256 in its opam file")

    @classmethod
    def plan(cls, project: Path, repository: Path | None = None) -> InstallPlan:
        text = cls.lock(project).read_text(encoding="utf-8", errors="replace")
        root = repository or cls.repository()
        pinned = cls.pins(text)
        files = [
            f
            for name, version in cls.packages(text)
            if (f := cls.source(root, name, version, pinned.get(f"{name}.{version}"))) is not None
        ]
        return InstallPlan("opam", files)

    @staticmethod
    def seed(files: Sequence[PackageFile], scanned: Path, cache: Path) -> None:
        """The scanned bytes into opam's download cache under their sha256, which opam looks in before it fetches."""
        for file in files:
            digest = file.digest.hex()
            target = cache / "sha256" / digest[:2] / digest
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((scanned / file.filename).read_bytes())


__all__ = ["OpamPlanner"]
