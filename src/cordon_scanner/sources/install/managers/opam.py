"""opam (`opam install`, `opam upgrade`, `opam reinstall`): every package the project's lock pins, fetched from its source address and
held to the checksum the package's opam file carries, scanned before opam builds it.

opam builds a package as soon as it has fetched it: its `build` and `install` commands run. The project's `<name>.opam.locked`
pins each dependency to an exact version (`"name" {= "version"}`); the repository's opam file for that version
(`packages/<name>/<name>.<version>/opam`) names the source (`url { src ... checksum [...] }`) and its sha256. Cordon reads the
opam file from the repository opam itself reads (`$OPAM_REPOSITORY`, else `~/.opam/repo/default`), fetches each source,
holds it to its sha256, scans it, and places the scanned bytes in opam's download cache under their checksum, where opam
finds them: opam checks the same checksum, so what it builds is what Cordon scanned. What else a package brings is checked the
same way: each `extra-source` is fetched and held to its sha256, and the files a package ships in the repository (`patches`,
`extra-files`) are scanned with it. A dependency pinned by a git commit, one whose opam file carries no sha256 or no `url`
section, a lock entry that is not pinned to one exact version, a `pin-depends` entry that `depends` does not list, a lock
that lists no packages, and a project with no lock are refused."""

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
    #: `= "version"` as a constraint of its own: not the `=` inside `>=`, `<=` or `!=`.
    EXACT: ClassVar[re.Pattern[str]] = re.compile(r'(?<![<>!])=\s*"([^"]+)"')
    ENTRY: ClassVar[re.Pattern[str]] = re.compile(r'\s*"([^"]+)"')
    BRACE: ClassVar[re.Pattern[str]] = re.compile(r"\s*\{")
    EXTRA_SOURCE: ClassVar[re.Pattern[str]] = re.compile(r'(?m)^extra-source\s+"([^"]+)"\s*\{')
    MOST_ENTRIES: ClassVar[int] = 5000

    @classmethod
    def installs(cls, args: Sequence[str]) -> bool:
        """Whether this command builds packages: its command word, wherever it sits among the options and their values
        (`opam --root x install a`), is one that does."""
        return (
            any(a in cls.LOADS for a in args)
            and "--help" not in args
            and "-h" not in args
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

    @staticmethod
    def closing(text: str, start: int, opener: str, closer: str) -> int:
        """Where the bracket opened just before `start` is closed, reading strings and `#` comments as opam does;
        -1 when it never is."""
        depth, index = 1, start
        while index < len(text):
            char = text[index]
            if char == '"':
                if text.startswith('"""', index):
                    end = text.find('"""', index + 3)
                    index = len(text) if end < 0 else end + 3
                    continue
                index += 1
                while index < len(text) and text[index] != '"':
                    index += 2 if text[index] == "\\" else 1
            elif char == "#":
                while index < len(text) and text[index] != "\n":
                    index += 1
            elif char == opener:
                depth += 1
            elif char == closer:
                depth -= 1
                if depth == 0:
                    return index
            index += 1
        return -1

    @staticmethod
    def uncommented(text: str) -> str:
        """The text without its `#` comments; a `#` inside a string (an address's fragment) is not one."""
        out: list[str] = []
        index = 0
        while index < len(text):
            char = text[index]
            if char == '"':
                end = index + 1
                while end < len(text) and text[end] != '"':
                    end += 2 if text[end] == "\\" else 1
                out.append(text[index : end + 1])
                index = end + 1
            elif char == "#":
                while index < len(text) and text[index] != "\n":
                    index += 1
            else:
                out.append(char)
                index += 1
        return "".join(out)

    @classmethod
    def block(cls, text: str, key: str) -> str:
        """The bracketed list of a top-level field (`depends: [ ... ]`), however it is laid out, without its comments."""
        match = re.search(rf"(?m)^[ \t]*{re.escape(key)}:\s*\[", text)
        if match is None:
            return ""
        end = cls.closing(text, match.end(), "[", "]")
        if end < 0:
            raise InstallRefused(f"the lock's {key} list is never closed")
        return cls.uncommented(text[match.end() : end])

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
        """Every `(name, version)` the lock's `depends` pins to one exact version; an entry that is not so pinned, and a
        lock that lists no packages, are refused."""
        body = cls.block(text, "depends")
        out: list[tuple[str, str]] = []
        index = 0
        while True:
            named = cls.ENTRY.match(body, index)
            if named is None:
                if body[index:].strip():
                    raise InstallRefused(
                        "the lock's depends list holds an entry Cordon cannot read"
                    )
                break
            name, index = named.group(1), named.end()
            condition = ""
            braced = cls.BRACE.match(body, index)
            if braced is not None:
                end = cls.closing(body, braced.end(), "{", "}")
                if end < 0:
                    raise InstallRefused(f"the lock's entry for {name} is never closed")
                condition, index = body[braced.end() : end], end + 1
            exact = cls.EXACT.search(condition)
            if exact is None:
                raise InstallRefused(
                    f"{name} is not pinned to an exact version in the lock: Cordon checks the version the lock names, "
                    "and `opam lock` writes one for every dependency"
                )
            if not (cls.NAME.match(name) and cls.VERSION.match(exact.group(1))):
                raise InstallRefused(f"the lock names a package opam does not: {name!r}")
            out.append((name, exact.group(1)))
            if len(out) > cls.MOST_ENTRIES:
                raise InstallRefused("the lock lists more packages than Cordon reads")
        if not out:
            raise InstallRefused(
                "the lock lists no packages in depends: there is nothing for Cordon to check, and opam would still build"
            )
        return out

    @classmethod
    def checksum(cls, label: str, sums: str) -> bytes:
        """The sha256 among an opam file's `checksum` entries, or a refusal."""
        for entry in re.findall(r'"([^"]+)"', sums):
            found = cls.SHA256.match(entry)
            if found:
                return bytes.fromhex(found.group(1))
        raise InstallRefused(f"{label} has no sha256 in its opam file")

    @classmethod
    def sources(
        cls, repository: Path, name: str, version: str, pinned: str | None = None
    ) -> tuple[list[PackageFile], list[Path]]:
        """What the package brings, as its opam file in the repository names it: its source and each `extra-source`
        (fetched and held to a sha256), and the folder of files it ships in the repository (scanned). A package with no
        `url` section is refused, but the compiler's virtual `base-*` packages, which live in the switch."""
        path = repository / "packages" / name / f"{name}.{version}" / "opam"
        if not path.is_file() and name.startswith("base-") and version.startswith("base"):
            return [], []
        if not path.is_file():
            raise InstallRefused(
                f"the repository {repository} has no opam file for {name}.{version}: run `opam update`"
            )
        text = path.read_text(encoding="utf-8", errors="replace")
        files: list[PackageFile] = []
        block = re.search(r"(?ms)^url\s*\{(.*?)^\}", text)
        if block is None:
            if name.startswith("base-"):
                return [], []
            raise InstallRefused(
                f"{name}.{version} has no url section in its opam file: nothing names its source"
            )
        files.append(cls.one(name, version, block.group(1), name, pinned))
        for match in cls.EXTRA_SOURCE.finditer(text):
            end = cls.closing(text, match.end(), "{", "}")
            if end < 0:
                raise InstallRefused(f"{name}.{version}: an extra-source section is never closed")
            label = re.sub(r"[^A-Za-z0-9._+-]", "_", match.group(1))
            files.append(
                cls.one(
                    name,
                    version,
                    text[match.end() : end],
                    f"{name}.extra.{label}",
                    None,
                    "extra-source",
                )
            )
        local: list[Path] = []
        if re.search(r"(?m)^(?:patches|extra-files):", text):
            shipped = path.parent / "files"
            if not shipped.is_dir():
                raise InstallRefused(
                    f"{name}.{version} lists patches or extra-files that the repository does not hold in {shipped}"
                )
            local.append(shipped)
        return files, local

    @classmethod
    def one(
        cls,
        name: str,
        version: str,
        section: str,
        label: str,
        pinned: str | None,
        what: str = "url",
    ) -> PackageFile:
        src = re.search(r'src:\s*"([^"]+)"', section)
        sums = re.search(r"checksum:\s*\[(.*?)\]", section, re.DOTALL)
        if src is None or sums is None:
            raise InstallRefused(f"{name}.{version}: the {what} section has no source or checksum")
        if not src.group(1).startswith("https://"):
            raise InstallRefused(
                f"{name}.{version} is fetched from {src.group(1)[:60]!r}: not an https address"
            )
        if pinned is not None and pinned != src.group(1):
            raise InstallRefused(
                f"{name}.{version} is pinned to {pinned[:80]!r}, not the source its opam file names: Cordon cannot hold "
                "that address to a checksum"
            )
        return PackageFile(
            "opam",
            label,
            version,
            src.group(1),
            "sha256",
            cls.checksum(f"{name}.{version} ({what})", sums.group(1)),
            separator=".",
        )

    @classmethod
    def plan(cls, project: Path, repository: Path | None = None) -> InstallPlan:
        text = cls.lock(project).read_text(encoding="utf-8", errors="replace")
        root = repository or cls.repository()
        pinned = cls.pins(text)
        named = cls.packages(text)
        listed = {f"{name}.{version}" for name, version in named}
        outside = sorted(set(pinned) - listed)
        if outside:
            raise InstallRefused(
                f"pin-depends names {outside[0]}, which is not in depends: Cordon only checks what depends lists"
            )
        files: list[PackageFile] = []
        local: list[Path] = []
        for name, version in named:
            found, shipped = cls.sources(root, name, version, pinned.get(f"{name}.{version}"))
            files.extend(found)
            local.extend(shipped)
        return InstallPlan("opam", files, local=local)

    @staticmethod
    def seed(files: Sequence[PackageFile], scanned: Path, cache: Path) -> None:
        """The scanned bytes into opam's download cache under their sha256, which opam looks in before it fetches."""
        for file in files:
            digest = file.digest.hex()
            target = cache / "sha256" / digest[:2] / digest
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((scanned / file.filename).read_bytes())


__all__ = ["OpamPlanner"]
