"""conda (a public channel on anaconda.org): an exact pin (`name=old` or `name==old`, with no build) in an `environment.yml`;
the entry of a `conda-lock.yml` (version, url, md5, sha256 and the `dependencies:` map the new file declares); and the line
of an explicit lock file (`url#md5`). The lock entries take the file the fix carries for the platform they already name,
on the channel they already name, in the same build family (the build string without its hash) and the same archive
format, and a platform or channel with no such file is refused rather than guessed. A range admits the new version and
is left as it is."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar
from urllib.parse import urlsplit

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

ENVIRONMENT = re.compile(r"^(?:environment[-_.A-Za-z0-9]*|conda[-_.A-Za-z0-9]*)\.ya?ml$")
LOCK_YAML = re.compile(r"^conda-lock(?:\.[A-Za-z0-9_-]+)?\.ya?ml$")
EXPLICIT = re.compile(
    r"^(?:conda-[A-Za-z0-9_.-]+\.lock|[A-Za-z0-9_.-]+\.conda\.lock|explicit[A-Za-z0-9_.-]*\.txt)$"
)
HOST = "https://conda.anaconda.org/"
CHANNEL_PATTERN = r"[a-z0-9][a-z0-9._-]{0,63}"
CHANNEL_NAME = re.compile(rf"^{CHANNEL_PATTERN}$")
DEPENDENCY = re.compile(r"^[A-Za-z0-9_.-]{1,100}(?: [^\x00-\x1f'\\]{0,200})?$")
SUBDIR = r"[a-z0-9-]{3,30}"
BASENAME = r"[A-Za-z0-9._+-]+\.(?:conda|tar\.bz2)"


class CondaWriter(FixWriter):
    ecosystem = "conda"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        files = payload.get("files")
        channel = payload.get("channel")
        if not (isinstance(channel, str) and CHANNEL_NAME.match(channel)):
            raise FixRefused("the fix names no usable channel")
        if not isinstance(files, list) or not files or len(files) > 80:
            raise FixRefused("the fix names no package files")
        for entry in files:
            if not isinstance(entry, dict):
                raise FixRefused("a package file in the fix is not an object")
            subdir, basename = entry.get("subdir"), entry.get("basename")
            if not (isinstance(subdir, str) and re.fullmatch(SUBDIR, subdir)):
                raise FixRefused("a package file in the fix has an unusable platform")
            if not (isinstance(basename, str) and re.fullmatch(BASENAME, basename)):
                raise FixRefused("a package file in the fix has an unusable name")
            if not basename.startswith(f"{name}-{new}-"):
                raise FixRefused(
                    "a package file in the fix is not of the package and version it moves to"
                )
            if not self._own_address(entry.get("url"), channel, subdir, basename):
                raise FixRefused("a package file in the fix is not on the channel's own address")
            depends = entry.get("depends", [])
            if not (
                isinstance(depends, list)
                and len(depends) <= 200
                and all(isinstance(d, str) and DEPENDENCY.match(d) for d in depends)
            ):
                raise FixRefused(
                    "a package file in the fix has dependencies that are not conda specs"
                )
            if not (
                isinstance(entry.get("md5"), str) and re.fullmatch(r"[0-9a-f]{32}", entry["md5"])
            ):
                raise FixRefused("a package file in the fix has an md5 that is not a digest")
            if not (
                isinstance(entry.get("sha256"), str)
                and re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])
            ):
                raise FixRefused("a package file in the fix has a sha256 that is not a digest")

    def _own_address(self, url: Any, channel: str, subdir: str, basename: str) -> bool:
        """The public channel's address, or one on a registry this runner is configured for, under the channel."""
        if url == f"{HOST}{channel}/{subdir}/{basename}":
            return True
        parts = urlsplit(url) if isinstance(url, str) and len(url) <= 600 else None
        return bool(
            parts
            and parts.scheme == "https"
            and parts.netloc.lower() in self.private_hosts
            and not (parts.username or parts.query or parts.fragment)
            and parts.path.endswith(f"/{channel}/{subdir}/{basename}")
            and ".." not in parts.path.split("/")
        )

    def origin(self) -> str:
        """A pattern for the start of a package address: the public host, or a registry this runner is configured for."""
        own = "|".join(
            re.escape(f"https://{host}/") + r"(?:[A-Za-z0-9._~-]+/)*?"
            for host in sorted(self.private_hosts)
        )
        return rf"(?:{re.escape(HOST)}" + (rf"|{own}" if own else "") + ")"

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for path in RepoFiles.find(repo, (), ENVIRONMENT):
            if self._environment(path, spec):
                changed.append(path)
        for path in RepoFiles.find(repo, (), LOCK_YAML):
            if self._lock_yaml(path, spec, self.origin()):
                changed.append(path)
        for path in RepoFiles.find(repo, (), EXPLICIT):
            if self._explicit(path, spec, self.origin()):
                changed.append(path)
        if not changed:
            raise FixRefused(f"no conda file here pins {spec.name} {spec.from_version}")
        return changed

    @staticmethod
    def _address(found: re.Match[str], chosen: dict[str, Any]) -> str:
        """The chosen file at the place the old one was: the same host and path, the same channel and platform."""
        return f"{found['prefix']}{found['channel']}/{chosen['subdir']}/{chosen['basename']}"

    @staticmethod
    def family(build: str) -> str:
        return re.sub(r"h[0-9a-f]{7}", "H", build)

    @classmethod
    def pick(cls, spec: FixSpec, channel: str, subdir: str, old_basename: str) -> dict[str, Any]:
        """The file the fix carries for this platform that stands where the old file did."""
        if channel != spec.payload["channel"]:
            raise FixRefused(
                f"the entry is on the {channel} channel and the fix reads {spec.payload['channel']}"
            )
        candidates = [f for f in spec.payload["files"] if f["subdir"] == subdir]
        if not candidates:
            raise FixRefused(f"the fix has no file of {spec.name} {spec.to_version} for {subdir}")
        stem = old_basename.removeprefix(f"{spec.name}-{spec.from_version}-")
        old_build, _, old_format = re.sub(r"\.(conda|tar\.bz2)$", r"|\1", stem).partition("|")
        same = [f for f in candidates if cls.family(f["build"]) == cls.family(old_build)]
        if same:
            candidates = same
        elif len(candidates) > 1:
            raise FixRefused(
                f"the fix has several builds of {spec.name} {spec.to_version} for {subdir}, none like the old one"
            )
        in_format = [f for f in candidates if f["basename"].endswith(old_format)]
        return max(in_format or candidates, key=lambda f: f["build_number"])

    @staticmethod
    def _environment(path: Path, spec: FixSpec) -> bool:
        pin = re.compile(
            rf"(?P<head>(?:^|[\s'\"-])(?:[A-Za-z0-9_.-]+::)?{re.escape(spec.name)}\s*==?\s*){re.escape(spec.from_version)}"
            r"(?=\s*(?:['\",#]|$))"
        )
        lines = RepoFiles.read(path)
        touched = False
        for index, line in enumerate(lines):
            swapped = pin.sub(rf"\g<head>{spec.to_version}", line)
            if swapped != line:
                lines[index] = swapped
                touched = True
        if touched:
            RepoFiles.write(path, lines)
        return touched

    @classmethod
    def _explicit(cls, path: Path, spec: FixSpec, origin: str) -> bool:
        line_re = re.compile(
            rf"^(?P<url>(?P<prefix>{origin})(?P<channel>{CHANNEL_PATTERN})/(?P<subdir>{SUBDIR})/"
            rf"(?P<basename>{re.escape(spec.name)}-{re.escape(spec.from_version)}-{BASENAME}))#(?P<md5>[0-9a-f]{{32}})$"
        )
        lines = RepoFiles.read(path)
        touched = False
        for index, line in enumerate(lines):
            found = line_re.match(line.rstrip("\r\n"))
            if found:
                chosen = cls.pick(
                    spec, found.group("channel"), found.group("subdir"), found.group("basename")
                )
                lines[index] = (
                    cls._address(found, chosen) + f"#{chosen['md5']}{RepoFiles.ending(line)}"
                )
                touched = True
        if touched:
            RepoFiles.write(path, lines)
        return touched

    @classmethod
    def _lock_yaml(cls, path: Path, spec: FixSpec, origin: str) -> bool:
        lines = RepoFiles.read(path)
        starts = [i for i, line in enumerate(lines) if re.match(r"^- name:\s", line)]
        touched = False
        # From the last entry to the first, so a block that changes length leaves the earlier line numbers alone.
        for begin, end in reversed(list(zip(starts, [*starts[1:], len(lines)], strict=True))):
            if lines[begin].rstrip("\r\n").split(":", 1)[1].strip().strip("'\"") != spec.name:
                continue
            block = {
                key: index
                for index in range(begin, end)
                for key, depth in (
                    ("version", 2),
                    ("url", 2),
                    ("md5", 4),
                    ("sha256", 4),
                    ("dependencies", 2),
                )
                if re.match(rf"^ {{{depth}}}{key}:", lines[index])
            }
            version = block.get("version")
            if (
                version is None
                or lines[version].split(":", 1)[1].strip().strip("'\"") != spec.from_version
            ):
                continue
            if not {"url", "md5", "sha256", "dependencies"} <= set(block):
                raise FixRefused(
                    f"a lock entry for {spec.name} has no url, hashes or dependencies to move"
                )
            old_url = lines[block["url"]].split(":", 1)[1].strip().strip("'\"")
            found = re.fullmatch(
                rf"(?P<prefix>{origin})(?P<channel>{CHANNEL_PATTERN})/(?P<subdir>{SUBDIR})/(?P<basename>{BASENAME})",
                old_url,
            )
            if not found:
                raise FixRefused(
                    f"a lock entry for {spec.name} is not on a channel of conda.anaconda.org or of a configured registry"
                )
            chosen = cls.pick(
                spec, found.group("channel"), found.group("subdir"), found.group("basename")
            )
            for key, value in (
                ("version", spec.to_version),
                ("url", cls._address(found, chosen)),
                ("md5", chosen["md5"]),
                ("sha256", chosen["sha256"]),
            ):
                old = lines[block[key]]
                lines[block[key]] = f"{old.split(':', 1)[0]}: {value}{RepoFiles.ending(old)}"
            tail = cls._dependencies(lines, block["dependencies"], end, chosen)
            lines[block["dependencies"] : block["dependencies"] + tail[0]] = tail[1]
            touched = True
        if touched:
            RepoFiles.write(path, lines)
        return touched

    @staticmethod
    def _dependencies(
        lines: list[str], at: int, end: int, chosen: dict[str, Any]
    ) -> tuple[int, list[str]]:
        """`(how many lines the old map takes, the lines of the new one)`: a conda-lock `dependencies:` map is each
        dependency's name and its version constraint (the second word of the spec; the build string is not kept)."""
        head = lines[at]
        indent = head[: len(head) - len(head.lstrip())]
        ending = RepoFiles.ending(head)
        taken = 1
        while at + taken < end and (
            not lines[at + taken].strip()
            or len(lines[at + taken]) - len(lines[at + taken].lstrip()) > len(indent)
        ):
            taken += 1
        while taken > 1 and not lines[at + taken - 1].strip():
            taken -= 1
        pairs: dict[str, str] = {}
        for spec in chosen.get("depends", []):
            name, _, rest = spec.partition(" ")
            pairs.setdefault(name, rest.split(" ")[0])
        if not pairs:
            return taken, [f"{indent}dependencies: {{}}{ending}"]
        body = [f"{indent}  {name}: '{constraint}'{ending}" for name, constraint in pairs.items()]
        return taken, [f"{indent}dependencies:{ending}", *body]
