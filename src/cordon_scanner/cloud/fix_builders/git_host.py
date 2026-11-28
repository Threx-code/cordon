"""Reading an organisation's git host for a fix: the tags of a repository, and files from a registry that is itself a repository
(a CocoaPods spec repository, a Julia or vcpkg registry, an opam repository).

What keeps the operator's credential where it belongs, and the host's repository from running anything here:

* the credential is read from the variable the operator named, and goes to that host only, as an HTTP header git is given through
  its own configuration environment: never in the address, a command line or a message;
* the address is HTTPS, has no credentials or query, and is on the configured registry's host exactly (and under its path);
* git is told not to follow a redirect, to allow no protocol but HTTPS, to run no hook, to fetch no submodule or large file, and
  to read no system or user configuration;
* a repository is only listed (`ls-remote`) or fetched as a shallow bare clone without file contents (`--depth 1 --filter=blob:none
  --bare`) and read with `ls-tree` and `cat-file`: nothing is checked out, so nothing the repository holds is run;
* the clone lives in a directory made for the one request and removed when it ends, whatever happens, and the credential is dropped
  with it;
* a failure is reported as one of a few fixed sentences, never as the host's own text, which may carry a name or an address.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import urllib.parse
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.cloud.fix_builders.base import BuildRefused
from cordon_scanner.intel.base import PrivateRegistry
from cordon_scanner.intel.registries.private_registries import PrivateRegistries

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


class GitHost:
    TIMEOUT: ClassVar[int] = 180
    MOST_BYTES: ClassVar[int] = 4 << 20
    MOST_ENTRIES: ClassVar[int] = 50_000
    PATH: ClassVar[re.Pattern[str]] = re.compile(
        r"^[A-Za-z0-9._@+~-]+(?:/[A-Za-z0-9._@+~-]+)*$"
    )
    #: The sentences a failed git run is reported as, found by what its own message says; the message itself is never repeated.
    FAILURES: ClassVar[tuple[tuple[re.Pattern[str], str], ...]] = (
        (
            re.compile(
                r"authentication failed|401|403|could not read username|invalid credentials|access denied",
                re.I,
            ),
            "the host refused the credential",
        ),
        (
            re.compile(
                r"not found|404|does not exist|repository .* not|couldn't find remote ref",
                re.I,
            ),
            "the host does not hold this repository or file",
        ),
        (
            re.compile(r"redirect|301|302|307|308", re.I),
            "the host redirected the request, which is not followed",
        ),
        (
            re.compile(
                r"could not resolve|timed out|timeout|connection|unable to access|ssl|certificate",
                re.I,
            ),
            "the host could not be reached",
        ),
    )

    def __init__(
        self,
        registry: PrivateRegistry,
        run: Callable[..., subprocess.CompletedProcess[bytes]] | None = None,
    ) -> None:
        self.registry = registry
        self.run = run or subprocess.run

    def address(self, url: str) -> str:
        """The repository address, checked: https, the registry's host exactly and under its path, no credentials or query."""
        parsed = urllib.parse.urlsplit(url)
        if (
            parsed.scheme != "https"
            or not parsed.netloc
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.netloc.lower() != self.registry.host
        ):
            raise BuildRefused(
                "the repository is not on the host this runner holds a credential for"
            )
        base = urllib.parse.urlsplit(self.registry.base).path.rstrip("/")
        path = parsed.path.rstrip("/")
        if (
            (base and path != base and not path.startswith(base + "/"))
            or ".." in path.split("/")
            or "//" in path
        ):
            raise BuildRefused(
                "the repository is not under the registry this runner holds a credential for"
            )
        return f"https://{parsed.netloc.lower()}{path}"

    def environment(self, home: Path) -> dict[str, str]:
        environment = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(home),
            "LC_ALL": "C",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ALLOW_PROTOCOL": "https",
            "GIT_LFS_SKIP_SMUDGE": "1",
        }
        credential = PrivateRegistries.credential(self.registry)
        if credential is None:
            raise BuildRefused(
                f"{self.registry.variable} is not set, so {self.registry.host} was not asked"
            )
        header = PrivateRegistries._authorization(
            credential, self.registry.scheme, self.registry.variable
        )
        environment["GIT_CONFIG_COUNT"] = "1"
        environment["GIT_CONFIG_KEY_0"] = (
            f"http.https://{self.registry.host}/.extraheader"
        )
        environment["GIT_CONFIG_VALUE_0"] = f"Authorization: {header}"
        return environment

    @staticmethod
    def command(*arguments: str) -> list[str]:
        return [
            "git",
            "-c", "core.hooksPath=/dev/null",
            "-c", "protocol.allow=never",
            "-c", "protocol.https.allow=always",
            "-c", "http.followRedirects=false",
            "-c", "core.symlinks=false",
            "-c", "submodule.recurse=false",
            "-c", "filter.lfs.required=false",
            "-c", "filter.lfs.smudge=",
            "-c", "filter.lfs.process=",
            *arguments,
        ]  # fmt: skip

    @classmethod
    def plain(cls, path: str) -> bool:
        """Whether `path` is a plain relative path in a repository: names of the usual characters, none a dot segment or an option."""
        return bool(cls.PATH.match(path)) and not any(
            part in (".", "..") or part.startswith("-") for part in path.split("/")
        )

    @classmethod
    def failure(cls, stderr: bytes) -> BuildRefused:
        text = stderr.decode("utf-8", "replace")[:4000]
        for pattern, sentence in cls.FAILURES:
            if pattern.search(text):
                return BuildRefused(sentence)
        return BuildRefused("git could not read the repository")

    def ask(
        self, arguments: list[str], home: Path, *, cwd: Path | None = None
    ) -> bytes:
        try:
            done = self.run(
                self.command(*arguments),
                env=self.environment(home),
                cwd=str(cwd) if cwd else str(home),
                capture_output=True,
                timeout=self.TIMEOUT,
                check=False,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise BuildRefused(
                "git could not be run, or the host did not answer in time"
            ) from None
        if done.returncode != 0:
            raise self.failure(done.stderr or b"")
        return done.stdout[: self.MOST_BYTES + 1]

    @contextmanager
    def home(self) -> Iterator[Path]:
        """A directory for this request alone, private to this user, removed when it ends."""
        folder = Path(tempfile.mkdtemp(prefix="cordon-githost-"))
        folder.chmod(0o700)
        try:
            yield folder
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def tags(self, url: str) -> dict[str, str]:
        """`tag -> commit` of a repository, an annotated tag peeled to the commit it points at."""
        address = self.address(url)
        with self.home() as home:
            out = self.ask(["ls-remote", "--tags", "--", address], home)
        if len(out) > self.MOST_BYTES:
            raise BuildRefused("the host listed more tags than a fix reads")
        plain: dict[str, str] = {}
        peeled: dict[str, str] = {}
        for line in out.decode("utf-8", "replace").splitlines():
            sha, _, ref = line.partition("\t")
            if not re.fullmatch(r"[0-9a-f]{40}", sha) or not ref.startswith(
                "refs/tags/"
            ):
                continue
            tag = ref.removeprefix("refs/tags/")
            if tag.endswith("^{}"):
                peeled[tag.removesuffix("^{}")] = sha
            else:
                plain[tag] = sha
        return {tag: peeled.get(tag, sha) for tag, sha in plain.items()}

    def refs(self, url: str) -> list[tuple[str, str]]:
        """`(commit, ref)` of every branch and tag the repository advertises (and `HEAD`), as `ls-remote` prints them."""
        address = self.address(url)
        with self.home() as home:
            out = self.ask(["ls-remote", "--", address], home)
        if len(out) > self.MOST_BYTES:
            raise BuildRefused("the host listed more refs than a fix reads")
        found: list[tuple[str, str]] = []
        for line in out.decode("utf-8", "replace").splitlines():
            sha, _, ref = line.partition("\t")
            if re.fullmatch(r"[0-9a-f]{40}", sha) and (
                ref == "HEAD" or ref.startswith(("refs/heads/", "refs/tags/"))
            ):
                found.append((sha, ref))
        return found

    @contextmanager
    def bare(self, url: str) -> Iterator[BareClone]:
        """A shallow bare clone of the repository without file contents, read through `BareClone`, removed on exit."""
        address = self.address(url)
        with self.home() as home:
            folder = home / "repository.git"
            self.ask(
                [
                    "clone",
                    "--bare",
                    "--depth",
                    "1",
                    "--filter=blob:none",
                    "--no-tags",
                    "--single-branch",
                    "--",
                    address,
                    str(folder),
                ],
                home,
            )
            yield BareClone(self, folder, home)


class BareClone:
    def __init__(self, host: GitHost, folder: Path, home: Path) -> None:
        self.host, self.folder, self.home = host, folder, home

    def names(self, path: str) -> list[str]:
        """The names of the entries directly under `path` of the head commit (empty when the folder is not there)."""
        if path and not GitHost.plain(path):
            raise BuildRefused("not a path in a registry")
        tree = f"HEAD:{path}" if path else "HEAD"
        try:
            out = self.host.ask(
                ["-C", str(self.folder), "ls-tree", "--name-only", "-z", tree],
                self.home,
            )
        except BuildRefused:
            return []
        found = [name for name in out.decode("utf-8", "replace").split("\0") if name]
        if len(found) > GitHost.MOST_ENTRIES:
            raise BuildRefused("the folder holds more entries than a fix reads")
        return found

    def fetch(self, commit: str) -> None:
        """Another commit of the repository, shallow and without file contents, to read at (a baseline a project names)."""
        if not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise BuildRefused("not a commit")
        self.host.ask(
            [
                "-C",
                str(self.folder),
                "fetch",
                "--depth",
                "1",
                "--filter=blob:none",
                "--no-tags",
                "origin",
                commit,
            ],
            self.home,
        )

    def read(self, path: str, commit: str = "HEAD") -> bytes:
        """The file at `path` of a commit (the head by default), fetched by itself from the host: the clone holds no file contents."""
        if not GitHost.plain(path) or not (
            commit == "HEAD" or re.fullmatch(r"[0-9a-f]{40}", commit)
        ):
            raise BuildRefused("not a path in a registry")
        out = self.host.ask(
            ["-C", str(self.folder), "cat-file", "blob", f"{commit}:{path}"], self.home
        )
        if len(out) > GitHost.MOST_BYTES:
            raise BuildRefused("the file is larger than a fix reads")
        return out
