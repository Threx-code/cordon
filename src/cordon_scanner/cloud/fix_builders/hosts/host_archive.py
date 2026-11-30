"""A git host's own archive of one commit, streamed and hashed the way Nix does, for an input locked on an organisation's own host.

The operator names the kind of host (GitHub Enterprise, GitLab self-managed or Gitea) and holds a credential for it. The archive
is the tarball the host serves for a commit (`git archive`: the tree of that commit, its `export-ignore` applied), fetched over
HTTPS from that host alone with the credential in a header, streamed through `NarStream` and never stored: nothing touches the
disk, file contents are never logged or sent anywhere, and only the hash leaves. A redirect is followed only to the same host over
HTTPS (GitHub Enterprise answers an archive with one) and the credential goes with it to that host only.

One budget covers every archive of one input: 2 GB downloaded or ten minutes, whichever comes first.
"""

from __future__ import annotations

import time
import urllib.error
import urllib.parse
import urllib.request
from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.cloud.fix_builders.base import BuildRefused
from cordon_scanner.cloud.fix_builders.hosts.nar_stream import NarRefused, NarStream
from cordon_scanner.foundation.network.downloads import Download
from cordon_scanner.foundation.network.failures import NetworkFailure
from cordon_scanner.foundation.network.redirects import NoRedirects
from cordon_scanner.intel.base import PrivateRegistry
from cordon_scanner.intel.registries.private_registries import PrivateRegistries
from cordon_scanner.version import USER_AGENT

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


class BudgetSpent(Exception):
    """The bytes or the time one input may take are used up."""


class Budget:
    BYTES: ClassVar[int] = 2 << 30
    SECONDS: ClassVar[float] = 600.0

    def __init__(
        self,
        bytes_: int | None = None,
        seconds: float | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.bytes = self.BYTES if bytes_ is None else bytes_
        self.seconds = self.SECONDS if seconds is None else seconds
        self.clock = clock or time.monotonic
        self.started = self.clock()
        self.spent = 0

    def charge(self, count: int) -> None:
        self.spent += count
        if self.spent > self.bytes:
            raise BudgetSpent("more than the bytes one input may take were downloaded")
        self.check()

    def check(self) -> None:
        if self.clock() - self.started > self.seconds:
            raise BudgetSpent("more than the time one input may take was used")


class HostKind:
    """How one kind of host names its archive of a commit."""

    name: ClassVar[str] = ""

    @classmethod
    def url(cls, base: str, owner: str, repo: str, rev: str) -> str:
        raise NotImplementedError


class GitHubEnterprise(HostKind):
    name = "github"

    @classmethod
    def url(cls, base: str, owner: str, repo: str, rev: str) -> str:
        return f"{base}/api/v3/repos/{owner}/{repo}/tarball/{rev}"


class GitLabSelfManaged(HostKind):
    name = "gitlab"

    @classmethod
    def url(cls, base: str, owner: str, repo: str, rev: str) -> str:
        project = urllib.parse.quote(f"{owner}/{repo}", safe="")
        return f"{base}/api/v4/projects/{project}/repository/archive.tar.gz?sha={rev}"


class Gitea(HostKind):
    name = "gitea"

    @classmethod
    def url(cls, base: str, owner: str, repo: str, rev: str) -> str:
        return f"{base}/api/v1/repos/{owner}/{repo}/archive/{rev}.tar.gz"


class HostKinds:
    TABLE: ClassVar[dict[str, type[HostKind]]] = {
        kind.name: kind for kind in (GitHubEnterprise, GitLabSelfManaged, Gitea)
    }


class HostArchive:
    CHUNK: ClassVar[int] = 1 << 16
    MOST_REDIRECTS: ClassVar[int] = 3
    TIMEOUT: ClassVar[int] = 60
    OWNER = r"^~?[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
    REPO = r"^(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}$"

    def __init__(
        self,
        registry: PrivateRegistry,
        kind: type[HostKind],
        opener: Callable[..., object] | None = None,
    ) -> None:
        self.registry, self.kind = registry, kind
        self.opener = opener or urllib.request.build_opener(NoRedirects).open

    def address(self, name: str, rev: str) -> str:
        import re

        owner, _, repo = name.partition("/")
        if not (re.match(self.OWNER, owner) and re.match(self.REPO, repo)) or not re.fullmatch(
            r"[0-9a-f]{40}", rev
        ):
            raise BuildRefused("not a repository and commit on this host")
        return self.kind.url(self.registry.base, owner, repo, rev)

    def headers(self) -> dict[str, str]:
        credential = PrivateRegistries.credential(self.registry)
        if credential is None:
            raise BuildRefused(
                f"{self.registry.variable} is not set, so {self.registry.host} was not asked"
            )
        authorization = PrivateRegistries._authorization(
            credential, self.registry.scheme, self.registry.variable
        )
        return {
            "Authorization": authorization,
            "User-Agent": USER_AGENT,
            "Accept": "application/x-gtar, application/gzip, */*",
        }

    def stream(self, url: str, budget: Budget) -> Iterator[bytes]:
        """The archive's bytes as they arrive, charged to the budget; a redirect only to this host over HTTPS."""
        host = self.registry.host
        headers = self.headers()
        for _ in range(self.MOST_REDIRECTS + 1):
            parsed = urllib.parse.urlsplit(url)
            if (
                parsed.scheme != "https"
                or parsed.netloc.lower() != host
                or parsed.username
                or parsed.password
            ):
                raise BuildRefused(
                    "the host redirected the request elsewhere, which is not followed"
                )
            budget.check()
            try:
                request = urllib.request.Request(  # noqa: S310 - https only, checked above
                    url, headers=headers, method="GET"
                )
                response = self.opener(request, timeout=self.TIMEOUT)
            except urllib.error.HTTPError as exc:
                code, location = exc.code, exc.headers.get("Location")
                exc.close()
                if code in (301, 302, 303, 307, 308) and location:
                    url = urllib.parse.urljoin(url, location)
                    continue
                raise self.failure(code) from None
            except (urllib.error.URLError, OSError, TimeoutError):
                raise BuildRefused("the host could not be reached") from None
            return self.chunks(response, budget)
        raise BuildRefused("the host redirected the request too often")

    def chunks(self, response: object, budget: Budget) -> Iterator[bytes]:
        try:
            for chunk in Download.chunks(response, budget=budget.seconds, size=self.CHUNK):
                budget.charge(len(chunk))
                yield chunk
        except (OSError, TimeoutError):
            raise BuildRefused("the host stopped answering while the archive was read") from None
        finally:
            close = getattr(response, "close", None)
            if close:
                close()

    @staticmethod
    def failure(code: int) -> BuildRefused:
        if code in (401, 403):
            return BuildRefused("the host refused the credential")
        if code in (404, 410):
            return BuildRefused("the host does not hold this repository or commit")
        return BuildRefused("the host could not give the archive")

    def hash(self, name: str, rev: str, budget: Budget) -> tuple[str, int]:
        """`(the SRI hash of the tree, its newest modification time)` of the commit, or `NarRefused` or `BudgetSpent`."""
        digest, newest, _ = NarStream.of(self.stream(self.address(name, rev), budget))
        return digest, newest


__all__ = ["Budget", "BudgetSpent", "HostArchive", "HostKinds", "NarRefused"]
