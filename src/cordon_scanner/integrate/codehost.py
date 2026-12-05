"""Opening the integration as a pull request, in one repository or across many.

GitHub (`GITHUB_TOKEN` or `GH_TOKEN`) and GitLab (`GITLAB_TOKEN`) are supported; their API base comes
from `GITHUB_API_URL` / `CI_API_V4_URL` when set, for GitHub Enterprise and self-managed GitLab. The token
reaches git as an HTTP header in the environment, never on a command line, and is sent only to the code
host the repository's own remote names. Nothing else leaves the machine.
"""

from __future__ import annotations

import base64
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, ClassVar

from cordon_scanner.foundation.errors import ConfigError


@dataclass(frozen=True, slots=True)
class Remote:
    """A repository on a code host: `kind` github or gitlab, its web host, and its path."""

    kind: str
    host: str
    path: str

    REMOTE: ClassVar[re.Pattern[str]] = re.compile(
        r"^(?:https://(?:[^@/]+@)?|git@)([\w.-]+)[:/](.+?)(?:\.git)?/?$"
    )

    @classmethod
    def parse(cls, url: str) -> Remote:
        match = cls.REMOTE.match(url.strip())
        if not match:
            raise ConfigError(f"cannot read the code host from the remote {url!r}")
        host, path = match.group(1).lower(), match.group(2)
        kind = "gitlab" if "gitlab" in host else "github"
        return cls(kind, host, path)

    @property
    def clone_url(self) -> str:
        return f"https://{self.host}/{self.path}.git"


class CodeHost:
    """The code host's API, with the caller's token."""

    TIMEOUT: ClassVar[float] = 30.0

    def __init__(self, remote: Remote, token: str) -> None:
        if not token:
            raise ConfigError(
                f"opening a pull request on {remote.host} needs a token",
                hint="set GITHUB_TOKEN (or GH_TOKEN) for GitHub, GITLAB_TOKEN for GitLab",
            )
        self.remote = remote
        self.token = token

    @classmethod
    def for_remote(cls, remote: Remote) -> CodeHost:
        if remote.kind == "gitlab":
            return cls(remote, os.environ.get("GITLAB_TOKEN", ""))
        return cls(remote, os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN", ""))

    @property
    def api(self) -> str:
        if self.remote.kind == "gitlab":
            return os.environ.get("CI_API_V4_URL") or f"https://{self.remote.host}/api/v4"
        if self.remote.host == "github.com":
            return os.environ.get("GITHUB_API_URL") or "https://api.github.com"
        return os.environ.get("GITHUB_API_URL") or f"https://{self.remote.host}/api/v3"

    def git_auth(self) -> dict[str, str]:
        """Environment that gives git the token as an HTTP header for this host only."""
        user = "oauth2" if self.remote.kind == "gitlab" else "x-access-token"
        basic = base64.b64encode(f"{user}:{self.token}".encode()).decode()
        return {
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"http.https://{self.remote.host}/.extraheader",
            "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic}",
        }

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        url = f"{self.api}/{path.lstrip('/')}"
        if not url.startswith("https://"):
            raise ConfigError(f"refusing to send a token to {url}: not https")
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if self.remote.kind == "gitlab":
            headers["PRIVATE-TOKEN"] = self.token
        else:
            headers["Authorization"] = f"Bearer {self.token}"
            headers["X-GitHub-Api-Version"] = "2022-11-28"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)  # noqa: S310 - https only, checked above
        try:
            with urllib.request.urlopen(req, timeout=self.TIMEOUT) as response:  # noqa: S310 - https only, checked above
                raw = response.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read(2000).decode("utf-8", errors="replace")
            raise ConfigError(
                f"{self.remote.host} answered {exc.code} to {method} {path}: {detail}"
            ) from exc
        except (urllib.error.URLError, OSError) as exc:
            raise ConfigError(f"cannot reach {self.api}: {exc}") from exc
        return json.loads(raw) if raw else None

    def default_branch(self) -> str:
        if self.remote.kind == "gitlab":
            project = self.request(
                "GET", f"projects/{urllib.parse.quote(self.remote.path, safe='')}"
            )
        else:
            project = self.request("GET", f"repos/{self.remote.path}")
        return str(project.get("default_branch") or "main")

    def open_change(self, head: str, base: str, title: str, body: str) -> str:
        """Opens the pull (or merge) request and returns its address."""
        if self.remote.kind == "gitlab":
            created = self.request(
                "POST",
                f"projects/{urllib.parse.quote(self.remote.path, safe='')}/merge_requests",
                {"source_branch": head, "target_branch": base, "title": title, "description": body},
            )
            return str(created.get("web_url", ""))
        created = self.request(
            "POST",
            f"repos/{self.remote.path}/pulls",
            {"head": head, "base": base, "title": title, "body": body},
        )
        return str(created.get("html_url", ""))

    def repositories(self, owner: str) -> list[str]:
        """Every repository path of an organisation (GitHub) or group (GitLab), archived ones left out."""
        found: list[str] = []
        page = 1
        while True:
            if self.remote.kind == "gitlab":
                batch = self.request(
                    "GET",
                    f"groups/{urllib.parse.quote(owner, safe='')}/projects"
                    f"?include_subgroups=true&archived=false&per_page=100&page={page}",
                )
                found += [str(p["path_with_namespace"]) for p in batch or ()]
            else:
                batch = self.request("GET", f"orgs/{owner}/repos?per_page=100&page={page}")
                found += [str(r["full_name"]) for r in batch or () if not r.get("archived")]
            if not batch or len(batch) < 100:
                return found
            page += 1


__all__ = ["CodeHost", "Remote"]
