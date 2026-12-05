"""The integration as a reviewed change: one repository (`--open-pr`) or many (`--repos`).

For each repository: a shallow clone into a private temporary folder, the same plan `integrate` makes
locally, a branch, one commit, a push and a pull request. A repository whose integration is already
current is skipped. Progress is kept in a state file so an interrupted rollout resumes where it stopped,
and the summary lists what was opened, skipped and failed, and why.

Cloned repositories are read, never run: git runs hardened (no hooks, no filters, no helpers) and no
project command is executed.
"""

from __future__ import annotations

import json
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.foundation.errors import ConfigError, CordonError
from cordon_scanner.integrate.codehost import CodeHost, Remote
from cordon_scanner.integrate.managed import Change
from cordon_scanner.sources.git import GitRepository

if TYPE_CHECKING:
    from collections.abc import Callable

    from cordon_scanner.integrate.plan import Plan


@dataclass(frozen=True, slots=True)
class Outcome:
    repository: str
    result: str  # opened, skipped, failed
    detail: str


class Rollout:
    BRANCH: ClassVar[str] = "cordon/integrate"
    TITLE: ClassVar[str] = "Set up Cordon"
    CLONE_TIMEOUT: ClassVar[float] = 600.0
    PUSH_TIMEOUT: ClassVar[float] = 300.0
    PAUSE: ClassVar[float] = 1.0

    def __init__(self, plan_for: Callable[[Path], Plan], state_file: Path | None = None) -> None:
        self.plan_for = plan_for
        self.state_file = state_file

    # -- one repository, the developer's own checkout ---------------------------------------------

    def open_here(self, root: Path) -> Outcome:
        git = GitRepository(root)
        remote = Remote.parse(git.run(["remote", "get-url", "origin"], harden=False).strip())
        host = CodeHost.for_remote(remote)
        plan = self.plan_for(root)
        if not self._changes(plan):
            return Outcome(remote.path, "skipped", "already integrated and current")
        base = host.default_branch()
        # The developer's own repository: its own commit hooks run, as for any commit they make.
        git.run(["checkout", "-B", self.BRANCH], harden=False)
        plan.apply()
        git.run(["add", "--", *[c.path for c in self._changes(plan)]], harden=False)
        git.run(["commit", "-m", self.TITLE], harden=False, timeout=self.PUSH_TIMEOUT)
        git.run(
            ["push", "--force-with-lease", "origin", f"HEAD:refs/heads/{self.BRANCH}"],
            harden=False,
            extra_env=host.git_auth(),
            timeout=self.PUSH_TIMEOUT,
        )
        url = host.open_change(self.BRANCH, base, self.TITLE, self._body(plan))
        return Outcome(remote.path, "opened", url)

    # -- many repositories --------------------------------------------------------------------------

    def run_many(self, host: CodeHost, repositories: list[str]) -> list[Outcome]:
        done = self._load_state()
        outcomes: list[Outcome] = []
        for path in repositories:
            if done.get(path, {}).get("result") in ("opened", "skipped"):
                outcomes.append(
                    Outcome(path, done[path]["result"], done[path]["detail"] + " (earlier run)")
                )
                continue
            try:
                outcome = self._one(host, path)
            except CordonError as exc:
                outcome = Outcome(path, "failed", exc.message)
            outcomes.append(outcome)
            done[path] = {"result": outcome.result, "detail": outcome.detail}
            self._save_state(done)
            time.sleep(self.PAUSE)
        return outcomes

    def _one(self, host: CodeHost, path: str) -> Outcome:
        repository = Remote(host.remote.kind, host.remote.host, path)
        auth = CodeHost(repository, host.token)
        with tempfile.TemporaryDirectory(prefix="cordon-integrate-") as scratch:
            checkout = Path(scratch) / "repo"
            GitRepository(Path(scratch)).run(
                ["clone", "--depth", "1", "--no-tags", "--", repository.clone_url, str(checkout)],
                extra_env=auth.git_auth(),
                timeout=self.CLONE_TIMEOUT,
            )
            plan = self.plan_for(checkout)
            changes = self._changes(plan)
            if not changes:
                return Outcome(path, "skipped", "already integrated and current")
            if plan.blocked:
                return Outcome(
                    path,
                    "failed",
                    "Cordon's block was edited by hand there; review it in that repository",
                )
            git = GitRepository(checkout)
            base = git.run(["rev-parse", "--abbrev-ref", "HEAD"]).strip() or auth.default_branch()
            git.run(["checkout", "-B", self.BRANCH])
            plan.apply()
            git.run(["add", "--", *[c.path for c in changes]])
            git.run(
                ["-c", "user.name=cordon-integrate", "-c", "user.email=integrate@cordonscan.com",
                 "commit", "--no-verify", "-m", self.TITLE],
            )  # fmt: skip
            git.run(
                ["push", "--force-with-lease", "origin", f"HEAD:refs/heads/{self.BRANCH}"],
                extra_env=auth.git_auth(),
                timeout=self.PUSH_TIMEOUT,
            )
            url = auth.open_change(self.BRANCH, base, self.TITLE, self._body(plan))
            return Outcome(path, "opened", url)

    # -- helpers ------------------------------------------------------------------------------------

    @staticmethod
    def _changes(plan: Plan) -> list:  # type: ignore[type-arg]
        return [c for c in plan.changes if c.outcome.change not in (Change.UNCHANGED,)]

    @staticmethod
    def _body(plan: Plan) -> str:
        guide = next((c for c in plan.changes if c.path == "INTEGRATION.md"), None)
        text = "".join(f"{line.text}\n" for line in guide.lines) if guide else ""
        return text or "Sets up Cordon. Every generated line explains itself."

    def _load_state(self) -> dict[str, dict[str, str]]:
        if self.state_file is None or not self.state_file.is_file():
            return {}
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise ConfigError(f"the rollout state file {self.state_file} is not JSON") from exc
        return data if isinstance(data, dict) else {}

    def _save_state(self, done: dict[str, dict[str, str]]) -> None:
        if self.state_file is not None:
            self.state_file.write_text(
                json.dumps(done, indent=1, sort_keys=True) + "\n", encoding="utf-8"
            )


__all__ = ["Outcome", "Rollout"]
