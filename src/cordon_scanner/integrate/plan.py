"""The plan: which files the integration writes, what each change is, and applying or removing it.

Nothing touches the disk until `apply`. Every write goes through `ManagedBlock`, so the plan
can say exactly what a write would do (create, add, update, leave alone, or refuse because a person
edited Cordon's block) before it does it.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.integrate.ci import CiJobs, JobSettings
from cordon_scanner.integrate.explained import Explained, Line
from cordon_scanner.integrate.guide import Guide
from cordon_scanner.integrate.installers import Installers, InstallStep, NoStep
from cordon_scanner.integrate.managed import Change, ManagedBlock, Outcome
from cordon_scanner.integrate.places import Placement, Write

if TYPE_CHECKING:
    from collections.abc import Sequence

    from cordon_scanner.integrate.pin import ScannerPin
    from cordon_scanner.integrate.project import ProjectFacts


@dataclass(frozen=True, slots=True)
class FileChange:
    path: str
    comment: str
    lines: tuple[Line, ...]
    outcome: Outcome
    purpose: str


@dataclass(slots=True)
class Plan:
    root: Path
    version: str
    changes: list[FileChange] = field(default_factory=list)
    manual: list[str] = field(default_factory=list)
    skipped: list[NoStep] = field(default_factory=list)
    steps: list[InstallStep] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    facts: ProjectFacts | None = None

    # -- building --------------------------------------------------------------------------------

    @classmethod
    def build(
        cls,
        facts: ProjectFacts,
        pin: ScannerPin,
        *,
        ci: Sequence[str],
        ecosystems: Sequence[str],
        mode: str,
        upload: bool,
        organization: str,
        force: bool,
        places: Placement | None = None,
        firewall: bool = False,
        fail_on: str = "high",
        pip_index: str = "",
        intel_bundle: str = "",
        runner: str = "linux",
    ) -> Plan:
        plan = cls(facts.root, pin.version, facts=facts)
        for ecosystem in ecosystems:
            directories = facts.ecosystems.get(ecosystem, ())
            if not directories:
                plan.skipped.append(NoStep(".", f"no {ecosystem} files found in this project"))
            for directory in directories:
                step = Installers.step(ecosystem, directory)
                if isinstance(step, InstallStep):
                    plan.steps.append(step)
                else:
                    plan.skipped.append(step)
        if upload and not organization and set(ci) & {"azure", "circleci", "buildkite"}:
            raise ConfigError(
                "uploading from Azure, CircleCI or Buildkite needs --organization (Settings, "
                "Organisation in Cordon): those CIs cannot prove which Cordon organisation they "
                "belong to"
            )
        settings = JobSettings(
            mode,
            upload,
            facts.default_branch,
            tuple(plan.steps),
            organization=organization,
            firewall=firewall,
            fail_on=fail_on,
            pip_index=pip_index,
            intel_bundle=intel_bundle,
            runner=runner,
        )
        plan._add(
            ".cordon/scanner-pin.txt",
            "#",
            [Line(row) for row in pin.requirements().splitlines()],
            f"the scanner release every job installs ({pin.version}), pinned by file hash",
            force,
            why_first=(
                "The exact scanner release this project's pipelines install, with the sha256 of "
                "every published file. pip installs nothing whose hash is not listed. "
                "`cordon-scanner integrate --pin-file <requirements.txt> --write` moves it to a newer release."
            ),
        )
        for system in ci:
            plan._add_ci(system, settings, force)
        if places is not None:
            for write in places.writes:
                if write.whole_file_only:
                    plan._add_whole(write)
                else:
                    plan._add(write.path, write.comment, list(write.lines), write.purpose, force)
            plan.manual += places.manual
            plan.notes += places.notes
        plan._add(
            "INTEGRATION.md",
            "<!--",
            [Line(row) for row in Guide.text(plan, facts, settings, ci).splitlines()],
            "what was set up, how to tighten it, how to read results and how to undo it",
            force,
        )
        return plan

    def _add_ci(self, system: str, settings: JobSettings, force: bool) -> None:
        target = CiJobs.FILES[system]
        lines = CiJobs.lines(system, settings)
        if target.placement == "single" and (self.root / target.path).exists():
            path = target.snippet_path
            self.manual.append(
                f"{system}: {target.path} already exists and is one file Cordon cannot safely merge "
                f"into; the job is in {path}. Add it to {target.path} as INTEGRATION.md shows."
            )
        else:
            path = target.path
        self._add(path, target.comment, lines, f"the {system} scan job", force)

    def _add(
        self,
        path: str,
        comment: str,
        lines: list[Line],
        purpose: str,
        force: bool,
        why_first: str = "",
    ) -> None:
        if why_first:
            lines = [Line(lines[0].text, why_first), *lines[1:]]
        block = ManagedBlock(comment)
        existing = self._read(path)
        if path.endswith(".md"):
            # Markdown explains itself in prose; it has no per-line comments.
            body = "".join(f"{line.text}\n" for line in lines)
        else:
            body = Explained.render(lines, comment, ManagedBlock.CLOSERS.get(comment, ""))
        outcome = block.apply(existing, body, self.version, force=force)
        self.changes.append(FileChange(path, comment, tuple(lines), outcome, purpose))

    def _add_whole(self, write: Write) -> None:
        """A file in a format without comments, written whole and only when it does not exist."""
        text = "".join(f"{line.text}\n" for line in write.lines)
        existing = self._read(write.path)
        if existing is None:
            outcome = Outcome(text, Change.CREATE)
        elif existing == text:
            outcome = Outcome(existing, Change.UNCHANGED)
        else:
            outcome = Outcome(existing, Change.EDITED_BY_HAND)
        self.changes.append(FileChange(write.path, "", write.lines, outcome, write.purpose))

    def _read(self, path: str) -> str | None:
        full = self.root / path
        try:
            return full.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ConfigError(f"cannot read {path}: {exc}") from exc

    # -- applying --------------------------------------------------------------------------------

    @property
    def blocked(self) -> list[FileChange]:
        return [c for c in self.changes if c.outcome.change is Change.EDITED_BY_HAND]

    def apply(self) -> list[FileChange]:
        """Writes every change, each file atomically, and returns what was written. Refuses to
        write anything when any of Cordon's blocks was edited by hand."""
        if self.blocked:
            raise ConfigError(
                "Cordon's block was edited by hand in "
                + ", ".join(c.path for c in self.blocked)
                + "; nothing was written. Review the edit, then rerun with --force to replace it."
            )
        written = []
        for change in self.changes:
            if change.outcome.change is Change.UNCHANGED or change.outcome.text is None:
                continue
            Files.write(self.root / change.path, change.outcome.text)
            written.append(change)
        return written

    @classmethod
    def remove(cls, root: Path, paths: Sequence[tuple[str, str]]) -> list[tuple[str, Change]]:
        """Takes Cordon's block out of each file, restoring it exactly, or deletes a file Cordon
        created when nothing else was added to it."""
        done: list[tuple[str, Change]] = []
        for path, comment in paths:
            full = root / path
            try:
                existing = full.read_text(encoding="utf-8")
            except FileNotFoundError:
                continue
            outcome = ManagedBlock(comment).remove(existing)
            if outcome.change is Change.DELETE:
                full.unlink()
                Files.prune(full.parent, root)
            elif outcome.change is Change.REMOVE and outcome.text is not None:
                Files.write(full, outcome.text)
            if outcome.change is not Change.ABSENT:
                done.append((path, outcome.change))
        return done

    @staticmethod
    def remove_whole(root: Path) -> list[tuple[str, Change]]:
        """Deletes the whole files Cordon wrote (formats without comments), only when they are
        still exactly what Cordon wrote."""
        from cordon_scanner.integrate.places import Agents

        done: list[tuple[str, Change]] = []
        for agent in Agents.SUPPORTED:
            placement = Agents.place(Path("/nonexistent"), agent)
            for write in placement.writes:
                full = root / write.path
                text = "".join(f"{line.text}\n" for line in write.lines)
                if full.is_file() and full.read_text(encoding="utf-8") == text:
                    full.unlink()
                    Files.prune(full.parent, root)
                    done.append((write.path, Change.DELETE))
        return done

    #: Every file a place may write, with its comment marker, for `remove`.
    PLACE_PATHS: ClassVar[tuple[tuple[str, str], ...]] = (
        ("cordon.yaml", "#"),
        (".pre-commit-config.yaml", "#"),
        (".cordon/hooks/pre-commit-repo.yaml", "#"),
        (".cordon/firewall/env.sh", "#"),
        (".cordon/firewall/maven-settings.xml", "<!--"),
        (".cordon/firewall/condarc", "#"),
        (".cordon/firewall/terraformrc", "#"),
        (".npmrc", "#"),
        (".cargo/config.toml", "#"),
        ("NuGet.Config", "<!--"),
        (".bazelrc", "#"),
        ("ansible.cfg", "#"),
        (".cordon/deploy/verify.sh", "#"),
        (".cordon/org/github-require-cordon.sh", "#"),
        (".cordon/org/gitlab-compliance.yml", "#"),
    )

    @classmethod
    def managed_paths(cls) -> list[tuple[str, str]]:
        """Every file `integrate` may write, with its comment marker, for `remove`."""
        paths = [(".cordon/scanner-pin.txt", "#"), ("INTEGRATION.md", "<!--"), *cls.PLACE_PATHS]
        for target in CiJobs.FILES.values():
            paths.append((target.path, target.comment))
            if target.snippet_path:
                paths.append((target.snippet_path, target.comment))
        return paths


class Files:
    @staticmethod
    def prune(directory: Path, root: Path) -> None:
        """Removes the directories left empty by a deleted file, up to (not including) the root."""
        root = root.resolve()
        current = directory.resolve()
        while current != root and root in current.parents:
            try:
                current.rmdir()
            except OSError:
                return
            current = current.parent

    @staticmethod
    def write(path: Path, text: str) -> None:
        """Atomically: a reader sees the old file or the new one, never half of one."""
        path.parent.mkdir(parents=True, exist_ok=True)
        mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
        descriptor, temporary = tempfile.mkstemp(prefix=".cordon-", dir=path.parent)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as handle:
                handle.write(text)
            Path(temporary).chmod(mode)
            Path(temporary).replace(path)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise


__all__ = ["FileChange", "Files", "Plan"]
