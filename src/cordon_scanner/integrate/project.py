"""What a project is made of, read from its files: ecosystems per directory and the CI it uses.

Ecosystems come from the registry's own manifest and lockfile patterns, so a project in any
ecosystem the scanner reads is recognised, and a new ecosystem is recognised the day it is
registered. Nothing is executed and nothing leaves the machine.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import ClassVar

from cordon_scanner.ecosystems.registry import EcosystemRegistry


@dataclass(frozen=True, slots=True)
class Directory:
    """One directory holding an ecosystem's manifest or lockfile."""

    path: str
    manifests: tuple[str, ...]
    lockfiles: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ProjectFacts:
    root: Path
    ecosystems: dict[str, tuple[Directory, ...]] = field(default_factory=dict)
    ci_systems: tuple[str, ...] = ()
    default_branch: str = "main"

    #: Directories that hold fetched or built copies rather than the project's own files.
    SKIPPED: ClassVar[frozenset[str]] = frozenset(
        {
            ".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", ".tox", "dist",
            "build", "target", ".gradle", ".terraform", "bower_components", ".cordon-scan",
        }
    )  # fmt: skip

    #: Each CI system and the files whose presence says the project uses it.
    CI_FILES: ClassVar[dict[str, tuple[str, ...]]] = {
        "github": (".github/workflows",),
        "gitlab": (".gitlab-ci.yml",),
        "azure": ("azure-pipelines.yml", ".azure-pipelines"),
        "bitbucket": ("bitbucket-pipelines.yml",),
        "circleci": (".circleci/config.yml",),
        "buildkite": (".buildkite",),
        "jenkins": ("Jenkinsfile",),
    }

    @classmethod
    def read(cls, root: Path, ignore: frozenset[str] = frozenset()) -> ProjectFacts:
        """`ignore`: the files Cordon itself writes, so a rerun reads the project, not its own
        integration."""
        found: dict[str, dict[str, tuple[set[str], set[str]]]] = {}
        for directory, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in cls.SKIPPED)
            relative = PurePosixPath(Path(directory).relative_to(root).as_posix())
            for name in sorted(filenames):
                path = str(relative / name) if str(relative) != "." else name
                if path in ignore:
                    continue
                lockfile = EcosystemRegistry.lockfile_ecosystem(path)
                manifest = EcosystemRegistry.manifest_ecosystem(path)
                for ecosystem, kind in ((lockfile, 1), (manifest, 0)):
                    if ecosystem is None:
                        continue
                    sets = found.setdefault(ecosystem, {}).setdefault(str(relative), (set(), set()))
                    sets[kind].add(name)
        ecosystems = {
            ecosystem: tuple(
                Directory(path, tuple(sorted(sets[0])), tuple(sorted(sets[1])))
                for path, sets in sorted(directories.items())
            )
            for ecosystem, directories in sorted(found.items())
        }
        return cls(root, ecosystems, cls._ci_systems(root), cls._default_branch(root))

    @classmethod
    def _ci_systems(cls, root: Path) -> tuple[str, ...]:
        return tuple(
            name
            for name, paths in cls.CI_FILES.items()
            if any((root / path).exists() for path in paths)
        )

    @staticmethod
    def _default_branch(root: Path) -> str:
        """The remote's default branch as git last recorded it, else `main`."""
        head = root / ".git" / "refs" / "remotes" / "origin" / "HEAD"
        try:
            text = head.read_text(encoding="utf-8").strip()
        except OSError:
            return "main"
        prefix = "ref: refs/remotes/origin/"
        return text[len(prefix) :] if text.startswith(prefix) else "main"


__all__ = ["Directory", "ProjectFacts"]
