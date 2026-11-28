"""conan through Cordon: every recipe the project's lock pins is downloaded at its exact revision, integrity-checked and scanned
before Conan loads it (loading runs it)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from cordon_scanner.cli.commands.install.context import InstallContext


class ConanTools:
    @staticmethod
    def installs(args: list[str]) -> bool:
        from cordon_scanner.sources.install.managers.conan import ConanPlanner

        return ConanPlanner.installs(args)

    @staticmethod
    def conan(conan: str, args: list[str], context: InstallContext) -> int:
        from cordon_scanner.sources.install.managers.conan import ConanPlanner
        from cordon_scanner.sources.install.plan import PrivateDirectory, Subprocesses

        project = Path.cwd()
        with PrivateDirectory.made("cordon-conan-") as scratch:
            plan = ConanPlanner.plan(
                conan, args, project, scratch, Subprocesses.run, {**os.environ}
            )
            files = scratch / "files"
            files.mkdir(mode=0o700)
            verdict = context.check(plan, files)
            if not verdict.ok:
                return context.blocked(verdict)
        return context.run([conan, *ConanPlanner.offline(args)], project)


__all__ = ["ConanTools"]
