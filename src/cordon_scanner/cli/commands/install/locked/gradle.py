"""gradle through Cordon: every artifact the project's verification metadata lists is held to its sha256 and scanned, then
Gradle runs with strict dependency verification, so it can load only those bytes."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from cordon_scanner.cli.commands.install.context import InstallContext


class GradleTools:
    @staticmethod
    def installs(args: list[str]) -> bool:
        from cordon_scanner.sources.install.managers.gradle import GradlePlanner

        return GradlePlanner.installs(args)

    @staticmethod
    def gradle(gradle: str, args: list[str], context: InstallContext) -> int:
        from cordon_scanner.sources.install.managers.gradle import GradlePlanner
        from cordon_scanner.sources.install.plan import PrivateDirectory

        project = Path.cwd()
        strict = GradlePlanner.strict(args)
        plan = GradlePlanner.plan(project)
        with PrivateDirectory.made("cordon-gradle-") as scratch:
            files = scratch / "files"
            files.mkdir(mode=0o700)
            verdict = context.check(plan, files)
            if not verdict.ok:
                return context.blocked(verdict)
        return context.run([gradle, *strict], project)


__all__ = ["GradleTools"]
