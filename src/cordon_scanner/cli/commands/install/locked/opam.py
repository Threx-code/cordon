"""opam through Cordon: every package the project's lock pins is fetched, held to the sha256 its opam file carries, scanned, and placed
in opam's download cache before opam builds anything."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from cordon_scanner.cli.commands.install.context import InstallContext


class OpamTools:
    @staticmethod
    def installs(args: list[str]) -> bool:
        from cordon_scanner.sources.install.managers.opam import OpamPlanner

        return OpamPlanner.installs(args)

    @staticmethod
    def opam(opam: str, args: list[str], context: InstallContext) -> int:
        from cordon_scanner.sources.install.managers.opam import OpamPlanner
        from cordon_scanner.sources.install.plan import PrivateDirectory

        project = Path.cwd()
        plan = OpamPlanner.plan(project)
        with PrivateDirectory.made("cordon-opam-") as scratch:
            files = scratch / "files"
            files.mkdir(mode=0o700)
            verdict = context.check(plan, files)
            if not verdict.ok:
                return context.blocked(verdict)
            OpamPlanner.seed(plan.files, files, OpamPlanner.cache())
        return context.run([opam, *args], project)


__all__ = ["OpamTools"]
