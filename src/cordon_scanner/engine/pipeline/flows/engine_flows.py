"""The semantic engine's flows for the files a consumer runs, as facts a rule file reads (`package.engine_flow`).

`ReachedFlows` reads each reached file alone, in a worker, for the verdict model. This reads them together: the install hooks and
what they run, the package's entry points, and the first-party files those load, as one project, so a value read in one file
and sent from another is one flow (`analysis/flow_engine`). The answer is a row per distinct `[place, source, effect]`, the place
being where the file the effect is in runs.

Additive and kept out of the verdict. The rows go to the rule modules' facts (`ScanFactsGathering.gather`) and nowhere else: not
into the verdict's features, which the feature schema versions by the code of `ReachedFlows`, and no rule reads them yet. A scan
with this on and off therefore gives the same findings and the same verdict.

Bounds, so one package cannot make the scan slow: the same file count per place and file size as `ReachedFlows`, and a total of
`MAX_BYTES` of source in the run. Whatever the run did not read whole (a file past a bound, a file that does not parse, a run that
did not finish) makes `complete` false: a rule must not read the absence of a flow as proof of none unless it is true.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.analysis.flow_engine.engine import FlowEngine

if TYPE_CHECKING:
    from collections.abc import Sequence

    from cordon_scanner.detect.base import FileUnit, ScanContext


class EngineFlows:
    #: As many files per place as the capability profile reads, and the size past which a file is not read.
    FILES: ClassVar[int] = 50
    MAX_SIZE: ClassVar[int] = 1_000_000
    #: Source in one run, all places together.
    MAX_BYTES: ClassVar[int] = 4_000_000
    CODE: ClassVar[tuple[str, ...]] = (
        ".js",
        ".mjs",
        ".cjs",
        ".py",
        ".ts",
        ".mts",
        ".cts",
        ".jsx",
        ".tsx",
    )

    @staticmethod
    def places(ctx: ScanContext) -> dict[str, frozenset[str]]:
        entries = ctx.import_entry_paths
        return {
            "install": ctx.install_hook_paths | ctx.install_entry_paths,
            "import": entries,
            "closure": ctx.library_closure_paths - entries,
        }

    @classmethod
    def readable(cls, unit: FileUnit) -> bool:
        return unit.content.size <= cls.MAX_SIZE and unit.path.rsplit("!", 1)[-1].lower().endswith(
            cls.CODE
        )

    @classmethod
    def of(cls, units: Sequence[FileUnit], ctx: ScanContext) -> tuple[list[list[str]], bool]:
        """(`[place, source, effect]` rows, whether every reached file was read whole and the run finished)."""
        files: dict[str, str] = {}
        place_of: dict[str, str] = {}
        complete, total = True, 0
        for place, paths in cls.places(ctx).items():
            taken = 0
            for unit in units:
                if unit.path not in paths or unit.path in files:
                    continue
                if (
                    not cls.readable(unit)
                    or taken >= cls.FILES
                    or total + unit.content.size > cls.MAX_BYTES
                ):
                    complete = False
                    continue
                taken += 1
                total += unit.content.size
                files[unit.path] = unit.content.text
                place_of[unit.path] = place
        if not files:
            return [], complete
        result = FlowEngine.analyse(files)
        rows = {
            (place_of[flow.sink_at[0]], flow.source, flow.effect.value) for flow in result.flows
        }
        return [
            list(row) for row in sorted(rows)
        ], complete and result.converged and not result.skipped
