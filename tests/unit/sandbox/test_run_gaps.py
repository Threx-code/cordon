"""No detonation step names a gap.

A gap in `EcosystemRuns.TABLE[...].gaps` is a sentence that says what the step does not do. Every one has been closed (a step that
cannot run on a host is refused there by `Run.requires_arch`, which is a refusal and not a gap), so the table holds none. A new gap is
written into the table with its sentence, and this test then fails until the gap is closed.
"""

from __future__ import annotations

from cordon_sandbox.runs import EcosystemRuns


class TestNoStepNamesAGap:
    def test_the_table_holds_no_gap(self) -> None:
        gaps = {(eco, gap) for eco, run in EcosystemRuns.TABLE.items() for gap in run.gaps}
        assert gaps == set(), sorted(gaps)
