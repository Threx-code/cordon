"""The anchor index's keeping of places: an uncommon anchor's places spent from the file's budget, a common
one's kept aside within the file's bound and counted as `bytes.count` counts."""

from __future__ import annotations

from types import SimpleNamespace

from cordon_scanner.detect.binary.rule_engine.anchoring.anchor_index import AnchorIndex
from cordon_scanner.detect.binary.rule_engine.scan import Search


class TestKeepingPlaces:
    def test_the_lowered_data_is_left_to_the_native_reading(self) -> None:
        assert AnchorIndex.lowered(b"AB", {}, SimpleNamespace(native=True)) is None  # type: ignore[arg-type]
        seen: dict = {}
        assert AnchorIndex.lowered(b"AB", seen, SimpleNamespace(native=False)) == b"ab"  # type: ignore[arg-type]
        assert seen[("lowered",)] == b"ab"

    def test_places_past_the_budget_are_not_afforded(self) -> None:
        seen: dict = {}
        left = Search.budget(seen)[0]
        assert not AnchorIndex.afford(seen, list(range(left + 1)))
        assert AnchorIndex.afford(seen, [1, 2]) and Search.budget(seen)[0] == left - 2

    def test_an_uncommon_anchor_is_kept_as_found(self) -> None:
        seen: dict = {}
        AnchorIndex.place(seen, [3, 9], "found", ("kept", False, b"ab"), ("count", False, b"ab"))
        assert seen["found"] == [3, 9]
        AnchorIndex.place(seen, None, "other", ("kept", False, b"cd"), ("count", False, b"cd"))
        assert "other" not in seen

    def test_a_common_anchor_is_kept_aside_and_counted_without_overlaps(self) -> None:
        seen: dict = {}
        starts = list(range(Search.GATED + 10))
        kept, counted = ("kept", False, b"aa"), ("count", False, b"aa")
        AnchorIndex.place(seen, starts, "found", kept, counted)
        assert seen[kept] == starts and seen[counted] == (len(starts) + 1) // 2
        assert "found" not in seen

    def test_past_the_files_bound_a_common_anchor_is_not_kept(self, monkeypatch) -> None:
        monkeypatch.setattr(AnchorIndex, "KEEP_MOST", Search.GATED + 5)
        seen: dict = {}
        kept = ("kept", False, b"aa")
        AnchorIndex.place(
            seen, list(range(Search.GATED + 10)), "found", kept, ("count", False, b"aa")
        )
        assert kept not in seen

    def test_without_overlaps_counts_as_bytes_count_does(self) -> None:
        data = b"aaaaa"
        starts = [i for i in range(len(data)) if data.startswith(b"aa", i)]
        assert AnchorIndex.without_overlaps(starts, 2) == data.count(b"aa") == 2
