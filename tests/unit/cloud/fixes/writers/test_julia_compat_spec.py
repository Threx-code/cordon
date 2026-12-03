"""Julia's `[compat]` strings as the normalised spec Pkg prints: each form of a range, how ranges are ordered, and which
neighbours are joined into one."""

from __future__ import annotations

import pytest

from cordon_scanner.cloud.fix_writers.julia_hash import Bound, CompatSpec, Kit, Range


class TestOneRange:
    @pytest.mark.parametrize(
        ("compat", "printed"),
        [
            (None, "*"),
            ("1", "1"),
            ("1.2.3", "1.2.3 - 1"),
            ("^0.2.3", "0.2.3 - 0.2"),
            ("0.2", "0.2"),
            ("0", "0"),
            ("0.0", "0.0"),
            ("0.0.3", "0.0.3"),
            ("~1", "1"),
            ("~1.2", "1.2"),
            ("~1.2.3", "1.2.3 - 1.2"),
            ("v1.2.3", "1.2.3 - 1"),
            ("1.2 - 1.5", "1.2 - 1.5"),
        ],
    )
    def test_a_version_is_printed_as_pkg_prints_it(self, compat: str | None, printed: str) -> None:
        assert CompatSpec.text(compat) == printed

    @pytest.mark.parametrize(
        ("compat", "printed"),
        [
            (">= 1.2", "1.2.0 - *"),
            ("≥ 1.2.3", "1.2.3 - *"),
            ("= 1.2.3", "1.2.3"),
            ("< 1.2.3", "0.0.0 - 1.2.2"),
            ("< 1.2.0", "0.0.0 - 1.1"),
            ("< 2", "0.0.0 - 1"),
        ],
    )
    def test_an_inequality_is_a_range_with_one_open_side(self, compat: str, printed: str) -> None:
        assert CompatSpec.text(compat) == printed

    @pytest.mark.parametrize("compat", ["0.0.0", "^0.0.0", ">= 0.0.0", "= 0.0.0", "< 0.0.0"])
    def test_the_zero_version_is_refused(self, compat: str) -> None:
        with pytest.raises(ValueError, match=r"0.0.0"):
            CompatSpec.text(compat)

    def test_text_that_is_no_range_is_refused(self) -> None:
        with pytest.raises(ValueError, match=r"invalid version specifier"):
            CompatSpec.text("latest")

    def test_a_range_that_ends_before_it_starts_is_nothing(self) -> None:
        assert CompatSpec.text("1.5 - 1.2") == "∅"


class TestSeveralRanges:
    @pytest.mark.parametrize(
        ("compat", "printed"),
        [
            ("1.2, 1.3", "1.2.0 - 1"),
            ("1, 2", "1 - 2"),
            ("1.2, 3", "[1.2.0 - 1, 3]"),
            ("1 - 5, 2.5", "1 - 5"),
            ("1 - 2, 5.5", "[1 - 2, 5.5.0 - 5]"),
            ("1.2 - 1.3, 1.5 - 1.6", "[1.2 - 1.3, 1.5 - 1.6]"),
            ("1.1 - 1.2, 3.0 - 3.1", "[1.1 - 1.2, 3.0 - 3.1]"),
            ("1.2 - 2.1, 1.5 - 1.6", "1.2 - 2.1"),
            ("1.2 - 1.5, 1.3 - 1.9", "1.2 - 1.9"),
            (">= 1, >= 2", "1.0.0 - *"),
            ("1.2, 1.2", "1.2.0 - 1"),
        ],
    )
    def test_neighbours_that_touch_become_one_range(self, compat: str, printed: str) -> None:
        assert CompatSpec.text(compat) == printed

    def test_ranges_are_ordered_by_where_they_start_then_where_they_end(self) -> None:
        shorter_first = CompatSpec.text("1.2 - 1.3, 1.2 - 1.5")
        longer_first = CompatSpec.text("1.2 - 1.5, 1.2 - 1.3")
        assert shorter_first == longer_first == "1.2 - 1.5"

    def test_an_empty_range_among_others_is_dropped(self) -> None:
        assert CompatSpec.text("1.5 - 1.2, 3") == "3"


class TestOpenRanges:
    def test_a_range_open_on_both_sides_is_everything(self) -> None:
        assert Range(Bound(), Bound()).text() == "*"

    def test_a_range_open_below_starts_at_zero(self) -> None:
        assert Range(Bound(), Bound.of(1, 2)).text() == "0 -1.2.0"

    def test_a_range_open_above_has_no_end(self) -> None:
        assert Range(Bound.of(1, 2), Bound()).text() == "1.2.0 - *"


class TestBounds:
    def test_two_bounds_that_name_no_number_join(self) -> None:
        assert Kit.joinable(Bound(), Bound()) is True
