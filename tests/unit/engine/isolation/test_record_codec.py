"""Records crossing from a worker as plain data: rebuilt only field by field against the declared
types, and refused whole when any field, nested record or constructor says no."""

from __future__ import annotations

import dataclasses
from typing import ClassVar

import pytest

from cordon_scanner.engine.isolation.records import LIST_ENTRIES, Codec
from cordon_scanner.foundation.models import Hook, Scope


@dataclasses.dataclass(frozen=True)
class Plain:
    name: str
    count: int
    flag: bool
    tags: tuple[str, ...]
    blob: bytes | None
    pins: dict[str, bytes]


@dataclasses.dataclass(frozen=True)
class Holder:
    hooks: tuple[Hook, ...]
    first: Hook | None
    only: Hook


@dataclasses.dataclass(frozen=True)
class Strict:
    number: int

    def __post_init__(self) -> None:
        if self.number < 0:
            raise ValueError("negative")


@dataclasses.dataclass(frozen=True)
class Undeclared:
    name: str
    other: set


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def hook(name: str = "postinstall") -> Hook:
        return Hook(kind="postinstall", path="package.json", name=name, command="node x.js")


class TestEncoding:
    def test_a_record_becomes_plain_data_and_comes_back_equal(self) -> None:
        record = Plain("a", 3, True, ("x", "y"), b"\x01\xff", {"k": b"\x00\x01"})
        data = Codec.encode(record)
        assert data == {
            "name": "a",
            "count": 3,
            "flag": True,
            "tags": ["x", "y"],
            "blob": "01ff",
            "pins": {"k": "AAE="},
        }
        assert Codec.decode(Plain, data) == record

    def test_nested_records_cross_as_their_own_fields(self) -> None:
        record = Holder((Kit.hook("a"), Kit.hook("b")), None, Kit.hook("c"))
        data = Codec.encode(record)
        assert data["first"] is None
        assert [h["name"] for h in data["hooks"]] == ["a", "b"]
        assert Codec.decode(Holder, data) == record

    def test_an_optional_record_that_is_set_is_encoded(self) -> None:
        record = Holder((), Kit.hook("opt"), Kit.hook("c"))
        assert Codec.encode(record)["first"]["name"] == "opt"

    def test_a_field_of_an_undeclared_type_cannot_cross(self) -> None:
        with pytest.raises(TypeError, match="has no declared shape"):
            Codec.encode(Undeclared("a", set()))


class TestWhatIsRefused:
    GOOD: ClassVar[dict] = {
        "name": "a",
        "count": 3,
        "flag": True,
        "tags": [],
        "blob": None,
        "pins": {},
    }

    def test_data_that_is_not_an_object_is_refused(self) -> None:
        assert Codec.decode(Plain, [self.GOOD]) is None

    def test_a_field_too_many_or_too_few_is_refused(self) -> None:
        assert Codec.decode(Plain, {**self.GOOD, "extra": 1}) is None
        assert (
            Codec.decode(Plain, {k: v for k, v in self.GOOD.items() if k != "count"})
            is None
        )

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("name", 5),
            ("count", True),
            ("count", "3"),
            ("flag", 1),
            ("tags", "abc"),
            ("tags", [1]),
            ("blob", "zz"),
            ("blob", "abc"),
            ("pins", {"k": "***"}),
            ("pins", {"k": 5}),
            ("pins", []),
        ],
    )
    def test_a_field_of_the_wrong_type_is_refused(self, field, value) -> None:
        assert Codec.decode(Plain, {**self.GOOD, field: value}) is None

    def test_base64_that_the_decoder_refuses_is_refused(self) -> None:
        # Matches the shape check and still is not base64 (a single character).
        assert Codec.decode(Plain, {**self.GOOD, "pins": {"k": "A"}}) is None

    def test_a_field_with_no_declared_check_is_refused(self) -> None:
        assert Codec.decode(Undeclared, {"name": "a", "other": []}) is None

    def test_a_record_its_own_constructor_refuses_is_refused(self) -> None:
        assert Codec.decode(Strict, {"number": -1}) is None
        assert Codec.decode(Strict, {"number": 1}) == Strict(1)

    def test_a_nested_list_that_is_not_a_list_is_refused(self) -> None:
        good = Codec.encode(Holder((Kit.hook(),), None, Kit.hook()))
        assert Codec.decode(Holder, {**good, "hooks": "none"}) is None
        assert Codec.decode(Holder, {**good, "hooks": {"a": 1}}) is None

    def test_a_nested_record_of_the_wrong_shape_is_refused(self) -> None:
        good = Codec.encode(Holder((Kit.hook(),), None, Kit.hook()))
        assert Codec.decode(Holder, {**good, "hooks": [{"kind": 3}]}) is None
        assert Codec.decode(Holder, {**good, "first": {"kind": "x"}}) is None
        assert Codec.decode(Holder, {**good, "only": None}) is None

    def test_a_list_past_the_bound_is_refused(self) -> None:
        good = Codec.encode(Holder((), None, Kit.hook()))
        assert (
            Codec.decode(Holder, {**good, "hooks": [None] * (LIST_ENTRIES + 1)}) is None
        )

    def test_a_value_is_kept_exactly_as_the_worker_sent_it(self) -> None:
        # A constructor that normalises is run to refuse a record, never to rebuild it.
        kept = Codec.decode(
            Hook,
            {"kind": "k", "path": "p", "name": "n", "command": "c", "ecosystem": None},
        )
        assert kept == Hook(kind="k", path="p", name="n", command="c", ecosystem=None)

    def test_a_scope_must_be_one_the_scanner_knows(self) -> None:
        assert Codec.CHECKS["Scope"](next(iter(Scope)).value) is True
        assert Codec.CHECKS["Scope"]("no-such-scope") is False
