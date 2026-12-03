"""cordon-rule's language (`detect/binary/rule_engine/lang`), held to the reference suite.

`data/rule_reference/reference-suite-rules.json` holds the reference suite's cases whose rule and
data are literals (where they come from: that directory's README): each rule matches, does not, or
does not compile. Each is run here with the external variables and the `tests` module the suite's
harness provides, and must come out as the suite says.
"""

from __future__ import annotations

import base64
import json
import time
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner.detect.binary.modules.values import (
    Call,
    Data,
    Keyed,
    Module,
    Record,
    Scalar,
    Seq,
    Sig,
)
from cordon_scanner.detect.binary.rule_engine.lang import RuleError, Rules
from cordon_scanner.detect.binary.rule_engine.tokens import Includes
from support import ROOT


class ReferenceSuite:
    """The `tests` module the reference suite's harness loads, and its external variables."""

    EXTERNALS: ClassVar[dict[str, Any]] = {
        "var_zero": 0,
        "var_one": 1,
        "var_true": True,
        "var_false": False,
    }
    CASES: ClassVar[list[dict[str, str]]] = json.loads(
        (
            ROOT / "tests" / "unit" / "data" / "rule_reference" / "reference-suite-rules.json"
        ).read_text(encoding="utf-8")
    )

    INT, FLOAT, TEXT = Scalar.INT, Scalar.FLOAT, Scalar.TEXT
    SCHEMA: ClassVar[Record] = Record(
        {
            "constants": Record({"one": INT, "two": INT, "foo": TEXT, "empty": TEXT}),
            "undefined": Record({"i": INT, "f": FLOAT}),
            "module_data": TEXT,
            "integer_array": Seq(INT),
            "string_array": Seq(TEXT),
            "integer_dict": Keyed(INT),
            "string_dict": Keyed(TEXT),
            "struct_array": Seq(Record({"i": INT, "s": TEXT})),
            "struct_dict": Keyed(Record({"i": INT, "s": TEXT})),
            "empty_struct_dict": Keyed(Record({"unused": INT})),
            "empty_struct_array": Seq(
                Record(
                    {
                        "struct_array": Seq(Record({"unused": TEXT})),
                        "struct_dict": Keyed(Record({"unused": TEXT})),
                    }
                )
            ),
            "match": Call(Sig(("regex", "text"), INT)),
            "isum": Call(Sig(("int", "int"), INT), Sig(("int", "int", "int"), INT)),
            "fsum": Call(Sig(("float", "float"), FLOAT), Sig(("float", "float", "float"), FLOAT)),
            "length": Call(Sig(("text",), INT)),
            "empty": Call(Sig((), TEXT)),
            "foobar": Call(Sig(("int",), TEXT)),
        }
    )

    @staticmethod
    def data(file: bytes) -> dict[str, Any]:
        def match(pattern: Any, s: bytes) -> int:
            # the text up to its first zero byte, as the tests module reads it
            return int(pattern.run(s.split(b"\x00", 1)[0]))

        return {
            "constants": {"one": 1, "two": 2, "foo": b"foo", "empty": b""},
            "undefined": {},
            "integer_array": {0: 0, 1: 1, 2: 2, 256: 256},
            "string_array": {0: b"foo", 1: b"bar", 2: b"baz", 3: b"foo\x00bar"},
            "integer_dict": {},
            "string_dict": {b"foo": b"foo", b"bar": b"bar"},
            "struct_array": {1: {"i": 1}},
            "struct_dict": {b"foo": {"i": 1, "s": b"foo"}},
            "empty_struct_dict": {},
            "empty_struct_array": {},
            "match": (match,),
            "isum": (lambda a, b: a + b, lambda a, b, c: a + b + c),
            "fsum": (lambda a, b: float(a + b), lambda a, b, c: float(a + b + c)),
            "length": (len,),
            "empty": (lambda: b"",),
            "foobar": (lambda n: b"foo" if n == 1 else b"bar" if n == 2 else b"oops",),
        }

    MODULE: ClassVar[Module] = Module(SCHEMA, data)

    @staticmethod
    def outcome(rule: str, data: bytes) -> str:
        try:
            rules = Rules.compile(rule, ReferenceSuite.EXTERNALS, {"tests": ReferenceSuite.MODULE})
        except RuleError:
            return "error"
        return "true" if rules.match(data, timeout=20) else "false"


class TestTheReferenceSuite:
    @pytest.mark.parametrize("index", range(len(ReferenceSuite.CASES)))
    def test_each_case_comes_out_as_the_suite_says(self, index: int) -> None:
        case = ReferenceSuite.CASES[index]
        got = ReferenceSuite.outcome(case["rule"], base64.b64decode(case["data"]))
        assert got == case["expect"], case["rule"]


class TestTheTestsModule:
    def test_its_data_fits_its_declaration(self) -> None:
        assert Data.conforms(ReferenceSuite.SCHEMA, ReferenceSuite.data(b"")) == []


class TypeChecking:
    """A battery of typed conditions: every operator over every pairing of value kinds, plus each
    construct that takes a typed operand. `data/rule_reference/type-checking.json` records whether
    the reference engine compiles each (its `about` says how)."""

    VALUES: ClassVar[dict[str, str]] = {
        "int": "1", "float": "1.5", "text": '"a"', "bool": "true", "uint": "uint8(0)",
        "fsz": "filesize", "undef_int": "tests.undefined.i", "mint": "tests.constants.one",
        "mtext": "tests.constants.foo", "mfloat": "tests.undefined.f", "struct": "tests.constants",
        "array": "tests.integer_array", "dict": "tests.string_dict", "func": "tests.isum",
    }  # fmt: skip
    BINARY: ClassVar[list[str]] = [
        "+", "-", "*", "\\", "%", "&", "|", "^", "<<", ">>", "==", "!=", "<", ">", "<=", ">=",
        "contains", "icontains", "startswith", "istartswith", "endswith", "iendswith", "iequals",
        "and", "or",
    ]  # fmt: skip
    FORMS: ClassVar[list[str]] = [
        "-{}", "~{}", "not {}", "defined {}", "{} matches /a/", "uint8({})", "@s[{}] == 1",
        "!s[{}] == 1", "#s in ({}..2) == 1", "$s at {}", "$s in ({}..2)", "$s in (0..{})",
        "{} of them", "{}% of them", "for {} i in (1..2) : (true)", "for any i in ({}..2) : (true)",
        "for any i in (1..{}) : (true)", "for any i in ({}, {}) : (true)",
        "for any i in {} : (true)", "for any k, v in {} : (true)", "tests.integer_array[{}] == 1",
        'tests.string_dict[{}] == "a"', "tests.isum({}, 1) == 1", "tests.match(/a/, {}) == 1",
        "{}", "({}) == 1", "filesize == {}", "{} == {}",
    ]  # fmt: skip
    WRAP: ClassVar[str] = (
        'import "tests" rule r {{ strings: $s = "a" condition: #s >= 0 and ({}) }}'
    )
    EXPECTED: ClassVar[dict[str, Any]] = json.loads(
        (ROOT / "tests" / "unit" / "data" / "rule_reference" / "type-checking.json").read_text(
            encoding="utf-8"
        )
    )

    @staticmethod
    def cases() -> list[str]:
        out: list[str] = []
        for op in TypeChecking.BINARY:
            for x in TypeChecking.VALUES.values():
                for y in TypeChecking.VALUES.values():
                    out += [
                        f"({x} {op} {y})",
                        f"(({x} {op} {y}) == 1)",
                        f'(({x} {op} {y}) == "a")',
                        f"(({x} {op} {y}) == 1.5)",
                    ]
        for x in TypeChecking.VALUES.values():
            out += [form.replace("{}", x) for form in TypeChecking.FORMS]
            out.append(f'true or ({x} + "a" == 1)')
        out += [f"for any i in (1..2) : ({v} == 1)" for v in ("i", "k")]
        return list(dict.fromkeys(out))

    @staticmethod
    def compiles(condition: str) -> bool:
        try:
            Rules.compile(
                TypeChecking.WRAP.format(condition), modules={"tests": ReferenceSuite.MODULE}
            )
        except RuleError:
            return False
        return True


class TestTypeChecking:
    def test_the_battery_is_the_one_the_reference_answered(self) -> None:
        cases, expected = TypeChecking.cases(), TypeChecking.EXPECTED
        assert (len(cases), cases[0], cases[-1]) == (
            expected["count"],
            expected["first"],
            expected["last"],
        )

    def test_every_case_compiles_exactly_when_the_reference_compiles_it(self) -> None:
        bits = base64.b64decode(TypeChecking.EXPECTED["compiles"])
        wrong = [
            (condition, want)
            for i, condition in enumerate(TypeChecking.cases())
            if TypeChecking.compiles(condition) != (want := bool(bits[i >> 3] >> (i & 7) & 1))
        ]
        assert wrong == [], f"{len(wrong)} differ, first: {wrong[:5]}"


class TestMatches:
    """Behaviour checked against the reference engine when this was written."""

    @pytest.mark.parametrize(
        ("rule", "data", "offsets"),
        [
            (
                "rule r { strings: $a = /a+/ condition: $a }",
                b"aaaa",
                [(0, 4), (1, 3), (2, 2), (3, 1)],
            ),
            ('rule r { strings: $a = "aa" condition: $a }', b"aaaa", [(0, 2), (1, 2), (2, 2)]),
            (
                "rule r { strings: $a = { 61 [0-2] 62 } condition: $a }",
                b"aaab",
                [(0, 4), (1, 3), (2, 2)],
            ),
            (
                'rule r { strings: $a = "ab" fullword condition: $a }',
                b"ab xab ab_ ab.",
                [(0, 2), (7, 2), (11, 2)],
            ),
            (
                'rule r { strings: $a = "ab" wide ascii condition: $a }',
                b"ab a\x00b\x00",
                [(0, 2), (3, 4)],
            ),
            (
                'rule r { strings: $a = "Ab" nocase condition: $a }',
                b"ab AB aB",
                [(0, 2), (3, 2), (6, 2)],
            ),
        ],
    )
    def test_every_start_is_a_match_as_the_reference_reports(
        self, rule: str, data: bytes, offsets: list
    ) -> None:
        (match,) = Rules.compile(rule).match(data)
        assert [(at, len(text)) for at, _, text in match.strings] == offsets

    def test_base64_at_every_alignment(self) -> None:
        rule = Rules.compile('rule r { strings: $a = "This program cannot" base64 condition: $a }')
        for prefix in (b"", b"z", b"zz"):
            assert rule.match(base64.b64encode(prefix + b"This program cannot be run"))


class Counted(Mapping[int, Any]):
    """An array that counts the items read from it, as a table that decodes on access would."""

    def __init__(self, items: dict[int, Any]) -> None:
        self.items, self.reads = items, 0

    def __getitem__(self, i: int) -> Any:
        value = self.items[i]  # an absent slot raises before it counts as read
        self.reads += 1
        return value

    def __iter__(self) -> Iterator[int]:
        return iter(self.items)

    def __len__(self) -> int:
        return len(self.items)


class TestLoopsOverLazyArrays:
    @staticmethod
    def module(items: Counted) -> Module:
        schema = Record({"items": Seq(Scalar.INT)})
        return Module(schema, lambda file: {"items": items})

    def test_each_element_is_read_once_and_only_by_the_loop(self) -> None:
        items = Counted({0: 1, 1: 2, 3: 4})  # slot 2 not filled: undefined
        rules = Rules.compile(
            'import "lazy" rule r { condition: for 3 x in lazy.items : (x > 0) }',
            modules={"lazy": TestLoopsOverLazyArrays.module(items)},
        )
        assert rules.match(b"")  # 1, 2 and 4 count; the empty slot is undefined, not true
        assert items.reads == 3  # each filled slot read once, the gap never decoded

    def test_a_long_loop_reads_each_element_once(self) -> None:
        items = Counted({i: i for i in range(1000)})
        rules = Rules.compile(
            'import "lazy" rule r { condition: for 0 x in lazy.items : (false) }',
            modules={"lazy": TestLoopsOverLazyArrays.module(items)},
        )
        assert rules.match(b"")
        assert items.reads == 1000  # the loop reads each element as it reaches it, once


class TestRangesDecidedAtRunTime:
    """A for range whose bounds are known only when the rule runs; the answers are YARA 4.5.8's and
    YARA-X 1.21.0's, which agree, on a one-byte file. A range found reversed there is no domain:
    every quantifier is false (a .NET DLL with no exports, `for all i in (0 ..
    pe.number_of_exports - 1)`, matched a YARA-Forge rule the reference does not)."""

    @pytest.mark.parametrize(
        ("condition", "want"),
        [
            ("for all i in (0 .. filesize - 2) : ( false )", False),
            ("for any i in (0 .. filesize - 2) : ( true )", False),
            ("for none i in (0 .. filesize - 2) : ( true )", False),
            ("for 0 i in (0 .. filesize - 2) : ( true )", False),
            ("not for all i in (0 .. filesize - 2) : ( false )", True),
            ("for all i in (filesize + 1 .. filesize) : ( false )", False),
            ("for all i in (filesize - 3 .. filesize) : ( true )", True),
            ("for all i in (filesize + 4 .. filesize + 4) : ( i == 5 )", True),
        ],
    )
    def test_the_loop_answers_as_the_references(self, condition: str, want: bool) -> None:
        rules = Rules.compile(f"rule r {{ condition: {condition} }}")
        assert bool(rules.match(b"x")) is want


class TestAnonymousStrings:
    def test_an_anonymous_string_is_reported_as_dollar(self) -> None:
        """As the reference reports it (YARA-Forge's GODMODERULES_IDDQD_God_Mode_Rule, 31 Oct)."""
        rules = Rules.compile('rule r { strings: $ = "AB" $ = "CD" condition: all of them }')
        (match,) = rules.match(b"xABxCD")
        assert sorted(match.strings) == [(1, "$", b"AB"), (4, "$", b"CD")]


class TestAtOffsets:
    """The offset after `at` is a whole arithmetic expression, as the reference's grammar reads
    it (signature collections write `$name at @crc[1] + 16`); a comparison or `and` ends it."""

    def test_arithmetic_after_at_is_the_offset(self) -> None:
        rules = Rules.compile(
            'rule r { strings: $c = "C" $n = "N" condition: $n at @c[1] + 2 * 2 }'
        )
        assert rules.match(b"xC123N")
        assert not rules.match(b"xC12N")

    def test_and_ends_the_offset(self) -> None:
        rules = Rules.compile('rule r { strings: $a = "A" condition: $a at 1 + 1 and #a == 1 }')
        assert rules.match(b"xxA")
        assert not rules.match(b"xxAA")

    def test_of_at_takes_the_whole_expression_too(self) -> None:
        rules = Rules.compile('rule r { strings: $a = "A" condition: any of them at 1 + 1 }')
        assert rules.match(b"xxA")
        assert not rules.match(b"xA")

    def test_a_test_after_at_is_refused(self) -> None:
        with pytest.raises(RuleError, match="at takes a value"):
            Rules.compile('rule r { strings: $a = "A" condition: $a at not true }')


class TestHostileInput:
    def test_a_whitespace_flood_does_not_make_a_regex_slow(self) -> None:
        rules = Rules.compile(r"rule r { strings: $a = /\s*\(/ condition: $a }")
        # CPU time: the work runs in this process, so a loaded machine does not stretch it.
        started = time.process_time()
        assert not rules.match(b" " * 2_000_000, timeout=60)
        assert time.process_time() - started < 60

    def test_an_expression_re_would_backtrack_on_runs_on_the_linear_engine(self) -> None:
        rules = Rules.compile(r"rule r { strings: $a = /(\s*,\s*\d{1,3}){19,}x/ condition: $a }")
        # CPU time: the work runs in this process, so a loaded machine does not stretch it.
        started = time.process_time()
        assert not rules.match(b"1" + b" , 1" * 5000 + b"y", timeout=60)
        assert time.process_time() - started < 60

    def test_the_deadline_stops_matching(self) -> None:
        rules = Rules.compile("rule r { strings: $a = { 61 [-] 62 } condition: $a }")
        with pytest.raises(RuleError, match="longer than the time allowed"):
            rules.match(b"a" * 3_000_000, timeout=0.001)

    def test_includes_are_refused(self) -> None:
        with pytest.raises(RuleError, match="include"):
            Rules.compile('include "x.yar"\nrule r { condition: true }')


class TestIncludes:
    """`include` reads files under one root, relative to the including file, as the reference
    does; it never reads outside the root, follows a cycle, or exceeds the byte budget."""

    @staticmethod
    def tree(root: Path, files: dict[str, str]) -> None:
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text, encoding="utf-8")

    def test_an_index_includes_its_members_relative_to_each_file(self, tmp_path: Path) -> None:
        self.tree(
            tmp_path,
            {
                "index.yar": 'include "./malware/a.yar"\nrule top { condition: a and b }',
                "malware/a.yar": 'include "../utils/b.yar"\nrule a { condition: true }',
                "utils/b.yar": "private rule b { condition: true }",
            },
        )
        top = tmp_path / "index.yar"
        rules = Rules.compile(top.read_text(encoding="utf-8"), includes=Includes(tmp_path, top=top))
        assert [r.name for r in rules.rules] == ["b", "a", "top"]
        assert [m.rule for m in rules.match(b"x")] == ["a", "top"]

    def test_a_file_outside_the_root_is_refused(self, tmp_path: Path) -> None:
        self.tree(
            tmp_path, {"c/index.yar": 'include "../x.yar"', "x.yar": "rule x { condition: true }"}
        )
        top = tmp_path / "c" / "index.yar"
        with pytest.raises(RuleError, match="outside the rule collection"):
            Rules.compile(top.read_text(encoding="utf-8"), includes=Includes(top.parent, top=top))

    def test_a_link_out_of_the_root_is_refused(self, tmp_path: Path) -> None:
        self.tree(
            tmp_path, {"c/index.yar": 'include "link.yar"', "x.yar": "rule x { condition: true }"}
        )
        (tmp_path / "c" / "link.yar").symlink_to(tmp_path / "x.yar")
        top = tmp_path / "c" / "index.yar"
        with pytest.raises(RuleError, match="outside the rule collection"):
            Rules.compile(top.read_text(encoding="utf-8"), includes=Includes(top.parent, top=top))

    @pytest.mark.parametrize(
        # As a rule author writes them: forward slashes, or a backslash escaped (\\\\), since a bare
        # backslash in a rule string is an escape and is refused before the path is read.
        "name",
        ["/etc/other.yar", "//host/share/x.yar", "C:/x.yar", "C:x.yar", "C:\\\\x.yar"],
    )
    def test_an_absolute_name_is_refused(self, tmp_path: Path, name: str) -> None:
        """The same refusal on every platform: Windows does not call `/etc/x` absolute."""
        with pytest.raises(RuleError, match="an absolute path"):
            Rules.compile(f'include "{name}"', includes=Includes(tmp_path))

    def test_a_cycle_is_refused(self, tmp_path: Path) -> None:
        self.tree(tmp_path, {"a.yar": 'include "b.yar"', "b.yar": 'include "a.yar"'})
        top = tmp_path / "a.yar"
        with pytest.raises(RuleError, match="an include cycle"):
            Rules.compile(top.read_text(encoding="utf-8"), includes=Includes(tmp_path, top=top))

    def test_the_byte_budget_covers_every_included_file(self, tmp_path: Path) -> None:
        self.tree(tmp_path, {"a.yar": "rule a { condition: true }" + " " * 100})
        with pytest.raises(RuleError, match="over the size limit"):
            Rules.compile('include "a.yar"', includes=Includes(tmp_path, max_bytes=64))

    def test_the_closure_lists_every_file_read_at_any_depth(self, tmp_path: Path) -> None:
        self.tree(
            tmp_path,
            {
                "a.yar": 'include "b/c.yar"',
                "b/c.yar": 'include "d.yar"',
                "b/d.yar": "rule d { condition: true }",
            },
        )
        top = tmp_path / "a.yar"
        read = Includes(tmp_path, top=top).closure(top.read_text(encoding="utf-8"))
        assert read == [tmp_path.resolve() / "b" / "c.yar", tmp_path.resolve() / "b" / "d.yar"]

    def test_an_error_in_an_included_file_names_that_file(self, tmp_path: Path) -> None:
        self.tree(tmp_path, {"bad.yar": "rule a { condition: $x }"})
        with pytest.raises(RuleError, match="undefined string"):
            Rules.compile('include "bad.yar"', includes=Includes(tmp_path))
        self.tree(tmp_path, {"worse.yar": "rule a { condition: true and }"})
        with pytest.raises(RuleError, match=r"worse\.yar line 1"):
            Rules.compile('include "worse.yar"', includes=Includes(tmp_path))


class TestSyntaxMistakesAreNamed:
    @pytest.mark.parametrize(
        ("source", "reason"),
        [
            ('rule r { condition: "a" matches "b" }', "matches needs a regular expression"),
            ('rule r { condition: "a" matches /(/ }', "does not compile"),
            ('rule r { strings: $a = "x" condition: $a in (-1..5) }', "lower bound is negative"),
            (
                'rule r { strings: $a = "x" condition: $a in (5..1) }',
                "lower bound is above its upper",
            ),
            ('rule r { strings: $a = "x" condition: any of (1) }', "string set holds"),
            ('rule r { strings: $a = "x" condition: -1 of ($a) }', "negative quantifier"),
            ("import 5 rule r { condition: true }", "import needs a module name"),
            ("rule r { condition: true } rule r { condition: true }", "defined twice"),
            ("rule r { meta: a = [1] condition: true }", "a meta value must be"),
            ("rule r { strings: $a = 5 condition: $a }", "a string definition must be"),
        ],
    )
    def test_each_is_refused(self, source: str, reason: str) -> None:
        with pytest.raises(RuleError, match=reason):
            Rules.compile(source)

    def test_an_include_without_a_file_name_is_refused(self, tmp_path) -> None:
        with pytest.raises(RuleError, match="include needs a file name"):
            Rules.compile("include 5 rule r { condition: true }", includes=Includes(tmp_path))

    def test_percent_quantifiers_and_a_negative_meta_number_are_read(self) -> None:
        source = (
            'rule r { meta: a = -5 strings: $a = "x" $b = "y" '
            "condition: 50% of them and 1 % of ($a, $b) }"
        )
        assert [m.rule for m in Rules.compile(source).match(b"x y")] == ["r"]

    def test_a_negative_bound_and_a_negative_percentage_are_refused(self) -> None:
        with pytest.raises(RuleError, match="lower bound is negative"):
            Rules.compile('rule r { strings: $a = "x" condition: $a in (-1..5) }')
        with pytest.raises(RuleError, match="negative quantifier"):
            Rules.compile('rule r { strings: $a = "x" condition: -1 % of ($a) }')

    def test_percent_loops_are_read(self) -> None:
        source = (
            'rule r { strings: $a = "x" $b = "y" '
            "condition: for 50 % of ($a, $b) : ($) and for (25 * 2) % of ($a, $b) : ($) }"
        )
        assert [m.rule for m in Rules.compile(source).match(b"x")] == ["r"]

    def test_a_minus_before_something_other_than_a_number_is_no_meta_value(self) -> None:
        with pytest.raises(RuleError):
            Rules.compile('rule r { meta: a = - "x" condition: true }')


class TestCaseFoldedSearches:
    @staticmethod
    def hits(source: str, data: bytes) -> list[tuple[str, list[str]]]:
        return sorted(
            (m.rule, sorted({hit[1] for hit in m.strings}))
            for m in Rules.compile(source).match(data)
        )

    def test_a_nocase_text_string_is_found_in_every_spelling(self) -> None:
        source = 'rule r { strings: $a = "Secret" nocase condition: #a == 3 }'
        assert self.hits(source, b"secret SECRET sEcReT") == [("r", ["$a"])]

    def test_two_nocase_strings_share_the_case_folded_data(self) -> None:
        source = 'rule r { strings: $a = "alpha" nocase $b = "beta" nocase $c = "alpha" condition: $a and $b and not $c }'
        assert self.hits(source, b"ALPHA Beta") == [("r", ["$a", "$b"])]

    def test_a_nocase_pattern_needs_its_required_run_in_any_case(self) -> None:
        source = r"rule r { strings: $a = /token[0-9]{2}x/ nocase condition: $a }"
        assert self.hits(source, b"TOKEN42X") == [("r", ["$a"])]
        assert self.hits(source, b"tok42x") == []

    def test_a_pattern_whose_required_run_is_absent_is_not_searched(self) -> None:
        source = (
            r"rule r { strings: $a = /key=[a-f0-9]{8}/ $b = /key=[0-9]{4}/ condition: any of them }"
        )
        assert self.hits(source, b"no such thing here") == []
        assert self.hits(source, b"key=1234") == [("r", ["$b"])]


class TestBuildingConditions:
    @staticmethod
    def rules(source: str, data: bytes = b"xx ab xx") -> list[str]:
        return [m.rule for m in Rules.compile(source).match(data)]

    @pytest.mark.parametrize(
        ("condition", "reason"),
        [
            ("9223372036854775807 + 1 > 0", "integer overflow"),
            ("1 \\ 0 == 0", "division by zero"),
            ("$", "undefined string"),
            ("for any i, j in (1..2) : (true)", "range takes one variable"),
            ("for any i, j in (1, 2) : (true)", "list takes one variable"),
            ("nothing_here", "undefined identifier"),
            ("r0.field", "is a rule, not a structure"),
            ("pe.machine.low == 1", "is not a field of"),
            ("pe.machine[0] == 1", "cannot be indexed"),
            ("pe.machine() == 1", "only a function can be called"),
        ],
    )
    def test_each_mistake_is_named(self, condition: str, reason: str) -> None:
        source = f'import "pe" rule r0 {{ condition: true }} rule r {{ strings: $a = "ab" condition: ({condition}) and $a }}'
        with pytest.raises(RuleError, match=reason):
            Rules.compile(source)

    def test_ranges_with_bounds_known_only_at_scan_time(self) -> None:
        source = 'rule r { strings: $a = "ab" condition: $a in (0..filesize) and #a in (0..filesize) == 1 }'
        assert self.rules(source) == ["r"]

    def test_negating_and_inverting_a_scan_time_value(self) -> None:
        assert self.rules("rule r { condition: -filesize == -8 and ~filesize == -9 }") == ["r"]

    def test_a_loop_over_strings_binds_each_to_the_dollar_sign(self) -> None:
        source = 'rule r { strings: $a = "ab" $b = "zz" condition: for 1 of ($a, $b) : (# == 1) }'
        assert self.rules(source) == ["r"]
        source = 'rule r { strings: $a = "ab" $b = "zz" condition: for all of ($a, $b) : ($) }'
        assert self.rules(source) == []


class TestPatternMistakes:
    @pytest.mark.parametrize(
        ("definition", "reason"),
        [
            ("/a{1,99999}/", "repeat interval too large"),
            ("/(a/", "syntax error in a regular expression"),
            ("/[é]/", "non-ASCII character in a character class"),
            ("{ 4D /* open }", "unterminated comment"),
            ("{ 4D ~ }", "~ without a byte"),
            ("{ 4D ( 5A }", "syntax error in a hex pattern"),
            ("{ 4D ( 5A [300] 00 | 01 ) }", "not allowed inside alternatives"),
            ("{ 4D [5-2] 5A }", "invalid jump range"),
        ],
    )
    def test_each_is_refused_with_its_reason(self, definition: str, reason: str) -> None:
        with pytest.raises(RuleError, match=reason):
            Rules.compile(f"rule r {{ strings: $a = {definition} condition: $a }}")

    @pytest.mark.parametrize(
        ("source", "reason"),
        [
            (b"", "an empty regular expression"),
            (b"{2}", "nothing to repeat"),
            (b"a)", "syntax error in a regular expression"),
            (b"\\", "illegal escape sequence"),
            (b"[\\", "illegal escape sequence"),
        ],
    )
    def test_a_regular_expression_the_reader_refuses(self, source: bytes, reason: str) -> None:
        from cordon_scanner.detect.binary.rule_engine.pattern import PatternError
        from cordon_scanner.detect.binary.rule_engine.pattern_readers import RegexReader

        with pytest.raises(PatternError, match=reason):
            RegexReader(source).read()

    @pytest.mark.parametrize(
        ("source", "reason"),
        [
            ("{ 4D GG }", "invalid character in a hex pattern"),
            ("{ 4D [1-x] 5A }", "invalid character in a hex pattern jump"),
            ("{ 4D ~ }", "~ without a byte"),
            ("{ 4D } 5A }", "syntax error in a hex pattern"),
            ("{ 4D [1 2] 5A }", "syntax error in a hex pattern"),
            ("4D", "syntax error in a hex pattern"),
        ],
    )
    def test_a_hex_pattern_the_reader_refuses(self, source: str, reason: str) -> None:
        from cordon_scanner.detect.binary.rule_engine.pattern import PatternError
        from cordon_scanner.detect.binary.rule_engine.pattern_readers import HexReader

        with pytest.raises(PatternError, match=reason):
            HexReader(source).read()

    @pytest.mark.parametrize(
        ("definition", "data", "hit"),
        [
            ("{ ~4D 5A }", b"\x00\x4e\x5a", True),
            ("{ ~4D 5A }", b"\x4d\x5a", False),
            ("{ ~?D 5A }", b"\x4e\x5a", True),
            ("{ 4D [-] 5A }", b"\x4d\x00\x00\x00\x5a", True),
            ("/[^]a]b/", b"xb", True),
            ("/[\\n]x/", b"\nx", True),
        ],
    )
    def test_negated_masked_and_open_forms_are_read(
        self, definition: str, data: bytes, hit: bool
    ) -> None:
        rules = Rules.compile(f"rule r {{ strings: $a = {definition} condition: $a }}")
        assert bool(rules.match(data)) is hit


class TestByteTestsAfterAJump:
    @pytest.mark.parametrize(
        ("hexes", "data", "hit"),
        [
            ("4D [1-3] ~00 5A", b"\x4d\x01\x07\x5a", True),
            ("4D [1-3] ~00 5A", b"\x4d\x01\x00\x5a", False),
            ("4D [1-3] ?A 5A", b"\x4d\x01\x3a\x5a", True),
            ("4D [1-3] ~?A 5A", b"\x4d\x01\x3b\x5a", True),
            ("4D [1-3] ~?A 5A", b"\x4d\x01\x3a\x5a", False),
            ("4D ( ~00 | 01 ) [1-2] 5A", b"\x4d\x09\x00\x5a", True),
        ],
    )
    def test_each_kind_of_byte_test_is_read_after_a_jump(
        self, hexes: str, data: bytes, hit: bool
    ) -> None:
        rules = Rules.compile(f"rule r {{ strings: $a = {{ {hexes} }} condition: $a }}")
        assert bool(rules.match(data)) is hit


class TestReadingRuleText:
    def test_comments_across_lines_and_inside_hex_strings(self) -> None:
        source = "rule r {\n /* a\n b */ strings: $a = { 4D /* c */ 5A // d\n } condition: $a }"
        assert [m.rule for m in Rules.compile(source).match(b"MZ")] == ["r"]

    @pytest.mark.parametrize(
        ("source", "reason"),
        [
            ("rule r { condition: true } /* open", "unterminated comment"),
            ("rule r { condition: true } `", "unexpected character"),
            ('rule r { strings: $a = "open condition: $a }', "unterminated string"),
            ('rule r { strings: $a = "\\xZ1" condition: $a }', "without two hex digits"),
            ('rule r { strings: $a = "\\q" condition: $a }', "unknown escape"),
        ],
    )
    def test_each_mistake_in_the_text_is_named(self, source: str, reason: str) -> None:
        with pytest.raises(RuleError, match=reason):
            Rules.compile(source)

    @pytest.mark.parametrize("hexes", ["{ }", "{ 4D /* open }", "{ 4D ! }"])
    def test_a_brace_that_is_no_hex_string_is_not_read_as_one(self, hexes: str) -> None:
        with pytest.raises(RuleError):
            Rules.compile(f"rule r {{ strings: $a = {hexes} condition: $a }}")

    def test_the_anchor_index_is_built_once_for_the_set(self) -> None:
        rules = Rules.compile('rule r { strings: $a = "ab" $b = "cd" condition: any of them }')
        index, strings = rules.index()
        assert len(strings) == 2 and rules.index()[0] is index

    def test_data_for_a_module_the_rules_do_not_have_is_refused(self) -> None:
        rules = Rules.compile("rule r { condition: true }")
        with pytest.raises(RuleError, match="modules the rules do not have"):
            rules.match(b"", given={"nope": object()})


class TestPatternsTooLargeToLayOut:
    @pytest.mark.parametrize(
        "definition",
        [
            "/" + "a?" * 40000 + "/",
            "/(" + "b" * 40000 + "|c)d/",
            "/(a{0}){2,3}/",
        ],
        # short ids: a test id becomes an environment variable, which Windows caps at 32,767 characters
        ids=["many-optional", "long-alternative", "empty-repeat"],
    )
    def test_each_is_refused_rather_than_laid_out_wrong(self, definition: str) -> None:
        with pytest.raises(RuleError, match=r"too (complex|large) to lay out"):
            Rules.compile(f"rule r {{ strings: $a = {definition} condition: $a }}")


class TestBuildingRefusals:
    def test_a_match_that_needs_too_many_threads_names_its_rule(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.detect.binary.rule_engine import threads

        monkeypatch.setattr(threads, "MAX_THREADS", 2)
        rules = Rules.compile('rule r { condition: "' + "ab" * 50 + '" matches /a[ab]{0,40}b/ }')
        with pytest.raises(RuleError, match="rule r: a pattern needed too many threads"):
            rules.match(b"")

    def test_every_condition_the_grammar_makes_has_a_build(self) -> None:
        from cordon_scanner.detect.binary.rule_engine import syntax
        from cordon_scanner.detect.binary.rule_engine.build import Builder

        made = {
            c
            for c in vars(syntax).values()
            if isinstance(c, type)
            and issubclass(c, syntax.Node)
            and c.__module__ == syntax.__name__
        }
        assert made - set(Builder.BUILDS) == {syntax.Node, syntax.Test, syntax.Pattern}


class TestPatternReaders:
    """The regex and hex readers on their edges: a brace that is a byte, a stray closer, `\\x`
    escapes, an unterminated hex comment, and each jump form."""

    @staticmethod
    def regex(source: bytes) -> Any:
        from cordon_scanner.detect.binary.rule_engine.pattern_readers import RegexReader

        return RegexReader(source).read()

    @staticmethod
    def hexes(source: str) -> Any:
        from cordon_scanner.detect.binary.rule_engine.pattern_readers import HexReader

        return HexReader(source).read()

    def test_a_brace_that_is_no_count_is_a_byte_and_a_stray_closer_is_refused(self) -> None:
        from cordon_scanner.detect.binary.rule_engine.pattern import PatternError

        assert self.regex(b"a{x") is not None
        for source in (b"a)", b"+a"):
            with pytest.raises(PatternError, match="syntax error in a regular expression"):
                self.regex(source)

    def test_hex_escapes_need_two_hex_digits(self) -> None:
        from cordon_scanner.detect.binary.rule_engine.pattern import PatternError
        from cordon_scanner.detect.binary.rule_engine.pattern_readers import RegexReader

        assert RegexReader._escape_value(b"\\x41") == 0x41
        assert RegexReader._escape_value(b"\\n") == 0x0A
        with pytest.raises(PatternError, match="illegal escape"):
            RegexReader._escape_value(b"\\xZ1")

    def test_an_unterminated_comment_in_a_hex_pattern_is_refused(self) -> None:
        from cordon_scanner.detect.binary.rule_engine.pattern import PatternError

        with pytest.raises(PatternError, match="unterminated comment"):
            self.hexes("{ 41 /* open }")

    @pytest.mark.parametrize("jump", ["[1]", "[2-]", "[2-4]"])
    def test_each_jump_form_reads(self, jump: str) -> None:
        assert self.hexes("{ 41 " + jump + " 42 }") is not None

    @pytest.mark.parametrize("jump", ["[]", "[2--]", "[2-4-]"])
    def test_a_jump_that_is_not_numbers_is_refused(self, jump: str) -> None:
        from cordon_scanner.detect.binary.rule_engine.pattern import PatternError

        with pytest.raises(PatternError):
            self.hexes("{ 41 " + jump + " 42 }")


class TestEngineSmallEdges:
    def test_a_hex_string_that_does_not_close_is_none(self) -> None:
        from cordon_scanner.detect.binary.rule_engine.tokens import Tokens

        assert Tokens.hex_close("{ 41 /* open", 0) is None
        assert Tokens.hex_close("{ 41 // to the end", 0) is None
        assert Tokens.hex_close("{ 41 ! }", 0) is None
        assert Tokens.hex_close("{ 41", 0) is None
        assert Tokens.hex_close("{ 41 }", 0) == 6

    def test_a_chain_past_its_deadline_stops_and_a_position_outside_runs_is_its_own_start(
        self,
    ) -> None:
        import time

        from cordon_scanner.detect.binary.rule_engine.chain import Chain

        with pytest.raises(TimeoutError):
            Chain._in_time(time.monotonic() - 1)
        assert Chain._run_start([(0, 4), (10, 12)], 6) == 6
        assert Chain._run_start([(0, 4), (10, 12)], 11) == 10


class TestCompileErrorsKeepTheirMessage:
    """A rule that does not parse or does not build is refused with the rule error itself, never a
    wrapped one, and an `at` with a non-constant offset leaves the string loose."""

    @pytest.mark.parametrize(
        "source",
        ["rule r { condition: }", 'rule r { strings: $a = "x" condition: $a and undefined_name }'],
    )
    def test_the_rule_error_is_raised_as_it_is(self, source: str) -> None:
        with pytest.raises(RuleError) as caught:
            Rules.compile(source)
        assert "do not parse" not in str(caught.value) and "do not compile" not in str(caught.value)

    def test_a_string_at_a_computed_offset_is_matched_anywhere_it_is(self) -> None:
        rules = Rules.compile(
            'rule r { strings: $a = "ab" $b = "cd" condition: for any of ($*) : ($ at (1 + 1)) }'
        )
        assert rules.match(b"xxab")
        assert not rules.match(b"xab")


class TestOfOverRules:
    def test_an_of_that_names_rules_in_a_rule_with_strings_is_evaluated(self) -> None:
        rules = Rules.compile(
            'rule a { condition: true } rule b { strings: $x = "q" condition: $x and any of (a) }'
        )
        assert [m.rule for m in rules.match(b"q")] == ["a", "b"]
        assert [m.rule for m in rules.match(b"z")] == ["a"]


class TestAutomatonEdges:
    def test_a_needle_given_twice_is_refused(self) -> None:
        from cordon_scanner.detect.binary.rule_engine.anchoring.automaton import Automaton

        with pytest.raises(ValueError, match="needle is given twice"):
            Automaton([b"ab", b"ab"], native=False)

    def test_a_wide_xor_match_that_breaks_partway_is_no_match(self) -> None:
        from cordon_scanner.detect.binary.rule_engine.anchoring.automaton import Compare

        key = 0x21
        good = bytes(x for b in b"abc" for x in (b ^ key, key))
        assert Compare.xored_wide(good, 0, b"abc") == 6
        broken = good[:2] + bytes([good[2] ^ 1]) + good[3:]
        assert Compare.xored_wide(broken, 0, b"abc") == 0
