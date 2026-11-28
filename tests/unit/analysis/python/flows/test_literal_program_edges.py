"""What a module computes from its own literals alone, and whether the computing hid anything (`analysis/python/flows/staged/literal_program.py`)."""

from __future__ import annotations

import ast

import pytest

from cordon_scanner.analysis.python.flows.staged.literal_program import (
    LiteralExpressions,
    LiteralProgram,
)


class _Kit:
    @staticmethod
    def fold(source: str) -> tuple[str | None, bool]:
        """What the argument of the file's last `exec(...)` folds to, and whether it hid a text."""
        tree = ast.parse(source)
        call = next(
            n
            for n in reversed(list(ast.walk(tree)))
            if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "exec"
        )
        return LiteralProgram.folded(tree, call.args[0])

    @staticmethod
    def spelled(source: str) -> tuple[str | None, bool]:
        tree = ast.parse(source)
        call = next(
            n
            for n in reversed(list(ast.walk(tree)))
            if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "exec"
        )
        return LiteralProgram.spelled_out(tree, call.args[0])


class TestExpressions:
    @pytest.mark.parametrize(
        ("expression", "value", "hidden"),
        [
            ('"pip " + "install"', "pip install", False),
            ("chr(104) + chr(105)", "hi", True),
            ('"abcdef"[2]', "c", True),
            ('"hello"[1:3]', "el", False),
            ('"hello"[::-1]', "olleh", True),
            ('"".join(reversed("olleh"))', "hello", True),
            ('"".join(map(chr, [104, 105]))', "hi", True),
            ('"".join(chr(t + 1) for t in [103, 104])', "hi", True),
            ('"".join([c for c in "ab"])', "ab", False),
            ('"yes" if 1 < 2 else "no"', "yes", False),
            ('"yes" if "a" == "b" else "no"', "no", False),
            ("str(len('abc'))", "3", False),
            ('b"hi".decode()', "hi", False),
            ("chr(5 ^ 100)", "a", True),
            ("str(-3)", "-3", False),
        ],
    )
    def test_each_supported_expression_folds_to_its_text_and_says_whether_it_hid_one(
        self, expression: str, value: str, hidden: bool
    ) -> None:
        assert _Kit.fold(f"exec({expression})\n") == (value, hidden)

    @pytest.mark.parametrize(
        "expression",
        [
            "undefined_name",
            "chr(-1)",
            "chr('x')",
            '"abc"[10]',
            '"abc"[::0]',
            '"abc"["x"]',
            '"a" < 1',
            '"a" < "b" < "c"',
            "1 // 0",
            "-'text'",
            'foo("x")',
            'f(x="y")',
            '"".join([1, 2])',
            '"".join(c for c in "ab" if c)',
            '"".join(c for a in "ab" for c in a)',
            '"".join(c for c in 5)',
            "[1, 2, 3]",
            "x.y",
            "None",
            "1.5",
            "True",
            "'ab' * 'c'",
            "len(5)[0]",
            "5[0]",
            "''.join(reversed(5))",
            "str([1])",
            "len(5)",
            "''.join(map(chr, 5))",
            "''.join(map(len, [1]))",
            "''.join(5)",
        ],
    )
    def test_what_the_literals_do_not_determine_folds_to_nothing(self, expression: str) -> None:
        assert _Kit.fold(f"exec({expression})\n") == (None, False)

    def test_a_text_past_the_size_limit_is_not_built(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(LiteralExpressions, "MAX_TEXT", 50)
        assert _Kit.fold('exec("ab" * 100)\n') == (None, False)
        assert _Kit.fold('exec("ab" * 10)\n') == ("ab" * 10, False)

    def test_a_computation_past_the_step_budget_is_not_finished(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(LiteralExpressions, "STEPS", 3)
        assert _Kit.fold('exec("a" + "b" + "c" + "d" + "e")\n') == (None, False)


class TestStatements:
    def test_assignments_augmented_assignments_loops_and_appends_build_a_value(self) -> None:
        source = (
            'alphabet = "abcdefghij"\ntext = ""\n'
            "for i in [7, 4, 11 - 11, 3]:\n    text += alphabet[i]\n"
            "parts = []\nparts.append(text)\nexec(parts[0])\n"
        )
        assert _Kit.fold(source) == ("head", True)

    def test_a_branch_on_a_computed_test_is_taken_and_a_try_is_followed(self) -> None:
        source = (
            'flag = 1 < 2\nif flag:\n    text = "on"\nelse:\n    text = "off"\n'
            'try:\n    text += "!"\nexcept Exception:\n    text = "x"\nexec(text)\n'
        )
        assert _Kit.fold(source) == ("on!", False)

    def test_a_function_called_with_no_arguments_returns_what_its_body_folds_to(self) -> None:
        source = 'def cmd():\n    return "".join(chr(t + 1) for t in [99, 110])\nexec(cmd())\n'
        assert _Kit.fold(source) == ("do", True)

    def test_a_function_that_takes_arguments_or_nests_too_deep_is_not_folded(self) -> None:
        assert _Kit.fold('def f(x):\n    return "a"\nexec(f())\n') == (None, False)
        deep = "def a():\n    return b()\ndef b():\n    return c()\ndef c():\n    return d()\ndef d():\n    return 'x'\nexec(a())\n"
        assert _Kit.fold(deep) == (None, False)

    def test_a_name_computed_with_a_hiding_step_hides_what_reads_it(self) -> None:
        source = 'key = "abc"[1]\nexec(key + "d")\n'
        assert _Kit.fold(source) == ("bd", True)
        assert _Kit.spelled(source) == ("bd", True)


class TestStatementEdges:
    @pytest.mark.parametrize(
        "source",
        [
            "def f():\n    x = 1\nexec(f())\n",
            'text = ""\nfor i, c in [(1, "a")]:\n    text += c\nexec(text)\n',
            'text = ""\nfor c in "ab":\n    text += c\nelse:\n    text += "!"\nexec(text)\n',
            'text = ""\nfor c in 5:\n    text += c\nexec(text)\n',
        ],
    )
    def test_a_statement_the_folding_does_not_model_leaves_the_value_unknown(
        self, source: str
    ) -> None:
        assert _Kit.fold(source) == (None, False)

    def test_a_top_level_statement_the_folding_cannot_model_is_skipped_not_guessed(self) -> None:
        assert _Kit.fold('items = ["a"]\nitems[0] += "b"\nexec(items[0])\n') == ("a", False)
        assert _Kit.fold('text = "a"\ntext.append("b")\nexec(text)\n') == ("a", False)

    def test_bytes_are_read_as_text(self) -> None:
        assert _Kit.fold('exec(b"hi")\n') == ("hi", False)
