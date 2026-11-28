"""Strings a Go file builds at run time (`analysis/go/go_eval.py`), shape by shape: how a literal is read, how a `+` chain is cut, which
expressions resolve and which are left as written, the byte tables a helper decodes, and what the resolved view says beside each use.
Every value is harmless text."""

from __future__ import annotations

from typing import ClassVar

import pytest

from cordon_scanner.analysis.go import go_eval
from cordon_scanner.analysis.go.go_eval import HIDDEN_KEY, MAX_VALUE, GoEval


class TestReadingALiteral:
    @pytest.mark.parametrize(
        ("token", "value"),
        [
            ('"plain"', "plain"),
            ("`raw \\n stays`", "raw \\n stays"),
            ('"tab\\there"', "tab\there"),
            ('"line\\nbreak"', "line\nbreak"),
            ('"back\\\\slash"', "back\\slash"),
            ('"say \\"hi\\""', 'say "hi"'),
            ('"\\x41\\x62"', "Ab"),
            ('"\\u0041"', "A"),
            ('"\\xZZ"', "xZZ"),
            ('"\\u00"', "u00"),
            ('"nul\\0"', "nul\0"),
            ('"unknown\\q"', "unknownq"),
        ],
    )
    def test_a_quoted_or_raw_string_is_its_text(self, token: str, value: str) -> None:
        assert GoEval._literal(token) == value

    @pytest.mark.parametrize("token", ["name", "12", '"open', 'open"', "'c'"])
    def test_anything_else_is_not_a_literal(self, token: str) -> None:
        assert GoEval._literal(token) is None


class TestCuttingAChain:
    def test_the_top_level_pluses_cut_and_the_rest_do_not(self) -> None:
        assert GoEval._terms('"a" + b + f(c + d) + t[1]') == ['"a"', "b", "f(c + d)", "t[1]"]

    def test_a_plus_inside_a_string_does_not_cut(self) -> None:
        assert GoEval._terms('"a+b" + `c+d` + "e\\"+f"') == ['"a+b"', "`c+d`", '"e\\"+f"']

    def test_a_chain_past_the_limit_is_given_up(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(go_eval, "MAX_TABLE", 3)
        assert GoEval._terms(" + ".join("a" * 5)) is None
        assert GoEval._terms(" + ".join("a" * 3)) is not None


class TestWorkingAnExpressionOut:
    STRINGS: ClassVar[dict[str, str]] = {"a": "x", "b": "y", "f(k)": "decoded"}
    TABLES: ClassVar[dict[str, list[str]]] = {"t": ["p", "q", "r"]}

    @pytest.mark.parametrize(
        ("expression", "value"),
        [
            ('"lit"', "lit"),
            ("a", "x"),
            ("a + b", "xy"),
            ('a + "-" + b', "x-y"),
            ("t[1]", "q"),
            ("t[0] + t[2]", "pr"),
            ('string("abc")', "abc"),
            ("string(a)", "x"),
            ('strings.Join(t, "-")', "p-q-r"),
            ("strings.Join(t, `+`)", "p+q+r"),
            ('strings.Join(t, "")', "pqr"),
            ("f(k)", "decoded"),
            ('"lit";', "lit"),
            ('  "lit" ,', "lit"),
        ],
    )
    def test_what_can_be_known_is(self, expression: str, value: str) -> None:
        assert GoEval._value(expression, self.STRINGS, self.TABLES) == value

    @pytest.mark.parametrize(
        "expression",
        [
            "unknown",
            "t[9]",
            "t[1] + unknown",
            "other[0]",
            'strings.Join(other, "-")',
            'os.Getenv("X")',
            '("a" + "b")',
        ],
    )
    def test_what_cannot_be_is_left_alone(self, expression: str) -> None:
        assert GoEval._value(expression, self.STRINGS, self.TABLES) is None

    def test_a_value_past_the_most_is_given_up(self) -> None:
        big = {"big": "x" * (MAX_VALUE // 2 + 1)}
        assert GoEval._value("big + big", big, {}) is None
        assert GoEval._value("big", big, {}) is not None

    def test_a_join_is_cut_to_the_most(self) -> None:
        tables = {"t": ["x" * MAX_VALUE, "y"]}
        assert len(GoEval._value('strings.Join(t, ",")', {}, tables) or "") == MAX_VALUE


class TestByteTables:
    @pytest.mark.parametrize(
        ("body", "value"),
        [
            ("0x41, 0X62, 0x6", b"Ab\x06"),
            ("65, 98", b"Ab"),
            ("0101, 0142", b"Ab"),
            ("'A', 'b'", b"Ab"),
            ("'\\n', '\\t'", b"\n\t"),
            ("'\\x'", b"x"),
        ],
    )
    def test_each_way_of_writing_a_byte(self, body: str, value: bytes) -> None:
        assert GoEval._byte_values(body) == value

    @pytest.mark.parametrize("body", ["", "name", "300", "0x41, 999"])
    def test_a_body_with_no_byte_or_one_past_255_is_not_a_table(self, body: str) -> None:
        assert GoEval._byte_values(body) is None


class TestTheXorHelpers:
    KEYED = (
        "func dec(enc []byte) string {\n"
        "\tout := make([]byte, len(enc))\n"
        "\tfor i, b := range enc {\n"
        "\t\tout[i] = b ^ key[i%len(key)]\n"
        "\t}\n"
        "\treturn string(out)\n"
        "}\n"
    )
    SINGLE = KEYED.replace("key[i%len(key)]", "0x5a")

    def test_a_helper_that_xors_with_a_named_key_reports_the_name(self) -> None:
        assert GoEval.decoders(self.KEYED) == {"dec": b"key"}

    def test_a_helper_that_xors_with_one_byte_reports_it(self) -> None:
        assert GoEval.decoders(self.SINGLE) == {"dec": 0x5A}

    def test_a_key_indexed_by_a_different_name_than_its_length_is_not_a_key(self) -> None:
        other = self.KEYED.replace("len(key)", "len(other)")
        assert GoEval.decoders(other) == {}

    def test_a_function_that_does_not_xor_is_not_a_helper(self) -> None:
        text = "func dec(enc []byte) string {\n\treturn string(enc)\n}\n"
        assert GoEval.decoders(text) == {}

    @staticmethod
    def plain(text: str, key: bytes) -> str:
        return ", ".join(f"0x{b ^ key[i % len(key)]:02x}" for i, b in enumerate(text.encode()))

    def test_a_slice_is_decoded_where_the_helper_is_called_by_a_named_key(self) -> None:
        text = (
            f'var key = []byte("k3y")\nvar enc = []byte{{{self.plain("/etc/hosts", b"k3y")}}}\n'
            + self.KEYED
        )
        assert GoEval.values(text)[0]["dec(enc)"] == "/etc/hosts"

    def test_a_slice_is_decoded_by_a_one_byte_helper(self) -> None:
        text = f"var enc = []byte{{{self.plain('hello', bytes([0x5A]))}}}\n" + self.SINGLE
        assert GoEval.values(text)[0]["dec(enc)"] == "hello"

    def test_a_key_held_in_a_string_is_read_too(self) -> None:
        text = f'var key = "k3y"\nvar enc = []byte{{{self.plain("abc", b"k3y")}}}\n' + self.KEYED
        assert GoEval.values(text)[0].get("dec(enc)") == "abc"

    def test_a_helper_whose_key_is_nowhere_in_the_file_decodes_nothing(self) -> None:
        text = f"var enc = []byte{{{self.plain('abc', b'k3y')}}}\n" + self.KEYED
        assert "dec(enc)" not in GoEval.values(text)[0]

    def test_a_slice_given_as_a_converted_string_is_a_table_of_its_bytes(self) -> None:
        text = 'var key = []byte("k3y")\nvar enc = []byte("\\x01\\x02")\n' + self.KEYED
        assert (
            GoEval.values(text)[0]["dec(enc)"]
            == bytes(b ^ k for b, k in zip(b"\x01\x02", b"k3y", strict=False)).decode()
        )

    def test_a_slice_with_a_value_past_255_is_not_a_table(self) -> None:
        text = 'var key = []byte("k")\nvar enc = []byte{300}\n' + self.KEYED
        assert "dec(enc)" not in GoEval.values(text)[0]


class TestATableOfStrings:
    @pytest.mark.parametrize(
        ("body", "items"),
        [
            ('"a", "b"', ["a", "b"]),
            ('"a",\n\t"b",\n', ["a", "b"]),
            ('`raw`, "x\\"y"', ["raw", 'x"y']),
            ("", []),
        ],
    )
    def test_a_body_of_literals_is_its_items(self, body: str, items: list[str]) -> None:
        assert GoEval._items(body) == items

    @pytest.mark.parametrize("body", ['"a", b', '"open', "`open", '"a" "b" c', '"a\nb"'])
    def test_a_body_holding_anything_else_is_not_a_table(self, body: str) -> None:
        assert GoEval._items(body) is None

    def test_a_table_past_the_limit_is_cut_off(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(go_eval, "MAX_TABLE", 2)
        items = GoEval._items('"a", "b", "c", "d"') or []
        assert len(items) == 3


class TestEveryNameThatCanBeWorkedOut:
    def test_a_file_past_the_limit_is_not_read(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(go_eval, "MAX_TEXT", 10)
        assert GoEval.values('var a = "long enough to pass"\n') == ({}, {})

    def test_strings_tables_and_what_is_built_from_them(self) -> None:
        text = 'var t = []string{"a", "b"}\nvar s = "x"\nvar both = s + t[1]\nvar plain = "p"\n'
        strings, tables = GoEval.values(text)
        assert tables == {"t": ["a", "b"]}
        assert (strings["s"], strings["both"], strings["plain"]) == ("x", "xb", "p")

    def test_a_table_that_is_too_large_or_not_literals_is_dropped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(go_eval, "MAX_TABLE", 2)
        _, tables = GoEval.values('var big = []string{"a", "b", "c"}\nvar bad = []string{x, y}\n')
        assert tables == {}

    def test_the_hidden_names_are_those_built_from_tables_or_decoders(self) -> None:
        text = 'var t = []string{"a"}\nvar s = "x"\nvar built = t[0] + s\nvar copy = s\n'
        strings, _ = GoEval.values(text)
        assert strings[HIDDEN_KEY].split("\x00") == ["built"]

    def test_with_nothing_built_nothing_is_hidden(self) -> None:
        strings, _ = GoEval.values('var s = "x"\n')
        assert strings[HIDDEN_KEY] == ""

    def test_assignment_forms_are_all_read(self) -> None:
        text = 'a := "1"\nvar b = "2"\nvar c string = "3"\nconst d = "4"\n\te := "5"\n'
        strings, _ = GoEval.values(text)
        assert [strings.get(n) for n in "abcde"] == ["1", "2", "3", None, "5"]


class TestWhatTheViewSaysBesideEachUse:
    def test_a_file_with_nothing_to_resolve_is_returned_as_it_is(self) -> None:
        assert GoEval.resolve("package x\n\nfunc f() int {\n\tx := 1\n\t_ = x\n}\n") == (
            "package x\n\nfunc f() int {\n\tx := 1\n\t_ = x\n}\n"
        )

    def test_a_command_with_names_is_rewritten_with_their_values_and_lines_are_kept(self) -> None:
        text = 'a := "sh"\nb := "-c"\nexec.Command(a, b, "echo")\nexec.CommandContext(ctx, a)\n'
        view = GoEval.resolve(text)
        assert 'exec.Command("sh", "-c", "echo")' in view
        assert 'exec.CommandContext(ctx, "sh")' in view
        assert view.count("\n") == text.count("\n")

    def test_an_argument_it_cannot_resolve_is_written_as_it_was(self) -> None:
        view = GoEval.resolve('exec.Command(name, "x")\n')
        assert 'exec.Command(name, "x")' in view

    def test_a_value_with_quotes_and_newlines_is_written_as_a_go_literal(self) -> None:
        text = 'a := "say \\"hi\\"\\nnow"\nexec.Command(a)\n'
        assert 'exec.Command("say \\"hi\\"\\nnow")' in GoEval.resolve(text)

    def test_an_assignment_built_from_a_table_is_followed_by_its_value(self) -> None:
        text = 'var t = []string{"a", "b"}\nvar s = t[0] + t[1]\nexec.Command(s)\n'
        view = GoEval.resolve(text)
        assert 'var s = t[0] + t[1] // = "ab"' in view

    def test_an_assignment_already_written_as_its_value_gets_no_comment(self) -> None:
        text = 'var t = []string{"a"}\nvar s = "a"\nexec.Command(s)\n'
        assert "// =" not in GoEval.resolve(text).split("\n")[1]

    def test_a_decoder_call_is_followed_by_what_it_returns(self) -> None:
        text = TestTheXorHelpers.KEYED + 'var key = []byte("k")\n'
        enc = ", ".join(f"0x{b ^ ord('k'):02x}" for b in b"cmd")
        full = text + f"var enc = []byte{{{enc}}}\nrun(dec(enc))\n"
        assert '// dec(enc) = "cmd"' in GoEval.resolve(full)

    def test_a_one_line_helper_called_with_literals_is_followed_by_its_result(self) -> None:
        text = (
            "func env(a, b string) string { return os.Getenv(a + b) }\n"
            'x := env("GITHUB_", "ENV")\n'
            "func join(a, b string) string { return a + b }\n"
            'y := join("p", "q")\n'
            "exec.Command(x, y)\n"
        )
        view = GoEval.resolve(text)
        assert '// env(...) = os.Getenv("GITHUB_ENV")' in view
        assert '// join(...) = "pq"' in view

    def test_a_helper_called_with_the_wrong_number_or_unknown_arguments_is_not_followed(
        self,
    ) -> None:
        text = (
            "func join(a, b string) string { return a + b }\n"
            'x := join("p")\n'
            'y := join(name, "q")\n'
            'z := other("p", "q")\n'
            "func odd(a string) string { return a + unknown }\n"
            'w := odd("p")\n'
            "exec.Command(x, y, z, w)\n"
        )
        assert "// join(...)" not in GoEval.resolve(text)
        assert "// odd(...)" not in GoEval.resolve(text)


class TestTheLastShapes:
    def test_an_empty_converted_string_is_no_table(self) -> None:
        text = 'var key = []byte("")\nvar enc = []byte{1, 2}\n' + TestTheXorHelpers.KEYED
        assert "dec(enc)" not in GoEval.values(text)[0]

    def test_a_name_that_is_hidden_but_already_written_out_gets_no_comment(self) -> None:
        text = 'var a = []string{"x"}\nvar s = "a"\nexec.Command(s)\n'
        view = GoEval.resolve(text)
        assert "// =" not in view
