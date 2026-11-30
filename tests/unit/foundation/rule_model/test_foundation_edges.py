"""Small edges of the foundation modules: rules written out with every optional part, the restricted YAML reader on documents of
odd shape, JSON with comments and escapes, JSON nested too deep, XML that is cut or malformed, a pinned plain-HTTP connection that
connects, and a policy that names a limit nothing defines."""

from __future__ import annotations

import json
import socket
import types
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.foundation.capabilities import Capability, MatchKind
from cordon_scanner.foundation.config.resolver import ConfigResolver
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.foundation.files.trees import Trees
from cordon_scanner.foundation.formats import safexml, scanned_json
from cordon_scanner.foundation.formats.jsonc import Jsonc
from cordon_scanner.foundation.formats.restricted_yaml import RestrictedYamlParser, _YamlError
from cordon_scanner.foundation.formats.safexml import SafeXml, SafeXmlError, _Reader
from cordon_scanner.foundation.formats.scanned_json import JsonTooDeep, ScannedJson, _Iterative
from cordon_scanner.foundation.limits import DEFAULT_LIMITS
from cordon_scanner.foundation.models import Category, Confidence, Severity
from cordon_scanner.foundation.network.pinned import Pinned, PinnedHTTPConnection
from cordon_scanner.foundation.rule_model import Rule, RuleProvenance
from cordon_scanner.foundation.samples import SampleKinds


class TestRulesWrittenOut:
    def test_a_provenance_names_only_what_it_has(self) -> None:
        assert RuleProvenance("incident").to_dict() == {"kind": "incident"}
        full = RuleProvenance("research", reference="r1", note="n1")
        assert full.to_dict() == {"kind": "research", "reference": "r1", "note": "n1"}

    def test_a_rule_names_every_optional_part_it_has(self) -> None:
        rule = Rule(
            id="X.1",
            category=next(iter(Category)),
            severity=next(iter(Severity)),
            confidence=next(iter(Confidence)),
            title="t",
            message="m",
            remediation="r",
            match_kind=next(iter(MatchKind)),
            languages=("python",),
            ecosystems=("pypi",),
            capability=next(iter(Capability)),
            provenance=RuleProvenance("incident"),
            references=("ref",),
        )
        written = rule.to_dict()
        assert written["languages"] == ["python"] and written["ecosystems"] == ["pypi"]
        assert written["provenance"] == {"kind": "incident"} and written["references"] == ["ref"]
        assert "capability" in written


class TestTheRestrictedYamlReader:
    @staticmethod
    def load(text: str) -> dict[str, Any]:
        return RestrictedYamlParser._load_yaml_subset(text, source="t.yml")

    def test_a_sequence_at_the_top_followed_by_a_key_is_unexpected(self) -> None:
        with pytest.raises(_YamlError, match=r"unexpected indentation"):
            self.load("- a\nb: 1")

    def test_an_item_whose_lines_do_not_make_one_mapping_is_refused(self) -> None:
        with pytest.raises(_YamlError, match=r"could not parse sequence item"):
            self.load("- a: 1\n  - b")

    def test_a_block_with_nothing_after_its_start_is_nothing(self) -> None:
        assert RestrictedYamlParser._parse_block([], 3, 0, source="t.yml") == (None, 3)

    def test_a_deeper_line_after_a_key_is_unexpected(self) -> None:
        with pytest.raises(_YamlError, match=r"unexpected indentation"):
            self.load("a: 1\n  b: 2")

    def test_a_dash_at_the_mappings_indent_ends_the_mapping(self) -> None:
        lines = [(0, "a: 1", 1), (0, "- b", 2)]
        assert RestrictedYamlParser._parse_mapping(lines, 0, 0, source="t.yml") == ({"a": 1}, 1)

    def test_a_sequence_at_its_keys_own_indent_is_its_value(self) -> None:
        assert self.load("key:\n- a\n- b") == {"key": ["a", "b"]}

    def test_a_deeper_dash_inside_a_sequence_is_unexpected(self) -> None:
        lines = [(0, "- a", 1), (2, "- b", 2)]
        with pytest.raises(_YamlError, match=r"unexpected indentation in sequence"):
            RestrictedYamlParser._parse_sequence(lines, 0, 0, source="t.yml")

    def test_an_empty_scalar_is_none(self) -> None:
        assert RestrictedYamlParser._scalar("", number=1, source="t.yml") is None

    def test_a_document_of_nothing_but_comments_is_an_empty_mapping(self) -> None:
        assert self.load("# nothing here\n\n") == {}

    def test_a_top_level_line_with_no_colon_is_refused_with_its_line(self) -> None:
        with pytest.raises(_YamlError, match=r"t\.yml:1: expected 'key: value'"):
            self.load("just some words\n")

    def test_a_key_with_nothing_after_it_and_no_children_is_none(self) -> None:
        assert self.load("a:\nb: 1") == {"a": None, "b": 1}

    def test_a_flow_mapping_that_is_never_closed_is_refused(self) -> None:
        with pytest.raises(_YamlError, match=r"unterminated flow mapping"):
            RestrictedYamlParser._scalar("{a: 1", number=1, source="t.yml")

    def test_a_flow_mapping_item_with_no_colon_is_refused(self) -> None:
        with pytest.raises(_YamlError, match=r"expected 'key: value' in flow mapping"):
            RestrictedYamlParser._scalar("{a}", number=1, source="t.yml")


class TestJsonWithComments:
    def test_an_escaped_quote_and_a_backslash_inside_a_string_are_kept(self) -> None:
        assert Jsonc._strip('{"a": "x\\"y\\\\z"} // c') == '{"a": "x\\"y\\\\z"} '


class TestTheStackDecoderAtTheEdges:
    def test_whitespace_after_a_delimiter_is_skipped_and_the_text_ending_there_is_not_an_error(
        self,
    ) -> None:
        assert _Iterative._space_after("[1,", 3) == 3
        assert _Iterative._space_after("[1, ", 3) == 4
        assert _Iterative._space_after("[1, 2]", 3) == 4
        assert _Iterative._space_after("[1,  \n 2]", 3) == 7

    @pytest.mark.parametrize(("text", "place"), [("[1,]", "array"), ('{"a": 1,}', "object")])
    def test_a_trailing_comma_is_refused_in_the_words_a_newer_python_uses(
        self, monkeypatch: pytest.MonkeyPatch, text: str, place: str
    ) -> None:
        monkeypatch.setattr(scanned_json, "TRAILING_COMMA_SAID", True)
        with pytest.raises(
            json.JSONDecodeError, match=rf"Illegal trailing comma before end of {place}"
        ):
            _Iterative.loads(text)


class TestJsonNestedTooDeep:
    def test_a_decoder_option_with_a_stack_overflow_is_refused(self) -> None:
        deep = "[" * 200_000 + "]" * 200_000
        with pytest.raises(JsonTooDeep):
            ScannedJson.loads(deep, parse_float=float)

    def test_the_stack_decoder_overflowing_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def overflow(text: str) -> Any:
            raise RecursionError

        monkeypatch.setattr(ScannedJson, "loads", ScannedJson.loads)
        monkeypatch.setattr(_Iterative, "loads", staticmethod(overflow))
        with pytest.raises(JsonTooDeep):
            ScannedJson.loads("[" * 200_000 + "]" * 200_000)

    def test_a_value_of_no_text_type_is_refused(self) -> None:
        with pytest.raises(TypeError, match=r"must be str, bytes or bytearray, not int"):
            _Iterative.loads(5)  # type: ignore[arg-type]


class TestCutOrMalformedXml:
    @pytest.mark.parametrize(
        ("text", "said"),
        [
            ("<a><!-- x", "unterminated comment"),
            ("<a><![CDATA[x", "unterminated CDATA section"),
            ("<a><?pi", "unterminated processing instruction"),
            ("<1/>", "malformed element name"),
            ("<a b='1' <c>", "'<' inside a tag"),
            ("<a/> and then some text", "text outside the root element"),
            ("<?xml version='1.0'?><!-- nothing else -->", "no root element"),
            ("", "no root element"),
        ],
    )
    def test_each_is_refused_in_words(self, text: str, said: str) -> None:
        with pytest.raises(SafeXmlError, match=said):
            SafeXml.parse(text)

    def test_more_elements_than_the_limit_are_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(safexml, "MAX_ELEMENTS", 1)
        with pytest.raises(SafeXmlError, match=r"more than 1 elements"):
            SafeXml.parse("<a><b/><c/></a>")

    def test_a_reader_moved_back_counts_its_lines_again(self) -> None:
        reader = _Reader("a\nb\nc", "t")
        reader._counted_to, reader._line, reader.position = 4, 9, 2
        assert reader.line() == 2


class TestAPinnedPlainConnection:
    def test_it_connects_to_the_one_public_address_it_resolved(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        reached: list[tuple[str, int]] = []

        class Socket:
            def settimeout(self, value: object) -> None:
                return None

            def connect(self, address: tuple[str, int]) -> None:
                reached.append(address)

            def close(self) -> None:
                return None

        monkeypatch.setattr(
            Pinned,
            "addresses",
            staticmethod(lambda host, port: [(socket.AF_INET, "93.184.216.34")]),
        )
        monkeypatch.setattr(Pinned, "is_global", staticmethod(lambda address: True))
        monkeypatch.setattr(socket, "socket", lambda family, kind: Socket())
        connection = PinnedHTTPConnection("crl.example", 80)
        connection.connect()
        assert reached == [("93.184.216.34", 80)]


class TestSmallRemainders:
    def test_a_published_exploit_module_is_rule_material_by_its_header(self) -> None:
        raw = b"# This module requires Metasploit: https://metasploit.com/download\n"
        assert SampleKinds.is_rule_material(raw, "x.rb") is True

    def test_a_removal_the_system_refused_is_tried_once_more_after_the_entry_is_made_writable(
        self, tmp_path: Path
    ) -> None:
        target = tmp_path / "f"
        target.write_text("x", encoding="utf-8")
        tried: list[str] = []
        Trees._writable_then_retry(tried.append, str(target), None)
        assert tried == [str(target)]

    def test_a_limit_the_settings_do_not_know_is_left_alone(self) -> None:
        config = replace(Config.default(), explicit_limits=frozenset({"no_such_limit"}))
        assert config._withheld_limits(DEFAULT_LIMITS, [], []) == DEFAULT_LIMITS
        assert types.SimpleNamespace is not None and ConfigError is not None


class TestOrganisationPolicies:
    def test_suppressions_written_as_a_list_are_refused_in_words(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match=r"`suppressions` is a mapping of constraints"):
            ConfigResolver._enforced_sections({"suppressions": ["x"]}, tmp_path / "policy.yml")

    def test_a_policy_named_by_the_environment_is_recorded_as_where_the_ceiling_came_from(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        policy = tmp_path / "policy.yml"
        policy.write_text("version: 1\n", encoding="utf-8")
        monkeypatch.setenv("CORDON_POLICY", str(policy))
        config = ConfigResolver.resolve(root=tmp_path / "project")
        assert [p.source for p in config.provenance if p.key == "policy"] == ["$CORDON_POLICY"]


class TestRestrictedYamlTopLevel:
    def test_a_top_level_that_is_not_a_mapping_is_refused(self) -> None:
        from cordon_scanner.foundation.formats.restricted_yaml import (
            RestrictedYamlParser,
            _YamlError,
        )

        with pytest.raises(_YamlError, match="top level must be a mapping"):
            RestrictedYamlParser._load_yaml_subset("- a\n- b\n", source="list.yml")
