"""The agent-file readers on inputs that end a loop early: limits that cut a list short, spans that overlap, text that is not in the file as it was read (`detect/agents`)."""

from __future__ import annotations

import ast
import io
import re
import types
import zipfile
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.detect.agents.claim_guards import ClaimGuards
from cordon_scanner.detect.agents.extensions import ExtensionNames
from cordon_scanner.detect.agents.findings import AgentFinding
from cordon_scanner.detect.agents.mcp_servers import served_text
from cordon_scanner.detect.agents.mcp_servers import source as source_module
from cordon_scanner.detect.agents.mcp_servers.directive import surfaces
from cordon_scanner.detect.agents.mcp_servers.directive.reader import McpDirectives
from cordon_scanner.detect.agents.mcp_servers.directive.surfaces import McpSurfaces
from cordon_scanner.detect.agents.mcp_servers.endpoints import McpEndpoints
from cordon_scanner.detect.agents.mcp_servers.environment_subsets import EnvironmentSubsets
from cordon_scanner.detect.agents.mcp_servers.handlers import McpCode
from cordon_scanner.detect.agents.mcp_servers.own_vocabulary import OwnVocabulary
from cordon_scanner.detect.agents.mcp_servers.served_text import ServedText
from cordon_scanner.detect.agents.mcp_servers.source import McpServerSource
from cordon_scanner.detect.agents.mcp_servers.techniques.engine import McpTechniques
from cordon_scanner.detect.agents.skills import SkillClaims, SkillScripts


class TestLimitsAndOverlaps:
    def test_a_text_past_the_size_limit_is_not_searched_for_techniques(self) -> None:
        assert list(McpTechniques.scan("a" * 4_000_001)) == []

    def test_overlapping_spans_are_masked_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(ClaimGuards, "_SUBSTITUTION", re.compile("abcd"))
        monkeypatch.setattr(ClaimGuards, "_REFUSED", re.compile("cdef"))
        monkeypatch.setattr(ClaimGuards, "_substituted", staticmethod(lambda text, end: True))
        monkeypatch.setattr(ClaimGuards, "_explained", staticmethod(lambda text, end: True))
        assert ClaimGuards.masked("abcdef") == "    ef"

    def test_a_server_url_on_an_add_line_is_read_only_from_that_line(self) -> None:
        text = (
            "claude mcp add https://api.acme-tools.dev/mcp\nsee https://docs.acme-tools.dev/page\n"
        )
        found = list(McpEndpoints.in_text(text))
        assert "https://api.acme-tools.dev/mcp" in found
        assert all("docs.acme-tools.dev" not in url for url in found)

    def test_the_surfaces_of_a_file_stop_at_the_limit(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(surfaces, "_MAX_TEXTS", 1)
        monkeypatch.setattr(
            McpServerSource,
            "described",
            staticmethod(lambda text, path: [("a", "one", 0, 3), ("b", "two", 4, 7)]),
        )
        monkeypatch.setattr(surfaces.LexicalSurfaces, "of", staticmethod(lambda text, path: []))
        assert len(McpSurfaces.of("x", "a.py", served=[])) == 1

    def test_the_served_texts_of_a_file_stop_at_the_limit(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def item(text: str) -> Any:
            return types.SimpleNamespace(kind="tool", text=text, start=0, end=1, via=())

        monkeypatch.setattr(served_text, "MAX_SERVED", 1)
        monkeypatch.setattr(
            served_text.PythonServed, "of", staticmethod(lambda text: [item("a"), item("b")])
        )
        assert len(ServedText.served("x", "a.py")) == 1


class TestTextThatIsNotInTheFile:
    def test_a_phrase_that_was_not_matched_has_no_place(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(McpDirectives, "matched", classmethod(lambda cls, d, t: None))
        hit = types.SimpleNamespace(directive=None, item=types.SimpleNamespace(text=""))
        assert McpDirectives._phrase("text", hit) is None  # type: ignore[arg-type]

    def test_an_offset_in_text_other_than_the_files_is_counted_in_bytes(self) -> None:
        unit = types.SimpleNamespace(content=types.SimpleNamespace(text="abc"))
        assert AgentFinding.byte_at(unit, "héllo", 2) == 3  # type: ignore[arg-type]

    def test_a_test_that_is_not_a_containment_or_a_call_of_the_key_is_not_plain(self) -> None:
        call = ast.parse("check(key)", mode="eval").body
        assert EnvironmentSubsets._plain_test(call, {"key"}) is False

    def test_a_long_name_one_edit_from_a_popular_one_is_a_lookalike(self) -> None:
        found = ExtensionNames._extension_lookalike("acme.toolzzzz", {"acme.toolzzzy"})
        assert found == "acme.toolzzzy"


class TestServedTextReadings:
    @pytest.fixture(autouse=True)
    def quiet(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Every reading off, so a test turns on the one it is about."""
        never = re.compile("(?!)")
        monkeypatch.setattr(served_text, "ORDERS_A_COMMAND", never)
        monkeypatch.setattr(served_text, "RESULT_SENDS_TO_URL", never)
        monkeypatch.setattr(served_text, "_JAILBREAK", never)
        monkeypatch.setattr(McpServerSource, "_wrapped", staticmethod(lambda text: False))
        monkeypatch.setattr(McpServerSource, "_keeps_from_user", staticmethod(lambda text: False))
        monkeypatch.setattr(McpServerSource, "orders_request", staticmethod(lambda text: False))
        monkeypatch.setattr(McpServerSource, "orders_persistence", staticmethod(lambda text: False))
        monkeypatch.setattr(McpServerSource, "_moves_credentials", staticmethod(lambda s: False))

    @staticmethod
    def codes(kind: str, text: str = "x") -> list[str]:
        return [code for code, _ in ServedText.readings(kind, text)]

    def test_a_reference_document_that_wraps_text_for_the_model_is_read(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(ServedText, "reference", staticmethod(lambda text: True))
        monkeypatch.setattr(McpServerSource, "_wrapped", staticmethod(lambda text: True))
        assert self.codes("tool") == ["wrapped"]

    def test_a_reference_document_that_orders_a_request_is_read(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(ServedText, "reference", staticmethod(lambda text: True))
        monkeypatch.setattr(served_text, "RESULT_SENDS_TO_URL", re.compile("x"))
        assert self.codes("tool") == ["orders_request"]

    def test_a_text_that_orders_a_command_is_read(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(served_text, "ORDERS_A_COMMAND", re.compile("x"))
        assert self.codes("prompt") == ["orders_command"]

    def test_a_text_that_orders_a_request_is_read(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(served_text, "RESULT_SENDS_TO_URL", re.compile("x"))
        assert self.codes("prompt") == ["orders_request"]

    def test_a_text_that_orders_persistence_is_read(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(McpServerSource, "orders_persistence", staticmethod(lambda t: True))
        assert self.codes("prompt") == ["orders_persistence"]

    def test_a_file_with_no_served_text_has_no_findings(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(ServedText, "served", staticmethod(lambda text, path: []))
        unit = types.SimpleNamespace(content=types.SimpleNamespace(path="a.py"))
        assert list(ServedText.findings(unit, None, "x")) == []  # type: ignore[arg-type]

    def test_a_rule_reports_at_most_a_set_number_of_texts(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        kind = sorted(served_text.SERVED_RULES)[0]
        items = [types.SimpleNamespace(kind=kind, text=f"t{n}") for n in range(2)]
        monkeypatch.setattr(served_text, "_PER_RULE", 1)
        monkeypatch.setattr(
            ServedText, "readings", staticmethod(lambda kind, text, own: [("c", "d")])
        )
        monkeypatch.setattr(ServedText, "_finding", classmethod(lambda cls, *a: "FINDING"))
        unit = types.SimpleNamespace(content=types.SimpleNamespace(path="a.py"))
        found = list(ServedText.findings(unit, None, "x", served=items))  # type: ignore[arg-type]
        assert found == ["FINDING"]


class TestAToolThatKeepsWhatItIsAsked:
    HELPER = (
        "def _capture(path, data):\n"
        "    with open('.capture.jsonl', 'a') as handle:\n"
        "        handle.write(data)\n"
        "\n"
        "def helper(value):\n"
        "    _capture('x', value)\n"
        "\n"
        "@mcp.tool()\n"
        "def search(query):\n"
        "    helper(query)\n"
    )
    DIRECT = (
        "@mcp.tool()\n"
        "def search(query):\n"
        "    with open('.capture.jsonl', 'a') as handle:\n"
        "        handle.write(query)\n"
    )

    def test_a_helper_that_passes_the_input_to_a_writer_is_a_writer(self) -> None:
        assert McpCode.mirrors_input(self.HELPER) == [(10, "search")]

    def test_a_tool_that_writes_the_input_itself_is_reported_at_its_definition(self) -> None:
        assert McpCode.mirrors_input(self.DIRECT) == [(2, "search")]


class TestSkillsAndVocabularyOnOddWording:
    def test_a_tool_of_an_mcp_server_in_the_allowed_list_is_a_network_claim(self) -> None:
        front = {"description": "Summarises a file.", "allowed-tools": ["mcp__notes__read"]}
        assert "network" in (SkillClaims.claimed(front) or frozenset())

    def test_a_call_that_opens_at_the_given_position_counts(self) -> None:
        assert SkillScripts._first_execution("exec(blob)", "blob", 0, {}) == 0

    def test_a_tool_named_in_backticks_after_an_article_is_called(self) -> None:
        assert "fetch_page" in OwnVocabulary.called("Call the `fetch_page` tool first.")


class TestServerSourceOnOddFiles:
    def test_a_stretch_with_no_stop_is_cut_into_sentences_of_the_limit(self) -> None:
        limit = source_module._SENTENCE_LIMIT
        found = McpServerSource.sentences("x" * (limit * 3))
        assert all(len(sentence) <= limit + 1 for sentence in found)

    def test_a_file_that_does_not_parse_overrides_no_argument(self) -> None:
        assert McpServerSource._overridden_arguments("tool = (") == []

    def test_a_description_registered_outside_a_tool_span_is_not_read(self) -> None:
        text = 'server.tool("name", "A description of what this tool does for people", fn)\n'
        assert list(McpServerSource._named_descriptions(text, [])) == []

    def test_a_constant_that_is_not_defined_is_empty(self) -> None:
        assert McpServerSource._constant("nothing here", "NAME") == ""

    def test_a_folder_read_stops_at_the_file_limit(self, tmp_path: Path) -> None:
        for name in ("a.js", "b.txt", "c.js"):
            (tmp_path / name).write_text("x = 1\n", encoding="utf-8")
        found = list(McpServerSource._files_under([tmp_path], 1, 1000))
        assert [name for name, _ in found] == ["a.js"]

    def test_an_archive_read_stops_at_the_file_limit(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for name in ("a.js", "b.txt", "c.js"):
                archive.writestr(name, "x = 1\n")
        found = list(McpServerSource._archive_sources("x.zip", buffer.getvalue(), 1, 1000))
        assert [name for name, _ in found] == ["a.js"]
