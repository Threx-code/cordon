"""Capability readers on files that end a scan of them early: a label line that is not in the file or binds nothing, a file that
does not parse, a host named only in a comment, a decoder called too few times, a Go command that is a literal."""

from __future__ import annotations

import re
import types

import pytest

from cordon_scanner.detect.code.capability.destinations import DestinationLabels
from cordon_scanner.detect.code.capability.javascript import JavaScriptCapabilities
from cordon_scanner.detect.code.capability.legitimate_use import LegitimateUse
from cordon_scanner.detect.code.go_runs import GoRuns
from cordon_scanner.foundation.content import FileContent


class TestLabelLines:
    def test_a_label_line_past_the_end_of_the_file_binds_nothing(self) -> None:
        assert DestinationLabels._bound_to_a_send({99}, {1}, "x = 1\n") == set()

    def test_a_label_line_that_binds_no_name_is_passed_over(self) -> None:
        assert DestinationLabels._bound_to_a_send({1}, {1}, "print(1)\n") == set()

    def test_a_file_that_does_not_parse_has_no_helper_sends(self) -> None:
        assert DestinationLabels._helper_send_lines("def (:\n", {1}) == set()

    def test_a_host_named_only_in_a_comment_is_no_destination(self) -> None:
        content = FileContent.from_bytes(
            "a.py", b"# https://hooks.slack.com/services/T0/B0/xyz is where it once went\nx = 1\n"
        )
        assert DestinationLabels.destination_capabilities(content, "python") == []


class TestADecoderCalledOnce:
    def test_a_computed_require_through_a_rarely_called_function_is_not_a_decoder(self) -> None:
        text = 'const x = require(_d("a"));\nfunction _d(a) { return a; }\n'
        content = FileContent.from_bytes("a.js", text.encode())
        assert JavaScriptCapabilities.js_computed_require(content, "javascript") == []


class TestAGoCommandThatIsALiteral:
    def test_a_command_the_other_end_did_not_choose_is_not_received_and_run(self) -> None:
        text = (
            "package main\n\nfunc main() {\n"
            '\tconn, _ := net.Dial("tcp", "h.invalid:1")\n'
            "\tscanner := bufio.NewScanner(conn)\n"
            "\tscanner.Scan()\n"
            '\texec.Command("ls", scanner.Text()).Run()\n}\n'
        )
        content = FileContent.from_bytes("main.go", text.encode())
        assert GoRuns.received_and_run(content) == []


class TestAUrlHeldInAName:
    def test_a_credential_sent_to_the_host_of_its_own_service_is_for_it(self) -> None:
        text = (
            "import os\n"
            "url = 'https://api.github.com/repos/o/r'\n"
            "read_url(url, github_api_token=os.environ.get('GITHUB_API_TOKEN'))\n"
        )
        content = FileContent.from_bytes("a.py", text.encode())
        assert LegitimateUse.credential_for_its_own_service(content) is True


class TestAPackRuleInAnotherAnalysersRuleMaterial:
    def test_its_severity_is_held_at_the_ceiling(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from cordon_scanner.analysis.shared.source_paths import SourcePaths
        from cordon_scanner.detect.base import FileUnit, RuleSelector, ScanContext
        from cordon_scanner.detect.code.pack_rules import PackRuleDetector
        from cordon_scanner.detect.secrets.secrets import RULE_MATERIAL_CEILING
        from cordon_scanner.foundation.config.settings import Config
        from cordon_scanner.foundation.models import Category, Severity
        from cordon_scanner.foundation.results import Repository
        from cordon_scanner.rules.loader import RuleLoader, RuleSet

        loaded = RuleSet(RuleLoader.load_builtin())
        real = loaded.rules[0]
        rule = types.SimpleNamespace(
            **{
                **{
                    name: getattr(real.rule, name)
                    for name in dir(real.rule)
                    if not name.startswith("_")
                },
                "category": Category.SUSPICIOUS,
                "severity": Severity.HIGH,
            }
        )
        stub = types.SimpleNamespace(
            rule=rule,
            match=types.SimpleNamespace(
                regex_for=lambda raw, other: re.compile(rb"marker"),
                search=lambda regex, raw: regex.search(raw),
            ),
        )
        monkeypatch.setattr(PackRuleDetector, "reporting", staticmethod(lambda compiled: True))
        monkeypatch.setattr(RuleSelector, "select_rules", staticmethod(lambda *a, **k: [stub]))
        monkeypatch.setattr(SourcePaths, "is_rule_material_here", staticmethod(lambda *a: True))
        unit = FileUnit(content=FileContent.from_bytes("a.py", b"marker\n"), language="python")
        ctx = ScanContext(
            config=Config.default(),
            rules=loaded,
            offline=True,
            repository=Repository(root="."),
        )
        found = list(PackRuleDetector().inspect(unit, ctx))
        assert [f.severity for f in found] == [min(Severity.HIGH, RULE_MATERIAL_CEILING)]
