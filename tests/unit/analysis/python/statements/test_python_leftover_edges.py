"""Leftover edges of the Python readers, the rule tester and the file terms: a Python 2 comparison, the source resolved without an
analyser of its own, a call with no literal host, a term that is not a file term, and a sample no rule kind can decide."""

from __future__ import annotations

import ast
import tokenize
import types
from pathlib import Path

import pytest

from cordon_scanner.analysis.python.py_identity import IpLookup
from cordon_scanner.analysis.python.pyast import PythonSource
from cordon_scanner.analysis.python.statements import PythonTwo
from cordon_scanner.rules.fact_terms import FactTerms
from cordon_scanner.rules.tester import RuleTester


class TestPythonTwo:
    def test_the_not_equal_operator_of_python_two_is_named(self) -> None:
        assert PythonTwo.construct("if a <> b:\n    pass\n", 1) == "the <> operator"


class TestResolvingSource:
    def test_the_capabilities_of_a_source_are_listed(self) -> None:
        hits = list(PythonSource.resolve("import os\nos.system('id')\n"))
        assert hits


class TestACallWithNoHost:
    def test_a_request_naming_no_drop_host_is_not_a_drop(self) -> None:
        call = ast.parse("get('x')").body[0].value  # type: ignore[attr-defined]
        assert IpLookup.drop_destination(call) is False


class TestFileTerms:
    def test_a_term_that_is_not_a_file_term_is_not_satisfied(self) -> None:
        assert FactTerms.file_satisfies(True, ["a.py"], ["network"], ("file", "a.py")) is False


class TestARuleSample:
    def test_a_rule_with_neither_a_pattern_nor_literals_matches_no_sample(self) -> None:
        match = types.SimpleNamespace(
            kind=object(), admits=lambda data: True, regex=None, literals=()
        )
        compiled = types.SimpleNamespace(match=match, rule=types.SimpleNamespace(languages=()))
        assert RuleTester._sample_matches(compiled, "anything") is False  # type: ignore[arg-type]


class TestARepositoryArchiveOnCodeberg:
    def test_the_repository_and_the_ref_are_read_from_its_archive_address(self) -> None:
        from cordon_scanner.intel.advisories.upstream.base import RepositoryArchive

        found = RepositoryArchive.parse("https://codeberg.org/owner/repo/archive/v1.2.tar.gz")
        assert found == ("https://codeberg.org/owner/repo", "v1.2")


class TestADeliveryThatIsNeverTried:
    def test_a_policy_of_no_attempts_ends_with_the_empty_error(self) -> None:
        from cordon_scanner.notify.notifier import Notifier
        from cordon_scanner.notify.transport import RetryPolicy

        notifier = Notifier({}, policy=RetryPolicy(attempts=0), sleep=lambda seconds: None)
        message = types.SimpleNamespace(headers={}, body=b"{}")
        sent = notifier._deliver("chat", "https://x.test", message, "id-1", 1e18)  # type: ignore[arg-type]
        assert (sent.ok, sent.attempts) == (False, 0)


class TestAChartThatNamesNoApplicationVersion:
    def test_it_is_unnamed_and_its_homes_are_kept(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from cordon_scanner.intel.advisories.upstream import charts_images

        monkeypatch.setattr(
            charts_images.OciConfig,
            "of",
            staticmethod(lambda host, path, tag: {"home": "https://chart.example/home"}),
        )
        dependency = types.SimpleNamespace(
            resolved_from="oci://r.example/p", name="c", version="1.0"
        )
        found = charts_images.ChartsImages.helm(dependency)  # type: ignore[arg-type]
        assert found.homes == ("https://chart.example/home",)  # type: ignore[union-attr]


class TestSyncedNvdFiles:
    def test_a_synced_file_this_install_did_not_write_is_passed_over(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        from cordon_scanner.intel.advisories import nvd

        (tmp_path / "only-here.json").write_text("{}", encoding="utf-8")
        monkeypatch.setattr(nvd.AdvisoryFiles, "user_sync_dir", staticmethod(lambda: tmp_path))
        assert nvd.NvdData._path("only-here.json") is None


class TestThePythonTwoOperatorToken:
    def test_a_single_token_spelled_as_the_operator_is_named(self) -> None:
        token = tokenize.TokenInfo(tokenize.OP, "<>", (1, 3), (1, 5), "if a <> b:\n")
        assert PythonTwo._at(token, None, False, 0, "if") == "the <> operator"


class TestNvdFilesThatCannotBeRead:
    def test_a_directory_with_no_file_of_the_name_gives_no_path(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        from cordon_scanner.intel.advisories import nvd

        monkeypatch.setattr(nvd, "DATA_DIR", tmp_path / "shipped")
        monkeypatch.setattr(
            nvd.AdvisoryFiles, "user_sync_dir", staticmethod(lambda: tmp_path / "synced")
        )
        assert nvd.NvdData._path("missing.json") is None

    def test_the_newer_of_two_trusted_copies_is_the_one_read(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        import os

        from cordon_scanner.intel.advisories import nvd

        shipped, synced = tmp_path / "shipped", tmp_path / "synced"
        for root, age in ((shipped, 1_000_000_000), (synced, 1_900_000_000)):
            root.mkdir()
            (root / "data.json").write_text("{}", encoding="utf-8")
            os.utime(root / "data.json", (age, age))
        monkeypatch.setattr(nvd, "DATA_DIR", shipped)
        monkeypatch.setattr(nvd.AdvisoryFiles, "user_sync_dir", staticmethod(lambda: synced))
        monkeypatch.setattr(nvd.AdvisoryFiles, "trusted_user_file", staticmethod(lambda name: b"x"))
        assert nvd.NvdData._path("data.json") == synced / "data.json"
