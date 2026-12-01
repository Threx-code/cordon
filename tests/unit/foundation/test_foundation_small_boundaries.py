"""Small refusals and fallbacks of the foundation: cache registration, key loading, parsing, paths."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from cordon_scanner.foundation import evidence_key as evidence_key_module
from cordon_scanner.foundation.collector import ScanCaches
from cordon_scanner.foundation.evidence_key import KEY_BYTES, EvidenceKey
from cordon_scanner.foundation.models import (
    Category,
    Confidence,
    Evidence,
    EvidenceKind,
    Explanation,
    Finding,
    Location,
    RedactionMode,
    RiskScore,
    Severity,
)
from cordon_scanner.foundation.paths import ContainerPaths, StatePaths
from cordon_scanner.foundation.results import ScanResult
from cordon_scanner.foundation.samples import SampleKinds
from cordon_scanner.foundation.scoring import ScoringWeights


class Made:
    @staticmethod
    def finding(**kw: object) -> Finding:
        fields: dict[str, object] = {
            "rule_id": "TEST.RULE.001",
            "category": Category.SUSPICIOUS,
            "severity": Severity.HIGH,
            "confidence": Confidence.MEDIUM,
            "message": "something",
            "location": Location(path="a.py", line=1),
            "evidence": Evidence(
                kind=EvidenceKind.SNIPPET,
                match_hash=Evidence.hash_bytes(b"x"),
                redaction=RedactionMode.MASKED,
                snippet="payload",
            ),
            "remediation": "fix",
            "explanation": Explanation(summary="s", matched_rule="TEST.RULE.001"),
            "risk": RiskScore(value=50, base=70, confidence_multiplier=0.75),
            "detector": "test",
        }
        fields.update(kw)
        return Finding(**fields)  # type: ignore[arg-type]


class TestScanCaches:
    @pytest.fixture(autouse=True)
    def own_registry(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(ScanCaches, "_clearers", [])

    def test_something_that_cannot_be_emptied_is_refused_by_name(self) -> None:
        with pytest.raises(TypeError, match="has neither cache_clear"):
            ScanCaches.register(object())

    def test_a_dict_is_registered_unchanged_and_emptied_after_a_scan(self) -> None:
        store = {"a": 1}
        assert ScanCaches.register(store) is store
        assert ScanCaches.count() == 1
        ScanCaches.after_scan()
        assert store == {}


class TestEvidenceKey:
    @pytest.fixture(autouse=True)
    def fresh(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(EvidenceKey, "_key", None)

    def test_an_unreadable_key_directory_gives_no_stored_key(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse() -> Path:
            raise PermissionError("no home")

        monkeypatch.setattr(evidence_key_module.StatePaths, "key_dir", staticmethod(refuse))
        assert EvidenceKey._load_or_create() is None

    def test_the_key_is_then_a_random_one_held_for_the_process(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(EvidenceKey, "_load_or_create", classmethod(lambda cls: None))
        first = EvidenceKey.key()
        assert len(first) == KEY_BYTES
        assert EvidenceKey.key() == first


class TestConfidenceParse:
    def test_a_confidence_comes_back_as_it_is(self) -> None:
        assert Confidence.parse(Confidence.HIGH) is Confidence.HIGH

    def test_an_integer_names_its_level(self) -> None:
        assert Confidence.parse(3) is Confidence.CONFIRMED


class TestFindingFields:
    def test_a_repeated_finding_says_how_often(self) -> None:
        assert Made.finding(occurrences=4).to_dict()["occurrences"] == 4
        assert "occurrences" not in Made.finding().to_dict()

    def test_the_file_hash_is_recorded_once_and_the_first_one_kept(self) -> None:
        once = Made.finding().with_file_hash("aa" * 32)
        again = once.with_file_hash("bb" * 32)
        assert again is once
        assert (Finding.FILE_HASH_KEY, "aa" * 32) in once.evidence.metadata
        assert all(value != "bb" * 32 for _, value in again.evidence.metadata)


class TestScanResultInternalFindings:
    def test_a_finding_of_the_scanner_itself_is_not_in_the_result(self) -> None:
        result = ScanResult(
            findings=(
                Made.finding(rule_id="INTERNAL.CACHE.001"),
                Made.finding(rule_id="REAL.1"),
            )
        )
        assert [f.rule_id for f in result.findings] == ["REAL.1"]


class TestPaths:
    def test_the_directory_part_of_a_member_is_within_its_container(self) -> None:
        assert ContainerPaths.parent("a.zip!b/c.py") == "b"
        assert ContainerPaths.parent("a.zip!c.py") == ""
        assert ContainerPaths.parent("x/y/z.py") == "x/y"

    def test_the_cache_follows_the_xdg_folder_when_no_override_is_set(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.delenv("CORDON_CACHE_DIR", raising=False)
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
        assert StatePaths.default_cache_dir() == tmp_path / "cordon"

    def test_the_explicit_override_wins_over_the_xdg_folder(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv("CORDON_CACHE_DIR", str(tmp_path / "chosen"))
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
        assert StatePaths.default_cache_dir() == tmp_path / "chosen"

    @pytest.mark.parametrize("failure", [KeyError("uid"), OSError("no database")])
    def test_a_uid_with_no_account_entry_falls_back_to_the_home_directory(
        self, monkeypatch: pytest.MonkeyPatch, failure: Exception
    ) -> None:
        """The account store as a stand-in module, so the same fallback is read where there is no passwd database (Windows)."""
        import sys
        from types import SimpleNamespace

        def missing(uid: int) -> object:
            raise failure

        monkeypatch.setitem(sys.modules, "pwd", SimpleNamespace(getpwuid=missing))
        monkeypatch.setattr(os, "getuid", lambda: 1000, raising=False)
        assert StatePaths._home() == Path.home()

    def test_where_there_is_no_account_store_at_all_the_home_directory_is_used(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import sys

        monkeypatch.setitem(
            sys.modules, "pwd", None
        )  # `import pwd` raises ImportError, as on Windows
        assert StatePaths._home() == Path.home()


class TestRuleMaterial:
    @pytest.mark.parametrize("name", [".gitleaksignore", ".semgrepignore"])
    def test_an_ignore_file_of_an_analyser_is_rule_material_by_its_name(self, name: str) -> None:
        assert SampleKinds.is_rule_material(b"nothing else here", f"repo/{name}")

    def test_the_same_content_under_another_name_is_not(self) -> None:
        assert not SampleKinds.is_rule_material(b"nothing else here", "repo/notes.txt")


class TestScoringWeights:
    def test_every_weight_is_listed_by_name_with_its_value(self) -> None:
        weights = ScoringWeights()
        listed = weights.to_dict()
        assert listed["dev_only"] == -8
        assert listed["credential_access"] == 12
        assert set(listed) == set(ScoringWeights.__dataclass_fields__)


class TestEvidenceKeyMadeByAnother:
    def test_a_key_another_process_wrote_first_is_read_and_a_short_one_refused(
        self, tmp_path
    ) -> None:
        from cordon_scanner.foundation.evidence_key import KEY_BYTES, EvidenceKey

        path = tmp_path / "evidence.key"
        path.write_bytes(b"k" * KEY_BYTES)
        assert EvidenceKey._create(path) == b"k" * KEY_BYTES
        path.write_bytes(b"short")
        assert EvidenceKey._create(path) is None
