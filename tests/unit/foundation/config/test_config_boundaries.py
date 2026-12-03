"""What the configuration parser, the organisation ceiling and the untrusted-file rules refuse."""

from __future__ import annotations

from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.foundation.config.policy import OrgConstraints, Policy, PolicyComparisons
from cordon_scanner.foundation.config.provenance import Provenance
from cordon_scanner.foundation.config.resolver import ConfigResolver
from cordon_scanner.foundation.config.settings import Config, IntelAge
from cordon_scanner.foundation.errors import ConfigError, PolicyViolationError
from cordon_scanner.foundation.models import Category, Confidence, Severity, Suppression


class Refusals:
    @staticmethod
    def message(data: Any) -> str:
        with pytest.raises(ConfigError) as caught:
            Config.from_dict(data, source="s.yml")
        return str(caught.value)


class TestTopLevelAndScan:
    def test_a_document_that_is_not_a_mapping_is_refused(self) -> None:
        assert "s.yml: top level must be a mapping" in Refusals.message(["scan"])

    def test_an_unknown_evidence_mode_names_the_valid_ones(self) -> None:
        text = Refusals.message({"evidence": "everything"})
        assert "evidence must be one of:" in text
        assert "masked" in text

    def test_a_scan_section_that_is_not_a_mapping_is_refused(self) -> None:
        assert "`scan` must be a mapping" in Refusals.message({"scan": ["low"]})

    def test_detectors_must_map_ids_to_booleans(self) -> None:
        text = Refusals.message({"scan": {"detectors": {"secrets": "yes"}}})
        assert "scan.detectors must map detector ids to booleans" in text

    def test_limits_must_be_a_mapping(self) -> None:
        assert "scan.limits must be a mapping" in Refusals.message({"scan": {"limits": [1]}})

    def test_an_unknown_limit_is_refused_with_its_section_named(self) -> None:
        assert "s.yml: scan.limits:" in Refusals.message({"scan": {"limits": {"no_such": 1}}})

    @pytest.mark.parametrize("value", [-1, True, "soon", 1.5])
    def test_the_age_limit_must_be_a_whole_number_of_seconds(self, value: object) -> None:
        text = Refusals.message({"scan": {"max_intel_age": value}})
        assert "scan.max_intel_age must be a whole number of seconds >= 0" in text

    def test_a_whole_number_of_seconds_is_kept(self) -> None:
        assert Config.from_dict({"scan": {"max_intel_age": 3600}}).max_intel_age == 3600


class TestPolicySection:
    def test_the_policy_must_be_a_mapping(self) -> None:
        assert "`policy` must be a mapping" in Refusals.message({"policy": ["strict"]})

    def test_a_bad_confidence_to_fail_on_is_refused(self) -> None:
        text = Refusals.message({"policy": {"min_confidence_to_fail": "certain"}})
        assert "s.yml: policy:" in text

    def test_advisory_domains_must_be_a_list(self) -> None:
        text = Refusals.message({"policy": {"advisory_domains": "all"}})
        assert "policy.advisory_domains must be a list" in text

    def test_an_unknown_advisory_domain_lists_the_known_ones(self) -> None:
        text = Refusals.message({"policy": {"advisory_domains": ["weather"]}})
        assert "unknown domain 'weather'" in text
        assert "expected one of:" in text

    @pytest.mark.parametrize("value", [0, -3, True, "two", 1.5])
    def test_major_drift_must_be_a_whole_number_of_one_or_more(self, value: object) -> None:
        text = Refusals.message({"policy": {"max_major_drift": value}})
        assert "policy.max_major_drift must be an integer of 1 or more" in text

    def test_package_and_license_lists_must_be_mappings(self) -> None:
        assert "policy.packages must be a mapping" in Refusals.message(
            {"policy": {"packages": ["x"]}}
        )
        assert "policy.licenses must be a mapping" in Refusals.message(
            {"policy": {"licenses": ["x"]}}
        )

    def test_an_unknown_license_stance_is_refused_with_what_was_given(self) -> None:
        text = Refusals.message({"policy": {"licenses": {"unknown": "shrug"}}})
        assert "policy.licenses.unknown must be one of:" in text

    def test_fail_on_must_be_a_list(self) -> None:
        assert "policy.fail_on must be a list" in Refusals.message({"policy": {"fail_on": "high"}})

    def test_a_bad_severity_in_fail_on_is_refused(self) -> None:
        text = Refusals.message({"policy": {"fail_on": ["extreme"]}})
        assert "s.yml: policy.fail_on:" in text

    def test_an_entry_that_is_neither_a_severity_nor_a_category_is_refused(self) -> None:
        text = Refusals.message({"policy": {"fail_on": [7]}})
        assert "policy.fail_on entries must be a severity name or {category: <name>}" in text

    def test_the_least_severe_named_level_and_each_category_make_the_gate(self) -> None:
        config = Config.from_dict(
            {"policy": {"fail_on": ["high", "medium", {"category": "suspicious"}]}}
        )
        assert config.policy.fail_on_severity is Severity.MEDIUM
        assert config.policy.fail_on_categories == frozenset({Category.SUSPICIOUS})


class TestPolicyFacts:
    def test_a_policy_lists_what_it_enforces(self) -> None:
        listed = Policy(
            fail_on_severity=Severity.HIGH,
            fail_on_categories=frozenset({Category.MALICIOUS}),
            min_confidence_to_fail=Confidence.MEDIUM,
            package_deny=("evil",),
            license_unknown="deny",
        ).to_dict()
        assert listed["fail_on_severity"] == "high"
        assert listed["fail_on_categories"] == ["malicious"]
        assert listed["packages"] == {"deny": ["evil"], "allow": []}
        assert listed["licenses"]["unknown"] == "deny"
        assert listed["accept_no_feed"] is None
        assert listed["accepted_gaps"] is None

    def test_a_missing_gate_severity_on_one_side_takes_the_other_sides(self) -> None:
        none_side = Policy(fail_on_severity=None)
        high_side = Policy(fail_on_severity=Severity.HIGH)
        assert PolicyComparisons._stricter_policy(none_side, high_side).fail_on_severity is (
            Severity.HIGH
        )
        assert PolicyComparisons._stricter_policy(high_side, none_side).fail_on_severity is (
            Severity.HIGH
        )

    def test_both_sides_keep_the_more_severe_gate(self) -> None:
        low = Policy(fail_on_severity=Severity.LOW)
        high = Policy(fail_on_severity=Severity.HIGH)
        assert PolicyComparisons._stricter_policy(low, high).fail_on_severity is Severity.LOW


class TestSuppressionAgainstOrganisation:
    @staticmethod
    def suppression(**kw: object) -> Suppression:
        soon = (date.today() + timedelta(days=10)).isoformat()
        fields: dict[str, object] = {
            "rule": "SUSPECT.PERSIST.001",
            "path": "src/a.py",
            "justification": "reviewed by two people and confirmed a test fixture",
            "expires": soon,
            "approved_by": "lead",
        }
        fields.update(kw)
        return Suppression(**fields)  # type: ignore[arg-type]

    def test_a_rule_of_star_is_refused_by_name(self) -> None:
        got = PolicyComparisons._suppression_violation(self.suppression(rule="*"), OrgConstraints())
        assert got == "wildcard rule suppressions are forbidden; name the specific rule"

    def test_an_expiry_that_is_not_a_date_is_refused(self) -> None:
        got = PolicyComparisons._suppression_violation(
            self.suppression(expires="next year"), OrgConstraints()
        )
        assert got == "expiry is not a valid date"

    def test_an_expiry_past_the_ceiling_says_how_far_it_is(self) -> None:
        far = (date.today() + timedelta(days=400)).isoformat()
        got = PolicyComparisons._suppression_violation(
            self.suppression(expires=far), OrgConstraints(max_suppression_days=30)
        )
        assert got is not None
        assert "exceeding the maximum of 30" in got

    def test_a_sound_suppression_has_no_violation(self) -> None:
        assert (
            PolicyComparisons._suppression_violation(self.suppression(), OrgConstraints()) is None
        )


class TestOrganisationCeiling:
    @staticmethod
    def clamp(repo: dict[str, Any], constraints: OrgConstraints) -> str:
        config = Config.from_dict(repo, source="repo.yml")
        with pytest.raises(PolicyViolationError) as caught:
            config.clamped_by(Config.default(), constraints)
        return str(caught.value)

    def test_a_required_detector_that_is_switched_off_is_named(self) -> None:
        text = self.clamp(
            {"scan": {"detectors": {"secrets": False}}},
            OrgConstraints(detectors_required=frozenset({"secrets"})),
        )
        assert "detector 'secrets' is disabled here but required by organisation policy" in text

    def test_a_weaker_severity_threshold_is_named_with_the_minimum(self) -> None:
        text = self.clamp(
            {"scan": {"severity_threshold": "high"}},
            OrgConstraints(min_severity_threshold=Severity.LOW),
        )
        assert "severity_threshold high is less strict than the organisation minimum low" in text

    def test_a_weaker_confidence_threshold_is_named_with_the_minimum(self) -> None:
        text = self.clamp(
            {"scan": {"confidence_threshold": "high"}},
            OrgConstraints(min_confidence_threshold=Confidence.LOW),
        )
        assert "confidence_threshold" in text
        assert "less strict than the organisation minimum" in text

    def test_extra_rule_packs_are_refused_when_the_organisation_forbids_them(self) -> None:
        text = self.clamp(
            {"rules": {"extra": ["mine.yml"]}}, OrgConstraints(allow_extra_rule_packs=False)
        )
        assert "additional rule packs are configured here but forbidden by policy" in text

    def test_every_conflict_is_named_in_one_refusal(self) -> None:
        text = self.clamp(
            {"scan": {"severity_threshold": "high", "detectors": {"secrets": False}}},
            OrgConstraints(
                detectors_required=frozenset({"secrets"}), min_severity_threshold=Severity.LOW
            ),
        )
        assert "detector 'secrets'" in text
        assert "severity_threshold high" in text


class TestUntrustedFile:
    def test_a_raised_limit_is_held_at_the_default_and_the_worker_count_is_left_alone(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / ".cordon.yml"
        path.write_text(
            "scan:\n  limits:\n    max_workers: 3\n    total_timeout: 99999\n", encoding="utf-8"
        )
        config = Config.from_untrusted_file(path)
        assert config.limits.max_workers == 3
        assert config.limits.total_timeout != 99999
        assert "total_timeout" in " ".join(config.clamped_settings)
        assert config.from_untrusted_source is True


class TestReadingAFile:
    def test_a_file_that_is_not_there_names_the_flag_to_omit(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="configuration file not found") as caught:
            Config.from_file(tmp_path / "missing.yml")
        assert "--config" in str(caught.value.hint)

    def test_a_file_over_the_ceiling_is_refused_with_its_size(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "big.yml"
        path.write_text("# " + "x" * 100, encoding="utf-8")
        monkeypatch.setattr(Config, "MAX_CONFIG_BYTES", 50)
        with pytest.raises(ConfigError, match="over the 50 byte limit"):
            Config.read_bounded(path)

    def test_a_file_that_is_not_utf8_is_refused_as_such(self, tmp_path: Path) -> None:
        path = tmp_path / "bin.yml"
        path.write_bytes(b"\xff\xfe\x00\x80")
        with pytest.raises(ConfigError, match="is not UTF-8 text"):
            Config.read_bounded(path)

    def test_a_directory_is_not_readable_as_a_file(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="cannot read"):
            Config.read_bounded(tmp_path)


class TestOrganisationPolicyFile:
    def test_a_policy_that_is_not_there_is_named(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="organisation policy not found"):
            ConfigResolver.load_org_policy(tmp_path / "none.yml")

    def test_enforce_must_be_a_mapping(self, tmp_path: Path) -> None:
        path = tmp_path / "org.yml"
        path.write_text("enforce:\n  - allow_network\n", encoding="utf-8")
        with pytest.raises(ConfigError, match="`enforce` must be a mapping"):
            ConfigResolver.load_org_policy(path)

    def test_forbidden_categories_must_be_real_categories(self, tmp_path: Path) -> None:
        path = tmp_path / "org.yml"
        path.write_text("suppressions:\n  forbid_categories: [nonsense]\n", encoding="utf-8")
        with pytest.raises(ConfigError, match=r"suppressions\.forbid_categories"):
            ConfigResolver.load_org_policy(path)


class TestProvenanceAndAge:
    def test_a_setting_is_explained_with_its_layer_and_file(self) -> None:
        entry = Provenance("scan.offline", True, "repo", ".cordon.yml")
        assert str(entry) == "scan.offline = True  [repo (.cordon.yml)]"
        assert str(Provenance("k", 1, "default")) == "k = 1  [default]"

    def test_the_effective_settings_are_listed_one_per_line(self) -> None:
        config = Config.from_dict({"scan": {"severity_threshold": "high"}}, source="r.yml")
        lines = list(config.explain())
        assert any(
            line.startswith("scan.severity_threshold = 'high'") and "r.yml" in line
            for line in lines
        )

    def test_the_summary_is_flat_and_carries_the_config_hash(self) -> None:
        summary = Config.default().summary()
        assert summary["config_hash"] == Config.default().fingerprint()
        assert summary["suppressions"] == 0

    @pytest.mark.parametrize(
        ("ours", "theirs", "expected"),
        [
            (None, None, None),
            (60, None, 60),
            (None, 90, 90),
            (0, 90, 90),
            (60, 0, 60),
            (60, 90, 60),
            (120, 90, 90),
        ],
    )
    def test_the_stricter_age_limit_wins_and_zero_means_no_limit(
        self, ours: int | None, theirs: int | None, expected: int | None
    ) -> None:
        assert IntelAge._shorter_age(ours, theirs) == expected
