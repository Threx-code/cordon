"""docs/16-DECISION-RECORDS.md names what the code has: the contracts version, the predicate types, the roles that may sign,
every field of the two predicate schemas, the limits of a reason, and the files it points at."""

from __future__ import annotations

import json
import re

import pytest

from cordon_scanner.cloud.agent.decision_envelope import DecisionEnvelope
from cordon_scanner.contracts.manifest import CONTRACTS_VERSION
from cordon_scanner.contracts.reason_templates import ReasonTemplates
from support import ROOT

DOC = ROOT / "docs" / "16-DECISION-RECORDS.md"
CONTRACTS = ROOT / "src" / "cordon_scanner" / "contracts"


class Doc:
    @staticmethod
    def text() -> str:
        return DOC.read_text(encoding="utf-8")


class TestTheNamesAreTheCodes:
    def test_the_contracts_version_is_the_shipped_one(self) -> None:
        assert f"contracts_version {CONTRACTS_VERSION}" in Doc.text()

    def test_both_predicate_types_and_the_statement_type_are_named(self) -> None:
        text = Doc.text()
        for name in (
            *DecisionEnvelope.PREDICATES,
            DecisionEnvelope.STATEMENT,
            DecisionEnvelope.TYPE,
        ):
            assert name in text, name

    def test_every_role_that_may_sign_is_named(self) -> None:
        text = Doc.text()
        for role in DecisionEnvelope.ROLES:
            assert role.removeprefix("decision.") in text, role

    @pytest.mark.parametrize("schema", ["decision-v1", "decision-v2"])
    def test_every_top_level_field_of_a_predicate_is_drawn(self, schema: str) -> None:
        document = json.loads(
            (CONTRACTS / "schemas" / f"{schema}.json").read_text(encoding="utf-8")
        )
        text = Doc.text()
        for field in document["properties"]:
            assert re.search(rf"\b{field}\b", text), f"{schema}: {field} is not in docs/16"

    def test_the_reason_limits_are_the_files(self) -> None:
        limits = ReasonTemplates.as_json()["limits"]
        text = Doc.text()
        assert f"at most {limits['max_params']} parameters" in text
        assert f"no value longer than {limits['max_param_chars']} characters" in text
        assert (
            f"at\n  most {limits['max_reasons']} reasons" in text
            or f"at most {limits['max_reasons']} reasons" in text
        )

    def test_the_default_format_is_the_one_the_code_writes(self) -> None:
        assert DecisionEnvelope.WRITES == "v1"
        assert "`DecisionEnvelope.WRITES`, which is `v1`" in Doc.text()


class TestTheFilesItPointsAtExist:
    def test_every_path_in_backticks_that_looks_like_a_contracts_file_exists(self) -> None:
        for name in re.findall(r"`(contracts/[A-Za-z0-9_./*-]+)`", Doc.text()):
            if "*" in name:
                continue
            assert (ROOT / "src" / "cordon_scanner" / name).exists(), name
