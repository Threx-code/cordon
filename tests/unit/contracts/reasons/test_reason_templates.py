"""`ReasonTemplates`: a decision's reasons as codes and typed parameters, never free text (invariant I6).

Each registered reason code has one entry with a closed set of typed parameters and the sentence of each shape. The data file
`data/reason-templates-v1.json` is what the CLI, hooks, console and approval screens read; a second checker below reads only that
file, so the file is proved to hold everything a consumer in another language needs."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from cordon_scanner.contracts.manifest import ContractData
from cordon_scanner.contracts.reason_codes import ReasonCodes
from cordon_scanner.contracts.reason_templates import (
    MAX_PARAM_CHARS,
    MAX_PARAMS,
    CodeTemplate,
    Param,
    ReasonTemplates,
    Variant,
)
from cordon_scanner.contracts.reason_vectors import DIGEST, EXAMPLE_IDS, ReasonVectors

good = ReasonVectors.good
bad = ReasonVectors.bad


class Kit:
    @staticmethod
    def every_variant() -> list[tuple[str, Variant]]:
        return [
            (entry.code, variant) for entry in ReasonTemplates.ALL for variant in entry.variants
        ]

    @staticmethod
    def predicate(reasons: list[dict[str, Any]], codes: list[str]) -> dict[str, Any]:
        return {"state": "BLOCK", "reason_codes": codes, "explanation": {"reasons": reasons}}


class TestTheRegistry:
    def test_nothing_is_wrong_with_it(self) -> None:
        assert ReasonTemplates.problems() == []

    def test_every_registered_code_has_one_entry_and_no_other_code_has(self) -> None:
        assert sorted(entry.code for entry in ReasonTemplates.ALL) == sorted(
            code.code for code in ReasonCodes.ALL
        )

    def test_a_reason_has_at_most_the_parameters_the_bound_allows(self) -> None:
        for code, variant in Kit.every_variant():
            assert len({*variant.requires, *variant.optional}) <= MAX_PARAMS, code

    @pytest.mark.parametrize(("code", "variant"), Kit.every_variant())
    def test_each_shape_of_each_code_is_accepted_and_reads_as_one_sentence(
        self, code: str, variant: Variant
    ) -> None:
        entry = ReasonTemplates.lookup(code)
        for names in (variant.requires, (*variant.requires, *variant.optional)):
            params = {name: good(entry.param(name)) for name in names}  # type: ignore[arg-type]
            assert ReasonTemplates.errors(code, params) == [], (code, names)
            sentence = ReasonTemplates.render(code, params)
            assert sentence and "{" not in sentence

    def test_every_parameter_of_every_code_refuses_a_wrong_value_and_names_it(self) -> None:
        refused = 0
        for entry in ReasonTemplates.ALL:
            for param in entry.params:
                variant = next(
                    v for v in entry.variants if param.name in (*v.requires, *v.optional)
                )
                base = {name: good(entry.param(name)) for name in variant.requires}  # type: ignore[arg-type]
                for value in bad(param):
                    errors = ReasonTemplates.errors(entry.code, {**base, param.name: value})
                    assert errors, (entry.code, param.name, value)
                    assert any(f"{entry.code}.{param.name}" in e for e in errors), errors
                    refused += 1
        assert refused > 100

    def test_a_parameter_the_code_does_not_declare_is_refused(self) -> None:
        errors = ReasonTemplates.errors("R101", {"note": "anything"})
        assert errors == ["R101.note: not a parameter of this code"]

    def test_a_declared_parameter_in_a_shape_the_code_does_not_allow_is_refused(self) -> None:
        assert ReasonTemplates.errors("R400", {"rule_id": "MALWARE.DROPPER.001"})
        assert ReasonTemplates.errors("R400", {})
        assert ReasonTemplates.errors("R700", {"policy_rule": "a", "default": "review"})
        assert ReasonTemplates.errors("R204", {"path_hash": DIGEST})

    def test_params_that_are_not_an_object_or_are_too_many_are_refused(self) -> None:
        assert ReasonTemplates.errors("R101", [])
        assert ReasonTemplates.errors("R101", {f"p{n}": 1 for n in range(MAX_PARAMS + 1)})

    def test_an_unregistered_code_is_refused_and_a_client_reads_it_as_unknown(self) -> None:
        assert ReasonTemplates.errors("R999", {})
        assert ReasonTemplates.render("R999", {}) == "R999 (update Cordon to read this)"

    def test_no_string_is_free_every_one_has_a_pattern_a_list_or_a_length(self) -> None:
        for entry in ReasonTemplates.ALL:
            for param in entry.params:
                assert param.kind in {"enum", "int", "digest", "id", "id_list"}
                if param.kind in {"id", "id_list"}:
                    assert param.pattern and 0 < param.max_length <= MAX_PARAM_CHARS


class TestTheSentences:
    def test_the_sentence_of_each_reason_the_library_writes_is_the_template_for_its_shape(
        self,
    ) -> None:
        """The texts `decide()` writes today, from `decide/decision/pipeline.py` and `decider.py`."""
        render = ReasonTemplates.render
        assert render("R100", {"advisory_id": "MAL-1", "source": "osv"}) == (
            "known malware for this digest: MAL-1 (osv)"
        )
        assert render("R101", {}) == "the artifact was revoked"
        assert render("R102", {}) == "the digest is not what the registry or the lock claims"
        assert render("R103", {}) == "the subject is on the tenant's kill list"
        assert render("R200", {"evidence": "sbom"}) == "required evidence is missing: sbom"
        assert render("R201", {}) == "the intelligence is older than the policy allows"
        assert render("R202", {}) == "the policy bundle has expired"
        assert render("R203", {}) == "the subject or its version could not be resolved"
        assert render("R204", {}) == "the scan did not complete"
        assert (
            render("R204", {"rule_id": "A.B.001"})
            == "part of the content was not examined (A.B.001)"
        )
        assert render("R205", {}) == "provenance is present but cannot be verified"
        assert (
            render(
                "R400",
                {
                    "policy_rule": "r1",
                    "rule_id": "A.B.001",
                    "severity": "high",
                    "confidence": "medium",
                },
            )
            == "policy rule r1: A.B.001 (high, medium)"
        )
        assert render("R700", {"policy_rule": "r1"}) == "policy rule r1"
        assert (
            render("R700", {"default": "review"})
            == "no rule matched; the policy's default is review"
        )
        assert render("R702", {"exception_id": "e1", "policy_rule": "r1"}) == (
            "exception e1 covers rule r1"
        )
        assert render("R901", {"approval_id": "a1", "covers": ["r1", "r2"]}) == (
            "approved for this digest by a1 (covers: r1, r2)"
        )

    def test_the_summary_is_the_state_the_first_code_and_its_sentence(self) -> None:
        assert (
            ReasonTemplates.summary("BLOCK", "R101", {}) == "BLOCK: R101 the artifact was revoked"
        )

    def test_a_placeholder_always_has_its_parameter(self) -> None:
        for code, variant in Kit.every_variant():
            for name in re.findall(r"{([a-z_]+)}", variant.template):
                assert name in variant.requires, (code, name)


class TestTheDataFile:
    FILE = json.loads(ContractData.generated()["data/reason-templates-v1.json"])

    def test_it_is_pinned_by_the_manifest_and_equals_the_registry(self) -> None:
        assert ContractData.problems() == []
        assert (
            "data/reason-templates-v1.json"
            in json.loads(ContractData._shipped("manifest.json"))["files"]
        )

    def test_it_lists_every_code_with_its_parameters_and_shapes(self) -> None:
        listed = {entry["code"]: entry for entry in self.FILE["codes"]}
        assert set(listed) == {code.code for code in ReasonCodes.ALL}
        assert all(entry["variants"] for entry in listed.values())
        assert self.FILE["limits"] == {"max_reasons": 101, "max_params": 8, "max_param_chars": 128}
        assert self.FILE["unknown_code"] == "{code} (update Cordon to read this)"

    def test_a_consumer_that_reads_only_the_file_decides_as_the_python_registry_does(self) -> None:
        """What a TypeScript console or the backend would implement from the file, without importing the registry."""
        codes = {entry["code"]: entry for entry in self.FILE["codes"]}

        def valid(code: str, params: dict[str, Any]) -> bool:
            entry = codes.get(code)
            if (
                entry is None
                or not isinstance(params, dict)
                or len(params) > self.FILE["limits"]["max_params"]
            ):
                return False
            specs = {spec["name"]: spec for spec in entry["params"]}
            for name, value in params.items():
                spec = specs.get(name)
                if spec is None or not value_ok(spec, value):
                    return False
            return any(
                set(v["requires"]) <= set(params) <= set(v["requires"]) | set(v["optional"])
                for v in entry["variants"]
            )

        def value_ok(spec: dict[str, Any], value: Any) -> bool:
            kind = spec["type"]
            if kind == "enum":
                return value in spec["values"]
            if kind == "int":
                return (
                    isinstance(value, int)
                    and not isinstance(value, bool)
                    and spec["min"] <= value <= spec["max"]
                )
            if kind == "digest":
                return (
                    isinstance(value, str)
                    and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None
                )
            if kind == "id":
                return (
                    isinstance(value, str)
                    and len(value) <= spec["max_length"]
                    and re.fullmatch(spec["pattern"], value) is not None
                )
            if kind == "id_list":
                return (
                    isinstance(value, list)
                    and 0 < len(value) <= spec["max_items"]
                    and all(value_ok({**spec, "type": "id"}, item) for item in value)
                )
            return False

        checked = 0
        for entry in ReasonTemplates.ALL:
            for variant in entry.variants:
                names = (*variant.requires, *variant.optional)
                params = {name: good(entry.param(name)) for name in names}  # type: ignore[arg-type]
                assert valid(entry.code, params) is (
                    ReasonTemplates.errors(entry.code, params) == []
                )
                for param in entry.params:
                    if param.name in params:
                        for value in bad(param):
                            broken = {**params, param.name: value}
                            assert valid(entry.code, broken) is (
                                ReasonTemplates.errors(entry.code, broken) == []
                            )
                            checked += 1
        assert checked > 100


REVOKED = {"code": "R101", "params": {}}
FINDING = {
    "code": "R400",
    "params": {
        "policy_rule": "block-malware",
        "rule_id": "MALWARE.DROPPER.001",
        "severity": "critical",
        "confidence": "high",
    },
}


class TestTheWholeDecision:
    def test_reason_codes_is_exactly_the_set_of_the_codes_of_the_reasons(self) -> None:
        assert (
            ReasonTemplates.record_errors(Kit.predicate([REVOKED, FINDING], ["R101", "R400"])) == []
        )
        assert ReasonTemplates.record_errors(Kit.predicate([REVOKED, FINDING], ["R400"])) == [
            "reason_codes"
        ]
        assert ReasonTemplates.record_errors(Kit.predicate([FINDING], ["R101", "R400"])) == [
            "reason_codes"
        ]
        assert ReasonTemplates.record_errors(Kit.predicate([FINDING], ["R400", "R400"])) == [
            "reason_codes"
        ]

    def test_one_code_may_appear_in_several_reasons_with_different_parameters(self) -> None:
        other = {"code": "R400", "params": {**FINDING["params"], "rule_id": "MALWARE.OTHER.001"}}
        assert ReasonTemplates.record_errors(Kit.predicate([FINDING, other], ["R400"])) == []

    def test_a_reason_is_a_code_and_params_and_nothing_else(self) -> None:
        text = {**REVOKED, "text": "revoked"}
        assert ReasonTemplates.record_errors(Kit.predicate([text], ["R101"])) == ["reasons[0].text"]
        assert ReasonTemplates.record_errors(Kit.predicate([{"code": "R101"}], ["R101"])) == [
            "reasons[0].params"
        ]
        v1 = {
            "state": "BLOCK",
            "reason_codes": ["R101"],
            "explanation": {"summary": "x", "reasons": [text]},
        }
        assert ReasonTemplates.record_errors(v1) == ["explanation.summary", "reasons[0].text"]

    def test_the_reasons_are_at_least_one_and_at_most_the_bound(self) -> None:
        assert ReasonTemplates.record_errors(Kit.predicate([], ["R101"])) == ["reasons"]
        assert ReasonTemplates.record_errors(Kit.predicate([REVOKED] * 101, ["R101"])) == []
        assert ReasonTemplates.record_errors(Kit.predicate([REVOKED] * 102, ["R101"])) == [
            "reasons"
        ]

    def test_a_wrong_parameter_is_located_by_reason_code_and_name(self) -> None:
        wrong = {"code": "R400", "params": {"policy_rule": "has space"}}
        assert ReasonTemplates.record_errors(Kit.predicate([REVOKED, wrong], ["R101", "R400"])) == [
            "reasons[1].R400.policy_rule",
        ]
        incomplete = {"code": "R400", "params": {"rule_id": "MALWARE.DROPPER.001"}}
        assert ReasonTemplates.record_errors(Kit.predicate([incomplete], ["R400"])) == [
            "reasons[0].R400"
        ]

    def test_the_summary_comes_from_the_first_reason_in_list_order(self) -> None:
        first = ReasonTemplates.summary("BLOCK", "R101", {})
        assert first == "BLOCK: R101 the artifact was revoked"
        assert ReasonTemplates.summary("BLOCK", "R400", FINDING["params"]).startswith(
            "BLOCK: R400 policy rule block-malware"
        )


class TestTheVectors:
    FILE = json.loads(ContractData.generated()["data/reason-vectors-v1.json"])

    def test_the_file_is_pinned_by_the_manifest(self) -> None:
        assert ContractData.problems() == []
        assert (
            "data/reason-vectors-v1.json"
            in json.loads(ContractData._shipped("manifest.json"))["files"]
        )

    def test_there_is_a_vector_for_every_shape_and_every_wrong_value(self) -> None:
        reasons = self.FILE["reasons"]
        assert len(reasons) > 300
        accepted = {item["code"] for item in reasons if not item["locations"]}
        assert accepted == {code.code for code in ReasonCodes.ALL}
        assert all((item["sentence"] is None) == bool(item["locations"]) for item in reasons)
        assert len(self.FILE["records"]) >= 10

    def test_every_vector_still_gets_the_answer_the_file_says(self) -> None:
        for item in self.FILE["reasons"]:
            assert ReasonTemplates.locations(item["code"], item["params"]) == item["locations"]
            if not item["locations"]:
                assert ReasonTemplates.render(item["code"], item["params"]) == item["sentence"]
        for item in self.FILE["records"]:
            assert ReasonTemplates.record_errors(item["predicate"]) == item["locations"], item[
                "name"
            ]

    def test_every_id_parameter_has_an_example(self) -> None:
        for entry in ReasonTemplates.ALL:
            for param in entry.params:
                if param.kind == "id":
                    assert param.name in EXAMPLE_IDS, param.name
        assert DIGEST.startswith("sha256:")

    def test_a_consumer_reading_only_the_files_agrees_with_every_vector(self) -> None:
        """The validator and renderer a second language writes from `reason-templates-v1.json` alone."""
        templates = json.loads(ContractData.generated()["data/reason-templates-v1.json"])
        codes = {entry["code"]: entry for entry in templates["codes"]}

        def value_ok(spec: dict[str, Any], value: Any) -> bool:
            kind = spec["type"]
            if kind == "enum":
                return isinstance(value, str) and value in spec["values"]
            if kind == "int":
                return (
                    isinstance(value, int)
                    and not isinstance(value, bool)
                    and spec["min"] <= value <= spec["max"]
                )
            if kind == "digest":
                return (
                    isinstance(value, str)
                    and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None
                )
            if kind == "id":
                return (
                    isinstance(value, str)
                    and 0 < len(value) <= spec["max_length"]
                    and re.fullmatch(spec["pattern"], value) is not None
                )
            return (
                isinstance(value, list)
                and 0 < len(value) <= spec["max_items"]
                and all(value_ok({**spec, "type": "id"}, item) for item in value)
            )

        def shape(code: str, params: Any) -> dict[str, Any] | None:
            entry = codes.get(code)
            if (
                entry is None
                or not isinstance(params, dict)
                or len(params) > templates["limits"]["max_params"]
            ):
                return None
            specs = {spec["name"]: spec for spec in entry["params"]}
            if any(
                name not in specs or not value_ok(specs[name], value)
                for name, value in params.items()
            ):
                return None
            return next(
                (
                    v
                    for v in entry["variants"]
                    if set(v["requires"]) <= set(params) <= set(v["requires"]) | set(v["optional"])
                ),
                None,
            )

        for item in self.FILE["reasons"]:
            variant = shape(item["code"], item["params"])
            assert (variant is None) == bool(item["locations"]), item
            if variant is not None:
                said = variant["template"].format(
                    **{
                        k: ", ".join(v) if isinstance(v, list) else v
                        for k, v in item["params"].items()
                    }
                )
                assert said == item["sentence"]


class TestARecordThatIsNotShapedLikeOne:
    def test_a_predicate_that_is_not_an_object_names_its_explanation(self) -> None:
        assert ReasonTemplates.record_errors(["not", "an", "object"]) == ["explanation"]

    def test_a_reason_that_is_not_an_object_is_named_by_its_place(self) -> None:
        predicate = Kit.predicate(["R400"], ["R400"])
        assert "reasons[0]" in ReasonTemplates.record_errors(predicate)

    def test_a_reason_whose_code_is_not_a_string_is_named_by_its_place(self) -> None:
        predicate = Kit.predicate([{"code": 400, "params": {}}], ["R400"])
        assert "reasons[0]" in ReasonTemplates.record_errors(predicate)

    def test_a_parameter_of_a_type_the_registry_does_not_know_is_an_error(self) -> None:
        odd = Param("x", "colour")
        assert odd.errors("R999", "red") == ["R999.x: unknown type colour"]


class TestARegistryThatIsBroken:
    """`ReasonTemplates.problems` finds each way an entry can be wrong, so a registry edit that breaks one fails a test."""

    @staticmethod
    def with_entry(monkeypatch: pytest.MonkeyPatch, entry: CodeTemplate) -> list[str]:
        monkeypatch.setattr(ReasonTemplates, "ALL", (*ReasonTemplates.ALL, entry))
        return [found for found in ReasonTemplates.problems() if found.startswith("R400")]

    def entry(self, *, params: tuple[Param, ...], variants: tuple[Variant, ...]) -> CodeTemplate:
        return CodeTemplate("R400", params, variants)

    def test_two_parameters_with_one_name_are_not_unique(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        twin = Param("a", "enum", values=("x",))
        entry = self.entry(params=(twin, twin), variants=(Variant(("a",), "{a}"),))
        assert "R400: parameter names are not unique or too many" in self.with_entry(
            monkeypatch, entry
        )

    def test_an_unknown_type_is_named_with_its_parameter(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        entry = self.entry(params=(Param("a", "colour"),), variants=(Variant(("a",), "{a}"),))
        assert "R400.a: unknown type colour" in self.with_entry(monkeypatch, entry)

    def test_an_id_without_a_pattern_or_a_length_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        entry = self.entry(params=(Param("a", "id"),), variants=(Variant(("a",), "{a}"),))
        assert "R400.a: an id needs a pattern and a length" in self.with_entry(monkeypatch, entry)

    def test_a_code_with_no_variant_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        entry = self.entry(params=(Param("a", "enum", values=("x",)),), variants=())
        assert "R400: no variant" in self.with_entry(monkeypatch, entry)

    def test_a_variant_naming_a_parameter_the_code_does_not_declare_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        entry = self.entry(
            params=(Param("a", "enum", values=("x",)),), variants=(Variant(("a", "b"), "{a}"),)
        )
        assert "R400: a variant names a parameter the code does not declare" in self.with_entry(
            monkeypatch, entry
        )

    def test_a_variant_with_too_many_parameters_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        names = tuple(f"p{n}" for n in range(MAX_PARAMS + 1))
        params = tuple(Param(name, "enum", values=("x",)) for name in names)
        entry = self.entry(params=params, variants=(Variant(names, "{p0}"),))
        assert f"R400: a variant has more than {MAX_PARAMS} parameters" in self.with_entry(
            monkeypatch, entry
        )

    def test_a_template_using_a_parameter_its_variant_does_not_require_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        params = (Param("a", "enum", values=("x",)), Param("b", "enum", values=("y",)))
        entry = self.entry(params=params, variants=(Variant(("a",), "{a} {b}", optional=("b",)),))
        assert "R400: a template uses a parameter its variant does not require" in self.with_entry(
            monkeypatch, entry
        )
