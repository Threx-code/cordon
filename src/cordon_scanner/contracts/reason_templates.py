"""A decision's reasons as codes and typed parameters, and the one sentence each reads as (invariant I6).

A `decision/v2` reason is `{"code": "R400", "params": {...}}` and nothing else: no sentence, no free text. Each code
has a CLOSED set of parameters here, each with a type from a short list, and the sentence a person reads is made from
this registry by `render`, so the CLI, the hooks, the console and the approval screens say the same thing for the same
record. A client that does not know a code writes `R### (update Cordon to read this)`.

```
  enum      one of a stated list of words
  int       a whole number between stated bounds
  digest    `sha256:` and 64 lower-case hex characters (a path or an evidence block is carried as its digest, never as text)
  id        a string that fully matches a stated pattern and is at most a stated length: no other string exists
  id_list   at most a stated number of ids of one pattern
```

A code has one or more VARIANTS: a variant lists the parameters that must be present (`requires`) and those that may be
(`optional`), and has the template for that shape. A reason's parameters must be exactly the `requires` of one variant plus
some of its `optional`; the first variant that fits is its shape. A parameter that no variant of the code declares, of
another type, out of range, or longer than its limit is an error that names the code and the parameter.

The templates are product strings: changing the wording of one changes no signed record. Adding a code, a variant or an
optional parameter is a new `CONTRACTS_VERSION`; changing a type, a bound or a pattern of a parameter in use is a new version
of the reason templates file (`data/reason-templates-v1.json`) and of `decision/v2`, because it changes what a signed record may say.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, ClassVar, Final

from cordon_scanner.contracts.digests import ArtifactDigests
from cordon_scanner.contracts.reason_codes import ReasonCodes

#: A reason has at most this many parameters; no single value (an id, or one item of a list) is longer than the second bound.
MAX_PARAMS: Final = 8
MAX_PARAM_CHARS: Final = 128
#: A decision has at most this many reasons (the bound the platform already keeps).
MAX_REASONS: Final = 101
UNKNOWN_CODE: Final = "{code} (update Cordon to read this)"
SUMMARY: Final = "{state}: {code} {reason}"

KINDS: Final = ("enum", "int", "digest", "id", "id_list")


@dataclass(frozen=True, slots=True)
class Param:
    """One parameter: its name and its type. Only the fields of its kind are used."""

    name: str
    kind: str
    values: tuple[str, ...] = ()
    low: int = 0
    high: int = 0
    pattern: str = ""
    max_length: int = 0
    max_items: int = 0

    def errors(self, code: str, value: Any) -> list[str]:
        """What is wrong with `value` for this parameter, each naming the code and the parameter."""
        where = f"{code}.{self.name}"
        if self.kind == "enum":
            if isinstance(value, str) and value in self.values:
                return []
            return [f"{where}: not one of {', '.join(self.values)}"]
        if self.kind == "int":
            if isinstance(value, bool) or not isinstance(value, int):
                return [f"{where}: not a whole number"]
            if value < self.low or value > self.high:
                return [f"{where}: outside {self.low}..{self.high}"]
            return []
        if self.kind == "digest":
            if isinstance(value, str) and ArtifactDigests.is_digest(value):
                return []
            return [f"{where}: not a sha256 digest"]
        if self.kind == "id":
            return self._id_errors(where, value)
        if self.kind == "id_list":
            if not isinstance(value, list) or not value:
                return [f"{where}: not a non-empty list"]
            if len(value) > self.max_items:
                return [f"{where}: more than {self.max_items} items"]
            return [problem for item in value for problem in self._id_errors(where, item)]
        return [f"{where}: unknown type {self.kind}"]

    def _id_errors(self, where: str, value: Any) -> list[str]:
        if not isinstance(value, str) or not value:
            return [f"{where}: not a string"]
        if len(value) > self.max_length:
            return [f"{where}: longer than {self.max_length}"]
        if re.fullmatch(self.pattern, value) is None:
            return [f"{where}: does not match the pattern of its type"]
        return []

    def as_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name, "type": self.kind}
        if self.kind == "enum":
            out["values"] = list(self.values)
        elif self.kind == "int":
            out.update({"min": self.low, "max": self.high})
        elif self.kind in ("id", "id_list"):
            out.update({"pattern": self.pattern, "max_length": self.max_length})
            if self.kind == "id_list":
                out["max_items"] = self.max_items
        return out


@dataclass(frozen=True, slots=True)
class Variant:
    """One shape a code's parameters may take, and the sentence for it."""

    requires: tuple[str, ...]
    template: str
    optional: tuple[str, ...] = ()

    def fits(self, names: set[str]) -> bool:
        return set(self.requires) <= names <= set(self.requires) | set(self.optional)


@dataclass(frozen=True, slots=True)
class CodeTemplate:
    code: str
    params: tuple[Param, ...]
    variants: tuple[Variant, ...]

    def param(self, name: str) -> Param | None:
        return next((item for item in self.params if item.name == name), None)


# -- the parameter types in use ----------------------------------------------------------------

RULE_ID: Final = r"[A-Z][A-Z0-9_]*(\.[A-Z0-9_]+)+"
POLICY_ID: Final = r"[A-Za-z0-9][A-Za-z0-9._:/-]*"
SHORT_ID: Final = r"[a-z][a-z0-9_-]*"
APPROVAL_ID: Final = r"[A-Za-z0-9][A-Za-z0-9_.:-]*"
ADVISORY_ID: Final = r"[A-Za-z0-9][A-Za-z0-9:._-]*"
PURL_TYPE: Final = r"[a-z][a-z0-9.+-]*"

_SEVERITY = Param("severity", "enum", values=("info", "low", "medium", "high", "critical"))
_CONFIDENCE = Param("confidence", "enum", values=("low", "medium", "high", "confirmed"))
_RULE = Param("rule_id", "id", pattern=RULE_ID, max_length=96)
_POLICY_RULE = Param("policy_rule", "id", pattern=POLICY_ID, max_length=64)
_PATH_HASH = Param("path_hash", "digest")
_LINE = Param("line", "int", low=1, high=10_000_000)
_EVIDENCE_HASH = Param("evidence_hash", "digest")
_DEFAULT = Param("default", "enum", values=("allow", "allow_with_conditions", "review", "block"))
_APPROVAL = Param("approval_id", "id", pattern=APPROVAL_ID, max_length=64)

#: The shape of every code a policy rule gives, with or without a finding behind it.
_FINDING_VARIANTS: Final = (
    Variant(
        ("policy_rule", "rule_id", "severity", "confidence"),
        "policy rule {policy_rule}: {rule_id} ({severity}, {confidence})",
        ("path_hash", "line", "evidence_hash"),
    ),
    Variant(("policy_rule",), "policy rule {policy_rule}"),
)
_FINDING_PARAMS: Final = (
    _POLICY_RULE,
    _RULE,
    _SEVERITY,
    _CONFIDENCE,
    _PATH_HASH,
    _LINE,
    _EVIDENCE_HASH,
)
_POLICY_OR_DEFAULT: Final = (
    Variant(("policy_rule",), "policy rule {policy_rule}"),
    Variant(("default",), "no rule matched; the policy's default is {default}"),
)


class ReasonTemplates:
    """The registry: every registered reason code has exactly one entry here."""

    ALL: ClassVar[tuple[CodeTemplate, ...]] = (
        CodeTemplate(
            "R100",
            (
                Param("advisory_id", "id", pattern=ADVISORY_ID, max_length=64),
                Param("source", "id", pattern=SHORT_ID, max_length=32),
            ),
            (
                Variant(
                    ("advisory_id", "source"),
                    "known malware for this digest: {advisory_id} ({source})",
                ),
            ),
        ),
        CodeTemplate("R101", (), (Variant((), "the artifact was revoked"),)),
        CodeTemplate(
            "R102",
            (),
            (Variant((), "the digest is not what the registry or the lock claims"),),
        ),
        CodeTemplate("R103", (), (Variant((), "the subject is on the tenant's kill list"),)),
        CodeTemplate(
            "R200",
            (Param("evidence", "id", pattern=SHORT_ID, max_length=32),),
            (Variant(("evidence",), "required evidence is missing: {evidence}"),),
        ),
        CodeTemplate(
            "R201", (), (Variant((), "the intelligence is older than the policy allows"),)
        ),
        CodeTemplate("R202", (), (Variant((), "the policy bundle has expired"),)),
        CodeTemplate(
            "R203",
            (),
            (Variant((), "the subject or its version could not be resolved"),),
        ),
        CodeTemplate(
            "R204",
            (_RULE, _PATH_HASH),
            (
                Variant(
                    ("rule_id", "path_hash"),
                    "part of the content was not examined ({rule_id} at path {path_hash})",
                ),
                Variant(("rule_id",), "part of the content was not examined ({rule_id})"),
                Variant((), "the scan did not complete"),
            ),
        ),
        CodeTemplate("R205", (), (Variant((), "provenance is present but cannot be verified"),)),
        CodeTemplate(
            "R300",
            (Param("ecosystem", "id", pattern=PURL_TYPE, max_length=32),),
            (
                Variant(
                    ("ecosystem",),
                    "a content rule in the {ecosystem} ecosystem is marked warn-until-measured"
                    " by the policy: reviewed, not blocked",
                ),
                Variant(
                    (),
                    "a content rule in an ecosystem the policy marks warn-until-measured:"
                    " reviewed, not blocked",
                ),
            ),
        ),
        *(
            CodeTemplate(code, _FINDING_PARAMS, _FINDING_VARIANTS)
            for code in (
                "R400",
                "R401",
                "R402",
                "R403",
                "R404",
                "R405",
                "R500",
                "R501",
                "R502",
                "R503",
                "R504",
                "R505",
                "R600",
                "R601",
                "R602",
                "R603",
                "R604",
            )
        ),
        CodeTemplate("R700", (_POLICY_RULE, _DEFAULT), _POLICY_OR_DEFAULT),
        CodeTemplate(
            "R701",
            (_APPROVAL,),
            (Variant(("approval_id",), "the approval {approval_id} has expired"),),
        ),
        CodeTemplate(
            "R702",
            (Param("exception_id", "id", pattern=APPROVAL_ID, max_length=64), _POLICY_RULE),
            (
                Variant(
                    ("exception_id", "policy_rule"),
                    "exception {exception_id} covers rule {policy_rule}",
                ),
            ),
        ),
        CodeTemplate(
            "R703",
            (
                _APPROVAL,
                Param("condition_count", "int", low=1, high=64),
                Param("conditions_digest", "digest"),
                _POLICY_RULE,
                _DEFAULT,
            ),
            (
                Variant(
                    ("approval_id", "condition_count", "conditions_digest"),
                    "allowed with {condition_count} condition(s) set in approval {approval_id}",
                ),
                Variant(("policy_rule",), "policy rule {policy_rule}"),
                Variant(("default",), "no rule matched; the policy's default is {default}"),
            ),
        ),
        CodeTemplate(
            "R900", (_POLICY_RULE,), (Variant(("policy_rule",), "policy rule {policy_rule}"),)
        ),
        CodeTemplate(
            "R901",
            (
                _APPROVAL,
                Param("covers", "id_list", pattern=POLICY_ID, max_length=64, max_items=8),
                Param("covers_count", "int", low=1, high=100_000),
            ),
            (
                Variant(
                    ("approval_id", "covers"),
                    "approved for this digest by {approval_id} (covers: {covers})",
                    ("covers_count",),
                ),
            ),
        ),
        CodeTemplate("R902", (), (Variant((), "the subject is on the tenant's allow list"),)),
        CodeTemplate("R903", (_POLICY_RULE, _DEFAULT), _POLICY_OR_DEFAULT),
    )

    @classmethod
    def lookup(cls, code: str) -> CodeTemplate:
        for entry in cls.ALL:
            if entry.code == code:
                return entry
        raise KeyError(code)

    @classmethod
    def variant_of(cls, entry: CodeTemplate, names: set[str]) -> Variant | None:
        return next((variant for variant in entry.variants if variant.fits(names)), None)

    @classmethod
    def errors(cls, code: str, params: Any) -> list[str]:
        """Every way a reason's parameters break the code's closed set; empty when the reason is well formed."""
        try:
            entry = cls.lookup(code)
        except KeyError:
            return [f"{code}: not a registered reason code"]
        if not isinstance(params, dict):
            return [f"{code}: params is not an object"]
        if len(params) > MAX_PARAMS:
            return [f"{code}: more than {MAX_PARAMS} parameters"]
        found: list[str] = []
        for name, value in params.items():
            spec = entry.param(name)
            if spec is None:
                found.append(f"{code}.{name}: not a parameter of this code")
                continue
            found.extend(spec.errors(code, value))
        if found:
            return found
        if cls.variant_of(entry, set(params)) is None:
            return [f"{code}: these parameters are not a shape the code allows"]
        return []

    @classmethod
    def locations(cls, code: str, params: Any) -> list[str]:
        """Where a reason breaks the contract, not why: `R400.severity`, `R400`. Sorted, each once; empty when well formed."""
        return sorted({problem.split(":", 1)[0] for problem in cls.errors(code, params)})

    @classmethod
    def record_errors(cls, predicate: Any) -> list[str]:
        """Where a `decision/v2` predicate's reasons break the contract: `reasons`, `reasons[1].text`,
        `reasons[0].R400.severity`, `explanation.summary`, `reason_codes`. The predicate's `reason_codes` is exactly the
        set of the codes in `explanation.reasons` (a code may appear in several reasons, with different parameters);
        there is at least one reason and at most `MAX_REASONS`; a reason is `code` and `params` and nothing else."""
        explanation = predicate.get("explanation") if isinstance(predicate, dict) else None
        if not isinstance(explanation, dict):
            return ["explanation"]
        reasons = explanation.get("reasons")
        if not isinstance(reasons, list) or not reasons or len(reasons) > MAX_REASONS:
            return ["reasons"]
        found = {f"explanation.{key}" for key in explanation if key != "reasons"}
        codes: set[str] = set()
        for index, reason in enumerate(reasons):
            where = f"reasons[{index}]"
            if not isinstance(reason, dict):
                found.add(where)
                continue
            found.update(f"{where}.{key}" for key in reason if key not in ("code", "params"))
            code = reason.get("code")
            if not isinstance(code, str):
                found.add(where)
                continue
            codes.add(code)
            if "params" not in reason:
                found.add(f"{where}.params")
                continue
            found.update(f"{where}.{place}" for place in cls.locations(code, reason["params"]))
        declared = predicate.get("reason_codes")
        if (
            not isinstance(declared, list)
            or len(set(declared)) != len(declared)
            or set(declared) != codes
        ):
            found.add("reason_codes")
        return sorted(found)

    @staticmethod
    def _written(value: Any) -> str:
        return ", ".join(value) if isinstance(value, list) else str(value)

    @classmethod
    def render(cls, code: str, params: dict[str, Any]) -> str:
        """The sentence of one reason. A code this registry does not know is written `R### (update Cordon to read this)`."""
        try:
            entry = cls.lookup(code)
        except KeyError:
            return UNKNOWN_CODE.format(code=code)
        variant = cls.variant_of(entry, set(params))
        if variant is None:
            return UNKNOWN_CODE.format(code=code)
        return variant.template.format(
            **{name: cls._written(value) for name, value in params.items()}
        )

    @classmethod
    def summary(cls, state: str, code: str, params: dict[str, Any]) -> str:
        """The one line of a decision: its state, the code of its first reason and that reason's sentence."""
        return SUMMARY.format(state=state, code=code, reason=cls.render(code, params))

    @classmethod
    def problems(cls) -> list[str]:
        """What is wrong with the registry: a code without an entry or with two, a placeholder no parameter fills, an ambiguous shape."""
        found: list[str] = []
        registered = {entry.code for entry in ReasonCodes.ALL}
        listed = [entry.code for entry in cls.ALL]
        found += [f"{code}: no template entry" for code in sorted(registered - set(listed))]
        found += [
            f"{code}: not a registered reason code" for code in sorted(set(listed) - registered)
        ]
        found += [
            f"{code}: listed twice" for code in sorted({c for c in listed if listed.count(c) > 1})
        ]
        for entry in cls.ALL:
            names = [item.name for item in entry.params]
            if len(set(names)) != len(names) or len(names) > 2 * MAX_PARAMS:
                found.append(f"{entry.code}: parameter names are not unique or too many")
            for item in entry.params:
                if item.kind not in KINDS:
                    found.append(f"{entry.code}.{item.name}: unknown type {item.kind}")
                if item.kind in ("id", "id_list") and not (
                    item.pattern and 0 < item.max_length <= MAX_PARAM_CHARS
                ):
                    found.append(f"{entry.code}.{item.name}: an id needs a pattern and a length")
            if not entry.variants:
                found.append(f"{entry.code}: no variant")
            for variant in entry.variants:
                used = {*variant.requires, *variant.optional}
                if not used <= set(names):
                    found.append(
                        f"{entry.code}: a variant names a parameter the code does not declare"
                    )
                if len(used) > MAX_PARAMS:
                    found.append(f"{entry.code}: a variant has more than {MAX_PARAMS} parameters")
                placeholders = set(re.findall(r"{([a-z_]+)}", variant.template))
                if not placeholders <= set(variant.requires):
                    found.append(
                        f"{entry.code}: a template uses a parameter its variant does not require"
                    )
            declared = {
                name
                for variant in entry.variants
                for name in (*variant.requires, *variant.optional)
            }
            found += [
                f"{entry.code}.{name}: declared and used by no variant"
                for name in names
                if name not in declared
            ]
        return found

    @classmethod
    def as_json(cls) -> dict[str, Any]:
        """The registry as the data file other languages read."""
        by_code = {entry.code: entry for entry in ReasonCodes.ALL}
        return {
            "templates_version": 1,
            "limits": {
                "max_reasons": MAX_REASONS,
                "max_params": MAX_PARAMS,
                "max_param_chars": MAX_PARAM_CHARS,
            },
            "unknown_code": UNKNOWN_CODE,
            "summary": SUMMARY,
            "types": {
                "enum": "one of the listed values",
                "int": "a whole number from min to max",
                "digest": "sha256: and 64 lower-case hex characters",
                "id": "a string that fully matches the pattern, at most max_length characters",
                "id_list": "a non-empty list of at most max_items ids of the pattern",
            },
            "codes": [
                {
                    "code": entry.code,
                    "name": by_code[entry.code].name,
                    "params": [item.as_json() for item in entry.params],
                    "variants": [
                        {
                            "requires": list(variant.requires),
                            "optional": list(variant.optional),
                            "template": variant.template,
                        }
                        for variant in entry.variants
                    ],
                }
                for entry in cls.ALL
            ],
        }


__all__ = [
    "MAX_PARAMS",
    "MAX_PARAM_CHARS",
    "MAX_REASONS",
    "CodeTemplate",
    "Param",
    "ReasonTemplates",
    "Variant",
]
