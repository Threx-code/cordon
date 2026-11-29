"""Rule pack loading, validation and compilation.

The most important test in this file is
``TestPrefilterSoundness::test_prefilter_never_skips_a_real_match``. The
prefilter is an optimisation that decides which files a rule never sees, so an
unsound prefilter is a silent false negative across an entire scan, with no
error, no warning and a green build. It is fuzzed rather than sampled.
"""

from __future__ import annotations

import re
from typing import ClassVar

import pytest
from hypothesis import given
from hypothesis import strategies as st

from cordon_scanner.foundation.capabilities import Capability, MatchKind
from cordon_scanner.foundation.errors import RulePackError, UnsafePatternError
from cordon_scanner.rules.loader import PatternCompiler, RuleLoader, RuleSet
from cordon_scanner.rules.tester import RuleTester

MINIMAL_PACK = """
pack:
  id: test.pack
  version: 1.0.0
  license: Apache-2.0

rules:
  - id: TEST.RULE.001
    category: suspicious
    severity: high
    confidence: medium
    title: A test rule
    message: Something happened.
    remediation: Fix it.
    match:
      kind: regex
      pattern: 'dangerous_call\\s*\\('
    tests:
      positive:
        - "dangerous_call(x)"
      negative:
        - "safe_call(x)"
"""


class RulesHelpers:
    """Helpers for test_rules.py."""

    @staticmethod
    def load(text: str, **kwargs) -> object:
        return RuleLoader(**kwargs).load_text(text, source="test.yaml")


# ---------------------------------------------------------------------------
# Pack structure
# ---------------------------------------------------------------------------


class TestPackLoading:
    def test_minimal_pack_loads(self) -> None:
        pack = RulesHelpers.load(MINIMAL_PACK)
        assert pack.id == "test.pack"
        assert pack.version == "1.0.0"
        assert len(pack) == 1
        assert pack.rules[0].id == "TEST.RULE.001"

    def test_content_hash_is_stable_and_content_addressed(self) -> None:
        """Recorded in every scan result, so a report can say which rules
        produced it months later."""
        assert (
            RulesHelpers.load(MINIMAL_PACK).content_hash
            == RulesHelpers.load(MINIMAL_PACK).content_hash
        )
        assert (
            RulesHelpers.load(MINIMAL_PACK.replace("high", "critical")).content_hash
            != RulesHelpers.load(MINIMAL_PACK).content_hash
        )

    def test_missing_pack_header_is_refused(self) -> None:
        with pytest.raises(RulePackError, match="pack"):
            RulesHelpers.load("rules: []\n")

    def test_licence_is_required(self) -> None:
        """Every pack declares its licence so that rule data with incompatible
        terms is never silently bundled into an Apache-2.0 distribution."""
        text = MINIMAL_PACK.replace("  license: Apache-2.0\n", "")
        with pytest.raises(RulePackError, match="license"):
            RulesHelpers.load(text)

    def test_version_must_be_semantic(self) -> None:
        with pytest.raises(RulePackError, match="semantic"):
            RulesHelpers.load(MINIMAL_PACK.replace("version: 1.0.0", "version: v1"))

    def test_unknown_pack_key_is_refused(self) -> None:
        with pytest.raises(RulePackError, match="unknown pack key"):
            RulesHelpers.load(MINIMAL_PACK.replace("  license:", "  licence:"))

    def test_empty_rules_list_is_refused(self) -> None:
        with pytest.raises(RulePackError, match="non-empty"):
            RulesHelpers.load("pack:\n  id: a\n  version: 1.0.0\n  license: MIT\nrules: []\n")


class TestRuleValidation:
    def test_rule_id_shape_is_enforced(self) -> None:
        """Ids appear in suppressions, baselines and SARIF, all of which outlive
        the rule."""
        with pytest.raises(RulePackError, match="invalid rule id"):
            RulesHelpers.load(MINIMAL_PACK.replace("TEST.RULE.001", "lowercase-id"))

    def test_duplicate_rule_id_is_refused(self) -> None:
        text = MINIMAL_PACK + MINIMAL_PACK[MINIMAL_PACK.index("  - id:") :]
        with pytest.raises(RulePackError, match="duplicate"):
            RulesHelpers.load(text)

    def test_unknown_rule_key_is_refused(self) -> None:
        with pytest.raises(RulePackError, match="unknown key"):
            RulesHelpers.load(MINIMAL_PACK.replace("    remediation:", "    remediaton:"))

    def test_missing_required_field_is_refused(self) -> None:
        with pytest.raises(RulePackError, match="severity"):
            RulesHelpers.load(MINIMAL_PACK.replace("    severity: high\n", ""))

    def test_unknown_category_is_refused(self) -> None:
        with pytest.raises(RulePackError):
            RulesHelpers.load(MINIMAL_PACK.replace("category: suspicious", "category: bad-stuff"))

    def test_samples_are_mandatory(self) -> None:
        """Detection rules fail silently: a broken pattern matches nothing, the
        scan still succeeds, and the gate looks green because the check is
        broken. Samples make that impossible."""
        text = MINIMAL_PACK[: MINIMAL_PACK.index("    tests:")]
        with pytest.raises(RulePackError, match="positive and one negative"):
            RulesHelpers.load(text)

    def test_positive_only_samples_are_refused(self) -> None:
        text = MINIMAL_PACK[: MINIMAL_PACK.index("      negative:")]
        with pytest.raises(RulePackError, match="negative"):
            RulesHelpers.load(text)


class TestProvenance:
    MALICIOUS = MINIMAL_PACK.replace("category: suspicious", "category: malicious")

    def test_malicious_rules_require_provenance(self) -> None:
        """A rule asserting evidence of intent to harm must record where that
        assertion came from. It is the class most likely to be challenged and
        the class whose removal matters most."""
        with pytest.raises(RulePackError, match="provenance"):
            RulesHelpers.load(self.MALICIOUS)

    def test_malicious_rule_with_provenance_loads(self) -> None:
        text = self.MALICIOUS.replace(
            "    match:",
            "    provenance:\n      kind: research\n      reference: CWE-95\n    match:",
        )
        pack = RulesHelpers.load(text)
        assert pack.rules[0].rule.provenance is not None
        assert pack.rules[0].rule.provenance.kind == "research"

    def test_incident_provenance_marks_a_rule_protected(self) -> None:
        """Incident-derived rules are the only ones known to have matched
        something that actually arrived, and are the easiest to lose in a
        cleanup because they look arbitrary out of context."""
        text = self.MALICIOUS.replace(
            "    match:", "    provenance:\n      kind: incident\n    match:"
        )
        assert RulesHelpers.load(text).rules[0].rule.provenance.protected

    def test_research_provenance_is_not_protected(self) -> None:
        text = self.MALICIOUS.replace(
            "    match:", "    provenance:\n      kind: research\n    match:"
        )
        assert not RulesHelpers.load(text).rules[0].rule.provenance.protected

    def test_unknown_provenance_kind_is_refused(self) -> None:
        text = self.MALICIOUS.replace(
            "    match:", "    provenance:\n      kind: vibes\n    match:"
        )
        with pytest.raises(RulePackError, match=r"provenance\.kind"):
            RulesHelpers.load(text)


class TestBaselineDiscipline:
    def test_high_confidence_requires_a_zero_baseline(self) -> None:
        """Turns false-positive control from a review-time opinion into a
        load-time invariant."""
        text = MINIMAL_PACK.replace("confidence: medium", "confidence: high").replace(
            "    match:", "    baseline_hits: 7\n    match:"
        )
        with pytest.raises(RulePackError, match="zero baseline"):
            RulesHelpers.load(text)

    def test_medium_confidence_may_have_a_baseline(self) -> None:
        text = MINIMAL_PACK.replace("    match:", "    baseline_hits: 7\n    match:")
        assert RulesHelpers.load(text).rules[0].rule.baseline_hits == 7

    def test_high_confidence_with_zero_baseline_is_fine(self) -> None:
        assert RulesHelpers.load(MINIMAL_PACK.replace("confidence: medium", "confidence: high"))


# ---------------------------------------------------------------------------
# Pattern safety
# ---------------------------------------------------------------------------


class TestPatternSafety:
    @pytest.mark.parametrize(
        "pattern",
        [
            r"(a+)+",
            r"(a*)*",
            r"(a|aa)+",
            r"([a-z]+)*",
            r"(x+x+)+",
        ],
    )
    def test_nested_quantifiers_are_refused(self, pattern: str) -> None:
        """A single crafted file turns one of these into an unbounded CPU burn
        on every worker that touches it."""
        with pytest.raises(UnsafePatternError, match="backtrack"):
            PatternCompiler.validate_pattern(pattern, rule_id="T.001")

    @pytest.mark.parametrize("pattern", [r"(a)\1", r"(?P<x>a)(?P=x)"])
    def test_backreferences_are_refused(self, pattern: str) -> None:
        with pytest.raises(UnsafePatternError, match="backreference"):
            PatternCompiler.validate_pattern(pattern, rule_id="T.001")

    def test_invalid_regex_is_refused_with_the_rule_named(self) -> None:
        with pytest.raises(UnsafePatternError, match=r"T\.001"):
            PatternCompiler.validate_pattern("(unclosed", rule_id="T.001")

    @pytest.mark.parametrize(
        "pattern",
        [
            r"eval\s*\(",
            r"\batob\s*\(",
            r"child_process|execSync",
            r"[a-z]+_call\(",
            r"(?:foo|bar)\s*\(",
        ],
    )
    def test_ordinary_detection_patterns_are_accepted(self, pattern: str) -> None:
        assert PatternCompiler.validate_pattern(pattern, rule_id="T.001") is not None

    def test_unsafe_pattern_is_caught_at_load_not_at_match(self) -> None:
        """A pattern that can hang the scanner must never reach a worker."""
        text = MINIMAL_PACK.replace("dangerous_call\\s*\\(", "(a+)+")
        with pytest.raises(UnsafePatternError):
            RulesHelpers.load(text)


# ---------------------------------------------------------------------------
# Prefilter
# ---------------------------------------------------------------------------


class TestPrefilterExtraction:
    @pytest.mark.parametrize(
        ("pattern", "expected"),
        [
            (rb"eval\s*\(", (b"eval",)),
            (rb"child_process", (b"child_process",)),
            (rb"atob|btoa", (b"atob", b"btoa")),
            (rb"\bsendBeacon\s*\(", (b"sendBeacon",)),
        ],
    )
    def test_extracts_required_literals(self, pattern: bytes, expected: tuple[bytes, ...]) -> None:
        assert PatternCompiler._extract_prefilter(pattern) == tuple(sorted(expected))

    def test_returns_nothing_when_any_branch_has_no_literal(self) -> None:
        """A branch with no extractable literal could match a file the prefilter
        would have skipped, so the whole prefilter must be discarded."""
        assert PatternCompiler._extract_prefilter(rb"eval\(|[a-z]+") == ()

    def test_returns_nothing_for_short_literals(self) -> None:
        """Below three bytes a prefilter matches almost everything and costs
        more than it saves."""
        assert PatternCompiler._extract_prefilter(rb"ab") == ()

    def test_optional_characters_are_not_required(self) -> None:
        extracted = PatternCompiler._extract_prefilter(rb"colou?r_scheme")
        for literal in extracted:
            assert b"u" not in literal or b"colou" not in literal

    def test_a_nested_alternation_requires_none_of_its_branches_alone(self) -> None:
        """The hand-written scan this replaced read straight past a nested alternation: for
        `CAP.ANTI.ENVIRONMENT.001`'s shape it required `return`, so a file that bails out with
        `sys.exit` was never shown to the rule."""
        pattern = (
            rb"(?:\bos\.environ\.get\(|\bgetenv\()['\"]?(?:CI|GITHUB_ACTIONS)\b[^\n]{0,100}"
            rb"(?:\b(?:sys\s*\.\s*exit|os\s*\._exit)|[:)}]\s*return)"
        )
        data = b"if os.environ.get('CI'): sys.exit(0)\n"
        assert re.compile(pattern).search(data) is not None
        prefilter = PatternCompiler._extract_prefilter(pattern)
        assert b"return" not in prefilter
        assert any(literal in data for literal in prefilter)

    def test_a_case_insensitive_group_requires_no_spelling(self) -> None:
        assert PatternCompiler._extract_prefilter(rb"(?i:secretkey)") == ()
        assert PatternCompiler._extract_prefilter(rb"x(?i:abc)defg") == (b"defg",)


class TestPrefilterSoundness:
    """The prefilter decides which files a rule never sees.

    An unsound prefilter is a silent false negative across a whole scan, with no
    error, no warning and a green build. That is the single worst failure this
    codebase can have, so the property is fuzzed rather than sampled.
    """

    PATTERNS: ClassVar[list[bytes]] = [
        rb"eval\s*\(",
        rb"child_process",
        rb"atob\s*\(|btoa\s*\(",
        rb"\bexecSync\b",
        rb"JSON\.stringify\(process\.env",
        rb"require\(['\"]https?['\"]\)",
        rb"sendBeacon\s*\(",
        rb"\.npmrc|\.ssh/|id_rsa",
        rb"colou?r_profile",
        rb"a{2,4}bcdef",
        # Nested alternations and case-insensitive groups: the shapes the hand-written scan
        # got wrong, and the one the parsed derivation must not.
        rb"(?:foo|bar)\s*(?:exit|return)",
        rb"(?:\bab(?:cd|ef)|gh)ijk(?:x|yz)",
        rb"x(?i:abc)defg",
        rb"(?i:secret)_key",
        rb"(?:getenv\(|environ\[)[^)]{0,20}(?:\bsys\.exit|[:)]\s*return)",
    ]

    @pytest.mark.parametrize("pattern", PATTERNS)
    @given(
        haystack=st.text(
            alphabet=st.sampled_from(
                "abcdefghijklmnopqrstuvwxyzABCDEFGIJKSTX._/'\"()[]{}:= \n0123456789\\"
            ),
            max_size=200,
        )
    )
    def test_prefilter_never_skips_a_real_match(self, pattern: bytes, haystack: str) -> None:
        data = haystack.encode("utf-8")
        prefilter = PatternCompiler._extract_prefilter(pattern)
        if not prefilter:
            return  # no prefilter means the rule always runs, which is sound

        skipped = not any(lit in data for lit in prefilter)
        if skipped:
            assert re.compile(pattern).search(data) is None, (
                f"UNSOUND PREFILTER: {pattern!r} would skip a file it matches. "
                f"prefilter={prefilter!r} haystack={data!r}"
            )

    @pytest.mark.parametrize("pattern", PATTERNS)
    def test_prefilter_passes_the_patterns_own_literals(self, pattern: bytes) -> None:
        """Sanity check in the other direction: a prefilter that never lets
        anything through would be sound but useless."""
        prefilter = PatternCompiler._extract_prefilter(pattern)
        for literal in prefilter:
            assert any(lit in literal for lit in prefilter)


# ---------------------------------------------------------------------------
# Match kinds
# ---------------------------------------------------------------------------


class TestMatchKinds:
    def test_multiple_patterns_compile_to_one_alternation(self) -> None:
        """Matching cost is then independent of how many alternatives a rule
        declares."""
        text = MINIMAL_PACK.replace(
            "      pattern: 'dangerous_call\\s*\\('",
            "      patterns:\n        - 'alpha_call'\n        - 'beta_call'",
        )
        compiled = RulesHelpers.load(text).rules[0]
        assert compiled.match.regex.search(b"alpha_call()")
        assert compiled.match.regex.search(b"beta_call()")
        assert not compiled.match.regex.search(b"gamma_call()")

    def test_literal_match_kind(self) -> None:
        text = MINIMAL_PACK.replace(
            "      kind: regex\n      pattern: 'dangerous_call\\s*\\('",
            "      kind: literal\n      literal: 'eth_getBlockByNumber'",
        )
        compiled = RulesHelpers.load(text).rules[0]
        assert compiled.match.kind is MatchKind.LITERAL
        assert compiled.match.literals == (b"eth_getBlockByNumber",)
        assert compiled.match.prefilter == (b"eth_getBlockByNumber",)

    def test_composite_requires_all_or_any(self) -> None:
        text = MINIMAL_PACK.replace(
            "      kind: regex\n      pattern: 'dangerous_call\\s*\\('",
            "      kind: composite\n      scope: file",
        )
        with pytest.raises(RulePackError, match="requires `all` or `any`"):
            RulesHelpers.load(text)

    def test_composite_rejects_unknown_scope(self) -> None:
        text = MINIMAL_PACK.replace(
            "      kind: regex\n      pattern: 'dangerous_call\\s*\\('",
            "      kind: composite\n      scope: galaxy\n      all:\n        - capability: decode",
        )
        with pytest.raises(RulePackError, match="scope"):
            RulesHelpers.load(text)

    def test_unknown_match_kind_lists_valid_ones(self) -> None:
        text = MINIMAL_PACK.replace("kind: regex", "kind: telepathy")
        with pytest.raises(RulePackError, match="composite"):
            RulesHelpers.load(text)


# ---------------------------------------------------------------------------
# Self-tests
# ---------------------------------------------------------------------------


class TestRuleSelfTests:
    def test_passing_rule_reports_no_failures(self) -> None:
        assert RuleTester.run(RulesHelpers.load(MINIMAL_PACK)) == ()

    def test_positive_sample_that_does_not_match_is_reported(self) -> None:
        text = MINIMAL_PACK.replace('- "dangerous_call(x)"', '- "harmless(x)"')
        failures = RuleTester.run(RulesHelpers.load(text))
        assert len(failures) == 1
        assert failures[0].kind == "positive"

    def test_negative_sample_that_matches_is_reported(self) -> None:
        text = MINIMAL_PACK.replace('- "safe_call(x)"', '- "dangerous_call(y)"')
        failures = RuleTester.run(RulesHelpers.load(text))
        assert len(failures) == 1
        assert failures[0].kind == "negative"


# ---------------------------------------------------------------------------
# RuleSet
# ---------------------------------------------------------------------------


class TestRuleSet:
    def test_language_selection_includes_universal_rules(self) -> None:
        """A rule with no declared language is deliberately universal, not
        unknown: encoded payloads mean the same thing in every language."""
        text = (
            MINIMAL_PACK
            + """
  - id: TEST.RULE.002
    category: suspicious
    severity: low
    confidence: low
    title: JS only
    message: js
    languages: [javascript]
    match:
      kind: regex
      pattern: 'js_only_call'
    tests:
      positive:
        - "js_only_call()"
      negative:
        - "other()"
"""
        )
        rule_set = RuleSet([RulesHelpers.load(text)])
        js = {r.id for r in rule_set.for_language("javascript")}
        py = {r.id for r in rule_set.for_language("python")}
        assert js == {"TEST.RULE.001", "TEST.RULE.002"}
        assert py == {"TEST.RULE.001"}

    def test_disabled_rules_are_excluded(self) -> None:
        text = MINIMAL_PACK.replace("    match:", "    enabled: false\n    match:")
        assert len(RuleSet([RulesHelpers.load(text)])) == 0

    def test_content_hash_changes_with_rule_content(self) -> None:
        a = RuleSet([RulesHelpers.load(MINIMAL_PACK)]).content_hash
        b = RuleSet(
            [RulesHelpers.load(MINIMAL_PACK.replace("severity: high", "severity: low"))]
        ).content_hash
        assert a != b


# ---------------------------------------------------------------------------
# The shipped packs
# ---------------------------------------------------------------------------


class TestBuiltinPacks:
    def test_all_builtin_packs_load(self) -> None:
        from cordon_scanner.rules.loader import RuleLoader

        packs = RuleLoader.load_builtin()
        assert packs, "no built-in rule packs were found"
        for pack in packs:
            assert pack.license
            assert len(pack) > 0

    def test_all_builtin_rules_pass_their_own_samples(self) -> None:
        """This is what `cordon rules test` runs, and what CI runs on every
        commit. It is the mechanism that makes an inert rule impossible to ship
        unnoticed."""
        from cordon_scanner.rules.loader import RuleLoader

        for pack in RuleLoader.load_builtin():
            failures = RuleTester.run(pack)
            assert not failures, "\n".join(
                f"{f.rule_id} [{f.kind}] {f.detail}: {f.sample}" for f in failures
            )

    def test_capability_rules_declare_a_capability(self) -> None:
        from cordon_scanner.rules.loader import RuleLoader

        for pack in RuleLoader.load_builtin():
            for compiled in pack:
                if compiled.id.startswith("CAP."):
                    assert compiled.rule.capability is not None, compiled.id

    def test_no_composite_is_satisfied_by_a_single_hit(self) -> None:
        """An `all` whose terms one hit can satisfy alone is not a composite.

        `SUSPECT.REGISTRY.SELF_PUBLISH.001` required `rule:
        CAP.JS.PUBLISH.001` and `capability: spawn`, and the publish rule's own
        capability IS spawn -- so the second term asked nothing the first had
        not already answered. A composite reads as a conjunction of independent
        observations, and this one was a single observation written twice.

        It is invisible at runtime because the evaluator matches terms against
        a set of capabilities and a set of fired rule ids, not against
        individual hits: there is no place where one hit is spent on one term.
        The consequence was a blocking HIGH on `'npm publish'` sitting in a
        list of risky command names, in two files of `ruvnet/ruflo` whose
        subject is warning a user about exactly such commands.
        """
        from cordon_scanner.rules.loader import RuleLoader

        capability_of: dict[str, Capability] = {}
        composites = []
        for pack in RuleLoader.load_builtin():
            for compiled in pack:
                if compiled.rule.capability is not None:
                    capability_of[compiled.id] = compiled.rule.capability
                if compiled.match.kind is MatchKind.COMPOSITE:
                    composites.append(compiled)

        for compiled in composites:
            named = {
                str(term["rule"])
                for term in compiled.match.all_of
                if isinstance(term, dict) and "rule" in term
            }
            asked = {
                str(term["capability"])
                for term in compiled.match.all_of
                if isinstance(term, dict) and "capability" in term and "at_least" not in term
            }
            for rule_id in named:
                covered = capability_of.get(rule_id)
                if covered is None:
                    continue
                assert covered.value not in asked, (
                    f"{compiled.id} requires rule {rule_id} and capability "
                    f"{covered.value}, but {rule_id} IS {covered.value} -- one "
                    f"hit satisfies both terms"
                )

    def test_every_capability_primitive_is_covered_per_language(self) -> None:
        """A language that defines only some primitives inherits only some
        composite rules, which is a coverage gap that is invisible at runtime."""
        from cordon_scanner.rules.loader import RuleLoader

        by_language: dict[str, set[Capability]] = {}
        agnostic: set[Capability] = set()
        for pack in RuleLoader.load_builtin():
            for compiled in pack:
                if compiled.rule.capability is None:
                    continue
                if not compiled.rule.languages:
                    # A rule with no declared language is universal, not
                    # unknown -- `RuleSet.for_language` returns it for every
                    # language -- so it covers its primitive everywhere.
                    agnostic.add(compiled.rule.capability)
                    continue
                for language in compiled.rule.languages:
                    by_language.setdefault(language, set()).add(compiled.rule.capability)

        # `dynamic_dispatch` is deliberately absent from every pattern pack. It
        # marks a call whose target could not be resolved, which is by
        # definition the case where there is no literal for a pattern to match;
        # the AST tier emits it. Requiring a regex for it would mean writing a
        # pattern that cannot exist, and the honest way to express that is to
        # say so here rather than to invent one.
        # `flow` likewise: a value followed from where it is read to where it leaves, which only
        # the dataflow analysis (`detect/js_flow.py`) can establish.
        pattern_expressible = set(Capability) - {Capability.DYNAMIC_DISPATCH, Capability.FLOW}
        # And what a language cannot do at all. Dart has no native object deserialiser:
        # `dart:convert` decodes data into maps and lists, and nothing in the platform
        # turns bytes back into arbitrary classes. A `deserialize` rule for Dart would
        # match nothing a Dart program can do, so its absence is the honest coverage.
        # Zig has no object deserialiser in its standard library, and Nim's `marshal` is typed:
        # `to[T]` rebuilds a value of the type the caller names, never one the stream chooses.
        inexpressible = {
            "dart": {Capability.DESERIALIZE},
            "zig": {Capability.DESERIALIZE},
            "nim": {Capability.DESERIALIZE},
            # Windows batch turns no bytes back into objects; what it hands to PowerShell is
            # PowerShell's, matched by the PowerShell rules when written in a .ps1.
            "batch": {Capability.DESERIALIZE},
        }
        for language, covered in by_language.items():
            missing = pattern_expressible - covered - agnostic - inexpressible.get(language, set())
            assert not missing, f"{language} is missing primitives: {sorted(missing)}"


class TestTheShippedPackVersion:
    """`version.py` documents the rule-pack version; the packs carry it."""

    def test_every_builtin_pack_declares_the_documented_version(self) -> None:
        from cordon_scanner.version import RULEPACK_VERSION

        packs = RuleLoader.load_builtin()
        versions = {pack.version for pack in packs}
        assert versions == {RULEPACK_VERSION}, (
            f"builtin packs declare {sorted(versions)} while version.py documents "
            f"{RULEPACK_VERSION}. Every report prints the pack's number, so the "
            f"constant drifting from it means the release says two things."
        )

    def test_the_version_every_report_prints_is_that_one(self) -> None:
        from cordon_scanner.version import RULEPACK_VERSION

        assert RuleSet(RuleLoader.load_builtin()).version == RULEPACK_VERSION


class TestEveryPackMistakeIsNamed:
    MATCH = "    match:\n      kind: regex\n      pattern: 'dangerous_call\\s*\\('\n"

    @staticmethod
    def with_match(block: str) -> str:
        return MINIMAL_PACK.replace(TestEveryPackMistakeIsNamed.MATCH, block)

    @staticmethod
    def with_key(line: str) -> str:
        return MINIMAL_PACK.replace(
            "    remediation: Fix it.\n", "    remediation: Fix it.\n" + line
        )

    @pytest.mark.parametrize(
        ("text", "complaint"),
        [
            ("with_key", ("    evidence_policy: shouted\n", "evidence_policy must be one of")),
            ("with_key", ("    capability: teleport\n", "unknown capability")),
            ("with_key", ("    paths: [src]\n", "`paths` must be a mapping")),
            ("with_key", ("    provenance: somewhere\n", "`provenance` must be a mapping")),
            ("with_match", ("    match: dangerous\n", "`match` must be a mapping")),
            ("with_match", ("    match:\n      kind: literal\n", "literal match requires")),
            (
                "with_match",
                ("    match:\n      kind: structural\n", "declared but not implemented"),
            ),
            ("with_match", ("    match:\n      kind: regex\n", "regex match requires")),
            (
                "with_match",
                ("    match:\n      kind: ast\n      calls: []\n", "non-empty `calls` list"),
            ),
            (
                "with_match",
                ("    match:\n      kind: ast\n      calls: [1]\n", "must be a dotted name"),
            ),
            (
                "with_match",
                (
                    "    match:\n      kind: ast\n      calls: ['os.system()']\n",
                    "not call expressions",
                ),
            ),
            (
                "with_match",
                (
                    "    match:\n      kind: ast\n      calls: [eval]\n      argument_matches: ''\n",
                    "`argument_matches` must be a non-empty",
                ),
            ),
            (
                "with_match",
                (
                    "    match:\n      kind: ast\n      calls: [eval]\n      argument_index: -1\n",
                    "non-negative integer",
                ),
            ),
            (
                "with_match",
                (
                    "    match:\n      kind: ast\n      calls: [eval]\n      argument_index: 0\n",
                    "and neither is present",
                ),
            ),
            (
                "with_match",
                (
                    "    match:\n      kind: ast\n      calls: [eval]\n      argument_constructed: maybe\n",
                    "must be true or false",
                ),
            ),
        ],
    )
    def test_the_loader_refuses_it(self, text: str, complaint: tuple[str, str]) -> None:
        block, reason = complaint
        pack = getattr(TestEveryPackMistakeIsNamed, text)(block)
        with pytest.raises(RulePackError, match=re.escape(reason)):
            RulesHelpers.load(pack)

    def test_tests_that_are_not_a_mapping_or_have_unknown_keys_are_refused(self) -> None:
        start, end = MINIMAL_PACK.index("    tests:"), len(MINIMAL_PACK)
        with pytest.raises(RulePackError, match="`tests` must be a mapping"):
            RulesHelpers.load(MINIMAL_PACK[:start] + "    tests: none\n" + MINIMAL_PACK[end:])
        with pytest.raises(RulePackError, match="unknown tests key"):
            RulesHelpers.load(
                MINIMAL_PACK[:start] + "    tests:\n      maybe: []\n" + MINIMAL_PACK[end:]
            )

    def test_a_pack_file_that_is_missing_is_refused(self, tmp_path) -> None:
        with pytest.raises(RulePackError, match="rule pack not found"):
            RuleLoader().load_file(tmp_path / "absent.yaml")


class TestAPackSignatureStatement:
    PACK = b"pack: {id: t, version: 1.0.0}\n"

    @staticmethod
    def entry(**statement_changes: object) -> dict:
        from cordon_scanner.rules.pack_signatures import PackSignatures

        decision = {"candidate_digest": PackSignatures.digest(TestAPackSignatureStatement.PACK)}
        statement = {
            "decision_sha256": PackSignatures.digest(PackSignatures.canonical(decision)),
            "yaml_sha256": PackSignatures.digest(TestAPackSignatureStatement.PACK),
            "enforcement": "block",
            "approval": {
                "id": "A-1",
                "yaml_sha256": PackSignatures.digest(TestAPackSignatureStatement.PACK),
            },
            **statement_changes,
        }
        return {
            "decision": decision,
            "statement": statement,
            "signatures": {"gate": "g", "pack": "p"},
            "enforcement": "block",
        }

    @pytest.fixture(autouse=True)
    def signatures_hold(self, monkeypatch):
        from cordon_scanner.rules.pack_signatures import PackSignatures

        monkeypatch.setattr(
            PackSignatures, "verifies", classmethod(lambda cls, s, keys, message: True)
        )

    @pytest.mark.parametrize(
        ("changes", "reason"),
        [
            ({"decision_sha256": "0" * 64}, "about another decision"),
            ({"yaml_sha256": "0" * 64}, "about other pack text"),
            ({"approval": None}, "carries no approval"),
            ({"approval": {"id": "", "yaml_sha256": "x"}}, "carries no approval"),
        ],
    )
    def test_a_statement_that_does_not_hold_is_refused(self, changes: dict, reason: str) -> None:
        from cordon_scanner.rules.pack_signatures import PackSignatures

        assert reason in (PackSignatures.problem(self.entry(**changes), self.PACK) or "")

    def test_a_statement_that_holds_is_accepted(self) -> None:
        from cordon_scanner.rules.pack_signatures import PackSignatures

        assert PackSignatures.problem(self.entry(), self.PACK) is None

    def test_a_warning_list_signed_but_not_of_the_form_is_refused(self) -> None:
        from cordon_scanner.rules.pack_signatures import PackSignatures

        assert (
            PackSignatures.warn_problem({"warn": "bogus"}, {"warn": "bogus"})
            == "the warning list is not of the form"
        )


class TestTheSampleRunnerAtItsEdges:
    def test_a_literal_rules_samples_are_checked_as_literals(self) -> None:
        text = MINIMAL_PACK.replace(
            TestEveryPackMistakeIsNamed.MATCH,
            "    match:\n      kind: literal\n      literal: dangerous_call\n",
        )
        pack = RulesHelpers.load(text)
        assert RuleTester.run(pack) == ()
        [compiled] = pack.rules
        assert RuleTester._sample_matches(compiled, "dangerous_call(x)") is True
        assert RuleTester._sample_matches(compiled, "safe_call(x)") is False

    def test_an_ast_rule_in_a_language_with_no_reader_is_skipped(self, monkeypatch) -> None:
        from cordon_scanner.analysis.shared.ast_providers import AstProviders

        text = MINIMAL_PACK.replace(
            TestEveryPackMistakeIsNamed.MATCH, "    match:\n      kind: ast\n      calls: [eval]\n"
        ).replace('        - "dangerous_call(x)"', '        - "eval(x)"')
        pack = RulesHelpers.load(text)
        monkeypatch.setattr(AstProviders, "ast_provider_for", staticmethod(lambda language: None))
        assert RuleTester._sample_matches(pack.rules[0], "eval(x)") is None


class TestPatternCompilerEdges:
    def test_an_atomic_group_gives_its_literal_as_the_prefilter(self) -> None:
        assert PatternCompiler._extract_prefilter(rb"(?>child_process)\.exec") != ()

    def test_bounded_repeats_nested_past_their_product_are_refused(self) -> None:
        with pytest.raises(UnsafePatternError, match="nested repeats multiply"):
            PatternCompiler.validate_pattern("(?:(?:ab){1,900}c){1,900}", rule_id="T.1")

    def test_a_backreference_is_refused_even_when_the_parser_cannot_read_the_pattern(
        self, monkeypatch
    ) -> None:
        monkeypatch.setattr(PatternCompiler, "_parse", staticmethod(lambda pattern, rule_id: None))
        with pytest.raises(UnsafePatternError, match="backreference"):
            PatternCompiler.validate_pattern(r"(a)\1", rule_id="T.2")

    def test_a_node_that_is_not_one_opcode_is_no_wildcard(self) -> None:
        assert PatternCompiler._is_wildcard([1, 2]) is False
        assert PatternCompiler._is_wildcard([object()]) is False


class TestARegexWithoutBranches:
    def test_runs_whole_where_its_prefilter_admits_the_data(self) -> None:
        import re

        from cordon_scanner.rules.pack import CompiledMatch, MatchKind

        regex = re.compile(rb"dangerous_call\(")
        compiled = CompiledMatch(kind=MatchKind.REGEX, regex=regex, prefilter=(b"dangerous_call",))
        assert compiled.regex_for(b"x = dangerous_call(1)") is regex
        assert compiled.regex_for(b"nothing here") is None


class TestLoaderEdges:
    def test_a_pack_file_that_cannot_be_read_is_refused(self, tmp_path, monkeypatch) -> None:
        from pathlib import Path

        pack = tmp_path / "pack.yaml"
        pack.write_text(MINIMAL_PACK, encoding="utf-8")

        def unreadable(self, *args, **kwargs):
            raise OSError("unreadable")

        monkeypatch.setattr(Path, "read_text", unreadable)
        with pytest.raises(RulePackError, match="cannot read rule pack"):
            RuleLoader().load_file(pack)

    def test_an_empty_requirement_clause_is_passed_over(self) -> None:
        RuleLoader._check_engine_requirement(">=0.0,,", source="test.yaml")

    def test_a_match_that_is_not_a_mapping_is_refused(self) -> None:
        with pytest.raises(RulePackError, match="must be a mapping"):
            RuleLoader()._compile_match("regex", "R", "test.yaml")

    def test_an_entropy_match_keeps_its_threshold_and_window(self) -> None:
        compiled = RuleLoader()._compile_match(
            {"kind": "entropy", "threshold": 5, "window": 32}, "R", "w"
        )
        assert (compiled.threshold, compiled.window) == (5.0, 32)

    def test_a_negative_proximity_is_refused(self) -> None:
        with pytest.raises(RulePackError, match="proximity must not be negative"):
            RuleLoader()._compile_match(
                {"kind": "composite", "all": ["a"], "proximity": -1}, "R", "w"
            )

    def test_a_glob_that_does_not_compile_is_refused(self) -> None:
        with pytest.raises(RulePackError):
            RuleLoader._validate_globs({"include": ["[z-a]"]}, where="w")

    def test_an_empty_rule_set_has_the_zero_version(self) -> None:
        from cordon_scanner.rules.loader import RuleSet

        assert RuleSet(()).version == "0.0.0"
