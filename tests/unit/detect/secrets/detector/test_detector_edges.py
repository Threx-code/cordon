"""The secret detector's refusals, each forced in turn on a file that would otherwise be reported: a body that reads as prose, a
name that says the value is an example, a value another check already refused, one that is a published web configuration, one with
too few kinds of character, the name written the way the wire spells it, and a line that is a comment."""

from __future__ import annotations

import pytest

from cordon_scanner.detect.base import FileUnit
from cordon_scanner.detect.secrets import detector as detector_module
from cordon_scanner.detect.secrets.assembly import SecretAssembly
from cordon_scanner.detect.secrets.detector import SecretDetector
from cordon_scanner.detect.secrets.names import SecretNames
from cordon_scanner.detect.secrets.secrets import SourceSpans
from cordon_scanner.detect.secrets.values import SecretValues
from cordon_scanner.engine.engine import Engine
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.content import FileContent
from cordon_scanner.foundation.models import Finding
from cordon_scanner.foundation.results import Repository
from support import Support

PROVIDER = 'token = "' + Support.assemble("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8") + '"\n'
GENERIC = 'api_key = "' + Support.assemble("xK9mQ2vL8nR4tY7u", "W1sZ6bC3dF5gH0jA") + '"\n'
CONNECTION = (
    'url = "postgres://admin:'
    + Support.assemble("S3cr3tPass", "w0rd9X")
    + '@prod-db.acme-corp.net:5432/app"\n'
)


class Built:
    @staticmethod
    def scan(text: str, path: str = "config.py") -> list[Finding]:
        engine = Engine(Config.default().with_overrides(use_cache=False, offline=True))
        ctx = engine._context(Repository(root="."))
        unit = FileUnit(
            content=FileContent.from_bytes(path, text.encode()),
            language="python",
            project="",
            opens="",
        )
        return list(SecretDetector().inspect(unit, ctx))


class TestWithNothingForced:
    @pytest.mark.parametrize("text", [PROVIDER, GENERIC, CONNECTION])
    def test_each_of_these_is_reported_as_it_stands(self, text: str) -> None:
        assert Built.scan(text)


class TestEachRefusalInTurn:
    def test_a_body_that_decodes_to_prose_is_not_a_secret(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(SecretValues, "decodes_to_prose", staticmethod(lambda value: True))
        assert Built.scan(GENERIC) == []

    def test_a_connection_string_the_name_calls_an_example_is_not_a_secret(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            SecretValues, "key_name_is_illustrative", staticmethod(lambda raw, at: True)
        )
        assert Built.scan(CONNECTION) == []

    def test_a_value_that_decodes_to_something_already_refused_is_not_a_secret(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(SecretValues, "decoded_is_not_a_secret", staticmethod(lambda v: True))
        assert Built.scan(GENERIC) == []

    def test_a_published_web_configuration_is_not_a_secret(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            SecretValues, "is_firebase_web_config", staticmethod(lambda raw, start, end: True)
        )
        assert Built.scan(GENERIC) == []

    def test_a_value_of_too_few_kinds_of_character_is_not_a_secret(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(SecretAssembly, "character_classes", staticmethod(lambda value: 0))
        assert Built.scan(GENERIC) == []

    def test_a_value_that_is_the_name_written_as_the_wire_spells_it_is_not_a_secret(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(SecretNames, "value_is_the_name", staticmethod(lambda name, v: True))
        assert Built.scan(GENERIC) == []

    def test_a_value_that_reads_as_words_is_not_a_secret(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(SecretValues, "reads_as_words", staticmethod(lambda value: True))
        assert Built.scan(GENERIC) == []

    def test_identifiers_joined_together_are_not_a_generated_value(self) -> None:
        assert Built.scan('api_key = "bdc1DischargePower"\n') == []

    def test_a_line_that_is_a_comment_is_not_a_secret(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            FileContent, "in_line_comment", lambda self, offset, language, **k: True
        )
        assert Built.scan(GENERIC) == []


class TestTheGateOverProviderPatterns:
    def test_a_provider_pattern_with_no_literal_leaves_no_gate(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class Spec:
            prefilter: tuple[str, ...] = ()

        monkeypatch.setattr(detector_module, "PROVIDER_PATTERNS", (Spec(),))
        assert SecretDetector.provider_gate.__wrapped__() is None  # type: ignore[attr-defined]

    def test_a_unit_that_is_no_file_is_not_read(self) -> None:
        assert tuple(SecretDetector().inspect(object(), None)) == ()  # type: ignore[arg-type]


class TestTheCaveatOfWhereACredentialSits:
    def test_rule_material_is_said_to_be_reported_for_the_record_only(self) -> None:
        said = SecretDetector._caveat("", False, False, False, False, True)
        assert "Reported for the record only" in said


class TestProviderTokensThatReadAsProse:
    TOKENS = (
        'stripe = "' + Support.assemble("sk_live_", "A1b2C3d4E5f6G7h8I9j0K1l2") + '"\n',
        'slack = "'
        + Support.assemble("xoxb-", "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx")
        + '"\n',
        'maps = "' + "AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q" + '"\n',
    )

    def test_a_body_that_decodes_to_prose_never_adds_a_report(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        before = sum(len(Built.scan(text)) for text in self.TOKENS)
        monkeypatch.setattr(SecretValues, "decodes_to_prose", staticmethod(lambda value: True))
        after = sum(len(Built.scan(text)) for text in self.TOKENS)
        assert after <= before


class TestAnAssembledValue:
    LONG = b"xK9mQ2vL8nR4tY7uW1sZ6bC3dF5gH0jA"

    def test_a_value_with_spaces_is_a_sentence_not_a_key(self) -> None:
        value = b"xK9mQ2vL8nR4 tY7uW1sZ6bC3dF5gH0jA"
        assert SecretAssembly.assembled_spec(value, name="api_key") is None

    def test_a_value_of_one_kind_of_character_is_not_a_key(self) -> None:
        assert (
            SecretAssembly.assembled_spec(b"abcdefghijklmnopqrstuvwxyzabcdefgh", name="api_key")
            is None
        )


class TestFindingsWithNoSpan:
    def test_they_are_all_kept_in_the_order_they_came(self) -> None:
        import types

        def finding(rule: str) -> object:
            return types.SimpleNamespace(rule_id=rule, evidence=types.SimpleNamespace(span=None))

        findings = [finding("B"), finding("A")]
        assert SecretAssembly.one_per_credential(findings) == findings  # type: ignore[arg-type]


class TestSourceSpans:
    def test_comments_are_skipped_before_the_item_an_attribute_applies_to(self) -> None:
        assert SourceSpans._item_start(b"// note\nmod t {}", 0) == len(b"// note\n")
        assert SourceSpans._item_start(b"/* note */mod t {}", 0) == len(b"/* note */")

    def test_a_comment_that_never_ends_runs_to_the_end(self) -> None:
        assert SourceSpans._item_start(b"// note", 0) == len(b"// note")
        assert SourceSpans._item_start(b"/* note", 0) == len(b"/* note")

    def test_an_attribute_that_never_closes_ends_the_skipping_where_it_began(self) -> None:
        assert SourceSpans._item_start(b"#[cfg(test", 0) == 0

    def test_brackets_are_counted_to_the_one_that_closes_and_never_past_the_text(self) -> None:
        assert SourceSpans._matching(b"x", 0) == -1
        assert SourceSpans._matching(b"[ a { b } ]", 0) == len(b"[ a { b } ]")
        assert SourceSpans._matching(b"[ a", 0) == -1
