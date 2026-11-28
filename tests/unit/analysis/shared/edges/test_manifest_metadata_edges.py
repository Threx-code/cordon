"""A manifest's metadata ranges when its strings carry escapes or its text stops early, and a tied language sniff."""

from __future__ import annotations

import pytest

from cordon_scanner.analysis.shared.documentation import DocumentationSpans
from cordon_scanner.analysis.shared.languages import LanguageRegistry


class Cut:
    @staticmethod
    def spans(raw: bytes) -> list[bytes]:
        return [raw[a:b] for a, b in DocumentationSpans.manifest_metadata(raw)]


class TestEscapedStrings:
    def test_an_escaped_quote_does_not_end_a_metadata_string(self) -> None:
        raw = b'{"name": "a\\"b", "homepage": "http://h\\"p.invalid"}'
        assert Cut.spans(raw) == [b'"http://h\\"p.invalid"']

    def test_an_escaped_quote_does_not_end_a_key_or_a_nested_string(self) -> None:
        raw = b'{"name": "x", "repository": {"url": "a\\"b", "k": ["m"]}, "scripts": {"i": "x"}}'
        assert Cut.spans(raw) == [b'{"url": "a\\"b", "k": ["m"]}']


class TestTextThatStopsEarly:
    def test_an_unterminated_metadata_string_runs_to_the_end(self) -> None:
        raw = b'{"name": "x", "homepage": "http://h.invalid'
        assert Cut.spans(raw) == [b'"http://h.invalid']

    def test_an_unterminated_metadata_object_runs_to_the_end(self) -> None:
        raw = b'{"name": "x", "repository": {"url": "u"'
        assert Cut.spans(raw) == [b'{"url": "u"']

    def test_a_string_that_ends_in_a_backslash_is_taken_whole(self) -> None:
        raw = b'{"name": "x", "homepage": "h\\'
        assert Cut.spans(raw) == [b'"h\\']


class TestWhatIsNotMetadata:
    def test_an_object_with_no_name_has_none(self) -> None:
        assert (
            DocumentationSpans.manifest_metadata(b'{"homepage": "http://h.invalid"}')
            == ()
        )

    def test_a_script_value_is_not_metadata(self) -> None:
        raw = b'{"name": "x", "scripts": {"homepage": "curl http://h.invalid"}}'
        assert Cut.spans(raw) == []


class TestATiedContentSniff:
    @pytest.fixture
    def two_languages(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            LanguageRegistry,
            "CONTENT_SIGNATURES",
            (
                ("tied-one", (r"^alpha\b", r"^beta\b")),
                ("tied-two", (r"^alpha\b", r"^beta\b")),
                ("won-by-more", (r"^alpha\b", r"^beta\b", r"^gamma\b")),
            ),
        )

    def test_equal_claims_name_no_language(self, two_languages: None) -> None:
        assert LanguageRegistry.identify_from_content("alpha\nbeta\n") is None

    def test_a_language_with_more_markers_wins_the_tie(
        self, two_languages: None
    ) -> None:
        assert (
            LanguageRegistry.identify_from_content("alpha\nbeta\ngamma\n")
            == "won-by-more"
        )
