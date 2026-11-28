"""The decoder helpers' forms and bounds: what each decodes, what each refuses, and where a fold stops."""

from __future__ import annotations

import base64

import pytest

from cordon_scanner.analysis.shared.decoder_helpers import DecoderHelpers

HEX_HELPER = "function g (h) { return h.replace(/../g, m => String.fromCharCode(parseInt(m, 16))) }\n"


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def hexed(text: str) -> str:
        return text.encode().hex()


class TestDecodingForms:
    def test_char_codes_become_the_characters(self) -> None:
        assert DecoderHelpers.decode("char_codes", [104, 105]) == "hi"

    @pytest.mark.parametrize(
        "codes",
        [[], [0x110000], [-1], "not a list"],
    )
    def test_char_codes_that_are_empty_or_out_of_range_decode_to_nothing(
        self, codes: object
    ) -> None:
        assert DecoderHelpers.decode("char_codes", codes) is None  # type: ignore[arg-type]

    def test_more_char_codes_than_the_bound_decode_to_nothing(self) -> None:
        assert (
            DecoderHelpers.decode("char_codes", [65] * (DecoderHelpers.MAX_RESULT + 1))
            is None
        )

    def test_a_list_is_no_argument_to_a_string_form(self) -> None:
        assert DecoderHelpers.decode("reverse", [65]) is None

    def test_reverse_reverses(self) -> None:
        assert DecoderHelpers.decode("reverse", "abc") == "cba"

    def test_hex_pairs_need_whole_pairs_of_hex_digits(self) -> None:
        assert DecoderHelpers.decode("hex_pairs", Kit.hexed("ab")) == "ab"
        assert DecoderHelpers.decode("hex_pairs", "616") is None
        assert DecoderHelpers.decode("hex_pairs", "zz") is None

    def test_atob_reads_base64_with_whitespace_and_missing_padding(self) -> None:
        encoded = base64.b64encode(b"hello world").decode().rstrip("=")
        assert (
            DecoderHelpers.decode("atob", encoded[:4] + " \n" + encoded[4:])
            == "hello world"
        )

    def test_atob_refuses_text_that_is_not_base64(self) -> None:
        assert DecoderHelpers.decode("atob", "not base64!") is None
        assert DecoderHelpers.decode("atob", "A") is None

    def test_an_unknown_form_decodes_to_nothing(self) -> None:
        assert DecoderHelpers.decode("rot13", "abc") is None

    def test_an_argument_past_the_bound_decodes_to_nothing(self) -> None:
        assert (
            DecoderHelpers.decode("reverse", "a" * (DecoderHelpers.MAX_ARGUMENT + 1))
            is None
        )


class TestBufferHelpers:
    def test_each_encoding_is_read_as_utf8(self) -> None:
        assert DecoderHelpers._buffer("hex", Kit.hexed("axios")) == "axios"
        assert (
            DecoderHelpers._buffer("base64", base64.b64encode(b"axios").decode())
            == "axios"
        )
        urlsafe = base64.urlsafe_b64encode(b"\xc3\xbf?>").decode()
        assert DecoderHelpers._buffer("base64url", urlsafe) == "\xff?>"

    def test_text_that_is_not_in_its_encoding_decodes_to_nothing(self) -> None:
        assert DecoderHelpers._buffer("hex", "zz") is None
        assert DecoderHelpers._buffer("base64", "a b") is None
        assert (
            DecoderHelpers._buffer("base64", base64.b64encode(b"\xff\xfe").decode())
            is None
        )

    def test_an_unknown_encoding_or_a_non_string_decodes_to_nothing(self) -> None:
        assert DecoderHelpers._buffer("rot13", "abc") is None
        assert DecoderHelpers._buffer("hex", ["61"]) is None
        assert DecoderHelpers._buffer("hex", "61" * DecoderHelpers.MAX_ARGUMENT) is None

    def test_base64_that_is_malformed_is_refused(self) -> None:
        with pytest.raises(ValueError, match="not base64"):
            DecoderHelpers._base64_bytes("a b")


class TestBounds:
    def test_a_text_past_the_bound_is_not_read(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.analysis.shared import decoder_helpers

        source = HEX_HELPER + f"use(g('{Kit.hexed('abc')}'));"
        assert DecoderHelpers.recover(source) is not None
        monkeypatch.setattr(decoder_helpers, "MAX_TEXT", len(source) - 1)
        assert DecoderHelpers.recover(source) is None

    def test_more_folds_than_the_bound_lift_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = HEX_HELPER + f"use(g('{Kit.hexed('a')}'), g('{Kit.hexed('b')}'));"
        assert DecoderHelpers.recover(source) is not None
        monkeypatch.setattr(DecoderHelpers, "MAX_FOLDS", 1)
        assert DecoderHelpers.recover(source) is None

    def test_more_decoded_text_than_the_bound_lifts_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(DecoderHelpers, "MAX_DECODED", 2)
        assert DecoderHelpers.recover(HEX_HELPER + f"use(g('{Kit.hexed('abc')}'));") is None

    def test_a_helper_body_past_the_bound_is_not_one(self) -> None:
        assert DecoderHelpers._form("x" * (DecoderHelpers.MAX_BODY + 1), "h") is None

    def test_a_call_that_never_closes_is_left_as_written(self) -> None:
        source = HEX_HELPER + f"use(g('{Kit.hexed('a')}'), g('{Kit.hexed('b')}'\n"
        recovery = DecoderHelpers.recover(source)
        assert recovery is not None
        assert "'a'" in recovery.text
        assert f"g('{Kit.hexed('b')}'" in recovery.text
        assert recovery.remaining == 1

    def test_a_call_written_inside_a_folded_argument_is_not_folded_again(self) -> None:
        source = "const g = h => h.split('').reverse().join('');\nuse(g('ab g(1) cd'));"
        recovery = DecoderHelpers.recover(source)
        assert recovery is not None
        assert "use('dc )1(g ba')" in recovery.text
