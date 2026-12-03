"""The string-array deobfuscator end to end, its decoders, and the layers it peels."""

from __future__ import annotations

import base64

import pytest

from cordon_scanner.analysis.shared import deobfuscation
from cordon_scanner.analysis.shared.deobfuscation import (
    OBFUSCATOR_IO_ALPHABET,
    STANDARD_ALPHABET,
    Layers,
    ObfuscatorIo,
)


class Sample:
    """A string-array program written the way the obfuscator writes it, with the array rotated."""

    ARRAY = "function _0xarr(){const _0xa=['log','hello','console','5'];_0xarr=function(){return _0xa;};return _0xarr();}"
    DECODER = (
        "function _0xdec(_0x1,_0x2){const _0x3=_0xarr();_0xdec=function(_0x4,_0x5){"
        "_0x4=_0x4-0x10;return _0x3[_0x4];};return _0xdec(_0x1,_0x2);}"
    )
    ROTATION = (
        "(function(_0xa,_0xt){while(!![]){try{const _0x7=parseInt(_0xdec(0x10))/0x1;"
        "if(_0x7===_0xt)break;else _0xa.push(_0xa.shift());}catch(_0xe){_0xa.push(_0xa.shift());}}}"
        "(_0xarr,0x5));"
    )

    @classmethod
    def source(cls, use: str, *, rotation: str | None = None, decoder: str | None = None) -> str:
        return cls.ARRAY + (decoder or cls.DECODER) + (rotation or cls.ROTATION) + use

    @staticmethod
    def obfuscator_base64(data: bytes) -> str:
        table = str.maketrans(STANDARD_ALPHABET[:64], OBFUSCATOR_IO_ALPHABET[:64])
        return base64.b64encode(data).decode().translate(table)


class TestRecovery:
    def test_the_rotated_array_is_found_by_its_checksum_and_every_call_is_replaced(self) -> None:
        text = Sample.source("_0xdec(0x13)[_0xdec(0x11)](_0xdec(0x12));")
        recovery = ObfuscatorIo.recover(text)
        assert recovery is not None
        assert "'console'.log('hello')" in recovery.text
        assert recovery.technique == "obfuscator.io"
        assert recovery.resolved >= 3

    def test_a_wrapper_around_the_decoder_resolves_with_its_arguments_substituted(self) -> None:
        text = Sample.source("function _0xw(a){return _0xdec(a-0x1);}var z=_0xw(0x14);")
        recovery = ObfuscatorIo.recover(text)
        assert recovery is not None
        assert "var z='console';" in recovery.text

    def test_an_alias_of_the_decoder_forwards_whatever_it_is_given(self) -> None:
        recovery = ObfuscatorIo.recover(Sample.source("const _0xal=_0xdec;var z=_0xal(0x11);"))
        assert recovery is not None
        assert "var z='log';" in recovery.text

    def test_a_call_with_an_argument_that_is_not_a_literal_is_counted_and_left(self) -> None:
        recovery = ObfuscatorIo.recover(Sample.source("var z=_0xdec(unknown);"))
        assert recovery is not None
        assert "_0xdec(unknown)" in recovery.text
        assert recovery.remaining >= 1

    def test_a_call_past_the_end_of_the_array_is_left_and_counted(self) -> None:
        recovery = ObfuscatorIo.recover(Sample.source("var z=_0xdec(0x99);"))
        assert recovery is not None
        assert "var z=_0xdec(0x99);" in recovery.text

    def test_a_call_inside_another_calls_string_argument_is_not_replaced_twice(self) -> None:
        recovery = ObfuscatorIo.recover(Sample.source("var z=_0xdec(0x11,'_0xdec(0x12)');"))
        assert recovery is not None
        assert "var z='log';" in recovery.text

    def test_a_call_that_never_closes_is_left_alone(self) -> None:
        recovery = ObfuscatorIo.recover(Sample.source("var z=_0xdec(0x11"))
        assert recovery is not None
        assert recovery.text.endswith("var z=_0xdec(0x11")

    def test_adjacent_string_pieces_and_bracket_properties_are_folded(self) -> None:
        recovery = ObfuscatorIo.recover(
            Sample.source("var s='ab'+'cd'+'ef';var t=o['name'];var u=o?.['name'];")
        )
        assert recovery is not None
        assert "var s='abcdef';" in recovery.text
        assert "o.name" in recovery.text
        assert "o?.name" in recovery.text

    def test_a_text_over_the_limit_is_not_read(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(deobfuscation, "MAX_TEXT", 20)
        assert ObfuscatorIo.recover(Sample.source("x")) is None

    def test_a_program_without_a_rotation_loop_is_not_this_obfuscator(self) -> None:
        assert ObfuscatorIo.recover("function f(){return 1;}") is None

    def test_an_array_with_values_that_are_not_strings_is_not_a_string_array(self) -> None:
        text = "function _0xarr(){const _0xa=[1,2,3];}(function(){while(!![]){}})();"
        assert ObfuscatorIo.recover(text) is None

    def test_a_rotation_of_an_array_that_is_not_there_is_ignored(self) -> None:
        text = Sample.source("", rotation=Sample.ROTATION.replace("(_0xarr,0x5)", "(_0xother,0x5)"))
        assert ObfuscatorIo.recover(text) is None

    def test_a_target_that_is_not_a_number_ends_the_attempt(self) -> None:
        text = Sample.source("", rotation=Sample.ROTATION.replace("0x5))", "0x5 0x6))"))
        assert ObfuscatorIo.recover(text) is None

    def test_a_checksum_with_no_decoder_call_cannot_decide_a_rotation(self) -> None:
        text = Sample.source(
            "", rotation=Sample.ROTATION.replace("parseInt(_0xdec(0x10))/0x1", "0x1+0x1")
        )
        assert ObfuscatorIo.recover(text) is None

    def test_a_checksum_that_cannot_be_evaluated_ends_the_attempt(self) -> None:
        text = Sample.source("", rotation=Sample.ROTATION.replace("/0x1;", "/;"))
        assert ObfuscatorIo.recover(text) is None

    def test_a_decoder_whose_offset_is_not_a_number_is_skipped(self) -> None:
        text = Sample.source("", decoder=Sample.DECODER.replace("_0x4-0x10", "_0x4-a"))
        assert ObfuscatorIo.recover(text) is None

    def test_a_function_that_never_subtracts_an_offset_is_not_the_decoder(self) -> None:
        text = Sample.source("", decoder=Sample.DECODER.replace("_0x4-0x10", "_0x4+0x10"))
        assert ObfuscatorIo.recover(text) is None

    def test_a_function_that_does_not_read_the_array_is_not_the_decoder(self) -> None:
        text = Sample.source("", decoder=Sample.DECODER.replace("_0xarr()", "_0xzzz()"))
        assert ObfuscatorIo.recover(text) is None

    def test_a_rotation_that_never_matches_its_target_finds_nothing(self) -> None:
        text = Sample.source("", rotation=Sample.ROTATION.replace("0x5))", "0x7))"))
        assert ObfuscatorIo.recover(text) is None


class TestWrappers:
    def test_a_wrapper_with_more_after_its_return_is_not_a_wrapper(self) -> None:
        found = ObfuscatorIo.wrappers("function w(a){return d(a-1) + 1;}")
        assert "w" not in found

    def test_a_wrapper_that_never_closes_is_not_a_wrapper(self) -> None:
        assert "w" not in ObfuscatorIo.wrappers("function w(a){return d(a-1")

    def test_a_wrapper_keeps_its_parameters_callee_and_argument_expressions(self) -> None:
        found = ObfuscatorIo.wrappers("function w(a, b){return d(a-1, b);}")
        assert found["w"] == (["a", "b"], "d", ["a-1", " b"])

    def test_an_alias_has_no_parameters_and_forwards_to_its_target(self) -> None:
        assert ObfuscatorIo.wrappers("const x=y;")["x"] == ([], "y", [])

    def test_the_first_alias_of_a_name_stands_and_an_alias_of_itself_is_nothing(self) -> None:
        found = ObfuscatorIo.wrappers("const x=y;const x=z;const q=q;")
        assert found["x"][1] == "y"
        assert "q" not in found


class TestConstantObjects:
    def test_a_numeric_entry_is_inlined_in_brackets_and_a_string_entry_as_it_is(self) -> None:
        text = "const o={_0xa:0x11,_0xb:'k'};f(o._0xa);g(o['_0xb']);"
        folded = ObfuscatorIo.fold_constant_objects(text)
        assert "f((0x11));" in folded
        assert "g('k');" in folded

    def test_an_object_whose_values_are_not_constants_is_left_as_written(self) -> None:
        text = "const o={a:foo()};h(o.a);"
        assert ObfuscatorIo.fold_constant_objects(text) == text

    def test_a_member_the_object_does_not_hold_is_left_as_written(self) -> None:
        text = "const o={a:1};h(o.b);"
        assert "o.b" in ObfuscatorIo.fold_constant_objects(text)

    def test_an_object_that_does_not_close_is_not_read(self) -> None:
        text = "const o={a:1 h(o.a);"
        assert ObfuscatorIo.fold_constant_objects(text) == text


class TestDecoding:
    def test_the_obfuscators_own_base64_alphabet_decodes_to_text(self) -> None:
        raw = Sample.obfuscator_base64(b"hello")
        assert ObfuscatorIo.decode(raw, "base64", None) == "hello"

    def test_the_plain_mode_returns_the_entry(self) -> None:
        assert ObfuscatorIo.decode("anything", "plain", None) == "anything"

    def test_a_string_that_is_not_base64_decodes_to_nothing(self) -> None:
        assert ObfuscatorIo.decode("a", "base64", None) is None

    def test_bytes_that_are_not_text_decode_to_nothing(self) -> None:
        assert (
            ObfuscatorIo.decode(Sample.obfuscator_base64(b"\xff\xfe\xfd"), "base64", None) is None
        )

    def test_rc4_follows_the_published_test_vector(self) -> None:
        cipher = bytes.fromhex("BBF316E8D940AF0AD3").decode("latin-1").encode("utf-8")
        raw = Sample.obfuscator_base64(cipher)
        assert ObfuscatorIo.decode(raw, "rc4", "Key") == "Plaintext"

    @pytest.mark.parametrize("key", [None, "", 5])
    def test_rc4_without_a_usable_key_decodes_to_nothing(self, key: object) -> None:
        assert ObfuscatorIo.decode(Sample.obfuscator_base64(b"abc"), "rc4", key) is None

    def test_rc4_over_bytes_that_are_not_text_decodes_to_nothing(self) -> None:
        assert ObfuscatorIo.decode(Sample.obfuscator_base64(b"\xff\xfe"), "rc4", "Key") is None


class TestLayers:
    @staticmethod
    def invisible(text: str) -> str:
        out = []
        for byte in text.encode():
            if byte == 9:
                out.append(chr(0xFE00 + byte))
            elif byte >= 65 and byte <= 90:
                out.append(chr(0xE0100 + byte - 16))
            else:
                out.append(chr(0xE0000 + byte))
        return "".join(out)

    def test_a_run_of_invisible_characters_carries_a_program_one_byte_each(self) -> None:
        carried = "run\tthe Payload now"
        layers = Layers.decoded("x" + self.invisible(carried) + "y")
        assert layers == [("invisible characters", carried)]

    def test_atob_with_a_literal_is_read(self) -> None:
        body = base64.b64encode(b"console.log('hello world')").decode()
        assert Layers.decoded(f"atob('{body}')") == [("atob", "console.log('hello world')")]

    def test_atob_of_text_too_short_to_be_a_program_is_dropped(self) -> None:
        assert Layers.decoded("atob('aGk=            ')") == []

    def test_atob_of_invalid_base64_is_dropped(self) -> None:
        assert Layers.decoded("atob('AAAAAAAAAAAAAAAAA')") == []

    @pytest.mark.parametrize(
        ("encoding", "text"),
        [("base64", "payload text here"), ("hex", "payload text here")],
    )
    def test_buffer_from_a_literal_is_read(self, encoding: str, text: str) -> None:
        body = (
            base64.b64encode(text.encode()).decode()
            if encoding == "base64"
            else text.encode().hex()
        )
        assert Layers.decoded(f"Buffer.from('{body}', '{encoding}')") == [
            (f"Buffer.from {encoding}", text)
        ]

    def test_buffer_from_url_safe_base64_is_read(self) -> None:
        body = base64.urlsafe_b64encode(b"payload~~text??here>>").decode()
        assert Layers.decoded(f"Buffer.from('{body}', 'base64url')") == [
            ("Buffer.from base64url", "payload~~text??here>>")
        ]

    def test_buffer_from_hex_of_an_odd_length_is_dropped(self) -> None:
        assert Layers.decoded("Buffer.from('abcdef0123456789a', 'hex')") == []

    def test_from_char_code_with_literal_numbers_is_read(self) -> None:
        codes = ",".join(str(ord(c)) for c in "hello world!!!")
        assert Layers.decoded(f"String.fromCharCode({codes})") == [
            ("fromCharCode", "hello world!!!")
        ]

    def test_from_char_code_with_a_number_that_does_not_parse_is_dropped(self) -> None:
        assert (
            Layers.decoded(
                "String.fromCharCode(104,101,1x2,108,108,111,32,119,111,114,108,100,33,33)"
            )
            == []
        )

    def test_a_reversed_string_is_read(self) -> None:
        assert Layers.decoded("'dlrow olleh dlrow olleh'.split('').reverse().join('')") == [
            ("reversed string", "hello world hello world")
        ]

    def test_a_layer_that_carries_a_layer_is_peeled_and_marked_by_depth(self) -> None:
        inner = base64.b64encode(b"console.log('the real program is here')").decode()
        outer = base64.b64encode(f"atob('{inner}')".encode()).decode()
        text, count = Layers.peel(f"eval(atob('{outer}'))")
        assert count == 2
        assert "layer 2, decoded from atob" in text
        assert "layer 3, decoded from atob" in text
        assert "the real program is here" in text

    def test_the_same_layer_twice_is_added_once(self) -> None:
        body = base64.b64encode(b"console.log('only once please')").decode()
        text, count = Layers.peel(f"atob('{body}');atob('{body}');")
        assert count == 1
        assert text.count("only once please") == 1


class TestBounds:
    def test_adjacent_string_pieces_are_folded_in_at_most_eight_passes(self) -> None:
        pieces = "+".join(["'a'"] * 300)
        recovery = ObfuscatorIo.recover(Sample.source(f"var s={pieces};"))
        assert recovery is not None
        assert recovery.text.count("'+'") == 1

    def test_layers_are_peeled_to_the_limit_and_no_further(self) -> None:
        layer = "console.log('the innermost program')"
        for _ in range(Layers.MAX_LAYERS + 1):
            layer = "atob('" + base64.b64encode(layer.encode()).decode() + "')"
        text, count = Layers.peel(layer)
        assert count == Layers.MAX_LAYERS
        assert "the innermost program" not in text
