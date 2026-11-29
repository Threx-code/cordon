"""Small edges of the shared analysis modules: a decoder helper's body that is no helper, a block closed past a string or never, a
file's language by its name, its shebang or its content, and a deobfuscation that only peels layers."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from cordon_scanner.analysis.shared.decoder_helpers import DecoderHelpers
from cordon_scanner.analysis.shared.deobfuscator import Deobfuscator
from cordon_scanner.analysis.shared.languages import LanguageRegistry


class Built:
    @staticmethod
    def content(*, shebang: str = "", binary: bool = False, text: str = "") -> Any:
        return SimpleNamespace(shebang=shebang, is_binary=binary, text_head=lambda limit: text)


class TestADecoderHelpersBody:
    @pytest.mark.parametrize(
        "body", ["log(p)", "var a=p;return b;", "var a=a+1;return a;", "return p.trim()"]
    )
    def test_a_body_that_is_no_decoding_form_is_none(self, body: str) -> None:
        assert DecoderHelpers._form(body, "p") is None

    def test_a_keyword_is_not_a_method_name(self) -> None:
        found, _spans = DecoderHelpers.helpers("class A {\n if(x){return x;}\n}")
        assert found == {}

    def test_an_arrow_with_a_block_body_is_read(self) -> None:
        found, spans = DecoderHelpers.helpers("const f = x => { return x.trim(); };\n")
        assert found == {} and spans


class TestWhereABlockCloses:
    def test_a_brace_inside_a_string_does_not_close_it(self) -> None:
        text = "{ 'a}' }"
        assert DecoderHelpers._block(text, 0) == len(text) - 1

    def test_an_escaped_quote_does_not_end_the_string(self) -> None:
        text = "{ 'a\\'}' }"
        assert DecoderHelpers._block(text, 0) == len(text) - 1

    def test_a_block_never_closed_has_no_end(self) -> None:
        assert DecoderHelpers._block("{ 'abc", 0) is None


class TestALanguageByItsFile:
    def test_a_dockerfile_with_a_suffix_is_a_dockerfile(self) -> None:
        assert LanguageRegistry.identify_language("Dockerfile.dev") == "dockerfile"

    def test_an_images_configuration_is_data_not_code(self) -> None:
        content = Built.content(text="#!/bin/sh\necho hi")
        assert LanguageRegistry.of_file("layer.tar!image-config/config.json", content) is None

    def test_a_shebang_names_the_language_when_the_name_does_not(self) -> None:
        content = Built.content(shebang="#!/usr/bin/env python3")
        assert LanguageRegistry.of_file("bin/run", content) == "python"

    def test_binary_content_is_no_language(self) -> None:
        assert LanguageRegistry.of_file("bin/run", Built.content(binary=True)) is None

    def test_the_start_of_the_text_decides_when_nothing_else_does(self) -> None:
        content = Built.content(text="#!/bin/sh\necho hi\n")
        assert LanguageRegistry.of_file(
            "bin/run", content
        ) == LanguageRegistry.identify_from_content("#!/bin/sh\necho hi\n")

    def test_identify_follows_the_shebang_then_the_content(self) -> None:
        assert LanguageRegistry.identify("bin/run", shebang="#!/usr/bin/env python3") == "python"
        assert LanguageRegistry.identify("bin/run", text="plain words") == (
            LanguageRegistry.identify_from_content("plain words")
        )


class TestADeobfuscationThatOnlyPeelsLayers:
    def test_an_invisible_run_gives_a_layers_recovery_of_only_what_was_decoded(self) -> None:
        hidden = "".join(
            chr(0xE0100 + b - 16) if b >= 16 else chr(0xFE00 + b) for b in b"console.log(1)//pad"
        )
        found = Deobfuscator._recover(f"const s='{hidden}'; run(s);")
        assert found is not None
        assert (found.technique, found.resolved) == ("layers", 1)
        assert "console.log(1)" in found.text
