"""Commands written inside source: where a statement ends, how many are kept, and which blobs read as text."""

from __future__ import annotations

import base64

import pytest

from cordon_scanner.analysis.shared.embedded import (
    MAX_COMMANDS,
    MAX_ENCODED_BLOB,
    Command,
    EmbeddedCommands,
)


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def encoded(text: str) -> str:
        return base64.b64encode(text.encode("utf-16-le")).decode()


class TestWhereAStatementEnds:
    def test_an_unterminated_quote_ends_at_its_line_and_the_statement_goes_on(
        self,
    ) -> None:
        text = "a = 'b\nc;"
        assert EmbeddedCommands._statement_end(text, 0, "javascript") == text.index(";")

    def test_a_semicolon_in_a_block_comment_does_not_end_it(self) -> None:
        text = "a /* ; */ b;"
        assert EmbeddedCommands._statement_end(text, 0, "javascript") == text.rindex(
            ";"
        )

    def test_a_block_comment_never_closed_runs_to_the_end(self) -> None:
        text = "a /* ; b"
        assert EmbeddedCommands._statement_end(text, 0, "javascript") == len(text)

    def test_a_closing_bracket_nobody_opened_ends_it(self) -> None:
        assert EmbeddedCommands._statement_end("a, b) c;", 0, "javascript") == 4

    def test_a_line_comment_hides_what_follows_on_its_line(self) -> None:
        text = "a // ; x\nb;"
        assert EmbeddedCommands._statement_end(text, 0, "javascript") == text.index(
            "\n"
        )


class TestOwnArguments:
    def test_a_block_comment_is_removed_and_a_quoted_comment_marker_is_kept(
        self,
    ) -> None:
        arguments = "'a /* x */' /* gone */ + 'b'"
        assert (
            EmbeddedCommands._own_arguments(arguments, "javascript")
            == "'a /* x */'  + 'b'"
        )

    def test_a_block_comment_never_closed_drops_the_rest(self) -> None:
        assert EmbeddedCommands._own_arguments("'a' /* never", "javascript") == "'a' "


class TestHowManyCommandsAreKept:
    def test_builder_calls_stop_at_the_bound(self) -> None:
        text = 'Command::new("sh").arg("-c").arg("echo x");\n' * (MAX_COMMANDS + 8)
        assert len(EmbeddedCommands.extract(text, "rust")) == MAX_COMMANDS

    def test_msbuild_tasks_stop_at_the_bound(self) -> None:
        text = '<Exec Command="echo a" />\n' * (MAX_COMMANDS + 8)
        assert len(EmbeddedCommands.extract(text, "xml")) == MAX_COMMANDS

    def test_a_command_list_already_at_twice_the_bound_adds_no_decoded_command(
        self,
    ) -> None:
        line = f"powershell -enc {Kit.encoded('Write-Host hello')}"
        commands = [Command(text=line, line=n) for n in range(MAX_COMMANDS * 2)]
        assert EmbeddedCommands.decode_encoded_commands(commands) == commands

    def test_an_encoded_command_in_a_script_is_found_per_occurrence_up_to_the_bound(
        self,
    ) -> None:
        line = f"powershell -enc {Kit.encoded('Write-Host hello')}\n"
        found = EmbeddedCommands.encoded_commands_in(line * (MAX_COMMANDS + 8))
        assert len(found) == MAX_COMMANDS
        assert found[0] == Command(text="Write-Host hello", line=1)
        assert found[1].line == 2


class TestWhichBlobsReadAsText:
    def test_utf16_text_is_read(self) -> None:
        assert (
            EmbeddedCommands._decode_blob(Kit.encoded("Write-Host hello"))
            == "Write-Host hello"
        )

    def test_utf8_text_is_read_when_it_is_not_utf16(self) -> None:
        blob = base64.b64encode(b"echo hell").decode()
        assert EmbeddedCommands._decode_blob(blob) == "echo hell"

    def test_bytes_that_are_control_characters_are_not_a_command(self) -> None:
        blob = base64.b64encode(bytes(range(1, 9))).decode()
        assert EmbeddedCommands._decode_blob(blob) == ""

    def test_base64_that_cannot_be_decoded_reads_as_nothing(self) -> None:
        assert EmbeddedCommands._decode_blob("A") == ""

    def test_a_blob_past_the_bound_is_not_read(self) -> None:
        assert EmbeddedCommands._decode_blob("A" * (MAX_ENCODED_BLOB + 1)) == ""

    @pytest.mark.parametrize("language", [None, "markdown"])
    def test_a_language_that_runs_no_commands_has_none(
        self, language: str | None
    ) -> None:
        assert EmbeddedCommands.extract('system("echo a")', language) == []
