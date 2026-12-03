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
        assert EmbeddedCommands._statement_end(text, 0, "javascript") == text.rindex(";")

    def test_a_block_comment_never_closed_runs_to_the_end(self) -> None:
        text = "a /* ; b"
        assert EmbeddedCommands._statement_end(text, 0, "javascript") == len(text)

    def test_a_closing_bracket_nobody_opened_ends_it(self) -> None:
        assert EmbeddedCommands._statement_end("a, b) c;", 0, "javascript") == 4

    def test_a_line_comment_hides_what_follows_on_its_line(self) -> None:
        text = "a // ; x\nb;"
        assert EmbeddedCommands._statement_end(text, 0, "javascript") == text.index("\n")


class TestOwnArguments:
    def test_a_block_comment_is_removed_and_a_quoted_comment_marker_is_kept(
        self,
    ) -> None:
        arguments = "'a /* x */' /* gone */ + 'b'"
        assert EmbeddedCommands._own_arguments(arguments, "javascript") == "'a /* x */'  + 'b'"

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
        assert EmbeddedCommands._decode_blob(Kit.encoded("Write-Host hello")) == "Write-Host hello"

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
    def test_a_language_that_runs_no_commands_has_none(self, language: str | None) -> None:
        assert EmbeddedCommands.extract('system("echo a")', language) == []


class TestDecodingWhatCommandsWereHanded:
    def test_a_decoded_command_follows_the_one_that_carried_it_on_the_same_line(self) -> None:
        line = f"powershell -enc {Kit.encoded('Write-Host hello')}"
        carrier = Command(text=line, line=7)
        assert EmbeddedCommands.decode_encoded_commands([carrier]) == [
            carrier,
            Command(text="Write-Host hello", line=7),
        ]

    def test_a_blob_that_is_not_text_adds_nothing(self) -> None:
        blob = base64.b64encode(bytes(range(1, 9))).decode()
        carrier = Command(text=f"powershell -enc {blob}", line=1)
        assert EmbeddedCommands.decode_encoded_commands([carrier]) == [carrier]


class TestAStatementWithBrackets:
    def test_a_semicolon_inside_brackets_does_not_end_it(self) -> None:
        text = "f(a; b); c;"
        assert EmbeddedCommands._statement_end(text, 0, "javascript") == text.index("; c")


class TestACommandNamedButNeverAssigned:
    def test_a_name_with_no_assignment_before_the_call_gives_nothing(self) -> None:
        assert EmbeddedCommands.extract("os.system(cmd)\n", "python") == []

    def test_one_msbuild_task_gives_one_command(self) -> None:
        found = EmbeddedCommands.extract('<Exec Command="echo a" />', "xml")
        assert found == [Command(text="echo a", line=1)]


class TestEncodedCommandsThatAreNotText:
    BINARY = base64.b64encode(bytes(range(1, 18))).decode()

    def test_a_script_with_one_command_gives_it_and_the_loop_ends(self) -> None:
        found = EmbeddedCommands.encoded_commands_in(f"powershell -enc {Kit.encoded('Get-Date')}")
        assert found == [Command(text="Get-Date", line=1)]

    def test_a_script_whose_blob_is_not_text_gives_nothing(self) -> None:
        assert EmbeddedCommands.encoded_commands_in(f"powershell -enc {self.BINARY}\n") == []

    def test_a_handed_command_whose_blob_is_not_text_adds_nothing(self) -> None:
        carrier = Command(text=f"powershell -enc {self.BINARY}", line=1)
        assert EmbeddedCommands.decode_encoded_commands([carrier]) == [carrier]


class TestANameAssignedFromItself:
    def test_a_name_never_assigned_gives_nothing(self) -> None:
        assert EmbeddedCommands._assigned_literal("x = 1\nrun(cmd)", "cmd)", 6, "python") == []

    def test_a_chain_longer_than_the_hops_is_followed_only_that_far(self) -> None:
        lines = "".join(f'cmd = cmd + "p{n}"\n' for n in range(10))
        found = EmbeddedCommands._assigned_literal(lines + "run(cmd)", "cmd)", len(lines), "python")
        assert found
        assert len(found) <= 10


class TestABuilderWithNoLiteral:
    def test_a_builder_call_of_names_alone_gives_no_command(self) -> None:
        assert EmbeddedCommands.extract("Command::new(program);\n", "rust") == []
