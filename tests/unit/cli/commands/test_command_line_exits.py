"""How the command line ends: `npm` and `pip` go to the install guard before argparse, a command no
handler takes is a usage error, an interrupt is a scanner error, a closed pipe is a clean exit, and
`python -m cordon_scanner.cli.main` exits with the command line's code."""

from __future__ import annotations

import argparse
import runpy
import sys

import pytest

from cordon_scanner.cli import main as main_module
from cordon_scanner.cli.main import CommandLine
from cordon_scanner.foundation.errors import ExitCode


class Exits:
    """Helpers for test_command_line_exits.py: the scan command made to end the given way."""

    @staticmethod
    def scan_ends_with(monkeypatch: pytest.MonkeyPatch, error: BaseException) -> int:
        def ends(args: argparse.Namespace) -> int:
            raise error

        monkeypatch.setattr(main_module.ScanCommand, "run", staticmethod(ends))
        return CommandLine.run(["scan", "."])


class TestHowItEnds:
    def test_npm_goes_to_the_install_guard_whole(self, monkeypatch) -> None:
        from cordon_scanner.cli.commands.install.command import InstallGuardCommand

        seen: list[tuple[str, list[str]]] = []
        monkeypatch.setattr(
            InstallGuardCommand,
            "main",
            staticmethod(lambda tool, rest: seen.append((tool, rest)) or 7),
        )
        assert CommandLine.run(["npm", "install", "--save", "left-pad"]) == 7
        assert seen == [("npm", ["install", "--save", "left-pad"])]

    def test_a_command_no_handler_takes_is_a_usage_error(self, monkeypatch, capsys) -> None:
        real = main_module.CommandParser.build

        def build() -> argparse.ArgumentParser:
            parser = real()
            parser.parse_args = lambda argv=None: argparse.Namespace(command="nope")  # type: ignore[method-assign]
            return parser

        monkeypatch.setattr(main_module.CommandParser, "build", staticmethod(build))
        assert CommandLine.run(["scan"]) == int(ExitCode.CONFIG_ERROR)
        assert capsys.readouterr().err

    def test_an_interrupt_is_a_scanner_error(self, monkeypatch, capsys) -> None:
        assert Exits.scan_ends_with(monkeypatch, KeyboardInterrupt()) == int(ExitCode.SCANNER_ERROR)
        assert "interrupted" in capsys.readouterr().err

    def test_a_closed_pipe_is_a_clean_exit(self, monkeypatch) -> None:
        assert Exits.scan_ends_with(monkeypatch, BrokenPipeError()) == int(ExitCode.CLEAN)

    def test_run_as_a_module_it_exits_with_the_code(self, monkeypatch, capsys) -> None:
        monkeypatch.setattr(sys, "argv", ["cordon"])
        monkeypatch.delitem(sys.modules, "cordon_scanner.cli.main", raising=False)
        with pytest.raises(SystemExit) as ended:
            runpy.run_module("cordon_scanner.cli.main", run_name="__main__")
        assert ended.value.code == int(ExitCode.CLEAN)

    def test_run_as_the_package_it_exits_with_the_code(self, monkeypatch) -> None:
        monkeypatch.setattr(sys, "argv", ["cordon"])
        with pytest.raises(SystemExit) as ended:
            runpy.run_module("cordon_scanner.cli.__main__", run_name="__main__")
        assert ended.value.code == int(ExitCode.CLEAN)
