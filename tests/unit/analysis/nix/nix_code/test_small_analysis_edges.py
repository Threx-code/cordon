"""Small edges of the analysis readers: Nix comments that open or never close, a Java class that is cut or holds a constant of no known
kind, a reader that overflows the stack, a brace never closed, a keyring's key IDs, and a repository that is not a git one."""

from __future__ import annotations

import struct
import subprocess
import types
from pathlib import Path

import pytest

from cordon_scanner.analysis.formats import FormatBounds, FormatError
from cordon_scanner.analysis.gates.env_gates import EnvGates
from cordon_scanner.analysis.jvm.jvm_class import JvmClass
from cordon_scanner.analysis.nix.nix_code import NixCode
from cordon_scanner.detect.base import RepositoryUnit
from cordon_scanner.detect.source.vcs import VcsDetector
from cordon_scanner.intel.base import Keyring


class Built:
    @staticmethod
    def class_file(count: int, body: bytes) -> bytes:
        return b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 52, count) + body

    @staticmethod
    def git(directory: Path, *args: str) -> None:
        subprocess.run(
            ["git", "-c", "user.email=a@b.example", "-c", "user.name=n", *args],
            cwd=directory,
            check=True,
            capture_output=True,
        )


class TestNixComments:
    def test_a_block_comment_hides_the_strings_in_it(self) -> None:
        text = "/* ''hidden'' */ ''shown''"
        spans = NixCode.indented_strings(text)
        assert [text[a:b] for a, b in spans] == ["shown"]

    def test_a_block_comment_never_closed_runs_to_the_end(self) -> None:
        assert NixCode.indented_strings("/* ''never closed''") == []


class TestAJavaClass:
    def test_a_constant_of_no_known_kind_is_no_class_to_read(self) -> None:
        assert JvmClass.references(Built.class_file(3, bytes([99]))) is None

    def test_a_class_cut_in_its_constants_is_no_class_to_read(self) -> None:
        assert JvmClass.references(Built.class_file(5, b"")) is None


class TestAReaderThatOverflowsTheStack:
    def test_it_is_refused_as_a_format_error(self) -> None:
        @FormatBounds.bounded
        def deep() -> None:
            raise RecursionError

        with pytest.raises(FormatError, match=r"malformed input \(RecursionError\)"):
            deep()


class TestABraceNeverClosed:
    def test_the_block_runs_to_the_end_of_the_text(self) -> None:
        assert EnvGates._block("a { b", 3) == " b"


class TestAKeyring:
    def test_its_key_ids_are_every_id_of_every_key(self) -> None:
        keys = (
            types.SimpleNamespace(key_ids=frozenset({"a", "b"})),
            types.SimpleNamespace(key_ids=frozenset({"c"})),
        )
        assert Keyring(keys=keys).key_ids == frozenset({"a", "b", "c"})  # type: ignore[arg-type]


class TestTheVersionControlDetector:
    def test_a_repository_that_is_not_a_git_one_has_nothing_to_report(self) -> None:
        unit = RepositoryUnit(types.SimpleNamespace(is_git=False))  # type: ignore[arg-type]
        assert VcsDetector().inspect(unit, types.SimpleNamespace()) == ()  # type: ignore[arg-type]

    def test_paths_are_those_under_the_target_made_relative_to_it(self, tmp_path: Path) -> None:
        Built.git(tmp_path, "init", "-q")
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / "inside.txt").write_text("x", encoding="utf-8")
        (tmp_path / "outside.txt").write_text("y", encoding="utf-8")
        Built.git(tmp_path, "add", "-A")
        Built.git(tmp_path, "commit", "-q", "-m", "first")
        assert VcsDetector.recent_paths(str(tmp_path / "sub")) == ["inside.txt"]
