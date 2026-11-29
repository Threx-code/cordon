"""Release checks at their edges: gem metadata that is not gzip or names no release, a source distribution that wraps more than one
program, files a build does or does not run, and a Python file that does not parse beside a program."""

from __future__ import annotations

import gzip
import types

from cordon_scanner.engine.engine import Engine
from cordon_scanner.engine.pipeline.releases import ReleaseChecks
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.results import Repository


class Built:
    @staticmethod
    def unit(path: str, raw: bytes = b"") -> types.SimpleNamespace:
        return types.SimpleNamespace(
            path=path,
            content=types.SimpleNamespace(
                raw=raw, text=raw.decode("utf-8", "replace"), truncated=False, is_binary=False
            ),
        )

    @staticmethod
    def context() -> object:
        return Engine(Config.default().with_overrides(use_cache=False))._context(
            Repository(root=".")
        )


class TestGemMetadata:
    def test_metadata_that_is_not_gzip_names_no_release(self) -> None:
        unit = Built.unit("x.gem!metadata.gz", b"not gzip")
        assert ReleaseChecks.archive_release_identity(unit) is None  # type: ignore[arg-type]

    def test_metadata_with_no_name_and_version_names_no_release(self) -> None:
        unit = Built.unit("x.gem!metadata.gz", gzip.compress(b"summary: nothing here\n"))
        assert ReleaseChecks.archive_release_identity(unit) is None  # type: ignore[arg-type]


class TestAWrapperOfPrograms:
    def test_more_or_fewer_than_one_program_is_no_wrapper(self) -> None:
        units = [Built.unit("pkg/a.py")]
        assert ReleaseChecks._wraps_its_one_program(units, [], "text") is False  # type: ignore[arg-type]


class TestWhatInstallingRuns:
    def test_a_script_beside_the_sdist_root_that_is_no_module_is_not_run_by_installing(
        self,
    ) -> None:
        units = [Built.unit("pkg-1.0/tools/helper.py")]
        found = ReleaseChecks._run_by_installing(
            "pkg-1.0/tools/deep/helper.py", units, Built.context()
        )  # type: ignore[arg-type]
        assert found is False

    def test_a_module_of_the_package_is_run_by_installing(self) -> None:
        units = [Built.unit("pkg-1.0/pkg/__init__.py"), Built.unit("pkg-1.0/pkg/mod.py")]
        assert (
            ReleaseChecks._run_by_installing("pkg-1.0/pkg/mod.py", units, Built.context()) is True
        )  # type: ignore[arg-type]

    def test_a_file_at_the_root_of_the_sdist_is_run_by_installing(self) -> None:
        units = [Built.unit("pkg-1.0/build_helper.py")]
        assert (
            ReleaseChecks._run_by_installing("pkg-1.0/build_helper.py", units, Built.context())
            is True
        )  # type: ignore[arg-type]


class TestAPythonFileThatDoesNotParse:
    def test_it_starts_nothing_beside_a_program(self) -> None:
        units = [
            Built.unit("pkg-1.0/PKG-INFO"),
            Built.unit("pkg-1.0/prog", b"\x7fELF" + b"\x00" * 16),
            Built.unit("pkg-1.0/pkg/__init__.py"),
            Built.unit("pkg-1.0/pkg/mod.py", b"x = 1\x00\n"),
        ]
        assert ReleaseChecks.native_program_in_a_pure_wheel(units, Built.context()) == []  # type: ignore[arg-type]
