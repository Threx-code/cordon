"""opam through Cordon (`sources/install/managers/opam.py`, `cli/commands/install/opam.py`). The package file is dune.3.25.0's opam
file as opam.ocaml.org serves it; the lock is the one the real opam-monorepo writes for its own project (`opam_captures`)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from cordon_scanner.sources.install.managers.opam import OpamPlanner
from cordon_scanner.sources.install.plan import InstallRefused
from support import ROOT

CAPTURES = ROOT / "tests/unit/sources/install/managers/opam_captures"
SHA256 = "1d706779fa8405769a1ae667e4baaf4220ed87ec9d8be9d4fea0cf75bd79013b"
SRC = "https://github.com/ocaml/dune/releases/download/3.25.0/dune-3.25.0.tbz"


class Kit:
    @staticmethod
    def repository(tmp_path: Path, mangle=None) -> Path:
        folder = tmp_path / "repo" / "packages" / "dune" / "dune.3.25.0"
        folder.mkdir(parents=True)
        text = (CAPTURES / "dune.3.25.0.opam").read_text(encoding="utf-8")
        (folder / "opam").write_text(mangle(text) if mangle else text, encoding="utf-8")
        return tmp_path / "repo"

    @staticmethod
    def project(
        tmp_path: Path,
        depends: str = '"dune" {= "3.25.0"}\n  "base-unix" {= "base"}',
        pins: str = "",
    ) -> Path:
        project = tmp_path / "project"
        project.mkdir(exist_ok=True)
        (project / "app.opam.locked").write_text(
            f'opam-version: "2.0"\ndepends: [\n  {depends}\n]\n'
            + (f"pin-depends: [\n{pins}\n]\n" if pins else ""),
            encoding="utf-8",
        )
        return project


class TestWhatInstalls:
    @pytest.mark.parametrize("args", [["install", "dune"], ["upgrade"], ["reinstall", "x"]])
    def test_a_command_that_builds_packages_is_guarded(self, args: list[str]) -> None:
        assert OpamPlanner.installs(args)

    @pytest.mark.parametrize(
        "args",
        [
            [],
            ["--version"],
            ["update"],
            ["list"],
            ["install", "--show-actions", "x"],
            ["switch", "list"],
        ],
    )
    def test_a_command_that_builds_nothing_runs_unchanged(self, args: list[str]) -> None:
        assert not OpamPlanner.installs(args)


class TestThePlan:
    def test_a_locked_package_is_held_to_the_sha256_its_opam_file_carries_and_a_virtual_one_is_left_out(
        self, tmp_path: Path
    ) -> None:
        plan = OpamPlanner.plan(Kit.project(tmp_path), Kit.repository(tmp_path))
        ((file),) = plan.files
        assert (file.name, file.version, file.algorithm, file.url) == (
            "dune",
            "3.25.0",
            "sha256",
            SRC,
        )
        assert file.digest.hex() == SHA256

    def test_a_pin_to_the_source_the_opam_file_names_is_accepted_and_to_another_address_is_refused(
        self, tmp_path: Path
    ) -> None:
        good = f'  [\n    "dune.3.25.0"\n    "{SRC}"\n  ]'
        assert OpamPlanner.plan(Kit.project(tmp_path, pins=good), Kit.repository(tmp_path)).files
        other = '  [\n    "dune.3.25.0"\n    "https://evil.example/dune.tbz"\n  ]'
        with pytest.raises(InstallRefused, match="pinned to"):
            OpamPlanner.plan(Kit.project(tmp_path, pins=other), Kit.repository(tmp_path / "again"))

    def test_a_git_pin_is_refused_because_nothing_pins_its_bytes(self, tmp_path: Path) -> None:
        git = '  [\n    "dune.3.25.0"\n    "git+https://github.com/ocaml/dune.git#abc"\n  ]'
        with pytest.raises(InstallRefused, match="git source"):
            OpamPlanner.plan(Kit.project(tmp_path, pins=git), Kit.repository(tmp_path))

    def test_an_opam_file_with_no_sha256_is_refused(self, tmp_path: Path) -> None:
        repository = Kit.repository(
            tmp_path, mangle=lambda t: t.replace("sha256=", "md5=").replace("sha512=", "sha1=")
        )
        with pytest.raises(InstallRefused, match="no sha256"):
            OpamPlanner.plan(Kit.project(tmp_path), repository)

    def test_a_source_that_is_not_https_is_refused(self, tmp_path: Path) -> None:
        repository = Kit.repository(
            tmp_path,
            mangle=lambda t: t.replace(
                "https://github.com/ocaml/dune/releases", "http://github.com/ocaml/dune/releases"
            ),
        )
        with pytest.raises(InstallRefused, match="not an https address"):
            OpamPlanner.plan(Kit.project(tmp_path), repository)

    def test_a_package_the_repository_does_not_hold_is_refused_with_the_command_that_refreshes_it(
        self, tmp_path: Path
    ) -> None:
        with pytest.raises(InstallRefused, match="opam update"):
            OpamPlanner.plan(
                Kit.project(tmp_path, depends='"nothere" {= "1.0"}'), Kit.repository(tmp_path)
            )

    def test_no_lock_is_refused_with_the_command_that_writes_it(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match="opam lock"):
            OpamPlanner.plan(tmp_path)


class TestTheRealLock:
    def test_the_locks_dependencies_and_archive_pins_are_read(self, tmp_path: Path) -> None:
        text = (CAPTURES / "opam-monorepo.opam.locked.txt").read_text(encoding="utf-8")
        found = OpamPlanner.packages(text)
        assert ("dune", "3.24.2") in found and ("alcotest", "1.9.1") in found and len(found) > 50
        pins = OpamPlanner.pins(text)
        assert pins["alcotest.1.9.1"].startswith(
            "https://github.com/mirage/alcotest/releases/download/"
        )


class TestTheCache:
    def test_the_scanned_bytes_are_placed_under_their_checksum(self, tmp_path: Path) -> None:
        plan = OpamPlanner.plan(Kit.project(tmp_path), Kit.repository(tmp_path))
        scanned = tmp_path / "scanned"
        scanned.mkdir()
        (scanned / plan.files[0].filename).write_bytes(b"archive")
        cache = tmp_path / "cache"
        OpamPlanner.seed(plan.files, scanned, cache)
        assert (cache / "sha256" / SHA256[:2] / SHA256).read_bytes() == b"archive"


class TestTheCacheLayoutIsOpamsOwn:
    """Proved with real opam 2.1.6 offline (`opam_captures/cache-layout-proof.txt`): an archive placed at
    `download-cache/sha256/<first two>/<sha256>` is taken from the cache, and opam writes its own entries the same way."""

    def test_the_real_package_is_held_to_the_sha256_its_opam_file_carries_and_seeded_where_opam_looks(
        self, tmp_path: Path
    ) -> None:
        repository = tmp_path / "repo" / "packages" / "ascii85" / "ascii85.0.4"
        repository.mkdir(parents=True)
        (repository / "opam").write_text(
            (CAPTURES / "ascii85.0.4.opam").read_text(encoding="utf-8"), encoding="utf-8"
        )
        project = Kit.project(tmp_path, depends='"ascii85" {= "0.4"}')
        plan = OpamPlanner.plan(project, tmp_path / "repo")
        (file,) = plan.files
        archive = (CAPTURES / "ascii85-v0.4.zip").read_bytes()
        assert file.digest.hex() == hashlib.sha256(archive).hexdigest()
        scanned = tmp_path / "scanned"
        scanned.mkdir()
        (scanned / file.filename).write_bytes(archive)
        OpamPlanner.seed(plan.files, scanned, tmp_path / "cache")
        listed = (CAPTURES / "cache-layout-proof.txt").read_text(encoding="utf-8")
        seeded = tmp_path / "cache" / "sha256" / file.digest.hex()[:2] / file.digest.hex()
        assert seeded.read_bytes() == archive
        assert f"download-cache/sha256/{file.digest.hex()[:2]}/{file.digest.hex()}" in listed


class TestTheGuardIsNotSkippedByWhereTheCommandWordSits:
    @pytest.mark.parametrize(
        "args",
        [
            ["--root", "x", "install", "a"],
            ["--switch", "s", "reinstall", "a"],
            ["--yes", "--root=/r", "upgrade"],
            ["-y", "install", "a"],
        ],
    )
    def test_an_option_and_its_value_before_the_command_do_not_hide_it(
        self, args: list[str]
    ) -> None:
        assert OpamPlanner.installs(args)


class TestADependsListIsReadWhateverItsLayout:
    @staticmethod
    def write(tmp_path: Path, body: str) -> Path:
        project = tmp_path / "project"
        project.mkdir(exist_ok=True)
        (project / "app.opam.locked").write_text(f'opam-version: "2.0"\n{body}', encoding="utf-8")
        return project

    @pytest.mark.parametrize(
        "body",
        [
            'depends: ["dune" {= "3.25.0"}]\n',
            'depends: [ "dune" {= "3.25.0"} ]\n',
            'depends: [\n  "dune" {= "3.25.0"}\n  ]\n',
            '  depends: [\n    "dune" {= "3.25.0"}\n  ]\n',
            'depends: [ # the pins\n  "dune" {= "3.25.0"} # exact\n]\n',
        ],
    )
    def test_each_layout_gives_the_package(self, tmp_path: Path, body: str) -> None:
        plan = OpamPlanner.plan(self.write(tmp_path, body), Kit.repository(tmp_path))
        assert [f.name for f in plan.files] == ["dune"]

    def test_a_lock_that_lists_no_packages_is_refused_rather_than_passed(
        self, tmp_path: Path
    ) -> None:
        with pytest.raises(InstallRefused, match="no packages"):
            OpamPlanner.plan(self.write(tmp_path, "depends: [ ]\n"), Kit.repository(tmp_path))
        with pytest.raises(InstallRefused, match="no packages"):
            OpamPlanner.plan(
                self.write(tmp_path, 'synopsis: "x"\n'), Kit.repository(tmp_path / "second")
            )


class TestOnlyAnExactVersionIsAPin:
    def test_a_lower_bound_is_not_read_as_a_pin_and_is_refused(self, tmp_path: Path) -> None:
        project = Kit.project(tmp_path, depends='"dune" {= "3.25.0"}\n  "ocaml" {>= "4.08"}')
        with pytest.raises(InstallRefused, match="not pinned to an exact version"):
            OpamPlanner.plan(project, Kit.repository(tmp_path))

    def test_a_package_with_no_version_at_all_is_refused(self, tmp_path: Path) -> None:
        project = Kit.project(tmp_path, depends='"dune" {= "3.25.0"}\n  "findlib"')
        with pytest.raises(InstallRefused, match="not pinned to an exact version"):
            OpamPlanner.plan(project, Kit.repository(tmp_path))

    def test_an_exact_pin_among_other_conditions_is_read(self, tmp_path: Path) -> None:
        project = Kit.project(tmp_path, depends='"dune" {= "3.25.0" & with-test}')
        assert [f.name for f in OpamPlanner.plan(project, Kit.repository(tmp_path)).files] == [
            "dune"
        ]


class TestEverythingTheLockNamesIsChecked:
    def test_a_pin_depends_entry_outside_depends_is_refused(self, tmp_path: Path) -> None:
        extra = f'  [\n    "other.1.0"\n    "{SRC}"\n  ]'
        with pytest.raises(InstallRefused, match="not in depends"):
            OpamPlanner.plan(Kit.project(tmp_path, pins=extra), Kit.repository(tmp_path))

    def test_a_package_with_no_url_section_is_refused(self, tmp_path: Path) -> None:
        repository = Kit.repository(
            tmp_path,
            mangle=lambda t: t.replace("url {", "x-url {").replace("\nx-url {", "\nx-url {"),
        )
        with pytest.raises(InstallRefused, match="no url section"):
            OpamPlanner.plan(Kit.project(tmp_path), repository)

    def test_an_extra_source_is_fetched_and_held_to_its_sha256_too(self, tmp_path: Path) -> None:
        sha = "ab" * 32
        extra = (
            'extra-source "extra.tar.gz" {\n  src: "https://example.test/extra.tar.gz"\n'
            f'  checksum: ["sha256={sha}"]\n}}\n'
        )
        repository = Kit.repository(tmp_path, mangle=lambda t: t + extra)
        plan = OpamPlanner.plan(Kit.project(tmp_path), repository)
        assert sorted(f.digest.hex() for f in plan.files) == sorted([SHA256, sha])

    def test_an_extra_source_with_no_sha256_is_refused(self, tmp_path: Path) -> None:
        extra = (
            'extra-source "extra.tar.gz" {\n  src: "https://example.test/extra.tar.gz"\n'
            '  checksum: ["md5=00000000000000000000000000000000"]\n}\n'
        )
        repository = Kit.repository(tmp_path, mangle=lambda t: t + extra)
        with pytest.raises(InstallRefused, match="extra-source"):
            OpamPlanner.plan(Kit.project(tmp_path), repository)

    def test_the_files_a_package_ships_in_the_repository_are_scanned_with_it(
        self, tmp_path: Path
    ) -> None:
        repository = Kit.repository(tmp_path, mangle=lambda t: t + 'patches: ["fix.patch"]\n')
        folder = repository / "packages" / "dune" / "dune.3.25.0" / "files"
        folder.mkdir()
        (folder / "fix.patch").write_text("--- a\n+++ b\n", encoding="utf-8")
        plan = OpamPlanner.plan(Kit.project(tmp_path), repository)
        assert plan.local == [folder]

    def test_a_patch_the_repository_does_not_hold_is_refused(self, tmp_path: Path) -> None:
        repository = Kit.repository(tmp_path, mangle=lambda t: t + 'patches: ["fix.patch"]\n')
        with pytest.raises(InstallRefused, match="patches"):
            OpamPlanner.plan(Kit.project(tmp_path), repository)


class TestWhereOpamKeepsItsFiles:
    def test_the_repository_and_the_download_cache_are_where_opam_puts_them(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("OPAM_REPOSITORY", raising=False)
        monkeypatch.delenv("OPAMROOT", raising=False)
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        assert OpamPlanner.repository() == tmp_path / ".opam" / "repo" / "default"
        assert OpamPlanner.cache() == tmp_path / ".opam" / "download-cache"

    def test_the_two_environment_variables_move_them(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("OPAM_REPOSITORY", str(tmp_path / "mirror"))
        monkeypatch.setenv("OPAMROOT", str(tmp_path / "root"))
        assert OpamPlanner.repository() == tmp_path / "mirror"
        assert OpamPlanner.cache() == tmp_path / "root" / "download-cache"


class TestWhereABracketCloses:
    def test_a_triple_quoted_string_may_hold_the_closing_bracket(self) -> None:
        text = '"""a ] b""" ]'
        assert OpamPlanner.closing(text, 0, "[", "]") == len(text) - 1

    def test_a_triple_quoted_string_that_never_ends_hides_the_rest(self) -> None:
        assert OpamPlanner.closing('"""a ] b', 0, "[", "]") == -1

    def test_a_bracket_that_is_never_closed_is_minus_one(self) -> None:
        assert OpamPlanner.closing('"a" {= "1"', 0, "{", "}") == -1


class TestALockThatIsNotWhatOpamWrites:
    @staticmethod
    def plan(tmp_path: Path, body: str):
        project = tmp_path / "project"
        project.mkdir(exist_ok=True)
        (project / "app.opam.locked").write_text(f'opam-version: "2.0"\n{body}', encoding="utf-8")
        return OpamPlanner.plan(project, Kit.repository(tmp_path))

    def test_a_depends_list_that_is_never_closed_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match="never closed"):
            self.plan(tmp_path, 'depends: [\n  "dune" {= "3.25.0"}\n')

    def test_a_depends_entry_that_is_not_a_package_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match="entry Cordon cannot read"):
            self.plan(tmp_path, 'depends: [\n  "dune" {= "3.25.0"} 42\n]\n')

    def test_a_condition_that_is_never_closed_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match="entry for dune is never closed"):
            self.plan(tmp_path, 'depends: [\n  "dune" {= "3.25.0"\n]\n')

    def test_a_package_name_opam_does_not_use_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match="names a package opam does not"):
            self.plan(tmp_path, 'depends: [\n  "bad name" {= "1.0"}\n]\n')

    def test_more_packages_than_cordon_reads_are_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(OpamPlanner, "MOST_ENTRIES", 1)
        with pytest.raises(InstallRefused, match="more packages than Cordon reads"):
            self.plan(tmp_path, 'depends: [\n  "dune" {= "3.25.0"}\n  "other" {= "1.0"}\n]\n')


class TestAnOpamFileThatIsNotWhatTheRepositoryServes:
    def test_a_virtual_compiler_package_with_no_url_is_left_out(self, tmp_path: Path) -> None:
        folder = tmp_path / "repo" / "packages" / "base-extra" / "base-extra.base"
        folder.mkdir(parents=True)
        (folder / "opam").write_text('opam-version: "2.0"\n', encoding="utf-8")
        assert OpamPlanner.sources(tmp_path / "repo", "base-extra", "base") == ([], [])

    def test_an_extra_source_that_is_never_closed_is_refused(self, tmp_path: Path) -> None:
        repository = Kit.repository(
            tmp_path,
            mangle=lambda t: t + 'extra-source "e.tgz" {\n  src: "https://example.test/e"\n',
        )
        with pytest.raises(InstallRefused, match="extra-source section is never closed"):
            OpamPlanner.plan(Kit.project(tmp_path), repository)

    def test_a_url_section_with_no_source_is_refused(self, tmp_path: Path) -> None:
        repository = Kit.repository(tmp_path, mangle=lambda t: t.replace("src:", "address:"))
        with pytest.raises(InstallRefused, match="no source or checksum"):
            OpamPlanner.plan(Kit.project(tmp_path), repository)
