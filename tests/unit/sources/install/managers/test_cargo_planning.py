"""cargo through Cordon: the lock it resolves, what it refuses to fetch, and how a scanned crate is unpacked."""

from __future__ import annotations

import io
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.sources.install.cargo import CargoPlanner, CrateArchive, TomlKey
from cordon_scanner.sources.install.plan import InstallRefused

CHECKSUM = "ab" * 32
INDEX = "registry+https://github.com/rust-lang/crates.io-index"
LOCK = f"""version = 3

[[package]]
name = "mine"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.200"
source = "{INDEX}"
checksum = "{CHECKSUM}"
"""


class Cargo:
    """`cargo` as a runner: it records the command, and writes a lock when it is meant to."""

    def __init__(self, *, code: int = 0, lock: str | None = LOCK, stderr: str = "") -> None:
        self.calls: list[list[str]] = []
        self.code = code
        self.lock = lock
        self.stderr = stderr

    def __call__(self, argv: Any, cwd: Path, env: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(argv))
        if self.lock is not None and self.code == 0:
            (cwd / "Cargo.lock").write_text(self.lock, encoding="utf-8")
        return subprocess.CompletedProcess([], self.code, "", self.stderr)


class Project:
    @staticmethod
    def made(tmp_path: Path, *, manifest: bool = True, lock: str | None = "OLD LOCK\n") -> Path:
        project = tmp_path / "project"
        project.mkdir()
        if manifest:
            (project / "Cargo.toml").write_text('[package]\nname = "mine"\n', encoding="utf-8")
        if lock is not None:
            (project / "Cargo.lock").write_text(lock, encoding="utf-8")
        return project


class Crates:
    @staticmethod
    def archive(
        path: Path, members: list[tuple[str, bytes | None]], *, links: bool = False
    ) -> Path:
        """A `.crate` of files (`bytes`) and directories (`None`), and with `links` a symlink and a device too."""
        with tarfile.open(path, mode="w:gz") as tar:
            for name, data in members:
                if data is None:
                    info = tarfile.TarInfo(name)
                    info.type = tarfile.DIRTYPE
                    tar.addfile(info)
                    continue
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            if links:
                link = tarfile.TarInfo("crate-1.0/link")
                link.type = tarfile.SYMTYPE
                link.linkname = "/etc/passwd"
                tar.addfile(link)
                device = tarfile.TarInfo("crate-1.0/device")
                device.type = tarfile.CHRTYPE
                tar.addfile(device)
        return path


class TestResolvingTheProject:
    def test_a_directory_with_no_manifest_has_nothing_to_build(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"no Cargo\.toml here"):
            CargoPlanner.project(
                "build", [], Cargo(), "cargo", Project.made(tmp_path, manifest=False)
            )

    def test_a_build_reads_the_metadata_and_plans_the_crates_the_lock_names(
        self, tmp_path: Path
    ) -> None:
        run = Cargo()
        plan = CargoPlanner.project("build", [], run, "cargo", Project.made(tmp_path))
        assert run.calls == [["cargo", "metadata", "--format-version", "1", "--quiet"]]
        assert [(f.name, f.version) for f in plan.files] == [("serde", "1.0.200")]
        assert plan.manifests == {
            "saved:Cargo.toml": b'[package]\nname = "mine"\n',
            "saved:Cargo.lock": b"OLD LOCK\n",
        }

    @pytest.mark.parametrize("verb", ["add", "update", "generate-lockfile"])
    def test_a_verb_that_changes_the_lock_is_run_as_typed(self, tmp_path: Path, verb: str) -> None:
        run = Cargo()
        CargoPlanner.project(verb, ["serde", "--dev"], run, "cargo", Project.made(tmp_path))
        assert run.calls == [["cargo", verb, "serde", "--dev"]]

    def test_a_failed_resolve_puts_the_files_back_and_shows_the_end_of_the_message(
        self, tmp_path: Path
    ) -> None:
        project = Project.made(tmp_path)
        run = Cargo(code=101, stderr="z" * 3000 + "NO MATCHING PACKAGE")
        with pytest.raises(InstallRefused) as caught:
            CargoPlanner.project("add", ["nothing"], run, "cargo", project)
        assert str(caught.value).endswith("NO MATCHING PACKAGE")
        assert (project / "Cargo.lock").read_text(encoding="utf-8") == "OLD LOCK\n"

    def test_a_resolve_that_wrote_no_lock_is_refused_and_leaves_none(self, tmp_path: Path) -> None:
        project = Project.made(tmp_path, lock=None)
        with pytest.raises(InstallRefused, match=r"wrote no Cargo\.lock"):
            CargoPlanner.project("build", [], Cargo(lock=None), "cargo", project)
        assert not (project / "Cargo.lock").exists()

    def test_a_lock_that_names_a_crate_from_elsewhere_is_refused_and_the_old_lock_returns(
        self, tmp_path: Path
    ) -> None:
        project = Project.made(tmp_path)
        elsewhere = LOCK.replace(INDEX, "git+https://github.com/x/y")
        with pytest.raises(InstallRefused, match=r"crates\.io only"):
            CargoPlanner.project("build", [], Cargo(lock=elsewhere), "cargo", project)
        assert (project / "Cargo.lock").read_text(encoding="utf-8") == "OLD LOCK\n"

    def test_a_lock_that_was_not_there_before_is_removed_when_the_plan_is_refused(
        self, tmp_path: Path
    ) -> None:
        project = Project.made(tmp_path, lock=None)
        with pytest.raises(InstallRefused):
            CargoPlanner.project("build", [], Cargo(lock="not = [toml"), "cargo", project)
        assert not (project / "Cargo.lock").exists()


class TestInstallingACrate:
    def test_the_crate_is_resolved_in_a_private_project_at_exactly_its_version(
        self, tmp_path: Path
    ) -> None:
        run = Cargo()
        plan = CargoPlanner.install("ripgrep", "14.1.0", run, "cargo", tmp_path)
        manifest = (tmp_path / "resolve" / "Cargo.toml").read_text(encoding="utf-8")
        assert 'ripgrep = "=14.1.0"' in manifest
        assert run.calls == [["cargo", "generate-lockfile"]]
        assert plan.manifests == {"Cargo.lock": LOCK.encode()}

    def test_without_a_version_any_is_asked_for(self, tmp_path: Path) -> None:
        CargoPlanner.install("ripgrep", "", Cargo(), "cargo", tmp_path)
        assert 'ripgrep = "*"' in (tmp_path / "resolve" / "Cargo.toml").read_text(encoding="utf-8")

    def test_a_resolve_that_fails_names_the_crate_and_says_why(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match="could not resolve ripgrep:\nno such crate"):
            CargoPlanner.install(
                "ripgrep", "", Cargo(code=101, stderr="no such crate"), "cargo", tmp_path
            )

    @pytest.mark.parametrize("name", ["", "a b", "x;y", "a/b", '"quoted"'])
    def test_a_name_that_is_not_a_crate_name_never_reaches_the_manifest(
        self, tmp_path: Path, name: str
    ) -> None:
        with pytest.raises(InstallRefused, match="is not a crate name"):
            CargoPlanner.install(name, "1.0.0", Cargo(), "cargo", tmp_path)

    def test_a_crate_name_with_dashes_and_underscores_is_kept(self) -> None:
        assert TomlKey.quote("serde_json-x") == "serde_json-x"


class TestTheLockFile:
    def test_a_path_dependency_is_the_persons_own_and_is_not_fetched(self) -> None:
        assert [f.name for f in CargoPlanner.files(LOCK)] == ["serde"]

    def test_a_crate_is_fetched_from_the_file_host_by_name_and_version(self) -> None:
        (crate,) = CargoPlanner.files(LOCK)
        assert crate.url == "https://static.crates.io/crates/serde/serde-1.0.200.crate"
        assert crate.digest == bytes.fromhex(CHECKSUM)

    def test_a_lock_that_is_not_toml_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"Cargo\.lock could not be read"):
            CargoPlanner.files("not = [toml")

    def test_a_crate_from_another_registry_is_refused_by_name(self) -> None:
        text = LOCK.replace(INDEX, "registry+https://corp.example/index" + "x" * 200)
        with pytest.raises(
            InstallRefused, match=r"serde 1\.0\.200 comes from registry\+https://corp"
        ) as caught:
            CargoPlanner.files(text)
        assert len(str(caught.value)) < 300

    @pytest.mark.parametrize("checksum", ["", "ab" * 31, "AB" * 32, "zz" * 32])
    def test_a_checksum_that_is_not_a_lowercase_sha256_is_refused(self, checksum: str) -> None:
        text = LOCK.replace(CHECKSUM, checksum)
        with pytest.raises(InstallRefused, match="has no sha256 checksum"):
            CargoPlanner.files(text)

    def test_the_sparse_index_is_crates_io_too(self) -> None:
        text = LOCK.replace(INDEX, "sparse+https://index.crates.io/")
        assert len(CargoPlanner.files(text)) == 1

    def test_a_lock_with_no_packages_has_nothing_to_fetch(self) -> None:
        assert CargoPlanner.files("version = 3\n") == []


class TestTheLockedCommand:
    @pytest.mark.parametrize("flag", ["--locked", "--frozen"])
    def test_a_command_that_already_pins_the_lock_is_left_alone(self, flag: str) -> None:
        assert CargoPlanner.locked("build", ["-p", "x", flag]) == ["build", "-p", "x", flag]

    def test_locked_is_added_at_the_end(self) -> None:
        assert CargoPlanner.locked("build", ["-p", "x"]) == ["build", "-p", "x", "--locked"]

    def test_locked_is_added_before_the_programs_own_arguments(self) -> None:
        assert CargoPlanner.locked("run", ["--bin", "x", "--", "--flag"]) == [
            "run",
            "--bin",
            "x",
            "--locked",
            "--",
            "--flag",
        ]


class TestUnpackingACrate:
    def test_the_crates_files_are_written_under_its_one_top_directory(self, tmp_path: Path) -> None:
        crate = Crates.archive(
            tmp_path / "x.crate",
            [
                ("crate-1.0", None),
                ("crate-1.0/Cargo.toml", b"[package]"),
                ("crate-1.0/src/lib.rs", b""),
            ],
            links=True,
        )
        root = CrateArchive.extract(crate, tmp_path / "out")
        assert root.name == "crate-1.0"
        assert (root / "Cargo.toml").read_bytes() == b"[package]"
        assert (root / "src" / "lib.rs").is_file()
        assert not (root / "link").exists() and not (root / "device").exists()

    @pytest.mark.parametrize(
        "name", ["../escape/Cargo.toml", "/abs/Cargo.toml", "crate-1.0/../../x"]
    )
    def test_a_path_outside_the_crate_is_refused(self, tmp_path: Path, name: str) -> None:
        crate = Crates.archive(tmp_path / "x.crate", [(name, b"x")])
        with pytest.raises(InstallRefused, match="has a path outside the crate"):
            CrateArchive.extract(crate, tmp_path / "out")

    def test_a_crate_that_unpacks_past_the_limit_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(CrateArchive, "MAX_BYTES", 10)
        crate = Crates.archive(tmp_path / "x.crate", [("c/Cargo.toml", b"x" * 11)])
        with pytest.raises(InstallRefused, match="unpacks to more than"):
            CrateArchive.extract(crate, tmp_path / "out")

    def test_a_crate_exactly_at_the_limit_is_unpacked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(CrateArchive, "MAX_BYTES", 10)
        crate = Crates.archive(tmp_path / "x.crate", [("c/Cargo.toml", b"x" * 10)])
        assert CrateArchive.extract(crate, tmp_path / "out").name == "c"

    @pytest.mark.parametrize(
        "members",
        [
            [("a/Cargo.toml", b"x"), ("b/Cargo.toml", b"x")],
            [("a/readme", b"x")],
            [("Cargo.toml", b"x")],
        ],
    )
    def test_what_is_not_one_directory_with_a_manifest_is_not_a_crate(
        self, tmp_path: Path, members: list[tuple[str, bytes | None]]
    ) -> None:
        crate = Crates.archive(tmp_path / "x.crate", members)
        (tmp_path / "out").mkdir()
        with pytest.raises(InstallRefused, match="is not a crate"):
            CrateArchive.extract(crate, tmp_path / "out")
