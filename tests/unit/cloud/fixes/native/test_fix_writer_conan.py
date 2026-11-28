"""Conan's fix writer and the Runner's builder. The lock (conan.lock) and conanfile.txt are a real project's, and the lock
was produced by the real Conan 2.9.3 client in a container (`conan lock create`); the versions and the revision with its
time of zlib/1.3.1 are what ConanCenter's REST v2 API answered (`fix_captures/conancenter-rest-*.json`). The project is
moved from zlib/1.3 to the real lock's own zlib/1.3.1, so the written files are the real ones."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud import JobRefused, runner
from cordon_scanner.cloud.fix_builders import BuildRefused, ClientBuilders
from cordon_scanner.cloud.fix_builders.conan import ConanBuilder
from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from cordon_scanner.intel.base import PrivateRegistry
from cordon_scanner.intel.registries.registry_client import RegistryClient
from support import ROOT

FIXES = ROOT / "tests" / "unit" / "cloud" / "fixes"
CAPTURED = FIXES / "fix_captures"
SHARED = json.loads((FIXES / "payloads" / "conan.json").read_text(encoding="utf-8"))
SEARCH = json.loads((CAPTURED / "conancenter-rest-search-zlib.json").read_text(encoding="utf-8"))
LATEST = json.loads(
    (CAPTURED / "conancenter-rest-latest-zlib-1.3.1.json").read_text(encoding="utf-8")
)
OLD = "zlib/1.3#" + "e" * 32 + "%1700000000.1"


class Kit:
    @staticmethod
    def options(payload: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "ecosystem": "conan",
            "name": "zlib",
            "from_version": SHARED["from_version"],
            "to_version": SHARED["to_version"],
            "branch": "cordon/fix-zlib-1.3.1",
            "commit_message": "Bump zlib from 1.3 to 1.3.1",
            "payload": SHARED["payload"] if payload is None else payload,
        }


class Fixtures:
    @pytest.fixture
    def project(self, tmp_path: Path) -> Path:
        lock = (CAPTURED / "conan2-zlib-fmt-cmake-conan.lock").read_text(encoding="utf-8")
        real = next(e for e in json.loads(lock)["requires"] if e.startswith("zlib/"))
        (tmp_path / "conan.lock").write_text(lock.replace(real, OLD), encoding="utf-8")
        shutil.copy(CAPTURED / "conan2-zlib-fmt-cmake-conanfile.txt", tmp_path / "conanfile.txt")
        (tmp_path / "conanfile.txt").write_text(
            (tmp_path / "conanfile.txt")
            .read_text(encoding="utf-8")
            .replace("zlib/1.3.1", "zlib/1.3"),
            encoding="utf-8",
        )
        return tmp_path


class TestTheWriter(Fixtures):
    def test_the_lock_and_the_conanfile_become_the_real_projects_and_nothing_else_changes(
        self, project: Path
    ) -> None:
        assert DependencyFixer.apply(project, FixSpec.from_options(Kit.options())) == [
            "conan.lock",
            "conanfile.txt",
        ]
        assert (project / "conan.lock").read_text(encoding="utf-8") == (
            CAPTURED / "conan2-zlib-fmt-cmake-conan.lock"
        ).read_text(encoding="utf-8")
        assert (project / "conanfile.txt").read_text(encoding="utf-8") == (
            CAPTURED / "conan2-zlib-fmt-cmake-conanfile.txt"
        ).read_text(encoding="utf-8")

    def test_a_recipe_reference_that_named_a_revision_takes_the_new_one(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "conanfile.py").write_text(
            f'    requires = "zlib/1.3#{"e" * 32}"\n    tool = "zlib/1.30"\n', encoding="utf-8"
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        text = (tmp_path / "conanfile.py").read_text(encoding="utf-8")
        assert f'"zlib/1.3.1#{SHARED["payload"]["revision"]}"' in text and '"zlib/1.30"' in text

    def test_a_lock_that_does_not_pin_the_package_is_not_rewritten_nor_counted(
        self, tmp_path: Path
    ) -> None:
        compact = '{"version":"0.5","requires":["fmt/10.2.1#' + "a" * 32 + '%1.0"]}'
        (tmp_path / "conan.lock").write_text(compact, encoding="utf-8")
        (tmp_path / "conanfile.txt").write_text("[requires]\nzlib/1.3\n", encoding="utf-8")
        changed = DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert changed == ["conanfile.txt"]
        assert (tmp_path / "conan.lock").read_text(encoding="utf-8") == compact

    def test_a_lock_alone_that_does_not_pin_it_is_a_refusal(self, tmp_path: Path) -> None:
        compact = '{"version":"0.5","requires":["fmt/10.2.1"]}'
        (tmp_path / "conan.lock").write_text(compact, encoding="utf-8")
        with pytest.raises(FixRefused, match=r"pins zlib/1\.3 exactly"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert (tmp_path / "conan.lock").read_text(encoding="utf-8") == compact

    def test_a_project_kept_in_crlf_stays_in_crlf(self, project: Path) -> None:
        for name in ("conan.lock", "conanfile.txt"):
            text = (project / name).read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
            (project / name).write_bytes(text)
        DependencyFixer.apply(project, FixSpec.from_options(Kit.options()))
        for name, real in (
            ("conan.lock", "conan2-zlib-fmt-cmake-conan.lock"),
            ("conanfile.txt", "conan2-zlib-fmt-cmake-conanfile.txt"),
        ):
            expected = (CAPTURED / real).read_bytes().replace(b"\n", b"\r\n")
            assert (project / name).read_bytes() == expected

    def test_a_version_range_is_not_an_exact_reference_and_stays(self, tmp_path: Path) -> None:
        (tmp_path / "conanfile.txt").write_text("[requires]\nzlib/[>=1.2 <2]\n", encoding="utf-8")
        with pytest.raises(FixRefused, match=r"pins zlib/1\.3 exactly"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))

    @pytest.mark.parametrize(
        "payload",
        [
            {"revision": "x" * 32, "timestamp": "1765284699.337"},
            {"revision": "c" * 32, "timestamp": "soon"},
            {"revision": "c" * 32},
        ],
    )
    def test_a_payload_that_is_not_a_revision_and_its_time_is_refused(self, payload: dict) -> None:
        with pytest.raises(FixRefused):
            FixSpec.from_options(Kit.options(payload))


class Wire:
    """The two answers ConanCenter's REST API gave, by path; every address the builder asked is kept."""

    def __init__(self) -> None:
        self.asked: list[str] = []

    def __call__(self, url: str, **_: Any) -> dict[str, Any]:
        self.asked.append(url)
        if url.startswith("https://center2.conan.io/v2/conans/search?q=zlib/"):
            return SEARCH
        if url == "https://center2.conan.io/v2/conans/zlib/1.3.1/_/_/latest":
            return LATEST
        raise AssertionError(url)


class TestTheBuilder(Fixtures):
    @pytest.fixture
    def wire(self, monkeypatch: pytest.MonkeyPatch) -> Wire:
        wire = Wire()
        monkeypatch.setattr(RegistryClient, "_fetch", staticmethod(wire))
        return wire

    def test_the_versions_are_what_the_search_answered_asked_of_conancenter_with_no_client(
        self, wire: Wire, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("subprocess.run", lambda *a, **k: pytest.fail("a client was run"))
        found = ConanBuilder().versions("zlib")
        assert sorted(found) == sorted(
            r.partition("/")[2].partition("@")[0] for r in SEARCH["results"]
        )
        assert wire.asked == ["https://center2.conan.io/v2/conans/search?q=zlib/*"]

    def test_the_revision_and_time_are_what_the_remote_answered_for_the_latest_revision(
        self, wire: Wire
    ) -> None:
        builder = ConanBuilder()
        found = builder.versions("zlib")
        assert builder.payload(found, "1.3", "1.3.1") == SHARED["payload"]
        assert wire.asked[-1] == "https://center2.conan.io/v2/conans/zlib/1.3.1/_/_/latest"

    def test_the_time_is_the_seconds_a_lock_records(self) -> None:
        assert ConanBuilder.epoch("2025-12-09T12:51:39.337+0000") == "1765284699.337"
        assert ConanBuilder.epoch("2025-12-09T12:51:39+0000") == "1765284699.0"
        for bad in ("soon", None, 5, "2025-12-09"):
            with pytest.raises(BuildRefused, match="timestamp"):
                ConanBuilder.epoch(bad)

    @pytest.mark.parametrize("name", ["", "Zlib", "z", "../x", "a b", "zlib;rm"])
    def test_a_name_that_is_not_a_conan_package_is_refused_before_anything_is_asked(
        self, wire: Wire, name: str
    ) -> None:
        with pytest.raises(BuildRefused):
            ConanBuilder().versions(name)
        assert wire.asked == []

    @pytest.mark.parametrize(
        "answer",
        [{"revision": "x" * 32, "time": "2025-12-09T12:51:39.337+0000"}, {"time": "x"}, {}],
    )
    def test_an_answer_that_names_no_revision_is_refused(
        self, answer: dict[str, Any], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(RegistryClient, "_fetch", staticmethod(lambda url, **k: answer))
        builder = ConanBuilder()
        builder.package = "zlib"
        with pytest.raises(BuildRefused, match="revision"):
            builder.payload({}, "1.3", "1.3.1")

    def test_a_private_remote_is_read_at_its_own_base_with_its_own_credential_and_never_the_public_reader(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked: list[str] = []

        def read(self: ConanBuilder, url: str, accept: str = "application/json") -> bytes:
            asked.append(url)
            return json.dumps(SEARCH).encode()

        monkeypatch.setattr(ConanBuilder, "read", read)
        monkeypatch.setattr(
            RegistryClient,
            "_fetch",
            staticmethod(lambda *a, **k: pytest.fail("public reader used")),
        )
        registry = PrivateRegistry(
            "https://art.acme.test/artifactory/api/conan/conan", "ACME_TOKEN"
        )
        found = ConanBuilder(registry).versions("zlib")
        assert "1.3.1" in found
        assert asked == [
            "https://art.acme.test/artifactory/api/conan/conan/v2/conans/search?q=zlib/*"
        ]


class TestTheBuildJob(Fixtures):
    def job(self, **over: Any) -> runner.Job:
        options_ = {
            "stage": "versions",
            "ecosystem": "conan",
            "name": "zlib",
            "from_version": "1.3",
            "source": "",
        }
        return runner.Job(
            id="j1",
            lease_id="l1",
            lease_seconds=60,
            target={},
            options={**options_, **over},
            kind="fix",
        )

    CONFIG = runner.RunnerConfig(
        url="https://cloud.example/api",
        token="rt",
        runner_id="r1",
        allowed_hosts=frozenset(),
        make_fixes=True,
    )

    def test_the_versions_stage_reports_them_and_the_payload_stage_the_revision_with_no_token_and_no_client(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(RegistryClient, "_fetch", staticmethod(Wire()))
        monkeypatch.setattr("subprocess.run", lambda *a, **k: pytest.fail("a client was run"))
        out = runner.CloudRunner.execute_build(self.job(), self.CONFIG)
        assert out["status"] == "succeeded" and "1.3.1" in out["built"]["versions"]
        out = runner.CloudRunner.execute_build(
            self.job(stage="payload", to_version="1.3.1"), self.CONFIG
        )
        assert out == {"status": "succeeded", "built": {"payload": SHARED["payload"]}}

    def test_a_version_the_remote_does_not_hold_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(RegistryClient, "_fetch", staticmethod(Wire()))
        out = runner.CloudRunner.execute_build(
            self.job(stage="payload", to_version="9.9"), self.CONFIG
        )
        assert out["status"] == "refused" and "does not hold zlib 9.9" in out["error"]

    def test_a_private_remote_with_no_registry_configured_on_this_runner_is_unsupported_and_says_why(
        self,
    ) -> None:
        out = runner.CloudRunner.execute_build(
            self.job(source="https://art.acme.test"), self.CONFIG
        )
        assert (
            out["status"] == "refused"
            and "art.acme.test" in out["error"]
            and "--registry-token" in out["error"]
        )

    def test_a_runner_that_does_not_make_fixes_refuses(self) -> None:
        config = runner.RunnerConfig(
            url="https://cloud.example/api", token="rt", runner_id="r1", allowed_hosts=frozenset()
        )
        assert runner.CloudRunner.execute_build(self.job(), config)["status"] == "refused"

    def test_the_client_builders_are_one_table_with_conan_in_it(self) -> None:
        assert set(ClientBuilders.TABLE) == {"conan"}
        assert JobRefused
