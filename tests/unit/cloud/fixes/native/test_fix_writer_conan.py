"""Conan's fix writer and the Runner's conan-client builder. The lock (conan.lock) and conanfile.txt are a real project's,
and the lock was produced by the real Conan 2.9.3 client in a container (`conan lock create`); the revision and timestamp
of zlib/1.3.1 are what the same client printed for `conan list "zlib/1.3.1#latest" -r conancenter --format=json`, and
the versions are its `conan search "zlib/*" -r conancenter --format=json`. The project is moved from zlib/1.3 to the
real lock's own zlib/1.3.1, so the written files are the real ones; `conan remote list` is the same client's
answer on a fresh install."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner.cloud import JobRefused, runner
from cordon_scanner.cloud.fix_builders import BuildRefused, ClientBuilders
from cordon_scanner.cloud.fix_builders.conan import ConanBuilder, ConanClient
from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

FIXES = ROOT / "tests" / "unit" / "cloud" / "fixes"
CAPTURED = FIXES / "fix_captures"
SHARED = json.loads((FIXES / "payloads" / "conan.json").read_text(encoding="utf-8"))
SEARCH = json.loads((CAPTURED / "conancenter-search-zlib.json").read_text(encoding="utf-8"))
LISTED = json.loads(
    (CAPTURED / "conancenter-list-zlib-1.3.1-latest.json").read_text(encoding="utf-8")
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


class FakeClient:
    """`ConanClient.run` standing for the client: what it printed for each command."""

    REMOTES: ClassVar[list[dict[str, Any]]] = json.loads(
        (CAPTURED / "conan-remote-list.json").read_text(encoding="utf-8")
    )

    def __init__(self, remotes: Any = None) -> None:
        self.remotes = self.REMOTES if remotes is None else remotes
        self.asked: list[tuple[str, ...]] = []

    def __call__(self, *arguments: str) -> Any:
        self.asked.append(arguments)
        if arguments[:2] == ("remote", "list"):
            return self.remotes
        if arguments[0] == "search":
            return {arguments[-1]: SEARCH["conancenter"]}
        if arguments[0] == "list":
            return {arguments[-1]: LISTED["conancenter"]}
        raise AssertionError(arguments)


class TestTheClientBuilder(Fixtures):
    @pytest.fixture
    def client(self, monkeypatch: pytest.MonkeyPatch) -> FakeClient:
        fake = FakeClient()
        monkeypatch.setattr(ConanClient, "run", classmethod(lambda cls, *a: fake(*a)))
        return fake

    def test_the_versions_are_what_the_client_printed_for_the_search_and_ask_the_public_remote_by_default(
        self, client: FakeClient
    ) -> None:
        found = ConanBuilder("").versions("zlib")
        assert sorted(found) == sorted(r.partition("/")[2] for r in SEARCH["conancenter"])
        assert ("search", "zlib/*", "-r", "conancenter") in client.asked

    def test_the_revision_and_time_are_what_the_client_printed_for_the_latest_revision(
        self, client: FakeClient
    ) -> None:
        builder = ConanBuilder("")
        found = builder.versions("zlib")
        assert builder.payload(found, "1.3", "1.3.1") == SHARED["payload"]
        assert ("list", "zlib/1.3.1#latest", "-r", "conancenter") in client.asked

    def test_a_private_remote_is_the_one_configured_at_the_sources_host(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = FakeClient(
            [{"name": "acme", "url": "https://art.acme.test/artifactory/api/conan/conan"}]
        )
        monkeypatch.setattr(ConanClient, "run", classmethod(lambda cls, *a: fake(*a)))
        ConanBuilder("https://art.acme.test").versions("zlib")
        assert ("search", "zlib/*", "-r", "acme") in fake.asked

    def test_no_remote_or_two_remotes_at_the_sources_host_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for remotes in (
            [],
            [{"name": "a", "url": "https://x.test/1"}, {"name": "b", "url": "https://x.test/2"}],
        ):
            fake = FakeClient(remotes)
            monkeypatch.setattr(ConanClient, "run", classmethod(lambda cls, *a, f=fake: f(*a)))
            with pytest.raises(BuildRefused, match=r"exactly one remote on x\.test"):
                ConanBuilder("https://x.test").versions("zlib")

    @pytest.mark.parametrize("name", ["", "Zlib", "z", "../x", "a b", "zlib;rm"])
    def test_a_name_that_is_not_a_conan_package_is_refused_before_the_client_runs(
        self, client: FakeClient, name: str
    ) -> None:
        with pytest.raises(BuildRefused):
            ConanBuilder("").versions(name)
        assert client.asked == []

    def test_a_remote_that_names_more_than_one_latest_revision_is_refused(
        self, client: FakeClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        builder = ConanBuilder("")
        found = builder.versions("zlib")
        doubled = json.loads(json.dumps(LISTED))
        doubled["conancenter"]["zlib/1.3.1"]["revisions"]["f" * 32] = {"timestamp": 1.0}
        monkeypatch.setattr(ConanClient, "run", classmethod(lambda cls, *a: doubled))
        with pytest.raises(BuildRefused, match="one latest revision"):
            builder.payload(found, "1.3", "1.3.1")

    def test_the_client_that_fails_or_prints_no_json_is_a_refusal_never_a_crash(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class Done:
            returncode, stdout = 0, b"not json"

        monkeypatch.setattr("subprocess.run", lambda *a, **k: Done())
        with pytest.raises(BuildRefused, match="not JSON"):
            ConanClient.run("search", "x/*")
        Done.returncode = 1
        with pytest.raises(BuildRefused, match="could not read the remote"):
            ConanClient.run("search", "x/*")

        def missing(*a: Any, **k: Any) -> None:
            raise FileNotFoundError

        monkeypatch.setattr("subprocess.run", missing)
        with pytest.raises(BuildRefused, match="could not be run"):
            ConanClient.run("search", "x/*")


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

    def test_the_versions_stage_reports_them_and_the_payload_stage_the_revision_with_no_token_and_no_registry_flag(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = FakeClient()
        monkeypatch.setattr(ConanClient, "run", classmethod(lambda cls, *a: fake(*a)))
        out = runner.CloudRunner.execute_build(self.job(), self.CONFIG)
        assert out["status"] == "succeeded" and "1.3.1" in out["built"]["versions"]
        out = runner.CloudRunner.execute_build(
            self.job(stage="payload", to_version="1.3.1"), self.CONFIG
        )
        assert out == {"status": "succeeded", "built": {"payload": SHARED["payload"]}}

    def test_a_version_the_remote_does_not_hold_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = FakeClient()
        monkeypatch.setattr(ConanClient, "run", classmethod(lambda cls, *a: fake(*a)))
        out = runner.CloudRunner.execute_build(
            self.job(stage="payload", to_version="9.9"), self.CONFIG
        )
        assert out["status"] == "refused" and "does not hold zlib 9.9" in out["error"]

    def test_a_runner_that_does_not_make_fixes_refuses(self) -> None:
        config = runner.RunnerConfig(
            url="https://cloud.example/api", token="rt", runner_id="r1", allowed_hosts=frozenset()
        )
        assert runner.CloudRunner.execute_build(self.job(), config)["status"] == "refused"

    def test_the_client_builders_are_one_table_with_conan_in_it(self) -> None:
        assert set(ClientBuilders.TABLE) == {"conan"}
        assert JobRefused
