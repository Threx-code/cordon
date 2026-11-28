"""vcpkg's fix writer and the Runner's baseline reader. The manifests are written to vcpkg's documentation (no real project's
vcpkg.json was captured); the version, scheme and port version are the real database's (zlib 1.3.2, port 3, from the versions
file the platform reads)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud import runner
from cordon_scanner.cloud.fix_facts import FactReaders, FactsRefused
from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

SHARED = json.loads(
    (ROOT / "tests/unit/cloud/fixes/payloads/vcpkg.json").read_text(encoding="utf-8")
)
BASELINE = "c" * 40


class Kit:
    @staticmethod
    def options(payload: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "ecosystem": "vcpkg",
            "name": "zlib",
            "from_version": SHARED["from_version"],
            "to_version": SHARED["to_version"],
            "branch": "cordon/fix-zlib-1.3.2",
            "commit_message": "Bump zlib from 1.3.1 to 1.3.2",
            "payload": SHARED["payload"] if payload is None else payload,
        }

    @staticmethod
    def write(path: Path, document: dict[str, Any]) -> None:
        path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


MANIFEST = {
    "name": "app",
    "builtin-baseline": BASELINE,
    "dependencies": ["zlib", {"name": "fmt", "version>=": "1.3.1"}],
    "overrides": [
        {"name": "zlib", "version": "1.3.1", "port-version": 1},
        {"name": "fmt", "version": "1.3.1"},
    ],
}


class TestTheWriter:
    def test_the_override_moves_with_its_port_version_and_everything_else_stays(
        self, tmp_path: Path
    ) -> None:
        Kit.write(tmp_path / "vcpkg.json", MANIFEST)
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == [
            "vcpkg.json"
        ]
        moved = json.loads((tmp_path / "vcpkg.json").read_text(encoding="utf-8"))
        assert moved["overrides"][0] == {"name": "zlib", "version": "1.3.2", "port-version": 3}
        assert (
            moved["overrides"][1] == MANIFEST["overrides"][1]
            and moved["builtin-baseline"] == BASELINE
        )
        assert moved["dependencies"] == MANIFEST["dependencies"]

    def test_a_port_version_of_zero_leaves_the_key_out(self, tmp_path: Path) -> None:
        Kit.write(tmp_path / "vcpkg.json", MANIFEST)
        DependencyFixer.apply(
            tmp_path, FixSpec.from_options(Kit.options({**SHARED["payload"], "port_version": 0}))
        )
        assert json.loads((tmp_path / "vcpkg.json").read_text(encoding="utf-8"))["overrides"][
            0
        ] == {
            "name": "zlib",
            "version": "1.3.2",
        }

    def test_a_pin_in_another_scheme_than_the_databases_is_refused_not_rewritten(
        self, tmp_path: Path
    ) -> None:
        document = {**MANIFEST, "overrides": [{"name": "zlib", "version-string": "1.3.1"}]}
        Kit.write(tmp_path / "vcpkg.json", document)
        with pytest.raises(FixRefused, match="pinned with version-string"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))

    def test_a_manifest_without_that_override_is_refused(self, tmp_path: Path) -> None:
        Kit.write(tmp_path / "vcpkg.json", {**MANIFEST, "overrides": []})
        with pytest.raises(FixRefused, match=r"overrides zlib at 1\.3\.1"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))

    @pytest.mark.parametrize(
        "payload",
        [
            {"scheme": "nope", "version": "1.3.2", "port_version": 0},
            {"scheme": "version", "version": "9", "port_version": 0},
            {"scheme": "version", "version": "1.3.2", "port_version": -1},
            {"scheme": "version", "version": "1.3.2", "port_version": "3"},
        ],
    )
    def test_a_payload_that_is_not_the_move_is_refused(self, payload: dict) -> None:
        with pytest.raises(FixRefused):
            FixSpec.from_options(Kit.options(payload))


class TestTheBaselineReader:
    def read(self, tmp_path: Path) -> dict[str, Any]:
        return FactReaders.TABLE["vcpkg"]().read(tmp_path, "zlib", "1.3.1")

    def test_the_manifests_builtin_baseline_is_the_fact(self, tmp_path: Path) -> None:
        Kit.write(tmp_path / "vcpkg.json", MANIFEST)
        assert self.read(tmp_path) == {"baseline": BASELINE}

    def test_a_default_registry_baseline_in_the_configuration_file_is_read_when_the_manifest_has_none(
        self, tmp_path: Path
    ) -> None:
        Kit.write(
            tmp_path / "vcpkg.json", {k: v for k, v in MANIFEST.items() if k != "builtin-baseline"}
        )
        Kit.write(
            tmp_path / "vcpkg-configuration.json",
            {"default-registry": {"kind": "git", "baseline": "d" * 40}},
        )
        assert self.read(tmp_path) == {"baseline": "d" * 40}

    def test_an_override_with_no_baseline_anywhere_is_refused(self, tmp_path: Path) -> None:
        Kit.write(
            tmp_path / "vcpkg.json", {k: v for k, v in MANIFEST.items() if k != "builtin-baseline"}
        )
        with pytest.raises(FactsRefused, match="names no baseline commit"):
            self.read(tmp_path)

    def test_two_manifests_that_override_the_port_under_different_baselines_are_refused(
        self, tmp_path: Path
    ) -> None:
        Kit.write(tmp_path / "vcpkg.json", MANIFEST)
        (tmp_path / "sub").mkdir()
        Kit.write(tmp_path / "sub" / "vcpkg.json", {**MANIFEST, "builtin-baseline": "e" * 40})
        with pytest.raises(FactsRefused, match="different baselines"):
            self.read(tmp_path)

    def test_a_baseline_that_is_not_a_commit_is_not_taken(self, tmp_path: Path) -> None:
        Kit.write(tmp_path / "vcpkg.json", {**MANIFEST, "builtin-baseline": "main"})
        with pytest.raises(FactsRefused, match="no baseline commit"):
            self.read(tmp_path)

    def test_no_override_means_no_fact(self, tmp_path: Path) -> None:
        Kit.write(tmp_path / "vcpkg.json", {**MANIFEST, "overrides": []})
        with pytest.raises(FactsRefused, match=r"overrides zlib at 1\.3\.1"):
            self.read(tmp_path)


class TestTheFactsJob:
    @pytest.fixture(autouse=True)
    def heartbeat(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(runner.CloudRunner, "heartbeat", staticmethod(lambda *a, **k: True))

    def job(self, **over: Any) -> Any:
        options_ = {
            "stage": "facts",
            "ecosystem": "vcpkg",
            "name": "zlib",
            "from_version": "1.3.1",
            "source": "",
            **over,
        }
        return runner.Job(
            id="j1",
            lease_id="l1",
            lease_seconds=60,
            target={"type": "git", "url": "https://github.com/acme/app", "token": "ghs_read"},
            options=options_,
            kind="fix",
        )

    def config(self, tmp_path: Path) -> Any:
        return runner.RunnerConfig(
            url="https://cloud.example/api", token="rt", runner_id="r1", allowed_hosts=frozenset({"github.com"}),
            work_dir=tmp_path, make_fixes=True,
        )  # fmt: skip

    def clone(self, document: dict[str, Any]):
        def fetch(target: dict, config: Any, workspace: Path) -> Path:
            Kit.write(workspace / "vcpkg.json", document)
            return workspace

        return {"git": fetch}

    def test_the_job_clones_reads_and_reports_the_baseline_and_pushes_nothing(
        self, tmp_path: Path
    ) -> None:
        out = runner.CloudRunner.execute_fix(
            self.job(),
            self.config(tmp_path),
            fetchers=self.clone(MANIFEST),
            run=lambda *a, **k: pytest.fail("git ran"),
        )
        assert out == {"status": "succeeded", "built": {"facts": {"baseline": BASELINE}}}

    def test_an_ecosystem_with_no_reader_or_a_runner_without_fixes_refuses(
        self, tmp_path: Path
    ) -> None:
        out = runner.CloudRunner.execute_fix(
            self.job(ecosystem="npm"), self.config(tmp_path), fetchers=self.clone(MANIFEST)
        )
        assert out["status"] == "refused" and "reads facts for nix, vcpkg" in out["error"]

    def test_a_repository_that_says_nothing_is_a_refusal_with_the_reason(
        self, tmp_path: Path
    ) -> None:
        out = runner.CloudRunner.execute_fix(
            self.job(), self.config(tmp_path), fetchers=self.clone({**MANIFEST, "overrides": []})
        )
        assert out["status"] == "refused" and "overrides zlib" in out["error"]
