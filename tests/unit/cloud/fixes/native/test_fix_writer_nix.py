"""Nix's fix writer and the Runner's ref reader, on the real flake.lock of numtide/flake-utils (its `systems` input is
nix-systems/default). The lock is moved from a commit that is not the real one to the real one, whose hash and time the
platform computed from the commit's captured tarball and which are the lock's own."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud import runner
from cordon_scanner.cloud.fix_facts import FactReaders, FactsRefused
from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

FIXES = ROOT / "tests" / "unit" / "cloud" / "fixes"
SHARED = json.loads((FIXES / "payloads" / "nix.json").read_text(encoding="utf-8"))
REAL = json.loads(
    (FIXES / "fix_captures" / "nix-flake-utils-flake.lock").read_text(encoding="utf-8")
)
OLD = "a" * 40
OLD_HASH = "sha256-" + "A" * 43 + "="


class Kit:
    @staticmethod
    def options(payload: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "ecosystem": "nix",
            "name": SHARED["name"],
            "from_version": OLD,
            "to_version": SHARED["to_version"],
            "branch": "cordon/fix-systems",
            "commit_message": "Bump nix-systems/default",
            "payload": SHARED["payload"] if payload is None else payload,
        }

    @staticmethod
    def lock(tmp_path: Path, **original: Any) -> Path:
        """The real lock with the `systems` input at an older commit (and, when asked, with a ref on its `original`)."""
        document = json.loads(json.dumps(REAL))
        node = document["nodes"]["systems"]
        node["locked"].update(rev=OLD, narHash=OLD_HASH, lastModified=1)
        node["original"].update(original)
        path = tmp_path / "flake.lock"
        path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        return path


class TestTheWriter:
    def test_the_locked_commit_hash_and_time_become_the_real_locks_and_nothing_else_changes(
        self, tmp_path: Path
    ) -> None:
        path = Kit.lock(tmp_path)
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == [
            "flake.lock"
        ]
        assert json.loads(path.read_text(encoding="utf-8")) == REAL
        assert path.read_text(encoding="utf-8") == (
            FIXES / "fix_captures" / "nix-flake-utils-flake.lock"
        ).read_text(encoding="utf-8")

    def test_a_lock_that_does_not_hold_the_input_at_that_commit_is_refused(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "flake.lock").write_text(json.dumps(REAL), encoding="utf-8")
        with pytest.raises(FixRefused, match=r"locks nix-systems/default at"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))

    def test_an_input_whose_original_names_a_commit_is_left_to_the_author(
        self, tmp_path: Path
    ) -> None:
        Kit.lock(tmp_path, rev=OLD)
        with pytest.raises(FixRefused, match=r"pinned to a commit in flake\.nix"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))

    @pytest.mark.parametrize(
        "payload",
        [
            {**SHARED["payload"], "rev": "b" * 40},
            {**SHARED["payload"], "nar_hash": "sha256-x"},
            {**SHARED["payload"], "last_modified": "1"},
            {**SHARED["payload"], "last_modified": 0},
        ],
    )
    def test_a_payload_that_is_not_the_move_is_refused(self, payload: dict) -> None:
        with pytest.raises(FixRefused):
            FixSpec.from_options(Kit.options(payload))


class TestTheRefReader:
    def read(self, tmp_path: Path) -> dict[str, Any]:
        return FactReaders.TABLE["nix"]().read(tmp_path, SHARED["name"], OLD)

    def test_an_input_that_names_no_ref_reports_the_empty_ref(
        self, tmp_path: Path
    ) -> None:
        Kit.lock(tmp_path)
        assert self.read(tmp_path) == {
            "type": "github",
            "ref": "",
            "nar_hash": OLD_HASH,
        }

    def test_a_branch_or_tag_ref_is_reported_as_written(self, tmp_path: Path) -> None:
        Kit.lock(tmp_path, ref="v1.2.0")
        assert self.read(tmp_path) == {
            "type": "github",
            "ref": "v1.2.0",
            "nar_hash": OLD_HASH,
        }

    def test_no_such_input_at_that_commit_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "flake.lock").write_text(json.dumps(REAL), encoding="utf-8")
        with pytest.raises(FactsRefused, match=r"locks nix-systems/default"):
            self.read(tmp_path)

    def test_the_same_input_under_two_refs_is_refused_rather_than_guessed(
        self, tmp_path: Path
    ) -> None:
        path = Kit.lock(tmp_path, ref="main")
        document = json.loads(path.read_text(encoding="utf-8"))
        document["nodes"]["systems_2"] = json.loads(
            json.dumps(document["nodes"]["systems"])
        )
        document["nodes"]["systems_2"]["original"]["ref"] = "other"
        path.write_text(json.dumps(document), encoding="utf-8")
        with pytest.raises(FactsRefused, match="different refs"):
            self.read(tmp_path)


class TestTheFactsJob:
    @pytest.fixture(autouse=True)
    def heartbeat(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            runner.CloudRunner, "heartbeat", staticmethod(lambda *a, **k: True)
        )

    def test_the_job_clones_reads_and_reports_the_ref(self, tmp_path: Path) -> None:
        job = runner.Job(
            id="j1",
            lease_id="l1",
            lease_seconds=60,
            target={
                "type": "git",
                "url": "https://github.com/acme/app",
                "token": "ghs_read",
            },
            options={
                "stage": "facts",
                "ecosystem": "nix",
                "name": SHARED["name"],
                "from_version": OLD,
                "source": "",
            },
            kind="fix",
        )
        config = runner.RunnerConfig(
            url="https://cloud.example/api", token="rt", runner_id="r1",
            allowed_hosts=frozenset({"github.com"}), work_dir=tmp_path, make_fixes=True,
        )  # fmt: skip

        def fetch(target: dict, config: Any, workspace: Path) -> Path:
            Kit.lock(workspace, ref="main")
            return workspace

        out = runner.CloudRunner.execute_fix(job, config, fetchers={"git": fetch})
        assert out == {
            "status": "succeeded",
            "built": {"facts": {"type": "github", "ref": "main", "nar_hash": OLD_HASH}},
        }


class TestGitLabAndSourcehutInputs:
    """A lock written by Nix 2.24.10 itself (`nix flake lock`, two `flake = false` inputs: gitlab-org/cli on GitLab and
    ~sircmpwn/scdoc on sourcehut). Each input is moved from a commit that is not the real one to the real one, whose hash
    and time are the lock's own (the platform proves them from each host's archive)."""

    REAL = json.loads(
        (FIXES / "fix_captures" / "nix-gitlab-sourcehut-flake.lock").read_text(
            encoding="utf-8"
        )
    )

    @pytest.mark.parametrize("key", ["glab", "scdoc"])
    def test_the_input_moves_and_the_written_lock_is_the_real_one(
        self, tmp_path: Path, key: str
    ) -> None:
        locked = self.REAL["nodes"][key]["locked"]
        name = f"{locked['owner']}/{locked['repo']}".lower()
        document = json.loads(json.dumps(self.REAL))
        document["nodes"][key]["locked"].update(
            rev=OLD, narHash=OLD_HASH, lastModified=1
        )
        (tmp_path / "flake.lock").write_text(
            json.dumps(document, indent=2) + "\n", encoding="utf-8"
        )
        wanted = {
            **Kit.options(),
            "name": name,
            "to_version": locked["rev"],
            "payload": {
                "rev": locked["rev"],
                "nar_hash": locked["narHash"],
                "last_modified": locked["lastModified"],
            },
        }
        # the other input stays as the real lock has it
        other = "scdoc" if key == "glab" else "glab"
        document["nodes"][other] = self.REAL["nodes"][other]
        (tmp_path / "flake.lock").write_text(
            json.dumps(document, indent=2) + "\n", encoding="utf-8"
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(wanted))
        assert (
            json.loads((tmp_path / "flake.lock").read_text(encoding="utf-8"))["nodes"][
                key
            ]
            == self.REAL["nodes"][key]
        )

    @pytest.mark.parametrize(
        ("key", "kind"), [("glab", "gitlab"), ("scdoc", "sourcehut")]
    )
    def test_the_refs_reader_reports_the_hosts_type(
        self, tmp_path: Path, key: str, kind: str
    ) -> None:
        locked = self.REAL["nodes"][key]["locked"]
        (tmp_path / "flake.lock").write_text(json.dumps(self.REAL), encoding="utf-8")
        found = FactReaders.TABLE["nix"]().read(
            tmp_path, f"{locked['owner']}/{locked['repo']}", locked["rev"]
        )
        assert found == {"type": kind, "ref": "", "nar_hash": locked["narHash"]}
