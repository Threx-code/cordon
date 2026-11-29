"""The cloud runner at its edges: the opener it builds, a job that asks for registry lookups, a fix build that fails in each way, a
build against the one registry on a private host, and a serving loop that stops on a signal, cannot lease, or cannot report."""

from __future__ import annotations

import json
import signal
import types
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud import CloudError, runner
from cordon_scanner.cloud.fix_builders import ClientBuilders

API = "https://api.cordon.test"


class Plane:
    """A control plane that answers each path from a table of (status, body)."""

    def __init__(self, answers: dict[str, tuple[int, bytes]]) -> None:
        self.answers = answers
        self.calls: list[str] = []

    def __call__(self, method: str, url: str, *, body: Any, headers: Any) -> tuple[int, bytes]:
        path = url.removeprefix(API)
        self.calls.append(path)
        for ending, answer in self.answers.items():
            if path.endswith(ending):
                return answer
        return 404, b"{}"


class Built:
    @staticmethod
    def config(tmp_path: Path, **keywords: Any) -> runner.RunnerConfig:
        return runner.RunnerConfig(
            url=API,
            token="rt",
            runner_id="r1",
            allowed_hosts=frozenset({"github.com"}),
            work_dir=tmp_path,
            poll_seconds=0,
            **keywords,
        )

    @staticmethod
    def job(**options: Any) -> runner.Job:
        return runner.Job(
            "j1", "l1", 3.0, {"type": "git", "url": "https://github.com/a/b"}, options
        )

    @staticmethod
    def leased() -> bytes:
        return json.dumps(
            {
                "job_id": "j1",
                "lease_id": "l1",
                "lease_expires_in": 300,
                "target": {"type": "git", "url": "https://github.com/x/y"},
                "options": {},
            }
        ).encode()


class TestTheOpener:
    def test_it_is_one_that_follows_only_checked_redirects(self, tmp_path: Path) -> None:
        opener = runner.CheckedRedirects.opener(Built.config(tmp_path))
        assert any(isinstance(h, runner.CheckedRedirects) for h in opener.handlers)


class TestAJobThatAsksForLookups:
    def test_a_runner_that_allows_it_scans_online(self, tmp_path: Path) -> None:
        config = Built.config(tmp_path, allow_online=True)
        scan_config = runner.CloudRunner._scan_config(Built.job(online=True), config, tmp_path)
        assert scan_config.offline is False

    def test_a_runner_that_does_not_scans_offline(self, tmp_path: Path) -> None:
        scan_config = runner.CloudRunner._scan_config(
            Built.job(online=True), Built.config(tmp_path), tmp_path
        )
        assert scan_config.offline is True


class TestAFixBuild:
    @pytest.mark.parametrize(
        ("failure", "said"),
        [
            (CloudError("the cloud refused"), "the cloud refused"),
            (RuntimeError("boom"), "RuntimeError while building the fix"),
        ],
    )
    def test_a_failure_is_said_and_never_raised(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, failure: Exception, said: str
    ) -> None:
        def build(job: Any, config: Any) -> Any:
            raise failure

        monkeypatch.setattr(runner.CloudRunner, "_build_with_client", staticmethod(build))
        config = Built.config(tmp_path, make_fixes=True)
        outcome = runner.CloudRunner.execute_build(Built.job(ecosystem="conan"), config)
        assert outcome["status"] == "failed" and said in outcome["error"]

    def test_the_one_registry_on_a_private_host_is_the_one_used(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        seen: list[Any] = []

        class Builder:
            source = ""

            def __init__(self, registry: Any) -> None:
                seen.append(registry)

            def versions(self, name: str) -> dict[str, str]:
                return {"1.0": ""}

        monkeypatch.setitem(ClientBuilders.TABLE, "conan", Builder)
        registry = types.SimpleNamespace(host="private.example")
        config = Built.config(tmp_path, make_fixes=True, registries=(registry,))
        job = Built.job(
            ecosystem="conan", source="https://private.example/api", name="p", stage="versions"
        )
        outcome = runner.CloudRunner.execute_build(job, config)
        assert outcome["built"] == {"versions": ["1.0"]} and seen == [registry]


class TestTheServingLoop:
    def test_a_signal_while_idle_stops_the_loop_without_a_job(self, tmp_path: Path) -> None:
        plane = Plane({"/lease": (204, b"")})
        log: list[str] = []
        handled = runner.CloudRunner.serve(
            Built.config(tmp_path),
            transport=plane,
            sleep=lambda seconds: signal.raise_signal(signal.SIGTERM),
            log=log.append,
        )
        assert handled == 0 and log == ["stopping after the current job"]

    def test_a_lease_that_fails_is_said_and_a_single_run_ends(self, tmp_path: Path) -> None:
        plane = Plane({"/lease": (500, b"{}")})
        log: list[str] = []
        handled = runner.CloudRunner.serve(
            Built.config(tmp_path), once=True, transport=plane, sleep=lambda s: None, log=log.append
        )
        assert handled == 0 and log[0].startswith("lease failed")

    def test_a_result_the_cloud_refuses_is_said_and_the_job_still_counts(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        plane = Plane({"/lease": (200, Built.leased()), "/result": (500, b"{}")})
        monkeypatch.setattr(
            runner.CloudRunner,
            "execute",
            staticmethod(lambda job, config, **k: {"status": "succeeded"}),
        )
        log: list[str] = []
        handled = runner.CloudRunner.serve(
            Built.config(tmp_path), once=True, transport=plane, sleep=lambda s: None, log=log.append
        )
        assert handled == 1 and any("could not be reported" in line for line in log)


class TestTheHeartbeat:
    def test_a_lease_the_cloud_took_back_is_marked_lost(self, tmp_path: Path) -> None:
        plane = Plane({"/heartbeat": (410, b"{}")})
        with runner._Heartbeat(Built.config(tmp_path), Built.job(), plane) as beat:
            assert beat.lost.wait(5.0) is True
