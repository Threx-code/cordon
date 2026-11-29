"""The runner and the hook record on the answers they rarely get: a lease the cloud refuses or garbles, a heartbeat that fails, a record that is not one (`cloud/runner.py`, `cloud/hook_observation.py`)."""

from __future__ import annotations

import types
from datetime import UTC, datetime
from typing import Any

import pytest

from cordon_scanner.cloud.hook_observation import HookObservation
from cordon_scanner.cloud.runner import CloudRunner
from cordon_scanner.cloud.transport import CloudError


class Kit:
    CONFIG = types.SimpleNamespace(runner_id="r", labels=(), make_fixes=False)
    JOB = types.SimpleNamespace(id="j", lease_id="l")

    @staticmethod
    def answer(monkeypatch: pytest.MonkeyPatch, status: int, body: dict[str, Any]) -> None:
        response = types.SimpleNamespace(status=status, body=body)
        monkeypatch.setattr(CloudRunner, "_post", staticmethod(lambda *a, **k: response))
        monkeypatch.setattr(
            "cordon_scanner.cloud.runner.CloudTransport.error_text",
            staticmethod(lambda response: "why"),
        )


class TestTheRunnerTalkingToTheCloud:
    def test_a_git_credential_needs_a_host_and_a_value(self) -> None:
        with pytest.raises(ValueError, match="host and a value"):
            CloudRunner.git_credential("", "token")

    def test_a_lease_the_cloud_refuses_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        Kit.answer(monkeypatch, 500, {})
        with pytest.raises(CloudError, match="lease request was refused"):
            CloudRunner.lease(Kit.CONFIG)  # type: ignore[arg-type]

    def test_a_leased_job_that_is_missing_fields_is_malformed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.answer(monkeypatch, 200, {})
        with pytest.raises(CloudError, match="malformed"):
            CloudRunner.lease(Kit.CONFIG)  # type: ignore[arg-type]

    def test_a_heartbeat_that_cannot_be_sent_says_the_lease_is_lost(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fail(*args: Any, **kwargs: Any) -> Any:
            raise CloudError("down")

        monkeypatch.setattr(CloudRunner, "_post", staticmethod(fail))
        assert CloudRunner.heartbeat(Kit.CONFIG, Kit.JOB) is False  # type: ignore[arg-type]

    def test_a_result_the_cloud_refuses_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        Kit.answer(monkeypatch, 409, {})
        with pytest.raises(CloudError, match="result was refused"):
            CloudRunner.report(Kit.CONFIG, Kit.JOB, {"status": "done"})  # type: ignore[arg-type]


class TestHookObservations:
    DIGEST = "sha256:" + "a" * 64

    def test_a_tool_name_that_is_not_a_name_is_unknown(self) -> None:
        assert HookObservation.tool_of({"tool_name": "Bash"}) == "Bash"
        assert HookObservation.tool_of({"tool_name": "bad name!"}) == "unknown"
        assert HookObservation.tool_of({}) == "unknown"

    def test_a_record_is_made_of_the_tool_the_subject_and_the_decision(self) -> None:
        decision = types.SimpleNamespace(inputs_digest="sha256:" + "b" * 64)
        record = HookObservation.of(
            {"tool_name": "Read"},
            subject_digest=self.DIGEST,
            decision=decision,  # type: ignore[arg-type]
            clock=datetime(2026, 1, 1, tzinfo=UTC),
        )
        assert record["tool"] == "Read"
        assert record["subject_digest"] == self.DIGEST

    def test_a_subject_that_is_not_a_digest_is_refused(self) -> None:
        with pytest.raises(ValueError, match="sha256 digest"):
            HookObservation.of(
                {},
                subject_digest="nope",
                decision=types.SimpleNamespace(inputs_digest="x"),  # type: ignore[arg-type]
                clock=datetime(2026, 1, 1, tzinfo=UTC),
            )

    def test_what_is_wrong_with_a_record_is_listed(self) -> None:
        assert HookObservation.problems("x") == ["not an object"]
        found = HookObservation.problems({"tool": "bad name!", "extra": "y", "subject_digest": 5})
        assert "unexpected key 'extra'" in found
        assert any(item.startswith("missing key") for item in found)
        assert "'subject_digest' is not a short string" in found
        assert "'tool' is not a name" in found

    def test_calls_are_counted_by_tool_and_subject(self) -> None:
        records = [
            {"tool": "Read", "subject_digest": "d"},
            {"tool": "Read", "subject_digest": "d"},
            {"tool": "Bash", "subject_digest": "d"},
        ]
        assert HookObservation.counts(records) == {("Read", "d"): 2, ("Bash", "d"): 1}
