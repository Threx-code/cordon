"""Secrets in git history and their issuers' checks (`detect/secrets/history.py`) at the edges: what of a historical blob is read, how a
credential is placed and a partial pass described, how each issuer is asked, and when a value is withheld from every issuer. Credentials
are made-up text and no request leaves the test."""

from __future__ import annotations

import base64
import io
import tarfile
import urllib.error
import urllib.request
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, ClassVar

import pytest

from cordon_scanner.detect.secrets import history as history_module
from cordon_scanner.detect.secrets.history import (
    HistorySecretScan,
    SecretLiveness,
    SecretValues,
)
from cordon_scanner.detect.secrets.patterns import PROVIDER_PATTERNS
from cordon_scanner.detect.secrets.secrets import LIVE_RULE, REVOKED_RULE, UNCHECKED_RULE
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.models import Category, Evidence, Finding, Severity
from cordon_scanner.foundation.results import OperationalFinding

GITHUB = "SECRET.GITHUB.TOKEN.001"


#: A root no test may touch: nothing exists there, so nothing can be removed, changed or written.
NOWHERE = Path("/nonexistent/cordon-test-root")


class Made:
    @staticmethod
    def finding(rule: str = GITHUB, match_hash: str = "h1", path: str = "a.txt") -> Finding:
        found = OperationalFinding.build(
            path=path,
            rule_id=rule,
            message="a credential",
            remediation="rotate",
            category=Category.SUSPICIOUS,
        )
        return replace(found, evidence=replace(found.evidence, match_hash=match_hash))

    @staticmethod
    def scan() -> HistorySecretScan:
        return HistorySecretScan(Path(), Config.default(), None)


class TestWhatOfAHistoricalBlobIsRead:
    def test_media_is_never_read(self) -> None:
        assert Made.scan()._readable("logo.PNG", b"\x89PNG\r\n\x1a\n\x00") == []

    def test_text_is_read_as_it_is(self) -> None:
        assert Made.scan()._readable("a.txt", b"token = abc\n") == [
            ("a.txt", b"token = abc\n", False)
        ]

    def test_a_binary_is_read_as_its_printable_strings(self) -> None:
        data = b"\x00\x01\x02" + b"ghp_" + b"A" * 36 + b"\x00\x03\x04"
        ((name, payload, from_binary),) = Made.scan()._readable("db.sqlite", data)
        assert (name, from_binary) == ("db.sqlite", True)
        assert b"ghp_" in payload and b"\x00" not in payload

    def test_an_archive_is_opened_and_each_member_named_after_it(self) -> None:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
            for member, payload in (("notes.txt", b"hello\n"), ("pic.png", b"\x89PNG\x00")):
                info = tarfile.TarInfo(member)
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
        found = Made.scan()._readable("bundle.tgz", buffer.getvalue())
        assert [(name, from_binary) for name, _, from_binary in found] == [
            ("bundle.tgz!notes.txt", False)
        ]

    def test_an_archive_that_will_not_open_is_read_as_the_bytes_it_is(self) -> None:
        found = Made.scan()._readable("broken.zip", b"PK\x03\x04not really a zip")
        assert [name for name, _, _ in found] == ["broken.zip"]


class TestPlacingAFinding:
    def test_the_commit_and_date_are_named_and_the_finding_carries_no_fingerprint(self) -> None:
        history = SimpleNamespace(
            introduced_by=lambda object_id: ("abcdef0123456789", "2026-01-02T03:04:05Z")
        )
        placed = HistorySecretScan._place(history, Made.finding(), "obj")
        assert "introduced in commit abcdef012345 (2026-01-02)" in placed.message
        assert placed.location.symbol == "history:abcdef012345"
        assert placed.fingerprint != Made.finding().fingerprint

    def test_a_blob_no_commit_claims_is_unknown_and_has_no_date(self) -> None:
        history = SimpleNamespace(introduced_by=lambda object_id: None)
        placed = HistorySecretScan._place(history, Made.finding(), "obj")
        assert "introduced in commit unknown." in placed.message
        assert placed.location.symbol == "history:unknown"

    def test_a_commit_with_no_date_names_no_date(self) -> None:
        history = SimpleNamespace(introduced_by=lambda object_id: ("abcdef0123456789", ""))
        assert (
            "commit abcdef012345." in HistorySecretScan._place(history, Made.finding(), "o").message
        )


class TestDescribingAPartialPass:
    @staticmethod
    def coverage(**fields: int | bool) -> Any:
        base = {
            "skipped_over_ceiling": 0,
            "skipped_large": 0,
            "stopped_for_time": False,
            "read": 5,
            "considered": 9,
        }
        return SimpleNamespace(**{**base, **fields})

    def test_each_reason_is_named(self) -> None:
        found = HistorySecretScan._incomplete(
            self.coverage(skipped_over_ceiling=2, skipped_large=1, stopped_for_time=True)
        )
        assert found.degrades_coverage is True
        assert found.location.path == ".git"
        assert "Read 5 of 9 historical blob(s)" in found.message
        assert "2 blob(s) past the 7-blob ceiling" in found.message
        assert "1 blob(s) over the size limit" in found.message
        assert "the rest after the time budget ran out" in found.message

    def test_a_pass_stopped_only_by_the_ceiling_names_only_that(self) -> None:
        found = HistorySecretScan._incomplete(self.coverage(skipped_over_ceiling=4))
        assert "4 blob(s) past the 5-blob ceiling" in found.message
        assert "size limit" not in found.message and "time budget" not in found.message

    def test_only_the_reasons_that_hold_are_named(self) -> None:
        found = HistorySecretScan._incomplete(self.coverage(skipped_large=3))
        assert "3 blob(s) over the size limit" in found.message
        assert "ceiling" not in found.message and "time budget" not in found.message


class FakeBlob:
    def __init__(self, path: str, data: bytes, object_id: str) -> None:
        self.path, self.data, self.object_id = path, data, object_id


class FakeHistory:
    BLOBS: ClassVar[list[FakeBlob]] = []

    def __init__(self, repository: Any) -> None:
        self.coverage = SimpleNamespace(complete=True)

    def blobs(self) -> list[FakeBlob]:
        return list(self.BLOBS)

    def introduced_by(self, object_id: str) -> tuple[str, str] | None:
        return (f"{object_id}-commit-id", "2026-03-04T00:00:00Z")


class TestWhichFindingsOfABlobAreKept:
    def test_a_binary_keeps_only_a_credential_with_a_providers_own_shape(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        provider = PROVIDER_PATTERNS[0].rule_id
        FakeHistory.BLOBS = [
            FakeBlob("a.txt", b"text", "o1"),
            FakeBlob("b.bin", b"\x00\x01printable run here\x00", "o2"),
        ]

        def findings(detector: Any, unit: Any, ctx: Any) -> list[Finding]:
            return [
                Made.finding("OPERATIONAL.NOTE.001", unit.path),
                Made.finding("SECRET.GENERIC.ENTROPY.001", unit.path),
                Made.finding(provider, unit.path),
            ]

        from cordon_scanner.detect import base
        from cordon_scanner.sources import git as git_module
        from cordon_scanner.sources import history as sources_history

        monkeypatch.setattr(base.DetectorRun, "findings", staticmethod(findings))
        monkeypatch.setattr(sources_history, "GitHistory", FakeHistory)
        monkeypatch.setattr(
            git_module.GitRepository,
            "discover",
            staticmethod(lambda root: SimpleNamespace(root=tmp_path)),
        )
        monkeypatch.setattr(git_module.GitRepository, "__init__", lambda self, root: None)
        found = HistorySecretScan(tmp_path, Config.default(), None).run()
        assert sorted((f.rule_id, f.evidence.match_hash) for f in found) == sorted(
            [("SECRET.GENERIC.ENTROPY.001", "a.txt"), (provider, "a.txt"), (provider, "b.bin")]
        )
        assert all("introduced in commit o" in f.message for f in found)


class FakeOpener:
    """The opener `urllib.request.build_opener` makes: answers a status and a body, or raises."""

    def __init__(
        self, status: int = 200, body: bytes = b"{}", failure: BaseException | None = None
    ) -> None:
        self.status, self.body, self.failure = status, body, failure
        self.requests: list[urllib.request.Request] = []

    def open(self, request: urllib.request.Request, timeout: float | None = None) -> Any:
        self.requests.append(request)
        if self.failure is not None:
            raise self.failure
        outer = self

        class Response:
            status = outer.status

            def __enter__(self) -> Any:
                return self

            def __exit__(self, *exc: object) -> None:
                return None

            def read(self, size: int = -1) -> bytes:
                return outer.body

        return Response()


class TestAskingAnIssuer:
    def test_the_request_goes_to_the_issuer_with_the_credential_in_its_own_header(self) -> None:
        issuers = SecretLiveness.issuers()
        for rule, host in [
            (GITHUB, "api.github.com"),
            ("SECRET.GITLAB.TOKEN.001", "gitlab.com"),
            ("SECRET.SLACK.TOKEN.001", "slack.com"),
            ("SECRET.SLACK.APP_TOKEN.001", "slack.com"),
            ("SECRET.NPM.TOKEN.001", "registry.npmjs.org"),
            ("SECRET.OPENAI.KEY.001", "api.openai.com"),
            ("SECRET.ANTHROPIC.KEY.001", "api.anthropic.com"),
            ("SECRET.STRIPE.KEY.001", "api.stripe.com"),
        ]:
            request = issuers[rule].request("MADE-UP-VALUE")
            assert issuers[rule].host == host
            assert request.full_url.startswith(f"https://{host}/")
            sent = "".join(f"{k}:{v}" for k, v in request.header_items())
            encoded = base64.b64encode(b"MADE-UP-VALUE:").decode()
            assert "MADE-UP-VALUE" in sent or encoded in sent

    def test_slack_is_asked_with_a_post_and_the_others_with_a_get(self) -> None:
        issuers = SecretLiveness.issuers()
        assert issuers["SECRET.SLACK.TOKEN.001"].request("x").get_method() == "POST"
        assert issuers[GITHUB].request("x").get_method() == "GET"

    @pytest.mark.parametrize(
        ("rule", "status", "verdict"),
        [
            (GITHUB, 200, True), (GITHUB, 401, False), (GITHUB, 500, None),
            ("SECRET.NPM.TOKEN.001", 403, False), ("SECRET.GITLAB.TOKEN.001", 401, False),
            ("SECRET.OPENAI.KEY.001", 200, True), ("SECRET.ANTHROPIC.KEY.001", 404, None),
            ("SECRET.STRIPE.KEY.001", 401, False),
        ],
    )  # fmt: skip
    def test_each_issuers_answer_is_read_by_its_status(
        self, rule: str, status: int, verdict: Any
    ) -> None:
        assert SecretLiveness.issuers()[rule].accepted(status, b"") is verdict

    @pytest.mark.parametrize(
        ("body", "verdict"),
        [
            (b'{"ok": true}', True),
            (b'{"ok": false, "error": "invalid_auth"}', False),
            (b'{"ok": false, "error": "token_revoked"}', False),
            (b'{"ok": false, "error": "ratelimited"}', None),
            (b"[]", None),
            (b"not json", None),
        ],
    )
    def test_slack_answers_in_its_body(self, body: bytes, verdict: Any) -> None:
        assert SecretLiveness._slack(200, body) is verdict

    def test_a_rule_with_no_issuer_is_not_asked(self) -> None:
        assert (
            SecretLiveness(opener=lambda request: (200, b"")).check("SECRET.UNKNOWN.001", "v")
            is None
        )

    def test_a_request_that_would_leave_for_another_host_is_never_sent(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sent: list[Any] = []
        liveness = SecretLiveness(opener=lambda request: sent.append(request) or (200, b""))
        elsewhere = history_module.IssuerCheck(
            "api.github.com",
            lambda t: urllib.request.Request("https://evil.invalid/x"),
            lambda s, b: True,
        )
        monkeypatch.setitem(SecretLiveness.issuers(), GITHUB, elsewhere)
        assert liveness.check(GITHUB, "v") is None
        assert sent == []

    @pytest.mark.parametrize(
        "failure", [urllib.error.URLError("down"), OSError("reset"), ValueError("bad url")]
    )
    def test_a_failure_to_ask_is_no_answer(self, failure: BaseException) -> None:
        def opener(request: Any) -> Any:
            raise failure

        assert SecretLiveness(opener=opener).check(GITHUB, "v") is None

    def test_the_default_opener_returns_the_status_and_a_bounded_body(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = FakeOpener(200, b'{"ok": true}')
        monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: fake)
        status, body = SecretLiveness()._open(urllib.request.Request("https://api.github.com/user"))
        assert (status, body) == (200, b'{"ok": true}')

    def test_an_http_error_is_its_code_with_no_body(self, monkeypatch: pytest.MonkeyPatch) -> None:
        error = urllib.error.HTTPError(
            "https://api.github.com/user", 401, "no", {}, io.BytesIO(b"x")
        )  # type: ignore[arg-type]
        monkeypatch.setattr(
            urllib.request, "build_opener", lambda *handlers: FakeOpener(failure=error)
        )
        assert SecretLiveness()._open(urllib.request.Request("https://api.github.com/user")) == (
            401,
            b"",
        )


class TestVerifyingFindings:
    @staticmethod
    def verify(
        findings: list[Finding], answer: tuple[int, bytes] = (200, b"{}"), value: Any = "V"
    ) -> list[Finding]:
        liveness = SecretLiveness(opener=lambda request: answer, clock=lambda: 0)
        return liveness.verify(findings, lambda finding: value)

    def test_a_credential_that_works_is_critical_and_one_rejected_is_info_with_the_time(
        self,
    ) -> None:
        (live,) = self.verify([Made.finding()])
        assert (live.rule_id, live.severity) == (LIVE_RULE, Severity.CRITICAL)
        assert "accepted it at 1970-01-01T00:00:00Z" in live.message
        (revoked,) = self.verify([Made.finding()], (401, b""))
        assert (revoked.rule_id, revoked.severity) == (REVOKED_RULE, Severity.INFO)
        assert "rejected it at 1970-01-01T00:00:00Z" in revoked.message

    def test_the_same_credential_is_asked_once(self) -> None:
        asked: list[Any] = []
        liveness = SecretLiveness(opener=lambda request: asked.append(1) or (200, b"{}"))
        liveness.verify(
            [Made.finding(match_hash="h"), Made.finding(match_hash="h", path="b.txt")],
            lambda f: "V",
        )
        assert len(asked) == 1

    def test_findings_that_are_not_secrets_or_already_verdicts_are_passed_over(self) -> None:
        passed = [
            Made.finding("MALWARE.X.001"),
            Made.finding(LIVE_RULE),
            Made.finding(REVOKED_RULE),
            Made.finding("SECRET.NO.ISSUER.001"),
        ]
        assert self.verify(passed) == []

    def test_a_shape_that_cannot_be_checked_safely_is_listed_with_why(self) -> None:
        (note,) = self.verify(
            [
                Made.finding("SECRET.SLACK.WEBHOOK.001"),
                Made.finding("SECRET.AWS.ACCESS_KEY.001", "h2"),
            ]
        )
        assert note.rule_id == UNCHECKED_RULE
        assert "2 credential(s) were not checked" in note.message
        assert "posting a message to the channel" in note.message
        assert "checkable only with its secret half" in note.message

    def test_a_value_that_cannot_be_recovered_is_listed_not_guessed(self) -> None:
        (note,) = self.verify([Made.finding()], value=None)
        assert "(value not recoverable)" in note.message

    def test_an_answer_that_says_neither_is_listed(self) -> None:
        (note,) = self.verify([Made.finding()], (500, b""))
        assert "(the issuer did not give a clear answer)" in note.message

    def test_past_the_ceiling_the_rest_are_listed_unasked(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(history_module, "MAX_VERIFICATIONS", 1)
        added = self.verify([Made.finding(match_hash="a"), Made.finding(match_hash="b")])
        assert [f.rule_id for f in added] == [LIVE_RULE, UNCHECKED_RULE]
        assert "past the 1-check ceiling" in added[1].message

    def test_the_note_names_at_most_ten(self) -> None:
        findings = [Made.finding("SECRET.SLACK.WEBHOOK.001", f"h{i}") for i in range(12)]
        (note,) = self.verify(findings)
        assert "12 credential(s) were not checked" in note.message
        assert note.message.count("SECRET.SLACK.WEBHOOK.001") == 10


class TestRecoveringAValue:
    # Assembled here, so the repository holds no token-shaped literal for its own scan to report.
    TOKEN = b"ghp" + b"_" + b"MADEUP" * 6

    def finding(
        self,
        start: int | None,
        end: int | None,
        symbol: str | None = None,
        data: bytes | None = None,
    ) -> Finding:
        made = Made.finding(
            match_hash=Evidence.secret_hash(data if data is not None else self.TOKEN)
        )
        location = replace(
            made.location, path="a.txt", byte_start=start, byte_end=end, symbol=symbol
        )
        return replace(made, location=location)

    def test_a_finding_with_no_span_yields_nothing(self, tmp_path: Path) -> None:
        assert SecretValues(tmp_path)(self.finding(None, None)) is None
        assert SecretValues(tmp_path)(self.finding(0, None)) is None

    def test_a_tree_value_is_read_at_its_span_and_must_hash_to_the_finding(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "a.txt").write_bytes(b"x = " + self.TOKEN + b"\n")
        found = SecretValues(tmp_path)(self.finding(4, 4 + len(self.TOKEN)))
        assert found == self.TOKEN.decode()
        assert SecretValues(tmp_path)(self.finding(5, 4 + len(self.TOKEN))) is None

    def test_a_file_that_is_not_there_or_is_outside_the_root_yields_nothing(
        self, tmp_path: Path
    ) -> None:
        assert SecretValues(tmp_path)(self.finding(0, 5)) is None
        outer = tmp_path / "outer.txt"
        outer.write_bytes(self.TOKEN)
        root = tmp_path / "root"
        root.mkdir()
        escaping = replace(
            self.finding(0, len(self.TOKEN)),
            location=replace(self.finding(0, 5).location, path="../outer.txt"),
        )
        assert SecretValues(root)(escaping) is None

    def test_a_historical_value_is_read_from_the_bytes_kept_when_it_was_found(
        self, tmp_path: Path
    ) -> None:
        finding = self.finding(4, 4 + len(self.TOKEN), symbol="history:abc")
        kept = {(finding.rule_id, finding.evidence.match_hash): b"x = " + self.TOKEN}
        assert SecretValues(tmp_path, kept)(finding) == self.TOKEN.decode()

    def test_a_historical_value_nobody_kept_yields_nothing(self, tmp_path: Path) -> None:
        assert SecretValues(tmp_path, {})(self.finding(0, 5, symbol="history:abc")) is None

    def test_a_span_past_the_end_of_the_bytes_yields_nothing(self, tmp_path: Path) -> None:
        (tmp_path / "a.txt").write_bytes(b"short")
        assert SecretValues(tmp_path)(self.finding(100, 140)) is None


class TestEveryIssuersAnswers:
    TABLE: ClassVar[list[tuple[str, int, tuple[int, ...]]]] = [
        (GITHUB, 200, (401,)),
        ("SECRET.GITLAB.TOKEN.001", 200, (401,)),
        ("SECRET.NPM.TOKEN.001", 200, (401, 403)),
        ("SECRET.OPENAI.KEY.001", 200, (401,)),
        ("SECRET.ANTHROPIC.KEY.001", 200, (401,)),
        ("SECRET.STRIPE.KEY.001", 200, (401,)),
    ]

    def test_the_valid_status_is_true_the_rejected_ones_false_and_any_other_neither(self) -> None:
        for rule, valid, rejected in self.TABLE:
            accepted = SecretLiveness.issuers()[rule].accepted
            assert accepted(valid, b"") is True, rule
            assert [accepted(code, b"") for code in rejected] == [False] * len(rejected), rule
            others = [
                s
                for s in (200, 201, 204, 400, 401, 403, 404, 429, 500)
                if s != valid and s not in rejected
            ]
            assert [accepted(code, b"") for code in others] == [None] * len(others), rule

    def test_both_slack_token_kinds_are_checked_with_a_post(self) -> None:
        for rule in ("SECRET.SLACK.TOKEN.001", "SECRET.SLACK.APP_TOKEN.001"):
            assert SecretLiveness.issuers()[rule].request("x").get_method() == "POST"

    def test_the_ceiling_counts_one_check_for_each_credential_asked(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(history_module, "MAX_VERIFICATIONS", 3)
        asked: list[int] = []
        liveness = SecretLiveness(
            opener=lambda request: asked.append(1) or (200, b"{}"), clock=lambda: 0
        )
        found = [Made.finding(match_hash=f"h{i}") for i in range(4)]
        added = liveness.verify(found, lambda finding: "V")
        assert len(asked) == 3
        assert [f.rule_id for f in added].count(LIVE_RULE) == 3

    def test_the_error_response_of_a_refusal_is_closed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        body = io.BytesIO(b"denied")
        error = urllib.error.HTTPError("https://api.github.com/user", 401, "no", {}, body)  # type: ignore[arg-type]
        monkeypatch.setattr(
            urllib.request, "build_opener", lambda *handlers: FakeOpener(failure=error)
        )
        SecretLiveness()._open(urllib.request.Request("https://api.github.com/user"))
        assert body.closed

    def test_a_check_that_fails_with_an_http_error_closes_its_response(self) -> None:
        body = io.BytesIO(b"denied")
        error = urllib.error.HTTPError("https://api.github.com/user", 503, "busy", {}, body)  # type: ignore[arg-type]

        def opener(request: Any) -> Any:
            raise error

        assert SecretLiveness(opener=opener).check(GITHUB, "v") is None
        assert body.closed

    def test_a_value_that_is_not_utf8_is_returned_with_the_bad_bytes_replaced(
        self, tmp_path: Path
    ) -> None:
        raw = b"\xff\xfe-made-up"
        made = Made.finding(match_hash=Evidence.secret_hash(raw))
        located = replace(made.location, path="a.txt", byte_start=0, byte_end=len(raw), symbol=None)
        (tmp_path / "a.txt").write_bytes(raw)
        assert SecretValues(tmp_path)(replace(made, location=located)) == "��-made-up"
