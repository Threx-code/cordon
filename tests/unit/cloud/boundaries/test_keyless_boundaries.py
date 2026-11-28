"""What keyless signing refuses: tokens, Fulcio and Rekor answers that are not what was asked for, endpoints unreachable."""

from __future__ import annotations

import base64
import io
import json
import urllib.parse
from typing import Any, ClassVar

import pytest

from cordon_scanner.cloud import keyless
from cordon_scanner.cloud._p256 import P256Signer
from cordon_scanner.foundation.signatures.ecdsa import Ecdsa

CI_VARIABLES = (
    "SIGSTORE_ID_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "BUILDKITE",
    "CIRCLECI",
)


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def jwt(claims: dict[str, Any]) -> str:
        def part(document: dict[str, Any]) -> str:
            return base64.urlsafe_b64encode(json.dumps(document).encode()).decode().rstrip("=")

        return ".".join([part({"alg": "RS256"}), part(claims), "sig"])


class FakeReply(io.BytesIO):
    def __enter__(self) -> FakeReply:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class TestWhichCiIsAsked:
    @pytest.fixture(autouse=True)
    def clean(self, monkeypatch: pytest.MonkeyPatch) -> None:
        for name in CI_VARIABLES:
            monkeypatch.delenv(name, raising=False)

    @pytest.fixture
    def agent(self, monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
        asked: list[list[str]] = []

        def request(argv: list[str]) -> str:
            asked.append(argv)
            return "a.b.c"

        monkeypatch.setattr(keyless.CiAgentToken, "request", staticmethod(request))
        return asked

    def test_buildkite_is_asked_for_a_token_with_the_sigstore_audience(
        self, monkeypatch: pytest.MonkeyPatch, agent: list[list[str]]
    ) -> None:
        monkeypatch.setenv("BUILDKITE", "true")
        assert keyless.OidcToken.detect() == "a.b.c"
        assert agent == [["buildkite-agent", "oidc", "request-token", "--audience", "sigstore"]]

    def test_circleci_is_asked_for_a_token_with_the_sigstore_audience(
        self, monkeypatch: pytest.MonkeyPatch, agent: list[list[str]]
    ) -> None:
        monkeypatch.setenv("CIRCLECI", "true")
        assert keyless.OidcToken.detect() == "a.b.c"
        assert agent[0][:4] == ["circleci", "run", "oidc", "get"]
        assert json.loads(agent[0][-1]) == {"aud": "sigstore"}

    def test_a_ci_flag_that_is_not_exactly_true_is_not_a_ci(
        self, monkeypatch: pytest.MonkeyPatch, agent: list[list[str]]
    ) -> None:
        monkeypatch.setenv("BUILDKITE", "1")
        monkeypatch.setenv("CIRCLECI", "yes")
        assert keyless.OidcToken.detect() is None
        assert agent == []


class TestGithubToken:
    URL = "https://token.actions.test/path?existing=1"

    @staticmethod
    def reply(monkeypatch: pytest.MonkeyPatch, body: bytes) -> list[Any]:
        seen: list[Any] = []

        def urlopen(request: Any, timeout: float) -> FakeReply:
            seen.append(request)
            return FakeReply(body)

        monkeypatch.setattr(keyless.urllib.request, "urlopen", urlopen)
        return seen

    def test_the_sigstore_audience_is_added_to_the_query_and_the_bearer_sent(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen = self.reply(monkeypatch, b'{"value": "the.jwt.token"}')
        assert keyless.OidcToken._github(self.URL, "secret") == "the.jwt.token"
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(seen[0].full_url).query)
        assert query == {"existing": ["1"], "audience": ["sigstore"]}
        assert seen[0].get_header("Authorization") == "bearer secret"

    @pytest.mark.parametrize("body", [b'{"value": ""}', b'{"value": 5}', b'{"other": "x"}'])
    def test_an_answer_with_no_token_string_gives_none(
        self, monkeypatch: pytest.MonkeyPatch, body: bytes
    ) -> None:
        self.reply(monkeypatch, body)
        assert keyless.OidcToken._github(self.URL, "secret") is None

    def test_an_answer_that_is_not_json_gives_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.reply(monkeypatch, b"<html>")
        assert keyless.OidcToken._github(self.URL, "secret") is None

    def test_an_unreachable_endpoint_gives_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def down(request: Any, timeout: float) -> None:
            raise OSError("no route")

        monkeypatch.setattr(keyless.urllib.request, "urlopen", down)
        assert keyless.OidcToken._github(self.URL, "secret") is None


class TestSubject:
    def test_a_token_that_is_not_a_jwt_is_named(self) -> None:
        with pytest.raises(keyless.KeylessError, match="not a JWT"):
            keyless.OidcToken.subject("nodots")

    @pytest.mark.parametrize("claims", [{}, {"sub": ""}, {"sub": 5}])
    def test_a_token_that_names_no_subject_is_named(self, claims: dict[str, Any]) -> None:
        with pytest.raises(keyless.KeylessError, match="names no subject"):
            keyless.OidcToken.subject(Kit.jwt(claims))

    def test_the_subject_is_read_as_it_is(self) -> None:
        assert keyless.OidcToken.subject(Kit.jwt({"sub": "repo:a/b"})) == "repo:a/b"


class TestFulcioAnswers:
    @staticmethod
    def signer_answering(reply: Any) -> keyless.Keyless:
        return keyless.Keyless(lambda url, document: reply)

    @pytest.mark.parametrize(
        "reply",
        [
            {},
            [],
            {"signedCertificateEmbeddedSct": {}},
            {"signedCertificateEmbeddedSct": {"chain": {"certificates": []}}},
            {"signedCertificateEmbeddedSct": {"chain": {"certificates": [1]}}},
            {"signedCertificateEmbeddedSct": {"chain": {"certificates": "pem"}}},
        ],
    )
    def test_an_answer_with_no_usable_certificate_chain_is_refused(self, reply: Any) -> None:
        signer = self.signer_answering(reply)
        with pytest.raises(keyless.KeylessError, match="no certificate with an embedded timestamp"):
            signer._certificate(P256Signer(1234567), Kit.jwt({"sub": "s"}))

    def test_the_request_proves_possession_of_the_key_over_the_subject(self) -> None:
        asked: list[tuple[str, dict[str, Any]]] = []

        def post(url: str, document: dict[str, Any]) -> dict[str, Any]:
            asked.append((url, document))
            return {"signedCertificateEmbeddedSct": {"chain": {"certificates": ["PEM"]}}}

        signer = keyless.Keyless(post)
        key = P256Signer(1234567)
        assert signer._certificate(key, Kit.jwt({"sub": "repo:a/b"})) == ["PEM"]
        url, document = asked[0]
        assert url == signer.fulcio
        proof = base64.b64decode(document["publicKeyRequest"]["proofOfPossession"])
        assert Ecdsa.verify(
            Ecdsa.public_key(key.public_spki()), b"repo:a/b", proof, "sha256"
        )


class TestRekorAnswers:
    ENVELOPE: ClassVar[dict[str, Any]] = {"payload": "", "payloadType": "t", "signatures": []}

    @pytest.mark.parametrize("reply", [None, [], "text", {}, {"a": {}, "b": {}}])
    def test_an_answer_that_is_not_one_entry_is_refused(self, reply: Any) -> None:
        signer = keyless.Keyless(lambda url, document: reply)
        with pytest.raises(keyless.KeylessError, match="Rekor returned no single entry"):
            signer._log(self.ENVELOPE, "PEM")

    @pytest.mark.parametrize(
        "entry",
        [
            {},
            {"logIndex": "x"},
            {"logIndex": 1, "logID": "zz", "integratedTime": 1, "verification": {}},
            None,
        ],
    )
    def test_an_entry_missing_its_proof_is_named_with_the_reason(self, entry: Any) -> None:
        signer = keyless.Keyless(lambda url, document: {"uuid": entry})
        with pytest.raises(keyless.KeylessError, match="Rekor's entry is not in the expected form"):
            signer._log(self.ENVELOPE, "PEM")


class TestPostingToSigstore:
    def test_an_answer_is_read_as_json(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen: list[Any] = []

        def urlopen(request: Any, timeout: float) -> FakeReply:
            seen.append(request)
            return FakeReply(b'{"ok": 1}')

        monkeypatch.setattr(keyless.urllib.request, "urlopen", urlopen)
        signer = keyless.Keyless()
        assert signer._post(signer.fulcio, {"a": 1}) == {"ok": 1}
        assert seen[0].get_method() == "POST"
        assert json.loads(seen[0].data) == {"a": 1}

    @pytest.mark.parametrize("failure", [OSError("no route"), ValueError("bad")])
    def test_an_unreachable_or_unreadable_endpoint_is_named_by_host(
        self, monkeypatch: pytest.MonkeyPatch, failure: Exception
    ) -> None:
        def down(request: Any, timeout: float) -> None:
            raise failure

        monkeypatch.setattr(keyless.urllib.request, "urlopen", down)
        signer = keyless.Keyless()
        with pytest.raises(keyless.KeylessError, match=r"rekor\.sigstore\.dev could not be reached"):
            signer._post(signer.rekor, {})

    def test_an_answer_that_is_not_json_is_a_failure_to_reach_not_a_crash(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            keyless.urllib.request, "urlopen", lambda request, timeout: FakeReply(b"<html>")
        )
        signer = keyless.Keyless()
        with pytest.raises(keyless.KeylessError, match="could not be reached"):
            signer._post(signer.fulcio, {})

    def test_staging_uses_the_staging_hosts_only(self) -> None:
        staging = keyless.Keyless(instance="staging")
        assert "sigstage.dev" in staging.fulcio
        assert "sigstage.dev" in staging.rekor
