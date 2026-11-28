"""What the cloud client refuses: unreachable hosts, oversized or redirected answers, a sign-in that goes wrong."""

from __future__ import annotations

import http.server
import io
import json
import threading
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud import CloudError
from cordon_scanner.cloud import transport as transport_module
from cordon_scanner.cloud.auth import CloudAuth, Credentials, DeviceCode
from cordon_scanner.cloud.transport import MAX_RESPONSE_BYTES, CloudTransport

API = "https://api.cordon.test"


class Scripted:
    """A transport that answers in order and records what it was asked."""

    def __init__(self, *answers: tuple[int, Any]) -> None:
        self.answers = list(answers)
        self.asked: list[tuple[str, str, bytes | None, dict[str, str]]] = []

    def __call__(
        self, method: str, url: str, *, body: bytes | None, headers: dict[str, str]
    ) -> tuple[int, bytes]:
        self.asked.append((method, url, body, headers))
        status, payload = self.answers.pop(0)
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        return status, raw


class FakeResponse(io.BytesIO):
    status = 200

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class FakeOpener:
    def __init__(self, behaviour: Any) -> None:
        self.behaviour = behaviour

    def open(self, request: object, timeout: float) -> Any:
        if isinstance(self.behaviour, BaseException):
            raise self.behaviour
        return self.behaviour


class TestUrllibTransport:
    @staticmethod
    def use(monkeypatch: pytest.MonkeyPatch, behaviour: Any) -> None:
        monkeypatch.setattr(
            transport_module.urllib.request,
            "build_opener",
            lambda *handlers: FakeOpener(behaviour),
        )

    def test_a_good_answer_gives_its_status_and_body(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.use(monkeypatch, FakeResponse(b'{"ok": true}'))
        got = CloudTransport._urllib("GET", f"{API}/x", body=None, headers={})
        assert got == (200, b'{"ok": true}')

    def test_an_error_status_still_gives_its_body_for_the_caller_to_judge(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        error = urllib.error.HTTPError(
            f"{API}/x",
            403,
            "Forbidden",
            {},
            io.BytesIO(b'{"error": "denied"}'),  # type: ignore[arg-type]
        )
        self.use(monkeypatch, error)
        assert CloudTransport._urllib("GET", f"{API}/x", body=None, headers={}) == (
            403,
            b'{"error": "denied"}',
        )

    @pytest.mark.parametrize(
        "failure",
        [urllib.error.URLError("no route"), TimeoutError("slow"), ValueError("bad url")],
    )
    def test_an_unreachable_host_is_named_without_the_url_or_its_query(
        self, monkeypatch: pytest.MonkeyPatch, failure: BaseException
    ) -> None:
        self.use(monkeypatch, failure)
        with pytest.raises(CloudError) as caught:
            CloudTransport._urllib("GET", f"{API}/x?token=SECRET", body=None, headers={})
        assert "could not reach api.cordon.test" in str(caught.value)
        assert "SECRET" not in str(caught.value)


class TestRequestAnswers:
    def test_an_answer_over_the_cap_is_refused_by_host(self) -> None:
        big = Scripted((200, b"x" * (MAX_RESPONSE_BYTES + 1)))
        with pytest.raises(CloudError, match=r"api\.cordon\.test was too large"):
            CloudTransport.request("GET", f"{API}/x", transport=big)

    @pytest.mark.parametrize("status", [301, 302, 307, 399])
    def test_a_redirect_is_not_followed(self, status: int) -> None:
        with pytest.raises(CloudError, match=f"redirect \\({status}\\)"):
            CloudTransport.request("GET", f"{API}/x", transport=Scripted((status, b"")))

    def test_a_body_that_is_not_json_is_named_with_the_status(self) -> None:
        with pytest.raises(CloudError, match="answered 200 with a body that is not JSON"):
            CloudTransport.request("GET", f"{API}/x", transport=Scripted((200, b"<html>")))

    def test_a_json_list_is_wrapped_so_callers_always_get_a_mapping(self) -> None:
        got = CloudTransport.request("GET", f"{API}/x", transport=Scripted((200, [1, 2])))
        assert got.body == {"value": [1, 2]}

    def test_the_token_goes_only_in_the_authorization_header(self) -> None:
        sent = Scripted((200, {}))
        CloudTransport.request("POST", f"{API}/x", json_body={"a": 1}, token="tok", transport=sent)
        _, _, body, headers = sent.asked[0]
        assert headers["Authorization"] == "Bearer tok"
        assert body == b'{"a":1}'

    def test_an_error_text_says_the_code_and_a_bounded_description_only(self) -> None:
        from cordon_scanner.cloud.transport import Response

        text = CloudTransport.error_text(
            Response(400, {"error": "invalid_grant", "error_description": "x" * 1000})
        )
        assert text == "invalid_grant: " + "x" * 300
        assert CloudTransport.error_text(Response(502, {})) == "502"


class TestSigningOut:
    def test_with_no_token_at_all_nothing_is_asked_of_the_cloud(self) -> None:
        creds = Credentials(url=API, org="acme", access_token="", expires_at=0.0)
        sent = Scripted()
        assert CloudAuth.revoke(creds, transport=sent) is False
        assert sent.asked == []

    def test_a_cloud_that_cannot_be_reached_still_lets_the_local_sign_out_happen(self) -> None:
        creds = Credentials(url=API, org="acme", access_token="at", expires_at=0.0)

        def down(method: str, url: str, *, body: bytes | None, headers: dict[str, str]) -> Any:
            raise CloudError("down")

        assert CloudAuth.revoke(creds, transport=down) is False

    def test_the_refresh_token_is_the_one_sent_when_there_is_one(self) -> None:
        creds = Credentials(
            url=API, org="acme", access_token="at", expires_at=0.0, refresh_token="rt"
        )
        sent = Scripted((200, {}))
        assert CloudAuth.revoke(creds, transport=sent) is True
        assert b"rt" in (sent.asked[0][2] or b"")
        assert b"at" not in (sent.asked[0][2] or b"").replace(b"rt", b"")

    def test_forgetting_a_sign_in_that_is_not_there_says_so(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CORDON_CONFIG_DIR", str(tmp_path))
        assert CloudAuth.forget() is False


class TestTokenAnswers:
    def test_an_answer_with_no_access_token_is_refused(self) -> None:
        with pytest.raises(CloudError, match="issued no access token"):
            CloudAuth._credentials_from(API, {"token_type": "Bearer"}, 0.0)
        with pytest.raises(CloudError, match="issued no access token"):
            CloudAuth._credentials_from(API, {"access_token": ""}, 0.0)


class TestDeviceFlow:
    def test_a_refusal_to_start_names_the_cloud_s_reason(self) -> None:
        sent = Scripted((403, {"error": "forbidden", "error_description": "not for you"}))
        with pytest.raises(CloudError, match="refused to start sign-in: forbidden: not for you"):
            CloudAuth.start_device_flow(API, transport=sent)

    def test_an_answer_missing_the_codes_is_called_incomplete(self) -> None:
        sent = Scripted((200, {"user_code": "ABCD"}))
        with pytest.raises(CloudError, match="sign-in response was incomplete"):
            CloudAuth.start_device_flow(API, transport=sent)

    def test_an_interval_below_one_second_is_raised_to_one(self) -> None:
        sent = Scripted(
            (
                200,
                {
                    "device_code": "d",
                    "user_code": "u",
                    "verification_uri": "https://v.test",
                    "interval": 0,
                },
            )
        )
        code = CloudAuth.start_device_flow(API, transport=sent)
        assert code.interval == 1
        assert code.verification_uri_complete == "https://v.test"
        assert code.expires_in == 900

    def test_an_error_the_flow_does_not_know_stops_the_polling_with_its_text(self) -> None:
        code = DeviceCode("d", "u", "https://v.test", "https://v.test", 600, 1)
        sent = Scripted((400, {"error": "server_error", "error_description": "later"}))
        with pytest.raises(CloudError, match="sign-in failed: server_error: later"):
            CloudAuth.finish_device_flow(
                code, API, transport=sent, sleep=lambda s: None, clock=lambda: 0.0
            )
        assert len(sent.asked) == 1


class TestAmbientIdentity:
    def test_a_request_url_that_is_not_https_is_never_called(self) -> None:
        sent = Scripted()
        got = CloudAuth.ambient_identity_token(
            {
                "ACTIONS_ID_TOKEN_REQUEST_URL": "http://runner.test/token",
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "bearer",
            },
            transport=sent,
        )
        assert got is None
        assert sent.asked == []


class TestRenewal:
    def creds(self, **kw: Any) -> Credentials:
        fields: dict[str, Any] = {
            "url": API,
            "org": "acme",
            "access_token": "at",
            "expires_at": 100.0,
            "refresh_token": "rt",
        }
        fields.update(kw)
        return Credentials(**fields)

    def test_a_sign_in_with_no_refresh_token_cannot_be_renewed(self) -> None:
        with pytest.raises(CloudError, match=r"the sign-in has expired; run `.* login` again"):
            CloudAuth.refresh(self.creds(refresh_token=""), transport=Scripted())

    def test_a_refusal_to_renew_names_the_reason_and_asks_for_a_new_login(self) -> None:
        sent = Scripted((400, {"error": "invalid_grant"}))
        with pytest.raises(CloudError, match=r"could not be renewed \(invalid_grant\)"):
            CloudAuth.refresh(self.creds(), transport=sent, clock=lambda: 0.0)

    def test_with_nothing_stored_and_no_ci_identity_the_person_is_told_to_sign_in(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CORDON_CONFIG_DIR", str(tmp_path))
        with pytest.raises(CloudError, match=r"not signed in; run `.* login`"):
            CloudAuth.current(environ={}, transport=Scripted())

    def test_a_sign_in_to_another_cloud_is_not_used_for_this_one(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CORDON_CONFIG_DIR", str(tmp_path))
        CloudAuth.save(self.creds(expires_at=10**12))
        with pytest.raises(CloudError, match=r"signed in to https://api\.cordon\.test, not"):
            CloudAuth.current("https://other.cordon.test", environ={}, transport=Scripted())


class Loopback:
    """A real HTTP server on the loopback interface, answering each path with a fixed status and body."""

    def __init__(self, routes: dict[str, tuple[int, bytes, dict[str, str]]]) -> None:
        self.hits: list[str] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                outer.hits.append(self.path)
                status, body, headers = routes.get(self.path, (404, b"{}", {}))
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> Loopback:
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.server.server_port}{path}"


class TestRealAnswers:
    def test_the_json_of_an_error_status_reaches_the_caller(self) -> None:
        body = b'{"error": "authorization_pending"}'
        with Loopback({"/token": (400, body, {})}) as server:
            got = CloudTransport.request("GET", server.url("/token"))
        assert got.status == 400
        assert got.body == {"error": "authorization_pending"}

    def test_a_server_error_with_a_body_is_read_too(self) -> None:
        with Loopback({"/x": (503, b'{"error": "unavailable"}', {})}) as server:
            got = CloudTransport.request("GET", server.url("/x"))
        assert (got.status, got.body) == (503, {"error": "unavailable"})

    def test_a_redirect_is_reported_and_its_target_never_requested(self) -> None:
        routes = {
            "/a": (302, b"", {"Location": "/b"}),
            "/b": (200, b'{"reached": true}', {}),
        }
        with Loopback(routes) as server, pytest.raises(CloudError, match=r"redirect \(302\)"):
            CloudTransport.request("GET", server.url("/a"))
        assert server.hits == ["/a"]
