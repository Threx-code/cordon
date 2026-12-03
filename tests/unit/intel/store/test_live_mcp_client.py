"""The read-only MCP client against a server's answers: only https is read, the session id is carried between
requests, an answer is found in a JSON body or an event stream, tool pages are followed to their end, and an HTTP
error, an unreachable server, an oversized answer, a JSON-RPC error or no answer at all is an error, never a tool
list."""

from __future__ import annotations

import io
import json
import urllib.error

import pytest

from cordon_scanner.intel.store import live_mcp
from cordon_scanner.intel.store.live_mcp import LiveMcp, LiveMcpError

URL = "https://mcp.example/mcp"


class Server:
    """Helpers for test_live_mcp_client.py: an MCP server answering each request in turn."""

    class Response(io.BytesIO):
        def __init__(
            self, body: str, kind: str = "application/json", session: str | None = None
        ) -> None:
            super().__init__(body.encode())
            self.headers = {
                "Content-Type": kind,
                **({"Mcp-Session-Id": session} if session else {}),
            }

    @staticmethod
    def answers(monkeypatch: pytest.MonkeyPatch, answers: list[object]) -> list[dict[str, str]]:
        sent: list[dict[str, str]] = []

        class Opener:
            def open(self, request, timeout: float = 0):
                sent.append(dict(request.header_items()))
                answer = answers.pop(0)
                if isinstance(answer, BaseException):
                    raise answer
                return answer

        monkeypatch.setattr(live_mcp.urllib.request, "build_opener", lambda *handlers: Opener())
        return sent

    @staticmethod
    def result(rid: int, result: object) -> str:
        return json.dumps({"jsonrpc": "2.0", "id": rid, "result": result})


class TestReadingTheTools:
    def test_pages_are_followed_and_the_session_carried(self, monkeypatch) -> None:
        tool = {"name": "read", "description": "Reads", "inputSchema": {"type": "object"}}
        stream = (
            f"event: message\ndata: {Server.result(2, {'tools': [tool], 'nextCursor': 'p2'})}\n\n"
        )
        sent = Server.answers(
            monkeypatch,
            [
                Server.Response(Server.result(1, {}), session="s1"),
                Server.Response(""),
                Server.Response(stream, "text/event-stream"),
                Server.Response(
                    json.dumps([json.loads(Server.result(3, {"tools": [tool, "bad"]}))])
                ),
            ],
        )
        tools = LiveMcp.tools(URL)
        assert [t.name for t in tools] == ["read", "read"]
        assert all(s.get("Mcp-session-id") == "s1" for s in sent[1:])

    def test_only_https_is_read(self) -> None:
        with pytest.raises(LiveMcpError, match="https"):
            LiveMcp.tools("http://mcp.example/mcp")

    def test_a_tools_list_with_no_answer_is_an_error(self, monkeypatch) -> None:
        Server.answers(
            monkeypatch,
            [
                Server.Response(Server.result(1, {})),
                Server.Response(""),
                Server.Response(Server.result(9, {})),
            ],
        )
        with pytest.raises(LiveMcpError, match="no answer"):
            LiveMcp.tools(URL)


class TestWhatIsNotAnAnswer:
    @pytest.mark.parametrize(
        ("answer", "reason"),
        [
            (urllib.error.HTTPError(URL, 401, "no", {}, None), "HTTP 401"),  # type: ignore[arg-type]
            (urllib.error.URLError("refused"), "reaching mcp.example"),
        ],
    )
    def test_a_server_that_fails_is_an_error(
        self, monkeypatch, answer: BaseException, reason: str
    ) -> None:
        Server.answers(monkeypatch, [answer])
        with pytest.raises(LiveMcpError, match=reason):
            LiveMcp._post(URL, {"jsonrpc": "2.0", "id": 1, "method": "initialize"}, None)

    def test_an_oversized_answer_is_refused(self, monkeypatch) -> None:
        Server.answers(monkeypatch, [Server.Response("x" * 64)])
        monkeypatch.setattr(live_mcp, "MAX_RESPONSE_BYTES", 8)
        with pytest.raises(LiveMcpError, match="exceeded"):
            LiveMcp._post(URL, {"jsonrpc": "2.0", "id": 1, "method": "initialize"}, None)

    def test_a_json_rpc_error_is_an_error(self) -> None:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"message": "denied"}})
        with pytest.raises(LiveMcpError, match="denied"):
            LiveMcp._answer(body, "application/json", 1)

    def test_a_body_that_is_not_json_has_no_answer(self) -> None:
        with pytest.raises(LiveMcpError, match="no answer"):
            LiveMcp._answer("not json", "application/json", 1)
