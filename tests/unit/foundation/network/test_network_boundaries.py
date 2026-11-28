"""What the pinned connections and redirect handlers refuse, and how a failure is traced to its cause."""

from __future__ import annotations

import re
import socket
import ssl
import urllib.request
from typing import ClassVar

import pytest

from cordon_scanner.foundation.network import pinned as pinned_module
from cordon_scanner.foundation.network.failures import NetworkFailure
from cordon_scanner.foundation.network.pinned import (
    Pinned,
    PinnedConnection,
    PinnedHTTPConnection,
)
from cordon_scanner.foundation.network.redirects import HttpsRedirects, NoRedirects

PUBLIC = "93.184.216.34"


class RefusingSocket:
    """A socket whose connection is always refused; records that it was closed."""

    made: ClassVar[list[RefusingSocket]] = []

    def __init__(self, family: int, kind: int) -> None:
        self.closed = False
        self.dialled: list[tuple[str, int]] = []
        RefusingSocket.made.append(self)

    def settimeout(self, value: float | None) -> None:
        pass

    def connect(self, where: tuple[str, int]) -> None:
        self.dialled.append(where)
        raise ConnectionRefusedError(f"refused {where[0]}")

    def close(self) -> None:
        self.closed = True


class TestPinnedAddresses:
    @pytest.mark.parametrize("text", ["not-an-address", "", "999.1.1.1"])
    def test_something_that_is_not_an_address_is_not_global(self, text: str) -> None:
        assert Pinned.is_global(text) is False

    def test_a_public_address_is_global_and_a_private_one_is_not(self) -> None:
        assert Pinned.is_global(PUBLIC) is True
        assert Pinned.is_global("10.0.0.1") is False
        assert Pinned.is_global("169.254.169.254") is False
        assert Pinned.is_global("fe80::1%eth0") is False


class TestPinnedConnections:
    @pytest.fixture(autouse=True)
    def refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        RefusingSocket.made = []
        monkeypatch.setattr(pinned_module.socket, "socket", RefusingSocket)

    def test_when_every_address_refuses_the_last_refusal_is_raised_and_sockets_closed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            Pinned,
            "addresses",
            staticmethod(
                lambda host, port: [
                    (socket.AF_INET, PUBLIC),
                    (socket.AF_INET, "1.1.1.1"),
                ]
            ),
        )
        with pytest.raises(ConnectionRefusedError, match=r"refused 1\.1\.1\.1"):
            PinnedConnection("example.test", 443).connect()
        assert [s.dialled for s in RefusingSocket.made] == [
            [(PUBLIC, 443)],
            [("1.1.1.1", 443)],
        ]
        assert all(s.closed for s in RefusingSocket.made)

    def test_a_name_with_no_address_is_refused_by_name(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(Pinned, "addresses", staticmethod(lambda host, port: []))
        with pytest.raises(OSError, match=r"example\.test has no address"):
            PinnedHTTPConnection("example.test", 80).connect()

    def test_a_plain_connection_to_a_private_address_is_never_dialled(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            Pinned,
            "addresses",
            staticmethod(lambda host, port: [(socket.AF_INET, "10.0.0.5")]),
        )
        with pytest.raises(OSError, match="not a public one"):
            PinnedHTTPConnection("example.test", 80).connect()
        assert RefusingSocket.made == []

    def test_a_plain_connection_whose_addresses_all_refuse_raises_the_last_refusal(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            Pinned,
            "addresses",
            staticmethod(lambda host, port: [(socket.AF_INET, PUBLIC)]),
        )
        with pytest.raises(ConnectionRefusedError, match=rf"refused {re.escape(PUBLIC)}"):
            PinnedHTTPConnection("example.test", 80).connect()
        assert RefusingSocket.made[0].closed


class TestRedirects:
    def test_the_no_redirect_opener_follows_nothing(self) -> None:
        opener = NoRedirects.opener()
        handlers = [h for h in opener.handlers if isinstance(h, NoRedirects)]
        assert len(handlers) == 1
        request = urllib.request.Request("https://a.test/x")
        assert (
            handlers[0].redirect_request(request, None, 302, "Found", {}, "https://b.test/") is None
        )

    def test_a_redirect_to_plain_http_is_not_followed(self) -> None:
        request = urllib.request.Request("https://a.test/x")
        assert (
            HttpsRedirects().redirect_request(request, None, 302, "Found", {}, "http://b.test/y")
            is None
        )

    def test_a_redirect_to_https_is_followed(self) -> None:
        request = urllib.request.Request("https://a.test/x")
        followed = HttpsRedirects().redirect_request(
            request, None, 302, "Found", {}, "https://b.test/y"
        )
        assert followed is not None
        assert followed.full_url == "https://b.test/y"


class TestCertificateTrace:
    def test_a_certificate_failure_named_only_in_the_message_is_found(self) -> None:
        assert NetworkFailure.certificate(OSError("[SSL: CERTIFICATE_VERIFY_FAILED] bad"))

    def test_a_certificate_failure_inside_a_url_error_is_found(self) -> None:
        import urllib.error

        inner = ssl.SSLCertVerificationError("bad")
        assert NetworkFailure.certificate(urllib.error.URLError(inner))

    def test_a_chain_longer_than_the_bound_is_not_followed_to_its_end(self) -> None:
        end: BaseException = ssl.SSLCertVerificationError("bad")
        for _ in range(NetworkFailure.MAX_DEPTH):
            wrapper = ValueError("wrapper")
            wrapper.__cause__ = end
            end = wrapper
        assert NetworkFailure.certificate(end) is False

    def test_a_chain_within_the_bound_is_followed(self) -> None:
        end: BaseException = ssl.SSLCertVerificationError("bad")
        for _ in range(NetworkFailure.MAX_DEPTH - 2):
            wrapper = ValueError("wrapper")
            wrapper.__cause__ = end
            end = wrapper
        assert NetworkFailure.certificate(end) is True

    def test_an_ordinary_failure_is_not_a_certificate_failure(self) -> None:
        assert NetworkFailure.certificate(ConnectionResetError("reset")) is False
