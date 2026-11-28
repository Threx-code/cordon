"""Small guards of the engine: how a host name is written down, what is patched once, and the
reporter that says nothing."""

from __future__ import annotations

import socket

import pytest

from cordon_scanner.engine.netguard import NetworkGuard
from cordon_scanner.engine.progress import NullProgress


class TestHostNames:
    @pytest.mark.parametrize(
        ("host", "key"),
        [
            (b"Example.COM.", "example.com"),
            ("[::1]", "::1"),
            (" Host ", "host"),
            (None, ""),
            (b"", ""),
        ],
    )
    def test_a_host_is_written_the_same_way_however_it_arrives(self, host, key) -> None:
        assert NetworkGuard.host_key(host) == key


class TestPatchingOnce:
    def test_a_guard_that_is_installed_does_not_wrap_the_resolver_again(
        self, monkeypatch
    ) -> None:
        before = socket.getaddrinfo
        monkeypatch.setattr(NetworkGuard, "_installed", True)
        NetworkGuard._patch()
        assert socket.getaddrinfo is before


class TestTheQuietReporter:
    def test_it_takes_every_call_and_answers_none(self) -> None:
        quiet = NullProgress()
        assert quiet.phase("scan", 10) is None
        assert quiet.phase("scan") is None
        assert quiet.advance("a.py") is None
        assert quiet.advance() is None
        assert quiet.note("message") is None
        assert quiet.finish() is None
