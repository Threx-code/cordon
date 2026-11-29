"""The name-resolution guard installed with its allowed hosts given rather than read from the environment."""

from __future__ import annotations

import pytest

from cordon_scanner.engine.netguard import NetworkGuard


class TestInstallingWithGivenHosts:
    def test_the_given_hosts_are_the_ones_allowed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(NetworkGuard, "_patch", classmethod(lambda cls: None))
        monkeypatch.setattr(NetworkGuard, "_allowed", frozenset())
        monkeypatch.setattr(NetworkGuard, "_public_only", False)
        given = frozenset({"registry.example"})
        NetworkGuard.install(given)
        assert NetworkGuard._allowed == given
        assert NetworkGuard._public_only is True
