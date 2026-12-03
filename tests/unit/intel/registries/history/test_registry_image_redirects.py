"""A blob's redirect to a CDN (`intel/registries/registry_image.py`): it never carries the registry's token, and it goes only to HTTPS or to
a host on this machine (a registry under test)."""

from __future__ import annotations

import urllib.request

import pytest

from cordon_scanner.intel.registries.registry_image import _AuthOnlyToRegistry


class TestFollowingARedirect:
    @staticmethod
    def redirect(target: str) -> urllib.request.Request | None:
        original = urllib.request.Request("https://registry.example/v2/a/blobs/sha256:x")
        original.add_header("Authorization", "Bearer secret")
        return _AuthOnlyToRegistry().redirect_request(original, None, 307, "Moved", {}, target)  # type: ignore[arg-type]

    def test_the_token_is_dropped_on_the_way_to_the_cdn(self) -> None:
        followed = self.redirect("https://cdn.example/blob")
        assert followed is not None
        assert followed.get_header("Authorization") is None
        assert followed.full_url == "https://cdn.example/blob"

    @pytest.mark.parametrize(
        "target", ["http://127.0.0.1:5000/blob", "http://localhost/blob", "http://[::1]:5000/blob"]
    )
    def test_a_host_on_this_machine_may_be_plain_http(self, target: str) -> None:
        followed = self.redirect(target)
        assert followed is not None and followed.get_header("Authorization") is None

    @pytest.mark.parametrize("target", ["http://cdn.example/blob", "ftp://cdn.example/blob"])
    def test_any_other_plain_address_is_not_followed(self, target: str) -> None:
        assert self.redirect(target) is None
