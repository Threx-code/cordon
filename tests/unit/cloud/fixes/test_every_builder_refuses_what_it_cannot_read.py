"""Every builder, whatever its ecosystem: a package name no registry holds is refused before the registry is asked, and a
registry that answers with something else than its own document is a refusal, never a crash or a half-read answer."""

from __future__ import annotations

import json
from typing import Any

import pytest

from cordon_scanner.cloud.fix_builders import BuildRefused, ClientBuilders, RunnerBuilders
from cordon_scanner.cloud.fix_builders.base import RunnerBuilder
from cordon_scanner.cloud.fix_builders.git_host import GitHost
from cordon_scanner.intel.base import PrivateRegistry
from cordon_scanner.intel.registries.registry_client import RegistryClient

REGISTRY = PrivateRegistry("https://registry.acme.example/repo", "ACME_TOKEN")
HOSTILE_NAMES = [
    "",
    "../x",
    "a b",
    "x" * 400,
    "a;rm -rf",
    "a\nb",
    "\x00",
    "a/../b",
    "$(id)",
    "a'b",
    'a"b',
]
ANSWERS = [
    b"",
    b"not json",
    b"[]",
    b"{}",
    b"null",
    b"[1, 2, 3]",
    b'{"a": {"b": [1, {"c": null}]}}',
    b"\x00\x01\x02",
    b"<html></html>",
]
ALL = {**RunnerBuilders.TABLE, **ClientBuilders.TABLE}


class Builders:
    @staticmethod
    def make(ecosystem: str) -> RunnerBuilder:
        cls = ALL[ecosystem]
        return cls(REGISTRY)


class TestANameNoRegistryHoldsIsRefusedBeforeAnythingIsAsked:
    @pytest.mark.parametrize("ecosystem", sorted(ALL))
    @pytest.mark.parametrize("name", HOSTILE_NAMES, ids=[repr(n)[:12] for n in HOSTILE_NAMES])
    def test_refused(self, ecosystem: str, name: str, monkeypatch: pytest.MonkeyPatch) -> None:
        def asked(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("the registry was asked about a name no registry holds")

        monkeypatch.setattr(RunnerBuilder, "read", asked)
        monkeypatch.setattr(RegistryClient, "_fetch", staticmethod(asked))
        monkeypatch.setattr(GitHost, "ask", asked)
        monkeypatch.setattr("subprocess.run", asked)
        builder = Builders.make(ecosystem)
        try:
            builder.versions(name)
        except BuildRefused:
            return
        except AssertionError:
            pytest.fail(f"{ecosystem} asked its registry about {name!r}")
        # a name this ecosystem does accept (an image's, a module path's) is one its own pattern allows
        from cordon_scanner.cloud.fix_writers import FixWriters

        writer = FixWriters.TABLE.get(ecosystem)
        assert writer is None or writer.NAME.match(name), (
            f"{ecosystem} read {name!r} though its writer refuses it"
        )


class TestARegistryThatAnswersWithSomethingElse:
    @pytest.mark.parametrize("ecosystem", sorted(ALL))
    @pytest.mark.parametrize("answer", ANSWERS, ids=[repr(a)[:14] for a in ANSWERS])
    def test_is_a_refusal_not_a_crash(
        self, ecosystem: str, answer: bytes, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            RunnerBuilder, "read", lambda self, url, accept="application/json": answer
        )
        monkeypatch.setattr(
            RegistryClient,
            "_fetch",
            staticmethod(
                lambda url, **k: (
                    json.loads(answer)
                    if answer[:1] in (b"{", b"[", b"n") and answer != b"{}"
                    else {}
                )
            ),
        )
        builder = Builders.make(ecosystem)
        name = "zlib" if ecosystem == "conan" else "example"
        try:
            found = builder.versions(name)
        except BuildRefused:
            return
        assert isinstance(found, dict), f"{ecosystem} gave {type(found).__name__}"
        for version in list(found)[:3]:
            try:
                payload = builder.payload(found, "0.0.0", version)
            except BuildRefused:
                continue
            assert isinstance(payload, dict)
