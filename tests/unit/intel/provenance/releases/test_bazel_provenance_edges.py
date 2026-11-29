"""A Bazel module's attestations, checked against the digest a project pinned (`intel/provenance/bazel_provenance.py`): where a download may be
redirected, which of the registry's answers each outcome follows from, and the two files an attestation may be about. The registry and the
verifier are stand-ins; each registry file is built here."""

from __future__ import annotations

import hashlib
import io
import json
import urllib.error
import urllib.request
from types import SimpleNamespace
from typing import Any, ClassVar

import pytest

from cordon_scanner.intel.provenance import attest
from cordon_scanner.intel.provenance.bazel_provenance import (
    MAX_BYTES,
    MEDIA_TYPE,
    BazelProvenance,
    ModuleCheck,
    _GitHubRedirects,
)

SOURCE = json.dumps(
    {
        "url": "https://github.com/o/r/releases/download/v1/r-1.tar.gz",
        "integrity": "sha256:" + "a" * 64,
    }
).encode()
ARCHIVE = "a" * 64
METADATA = json.dumps({"repository": ["github:o/r"]}).encode()
BUNDLE = b'{"bundle": 1}\n\n{"bundle": 2}\n'


class Registry:
    """The registry's files by path, and the bundles by address."""

    def __init__(self, **files: bytes | BaseException | None) -> None:
        self.files = files
        self.asked: list[str] = []

    def module_file(self, *parts: str) -> bytes | None:
        key = parts[-1]
        self.asked.append("/".join(parts))
        answer = self.files.get(key)
        if isinstance(answer, BaseException):
            raise answer
        return answer


class Built:
    """The registry's documents, built by hand."""

    @staticmethod
    def sha(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def attestations(**entries: Any) -> bytes:
        return json.dumps({"mediaType": MEDIA_TYPE + ".v1", "attestations": entries}).encode()

    @staticmethod
    def entry(
        url: str = "https://github.com/o/r/releases/download/v1/bundle.jsonl", body: bytes = BUNDLE
    ) -> dict[str, str]:
        return {"url": url, "integrity": "sha256:" + Built.sha(body)}


sha, attestations, entry = Built.sha, Built.attestations, Built.entry


class Setup:
    @staticmethod
    def install(
        monkeypatch: pytest.MonkeyPatch,
        registry: Registry,
        *,
        bundle: bytes | BaseException = BUNDLE,
        verdicts: list[Any] | None = None,
    ) -> None:
        monkeypatch.setattr(BazelProvenance, "_module_file", staticmethod(registry.module_file))

        def get(url: str) -> bytes:
            if isinstance(bundle, BaseException):
                raise bundle
            return bundle

        monkeypatch.setattr(BazelProvenance, "_get", staticmethod(get))
        queue = list(verdicts if verdicts is not None else [Setup.verdict("VERIFIED")])
        monkeypatch.setattr(
            attest.SigstoreVerification,
            "verify",
            staticmethod(lambda line, **kw: queue.pop(0) if len(queue) > 1 else queue[0]),
        )

    @staticmethod
    def verdict(outcome: str, detail: str = "detail") -> Any:
        return SimpleNamespace(outcome=getattr(attest.Outcome, outcome), detail=detail)


class TestWhereADownloadMayBeRedirected:
    @staticmethod
    def redirect(target: str) -> Any:
        request = urllib.request.Request("https://github.com/o/r/releases/download/v1/x")
        return _GitHubRedirects().redirect_request(request, None, 302, "Found", {}, target)

    @pytest.mark.parametrize(
        "target",
        [
            "https://github.com/o/r/releases/download/v1/x",
            "https://objects.githubusercontent.com/blob",
            "https://release-assets.githubusercontent.com/blob",
        ],
    )
    def test_github_and_its_asset_storage_are_followed(self, target: str) -> None:
        assert self.redirect(target) is not None

    @pytest.mark.parametrize(
        "target",
        [
            "http://github.com/x",
            "https://evil.example/x",
            "https://github.com.evil.example/x",
            "ftp://github.com/x",
        ],
    )
    def test_anywhere_else_is_not(self, target: str) -> None:
        assert self.redirect(target) is None


class FakeOpener:
    def __init__(self, body: bytes | None = None, failure: BaseException | None = None) -> None:
        self.body, self.failure = body, failure
        self.requests: list[urllib.request.Request] = []

    def open(self, request: urllib.request.Request, timeout: float | None = None) -> Any:
        self.requests.append(request)
        if self.failure is not None:
            raise self.failure
        stream = io.BytesIO(self.body or b"")
        stream.__enter__ = lambda: stream  # type: ignore[method-assign,assignment]
        return stream


class TestFetching:
    def test_only_https_is_fetched(self) -> None:
        with pytest.raises(ValueError, match="not https"):
            BazelProvenance._get("http://bcr.bazel.build/modules/x")

    def test_a_body_is_returned_whole(self, monkeypatch: pytest.MonkeyPatch) -> None:
        opener = FakeOpener(b"body")
        monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: opener)
        assert BazelProvenance._get("https://bcr.bazel.build/modules/x") == b"body"
        assert opener.requests[0].get_header("User-agent")

    def test_a_body_past_the_most_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            urllib.request, "build_opener", lambda *h: FakeOpener(b"x" * (MAX_BYTES + 1))
        )
        with pytest.raises(ValueError, match="response too large"):
            BazelProvenance._get("https://bcr.bazel.build/modules/x")

    def test_a_body_of_exactly_the_most_is_read(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(urllib.request, "build_opener", lambda *h: FakeOpener(b"x" * MAX_BYTES))
        assert len(BazelProvenance._get("https://bcr.bazel.build/modules/x")) == MAX_BYTES

    def test_a_module_file_is_asked_for_by_its_quoted_path(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked: list[str] = []
        monkeypatch.setattr(
            BazelProvenance, "_get", staticmethod(lambda url: asked.append(url) or b"ok")
        )
        assert BazelProvenance._module_file("a b", "1.0+x", "source.json") == b"ok"
        assert asked == ["https://bcr.bazel.build/modules/a%20b/1.0+x/source.json"]

    def test_a_file_the_registry_does_not_have_is_none_and_any_other_failure_is_raised(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def missing(url: str) -> bytes:
            raise urllib.error.HTTPError(url, 404, "no", {}, io.BytesIO(b""))  # type: ignore[arg-type]

        monkeypatch.setattr(BazelProvenance, "_get", staticmethod(missing))
        assert BazelProvenance._module_file("x", "1", "source.json") is None

        def broken(url: str) -> bytes:
            raise urllib.error.HTTPError(url, 500, "no", {}, io.BytesIO(b""))  # type: ignore[arg-type]

        monkeypatch.setattr(BazelProvenance, "_get", staticmethod(broken))
        with pytest.raises(urllib.error.HTTPError):
            BazelProvenance._module_file("x", "1", "source.json")


class TestTheRepositoriesAModuleNames:
    @pytest.mark.parametrize(
        ("metadata", "found"),
        [
            (METADATA, {"o/r": ("o", "r")}),
            (
                json.dumps(
                    {
                        "repository": [
                            "github:Owner/Repo",
                            "gitlab:x/y",
                            "github:/nope",
                            "github:nope",
                            5,
                        ]
                    }
                ).encode(),
                {"owner/repo": ("Owner", "Repo")},
            ),
            (b"not json", {}),
            (b"[]", {}),
            (b"{}", {}),
            (None, {}),
        ],
    )
    def test_only_github_ones_with_an_owner_and_a_name_are_kept_by_lowercase_name(
        self, metadata: bytes | None, found: dict[str, tuple[str, str]]
    ) -> None:
        assert BazelProvenance.repositories(metadata) == found


class TestABundleThatIsRefused:
    REPOS: ClassVar[dict[str, tuple[str, str]]] = {"o/r": ("o", "r")}

    def bundle(
        self, monkeypatch: pytest.MonkeyPatch, given: Any, body: bytes | BaseException = BUNDLE
    ) -> Any:
        Setup.install(monkeypatch, Registry(), bundle=body)
        return BazelProvenance._bundle(given, self.REPOS, "source.json")

    @pytest.mark.parametrize("given", [None, "x", {}, {"url": 5}])
    def test_an_entry_that_names_no_bundle(
        self, monkeypatch: pytest.MonkeyPatch, given: Any
    ) -> None:
        found = self.bundle(monkeypatch, given)
        assert (found.outcome, "names no bundle" in found.detail) == ("unverifiable", True)

    @pytest.mark.parametrize(
        "url",
        [
            "http://github.com/o/r/x",
            "https://evil.example/o/r/x",
            "https://github.com/o",
            "https://github.com/",
        ],
    )
    def test_a_bundle_that_is_not_a_github_release_asset(
        self, monkeypatch: pytest.MonkeyPatch, url: str
    ) -> None:
        found = self.bundle(monkeypatch, {"url": url, "integrity": "sha256:" + sha(BUNDLE)})
        assert found.outcome == "invalid" and "not a GitHub release asset" in found.detail

    def test_a_bundle_served_by_a_repository_the_module_does_not_name(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = self.bundle(
            monkeypatch, entry("https://github.com/evil/fork/releases/download/v1/b")
        )
        assert found.outcome == "invalid" and "evil/fork" in found.detail

    @pytest.mark.parametrize(
        "integrity", [None, "", "sha512:" + "a" * 128, "md5:abc", "sha256:short"]
    )
    def test_a_bundle_with_no_sha256_recorded(
        self, monkeypatch: pytest.MonkeyPatch, integrity: str | None
    ) -> None:
        given = {"url": "https://github.com/o/r/releases/download/v1/b", "integrity": integrity}
        found = self.bundle(monkeypatch, given)
        assert found.outcome == "unverifiable" and "records no sha256" in found.detail

    @pytest.mark.parametrize(
        "failure", [urllib.error.URLError("down"), OSError("reset"), ValueError("too large")]
    )
    def test_a_bundle_that_cannot_be_read(
        self, monkeypatch: pytest.MonkeyPatch, failure: BaseException
    ) -> None:
        found = self.bundle(monkeypatch, entry(), failure)
        assert found.outcome == "unverifiable" and "could not be read" in found.detail

    def test_a_bundle_that_is_not_the_one_the_registry_recorded(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = self.bundle(monkeypatch, entry(), b"another body")
        assert found.outcome == "invalid" and "its hash differs" in found.detail

    def test_a_bundle_that_matches_gives_its_nonblank_lines_and_the_repository_to_sign_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        lines, source = self.bundle(monkeypatch, entry())
        assert lines == ['{"bundle": 1}', '{"bundle": 2}'] and source == ("github.com", "o", "r")


class TestWhatTheVerifierSays:
    REPOS: ClassVar[dict[str, tuple[str, str]]] = {"o/r": ("o", "r")}

    def run(
        self, monkeypatch: pytest.MonkeyPatch, verdicts: list[Any], body: bytes = BUNDLE
    ) -> ModuleCheck:
        Setup.install(monkeypatch, Registry(), bundle=body, verdicts=verdicts)
        return BazelProvenance._verify(entry(body=body), self.REPOS, "source.json", "d" * 64)

    def test_a_bundle_the_registry_does_not_name_is_passed_on(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Setup.install(monkeypatch, Registry())
        found = BazelProvenance._verify(None, self.REPOS, "source.json", "d" * 64)
        assert found.outcome == "unverifiable"

    def test_an_empty_bundle_verifies_nothing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        found = self.run(monkeypatch, [Setup.verdict("VERIFIED")], body=b"\n  \n")
        assert found == ModuleCheck("unverifiable", "the bundle for source.json is empty")

    def test_any_line_that_verifies_is_enough_and_names_who_built_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = self.run(monkeypatch, [Setup.verdict("INVALID", "bad"), Setup.verdict("VERIFIED")])
        assert found == ModuleCheck("verified", "source.json: built by github.com/o/r")

    def test_without_one_the_first_invalid_one_says_why(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = self.run(
            monkeypatch,
            [Setup.verdict("UNVERIFIABLE", "no key"), Setup.verdict("INVALID", "wrong repo")],
        )
        assert found == ModuleCheck("invalid", "source.json's attestation: wrong repo")

    def test_with_none_invalid_the_first_answer_says_why_it_could_not_be_checked(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = self.run(
            monkeypatch,
            [Setup.verdict("UNVERIFIABLE", "no key"), Setup.verdict("UNVERIFIABLE", "other")],
        )
        assert found == ModuleCheck("unverifiable", "source.json's attestation: no key")


class TestACheckOfAModule:
    PIN = "sha256:" + sha(SOURCE)

    def files(self, **changes: Any) -> Registry:
        base: dict[str, Any] = {
            "attestations.json": attestations(**{"source.json": entry(), "r-1.tar.gz": entry()}),
            "source.json": SOURCE,
            "metadata.json": METADATA,
        }
        return Registry(**{**base, **changes})

    def check(
        self, monkeypatch: pytest.MonkeyPatch, registry: Registry, integrity: str | None, **kw: Any
    ) -> ModuleCheck:
        Setup.install(monkeypatch, registry, **kw)
        return BazelProvenance.check("rules_x", "1.0", integrity)

    def test_a_module_with_no_attestation_is_absent(self, monkeypatch: pytest.MonkeyPatch) -> None:
        found = self.check(monkeypatch, self.files(**{"attestations.json": None}), self.PIN)
        assert (
            found.outcome == "absent" and "publishes no attestation for rules_x@1.0" in found.detail
        )

    @pytest.mark.parametrize(
        "failure", [urllib.error.URLError("down"), OSError("reset"), ValueError("x")]
    )
    def test_a_registry_that_cannot_be_read_is_unverifiable(
        self, monkeypatch: pytest.MonkeyPatch, failure: BaseException
    ) -> None:
        found = self.check(monkeypatch, self.files(**{"source.json": failure}), self.PIN)
        assert found.outcome == "unverifiable" and "the registry could not be read" in found.detail

    def test_files_that_do_not_parse_are_unverifiable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for broken in ({"attestations.json": b"not json"}, {"source.json": b"not json"}):
            found = self.check(monkeypatch, self.files(**broken), self.PIN)
            assert found.outcome == "unverifiable" and "did not parse" in found.detail

    @pytest.mark.parametrize(
        "listed",
        [
            b"[]",
            json.dumps({"mediaType": "text/plain", "attestations": {}}).encode(),
            json.dumps({"mediaType": MEDIA_TYPE, "attestations": []}).encode(),
        ],
    )
    def test_an_attestation_document_in_another_format_is_not_read(
        self, monkeypatch: pytest.MonkeyPatch, listed: bytes
    ) -> None:
        found = self.check(monkeypatch, self.files(**{"attestations.json": listed}), self.PIN)
        assert found.outcome == "unverifiable" and "is not a format this reads" in found.detail

    def test_a_source_record_that_is_not_an_object_is_not_read(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = self.check(monkeypatch, self.files(**{"source.json": b"[]"}), self.PIN)
        assert found.outcome == "unverifiable"

    def test_metadata_that_names_no_github_repository_cannot_be_verified_against(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = self.check(monkeypatch, self.files(**{"metadata.json": b"{}"}), self.PIN)
        assert found.outcome == "unverifiable" and "names no GitHub repository" in found.detail

    @pytest.mark.parametrize(
        "record",
        [
            {"url": "https://x/r.tar.gz"},
            {"url": "https://x/r.tar.gz", "integrity": "sha512:" + "a" * 128},
            {"integrity": "sha256:" + "a" * 64},
            {"url": "https://x/", "integrity": "sha256:" + "a" * 64},
        ],
    )
    def test_a_source_record_with_no_sha256_archive_is_unverifiable(
        self, monkeypatch: pytest.MonkeyPatch, record: dict[str, str]
    ) -> None:
        found = self.check(
            monkeypatch,
            self.files(**{"source.json": json.dumps(record).encode()}),
            "sha256:" + "b" * 64,
        )
        assert found.outcome == "unverifiable" and "records no sha256 archive" in found.detail

    @pytest.mark.parametrize("integrity", [None, "", "sha512:" + "a" * 128, "garbage"])
    def test_a_project_that_pinned_no_sha256_is_unpinned(
        self, monkeypatch: pytest.MonkeyPatch, integrity: str | None
    ) -> None:
        found = self.check(monkeypatch, self.files(), integrity)
        assert found == ModuleCheck("unpinned", "no sha256 is pinned for rules_x@1.0")

    def test_a_pin_of_neither_file_says_the_registry_serves_another_source(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = self.check(monkeypatch, self.files(), "sha256:" + "c" * 64)
        assert found.outcome == "unverifiable" and "is not the one pinned here" in found.detail

    def test_a_pin_of_the_source_file_checks_it_and_then_the_archive_it_names(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = self.check(monkeypatch, self.files(), self.PIN)
        assert found.outcome == "verified"
        assert (
            found.detail
            == "source.json: built by github.com/o/r; r-1.tar.gz: built by github.com/o/r"
        )

    def test_a_pin_of_the_archive_checks_only_the_archive(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = self.check(monkeypatch, self.files(), "sha256:" + ARCHIVE)
        assert found == ModuleCheck("verified", "r-1.tar.gz: built by github.com/o/r")

    def test_the_first_file_that_does_not_verify_ends_the_check(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = self.check(
            monkeypatch, self.files(), self.PIN, verdicts=[Setup.verdict("INVALID", "wrong signer")]
        )
        assert found == ModuleCheck("invalid", "source.json's attestation: wrong signer")

    def test_a_file_the_attestations_do_not_list_is_unverifiable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        listed = attestations(**{"r-1.tar.gz": entry()})
        found = self.check(monkeypatch, self.files(**{"attestations.json": listed}), self.PIN)
        assert found.outcome == "unverifiable" and "names no bundle for source.json" in found.detail


class TestTheLimitsAreTheDocumentedOnes:
    def test_a_registry_response_may_be_four_mebibytes(self) -> None:
        assert MAX_BYTES == 4 * 1024 * 1024

    def test_a_release_url_of_owner_and_repository_alone_is_an_asset_of_that_repository(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Setup.install(monkeypatch, Registry())
        given = {"url": "https://github.com/o/r", "integrity": "sha256:" + sha(BUNDLE)}
        found = BazelProvenance._bundle(given, {"o/r": ("o", "r")}, "source.json")
        assert not isinstance(found, ModuleCheck)
