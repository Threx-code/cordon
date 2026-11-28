"""`RegistryClient`'s own request path and the attestation documents it fetches: what is retried, what is an answer, what a
compressed or oversized or unreadable body says, which hosts an attestation URL may name, and which PyPI file a pin is.
"""

from __future__ import annotations

import gzip
import io
import urllib.error
import urllib.request
from typing import Any

import pytest

from cordon_scanner.intel.registries import registry_client as module
from cordon_scanner.intel.registries.registry_client import RegistryClient
from cordon_scanner.intel.registries.registry_request import (
    PackageNotFound,
    RegistryError,
)

URL = "https://registry.npmjs.org/left-pad"


class Answer:
    def __init__(self, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.body, self.headers = body, headers or {}

    def read(self, limit: int) -> bytes:
        return self.body[:limit]

    def __enter__(self) -> Answer:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class Opener:
    def __init__(self, outcomes: list[Any]) -> None:
        self.outcomes = outcomes
        self.requests: list[urllib.request.Request] = []

    def open(self, request: urllib.request.Request, timeout: float) -> Answer:
        self.requests.append(request)
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def http_error(code: int) -> urllib.error.HTTPError:
        return urllib.error.HTTPError(URL, code, "status", {}, io.BytesIO(b""))  # type: ignore[arg-type]


    @staticmethod
    def served(monkeypatch: pytest.MonkeyPatch, answer: Any) -> list[str]:
        asked: list[str] = []

        def fetch(
            url: str, *, accept: str = "application/json", array: bool = False
        ) -> Any:
            asked.append(url)
            if isinstance(answer, Exception):
                raise answer
            return answer(url) if callable(answer) else answer

        monkeypatch.setattr(RegistryClient, "_fetch", staticmethod(fetch))
        return asked


    @staticmethod
    def other_not_asked(asked: list[str]) -> bool:
        return all("other" not in url for url in asked)


class Fixtures:
    """The fixtures the tests below use."""

    @pytest.fixture
    def opener(self, monkeypatch: pytest.MonkeyPatch):
        slept: list[float] = []
        monkeypatch.setattr(module.time, "sleep", slept.append)

        def install(*outcomes: Any) -> Opener:
            fake = Opener(list(outcomes))
            monkeypatch.setattr(urllib.request, "build_opener", lambda *a: fake)
            fake.slept = slept  # type: ignore[attr-defined]
            return fake

        return install


class TestFetch(Fixtures):
    def test_a_plain_http_address_is_refused_before_any_request(self, opener) -> None:
        fake = opener()
        with pytest.raises(RegistryError, match=r"non-HTTPS registry URL: http"):
            RegistryClient._fetch("http://registry.npmjs.org/x")
        assert fake.requests == []

    def test_an_object_is_returned_and_the_request_carries_the_accept_header(
        self, opener
    ) -> None:
        fake = opener(Answer(b'{"name": "left-pad"}'))
        assert RegistryClient._fetch(
            URL, accept="application/vnd.npm.install-v1+json"
        ) == {"name": "left-pad"}
        assert (
            fake.requests[0].get_header("Accept")
            == "application/vnd.npm.install-v1+json"
        )
        assert fake.requests[0].get_header("Accept-encoding") == "gzip"

    def test_an_array_endpoint_is_wrapped_only_when_asked_for(self, opener) -> None:
        opener(Answer(b'[{"a": 1}]'), Answer(b'[{"a": 1}]'))
        assert RegistryClient._fetch(URL, array=True) == {"items": [{"a": 1}]}
        with pytest.raises(
            RegistryError, match=r"unexpected response shape from registry\.npmjs\.org"
        ):
            RegistryClient._fetch(URL)

    def test_a_scalar_body_is_an_unexpected_shape(self, opener) -> None:
        opener(Answer(b'"hello"'))
        with pytest.raises(RegistryError, match=r"unexpected response shape"):
            RegistryClient._fetch(URL, array=True)

    def test_a_body_that_is_not_json_is_unreadable(self, opener) -> None:
        opener(Answer(b"<html>"))
        with pytest.raises(
            RegistryError, match=r"unreadable response from registry\.npmjs\.org"
        ):
            RegistryClient._fetch(URL)

    def test_a_missing_package_is_not_found_and_not_retried(self, opener) -> None:
        fake = opener(Kit.http_error(404))
        with pytest.raises(
            PackageNotFound, match=r"registry\.npmjs\.org has no package by that name"
        ):
            RegistryClient._fetch(URL)
        assert len(fake.requests) == 1

    def test_a_status_that_is_an_answer_is_raised_at_once(self, opener) -> None:
        fake = opener(Kit.http_error(403))
        with pytest.raises(RegistryError, match=r"HTTP 403 from registry\.npmjs\.org"):
            RegistryClient._fetch(URL)
        assert len(fake.requests) == 1

    def test_a_busy_registry_is_asked_again_with_a_growing_wait_and_then_answers(
        self, opener
    ) -> None:
        fake = opener(Kit.http_error(503), Kit.http_error(429), Answer(b'{"ok": true}'))
        assert RegistryClient._fetch(URL) == {"ok": True}
        assert len(fake.requests) == 3
        assert fake.slept == [
            module.RETRY_BACKOFF_SECONDS,
            module.RETRY_BACKOFF_SECONDS * 2,
        ]

    def test_a_registry_that_stays_busy_is_given_up_on_after_the_attempts(
        self, opener
    ) -> None:
        fake = opener(*[Kit.http_error(503) for _ in range(module.RETRY_ATTEMPTS)])
        with pytest.raises(RegistryError, match=r"HTTP 503 from registry\.npmjs\.org"):
            RegistryClient._fetch(URL)
        assert len(fake.requests) == module.RETRY_ATTEMPTS

    def test_a_transport_failure_is_retried_and_then_says_what_failed(
        self, opener
    ) -> None:
        fake = opener(
            *[
                urllib.error.URLError(ConnectionResetError("reset by peer"))
                for _ in range(module.RETRY_ATTEMPTS)
            ]
        )
        with pytest.raises(
            RegistryError, match=r"reset by peer asking registry\.npmjs\.org"
        ):
            RegistryClient._fetch(URL)
        assert len(fake.requests) == module.RETRY_ATTEMPTS

    def test_a_transport_failure_followed_by_an_answer_is_an_answer(
        self, opener
    ) -> None:
        opener(OSError("temporary"), Answer(b'{"ok": 1}'))
        assert RegistryClient._fetch(URL) == {"ok": 1}

    def test_a_body_over_the_ceiling_is_refused(
        self, opener, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(module, "MAX_RESPONSE_BYTES", 10)
        opener(Answer(b'{"a": "' + b"x" * 20 + b'"}'))
        with pytest.raises(RegistryError, match=r"exceeded 10 bytes"):
            RegistryClient._fetch(URL)

    def test_a_body_exactly_at_the_ceiling_is_read(
        self, opener, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        body = b'{"a": 12}'
        monkeypatch.setattr(module, "MAX_RESPONSE_BYTES", len(body))
        opener(Answer(body))
        assert RegistryClient._fetch(URL) == {"a": 12}

    def test_a_gzip_body_is_expanded_whether_or_not_it_says_so(self, opener) -> None:
        packed = gzip.compress(b'{"zipped": true}')
        opener(Answer(packed, {"Content-Encoding": "gzip"}), Answer(packed))
        assert RegistryClient._fetch(URL) == {"zipped": True}
        assert RegistryClient._fetch(URL) == {"zipped": True}

    def test_a_gzip_body_that_is_not_gzip_is_unreadable(self, opener) -> None:
        opener(Answer(b"not gzip at all", {"Content-Encoding": "gzip"}))
        with pytest.raises(
            RegistryError,
            match=r"unreadable compressed response from registry\.npmjs\.org",
        ):
            RegistryClient._fetch(URL)

    def test_a_truncated_gzip_body_is_unreadable(self, opener) -> None:
        opener(Answer(gzip.compress(b"x" * 1000)[:-8], {"Content-Encoding": "gzip"}))
        with pytest.raises(RegistryError, match=r"unreadable compressed response"):
            RegistryClient._fetch(URL)

    def test_a_gzip_body_that_expands_past_the_ceiling_is_refused(
        self, opener, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(module, "MAX_RESPONSE_BYTES", 100)
        opener(
            Answer(
                gzip.compress(b'{"a": "' + b"x" * 5000 + b'"}'),
                {"Content-Encoding": "gzip"},
            )
        )
        with pytest.raises(RegistryError, match=r"expands past 100 bytes"):
            RegistryClient._fetch(URL)


class TestPypiFileForAVersion(Fixtures):
    @pytest.mark.parametrize(
        "filename",
        [
            "foo-1.2.tar.gz",
            "foo-1.2-py3-none-any.whl",
            "foo-1.2.zip",
            "foo-1.2",
            "Foo-1.2.TAR.GZ",
        ],
    )
    def test_a_file_of_the_version_is_one(self, filename: str) -> None:
        assert RegistryClient._is_file_for_version(filename, "1.2")

    @pytest.mark.parametrize(
        "filename",
        ["foo-1.2.3.tar.gz", "foo-1.20.tar.gz", "foo-0.1.2.tar.gz", "foo.tar.gz"],
    )
    def test_a_file_of_another_version_is_not(self, filename: str) -> None:
        assert not RegistryClient._is_file_for_version(filename, "1.2")

    def test_a_later_occurrence_of_the_marker_is_still_found(self) -> None:
        assert RegistryClient._is_file_for_version("foo-1.2.3-1.2.tar.gz", "1.2")


class TestPypiAttestationCount(Fixtures):
    def files(self, *entries: Any) -> dict[str, Any]:
        return {"files": list(entries)}

    def entry(self, name: str, uploaded: str, provenance: Any = None) -> dict[str, Any]:
        out: dict[str, Any] = {"filename": name, "upload-time": uploaded}
        if provenance is not None:
            out["provenance"] = provenance
        return out

    def test_an_attested_file_of_the_version_is_seen(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.served(
            monkeypatch,
            self.files(
                self.entry(
                    "foo-1.0.tar.gz", "2026-01-02", "https://pypi.org/integrity/x"
                )
            ),
        )
        assert RegistryClient._pypi_attestations("foo", "1.0") == (True, 0)

    def test_an_unattested_version_counts_the_attested_releases_that_came_before_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.served(
            monkeypatch,
            self.files(
                self.entry(
                    "foo-0.8.tar.gz", "2025-06-01", "https://pypi.org/integrity/a"
                ),
                self.entry(
                    "foo-0.9.tar.gz", "2025-09-01", "https://pypi.org/integrity/b"
                ),
                self.entry(
                    "foo-1.1.tar.gz", "2026-03-01", "https://pypi.org/integrity/c"
                ),
                "not an entry",
                self.entry("foo-1.0.tar.gz", "2026-01-02"),
                self.entry("foo-1.0-py3-none-any.whl", "2026-01-03"),
            ),
        )
        assert RegistryClient._pypi_attestations("foo", "1.0") == (False, 2)

    def test_a_version_the_index_does_not_list_has_no_attestation_and_no_earlier_count(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.served(
            monkeypatch,
            self.files(
                self.entry(
                    "foo-0.8.tar.gz", "2025-06-01", "https://pypi.org/integrity/a"
                )
            ),
        )
        assert RegistryClient._pypi_attestations("foo", "1.0") == (False, 0)

    def test_an_unanswered_question_is_no_attestation_seen(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.served(monkeypatch, RegistryError("down"))
        assert RegistryClient._pypi_attestations("foo", "1.0") == (False, 0)

    def test_a_file_list_that_is_not_a_list_is_no_attestation_seen(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.served(monkeypatch, {"files": "none"})
        assert RegistryClient._pypi_attestations("foo", "1.0") == (False, 0)

    def test_the_name_is_quoted_into_the_simple_index_path(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked = Kit.served(monkeypatch, {"files": []})
        RegistryClient._pypi_attestations("a/b", "1.0")
        assert asked == ["https://pypi.org/simple/a%2Fb/"]


class TestAttestationPayloads(Fixtures):
    def test_no_version_gives_nothing_and_asks_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked = Kit.served(monkeypatch, {})
        assert RegistryClient.attestation_payload("npm", "left-pad", None) is None
        assert asked == []

    def test_an_ecosystem_with_no_attestations_gives_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked = Kit.served(monkeypatch, {})
        assert RegistryClient.attestation_payload("cargo", "serde", "1.0.0") is None
        assert asked == []

    def test_a_registry_that_cannot_be_reached_gives_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.served(monkeypatch, RegistryError("down"))
        assert RegistryClient.attestation_payload("npm", "left-pad", "1.0.0") is None

    def test_npm_follows_the_attestations_url_the_packument_names(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        url = "https://registry.npmjs.org/-/npm/v1/attestations/left-pad@1.0.0"
        documents: dict[str, Any] = {
            "https://registry.npmjs.org/left-pad": {
                "versions": {"1.0.0": {"dist": {"attestations": {"url": url}}}}
            },
            url: {"attestations": [1]},
        }
        asked = Kit.served(monkeypatch, lambda u: documents[u])
        assert RegistryClient.attestation_payload("npm", "left-pad", "1.0.0") == {
            "attestations": [1]
        }
        assert asked[-1] == url

    def test_npm_with_no_attestations_url_gives_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.served(monkeypatch, {"versions": {"1.0.0": {"dist": {}}}})
        assert RegistryClient.attestation_payload("npm", "left-pad", "1.0.0") is None

    def test_an_attestations_url_off_the_ecosystems_hosts_is_refused_and_not_fetched(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        evil = "https://evil.example/attestations"
        asked = Kit.served(
            monkeypatch,
            {"versions": {"1.0.0": {"dist": {"attestations": {"url": evil}}}}},
        )
        assert RegistryClient.attestation_payload("npm", "left-pad", "1.0.0") is None
        assert evil not in asked
        with pytest.raises(
            RegistryError, match=r"off the npm allowlist: 'evil\.example'"
        ):
            RegistryClient._fetch_from_allowlist(evil, "npm")
        with pytest.raises(RegistryError, match=r"allowlist"):
            RegistryClient._fetch_from_allowlist(evil, "an ecosystem nobody lists")

    def test_pypi_gives_the_provenance_of_the_file_with_the_pinned_digest_only(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        wheel = "https://pypi.org/integrity/foo/1.0/foo-1.0-py3-none-any.whl/provenance"
        sdist = "https://pypi.org/integrity/foo/1.0/foo-1.0.tar.gz/provenance"
        simple = {
            "files": [
                "junk",
                {
                    "filename": "foo-0.9.tar.gz",
                    "hashes": {"sha256": "aa"},
                    "provenance": "https://pypi.org/integrity/other",
                },
                {
                    "filename": "foo-1.0-py3-none-any.whl",
                    "hashes": {"sha256": "BB"},
                    "provenance": wheel,
                },
                {
                    "filename": "foo-1.0.tar.gz",
                    "hashes": {"sha256": "cc"},
                    "provenance": sdist,
                },
            ]
        }
        asked = Kit.served(monkeypatch, lambda u: simple if "simple" in u else {"which": u})
        assert RegistryClient.attestation_payload("pypi", "foo", "1.0", "CC") == {
            "which": sdist
        }
        assert RegistryClient.attestation_payload("pypi", "foo", "1.0", "bb") == {
            "which": wheel
        }
        assert RegistryClient.attestation_payload("pypi", "foo", "1.0", "dd") is None
        assert RegistryClient.attestation_payload("pypi", "foo", "1.0") == {
            "which": wheel
        }
        assert Kit.other_not_asked(asked)

    def test_pypi_with_a_file_list_that_is_not_a_list_gives_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.served(monkeypatch, {"files": {}})
        assert RegistryClient.attestation_payload("pypi", "foo", "1.0") is None

    def test_pypi_file_with_hashes_that_are_not_a_table_never_matches_a_digest(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.served(
            monkeypatch,
            {
                "files": [
                    {
                        "filename": "foo-1.0.tar.gz",
                        "hashes": "x",
                        "provenance": "https://pypi.org/p",
                    }
                ]
            },
        )
        assert RegistryClient.attestation_payload("pypi", "foo", "1.0", "aa") is None

    def test_rubygems_names_its_bundles(self, monkeypatch: pytest.MonkeyPatch) -> None:
        asked = Kit.served(monkeypatch, {"items": [{"b": 1}]})
        assert RegistryClient.attestation_payload("rubygems", "rails", "7.1.0") == {
            "bundles": [{"b": 1}]
        }
        assert asked == ["https://rubygems.org/api/v1/attestations/rails-7.1.0.json"]

    def test_rubygems_with_no_bundles_gives_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.served(monkeypatch, {"items": []})
        assert RegistryClient.attestation_payload("rubygems", "rails", "7.1.0") is None

    @pytest.mark.parametrize(
        ("name", "version"),
        [("a/b", "1"), ("a..b", "1"), ("rails", "1 2"), ("rails", "../1"), ("", "1")],
    )
    def test_rubygems_never_builds_a_url_from_a_name_that_could_climb(
        self, monkeypatch: pytest.MonkeyPatch, name: str, version: str
    ) -> None:
        asked = Kit.served(monkeypatch, {"items": [1]})
        assert RegistryClient._rubygems_attestation_payload(name, version) is None
        assert asked == []

    def test_maven_gives_the_bundle_beside_the_jar(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked = Kit.served(monkeypatch, {"messageSignature": {}})
        assert RegistryClient.attestation_payload(
            "maven", "org.apache:commons", "1.0"
        ) == {"bundle": {"messageSignature": {}}}
        assert asked == [
            "https://repo.maven.apache.org/maven2/org/apache/commons/1.0/commons-1.0.jar.sigstore.json"
        ]

    def test_maven_with_an_empty_document_gives_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.served(monkeypatch, {})
        assert (
            RegistryClient.attestation_payload("gradle", "org.apache:commons", "1.0")
            is None
        )

    @pytest.mark.parametrize(
        ("name", "version"),
        [
            ("noartifact", "1"),
            (":artifact", "1"),
            ("g:", "1"),
            ("g/x:a", "1"),
            ("g..x:a", "1"),
            ("g:a", "1/2"),
            ("g:a", ".."),
        ],
    )
    def test_maven_never_builds_a_url_from_a_name_or_version_that_could_climb(
        self, monkeypatch: pytest.MonkeyPatch, name: str, version: str
    ) -> None:
        asked = Kit.served(monkeypatch, {"x": 1})
        assert RegistryClient._maven_attestation_payload(name, version) is None
        assert asked == []


class TestNpmWeeklyDownloadsAndAge(Fixtures):
    def test_the_weekly_count_is_the_registrys_integer(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked = Kit.served(monkeypatch, {"downloads": 1234})
        assert RegistryClient._npm_weekly_downloads("@scope/pkg") == 1234
        assert asked[0].endswith("/downloads/point/last-week/@scope/pkg")

    def test_a_count_that_is_not_an_integer_or_an_unanswered_question_is_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.served(monkeypatch, {"downloads": "many"})
        assert RegistryClient._npm_weekly_downloads("pkg") is None
        Kit.served(monkeypatch, RegistryError("down"))
        assert RegistryClient._npm_weekly_downloads("pkg") is None

    def test_the_version_manifest_asks_for_that_version_with_the_name_unquoted_at_the_scope(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked = Kit.served(monkeypatch, {"name": "@scope/pkg"})
        assert RegistryClient.version_manifest("@scope/pkg", "1.0.0+b/1") == {
            "name": "@scope/pkg"
        }
        assert asked == ["https://registry.npmjs.org/@scope/pkg/1.0.0%2Bb%2F1"]

    def test_younger_than_is_false_for_nothing_and_for_a_time_it_cannot_read(
        self,
    ) -> None:
        assert not RegistryClient.younger_than(None, 90)
        assert not RegistryClient.younger_than("", 90)
        assert not RegistryClient.younger_than("last tuesday", 90)

    def test_younger_than_compares_days_and_reads_a_time_with_no_zone_as_utc(
        self,
    ) -> None:
        import datetime as dt

        now = dt.datetime.now(dt.UTC)
        recent = (now - dt.timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%S")
        old = (now - dt.timedelta(days=200)).strftime("%Y-%m-%dT%H:%M:%SZ")
        assert RegistryClient.younger_than(recent, 90)
        assert not RegistryClient.younger_than(old, 90)
        assert not RegistryClient.younger_than(recent, 10)
