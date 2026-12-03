"""Helm chart provenance: the HTTPS fetch, the signed checksums, the refusals of an index and of an OCI reference."""

from __future__ import annotations

import hashlib
import io
import urllib.error
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from cordon_scanner.intel.provenance import openpgp
from cordon_scanner.intel.provenance.helm_provenance import HelmProvenance
from cordon_scanner.intel.registries.image_registries import ImageRegistries
from cordon_scanner.intel.registries.registry_client import PackageNotFound
from cordon_scanner.intel.registries.registry_http import RegistryHttp
from support import ROOT

DATA = ROOT / "tests" / "unit" / "data" / "openpgp"
PROV = (DATA / "cert-manager-v1.21.2.tgz.prov").read_bytes()
SUM = "73a56e1728edd6c99f1f31082618c3259d279a76b7ebd3d4bdc5475c2442d34a"
SOURCE = "https://charts.jetstack.io"
ARCHIVE = f"{SOURCE}/charts/cert-manager-v1.21.2.tgz"
INDEX = b"""apiVersion: v1
entries:
  cert-manager:
  - name: cert-manager
    version: v1.21.2
    urls:
    - charts/cert-manager-v1.21.2.tgz
"""
PROVENANCE_LAYER = "application/vnd.cncf.helm.chart.provenance.v1.prov"
CHART_LAYER = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"


class Served:
    """A response with a body, as the opener returns it."""

    def __init__(self, body: bytes) -> None:
        self.body = io.BytesIO(body)

    def read(self, size: int = -1) -> bytes:
        return self.body.read(size)

    def __enter__(self) -> Served:
        return self

    def __exit__(self, *_: object) -> None:
        return None


class Opener:
    def __init__(self, answer: Any) -> None:
        self.answer = answer
        self.requests: list[Any] = []

    def open(self, request: Any, timeout: float) -> Any:
        self.requests.append(request)
        if isinstance(self.answer, Exception):
            raise self.answer
        return Served(self.answer)

    @staticmethod
    def error(code: int) -> urllib.error.HTTPError:
        return urllib.error.HTTPError("https://x.example/", code, "no", {}, io.BytesIO(b""))  # type: ignore[arg-type]


class Kit:
    @staticmethod
    def through(monkeypatch: pytest.MonkeyPatch, answer: Any) -> Opener:
        opener = Opener(answer)
        monkeypatch.setattr(
            "cordon_scanner.intel.provenance.helm_provenance.urllib.request.build_opener",
            lambda *_handlers: opener,
        )
        return opener

    @staticmethod
    def files(monkeypatch: pytest.MonkeyPatch, files: dict[str, Any]) -> list[str]:
        asked: list[str] = []

        def get(url: str, limit: int) -> bytes | None:
            asked.append(url)
            found = files.get(url)
            if isinstance(found, Exception):
                raise found
            return found

        monkeypatch.setattr(HelmProvenance, "_get", staticmethod(get))
        return asked

    @staticmethod
    def keyring() -> openpgp.Keyring:
        return openpgp.OpenPgp.load((str(DATA / "cert-manager.gpg"),))

    @staticmethod
    def manifest(monkeypatch: pytest.MonkeyPatch, layers: list[dict[str, str]]) -> None:
        monkeypatch.setattr(
            RegistryHttp, "oci", staticmethod(lambda url, accept: {"layers": layers})
        )


class TestTheFetch:
    def test_a_url_that_is_not_https_is_refused_before_any_request(self) -> None:
        with pytest.raises(ValueError, match="not https"):
            HelmProvenance._get("http://charts.example/index.yaml", 100)

    def test_the_body_is_returned_with_the_scanners_user_agent(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        opener = Kit.through(monkeypatch, b"index body")
        assert HelmProvenance._get("https://charts.example/index.yaml", 100) == b"index body"
        assert opener.requests[0].get_header("User-agent").startswith("cordon-scanner")

    @pytest.mark.parametrize("code", [403, 404, 410])
    def test_a_file_the_server_does_not_hold_is_none(
        self, monkeypatch: pytest.MonkeyPatch, code: int
    ) -> None:
        Kit.through(monkeypatch, Opener.error(code))
        assert HelmProvenance._get("https://charts.example/x.prov", 100) is None

    def test_any_other_status_is_raised(self, monkeypatch: pytest.MonkeyPatch) -> None:
        Kit.through(monkeypatch, Opener.error(500))
        with pytest.raises(urllib.error.HTTPError):
            HelmProvenance._get("https://charts.example/x.prov", 100)

    def test_a_body_over_the_limit_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        Kit.through(monkeypatch, b"x" * 101)
        with pytest.raises(ValueError, match="too large"):
            HelmProvenance._get("https://charts.example/x.prov", 100)

    def test_a_body_of_exactly_the_limit_is_kept(self, monkeypatch: pytest.MonkeyPatch) -> None:
        Kit.through(monkeypatch, b"x" * 100)
        assert len(HelmProvenance._get("https://charts.example/x.prov", 100) or b"") == 100


class TestTheSignedChecksums:
    def test_the_files_the_signature_covers_are_read_by_name(self) -> None:
        signed = b"name: a\nversion: 1\n...\nfiles:\n  a-1.tgz: sha256:abc\n"
        assert HelmProvenance.signed_sums(signed) == {"a-1.tgz": "sha256:abc"}

    @pytest.mark.parametrize(
        "signed",
        [
            b"name: a\nfiles:\n  a-1.tgz: sha256:abc\n",
            b"name: a\n...\nfiles: [unclosed\n",
            b"name: a\n...\n- just\n- a list\n",
            b"name: a\n...\nfiles: not-a-mapping\n",
        ],
    )
    def test_a_message_without_a_readable_files_table_has_none(self, signed: bytes) -> None:
        assert HelmProvenance.signed_sums(signed) is None


class TestTheHttpsRepository:
    @pytest.mark.parametrize(
        ("files", "words"),
        [
            ({}, "serves no index.yaml"),
            ({f"{SOURCE}/index.yaml": b"entries: [unclosed"}, "did not parse"),
            ({f"{SOURCE}/index.yaml": b"entries:\n  other: []\n"}, "lists no cert-manager v1.21.2"),
            (
                {
                    f"{SOURCE}/index.yaml": b"entries:\n  cert-manager:\n  - version: v1.21.2\n    urls: []\n"
                },
                "lists no cert-manager v1.21.2",
            ),
            ({f"{SOURCE}/index.yaml": b"- not\n- a mapping\n"}, "lists no cert-manager v1.21.2"),
        ],
    )
    def test_an_index_that_cannot_answer_is_unverifiable_and_says_why(
        self, monkeypatch: pytest.MonkeyPatch, files: dict[str, Any], words: str
    ) -> None:
        Kit.files(monkeypatch, files)
        check = HelmProvenance.check("cert-manager", "v1.21.2", SOURCE, None, Kit.keyring())
        assert check.outcome == "unverifiable" and words in check.detail

    def test_a_server_that_cannot_be_reached_is_unverifiable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.files(monkeypatch, {f"{SOURCE}/index.yaml": OSError("unreachable")})
        check = HelmProvenance.check("cert-manager", "v1.21.2", SOURCE, None, Kit.keyring())
        assert check.outcome == "unverifiable" and "OSError" in check.detail

    def test_a_package_the_registry_does_not_hold_is_unverifiable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.files(monkeypatch, {f"{SOURCE}/index.yaml": PackageNotFound("no such chart")})
        check = HelmProvenance.check("cert-manager", "v1.21.2", SOURCE, None, Kit.keyring())
        assert (
            check.outcome == "unverifiable" and "does not hold cert-manager v1.21.2" in check.detail
        )


class TestTheSignatureOnTheArchive:
    def served(self, monkeypatch: pytest.MonkeyPatch, **more: Any) -> list[str]:
        return Kit.files(
            monkeypatch,
            {f"{SOURCE}/index.yaml": INDEX, f"{ARCHIVE}.prov": PROV, **more},
        )

    def test_an_archive_that_cannot_be_downloaded_to_hash_is_unverifiable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.served(monkeypatch)
        check = HelmProvenance.check("cert-manager", "v1.21.2", SOURCE, None, Kit.keyring())
        assert (
            check.outcome == "unverifiable" and check.detail == f"{ARCHIVE} could not be downloaded"
        )

    def test_a_download_that_fails_says_what_failed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.served(monkeypatch, **{ARCHIVE: urllib.error.URLError("refused")})
        check = HelmProvenance.check("cert-manager", "v1.21.2", SOURCE, None, Kit.keyring())
        assert check.outcome == "unverifiable" and "could not be downloaded (" in check.detail

    def test_a_signature_with_no_checksum_for_the_archive_is_invalid(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.served(monkeypatch, **{ARCHIVE: b"bytes"})
        monkeypatch.setattr(
            HelmProvenance, "signed_sums", staticmethod(lambda signed: {"other.tgz": "x"})
        )
        check = HelmProvenance.check("cert-manager", "v1.21.2", SOURCE, None, Kit.keyring())
        assert (
            check.outcome == "invalid"
            and "no SHA-256 for a file named cert-manager-v1.21.2.tgz" in check.detail
        )

    def test_an_unpinned_archive_is_downloaded_and_must_be_the_signed_one(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.served(monkeypatch, **{ARCHIVE: b"the archive"})
        signed = {
            "cert-manager-v1.21.2.tgz": "sha256:" + hashlib.sha256(b"the archive").hexdigest()
        }
        monkeypatch.setattr(HelmProvenance, "signed_sums", staticmethod(lambda _signed: signed))
        check = HelmProvenance.check("cert-manager", "v1.21.2", SOURCE, None, Kit.keyring())
        assert check.outcome == "verified"

    def test_a_signature_without_a_files_table_is_invalid(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.served(monkeypatch)
        monkeypatch.setattr(HelmProvenance, "signed_sums", staticmethod(lambda signed: None))
        check = HelmProvenance.check("cert-manager", "v1.21.2", SOURCE, None, Kit.keyring())
        assert check.outcome == "invalid" and "no file checksums" in check.detail

    def test_a_key_that_expires_later_does_not_refuse_the_chart(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.served(monkeypatch)
        real = openpgp.OpenPgp.verify

        def verify(prov: bytes, ring: Any) -> Any:
            done = real(prov, ring)
            object.__setattr__(done, "expires", datetime.now(UTC) + timedelta(days=30))
            return done

        monkeypatch.setattr(openpgp.OpenPgp, "verify", staticmethod(verify))
        check = HelmProvenance.check(
            "cert-manager", "v1.21.2", SOURCE, f"sha256:{SUM}", Kit.keyring()
        )
        assert check.outcome == "verified"


class TestTheOciReference:
    @pytest.mark.parametrize(
        "source", ["oci://Bad_Host/charts", "oci://registry.example.org/../charts", "oci:///charts"]
    )
    def test_a_reference_that_is_not_a_registry_is_unverifiable(self, source: str) -> None:
        check = HelmProvenance.check("app", "1.0.0", source, None, Kit.keyring())
        assert (
            check.outcome == "unverifiable" and "is not an OCI registry reference" in check.detail
        )

    def test_a_manifest_with_no_chart_layer_is_unverifiable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.manifest(monkeypatch, [{"mediaType": PROVENANCE_LAYER, "digest": "sha256:" + "1" * 64}])
        check = HelmProvenance.check(
            "app", "1.0.0", "oci://registry.example.org/c", None, Kit.keyring()
        )
        assert check.outcome == "unverifiable" and "has no chart layer" in check.detail

    def test_a_chart_layer_that_is_not_a_sha256_digest_is_unverifiable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.manifest(monkeypatch, [{"mediaType": CHART_LAYER, "digest": "sha512:" + "1" * 64}])
        check = HelmProvenance.check(
            "app", "1.0.0", "oci://registry.example.org/c", None, Kit.keyring()
        )
        assert check.outcome == "unverifiable" and "has no chart layer" in check.detail

    def test_a_chart_published_without_a_provenance_layer_is_absent(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.manifest(monkeypatch, [{"mediaType": CHART_LAYER, "digest": "sha256:" + "2" * 64}])
        check = HelmProvenance.check(
            "app", "1.0.0", "oci://registry.example.org/c", None, Kit.keyring()
        )
        assert check.outcome == "absent" and "without a provenance file" in check.detail

    def test_a_registry_with_no_path_holds_the_chart_by_its_name_alone(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked: list[str] = []
        monkeypatch.setattr(
            RegistryHttp,
            "oci",
            staticmethod(lambda url, accept: asked.append(url) or {"layers": []}),
        )
        monkeypatch.setattr(ImageRegistries, "oci_blob", staticmethod(lambda base, digest: PROV))
        HelmProvenance.check("app", "1.0.0", "oci://registry.example.org", None, Kit.keyring())
        assert asked == ["https://registry.example.org/v2/app/manifests/1.0.0"]
