"""Terraform providers' signed checksums (`intel/terraform_provenance`), checked as `terraform init` checks them.

Offline: the registry is stood in for; the registry's download answer, the `SHA256SUMS` file, its detached signature and the
signing key are the real ones for hashicorp/random 3.6.3 (`terraform/`, fetched from registry.terraform.io and
releases.hashicorp.com on 2026-11-25), so the signature check is the real one. What is tested is everything around it: which
key vouches, the locked zip hash against the signed lines, and what each failure is called."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.intel.provenance import openpgp
from cordon_scanner.intel.provenance.terraform_provenance import TerraformProvenance
from support import ROOT

DATA = ROOT / "tests" / "unit" / "intel" / "provenance" / "terraform"
ANSWER: dict[str, Any] = json.loads((DATA / "download.json").read_text(encoding="utf-8"))
SUMS = (DATA / "SHA256SUMS").read_bytes()
SIGNATURE = (DATA / "SHA256SUMS.sig").read_bytes()
LOCKED = "zh:" + SUMS.decode().splitlines()[0].split()[0]
NAME, VERSION = "hashicorp/random", "3.6.3"


class Registry:
    def __init__(
        self,
        monkeypatch: pytest.MonkeyPatch,
        *,
        answer: dict[str, Any] | None = None,
        sums: bytes | None = SUMS,
        signature: bytes | None = SIGNATURE,
        down: bool = False,
    ) -> None:
        self.answer = answer if answer is not None else ANSWER
        self.asked: list[str] = []

        def get(url: str, limit: int) -> bytes | None:
            self.asked.append(url)
            if down:
                raise OSError("unreachable")
            if url.startswith("https://registry.terraform.io/"):
                return json.dumps(self.answer).encode()
            if url == self.answer.get("shasums_url"):
                return sums
            if url == self.answer.get("shasums_signature_url"):
                return signature
            return None

        monkeypatch.setattr(TerraformProvenance, "_get", staticmethod(get))


class Keyrings:
    @staticmethod
    def of_registry_key(tmp_path: Path) -> openpgp.Keyring:
        """The operator trusts the key HashiCorp registered: the one the registry serves."""
        armor = ANSWER["signing_keys"]["gpg_public_keys"][0]["ascii_armor"]
        path = tmp_path / "hashicorp.asc"
        path.write_text(armor, encoding="utf-8")
        return openpgp.OpenPgp.load((str(path),))


class TestASignedReleaseTheOperatorTrusts:
    def test_it_is_verified_and_says_what_it_covers(self, monkeypatch, tmp_path) -> None:
        Registry(monkeypatch)
        check = TerraformProvenance.check(NAME, VERSION, LOCKED, Keyrings.of_registry_key(tmp_path))
        assert check.outcome == "verified" and "lists the locked zip" in check.detail

    def test_the_registry_is_asked_for_the_release_and_nothing_else_of_it(
        self, monkeypatch, tmp_path
    ) -> None:
        registry = Registry(monkeypatch)
        TerraformProvenance.check(NAME, VERSION, LOCKED, Keyrings.of_registry_key(tmp_path))
        assert registry.asked[0].endswith("/hashicorp/random/3.6.3/download/linux/amd64")
        assert len(registry.asked) == 3 and all(
            url.startswith("https://") for url in registry.asked
        )


class TestASignatureOnlyTheRegistryVouchesFor:
    def test_it_is_not_called_verified(self, monkeypatch) -> None:
        Registry(monkeypatch)
        check = TerraformProvenance.check(NAME, VERSION, LOCKED, openpgp.Keyring())
        assert check.outcome == "unconfigured"
        assert "which the registry serves" in check.detail and "--keyring" in check.detail


class TestWhatIsRefused:
    def test_checksums_edited_after_signing(self, monkeypatch, tmp_path) -> None:
        Registry(monkeypatch, sums=SUMS.replace(b"a", b"b", 1))
        check = TerraformProvenance.check(NAME, VERSION, LOCKED, Keyrings.of_registry_key(tmp_path))
        assert check.outcome == "invalid" and "does not verify" in check.detail

    def test_a_locked_zip_the_signed_list_does_not_hold(self, monkeypatch, tmp_path) -> None:
        Registry(monkeypatch)
        other = "zh:" + "0" * 64
        check = TerraformProvenance.check(NAME, VERSION, other, Keyrings.of_registry_key(tmp_path))
        assert check.outcome == "invalid" and "no line of the signed checksums" in check.detail

    def test_a_signature_by_a_key_the_operator_does_not_hold_and_the_registry_does_not_serve(
        self, monkeypatch, tmp_path
    ) -> None:
        stripped = {**ANSWER, "signing_keys": {"gpg_public_keys": []}}
        Registry(monkeypatch, answer=stripped)
        check = TerraformProvenance.check(NAME, VERSION, LOCKED, Keyrings.of_registry_key(tmp_path))
        assert check.outcome == "verified"  # the operator's own keyring holds the signer
        check = TerraformProvenance.check(NAME, VERSION, LOCKED, openpgp.Keyring())
        assert check.outcome == "invalid"

    def test_a_registry_checksum_that_the_signed_list_does_not_hold(
        self, monkeypatch, tmp_path
    ) -> None:
        Registry(monkeypatch, answer={**ANSWER, "shasum": "f" * 64})
        check = TerraformProvenance.check(NAME, VERSION, LOCKED, Keyrings.of_registry_key(tmp_path))
        assert check.outcome == "invalid" and "registry's own checksum" in check.detail


class TestWhatCannotBeAnswered:
    def test_a_lock_that_pins_only_the_package_hash(self, monkeypatch, tmp_path) -> None:
        Registry(monkeypatch)
        check = TerraformProvenance.check(
            NAME, VERSION, "h1:abc=", Keyrings.of_registry_key(tmp_path)
        )
        assert check.outcome == "unverifiable" and "no zip hash" in check.detail

    def test_a_release_with_no_signature_file(self, monkeypatch) -> None:
        stripped = {k: v for k, v in ANSWER.items() if k != "shasums_signature_url"}
        Registry(monkeypatch, answer=stripped)
        assert (
            TerraformProvenance.check(NAME, VERSION, LOCKED, openpgp.Keyring()).outcome == "absent"
        )

    def test_a_signature_file_the_host_does_not_hold(self, monkeypatch) -> None:
        Registry(monkeypatch, signature=None)
        assert (
            TerraformProvenance.check(NAME, VERSION, LOCKED, openpgp.Keyring()).outcome == "absent"
        )

    def test_a_release_the_registry_does_not_hold(self, monkeypatch) -> None:
        monkeypatch.setattr(TerraformProvenance, "_get", staticmethod(lambda url, limit: None))
        check = TerraformProvenance.check(NAME, VERSION, LOCKED, openpgp.Keyring())
        assert check.outcome == "unverifiable" and "does not hold" in check.detail

    def test_a_registry_that_cannot_be_reached(self, monkeypatch) -> None:
        Registry(monkeypatch, down=True)
        assert (
            TerraformProvenance.check(NAME, VERSION, LOCKED, openpgp.Keyring()).outcome
            == "unverifiable"
        )

    @pytest.mark.parametrize("name", ["random", "a/b/c", "Hashi Corp/random", "../x/y", ""])
    def test_an_address_that_is_not_a_provider_is_not_asked(self, monkeypatch, name: str) -> None:
        registry = Registry(monkeypatch)
        assert (
            TerraformProvenance.check(name, VERSION, LOCKED, openpgp.Keyring()).outcome
            == "unverifiable"
        )
        assert registry.asked == []

    @pytest.mark.parametrize("version", ["", "../1", "1 2", "1/2"])
    def test_a_version_the_registry_cannot_serve_is_not_asked(
        self, monkeypatch, version: str
    ) -> None:
        registry = Registry(monkeypatch)
        assert (
            TerraformProvenance.check(NAME, version, LOCKED, openpgp.Keyring()).outcome
            == "unverifiable"
        )
        assert registry.asked == []


class TestTheSignedSums:
    def test_a_line_that_is_not_a_sum_refuses_the_file(self) -> None:
        assert TerraformProvenance.signed_sums(b"not a sum line\n") is None

    def test_the_real_file_lists_each_platform(self) -> None:
        sums = TerraformProvenance.signed_sums(SUMS)
        assert sums is not None and len(sums) >= 10


class Served:
    """urllib's opener, stood in: each open answers with `body`, or raises `error`."""

    def __init__(self, body: bytes = b"", error: Exception | None = None) -> None:
        self.body, self.error = body, error

    def __call__(self, *handlers: Any) -> Served:
        return self

    def open(self, request: Any, timeout: float) -> Any:
        import io

        if self.error is not None:
            raise self.error
        return io.BytesIO(self.body)


class TestTheRegistryRead:
    @staticmethod
    def http_error(code: int) -> Exception:
        import io
        import urllib.error

        return urllib.error.HTTPError("https://x.test", code, "no", {}, io.BytesIO())  # type: ignore[arg-type]

    def test_only_https_is_read(self) -> None:
        with pytest.raises(ValueError, match="not https"):
            TerraformProvenance._get("http://registry.test/x", 10)

    def test_a_body_is_read_and_one_past_the_cap_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import urllib.request

        monkeypatch.setattr(urllib.request, "build_opener", Served(b"abc"))
        assert TerraformProvenance._get("https://registry.test/x", 3) == b"abc"
        with pytest.raises(ValueError, match="too large"):
            TerraformProvenance._get("https://registry.test/x", 2)

    def test_a_missing_file_is_none_and_a_server_error_is_raised(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import urllib.error
        import urllib.request

        monkeypatch.setattr(urllib.request, "build_opener", Served(error=self.http_error(404)))
        assert TerraformProvenance._get("https://registry.test/x", 3) is None
        monkeypatch.setattr(urllib.request, "build_opener", Served(error=self.http_error(500)))
        with pytest.raises(urllib.error.HTTPError):
            TerraformProvenance._get("https://registry.test/x", 3)

    def test_a_sums_file_with_blank_lines_is_read_and_an_empty_one_is_none(self) -> None:
        digest = "a" * 64
        assert TerraformProvenance.signed_sums(f"\n{digest}  p.zip\n\n".encode()) == {
            digest: "p.zip"
        }
        assert TerraformProvenance.signed_sums(b"\n") is None


class TestWhatTheChecksCannotRead:
    def test_an_answer_naming_no_checksums_file_is_unverifiable(
        self, monkeypatch, tmp_path
    ) -> None:
        Registry(monkeypatch, answer={k: v for k, v in ANSWER.items() if k != "shasums_url"})
        check = TerraformProvenance.check(NAME, VERSION, LOCKED, Keyrings.of_registry_key(tmp_path))
        assert check.outcome == "unverifiable" and "names no checksums file" in check.detail

    def test_a_checksums_file_that_cannot_be_downloaded_is_unverifiable(
        self, monkeypatch, tmp_path
    ) -> None:
        Registry(monkeypatch, sums=None)
        check = TerraformProvenance.check(NAME, VERSION, LOCKED, Keyrings.of_registry_key(tmp_path))
        assert check.outcome == "unverifiable" and "could not be downloaded" in check.detail

    @staticmethod
    def signed_by(monkeypatch, expires: Any) -> None:
        from types import SimpleNamespace

        verified = SimpleNamespace(
            outcome=openpgp.Outcome.VERIFIED, expires=expires, signer="K", detail=""
        )
        monkeypatch.setattr(openpgp.OpenPgp, "verify", staticmethod(lambda *a, **k: verified))

    def test_a_key_that_has_expired_is_invalid(self, monkeypatch) -> None:
        from datetime import UTC, datetime

        self.signed_by(monkeypatch, datetime(2000, 1, 1, tzinfo=UTC))
        check = TerraformProvenance._judge("p 1", ANSWER, SUMS, b"sig", LOCKED, openpgp.Keyring(()))
        assert check.outcome == "invalid" and "expired on 2000-01-01" in check.detail

    def test_a_signed_file_that_is_not_a_list_of_sums_is_invalid(self, monkeypatch) -> None:
        self.signed_by(monkeypatch, None)
        check = TerraformProvenance._judge(
            "p 1", ANSWER, b"not a sum\n", b"sig", LOCKED, openpgp.Keyring(())
        )
        assert check.outcome == "invalid" and "not a list of SHA-256 sums" in check.detail
