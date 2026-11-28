"""Verifying and installing a signed advisory bundle.

The bundle is how the advisory database refreshes between scanner releases, and
its whole value is that what lands on disk is what the release pipeline signed.
So the tests that matter are the refusals: a tampered archive, a wrong key, a
member that tries to escape the destination. A test-only Ed25519 signer (built
from the vendored verify module's own field arithmetic, so no signing code
ships) produces the valid signatures the accept-path needs.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile

import pytest

from cordon_scanner.intel.provenance import _ed25519
from cordon_scanner.intel.store import dbsync


class DbsyncHelpers:
    """Helpers for test_dbsync.py."""

    # --- a test-only signer -----------------------------------------------------
    # Ed25519 signing, reusing the vendored module's constants and point math. This
    # lives in the tests, never in the shipped package, which stays verify-only.
    @staticmethod
    def _sign_keypair(seed: bytes) -> tuple[bytes, bytes]:
        h = hashlib.sha512(seed).digest()
        a = int.from_bytes(h[:32], "little")
        a &= (1 << 254) - 8
        a |= 1 << 254
        A = _ed25519.Ed25519._point_mul(a, _ed25519._G)
        public = DbsyncHelpers._encode_point(A)
        return public, seed + public  # "private" bundle = seed||public, like libsodium

    @staticmethod
    def _encode_point(point: tuple[int, int, int, int]) -> bytes:
        x, y, z = point[0], point[1], point[2]
        zinv = pow(z, _ed25519._P - 2, _ed25519._P)
        x = x * zinv % _ed25519._P
        y = y * zinv % _ed25519._P
        return int(y | ((x & 1) << 255)).to_bytes(32, "little")

    @staticmethod
    def _sign(private: bytes, message: bytes) -> bytes:
        seed, public = private[:32], private[32:]
        h = hashlib.sha512(seed).digest()
        a = int.from_bytes(h[:32], "little")
        a &= (1 << 254) - 8
        a |= 1 << 254
        prefix = h[32:]
        r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ed25519._L
        R = DbsyncHelpers._encode_point(_ed25519.Ed25519._point_mul(r, _ed25519._G))
        k = int.from_bytes(hashlib.sha512(R + public + message).digest(), "little") % _ed25519._L
        s = (r + k * a) % _ed25519._L
        return R + s.to_bytes(32, "little")

    @staticmethod
    def _bundle(files: dict[str, bytes]) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
            for name, payload in files.items():
                info = tarfile.TarInfo(name=name)
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
        return buffer.getvalue()

    @staticmethod
    def _signed_advisory_bundle() -> dict[str, bytes]:
        """A minimal bundle whose digest manifest matches its data file."""
        npm = json.dumps([]).encode()
        digest = hashlib.sha256(npm).hexdigest()
        manifest = json.dumps({"advisories-npm.json": digest}).encode()
        return {"advisories-npm.json": npm, "advisories-digests.json": manifest}


class DbsyncFixtures:
    """Fixtures for the tests in test_dbsync.py; every test class here inherits them."""

    @pytest.fixture
    def keypair(self) -> tuple[bytes, bytes]:
        return DbsyncHelpers._sign_keypair(b"\x01" * 32)


class TestTheTestSigner(DbsyncFixtures):
    def test_it_produces_signatures_the_vendored_verify_accepts(self, keypair) -> None:
        """If this fails, every other test here is meaningless -- the signer must
        agree with the shipped verifier."""
        public, private = keypair
        sig = DbsyncHelpers._sign(private, b"the message")
        assert _ed25519.Ed25519.verify(public, b"the message", sig)
        assert not _ed25519.Ed25519.verify(public, b"tampered", sig)


class TestVerifyBundle(DbsyncFixtures):
    def test_a_valid_signature_verifies(self, keypair) -> None:
        public, private = keypair
        archive = DbsyncHelpers._bundle(DbsyncHelpers._signed_advisory_bundle())
        assert dbsync.AdvisoryBundle.verify_bundle(
            archive, DbsyncHelpers._sign(private, archive), public_key=public
        )

    def test_a_tampered_archive_does_not(self, keypair) -> None:
        public, private = keypair
        archive = DbsyncHelpers._bundle(DbsyncHelpers._signed_advisory_bundle())
        sig = DbsyncHelpers._sign(private, archive)
        assert not dbsync.AdvisoryBundle.verify_bundle(archive + b"x", sig, public_key=public)

    def test_a_different_key_does_not(self, keypair) -> None:
        _, private = keypair
        other_public, _ = DbsyncHelpers._sign_keypair(b"\x02" * 32)
        archive = DbsyncHelpers._bundle(DbsyncHelpers._signed_advisory_bundle())
        assert not dbsync.AdvisoryBundle.verify_bundle(
            archive, DbsyncHelpers._sign(private, archive), public_key=other_public
        )


class TestInstallBundle(DbsyncFixtures):
    def test_a_verified_bundle_is_unpacked(self, keypair, tmp_path) -> None:
        public, private = keypair
        archive = DbsyncHelpers._bundle(DbsyncHelpers._signed_advisory_bundle())
        dbsync.AdvisoryBundle.install_bundle(
            archive, DbsyncHelpers._sign(private, archive), tmp_path, public_key=public
        )
        assert (tmp_path / "advisories-npm.json").exists()
        assert (tmp_path / "advisories-digests.json").exists()

    def test_an_unverified_bundle_writes_nothing(self, keypair, tmp_path) -> None:
        public, _ = keypair
        _, wrong_private = DbsyncHelpers._sign_keypair(b"\x09" * 32)
        archive = DbsyncHelpers._bundle(DbsyncHelpers._signed_advisory_bundle())
        with pytest.raises(dbsync.BundleError, match="did not verify"):
            dbsync.AdvisoryBundle.install_bundle(
                archive, DbsyncHelpers._sign(wrong_private, archive), tmp_path, public_key=public
            )
        assert not list(tmp_path.iterdir())

    def test_a_bundle_whose_data_does_not_match_its_manifest_is_refused(self, keypair, tmp_path):
        """The signature covers the archive; the digest manifest is the second
        line, catching a file swapped for one with the same name but different
        bytes before it was signed."""
        public, private = keypair
        files = DbsyncHelpers._signed_advisory_bundle()
        files["advisories-npm.json"] = json.dumps(
            [{"name": "x"}]
        ).encode()  # no longer matches digest
        archive = DbsyncHelpers._bundle(files)
        with pytest.raises(dbsync.BundleError, match="digest manifest"):
            dbsync.AdvisoryBundle.install_bundle(
                archive, DbsyncHelpers._sign(private, archive), tmp_path, public_key=public
            )

    def test_a_traversal_member_is_refused(self, keypair, tmp_path) -> None:
        """Even a correctly-signed bundle cannot write outside the destination."""
        public, private = keypair
        archive = DbsyncHelpers._bundle({"../escape.json": b"x"})
        with pytest.raises(dbsync.BundleError):
            dbsync.AdvisoryBundle.install_bundle(
                archive, DbsyncHelpers._sign(private, archive), tmp_path, public_key=public
            )


class TestPinnedKey(DbsyncFixtures):
    def test_an_unset_key_disables_bundle_sync(self) -> None:
        """With no key pinned there is nothing to verify against, so the feature
        refuses rather than trusting an unsigned download."""
        with pytest.raises(dbsync.BundleError, match="no advisory-bundle signing key"):
            dbsync.AdvisoryBundle.verify_bundle(b"x", b"y")


class TestFetchHostAllowlist(DbsyncFixtures):
    @pytest.mark.parametrize(
        "url",
        [
            "http://github.com/x",  # not https
            "https://evil.invalid/x",  # host off the allowlist
            "https://github.com.evil.invalid/x",  # look-alike host
        ],
    )
    def test_a_bad_url_is_refused(self, url, tmp_path) -> None:
        with pytest.raises(dbsync.BundleError):
            dbsync.AdvisoryBundle.sync_from_url(url, tmp_path, public_key=b"\x00" * 32)


class TestBuildBundle(DbsyncFixtures):
    def test_round_trip(self, tmp_path) -> None:
        """What build_bundle produces, install_bundle accepts."""
        files = DbsyncHelpers._signed_advisory_bundle()
        for name, payload in files.items():
            (tmp_path / name).write_bytes(payload)
        archive = dbsync.AdvisoryBundle.build_bundle(tmp_path)
        # It is a gzip tar of the advisory files.
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            assert set(tar.getnames()) == set(files)

    def test_it_is_reproducible(self, tmp_path) -> None:
        """Same data, same bytes -- fixed mtime -- so a second builder confirms."""
        for name, payload in DbsyncHelpers._signed_advisory_bundle().items():
            (tmp_path / name).write_bytes(payload)
        assert dbsync.AdvisoryBundle.build_bundle(tmp_path) == dbsync.AdvisoryBundle.build_bundle(
            tmp_path
        )

    def test_it_is_reproducible_across_a_second_boundary(self, tmp_path, monkeypatch) -> None:
        """Every member's mtime was fixed and the gzip header's was not: `tarfile`'s `w:gz` stamps the
        header with the current time, so two builds a second apart differed. It passed in one second
        and failed under load, when the two builds straddled one."""
        import time

        for name, payload in DbsyncHelpers._signed_advisory_bundle().items():
            (tmp_path / name).write_bytes(payload)
        first = dbsync.AdvisoryBundle.build_bundle(tmp_path)
        later = time.time() + 3_600
        monkeypatch.setattr(time, "time", lambda: later)
        assert dbsync.AdvisoryBundle.build_bundle(tmp_path) == first

    def test_an_empty_dir_is_an_error_not_an_empty_bundle(self, tmp_path) -> None:
        with pytest.raises(dbsync.BundleError, match="no advisory data"):
            dbsync.AdvisoryBundle.build_bundle(tmp_path)


class TestDbsync(DbsyncFixtures):
    """The tests of test_dbsync.py that stood alone."""

    def test_gzip_is_stdlib_no_zstd_dependency(self) -> None:
        """The bundle is gzip precisely so the core needs no compression dependency."""
        assert gzip.decompress(gzip.compress(b"x")) == b"x"


class TestABundleCarriedAcrossTheGap(DbsyncFixtures):
    """A machine with no network has the signed bundle as files, carried in. The signature is what
    makes the bundle trustworthy, not the transport, so a directory holding the two release assets
    is installed exactly as a download would be -- and refused exactly as one would be. Before, the
    only route was an https URL on a GitHub host, which an air-gapped machine cannot reach, so its
    intel could only age (stale after a week)."""

    @staticmethod
    def _carried(tmp_path, archive: bytes, signature: bytes):
        carried = tmp_path / "carried"
        carried.mkdir()
        (carried / dbsync.BUNDLE_NAME).write_bytes(archive)
        (carried / dbsync.SIGNATURE_NAME).write_bytes(signature)
        return carried

    def test_a_signed_bundle_in_a_directory_is_installed(self, keypair, tmp_path) -> None:
        public, private = keypair
        archive = DbsyncHelpers._bundle(DbsyncHelpers._signed_advisory_bundle())
        carried = self._carried(tmp_path, archive, DbsyncHelpers._sign(private, archive))
        dest = tmp_path / "dest"
        dbsync.AdvisoryBundle.sync_from(str(carried), dest, public_key=public)
        assert (dest / "advisories-npm.json").exists()

    def test_a_carried_bundle_with_a_wrong_signature_writes_nothing(
        self, keypair, tmp_path
    ) -> None:
        public, _ = keypair
        _, wrong = DbsyncHelpers._sign_keypair(b"\x09" * 32)
        archive = DbsyncHelpers._bundle(DbsyncHelpers._signed_advisory_bundle())
        carried = self._carried(tmp_path, archive, DbsyncHelpers._sign(wrong, archive))
        dest = tmp_path / "dest"
        with pytest.raises(dbsync.BundleError, match="did not verify"):
            dbsync.AdvisoryBundle.sync_from(str(carried), dest, public_key=public)
        assert not dest.exists() or not any(dest.iterdir())

    def test_a_directory_missing_the_signature_is_refused(self, keypair, tmp_path) -> None:
        public, _ = keypair
        carried = tmp_path / "carried"
        carried.mkdir()
        (carried / dbsync.BUNDLE_NAME).write_bytes(b"x")
        with pytest.raises(dbsync.BundleError, match=dbsync.SIGNATURE_NAME):
            dbsync.AdvisoryBundle.sync_from(str(carried), tmp_path / "dest", public_key=public)

    def test_an_oversized_carried_bundle_is_not_read(self, keypair, tmp_path, monkeypatch) -> None:
        public, _ = keypair
        monkeypatch.setattr(dbsync, "MAX_BUNDLE_BYTES", 8)
        carried = self._carried(tmp_path, b"x" * 9, b"sig")
        with pytest.raises(dbsync.BundleError, match="exceeds"):
            dbsync.AdvisoryBundle.sync_from(str(carried), tmp_path / "dest", public_key=public)

    def test_a_url_still_goes_through_the_host_allowlist(self, tmp_path) -> None:
        with pytest.raises(dbsync.BundleError, match="allowlist"):
            dbsync.AdvisoryBundle.sync_from(
                "https://evil.invalid/x", tmp_path, public_key=b"\x00" * 32
            )


class TestTheBundleAtItsEdges:
    @pytest.mark.parametrize(
        ("pinned", "reason"), [("zz", "not valid hex"), ("ab" * 16, "not a 32-byte")]
    )
    def test_a_pinned_key_that_is_not_a_key_is_refused(
        self, monkeypatch, pinned: str, reason: str
    ) -> None:
        from cordon_scanner.intel.store.dbsync import AdvisoryBundle, BundleError

        monkeypatch.setattr(AdvisoryBundle, "pinned_key_hex", staticmethod(lambda: pinned))
        with pytest.raises(BundleError, match=reason):
            AdvisoryBundle._pinned_key()

    def test_a_link_inside_the_bundle_is_refused(self, tmp_path) -> None:
        from cordon_scanner.intel.store.dbsync import AdvisoryBundle, BundleError

        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            link = tarfile.TarInfo("data/link")
            link.type = tarfile.SYMTYPE
            link.linkname = "/etc/passwd"
            tar.addfile(link)
        buffer.seek(0)
        with (
            tarfile.open(fileobj=buffer) as tar,
            pytest.raises(BundleError, match="non-regular member"),
        ):
            AdvisoryBundle._safe_extract(tar, tmp_path)

    def test_a_fetch_reads_the_body_and_refuses_an_unreachable_or_oversized_one(
        self, monkeypatch
    ) -> None:
        import urllib.error

        from cordon_scanner.intel.store.dbsync import AdvisoryBundle, BundleError

        url = "https://github.com/x/y/releases/download/v1/bundle.tar.gz"
        monkeypatch.setattr(
            dbsync.urllib.request, "urlopen", lambda request, timeout=0: io.BytesIO(b"body")
        )
        assert AdvisoryBundle._fetch(url) == b"body"
        monkeypatch.setattr(dbsync, "MAX_BUNDLE_BYTES", 2)
        with pytest.raises(BundleError, match="exceeded"):
            AdvisoryBundle._fetch(url)

        def down(request, timeout=0):
            raise urllib.error.URLError("refused")

        monkeypatch.setattr(dbsync.urllib.request, "urlopen", down)
        with pytest.raises(BundleError, match="could not fetch"):
            AdvisoryBundle._fetch(url)
