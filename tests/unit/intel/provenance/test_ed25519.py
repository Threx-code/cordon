"""The vendored Ed25519 verifier, against RFC 8032's own test vectors.

A verifier that accepts a forgery is worse than no verifier, so the tests that
matter are the ones proving it rejects a tampered signature, message and key --
not only that it accepts a good one. The vectors are from RFC 8032 section 7.1.
"""

from __future__ import annotations

import pytest

from cordon_scanner.intel.provenance._ed25519 import Ed25519

# (public key, message, signature) from RFC 8032, all hex.
VECTORS = [
    (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a"
        "33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15"
        "996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16"
        "f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


class TestEd25519:
    """The tests of test_ed25519.py that stood alone."""

    @pytest.mark.parametrize(("public", "message", "signature"), VECTORS)
    def test_valid_rfc8032_signatures_verify(
        self, public: str, message: str, signature: str
    ) -> None:
        assert Ed25519.verify(
            bytes.fromhex(public), bytes.fromhex(message), bytes.fromhex(signature)
        )

    @pytest.mark.parametrize(("public", "message", "signature"), VECTORS)
    def test_a_tampered_signature_is_rejected(
        self, public: str, message: str, signature: str
    ) -> None:
        sig = bytearray.fromhex(signature)
        sig[0] ^= 1
        assert not Ed25519.verify(bytes.fromhex(public), bytes.fromhex(message), bytes(sig))

    @pytest.mark.parametrize(("public", "message", "signature"), VECTORS)
    def test_a_tampered_message_is_rejected(
        self, public: str, message: str, signature: str
    ) -> None:
        assert not Ed25519.verify(
            bytes.fromhex(public), bytes.fromhex(message) + b"\x00", bytes.fromhex(signature)
        )

    @pytest.mark.parametrize(("public", "message", "signature"), VECTORS)
    def test_a_wrong_key_is_rejected(self, public: str, message: str, signature: str) -> None:
        key = bytearray.fromhex(public)
        key[0] ^= 1
        assert not Ed25519.verify(bytes(key), bytes.fromhex(message), bytes.fromhex(signature))

    def test_malformed_inputs_return_false_not_raise(self) -> None:
        good = VECTORS[0]
        assert not Ed25519.verify(b"", b"", bytes.fromhex(good[2]))  # short key
        assert not Ed25519.verify(bytes.fromhex(good[0]), b"", b"")  # short signature
        assert not Ed25519.verify(bytes.fromhex(good[0]), b"", b"\x00" * 64)  # zero signature


class TestTheSigner:
    """`_ed25519_signer` reproduces RFC 8032 7.1's test vectors: key and signature."""

    @pytest.mark.parametrize(
        ("seed", "public", "message", "signature"),
        [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ],
    )
    def test_rfc_8032_vectors(self, seed: str, public: str, message: str, signature: str) -> None:
        from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer

        key = Ed25519Signer(bytes.fromhex(seed))
        assert key.public.hex() == public
        assert key.sign(bytes.fromhex(message)).hex() == signature

    def test_a_generated_key_signs_what_the_verifier_accepts(self) -> None:
        from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer

        key = Ed25519Signer.generate()
        assert Ed25519.verify(key.public, b"m", key.sign(b"m"))
        assert not Ed25519.verify(key.public, b"n", key.sign(b"m"))


class TestRefusals:
    def test_a_seed_that_is_not_32_bytes_is_refused(self) -> None:
        from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer

        with pytest.raises(ValueError, match="32 bytes"):
            Ed25519Signer(b"short")

    def test_a_signature_that_would_not_verify_is_never_returned(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer

        signer = Ed25519Signer(bytes(32))
        monkeypatch.setattr(Ed25519, "verify", staticmethod(lambda *a: False))
        with pytest.raises(RuntimeError, match="does not verify"):
            signer.sign(b"m")

    def test_a_point_of_the_wrong_length_is_not_a_point(self) -> None:
        assert Ed25519._point_decompress(b"\x00" * 31) is None


class TestTheRepositorysCurrentName:
    @staticmethod
    def served(monkeypatch, body: bytes | Exception, sent: list) -> None:
        import io
        import urllib.request

        class Opener:
            def __init__(self, *handlers) -> None:
                pass

            def open(self, request, timeout):
                sent.append(dict(request.header_items()))
                if isinstance(body, Exception):
                    raise body
                return io.BytesIO(body)

        monkeypatch.setattr(urllib.request, "build_opener", Opener)

    def test_the_name_github_gives_now_is_read_with_the_token(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.github_repository import GitHubRepository

        sent: list = []
        monkeypatch.setenv("GITHUB_TOKEN", "t")
        self.served(monkeypatch, b'{"full_name": "new/name"}', sent)
        assert GitHubRepository.current("old", "name") == ("new", "name")
        assert sent[0]["Authorization"] == "Bearer t"

    @pytest.mark.parametrize("body", [b'{"full_name": "a/b/c"}', b"[]", OSError("down")])
    def test_an_answer_that_names_no_repository_is_none(self, monkeypatch, body) -> None:
        from cordon_scanner.intel.provenance.github_repository import GitHubRepository

        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        self.served(monkeypatch, body, [])
        assert GitHubRepository.current("o", "n") is None

    def test_a_redirect_off_githubs_api_is_not_followed(self) -> None:
        import urllib.request

        from cordon_scanner.intel.provenance.github_repository import _ApiRedirects

        request = urllib.request.Request("https://api.github.com/repos/o/n")
        handler = _ApiRedirects()
        assert (
            handler.redirect_request(request, None, 301, "moved", {}, "https://evil.test/x") is None
        )
        followed = handler.redirect_request(
            request, None, 301, "moved", {}, "https://api.github.com/repositories/1"
        )
        assert followed is not None and followed.full_url == "https://api.github.com/repositories/1"
