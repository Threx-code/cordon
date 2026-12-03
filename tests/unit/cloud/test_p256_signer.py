"""The P-256 signer refuses what it must, and never hands out a signature that does not verify."""

from __future__ import annotations

import pytest

from cordon_scanner.cloud._p256 import P256Signer
from cordon_scanner.foundation.signatures.ecdsa import Ecdsa


class TestPrivateKeyRange:
    @pytest.mark.parametrize("private", [0, -5, Ecdsa.P256.n, Ecdsa.P256.n + 1])
    def test_a_key_outside_one_to_the_order_is_refused(self, private: int) -> None:
        with pytest.raises(ValueError, match="private key out of range"):
            P256Signer(private)

    def test_the_multiple_that_reaches_infinity_is_refused(self) -> None:
        with pytest.raises(ValueError, match="point at infinity"):
            P256Signer._multiply(Ecdsa.P256.n)


class TestSigning:
    def test_a_signature_verifies_under_the_public_key(self) -> None:
        signer = P256Signer(0xC0FFEE)
        sig = signer.sign(b"message")
        key = Ecdsa.public_key(signer.public_spki())
        assert Ecdsa.verify(key, b"message", sig, "sha256")
        assert not Ecdsa.verify(key, b"another", sig, "sha256")

    def test_a_signature_that_does_not_verify_is_never_returned(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        signer = P256Signer(0xC0FFEE)
        monkeypatch.setattr(Ecdsa, "verify_digest", lambda *a, **k: False)
        with pytest.raises(RuntimeError, match="refusing to use it"):
            signer.sign(b"message")

    def test_a_nonce_giving_r_zero_is_skipped_for_the_next_one(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        signer = P256Signer(0xC0FFEE)
        digest = bytes(range(32))
        expected = signer.sign_digest(digest)
        real = P256Signer._multiply
        calls: list[int] = []

        def zero_first(scalar: int) -> tuple[int, int]:
            calls.append(scalar)
            return (0, 0) if len(calls) == 1 else real(scalar)

        monkeypatch.setattr(P256Signer, "_multiply", staticmethod(zero_first))
        r, s = signer.sign_digest(digest)
        assert len(calls) == 2
        assert (r, s) != expected
        assert 0 < r < Ecdsa.P256.n and 0 < s < Ecdsa.P256.n
        assert Ecdsa.verify_digest((Ecdsa.P256, signer.point), digest, r, s)

    def test_a_long_signature_part_keeps_its_leading_zero(self) -> None:
        der = P256Signer.der(1 << 255, 1)
        assert der[:7] == bytes([0x30, 0x26, 0x02, 0x21, 0x00, 0x80, 0x00])
