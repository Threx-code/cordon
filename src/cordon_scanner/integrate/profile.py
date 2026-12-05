"""An organisation's approved integration profile, signed with its policy key.

A security team publishes one profile (the mode, the failure threshold, the CI systems and places to set
up, the firewall, the mirror) so every repository's integration matches it. The profile travels in the
same envelope as the organisation's policy bundle, `{"payload": base64, "signatures": [{"keyid", "sig"}]}`
with Ed25519 signatures, and is checked against the keys the customer pinned (`CORDON_POLICY_KEYS`,
`keyid:hex,keyid:hex`). A profile that does not verify is refused, never used.

A profile sets the floor: a run may be stricter than the profile (block where it says warn, a lower
failure threshold), never weaker.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import json
from dataclasses import dataclass, field
from typing import Any, ClassVar

from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.intel.provenance import _ed25519

PROFILE_TYPE = "cordon.integrate-profile/v1"


@dataclass(frozen=True, slots=True)
class Profile:
    organisation: str
    mode: str = "watch"
    fail_on: str = "high"
    ci: tuple[str, ...] = ()
    places: tuple[str, ...] = ()
    upload: bool = False
    firewall_url: str = ""
    pip_index: str = ""
    runner: str = "linux"
    key_id: str = field(default="", compare=False)

    MODES: ClassVar[tuple[str, ...]] = ("watch", "warn", "block")
    SEVERITIES: ClassVar[tuple[str, ...]] = ("critical", "high", "medium", "low")

    def stricter(self, mode: str, fail_on: str) -> tuple[str, str]:
        """The run's mode and threshold, raised to the profile's floor; a weaker request is refused."""
        if self.MODES.index(mode) < self.MODES.index(self.mode):
            raise ConfigError(
                f"the organisation profile sets mode {self.mode}; {mode} would be weaker",
                hint="ask the security team to change the profile, or run at the profile's mode",
            )
        if self.SEVERITIES.index(fail_on) < self.SEVERITIES.index(self.fail_on):
            raise ConfigError(
                f"the organisation profile fails at {self.fail_on}; --fail-on {fail_on} would be weaker",
            )
        return mode, fail_on


class Profiles:
    @staticmethod
    def keys(configured: str) -> dict[str, str]:
        """`keyid:hex,keyid:hex` as pinned by the customer."""
        keys: dict[str, str] = {}
        for item in filter(None, (part.strip() for part in configured.split(","))):
            key_id, _, key_hex = item.partition(":")
            if key_id and len(key_hex) == 64:
                keys[key_id] = key_hex.lower()
        return keys

    @classmethod
    def verify(cls, document: bytes, keys: dict[str, str], organisation: str = "") -> Profile:
        if not keys:
            raise ConfigError(
                "no policy key is pinned, so a profile cannot be checked; set CORDON_POLICY_KEYS "
                "(keyid:hex) to the organisation's policy key"
            )
        try:
            envelope = json.loads(document)
            payload = base64.b64decode(envelope["payload"], validate=True)
            signatures = envelope["signatures"]
        except (ValueError, KeyError, TypeError, binascii.Error) as exc:
            raise ConfigError("the profile is not a signed profile envelope") from exc
        verified_by = ""
        for entry in signatures if isinstance(signatures, list) else ():
            if not isinstance(entry, dict):
                continue
            key_hex = keys.get(str(entry.get("keyid", "")))
            if not key_hex:
                continue
            with contextlib.suppress(ValueError):
                if _ed25519.Ed25519.verify(
                    bytes.fromhex(key_hex), payload, bytes.fromhex(str(entry.get("sig", "")))
                ):
                    verified_by = str(entry["keyid"])
                    break
        if not verified_by:
            raise ConfigError("the profile is not signed by a pinned policy key; it was not used")
        try:
            body = json.loads(payload)
        except ValueError as exc:
            raise ConfigError("the profile's signed content is not JSON") from exc
        return cls._parse(body, verified_by, organisation)

    @classmethod
    def _parse(cls, body: Any, key_id: str, organisation: str) -> Profile:
        if not isinstance(body, dict) or body.get("type") != PROFILE_TYPE:
            raise ConfigError(f"the profile is not a {PROFILE_TYPE} document")
        named = str(body.get("org", ""))
        if organisation and named != organisation:
            raise ConfigError("the profile names a different organisation; it was not used")
        profile = Profile(
            organisation=named,
            mode=str(body.get("mode", "watch")),
            fail_on=str(body.get("fail_on", "high")),
            ci=tuple(str(c) for c in body.get("ci") or ()),
            places=tuple(str(p) for p in body.get("places") or ()),
            upload=bool(body.get("upload", False)),
            firewall_url=str(body.get("firewall_url", "")),
            pip_index=str(body.get("pip_index", "")),
            runner=str(body.get("runner", "linux")),
            key_id=key_id,
        )
        if profile.mode not in Profile.MODES or profile.fail_on not in Profile.SEVERITIES:
            raise ConfigError("the profile's mode or failure threshold is not one Cordon knows")
        return profile


__all__ = ["PROFILE_TYPE", "Profile", "Profiles"]
