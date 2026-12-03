"""Whether this install is in a delivered pack's canary: the scanner's half of the feed index entry's `canary` field.

A pack the platform has put in its canary stays `shadow` in the index and carries `"canary": {"share": 0.05, "salt": "<pack id>"}`.
An install that has opted in, is told its tenant and does not pin its rule packs computes its place for the pack: the first eight
bytes of the SHA-256 of `<salt>\\0<tenant>` as a fraction of 2**64. It is in the canary when that place is below the share. The
platform computes the same number from the same two strings, so no list of tenants is delivered and a pack's canary is the same
set every time and another set for another pack. An install in the canary enforces the pack as a blocking one; every other
install keeps its shadow behaviour (the analyser fleet reports what it would block, any other install loads nothing of it).

The install is told by its environment, as the shadow switch is: `CORDON_CANARY=1` (the tenant opted in to canaries),
`CORDON_CANARY_TENANT` (its tenant id) and `CORDON_PIN_RULE_PACKS=1` (the tenant pins its rule packs, which keeps it out of every
canary). An install told nothing is in no canary.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
from dataclasses import dataclass
from typing import Any, ClassVar

OPT_IN = "CORDON_CANARY"
TENANT = "CORDON_CANARY_TENANT"
PINS = "CORDON_PIN_RULE_PACKS"


@dataclass(frozen=True)
class CanaryContext:
    tenant_id: str = ""
    opted_in: bool = False
    pins_rule_packs: bool = False

    TENANT_ID: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
    _announced: ClassVar[CanaryContext | None] = None

    @classmethod
    def announce(cls, context: CanaryContext | None) -> None:
        """What the platform told this install (`CanarySettings`): used wherever the environment says nothing."""
        cls._announced = context

    @classmethod
    def current(cls, environ: dict[str, str] | None = None) -> CanaryContext:
        """The install's context: what the platform announced, and the environment over it where the environment names a
        value (for an install that is not reached by the platform). A malformed tenant id in the environment names nobody;
        a switch is on only when its variable says `1`."""
        env = os.environ if environ is None else environ
        told = cls._announced or cls()
        tenant = env.get(TENANT, "")
        return cls(
            tenant_id=(tenant if cls.TENANT_ID.fullmatch(tenant) else "")
            if tenant
            else told.tenant_id,
            opted_in=(env[OPT_IN] == "1") if env.get(OPT_IN) else told.opted_in,
            pins_rule_packs=(env[PINS] == "1") if env.get(PINS) else told.pins_rule_packs,
        )


class CanaryMembership:
    @staticmethod
    def position(salt: str, tenant_id: str) -> float:
        """The tenant's place for this pack, in [0, 1): a function of the two strings alone."""
        digest = hashlib.sha256(f"{salt}\0{tenant_id}".encode()).digest()
        return int.from_bytes(digest[:8], "big") / 2**64

    @classmethod
    def entry(cls, index_entry: dict[str, Any]) -> tuple[float, str] | None:
        """`(share, salt)` of an index entry's `canary` field, or None when it has none or a malformed one."""
        found = index_entry.get("canary")
        if not isinstance(found, dict):
            return None
        share, salt = found.get("share"), found.get("salt")
        if (
            isinstance(share, bool)
            or not isinstance(share, (int, float))
            or not math.isfinite(share)
            or not 0.0 < share <= 1.0
            or not isinstance(salt, str)
            or not salt
        ):
            return None
        return float(share), salt

    @classmethod
    def member(cls, index_entry: dict[str, Any], context: CanaryContext) -> bool:
        """Whether an install is in the canary the entry names."""
        named = cls.entry(index_entry)
        if (
            named is None
            or not context.opted_in
            or context.pins_rule_packs
            or not context.tenant_id
        ):
            return False
        share, salt = named
        return cls.position(salt, context.tenant_id) < share


__all__ = ["CanaryContext", "CanaryMembership"]
