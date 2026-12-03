"""What the platform tells an install about canaries: its workspace id, whether the workspace opted in, whether it pins its packs.

The answer to a device report carries `canary: {workspace, opted_in, pin_rule_packs}`. The agent keeps it in the device's local
store (kind `canary`, name `settings`) and, when it opens its runtime, announces it to `CanaryContext`, so no one sets the
environment by hand. The environment still overrides it, for an install the platform does not reach. Anything that is not of
that shape is not kept, and an install that holds nothing is in no canary.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, Final

from cordon_scanner.rules.canary import CanaryContext

if TYPE_CHECKING:
    from collections.abc import Mapping
    from datetime import datetime

    from cordon_scanner.cloud.local_store import LocalStore

BLOB_KIND: Final = "canary"
BLOB_NAME: Final = "settings"


class CanarySettings:
    @staticmethod
    def parse(found: object) -> CanaryContext | None:
        """The context a `canary` answer names, or None when it is not one."""
        if not isinstance(found, dict):
            return None
        workspace, opted_in, pins = (
            found.get("workspace"),
            found.get("opted_in"),
            found.get("pin_rule_packs"),
        )
        if (
            not isinstance(workspace, str)
            or not CanaryContext.TENANT_ID.fullmatch(workspace)
            or not isinstance(opted_in, bool)
            or not isinstance(pins, bool)
        ):
            return None
        return CanaryContext(workspace, opted_in=opted_in, pins_rule_packs=pins)

    @classmethod
    def keep(cls, store: LocalStore, answer: Mapping[str, Any], clock: datetime) -> bool:
        """Keep the canary settings of a device report's answer; False when it names none."""
        context = cls.parse(answer.get("canary"))
        if context is None:
            return False
        body = json.dumps(
            {
                "workspace": context.tenant_id,
                "opted_in": context.opted_in,
                "pin_rule_packs": context.pins_rule_packs,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        store.put_blob(BLOB_KIND, BLOB_NAME, body, clock.isoformat())
        return True

    @classmethod
    def load(cls, store: LocalStore) -> CanaryContext | None:
        """The settings kept, or None when there are none or they are not readable."""
        blob = store.blob(BLOB_KIND, BLOB_NAME)
        if blob is None:
            return None
        try:
            return cls.parse(json.loads(blob.data))
        except ValueError:
            return None

    @classmethod
    def announce(cls, store: LocalStore) -> CanaryContext | None:
        """Announce what the store holds to `CanaryContext` (nothing when it holds none). Returns it."""
        context = cls.load(store)
        CanaryContext.announce(context)
        return context


__all__ = ["CanarySettings"]
