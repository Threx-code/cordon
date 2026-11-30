"""What an install in a pack's canary reports to the platform: its scans and its blocks, never what was scanned.

An install that enforces a delivered pack as a canary member (`FeedPacks.canary`) counts, for each such pack, the scans it
decided while the pack was in force and the scans the pack blocked, in the runtime's own local store (kind `canary`). The counts
wait there until `report` turns them into one upload for each pack, kind `canary-report`, in the device's outbox for
`POST /v1/devices/canary-reports`, and starts them again from zero. A report holds the pack's candidate id, the two counts and the
time: no unit, path, rule id or finding. An install in no canary keeps nothing and reports nothing.
"""

from __future__ import annotations

import json
import os
from typing import TYPE_CHECKING, Any, Final

from cordon_scanner.cloud import CloudEndpoint, CloudError
from cordon_scanner.cloud.transport import CloudTransport

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping
    from datetime import datetime

    from cordon_scanner.cloud.local_store import LocalStore, Pending
    from cordon_scanner.cloud.transport import Transport

BLOB_KIND: Final = "canary"
BLOB_NAME: Final = "counts"
KIND: Final = "canary-report"
PATH: Final = "/v1/devices/canary-reports"


class CanaryCounts:
    def __init__(self, store: LocalStore) -> None:
        self._store = store

    def _read(self) -> dict[str, dict[str, int]]:
        blob = self._store.blob(BLOB_KIND, BLOB_NAME)
        try:
            found = json.loads(blob.data) if blob is not None else {}
        except ValueError:
            return {}
        if not isinstance(found, dict):
            return {}
        return {
            str(candidate): {"scans": int(row.get("scans", 0)), "blocks": int(row.get("blocks", 0))}
            for candidate, row in found.items()
            if isinstance(row, dict)
        }

    def _write(self, counts: dict[str, dict[str, Any]], clock: datetime) -> None:
        body = json.dumps(counts, sort_keys=True, separators=(",", ":")).encode()
        self._store.put_blob(BLOB_KIND, BLOB_NAME, body, clock.isoformat())

    def record(
        self,
        clock: datetime,
        in_force: Mapping[str, frozenset[str]],
        blocked_rules: Iterable[str],
    ) -> None:
        """One scan decided: each canary pack in force had a scan, and the ones one of whose rules blocked it had a block."""
        if not in_force:
            return
        blocked = set(blocked_rules)
        counts = self._read()
        for candidate, rule_ids in in_force.items():
            row = counts.setdefault(candidate, {"scans": 0, "blocks": 0})
            row["scans"] += 1
            row["blocks"] += int(bool(rule_ids & blocked))
        self._write(counts, clock)

    def report(self, clock: datetime) -> int:
        """Queue one upload for each pack with scans, and start the counts again. Returns how many were queued; a count whose
        upload the full outbox refused is kept for the next report."""
        counts = self._read()
        kept: dict[str, dict[str, int]] = {}
        queued = 0
        for candidate, row in sorted(counts.items()):
            if not row["scans"]:
                continue
            body = json.dumps(
                {
                    "candidate_id": candidate,
                    "scans": row["scans"],
                    "blocks": row["blocks"],
                    "at": clock.isoformat(),
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
            if self._store.enqueue(KIND, body):
                queued += 1
            else:
                kept[candidate] = row
        if counts:
            self._write(kept, clock)
        return queued

    @classmethod
    def send(
        cls,
        item: Pending,
        *,
        url: str | None = None,
        token: str | None = None,
        transport: Transport | None = None,
    ) -> None:
        """Send one queued report; raises, leaving it queued, when the platform does not take it. A report the platform answers
        `refused` for (this workspace is not in the pack's canary) is taken as sent: sending it again changes nothing."""
        if item.kind != KIND:
            raise CloudError(f"not a canary report: {item.kind}")
        device_token = token or os.environ.get("CORDON_DEVICE_TOKEN", "")
        if not device_token:
            raise CloudError("CORDON_DEVICE_TOKEN is not set; the MDM profile supplies it")
        response = CloudTransport.request(
            "POST",
            f"{CloudEndpoint.base_url(url)}{PATH}",
            json_body={"reports": [json.loads(item.body)]},
            token=device_token,
            transport=transport,
        )
        if response.status not in (200, 201, 202):
            raise CloudError(
                f"the canary report was refused ({CloudTransport.error_text(response)})"
            )


__all__ = ["KIND", "PATH", "CanaryCounts"]
