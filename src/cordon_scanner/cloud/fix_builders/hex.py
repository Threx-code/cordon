"""Hex: a package's two checksums (the inner and the outer one a `mix.lock` records) from a Hex repository's registry (a
gzipped protobuf `Signed` whose payload is a `Package` of releases), and both versions' dependency packages. A retired
release is not offered."""

from __future__ import annotations

import gzip
import io
import re
import urllib.parse
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder

NAME = re.compile(r"^[a-z][a-z0-9_]{0,99}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
MOST_BYTES = 16 << 20


class HexBuilder(RunnerBuilder):
    ecosystem = "hex"

    @staticmethod
    def proto(data: bytes) -> list[tuple[int, int, Any]]:
        """The fields of one protobuf message: `(number, wire type, value)`; only varints and length-delimited fields."""
        fields: list[tuple[int, int, Any]] = []
        at = 0

        def varint() -> int:
            nonlocal at
            value = shift = 0
            while True:
                if at >= len(data) or shift > 63:
                    raise BuildRefused("the registry's answer could not be read")
                byte = data[at]
                at += 1
                value |= (byte & 0x7F) << shift
                if not byte & 0x80:
                    return value
                shift += 7

        while at < len(data):
            key = varint()
            number, wire = key >> 3, key & 7
            if wire == 0:
                fields.append((number, wire, varint()))
            elif wire == 2:
                size = varint()
                if at + size > len(data):
                    raise BuildRefused("the registry's answer could not be read")
                fields.append((number, wire, data[at : at + size]))
                at += size
            else:
                raise BuildRefused("the registry's answer holds a field this reader does not know")
        return fields

    def versions(self, name: str) -> dict[str, Any]:
        if not NAME.match(name):
            raise BuildRefused("not a Hex package name")
        raw = self.read(
            f"{self.registry.base}/packages/{urllib.parse.quote(name, safe='')}",
            "application/octet-stream",
        )
        data = (
            gzip.GzipFile(fileobj=io.BytesIO(raw)).read(MOST_BYTES + 1)
            if raw[:2] == b"\x1f\x8b"
            else raw
        )
        if len(data) > MOST_BYTES:
            raise BuildRefused("the registry's answer is larger than the fix reads")
        payload = next((v for n, w, v in self.proto(data) if n == 1 and w == 2), b"")
        out: dict[str, Any] = {}
        for number, wire, release in self.proto(payload):
            if number != 1 or wire != 2:
                continue
            fields = self.proto(release)
            by = {n: v for n, w, v in fields if n != 3}
            if any(n == 4 for n, _w, _v in fields):
                continue
            version = by.get(1, b"").decode("utf-8", "replace")
            inner, outer = by.get(2, b"").hex(), by.get(5, b"").hex()
            if not (
                re.fullmatch(r"[0-9][0-9A-Za-z.+-]{0,63}", version)
                and SHA256.match(inner)
                and SHA256.match(outer)
            ):
                continue
            dependencies = sorted(
                {
                    {n: v for n, w, v in self.proto(d) if w == 2}.get(1, b"").decode(
                        "utf-8", "replace"
                    )
                    for n, w, d in fields
                    if n == 3 and w == 2
                }
                - {""}
            )
            out[version] = {"inner": inner, "outer": outer, "dependencies": dependencies}
        return out

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        return {
            "inner_checksum": found[target]["inner"],
            "outer_checksum": found[target]["outer"],
            "dependencies_from": (found.get(current) or {}).get("dependencies"),
            "dependencies_to": found[target]["dependencies"],
        }
