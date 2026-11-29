"""Fetching a container image from Docker Hub as one `docker save` archive, without running any of it.

The registry speaks OCI: an anonymous token, an index (one entry per platform), the platform's manifest, then a config
blob and the layer blobs, each named by its SHA-256. Every blob is checked against the digest it was asked for before it
goes into the archive, so a registry that serves other bytes than it named is refused. The archive is what
`imagerun.py unpack` reads: `manifest.json`, the config, and the layers as the registry served them.

Nothing here talks to the network itself: the caller passes `get(url, headers)`, which is the guarded HTTP.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
import urllib.parse
from collections.abc import Callable
from typing import Any, ClassVar, Final

from cordon_sandbox.isolation import IsolationError

Get = Callable[[str, dict[str, str]], bytes]


class OciImage:
    REGISTRY: ClassVar[str] = "registry-1.docker.io"
    AUTH: ClassVar[str] = "auth.docker.io"
    HOSTS: ClassVar[frozenset[str]] = frozenset(
        {"registry-1.docker.io", "auth.docker.io", "production.cloudflare.docker.com"}
    )
    ACCEPT: ClassVar[str] = ", ".join(
        (
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        )
    )
    REF: ClassVar[re.Pattern[str]] = re.compile(
        r"^(?:(?P<owner>[a-z0-9][a-z0-9._-]{0,63})/)?(?P<name>[a-z0-9][a-z0-9._-]{0,63})(?::(?P<tag>[A-Za-z0-9_][A-Za-z0-9._-]{0,127}))?$"
    )
    DIGEST: ClassVar[re.Pattern[str]] = re.compile(r"^sha256:[0-9a-f]{64}$")
    MAX_LAYERS: ClassVar[int] = 128
    MAX_BYTES: ClassVar[int] = 256 << 20

    @classmethod
    def fetch(
        cls, reference: str, get: Get, platform: tuple[str, str] = ("linux", "amd64")
    ) -> tuple[str, bytes, str]:
        """`(filename, docker-save archive, source URL)` for `name[:tag]` or `owner/name[:tag]`."""
        parts = cls.REF.match(reference)
        if parts is None:
            raise IsolationError(f"not an image reference this fetcher reads: {reference!r}")
        repo = f"{parts['owner'] or 'library'}/{parts['name']}"
        tag = parts["tag"] or "latest"
        token = cls._token(repo, get)
        headers = {"Authorization": f"Bearer {token}", "Accept": cls.ACCEPT}
        base = f"https://{cls.REGISTRY}/v2/{repo}"
        manifest = cls._json(get(f"{base}/manifests/{urllib.parse.quote(tag, safe='')}", headers))
        if isinstance(manifest.get("manifests"), list):
            manifest = cls._json(
                get(f"{base}/manifests/{cls._for_platform(manifest, platform)}", headers)
            )
        config = cls._blob(base, cls._digest(manifest.get("config")), get, token)
        layers = manifest.get("layers")
        if not isinstance(layers, list) or not 0 < len(layers) <= cls.MAX_LAYERS:
            raise IsolationError("the manifest lists no layers, or too many")
        names, total = [], len(config)
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w") as out:
            cls._add(out, "config.json", config)
            for number, layer in enumerate(layers):
                data = cls._blob(base, cls._digest(layer), get, token)
                total += len(data)
                if total > cls.MAX_BYTES:
                    raise IsolationError("the image is larger than the fetch limit")
                names.append(f"layer{number}.tar.gz")
                cls._add(out, names[-1], data)
            listing = [{"Config": "config.json", "RepoTags": [f"{repo}:{tag}"], "Layers": names}]
            cls._add(out, "manifest.json", json.dumps(listing).encode())
        return f"{parts['name']}-{tag}.tar", archive.getvalue(), f"https://{cls.REGISTRY}/v2/{repo}"

    @classmethod
    def _token(cls, repo: str, get: Get) -> str:
        query = urllib.parse.urlencode(
            {"service": "registry.docker.io", "scope": f"repository:{repo}:pull"}
        )
        token = cls._json(get(f"https://{cls.AUTH}/token?{query}", {})).get("token")
        if not isinstance(token, str) or not token:
            raise IsolationError("the registry gave no token")
        return token

    @classmethod
    def _for_platform(cls, index: dict[str, Any], platform: tuple[str, str]) -> str:
        for entry in index["manifests"]:
            where = entry.get("platform") if isinstance(entry, dict) else None
            if (
                isinstance(where, dict)
                and (where.get("os"), where.get("architecture")) == platform
                and isinstance(entry.get("digest"), str)
            ):
                return cls._digest(entry)
        raise IsolationError(f"the image has no {platform[0]}/{platform[1]} build")

    @classmethod
    def _digest(cls, entry: object) -> str:
        digest = entry.get("digest") if isinstance(entry, dict) else None
        if not isinstance(digest, str) or not cls.DIGEST.match(digest):
            raise IsolationError("the registry's answer names no valid digest")
        return digest

    @classmethod
    def _blob(cls, base: str, digest: str, get: Get, token: str) -> bytes:
        data = get(f"{base}/blobs/{digest}", {"Authorization": f"Bearer {token}"})
        if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
            raise IsolationError(f"a blob does not match the digest {digest[:19]} it was asked for")
        return data

    @classmethod
    def _json(cls, body: bytes) -> dict[str, Any]:
        try:
            value = json.loads(body)
        except ValueError as exc:
            raise IsolationError("the registry's answer is not JSON") from exc
        if not isinstance(value, dict):
            raise IsolationError("the registry's answer is not an object")
        return value

    @classmethod
    def _add(cls, out: tarfile.TarFile, name: str, data: bytes) -> None:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        out.addfile(info, io.BytesIO(data))


__all__: Final = ["OciImage"]
