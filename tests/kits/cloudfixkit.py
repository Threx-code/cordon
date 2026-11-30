"""What the cloud fix tests share: the fake registry and fake git host the builders are asked through, the writers' option and file
helpers, and the tarballs and reference hash the NAR tests build."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.intel.base import PrivateRegistry
from cordon_scanner.intel.registries.private_registries import PrivateRegistries
from support import ROOT

GIT = ROOT / "tests" / "unit" / "cloud" / "fixes" / "git_captures"
HOST = "git.acme.test"
SECRET = "s3cr3t-token-value"
BASELINE = "ba33ef1a2fb3c6519e819cd767bb8fd1677f1323"
REGISTRY_HOST = "registry.acme.example"
REGISTRY_BASE = f"https://{REGISTRY_HOST}/repo"
REGISTRY_SECRET = "s3cret-value"
H1 = "h1:" + "A" * 43 + "="
H1_MOD = "h1:" + "B" * 43 + "="


class FakeGit:
    """What git printed for each of its commands, by command; every command and environment it was run with is kept."""

    def __init__(
        self,
        *,
        tags: dict[str, str] | None = None,
        trees: dict[str, str] | None = None,
        blobs: dict[str, bytes] | None = None,
    ) -> None:
        self.tags, self.trees, self.blobs = tags or {}, trees or {}, blobs or {}
        self.runs: list[tuple[list[str], dict[str, str]]] = []

    def __call__(self, command: list[str], **keywords: Any) -> subprocess.CompletedProcess[bytes]:
        self.runs.append((list(command), dict(keywords["env"])))
        words = [
            w for i, w in enumerate(command) if i == 0 or (command[i - 1] != "-c" and w != "-c")
        ]
        verb = next(
            w for w in words[1:] if w in ("ls-remote", "clone", "fetch", "ls-tree", "cat-file")
        )
        if verb in ("clone", "fetch"):
            return subprocess.CompletedProcess(command, 0, b"", b"")
        if verb == "ls-remote":
            body = self.tags.get(command[-1])
            return subprocess.CompletedProcess(
                command,
                0 if body is not None else 128,
                (body or "").encode(),
                b"" if body is not None else b"fatal: repository not found",
            )
        if verb == "ls-tree":
            tree = command[-1]
            names = self.trees.get(tree)
            if names is None:
                return subprocess.CompletedProcess(
                    command, 128, b"", b"fatal: Not a valid object name"
                )
            return subprocess.CompletedProcess(
                command,
                0,
                "\0".join(n for n in names.splitlines() if n).encode() + b"\0",
                b"",
            )
        blob = self.blobs.get(command[-1])
        if blob is None:
            return subprocess.CompletedProcess(command, 128, b"", b"fatal: path does not exist")
        return subprocess.CompletedProcess(command, 0, blob, b"")


class Reg:
    @staticmethod
    def of(base: str = f"https://{HOST}") -> PrivateRegistry:
        return PrivateRegistry(base, "ACME_TOKEN")


class Operator:
    """The operator's token, in the variable they named."""

    @pytest.fixture(autouse=True)
    def operator_token(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("ACME_TOKEN", SECRET)


class FakeRegistry:
    """Answers `PrivateRegistries.get` from a table of path -> body, and remembers what it was asked and with what."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, answers: dict[str, Any]) -> None:
        self.answers = {f"{REGISTRY_BASE}{path}": body for path, body in answers.items()}
        self.asked: list[tuple[str, str]] = []
        monkeypatch.setenv("ACME_TOKEN", REGISTRY_SECRET)
        monkeypatch.setattr(PrivateRegistries, "get", staticmethod(self.get))

    def get(
        self, registry: PrivateRegistry, url: str, credential: str, *, accept: str = "", **_: Any
    ) -> bytes:
        from cordon_scanner.intel.registries.registry_client import PackageNotFound

        self.asked.append((url, accept))
        assert credential == REGISTRY_SECRET and registry.host == REGISTRY_HOST
        if url not in self.answers:
            raise PackageNotFound("no such package")
        body = self.answers[url]
        return body if isinstance(body, bytes) else json.dumps(body).encode()


class FixWriterKit:
    @staticmethod
    def options(
        ecosystem: str, name: str, old: str, new: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return {
            "ecosystem": ecosystem,
            "name": name,
            "from_version": old,
            "to_version": new,
            "branch": f"cordon/fix-{name.replace('/', '-')}-{new}",
            "commit_message": f"Bump {name} from {old} to {new}",
            "payload": payload,
        }

    @staticmethod
    def put(root: Path, files: dict[str, str]) -> None:
        for name, text in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text.encode("utf-8"))

    @staticmethod
    def get(root: Path, name: str) -> str:
        return (root / name).read_bytes().decode("utf-8")


class Reference:
    """The hash computed the plain way, from the whole tree in memory: what the streaming one must equal."""

    @staticmethod
    def string(value: bytes) -> bytes:
        return len(value).to_bytes(8, "little") + value + b"\0" * (-len(value) % 8)

    @classmethod
    def node(cls, node: Any, digest: Any) -> None:
        s = cls.string
        digest.update(s(b"(") + s(b"type"))
        if isinstance(node, dict):
            digest.update(s(b"directory"))
            for name in sorted(node):
                digest.update(s(b"entry") + s(b"(") + s(b"name") + s(name) + s(b"node"))
                cls.node(node[name], digest)
                digest.update(s(b")"))
        elif isinstance(node, bytes):
            digest.update(s(b"symlink") + s(b"target") + s(node))
        else:
            executable, contents = node
            digest.update(s(b"regular"))
            if executable:
                digest.update(s(b"executable") + s(b""))
            digest.update(s(b"contents") + s(contents))
        digest.update(s(b")"))

    @classmethod
    def of(cls, tree: dict) -> str:
        digest = hashlib.sha256()
        digest.update(cls.string(b"nix-archive-1"))
        cls.node(tree, digest)
        return "sha256-" + base64.b64encode(digest.digest()).decode()


class Trees:
    """A tree as `{name: bytes contents | (executable, bytes) | b'->target' | {...}}`, and its tarball in git's order."""

    @staticmethod
    def entries(tree: dict, prefix: bytes = b"") -> list[tuple[bytes, Any]]:
        out: list[tuple[bytes, Any]] = []
        for name in sorted(tree, key=lambda n: n + b"/" if isinstance(tree[n], dict) else n):
            node = tree[name]
            path = prefix + name
            out.append((path, node))
            if isinstance(node, dict):
                out.extend(Trees.entries(node, path + b"/"))
        return out

    @staticmethod
    def tarball(tree: dict, *, top: str = "o-r-abc", order: list | None = None) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
            top_info = tarfile.TarInfo(top + "/")
            top_info.type, top_info.mode, top_info.mtime = tarfile.DIRTYPE, 0o755, 100
            tar.addfile(top_info)
            for path, node in order if order is not None else Trees.entries(tree):
                info = tarfile.TarInfo(f"{top}/{path.decode()}")
                info.mtime = 200
                if isinstance(node, dict):
                    info.type, info.mode = tarfile.DIRTYPE, 0o755
                    tar.addfile(info)
                elif isinstance(node, bytes) and node.startswith(b"->"):
                    info.type, info.linkname, info.mode = (
                        tarfile.SYMTYPE,
                        node[2:].decode(),
                        0o777,
                    )
                    tar.addfile(info)
                else:
                    executable, contents = node if isinstance(node, tuple) else (False, node)
                    info.size, info.mode = len(contents), 0o755 if executable else 0o644
                    tar.addfile(info, io.BytesIO(contents))
        return buffer.getvalue()

    @staticmethod
    def reference(tree: dict) -> dict:
        out: dict = {}
        for name, node in tree.items():
            if isinstance(node, dict):
                out[name] = Trees.reference(node)
            elif isinstance(node, bytes) and node.startswith(b"->"):
                out[name] = node[2:]
            else:
                out[name] = node if isinstance(node, tuple) else (False, node)
        return out


class Chunks:
    """Helpers the tests below share."""

    @staticmethod
    def chunks(data: bytes, size: int = 1000) -> list[bytes]:
        return [data[i : i + size] for i in range(0, len(data), size)]
