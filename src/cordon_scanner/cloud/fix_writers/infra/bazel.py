"""Bazel: a module's exact `bazel_dep(name, version)` in `MODULE.bazel` and the registry files `MODULE.bazel.lock` records for it
(the new version's `MODULE.bazel` hash and its `source.json` hash, which the fix carries, in place of the old version's
`source.json`). The old version's `MODULE.bazel` entry stays, as another module may still ask for that version. A module that
brings extensions the lock digests (`@@name+//...%ext`), and a move whose `MODULE.bazel` depends on other modules than the old
one's, need Bazel to resolve again and are refused with the command to run."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

SHA256 = re.compile(r"^[0-9a-f]{64}$")


class BazelWriter(FixWriter):
    ecosystem = "bazel"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[a-z][a-z0-9._-]{0,99}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        for key in ("module_sha256", "source_sha256"):
            if not isinstance(payload.get(key), str) or not SHA256.match(payload[key]):
                raise FixRefused(f"the fix's {key.split('_')[0]} hash is not a SHA-256 digest")
        before, after = payload.get("dependencies_from"), payload.get("dependencies_to")
        for value in (before, after):
            if value is not None and not (
                isinstance(value, dict)
                and all(isinstance(k, str) and isinstance(v, str) for k, v in value.items())
            ):
                raise FixRefused("the fix's dependency lists are malformed")
        if before is not None and after is not None and before != after:
            raise FixRefused(
                "the new MODULE.bazel depends on other modules than the old one: run "
                "`bazel mod deps --lockfile_mode=update` to resolve them"
            )

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for module in RepoFiles.find(repo, ("MODULE.bazel",)):
            moved = self._module(module, spec)
            if moved is None:
                continue
            lock = module.parent / "MODULE.bazel.lock"
            locked = (
                self._lock(lock, spec) if lock.is_file() else None
            )  # may refuse: nothing is written then
            module.write_text(moved, encoding="utf-8", newline="")
            changed.append(module)
            if locked is not None:
                lock.write_text(locked, encoding="utf-8", newline="")
                changed.append(lock)
        if not changed:
            raise FixRefused(f"no MODULE.bazel here depends on {spec.name} {spec.from_version}")
        return changed

    @staticmethod
    def _module(path: Path, spec: FixSpec) -> str | None:
        """The module file with the dependency moved, or None when it does not pin it at the old version."""
        text = path.read_text(encoding="utf-8")
        call = re.compile(r"bazel_dep\((?P<body>[^()]*)\)")
        moved = False

        def swap(found: re.Match[str]) -> str:
            nonlocal moved
            body = found["body"]
            if not re.search(rf"\bname\s*=\s*\"{re.escape(spec.name)}\"", body):
                return found.group(0)
            fixed = re.sub(
                rf"(\bversion\s*=\s*\"){re.escape(spec.from_version)}(\")",
                rf"\g<1>{spec.to_version}\g<2>",
                body,
            )
            moved = moved or fixed != body
            return f"bazel_dep({fixed})"

        updated = call.sub(swap, text)
        return updated if moved else None

    @classmethod
    def _lock(cls, path: Path, spec: FixSpec) -> str | None:
        """The lock file with the new version's registry files, or None when it holds no entry for the old one."""
        original = path.read_text(encoding="utf-8")
        document = json.loads(original)
        hashes = document.get("registryFileHashes")
        if not isinstance(hashes, dict):
            return None
        for key in document.get("moduleExtensions") or {}:
            if re.match(rf"@@{re.escape(spec.name)}[+~]", key):
                raise FixRefused(
                    f"{spec.name} brings the extension {key.split('%')[-1]}, whose digest the lock records: run "
                    "`bazel mod deps --lockfile_mode=update`"
                )
        tail = f"/modules/{spec.name}/{spec.from_version}/MODULE.bazel"
        bases = [key.removesuffix(tail) for key in hashes if key.endswith(tail)]
        if not bases:
            return None
        for base in bases:
            hashes.pop(f"{base}/modules/{spec.name}/{spec.from_version}/source.json", None)
            hashes[f"{base}/modules/{spec.name}/{spec.to_version}/MODULE.bazel"] = spec.payload[
                "module_sha256"
            ]
            hashes[f"{base}/modules/{spec.name}/{spec.to_version}/source.json"] = spec.payload[
                "source_sha256"
            ]
        document["registryFileHashes"] = dict(sorted(hashes.items()))
        return RepoFiles.dump_json(original, document)
