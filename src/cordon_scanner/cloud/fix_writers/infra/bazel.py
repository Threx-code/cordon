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
        """Every module file and its lock are judged before any is written: the files move together or not at all, and a
        lock that holds no record of the old version is a refusal, not a module moved alone."""
        plan: list[tuple[Path, str, Path | None, str | None]] = []
        for module in RepoFiles.find(repo, ("MODULE.bazel",)):
            moved = self._module(module, spec)
            if moved is None:
                continue
            lock = module.parent / "MODULE.bazel.lock"
            locked = self._lock(lock, spec) if lock.is_file() else None
            if lock.is_file() and locked is None:
                raise FixRefused(
                    f"the lock beside {module.name} holds no record of {spec.name} {spec.from_version}: run "
                    "`bazel mod deps --lockfile_mode=update`"
                )
            plan.append((module, moved, lock if locked is not None else None, locked))
        changed: list[Path] = []
        for module, moved, lock_path, locked in plan:
            RepoFiles.put(module, moved)
            changed.append(module)
            if lock_path is not None and locked is not None:
                RepoFiles.put(lock_path, locked)
                changed.append(lock_path)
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
        if not moved:
            return None
        return BazelWriter._overrides(updated, spec)

    @staticmethod
    def _overrides(text: str, spec: FixSpec) -> str:
        """The module file with a `single_version_override` of the module that names the old version moved too. An override
        that patches the module, names another version, or takes it from somewhere else (git, an archive, a path) decides
        what the module is: the move is refused."""
        name = re.escape(spec.name)
        for kind in (
            "git_override",
            "archive_override",
            "local_path_override",
            "multiple_version_override",
        ):
            if re.search(rf"\b{kind}\((?:[^()]|\([^()]*\))*?module_name\s*=\s*\"{name}\"", text):
                raise FixRefused(
                    f"{spec.name} has a {kind}: it takes the module from elsewhere, so the registry version is not "
                    "what Bazel builds: run `bazel mod deps --lockfile_mode=update` after changing it by hand"
                )
        single = re.compile(r"single_version_override\((?P<body>(?:[^()]|\([^()]*\))*)\)")

        def swap(found: re.Match[str]) -> str:
            body = found["body"]
            if not re.search(rf"module_name\s*=\s*\"{name}\"", body):
                return found.group(0)
            if re.search(r"\bpatches\s*=", body):
                raise FixRefused(
                    f"{spec.name} has a single_version_override that patches it: the patches were written for "
                    f"{spec.from_version} and may not apply to {spec.to_version}: move it by hand with "
                    "`bazel mod deps --lockfile_mode=update`"
                )
            held = re.search(r"(\bversion\s*=\s*\")([^\"]*)(\")", body)
            if held is None:
                return found.group(0)
            if held.group(2) != spec.from_version:
                raise FixRefused(
                    f"{spec.name} has a single_version_override that pins {held.group(2)}, not {spec.from_version}: "
                    "the registry version is not what Bazel builds"
                )
            moved_body = body.replace(
                held.group(0), f"{held.group(1)}{spec.to_version}{held.group(3)}", 1
            )
            return "single_version_override(" + moved_body + ")"

        return single.sub(swap, text)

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
