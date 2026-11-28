"""Julia on an organisation's own registry (a git repository the operator names): the versions a package has in its
`Versions.toml` (a yanked one left out), and for a move the `git-tree-sha1` of the version and the packages each version depends
on, from the registry's own `Deps.toml`."""

from __future__ import annotations

import re
import tomllib
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused
from cordon_scanner.cloud.fix_builders.hosts.git_builder import GitBuilder


class JuliaBuilder(GitBuilder):
    ecosystem = "julia"
    NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,99}$")
    VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?$")
    TREE = re.compile(r"^[0-9a-f]{40}$")

    @staticmethod
    def holds(key: str, version: str) -> bool:
        """Whether a registry compat range (`0`, `0.21`, `0 - 0.20.0`, `1.2-1.4`) holds a version: the lower bound padded with
        zeros, the upper bound compared on the components it names."""

        def parts(text: str) -> tuple[int, ...] | None:
            found = re.fullmatch(r"\s*(\d+(?:\.\d+){0,2})\s*", text)
            return tuple(int(p) for p in found.group(1).split(".")) if found else None

        low_text, _, high_text = (
            key.partition("-") if re.search(r"\d\s*-\s*\d", key) else (key, "", key)
        )
        low, high = parts(low_text), parts(high_text or low_text)
        found = re.match(r"(\d+)\.(\d+)\.(\d+)", version)
        if low is None or high is None or not found:
            return False
        actual = tuple(int(p) for p in found.groups())
        return actual >= low + (0,) * (3 - len(low)) and actual[: len(high)] <= high

    def versions(self, name: str) -> dict[str, Any]:
        if not self.NAME.match(name):
            raise BuildRefused("not a Julia package name")
        with self.git.bare(self.registry.base) as clone:
            try:
                registry = tomllib.loads(clone.read("Registry.toml").decode("utf-8"))
            except (tomllib.TOMLDecodeError, UnicodeDecodeError):
                raise BuildRefused("the registry's index could not be read") from None
            packages = registry.get("packages")
            path = next(
                (
                    entry.get("path")
                    for entry in (packages.values() if isinstance(packages, dict) else [])
                    if isinstance(entry, dict) and entry.get("name") == name
                ),
                None,
            )
            if not isinstance(path, str) or "\\" in path:
                raise BuildRefused("the registry does not know this package")
            try:
                versions = tomllib.loads(clone.read(f"{path}/Versions.toml").decode("utf-8"))
                deps = (
                    tomllib.loads(clone.read(f"{path}/Deps.toml").decode("utf-8"))
                    if self.has(clone, path)
                    else {}
                )
            except (tomllib.TOMLDecodeError, UnicodeDecodeError):
                raise BuildRefused("the registry's files could not be read") from None
        out: dict[str, Any] = {}
        for version, entry in versions.items():
            tree = entry.get("git-tree-sha1") if isinstance(entry, dict) else None
            if not (
                self.VERSION.match(version)
                and isinstance(tree, str)
                and self.TREE.match(tree)
                and not entry.get("yanked")
            ):
                continue
            names = sorted(
                {
                    str(dep)
                    for key, group in deps.items()
                    if isinstance(group, dict) and self.holds(key, version)
                    for dep in group
                }
            )
            out[version] = {"git_tree_sha1": tree, "deps": names}
        return out

    @staticmethod
    def has(clone: Any, path: str) -> bool:
        return "Deps.toml" in clone.names(path)

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        before = found.get(current)
        return {
            "git_tree_sha1": found[target]["git_tree_sha1"],
            "dependencies_from": before["deps"] if before else None,
            "dependencies_to": found[target]["deps"],
        }
