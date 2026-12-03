"""Write `src/cordon_scanner.egg-info` for a source snapshot from its own pyproject.toml, offline: PKG-INFO (name, version) and
entry_points.txt, which is what plugin registration reads.

    python -I bench/proof/egginfo.py SNAPSHOT_DIR

The version is read where the snapshot keeps it: a static `project.version`; a setuptools dynamic `attr`; or, from 0.7.0 on,
Cordon's own build backend's `[tool.cordon-build] version-file`."""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path
from typing import Any


class EggInfo:
    @staticmethod
    def version(root: Path, cfg: dict[str, Any]) -> str:
        """The snapshot's version from whichever of the three places holds it."""
        declared = cfg["project"].get("version")
        if declared is not None:
            return str(declared)
        if "setuptools" in cfg.get("tool", {}):
            attr = cfg["tool"]["setuptools"]["dynamic"]["version"]["attr"]
            module, _, name = attr.rpartition(".")
            text = (root / "src" / (module.replace(".", "/") + ".py")).read_text(encoding="utf-8")
            found = re.search(name + r"\s*(?::[^=]*)?=\s*[\"']([^\"']+)", text)
        else:
            text = (root / cfg["tool"]["cordon-build"]["version-file"]).read_text(encoding="utf-8")
            found = re.search(r"^__version__\s*(?::[^=]*)?=\s*[\"']([^\"']+)", text, re.M)
        if found is None:
            raise ValueError("the snapshot names no version where its pyproject says it is")
        return found.group(1)

    @classmethod
    def write(cls, root: Path) -> tuple[str, str, list[str]]:
        """Writes the three files and returns (name, version, entry point groups)."""
        cfg = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
        project = cfg["project"]
        version = cls.version(root, cfg)
        out = root / "src/cordon_scanner.egg-info"
        out.mkdir(parents=True, exist_ok=True)
        (out / "PKG-INFO").write_text(
            f"Metadata-Version: 2.1\nName: {project['name']}\nVersion: {version}\n",
            encoding="utf-8",
        )
        groups = dict(project.get("entry-points", {}))
        if "scripts" in project:
            groups["console_scripts"] = project["scripts"]
        lines: list[str] = []
        for group, entries in sorted(groups.items()):
            lines.append(f"[{group}]")
            lines += [f"{key} = {value}" for key, value in sorted(entries.items())]
            lines.append("")
        (out / "entry_points.txt").write_text("\n".join(lines), encoding="utf-8")
        (out / "top_level.txt").write_text("cordon_scanner\n", encoding="utf-8")
        return project["name"], version, sorted(groups)

    @classmethod
    def main(cls, argv: list[str]) -> int:
        if len(argv) != 1:
            print(__doc__)
            return 2
        name, version, groups = cls.write(Path(argv[0]))
        print("egg-info", name, version, "entry groups", groups)
        return 0


if __name__ == "__main__":
    sys.exit(EggInfo.main(sys.argv[1:]))
