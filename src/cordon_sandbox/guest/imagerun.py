"""Runs a container image's entrypoint inside the analysis environment, the way a runtime would start it.

    imagerun.py unpack <archive> <rootfs>   lay the saved image's layers into <rootfs>; keep its config beside it
    imagerun.py entry  <rootfs>             start the entrypoint: own namespaces, own cgroup, PID 1, volumes, the image's user
    imagerun.py health <rootfs>             run the image's health check the same way, when it declares one

The archive is the `docker save` form `fetch_oci` writes: `manifest.json`, the config and the layers. Standard library only: this file is
copied into the analysis image as it is and runs under the image's own Python.

What a run needs is decided in `Plan`, which touches nothing; `Host` carries it out. A test gives `Plan` an image configuration and
reads the steps; the steps themselves are only taken inside the disposable micro-VM, where the namespaces and cgroups are the VM's own.
"""

from __future__ import annotations

import io
import json
import os
import shlex
import subprocess
import sys
import tarfile
from collections.abc import Callable, Sequence
from pathlib import Path, PurePosixPath
from typing import Any, ClassVar

MAX_MEMBERS = 200_000
MAX_BYTES = 4 * 1024**3


class ImageError(Exception):
    """The archive or its configuration is not one this program will use."""


class Unpack:
    """Layers laid over each other in order, whiteouts applied, nothing written outside the root."""

    @classmethod
    def run(cls, archive: Path, root: Path) -> dict[str, Any]:
        with tarfile.open(archive) as outer:
            manifest = json.load(cls._member(outer, "manifest.json"))
            if not isinstance(manifest, list) or len(manifest) != 1:
                raise ImageError("the archive holds no single image")
            entry = manifest[0]
            config = json.load(cls._member(outer, entry["Config"]))
            root.mkdir(parents=True, exist_ok=True)
            total = 0
            for name in entry["Layers"]:
                total += cls._layer(cls._member(outer, name), root)
                if total > MAX_BYTES:
                    raise ImageError("the layers are larger than this program will lay down")
        Path(f"{root}.config.json").write_text(json.dumps(config), encoding="utf-8")
        return config

    @staticmethod
    def _member(archive: tarfile.TarFile, name: str) -> io.BufferedReader:
        found = archive.extractfile(name)
        if found is None:
            raise ImageError(f"the archive has no {name}")
        return found  # type: ignore[return-value]

    @classmethod
    def _layer(cls, stream: Any, root: Path) -> int:
        size = 0
        with tarfile.open(fileobj=stream, mode="r|*") as layer:
            for count, member in enumerate(layer, start=1):
                if count > MAX_MEMBERS:
                    raise ImageError("a layer holds more files than this program will lay down")
                target = cls._target(root, member.name)
                if target is None:
                    continue
                base = target.name
                if base.startswith(".wh."):
                    cls._whiteout(target, base)
                    continue
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif member.isreg():
                    cls._clear(target)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    source = layer.extractfile(member)
                    if source is not None:
                        with target.open("wb") as out:
                            out.write(source.read())
                    target.chmod(member.mode & 0o7777 or 0o644)
                    size += member.size
                elif member.issym():
                    cls._clear(target)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    os.symlink(member.linkname, target)
                elif member.islnk():
                    origin = cls._target(root, member.linkname)
                    if origin is not None and origin.is_file():
                        cls._clear(target)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(origin.read_bytes())
        return size

    @staticmethod
    def _target(root: Path, name: str) -> Path | None:
        parts = [part for part in PurePosixPath(name).parts if part not in ("/", ".")]
        if not parts or ".." in parts:
            return None
        return root.joinpath(*parts)

    @staticmethod
    def _clear(target: Path) -> None:
        if target.is_symlink() or target.is_file():
            target.unlink()

    @classmethod
    def _whiteout(cls, target: Path, base: str) -> None:
        if base == ".wh..wh..opq":
            for child in target.parent.iterdir() if target.parent.is_dir() else ():
                cls._remove(child)
            return
        cls._remove(target.parent / base[len(".wh.") :])

    @classmethod
    def _remove(cls, path: Path) -> None:
        if path.is_dir() and not path.is_symlink():
            for child in path.iterdir():
                cls._remove(child)
            path.rmdir()
        elif path.exists() or path.is_symlink():
            path.unlink()


class Plan:
    """What starting an image takes, as steps, worked out from its configuration and its root folder."""

    CGROUP: ClassVar[str] = "/sys/fs/cgroup/cordon-image"
    LIMITS: ClassVar[dict[str, str]] = {"memory.max": "1073741824", "pids.max": "512"}

    def __init__(self, config: dict[str, Any], root: Path) -> None:
        self.settings: dict[str, Any] = config.get("config") or config.get("Config") or {}
        self.root = root

    def command(self) -> list[str]:
        return [*(self.settings.get("Entrypoint") or []), *(self.settings.get("Cmd") or [])]

    def user(self) -> tuple[int, int]:
        """The numeric user and group the image names (`name`, `uid`, `name:group`, `uid:gid`), read from its own /etc files."""
        spec = str(self.settings.get("User") or "")
        who, _, group = spec.partition(":")
        if not who:
            return 0, 0
        uid = int(who) if who.isdigit() else self._lookup("passwd", who, 2)
        gid = (
            int(group)
            if group.isdigit()
            else self._lookup("group", group, 2)
            if group
            else (self._lookup("passwd", who, 3) if not who.isdigit() else uid)
        )
        return uid, gid

    def _lookup(self, table: str, name: str, column: int) -> int:
        path = self.root / "etc" / table
        if path.is_file():
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                fields = line.split(":")
                if len(fields) > column and fields[0] == name and fields[column].isdigit():
                    return int(fields[column])
        raise ImageError(f"the image names {name!r} but its /etc/{table} does not")

    def volumes(self) -> list[str]:
        return sorted(str(path) for path in (self.settings.get("Volumes") or {}))

    def environment(self) -> dict[str, str]:
        pairs = (item.partition("=") for item in self.settings.get("Env") or [])
        return {key: value for key, _, value in pairs} or {"PATH": "/usr/local/bin:/usr/bin:/bin"}

    def health(self) -> list[str] | None:
        test = (self.settings.get("Healthcheck") or {}).get("Test") or []
        if len(test) < 2 or test[0] == "NONE":
            return None
        return ["/bin/sh", "-c", test[1]] if test[0] == "CMD-SHELL" else list(test[1:])

    def steps(self, argv: Sequence[str]) -> list[tuple[str, Any]]:
        """In order: cgroup, volumes, then the one start that makes new namespaces, mounts /proc, becomes PID 1 and drops to the user."""
        uid, gid = self.user()
        steps: list[tuple[str, Any]] = [("cgroup", dict(self.LIMITS))]
        steps += [("volume", path) for path in self.volumes()]
        steps.append(
            (
                "start",
                {
                    "namespaces": ["pid", "mount", "uts", "ipc"],
                    "root": str(self.root),
                    "workdir": self.settings.get("WorkingDir") or "/",
                    "user": f"{uid}:{gid}",
                    "environment": self.environment(),
                    "argv": list(argv),
                },
            )
        )
        return steps


class Host:
    """Carries steps out. The root folder's own libc and loader are used, because the program is started inside it."""

    def __init__(self, run: Callable[..., Any] = subprocess.run, base: Path = Path("/")) -> None:
        self.run = run
        self.base = base

    def take(self, steps: Sequence[tuple[str, Any]], root: Path) -> int:
        code = 0
        for kind, detail in steps:
            if kind == "cgroup":
                self._cgroup(detail)
            elif kind == "volume":
                (root / detail.lstrip("/")).mkdir(parents=True, exist_ok=True)
                self.run(["mount", "-t", "tmpfs", "tmpfs", str(root / detail.lstrip("/"))], check=False)
            elif kind == "start":
                code = self._start(detail)
        return code

    def _cgroup(self, limits: dict[str, str]) -> None:
        group = self.base / Plan.CGROUP.lstrip("/")
        try:
            group.mkdir(parents=True, exist_ok=True)
            for name, value in limits.items():
                (group / name).write_text(value, encoding="utf-8")
            (group / "cgroup.procs").write_text(str(os.getpid()), encoding="utf-8")
        except OSError as error:
            print(f"imagerun: no cgroup ({error.strerror})", file=sys.stderr)

    def _start(self, detail: dict[str, Any]) -> int:
        inner = f"cd {shlex.quote(detail['workdir'])} && exec {' '.join(shlex.quote(a) for a in detail['argv'])}"
        env = ["env", "-i", *(f"{k}={v}" for k, v in detail["environment"].items())]
        argv = [
            "unshare",
            *(f"--{name}" for name in detail["namespaces"]),
            "--fork",
            f"--mount-proc={detail['root']}/proc",
            "chroot",
            f"--userspec={detail['user']}",
            detail["root"],
            *env,
            "/bin/sh",
            "-c",
            inner,
        ]
        return int(self.run(argv, check=False, timeout=120).returncode)


def main(argv: Sequence[str], host: Host | None = None) -> int:
    if len(argv) < 3 or argv[1] not in {"unpack", "entry", "health"}:
        print("usage: imagerun.py unpack <archive> <rootfs> | entry <rootfs> | health <rootfs>", file=sys.stderr)
        return 2
    try:
        if argv[1] == "unpack":
            Unpack.run(Path(argv[2]), Path(argv[3]))
            return 0
        root = Path(argv[2])
        plan = Plan(json.loads(Path(f"{root}.config.json").read_text(encoding="utf-8")), root)
        command = plan.command() if argv[1] == "entry" else plan.health()
        if not command:
            print(f"imagerun: the image declares no {'entrypoint' if argv[1] == 'entry' else 'health check'}", file=sys.stderr)
            return 0
        return (host or Host()).take(plan.steps(command), root)
    except (ImageError, OSError, KeyError, ValueError, tarfile.TarError) as error:
        print(f"imagerun: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
