"""Runs a container image's entrypoint inside the analysis environment, the way a runtime would start it.

    imagerun.py unpack <archive> <rootfs>   lay the saved image's layers into <rootfs>; keep its config beside it
    imagerun.py entry  <rootfs>             start the entrypoint: own namespaces, own cgroup, PID 1, volumes, the image's user
    imagerun.py health <rootfs>             run the image's health check the same way, when it declares one
    imagerun.py exec   <rootfs> <command..> run a command of the caller's in the image, with its environment, user and volumes
    imagerun.py build  <context> <Dockerfile> <rootfs>   build a Dockerfile over its delivered base image (see `Build`)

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
import shutil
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
                    raise ImageError(
                        "the layers are larger than this program will lay down"
                    )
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
                    raise ImageError(
                        "a layer holds more files than this program will lay down"
                    )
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
                        os.link(origin, target)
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
        self.settings: dict[str, Any] = (
            config.get("config") or config.get("Config") or {}
        )
        self.root = root

    def command(self) -> list[str]:
        return [
            *(self.settings.get("Entrypoint") or []),
            *(self.settings.get("Cmd") or []),
        ]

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
            else (
                self._lookup("group", group, 2)
                if group
                else (self._lookup("passwd", who, 3) if not who.isdigit() else uid)
            )
        )
        return uid, gid

    def _lookup(self, table: str, name: str, column: int) -> int:
        path = self.root / "etc" / table
        if path.is_file():
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                fields = line.split(":")
                if (
                    len(fields) > column
                    and fields[0] == name
                    and fields[column].isdigit()
                ):
                    return int(fields[column])
        raise ImageError(f"the image names {name!r} but its /etc/{table} does not")

    def volumes(self) -> list[str]:
        return sorted(str(path) for path in (self.settings.get("Volumes") or {}))

    def environment(self) -> dict[str, str]:
        pairs = (item.partition("=") for item in self.settings.get("Env") or [])
        return {key: value for key, _, value in pairs} or {
            "PATH": "/usr/local/bin:/usr/bin:/bin"
        }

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

    def __init__(
        self, run: Callable[..., Any] = subprocess.run, base: Path = Path("/")
    ) -> None:
        self.run = run
        self.base = base

    def take(self, steps: Sequence[tuple[str, Any]], root: Path) -> int:
        code = 0
        for kind, detail in steps:
            if kind == "cgroup":
                self._cgroup(detail)
            elif kind == "volume":
                (root / detail.lstrip("/")).mkdir(parents=True, exist_ok=True)
                self.run(
                    ["mount", "-t", "tmpfs", "tmpfs", str(root / detail.lstrip("/"))],
                    check=False,
                )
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

    def start(self, detail: dict[str, Any]) -> int:
        return self._start(detail)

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


class Build:
    """A Dockerfile built over its base image, in the root folder: the instructions an action's Dockerfile uses.

    FROM (the base image's archive is looked up in `images`), ENV, ARG, WORKDIR, USER, VOLUME, COPY and ADD (from the context folder; a URL or
    `--from` is refused), RUN (in the root, through the host), ENTRYPOINT and CMD in either form. Anything else is read and ignored: LABEL,
    EXPOSE, HEALTHCHECK, SHELL, STOPSIGNAL.
    """

    def __init__(
        self, context: Path, root: Path, images: Path, host: Host | None = None
    ) -> None:
        self.context, self.root, self.images = context, root, images
        self.host = host or Host()
        self.config: dict[str, Any] = {}
        self.settings: dict[str, Any] = {}

    @staticmethod
    def lines(text: str) -> list[tuple[str, str]]:
        joined, pending = [], ""
        for raw in text.splitlines():
            stripped = raw.strip()
            if not pending and (not stripped or stripped.startswith("#")):
                continue
            pending += stripped[:-1] + " " if stripped.endswith("\\") else stripped
            if not stripped.endswith("\\"):
                joined.append(pending)
                pending = ""
        if pending:
            joined.append(pending)
        return [
            (
                line.split(None, 1)[0].upper(),
                line.split(None, 1)[1] if len(line.split(None, 1)) > 1 else "",
            )
            for line in joined
        ]

    def run(self, text: str) -> dict[str, Any]:
        for word, argument in self.lines(text):
            getattr(self, f"do_{word.lower()}", self.do_ignored)(argument)
        self.config["config"] = self.settings
        Path(f"{self.root}.config.json").write_text(
            json.dumps(self.config), encoding="utf-8"
        )
        return self.config

    @staticmethod
    def words(argument: str) -> list[str]:
        try:
            parsed = json.loads(argument)
            if isinstance(parsed, list) and all(
                isinstance(item, str) for item in parsed
            ):
                return parsed
        except ValueError:
            pass
        return ["/bin/sh", "-c", argument]

    def do_ignored(self, argument: str) -> None:
        return None

    def do_from(self, argument: str) -> None:
        reference = [word for word in argument.split() if not word.startswith("--")][0]
        if reference.lower() == "scratch":
            self.root.mkdir(parents=True, exist_ok=True)
            return
        archive = self.images / (reference.replace("/", "_").replace(":", "_") + ".tar")
        if not archive.is_file():
            raise ImageError(f"the base image {reference} was not delivered")
        self.config = Unpack.run(archive, self.root)
        self.settings = dict(
            self.config.get("config") or self.config.get("Config") or {}
        )

    def do_env(self, argument: str) -> None:
        items = shlex.split(argument)
        env = list(self.settings.get("Env") or [])
        if items and "=" not in items[0]:
            items = [f"{items[0]}={' '.join(items[1:])}"]
        for item in items:
            key = item.split("=", 1)[0]
            env = [entry for entry in env if not entry.startswith(f"{key}=")] + [item]
        self.settings["Env"] = env

    def do_arg(self, argument: str) -> None:
        if "=" in argument:
            self.do_env(argument)

    def do_workdir(self, argument: str) -> None:
        current = str(self.settings.get("WorkingDir") or "/")
        path = (
            argument
            if argument.startswith("/")
            else str(PurePosixPath(current) / argument)
        )
        (self.root / path.lstrip("/")).mkdir(parents=True, exist_ok=True)
        self.settings["WorkingDir"] = path

    def do_user(self, argument: str) -> None:
        self.settings["User"] = argument.strip()

    def do_volume(self, argument: str) -> None:
        names = (
            self.words(argument)
            if argument.lstrip().startswith("[")
            else argument.split()
        )
        self.settings["Volumes"] = {
            **(self.settings.get("Volumes") or {}),
            **{name: {} for name in names},
        }

    def do_entrypoint(self, argument: str) -> None:
        self.settings["Entrypoint"] = self.words(argument)
        self.settings["Cmd"] = []

    def do_cmd(self, argument: str) -> None:
        self.settings["Cmd"] = self.words(argument)

    def do_copy(self, argument: str) -> None:
        if "--from" in argument or "://" in argument:
            raise ImageError("COPY --from and a URL source are not built")
        parts = [word for word in shlex.split(argument) if not word.startswith("--")]
        *sources, destination = parts
        workdir = str(self.settings.get("WorkingDir") or "/")
        target = (
            destination
            if destination.startswith("/")
            else str(PurePosixPath(workdir) / destination)
        )
        base = self.root / target.lstrip("/")
        for pattern in sources:
            for source in sorted(self.context.glob(pattern.lstrip("/"))):
                if not source.resolve().is_relative_to(self.context.resolve()):
                    raise ImageError("a COPY source outside the build context")
                into = (
                    base / source.name
                    if (target.endswith("/") or len(sources) > 1 or base.is_dir())
                    else base
                )
                into.parent.mkdir(parents=True, exist_ok=True)
                if source.is_dir():
                    shutil.copytree(source, into, dirs_exist_ok=True, symlinks=True)
                else:
                    shutil.copy2(source, into)

    do_add = do_copy

    def do_run(self, argument: str) -> None:
        plan = Plan({"config": self.settings}, self.root)
        command = self.words(argument)
        self.host.start(plan.steps(command)[-1][1])


class Command:
    @staticmethod
    def main(argv: Sequence[str], host: Host | None = None) -> int:
        if len(argv) >= 5 and argv[1] == "build":
            try:
                Build(
                    Path(argv[2]),
                    Path(argv[4]),
                    Path(os.environ.get("CORDON_IMAGES", "/work/images")),
                    host,
                ).run(Path(argv[3]).read_text(encoding="utf-8"))
                return 0
            except (ImageError, OSError, ValueError, tarfile.TarError) as error:
                print(f"imagerun: {error}", file=sys.stderr)
                return 1
        if len(argv) < 3 or argv[1] not in {"unpack", "entry", "health", "exec"}:
            print(
                "usage: imagerun.py unpack <archive> <rootfs> | entry <rootfs> | health <rootfs> | exec <rootfs> <command..>",
                file=sys.stderr,
            )
            return 2
        try:
            if argv[1] == "unpack":
                Unpack.run(Path(argv[2]), Path(argv[3]))
                return 0
            root = Path(argv[2])
            plan = Plan(
                json.loads(Path(f"{root}.config.json").read_text(encoding="utf-8")),
                root,
            )
            command = {
                "entry": plan.command,
                "health": plan.health,
                "exec": lambda: list(argv[3:]),
            }[argv[1]]()
            if not command:
                print(
                    f"imagerun: the image declares no {'entrypoint' if argv[1] == 'entry' else 'health check'}",
                    file=sys.stderr,
                )
                return 0
            return (host or Host()).take(plan.steps(command), root)
        except (ImageError, OSError, KeyError, ValueError, tarfile.TarError) as error:
            print(f"imagerun: {error}", file=sys.stderr)
            return 1


if __name__ == "__main__":
    sys.exit(Command.main(sys.argv))
