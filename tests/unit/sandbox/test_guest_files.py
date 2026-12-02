"""The programs the run table calls by path inside the analysis image are the ones the image build puts there."""

from __future__ import annotations

import base64
import copy
import io
import json
import re
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import pytest

from cordon_sandbox.guest import imagerun
from cordon_sandbox.guest_files import GuestFiles
from cordon_sandbox.observe import DNS_LOGGER, FAKETIME, Observer
from cordon_sandbox.runs import EcosystemRuns
from support import ROOT

GUEST = ROOT / "src" / "cordon_sandbox" / "guest"


class Kit:
    @staticmethod
    def commands() -> list[tuple[str, str]]:
        found = []
        for eco, run in EcosystemRuns.TABLE.items():
            for part in (*run.prep, *run.install, *run.first_use):
                found.append((eco, part))
        return found

    @staticmethod
    def layer(files: dict[str, bytes | None]) -> bytes:
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as layer:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                if data is None:
                    info.type = tarfile.DIRTYPE
                    info.mode = 0o755
                    layer.addfile(info)
                else:
                    info.size = len(data)
                    info.mode = 0o644
                    layer.addfile(info, io.BytesIO(data))
        return out.getvalue()

    @staticmethod
    def archive(
        path: Path, layers: list[dict[str, bytes | None]], config: dict[str, Any]
    ) -> Path:
        with tarfile.open(path, "w") as outer:
            blobs = {"config.json": json.dumps(config).encode()}
            names = []
            for number, files in enumerate(layers):
                blobs[f"layer{number}.tar.gz"] = Kit.layer(files)
                names.append(f"layer{number}.tar.gz")
            blobs["manifest.json"] = json.dumps(
                [{"Config": "config.json", "Layers": names}]
            ).encode()
            for name, data in blobs.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                outer.addfile(info, io.BytesIO(data))
        return path


class TestTheTableNamesOnlyProgramsTheImageBuildBakesIn:
    def test_every_path_under_the_install_folder_is_one_the_build_puts_there(
        self,
    ) -> None:
        baked = set(GuestFiles.SOURCES) | {DNS_LOGGER, FAKETIME}
        missing = sorted(
            (eco, path)
            for eco, part in Kit.commands()
            for path in GuestFiles.named_in(part)
            if path not in baked
        )
        assert missing == []

    def test_each_helper_has_a_source_file_and_the_table_uses_it(self) -> None:
        used = {
            path for _, part in Kit.commands() for path in GuestFiles.named_in(part)
        }
        for target, name in GuestFiles.SOURCES.items():
            assert (GUEST / name).is_file(), name
            assert target in used, target

    def test_the_build_writes_each_helper_byte_for_byte(self) -> None:
        text = GuestFiles.dockerfile_lines()
        for target, name in GuestFiles.SOURCES.items():
            line = next(
                item for item in text.splitlines() if item.endswith(f"> {target}")
            )
            encoded = re.search(r"echo (\S+) \| base64", line)
            assert encoded is not None
            assert base64.b64decode(encoded.group(1)) == (GUEST / name).read_bytes()

    def test_the_prepared_image_carries_them(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen: list[bytes] = []

        def fake_run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
            seen.append(kwargs.get("input") or b"")
            return subprocess.CompletedProcess(args, 0, b"", b"")

        class FakeBackend:
            command = "docker"

        monkeypatch.setattr(
            Observer,
            "_run",
            staticmethod(lambda *a, **k: subprocess.CompletedProcess(a, 1, b"", b"")),
        )
        monkeypatch.setattr(subprocess, "run", fake_run)
        Observer.prepare_image(FakeBackend(), "pypi")  # type: ignore[arg-type]
        dockerfile = b"".join(seen).decode()
        for target in GuestFiles.SOURCES:
            assert f"> {target}" in dockerfile


class TestAnImageIsLaidDownSafely:
    def test_layers_stack_and_a_whiteout_removes_what_a_lower_layer_made(
        self, tmp_path: Path
    ) -> None:
        archive = Kit.archive(
            tmp_path / "i.tar",
            [
                {"etc/": None, "etc/a": b"one", "etc/b": b"two"},
                {"etc/.wh.b": b"", "etc/a": b"three"},
            ],
            {"config": {}},
        )
        imagerun.Unpack.run(archive, tmp_path / "root")
        assert (tmp_path / "root/etc/a").read_bytes() == b"three"
        assert not (tmp_path / "root/etc/b").exists()
        assert json.loads(
            (tmp_path / "root.config.json").read_text(encoding="utf-8")
        ) == {"config": {}}

    def test_a_name_that_climbs_out_of_the_root_is_not_written(
        self, tmp_path: Path
    ) -> None:
        archive = Kit.archive(tmp_path / "i.tar", [{"../escape": b"x", "ok": b"y"}], {})
        imagerun.Unpack.run(archive, tmp_path / "root")
        assert not (tmp_path / "escape").exists()
        assert (tmp_path / "root/ok").read_bytes() == b"y"

    def test_an_archive_without_a_single_image_is_refused(self, tmp_path: Path) -> None:
        with tarfile.open(tmp_path / "bad.tar", "w") as outer:
            data = b"[]"
            info = tarfile.TarInfo("manifest.json")
            info.size = len(data)
            outer.addfile(info, io.BytesIO(data))
        with pytest.raises(imagerun.ImageError):
            imagerun.Unpack.run(tmp_path / "bad.tar", tmp_path / "root")


class TestStartingAnImageDoesWhatARuntimeDoes:
    CONFIG: dict[str, Any] = {
        "config": {
            "Entrypoint": ["/app/run"],
            "Cmd": ["--serve"],
            "User": "app:staff",
            "WorkingDir": "/srv",
            "Env": ["A=1", "PATH=/x"],
            "Volumes": {"/data": {}, "/cache": {}},
            "Healthcheck": {"Test": ["CMD-SHELL", "true"]},
        }
    }

    def _plan(self, tmp_path: Path) -> imagerun.Plan:
        (tmp_path / "etc").mkdir()
        (tmp_path / "etc/passwd").write_text(
            "root:x:0:0::/root:/bin/sh\napp:x:1000:50::/home/app:/bin/sh\n",
            encoding="utf-8",
        )
        (tmp_path / "etc/group").write_text("staff:x:60:\n", encoding="utf-8")
        return imagerun.Plan(copy.deepcopy(self.CONFIG), tmp_path)

    def test_the_command_is_the_entrypoint_then_the_arguments(
        self, tmp_path: Path
    ) -> None:
        assert self._plan(tmp_path).command() == ["/app/run", "--serve"]

    def test_the_user_and_group_come_from_the_images_own_files(
        self, tmp_path: Path
    ) -> None:
        assert self._plan(tmp_path).user() == (1000, 60)

    def test_a_user_the_image_does_not_define_is_refused(self, tmp_path: Path) -> None:
        plan = self._plan(tmp_path)
        plan.settings["User"] = "ghost"
        with pytest.raises(imagerun.ImageError):
            plan.user()

    def test_the_steps_make_a_cgroup_mount_the_volumes_and_start_in_new_namespaces_as_the_user(
        self, tmp_path: Path
    ) -> None:
        steps = self._plan(tmp_path).steps(["/app/run", "--serve"])
        kinds = [kind for kind, _ in steps]
        assert kinds == ["cgroup", "volume", "volume", "start"]
        assert [d for k, d in steps if k == "volume"] == ["/cache", "/data"]
        start = steps[-1][1]
        assert start["namespaces"] == ["pid", "mount", "uts", "ipc"]
        assert start["user"] == "1000:60"
        assert start["workdir"] == "/srv"
        assert start["environment"] == {"A": "1", "PATH": "/x"}

    def test_the_health_check_is_the_image_s_own_test(self, tmp_path: Path) -> None:
        assert self._plan(tmp_path).health() == ["/bin/sh", "-c", "true"]

    def test_the_host_runs_the_start_inside_the_root_as_pid_one_with_its_own_proc(
        self, tmp_path: Path
    ) -> None:
        calls: list[list[str]] = []

        def run(argv: list[str], **_: Any) -> subprocess.CompletedProcess[bytes]:
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 7)

        plan = self._plan(tmp_path)
        host = imagerun.Host(run=run, base=tmp_path / "base")
        code = host.take(plan.steps(plan.command()), tmp_path)
        assert code == 7
        mounts = [c for c in calls if c[0] == "mount"]
        assert len(mounts) == 2
        start = calls[-1]
        assert start[0] == "unshare"
        assert (
            "--pid" in start
            and "--fork" in start
            and f"--mount-proc={tmp_path}/proc" in start
        )
        assert "chroot" in start and "--userspec=1000:60" in start
        assert (tmp_path / "base/sys/fs/cgroup/cordon-image/pids.max").read_text(
            encoding="utf-8"
        ) == "512"

    def test_a_missing_subcommand_prints_the_usage_and_fails(self) -> None:
        assert imagerun.Command.main(["imagerun.py"]) == 2


class TestTheOtherHelpersCoverWhatTheirRunsNeed:
    def test_the_actions_shim_runs_node_composite_and_docker_actions(self) -> None:
        text = (GUEST / "actions_shim.sh").read_text(encoding="utf-8")
        for word in ("node*)", "composite)", "docker)", "INPUT_", "GITHUB_OUTPUT"):
            assert word in text

    def test_the_extension_host_raises_what_a_workbench_raises(self) -> None:
        text = (GUEST / "extrun.js").read_text(encoding="utf-8")
        for word in (
            "registerCommand",
            "getChildren",
            "resolveWebviewView",
            "deserializeWebviewPanel",
            "activate",
            "deactivate",
        ):
            assert word in text
