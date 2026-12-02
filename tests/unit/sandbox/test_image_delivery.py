"""The container images a chart or an action runs are found in its files, fetched beside it, handed to the run, and started in it."""

from __future__ import annotations

import io
import json
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import pytest

from cordon_sandbox import fetch_images
from cordon_sandbox.fetch import Artefact
from cordon_sandbox.fetch_images import ImageDelivery, ImageRefs
from cordon_sandbox.guest import imagerun
from cordon_sandbox.isolation import IsolationError
from cordon_sandbox.observe import Observer
from cordon_sandbox.runs import EcosystemRuns


class Kit:
    @staticmethod
    def tgz(files: dict[str, str]) -> bytes:
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as archive:
            for name, text in files.items():
                data = text.encode()
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        return out.getvalue()

    @staticmethod
    def layer(files: dict[str, bytes]) -> bytes:
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as layer:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o755
                layer.addfile(info, io.BytesIO(data))
        return out.getvalue()

    @staticmethod
    def image(path: Path, files: dict[str, bytes], config: dict[str, Any]) -> Path:
        with tarfile.open(path, "w") as outer:
            blobs = {
                "config.json": json.dumps({"config": config}).encode(),
                "layer0.tar.gz": Kit.layer(files),
            }
            blobs["manifest.json"] = json.dumps(
                [{"Config": "config.json", "Layers": ["layer0.tar.gz"]}]
            ).encode()
            for name, data in blobs.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                outer.addfile(info, io.BytesIO(data))
        return path


CHART = Kit.tgz(
    {
        "c/values.yaml": "image:\n  repository: acme/tool\n  tag: 1.2\nother:\n  repository: acme/other\n",
        "c/templates/job.yaml": 'spec:\n  containers:\n    - image: busybox:1.36\n    - image: "{{ .Values.x }}"\n',
        "c/README.md": "image: ignored/readme\n",
    }
)


class TestImagesAreFoundWithoutRunningAnything:
    def test_a_chart_names_literal_images_and_repository_with_the_tag_that_follows(
        self,
    ) -> None:
        assert ImageRefs.in_chart(CHART) == [
            "acme/tool:1.2",
            "acme/other:latest",
            "busybox:1.36",
        ]

    def test_an_image_built_from_a_template_is_not_guessed(self) -> None:
        assert all("{{" not in ref for ref in ImageRefs.in_chart(CHART))

    def test_an_action_names_a_docker_image_or_the_base_of_its_dockerfile(self) -> None:
        docker = Kit.tgz(
            {
                "a/action.yml": "runs:\n  using: docker\n  image: 'docker://alpine:3.20'\n"
            }
        )
        built = Kit.tgz(
            {
                "a/action.yml": "runs:\n  using: docker\n  image: Dockerfile\n",
                "a/Dockerfile": "FROM node:20-slim AS base\nRUN true\n",
            }
        )
        assert ImageRefs.in_action(docker) == ["alpine:3.20"]
        assert ImageRefs.in_action(built) == ["node:20-slim"]

    def test_the_file_name_is_the_reference_with_slashes_and_colons_replaced(
        self,
    ) -> None:
        assert ImageRefs.file_name("acme/tool:1.2") == "acme_tool_1.2.tar"

    def test_an_archive_that_is_not_a_tar_names_nothing(self) -> None:
        assert ImageRefs.in_chart(b"not a tar") == []


class TestImagesAreFetchedBesideThePackage:
    def test_each_image_is_fetched_and_one_that_cannot_be_is_left_out(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fetch(reference: str, get: Any) -> tuple[str, bytes, str]:
            if reference.startswith("acme/other"):
                raise IsolationError("no such image")
            return reference, f"archive of {reference}".encode(), "https://registry"

        monkeypatch.setattr(fetch_images.OciImage, "fetch", staticmethod(fetch))
        result = ImageDelivery.attach(
            "helm", Artefact("c.tgz", CHART, "u"), lambda *_: b""
        )
        assert [name for name, _ in result.images] == [
            "acme_tool_1.2.tar",
            "busybox_1.36.tar",
        ]

    def test_an_ecosystem_whose_packages_name_no_images_is_unchanged(self) -> None:
        artefact = Artefact("p.tgz", b"x", "u")
        assert ImageDelivery.attach("npm", artefact, lambda *_: b"") is artefact

    def test_the_payload_is_the_artefact_alone_or_a_tar_with_the_images(self) -> None:
        assert Artefact("p", b"data", "u").payload() == b"data"
        packed = Artefact("p", b"data", "u", images=(("a_b.tar", b"IMG"),)).payload()
        with tarfile.open(fileobj=io.BytesIO(packed)) as archive:
            assert archive.extractfile(".artefact").read() == b"data"  # type: ignore[union-attr]
            assert archive.extractfile("images/a_b.tar").read() == b"IMG"  # type: ignore[union-attr]

    def test_the_container_unpacks_the_images_and_moves_the_artefact_into_place(
        self,
    ) -> None:
        text = Observer.container_command("c.tgz", "true", "n", "logger", None, 0, True)
        assert "tar xf - -C /work" in text and "mv /work/.artefact /work/c.tgz" in text
        assert "cat > /work/c.tgz" in Observer.container_command(
            "c.tgz", "true", "n", "logger", None, 0, False
        )


class Recorder:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **_: Any) -> subprocess.CompletedProcess[bytes]:
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, 0)


class TestACommandRunsInTheImageItNamed:
    def test_exec_runs_the_callers_command_in_the_images_namespaces_as_its_user(
        self, tmp_path: Path
    ) -> None:
        Kit.image(
            tmp_path / "i.tar",
            {"etc/passwd": b"app:x:7:8::/:/bin/sh\n"},
            {"User": "app", "WorkingDir": "/srv"},
        )
        imagerun.Unpack.run(tmp_path / "i.tar", tmp_path / "root")
        recorder = Recorder()
        code = imagerun.Command.main(
            ["imagerun.py", "exec", str(tmp_path / "root"), "sh", "-c", "echo hi"],
            imagerun.Host(recorder, tmp_path / "b"),
        )
        assert code == 0
        start = recorder.calls[-1]
        assert (
            start[0] == "unshare"
            and "--userspec=7:8" in start
            and "echo hi" in start[-1]
        )


class TestADockerfileIsBuiltOverItsDeliveredBase:
    def _context(self, tmp_path: Path) -> tuple[Path, Path]:
        context = tmp_path / "ctx"
        context.mkdir()
        (context / "entrypoint.sh").write_text(
            "#!/bin/sh\necho action\n", encoding="utf-8"
        )
        images = tmp_path / "images"
        images.mkdir()
        Kit.image(
            images / "alpine_3.20.tar",
            {"bin/sh": b"x", "etc/passwd": b"root:x:0:0::/:/bin/sh\n"},
            {"Env": ["PATH=/bin"]},
        )
        return context, images

    def test_copy_env_workdir_run_and_entrypoint_all_take_effect(
        self, tmp_path: Path
    ) -> None:
        context, images = self._context(tmp_path)
        recorder = Recorder()
        dockerfile = (
            "FROM alpine:3.20\nENV GREETING=hello \\\n    MODE=fast\nWORKDIR /app\nCOPY entrypoint.sh /entrypoint.sh\n"
            'RUN chmod +x /entrypoint.sh\nENTRYPOINT ["/entrypoint.sh"]\nCMD ["--go"]\n'
        )
        build = imagerun.Build(
            context, tmp_path / "root", images, imagerun.Host(recorder, tmp_path / "b")
        )
        config = build.run(dockerfile)["config"]
        assert (
            (tmp_path / "root/entrypoint.sh")
            .read_text(encoding="utf-8")
            .endswith("echo action\n")
        )
        assert config["WorkingDir"] == "/app"
        assert config["Entrypoint"] == ["/entrypoint.sh"] and config["Cmd"] == ["--go"]
        assert {"GREETING=hello", "MODE=fast", "PATH=/bin"} <= set(config["Env"])
        assert (
            recorder.calls[-1][0] == "unshare"
            and "chmod +x /entrypoint.sh" in recorder.calls[-1][-1]
        )
        assert json.loads((tmp_path / "root.config.json").read_text(encoding="utf-8"))[
            "config"
        ]["Cmd"] == ["--go"]

    def test_a_base_image_that_was_not_delivered_stops_the_build(
        self, tmp_path: Path
    ) -> None:
        context, images = self._context(tmp_path)
        with pytest.raises(imagerun.ImageError):
            imagerun.Build(context, tmp_path / "root", images).run(
                "FROM ghcr.io/x/y:1\n"
            )

    def test_a_copy_that_reaches_outside_the_context_is_refused(
        self, tmp_path: Path
    ) -> None:
        context, images = self._context(tmp_path)
        (tmp_path / "secret").write_text("s", encoding="utf-8")
        with pytest.raises(imagerun.ImageError):
            imagerun.Build(context, tmp_path / "root", images).run(
                "FROM scratch\nCOPY ../secret /s\n"
            )


class TestTheHelmAndActionsRunsStartTheirImages:
    def test_a_hook_is_run_in_its_own_image_when_it_was_delivered_and_in_the_tools_image_when_not(
        self,
    ) -> None:
        text = "\n".join(EcosystemRuns.TABLE["helm"].first_use)
        assert (
            "imagerun.py unpack" in text
            and "imagerun.py exec" in text
            and "was not delivered" in text
        )
        assert "/work/images/" in text
        assert "python3" in " ".join(EcosystemRuns.TABLE["helm"].prep)

    def test_the_actions_run_has_python_for_the_runner_and_the_shim_uses_the_delivered_directory(
        self,
    ) -> None:
        assert "python3" in " ".join(EcosystemRuns.TABLE["actions"].prep)
        shim = (Path(imagerun.__file__).parent / "actions_shim.sh").read_text(
            encoding="utf-8"
        )
        assert "/work/images/" in shim and "imagerun.py build" in shim


class TestAHardLinkInALayerIsALinkNotACopy:
    def test_two_names_for_one_file_share_it(self, tmp_path: Path) -> None:
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as layer:
            data = b"x" * 1000
            first = tarfile.TarInfo("bin/busybox")
            first.size = len(data)
            layer.addfile(first, io.BytesIO(data))
            link = tarfile.TarInfo("bin/sh")
            link.type = tarfile.LNKTYPE
            link.linkname = "bin/busybox"
            layer.addfile(link)
        archive = tmp_path / "i.tar"
        with tarfile.open(archive, "w") as outer:
            blobs = {"config.json": b"{}", "layer0.tar.gz": out.getvalue()}
            blobs["manifest.json"] = json.dumps(
                [{"Config": "config.json", "Layers": ["layer0.tar.gz"]}]
            ).encode()
            for name, blob in blobs.items():
                info = tarfile.TarInfo(name)
                info.size = len(blob)
                outer.addfile(info, io.BytesIO(blob))
        imagerun.Unpack.run(archive, tmp_path / "root")
        assert (tmp_path / "root/bin/sh").stat().st_ino == (
            tmp_path / "root/bin/busybox"
        ).stat().st_ino
