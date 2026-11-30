"""An air-gapped install, end to end: a wheel built from this tree is the only thing installed (no index, no network),
an offline bundle is checked against its signature and refused when one byte changes, and a benign project is scanned,
with a hook inside the interpreter recording every attempt to reach a network.

The test is meant to run where the kernel has no network at all (a `--network none` container): the recorder shows
the scanner did not even try, which is a stronger fact than the kernel refusing. The release key is offline, so a test
key stands in the pinned-key slot of the installed scanner; the verification code is the shipped one."""

from __future__ import annotations

import io
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from cordon_scanner.engine.bundle import Bundle
from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer
from support import ROOT

BACKEND = ROOT / "scripts" / "backend"

#: Runs in every interpreter of the installed environment: every way of reaching a network is recorded, then allowed to
#: proceed (or fail, in a container with no network).
RECORDER = """
import os, sys
_log = os.environ.get("CORDON_NET_LOG")
def _hook(event, args):
    if _log and event in ("socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "socket.sendto", "socket.bind"):
        with open(_log, "a") as handle:
            handle.write(event + "\\n")
sys.addaudithook(_hook)
"""

#: The far end of the air gap: the installed scanner checks a bundle against the key it was given.
CHECK = """
import sys
from cordon_scanner.intel.store import dbsync
dbsync.PUBLIC_KEY_HEX = sys.argv[1]
from cordon_scanner.engine.bundle import Bundle
from pathlib import Path
report = Bundle.verify(Path(sys.argv[2]))
print("ok" if report.ok else "refused", "authentic" if report.authenticated else "unauthenticated", report.checked)
"""


class AirGap:
    @staticmethod
    def bare(home: Path, posix_path: str) -> dict[str, str]:
        """A minimal environment that has no network settings and nothing of the caller's: the fixed system path on Linux and
        macOS, and on Windows the caller's own path and system root, without which no process starts there."""
        if sys.platform != "win32":
            return {"PATH": posix_path, "HOME": str(home)}
        import os

        keep = {
            k: os.environ[k]
            for k in ("PATH", "SYSTEMROOT", "COMSPEC", "PATHEXT")
            if k in os.environ
        }
        return {**keep, "USERPROFILE": str(home), "HOME": str(home)}

    @staticmethod
    def run(args: list[str], **kw) -> subprocess.CompletedProcess:
        return subprocess.run(args, capture_output=True, text=True, timeout=600, check=False, **kw)

    @staticmethod
    def sign(bundle: Path, signer: Ed25519Signer, target: Path) -> Path:
        """The bundle with a detached signature over its manifest, as the release ceremony ships it."""
        with tarfile.open(bundle, "r:gz") as source:
            members = [(m, source.extractfile(m).read()) for m in source if m.isfile()]  # type: ignore[union-attr]
        manifest = next(data for member, data in members if member.name == "MANIFEST.sha256")
        with tarfile.open(target, "w:gz") as out:
            for member, data in members:
                out.addfile(member, io.BytesIO(data))
            signature = signer.sign(manifest).hex().encode()
            info = tarfile.TarInfo("SIGNATURES/MANIFEST.sha256.ed25519")
            info.size = len(signature)
            out.addfile(info, io.BytesIO(signature))
        return target


class TestAnAirGappedInstall:
    @pytest.fixture(scope="class")
    @classmethod
    def site(cls, tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
        """A wheel built from this tree, then installed from that file alone into a new environment."""
        work = tmp_path_factory.mktemp("airgap")
        wheels = work / "wheels"
        wheels.mkdir()
        build = (
            "import sys; sys.path.insert(0, sys.argv[1]); import cordon_build; "
            "print(cordon_build.build_wheel(sys.argv[2]))"
        )
        built = AirGap.run([sys.executable, "-c", build, str(BACKEND), str(wheels)], cwd=ROOT)
        if built.returncode != 0:
            pytest.skip(f"the wheel could not be built here: {built.stderr[-300:]}")
        env = work / "env"
        made = AirGap.run([sys.executable, "-m", "venv", str(env)])
        assert made.returncode == 0, made.stderr
        scripts = env / ("Scripts" if sys.platform == "win32" else "bin")
        python = scripts / ("python.exe" if sys.platform == "win32" else "python")
        wheel = next(wheels.glob("cordon_scanner-*.whl"))
        installed = AirGap.run(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--no-index",
                "--no-deps",
                "--disable-pip-version-check",
                str(wheel),
            ],
            env=AirGap.bare(work, "/usr/local/bin:/usr/bin:/bin"),
        )
        assert installed.returncode == 0, installed.stderr[-500:]
        import zipfile

        names = zipfile.ZipFile(wheel).namelist()
        assert any(n.startswith("cordon_scanner/") for n in names), (
            len(names),
            names[:6],
            installed.stdout[-400:],
        )
        probe = AirGap.run(
            [str(python), "-c", "import cordon_scanner"], env=AirGap.bare(work, "/usr/bin:/bin")
        )
        assert probe.returncode == 0, probe.stderr[-500:] + "||" + installed.stdout[-300:]
        purelib = AirGap.run(
            [str(python), "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"]
        )
        (Path(purelib.stdout.strip()) / "sitecustomize.py").write_text(RECORDER, encoding="utf-8")
        return {
            "work": work,
            "python": python,
            "cli": scripts
            / ("cordon-scanner.exe" if sys.platform == "win32" else "cordon-scanner"),
        }

    @pytest.fixture
    def environment(self, tmp_path: Path) -> dict[str, str]:
        import os

        return {**os.environ, "CORDON_NET_LOG": str(tmp_path / "net.log"), "PYTHONPATH": ""}

    @staticmethod
    def attempts(environment: dict[str, str]) -> list[str]:
        log = Path(environment["CORDON_NET_LOG"])
        return log.read_text(encoding="utf-8").split() if log.exists() else []

    def test_the_recorder_does_see_an_attempt_to_resolve_a_name(self, site, environment) -> None:
        AirGap.run(
            [str(site["python"]), "-c", "import socket; socket.getaddrinfo('example.invalid', 80)"],
            env=environment,
        )
        assert "socket.getaddrinfo" in self.attempts(environment)

    def test_a_bundle_signed_by_the_key_is_authentic_and_one_changed_byte_is_refused(
        self, site, environment, tmp_path: Path
    ) -> None:
        payload = tmp_path / "payload"
        payload.mkdir()
        (payload / "advisories.json").write_text('{"records": []}', encoding="utf-8")
        signer = Ed25519Signer.generate()
        bundle = AirGap.sign(
            Bundle.create(
                tmp_path / "plain.tar.gz", files=[("advisories.json", payload / "advisories.json")]
            ),
            signer,
            tmp_path / "signed.tar.gz",
        )
        shown = AirGap.run(
            [str(site["python"]), "-c", CHECK, signer.public.hex(), str(bundle)], env=environment
        )
        assert shown.stdout.split() == ["ok", "authentic", "1"], shown.stderr[-300:]

        other = AirGap.run(
            [str(site["python"]), "-c", CHECK, Ed25519Signer.generate().public.hex(), str(bundle)],
            env=environment,
        )
        assert other.stdout.split()[:2] == ["ok", "unauthenticated"]

        with tarfile.open(bundle, "r:gz") as source:
            data = {m.name: source.extractfile(m).read() for m in source if m.isfile()}  # type: ignore[union-attr]
        data["advisories.json"] = data["advisories.json"].replace(b"[]", b"[1]")
        changed = tmp_path / "changed.tar.gz"
        with tarfile.open(changed, "w:gz") as out:
            for name, content in data.items():
                info = tarfile.TarInfo(name)
                info.size = len(content)
                out.addfile(info, io.BytesIO(content))
        refused = AirGap.run(
            [str(site["python"]), "-c", CHECK, signer.public.hex(), str(changed)], env=environment
        )
        assert refused.stdout.split()[0] == "refused"
        assert self.attempts(environment) == []

    def test_a_benign_project_is_scanned_and_no_network_was_tried(
        self, site, environment, tmp_path: Path
    ) -> None:
        project = tmp_path / "project"
        project.mkdir()
        (project / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        scan = AirGap.run([str(site["cli"]), "scan", str(project), "--offline"], env=environment)
        assert scan.returncode == 0, scan.stdout[-400:] + scan.stderr[-400:]
        # Offline, the intel is as old as the wheel; the scan says so by name rather than passing quietly.
        assert "intel:" in scan.stdout and (
            "scan complete" in scan.stdout or "scan INCOMPLETE" in scan.stdout
        )
        assert "0 critical" in scan.stdout
        assert self.attempts(environment) == []
