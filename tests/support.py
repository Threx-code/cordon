"""Paths to fixture data, and the guards for when it is absent.

The source distribution ships the test suite, because for a security tool
re-running the suite is the only check a downstream packager can make that does
not require trusting this repository.

It ships `corpus/benign` and not `corpus/malicious`. The split is deliberate and
the consequences are worth stating plainly rather than discovering:

`corpus/benign` is ordinary source that must produce nothing above `low`. It
carries no payload, so it ships, and the false-positive suite -- half of what
decides whether this product works -- runs downstream unchanged.

`corpus/malicious` holds detection fixtures: an install hook that posts the
environment, a dropper, a bidirectional-override trojan. They are inert, a few
lines each, and point only at RFC 2606 reserved domains. They are still exactly
the shapes a package index's own malware scanning looks for in an sdist, and a
first release pulled on upload helps nobody. So the detection suite cannot run
from an sdist, and says so when it skips rather than passing quietly: clone the
repository at the release tag to run it.

What must never happen is the third option, where a partial corpus leaves the
detection tests collecting zero cases and reporting success. `test_corpus.py`
asserts its discovery found something whenever the directory exists.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus"
BENIGN = CORPUS / "benign"
MALICIOUS = CORPUS / "malicious"
WORKFLOWS = ROOT / ".github" / "workflows"


class CoverageTree:
    """The MCP coverage fixture tree, unpacked from `bench/mcp_coverage/fixtures.tar.gz` into a temporary folder once per process.

    The tree is several thousand attack-shaped fixtures, so the repository keeps it as one archive
    (`bench/mcp_coverage/pack.py`) and the tests assemble it at run time, as the corpus rule asks. A checkout that still
    holds the unpacked tree uses it directly."""

    ARCHIVE = ROOT / "bench" / "mcp_coverage" / "fixtures.tar.gz"
    BASELINE = ROOT / "bench" / "mcp_coverage" / "coverage-baseline.json"
    _path: Path | None = None

    @classmethod
    def path(cls) -> Path:
        if cls._path is not None:
            return cls._path
        unpacked = CORPUS / "coverage" / "mcp"
        if unpacked.is_dir() or not cls.ARCHIVE.is_file():
            cls._path = unpacked
            return unpacked
        import atexit
        import shutil
        import tarfile
        import tempfile

        dest = Path(tempfile.mkdtemp(prefix="cordon-coverage-")) / "coverage"
        dest.mkdir()
        atexit.register(shutil.rmtree, dest.parent, True)
        with tarfile.open(cls.ARCHIVE, "r:gz") as tar:
            for member in tar.getmembers():
                name = Path(member.name)
                if (
                    name.is_absolute()
                    or ".." in name.parts
                    or not (member.isfile() or member.isdir())
                ):
                    raise ValueError(f"unexpected member in {cls.ARCHIVE.name}: {member.name}")
            # Every member was checked above (no absolute path, no `..`, files and folders only); the data filter adds
            # the standard library's own checks where the Python has it.
            if hasattr(tarfile, "data_filter"):
                tar.extractall(dest, filter="data")
            else:
                tar.extractall(dest)  # noqa: S202
        cls._path = dest / "mcp"
        return cls._path


class Support:
    """Building test inputs: strings assembled at run time, and findings."""

    @staticmethod
    def assemble(*parts: str) -> str:
        """Join fixture parts at runtime.

        Fabricated credentials and payloads have to keep the shape of the real
        thing, or the tests prove nothing about the detectors. They also must not
        trip Cordon's scan of its own repository, and the tool gets no exception
        for itself.

        Concatenation used to be the way that was managed. It no longer is: Cordon
        folds constant `+` chains and matches the joined value, because splitting a
        token across a `+` is the cheapest way to hide one from a secret scanner.
        `"ghp_" + "..."` is a constant expression, and the tool is right to read it
        as the token it spells.

        Passing the parts as arguments defers the join to call time, where there is
        no constant to fold. That is what "assembled at runtime" has to mean for it
        to be true.
        """
        return "".join(parts)

    @staticmethod
    def a_finding(**overrides: object):
        """A minimal valid `Finding`, for tests about one field of it.

        Constructing one by hand takes eleven arguments, none of which most tests
        care about. Overriding what a test is actually about keeps the point of
        that test visible instead of buried in scaffolding.
        """
        from cordon_scanner.foundation.models import (
            Category,
            Confidence,
            Evidence,
            EvidenceKind,
            Explanation,
            Finding,
            Location,
            RedactionMode,
            RiskScore,
            Severity,
        )

        fields: dict[str, object] = {
            "rule_id": "SUSPECT.EXAMPLE.001",
            "category": Category.SUSPICIOUS,
            "severity": Severity.MEDIUM,
            "confidence": Confidence.MEDIUM,
            "message": "an example finding",
            "location": Location(path="example.py", line=1),
            "evidence": Evidence(
                kind=EvidenceKind.HASH,
                match_hash="0" * 16,
                redaction=RedactionMode.HASH_ONLY,
            ),
            "remediation": "no action; this is a fixture",
            "explanation": Explanation(
                summary="an example finding",
                matched_rule="SUSPECT.EXAMPLE.001",
            ),
            "risk": RiskScore(value=10, base=10, confidence_multiplier=1.0),
            "detector": "example",
        }
        fields.update(overrides)
        return Finding(**fields)  # type: ignore[arg-type]


requires_corpus = pytest.mark.skipif(
    not CORPUS.is_dir(),
    reason="corpus/ is not present",
)

requires_malicious_corpus = pytest.mark.skipif(
    not MALICIOUS.is_dir(),
    reason=(
        "corpus/malicious/ is not shipped in the sdist; clone the repository at "
        "the release tag to run the detection suite"
    ),
)

requires_workflows = pytest.mark.skipif(
    not WORKFLOWS.is_dir(),
    reason=".github/ is not shipped in the sdist",
)


class NoFork:
    """Where the host cannot fork (Windows) the scan's template does not exist: its fork path needs `os.fork` and
    `socket.send_fds`. A test of the template checks there what such a platform does instead, unpatched: no template is
    offered and starting one gives none, so every scan's workers are spawned. `NoFork.here()` is True after checking."""

    @staticmethod
    def here() -> bool:
        import os

        from cordon_scanner.engine.isolation.template import Template

        if hasattr(os, "fork"):
            return False
        assert Template.available() is False
        assert Template.start(lambda sock: None) is None
        return True


class ColdMcp:
    """The MCP server's warm scanner forks a child per tool call, so it exists only on POSIX. Where it cannot (Windows)
    a warm-scanner test checks what the server does instead, unpatched: the warm scanner is not wanted even when asked
    for, so every call runs cold. `ColdMcp.here()` is True after checking."""

    @staticmethod
    def here() -> bool:
        import os

        from cordon_scanner.mcp.warm import WarmScanner

        if os.name == "posix":
            return False
        assert WarmScanner.wanted({**os.environ, "CORDON_MCP_WARM": "on"}) is False
        return True


class Probes:
    @staticmethod
    def case_sensitive_files() -> bool:
        """Whether the temporary directory tells `a` from `A`: it does on most Linux file systems, and does not on
        Windows or on a default macOS volume."""
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "a").write_text("x", encoding="utf-8")
            return not (Path(folder) / "A").exists()

    @staticmethod
    def checkout_file(path: Path) -> pytest.MarkDecorator:
        """Skip a test that reads `path` only where the repository is not checked out (an sdist ships no docs or
        release files). In a checkout a missing file fails the test, so a rename never turns it off silently."""
        in_checkout = (ROOT / ".git").exists()
        return pytest.mark.skipif(
            not in_checkout and not path.exists(),
            reason=f"{path.relative_to(ROOT)} is not part of this distribution",
        )

    @staticmethod
    def symlinks_work() -> bool:
        """Whether this account can make a symbolic link here: tried in a temporary directory, not assumed from the
        platform. Windows allows it only with a privilege or developer mode; a restricted container may not either."""
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "target"
            target.write_text("x", encoding="utf-8")
            try:
                (Path(folder) / "link").symlink_to(target)
            except (OSError, NotImplementedError):
                return False
            return (Path(folder) / "link").is_symlink()


class Private:
    """Whether what the product made is closed to other users on this platform.

    POSIX: the owner-only mode bits (`mode` when the exact bits are the claim, else nothing for group and others). Windows: a file's
    `st_mode` means nothing there (0o666 whatever its ACL says), so the file's own security descriptor is read through the public
    `Ownership.private(st, path)`: its owner is this user or Administrators and only this user, SYSTEM and Administrators are allowed. Where the file is says nothing about who can read it."""

    @staticmethod
    def holds(path: Path, mode: int | None = None) -> bool:
        if os.name == "nt":
            from cordon_scanner.foundation.files.ownership import Ownership

            return Ownership.private(path.stat(), path)  # type: ignore[call-arg]
        found = path.stat().st_mode
        return found & 0o777 == mode if mode is not None else found & 0o077 == 0

    @staticmethod
    def closed_to_writers(path: Path) -> bool:
        """Nobody but the owner can write `path`: no group or world write bit on POSIX; on Windows the file's ACL, as in `holds`."""
        if os.name == "nt":
            from cordon_scanner.foundation.files.ownership import Ownership

            return Ownership.others_cannot_write(path.stat(), path)  # type: ignore[call-arg]
        return path.stat().st_mode & 0o022 == 0


class Unreadable:
    """A file the account may not read, whatever makes it so: mode bits on POSIX, an access list on Windows, or an account (root) the mode
    bits do not bind. The refusal is made at the calls a read goes through (`os.open`, `Path.read_text`, `Path.read_bytes`), so the same
    test runs on every platform and as any user."""

    @staticmethod
    def refuse(monkeypatch: pytest.MonkeyPatch, named: Path) -> None:
        target = os.path.normcase(os.path.realpath(named))

        def refused(path: object) -> bool:
            return os.path.normcase(os.path.realpath(os.fsdecode(path))) == target  # type: ignore[arg-type]

        real_open = os.open
        real_text = Path.read_text
        real_bytes = Path.read_bytes

        def opening(path, *args, **kwargs):  # type: ignore[no-untyped-def]
            if refused(path):
                raise PermissionError(13, "Permission denied", os.fsdecode(path))
            return real_open(path, *args, **kwargs)

        def text(self, *args, **kwargs):  # type: ignore[no-untyped-def]
            if refused(self):
                raise PermissionError(13, "Permission denied", str(self))
            return real_text(self, *args, **kwargs)

        def raw(self):  # type: ignore[no-untyped-def]
            if refused(self):
                raise PermissionError(13, "Permission denied", str(self))
            return real_bytes(self)

        monkeypatch.setattr(os, "open", opening)
        monkeypatch.setattr(Path, "read_text", text)
        monkeypatch.setattr(Path, "read_bytes", raw)


class Links:
    """Symbolic links for a test that needs one. A runner that cannot make one fails the job (the platform's own link handling
    must run there: a Windows runner's account has the privilege); a developer account that cannot skips, saying why."""

    @staticmethod
    def make(link: Path, target: Path, *, directory: bool = False) -> None:
        try:
            link.symlink_to(target, target_is_directory=directory)
        except (OSError, NotImplementedError) as error:
            if os.environ.get("CI"):
                pytest.fail(
                    f"this runner cannot create symbolic links, which the test needs: {error}"
                )
            pytest.skip(
                f"this account cannot create symbolic links here ({error}); a Windows account needs a privilege or developer mode"
            )


requires_symlinks = pytest.mark.skipif(
    not Probes.symlinks_work(),
    reason=(
        "makes or follows symbolic links, which this account cannot create here (a Windows account needs a privilege "
        "or developer mode); the product's link handling is tested where it can"
    ),
)

requires_case_sensitive_files = pytest.mark.skipif(
    not Probes.case_sensitive_files(),
    reason=(
        "makes two files whose names differ only in case, which are one file on this file system; the product keeps "
        "both names apart where the file system does"
    ),
)


__all__ = [
    "BENIGN",
    "CORPUS",
    "MALICIOUS",
    "ROOT",
    "WORKFLOWS",
    "ColdMcp",
    "Links",
    "NoFork",
    "Private",
    "Probes",
    "Support",
    "Unreadable",
    "requires_case_sensitive_files",
    "requires_corpus",
    "requires_malicious_corpus",
    "requires_symlinks",
    "requires_workflows",
]


class CpuTime:
    """How long one call takes in this thread's CPU, measured where the clock can see it.

    Windows' process clock moves in 15.6 ms steps: a call under one step read 0 or one whole step, so
    a growth ratio of a fast call against a floor of 1 or 2 ms was a count of ticks (0.109375 against
    0.015625 failed a linear pass, 5 Nov). Each measurement repeats the call until `SPAN` of CPU has
    passed and gives the time per call, best of `times`. This thread's CPU, not the process's: a
    thread another test left running is not charged to it."""

    SPAN = 0.05

    @staticmethod
    def per_call(call, times: int = 3) -> float:  # type: ignore[no-untyped-def]
        import time

        best = float("inf")
        for _ in range(times):
            started, rounds = time.thread_time(), 0
            while (spent := time.thread_time() - started) < CpuTime.SPAN:
                call()
                rounds += 1
            best = min(best, spent / rounds)
        return best


class SealedSync:
    """A synced intel directory written the way `advisories sync` writes one: every file listed in
    the digest manifest, and the manifest sealed with this install's key."""

    @staticmethod
    def seal(directory: Path) -> None:
        import json

        from cordon_scanner.intel.advisories.advisories import DIGESTS_NAME, AdvisoryFiles

        digests = {
            path.name: AdvisoryFiles.digest_of(path)
            for path in sorted(directory.iterdir())
            if path.is_file() and path.name != DIGESTS_NAME
        }
        (directory / DIGESTS_NAME).write_text(json.dumps(digests), encoding="utf-8")
        AdvisoryFiles.seal_manifest(directory)


class PeakMemory:
    """The process's peak resident memory, in KiB on every platform that reports it.

    `ru_maxrss` is kilobytes on Linux and bytes on macOS, so a test that divided by 1024 for
    megabytes read a 7 MB rise on macOS as 7,376 "MB" and failed a 40 MB bound (4 Nov, the first
    macOS run since CI came back on). 0 where there is no `resource` module (Windows)."""

    @staticmethod
    def kib() -> int:
        try:
            import resource
        except ImportError:  # not on Windows
            return 0
        peak = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)

        return peak // 1024 if sys.platform == "darwin" else peak

    @staticmethod
    def mib() -> int:
        return PeakMemory.kib() // 1024
