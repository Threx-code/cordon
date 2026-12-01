"""Test-only hooks for every Python process a test starts.

`IntelAtBuild`: intel judged a minute after it was built.

Intel older than its limit makes a scan incomplete (7 days without a feed), so a test reading the
wall clock passed the week after an intel refresh and failed the week after. tests/conftest.py
applies `IntelAtBuild.install()` in the test process, and puts this directory on PYTHONPATH with
CORDON_TEST_INTEL_AT_BUILD=1 so the scanner's own child processes (the MCP server's scans, the CLI
run as a subprocess) judge the same way: they start with -P, not -I, so Python loads this file.
Nothing in the package reads this switch; a test about staleness passes its own `now`, which wins.

`CoverageInWorkers`: a scan worker's coverage saved after each unit it runs. On Linux a worker is
forked from the scan's template and ended by SIGKILL (the supervisor's kill, the parent-death
signal) or `os._exit`, so coverage, which saves at a normal exit, kept nothing a worker ran: the
ecosystem parsers, the context worker, the detectors. The coverage job read 83% for a suite that
runs that code; dune.py read 14% with its conformance cases passing (4 Nov). A worker saves as it
stops, and every few seconds while it runs. Without coverage running, nothing is saved.
"""

from __future__ import annotations

import contextlib
import os
import sys
import time


class IntelAtBuild:
    @staticmethod
    def install() -> None:
        from cordon_scanner.intel.malware.feed import FeedClient

        if getattr(FeedClient.status, "_judged_at_build", False):
            return
        real = FeedClient.status

        def status(*, use_feed, max_age, feed=None, now=None):  # type: ignore[no-untyped-def]
            if now is None:
                probe = real(use_feed=use_feed, max_age=max_age, feed=feed, now=time.time())
                if probe.age_seconds is not None:
                    now = time.time() - probe.age_seconds + 60
            return real(use_feed=use_feed, max_age=max_age, feed=feed, now=now)

        status._judged_at_build = True  # type: ignore[attr-defined]
        FeedClient.status = staticmethod(status)  # type: ignore[method-assign,assignment]
        IntelAtBuild._reuse_index()

    #: The wall clock as this file found it: a test that sets its own clock replaces `time.time`.
    WALL = time.time

    @staticmethod
    def _reuse_index() -> None:
        """The code-reuse index judged when it was built, as the feed is: its 7-day limit made
        every scan in the suite incomplete the week after the bundled index was built (10 Nov). A
        test that sets its own clock, or its own `_SHIPPED`, decides for itself."""
        from cordon_scanner.intel.malware.reuse_index import ReuseIndex

        real = ReuseIndex._load
        if getattr(real, "_judged_at_build", False):
            return

        def load(max_age_days):  # type: ignore[no-untyped-def]
            if time.time is not IntelAtBuild.WALL:
                return real(max_age_days)
            return real(0)

        load._judged_at_build = True  # type: ignore[attr-defined]
        ReuseIndex._load = staticmethod(load)  # type: ignore[method-assign,assignment]
        ReuseIndex.reset()


class CoverageInWorkers:
    #: Seconds between saves while a worker runs: saved after every unit, the coverage job took
    #: 153 minutes against 61 (4 Nov). A worker that stops normally saves on its way out, so only a
    #: killed worker loses anything, and at most this much of what it ran.
    INTERVAL = 5.0

    @staticmethod
    def save(force: bool = False) -> None:
        coverage = sys.modules.get("coverage")
        current = coverage.Coverage.current() if coverage else None
        if current is None:
            return
        now = time.monotonic()
        if force or now - CoverageInWorkers._last >= CoverageInWorkers.INTERVAL:
            CoverageInWorkers._last = now
            with contextlib.suppress(Exception):
                current.save()

    _last = 0.0

    @staticmethod
    def install() -> None:
        from cordon_scanner.engine.isolation.supervisor import WorkerMain

        if getattr(WorkerMain.resolve, "_saves_coverage", False):
            return
        real_resolve, real_run = WorkerMain.resolve, WorkerMain.run

        def resolve(name):  # type: ignore[no-untyped-def]
            target = real_resolve(name)

            def measured(*args, **kwargs):  # type: ignore[no-untyped-def]
                try:
                    return target(*args, **kwargs)
                finally:
                    CoverageInWorkers.save()

            return measured

        def run(*args, **kwargs):  # type: ignore[no-untyped-def]
            try:
                return real_run(*args, **kwargs)
            finally:
                CoverageInWorkers.save(force=True)  # told to stop: everything it ran

        resolve._saves_coverage = True  # type: ignore[attr-defined]
        # Named as the methods they replace: a spawned worker is started by pickling `WorkerMain.run`
        # by name, and a local function's name cannot be found (25 failures, 5 Nov).
        for wrapper, real in ((resolve, real_resolve), (run, real_run)):
            wrapper.__module__, wrapper.__qualname__ = real.__module__, real.__qualname__
        WorkerMain.resolve = staticmethod(resolve)  # type: ignore[method-assign]
        WorkerMain.run = staticmethod(run)  # type: ignore[method-assign]


class WorkerPatches:
    """A test's patches, applied in every Python process it starts: the scan's spawned workers (Windows), the fork
    server that forks them (Linux, macOS), and the CLI run as a subprocess.

    `monkeypatch` changes the test's own process. A worker forked from the scan's template inherits that; a worker
    spawned fresh, or forked from a fork server started before the patch, never sees it, so 95 tests skipped on
    Windows and one failed on Linux whenever another test had left a thread running (the template is then not
    forked). The `worker_patch` fixture (tests/conftest.py) writes each patch to the file named by
    CORDON_TEST_WORKER_PATCHES and restarts the fork server; every process applies the file when Python starts.

    Each entry: `{"target": "package.module:Class.attribute", "call": "package.module:function"}` sets the attribute to
    that function (a module-level one: a closure cannot cross a process), `"static": true` as a staticmethod;
    `{"target": ..., "data": <JSON value>}` sets it to the value; `{"target": ..., "path": "..."}` to a `Path`;
    `{"run": "package.module:function"}` calls that function, for a change `setattr` cannot make. Nothing in the package reads this variable."""

    VARIABLE = "CORDON_TEST_WORKER_PATCHES"

    @staticmethod
    def resolve(dotted: str) -> tuple[object, str]:
        """The object holding the last attribute of `module:attr.attr...`, and that attribute's name."""
        import importlib

        module_name, _, path = dotted.partition(":")
        holder: object = importlib.import_module(module_name)
        *parents, name = path.split(".")
        for part in parents:
            holder = getattr(holder, part)
        return holder, name

    @staticmethod
    def value(entry: dict) -> object:
        if "path" in entry:
            from pathlib import Path

            return Path(entry["path"])
        if "call" in entry:
            holder, name = WorkerPatches.resolve(entry["call"])
            function = getattr(holder, name)
            return staticmethod(function) if entry.get("static") else function
        return entry["data"]

    @staticmethod
    def apply(path: str) -> int:
        """Apply every patch in the file; the number applied."""
        import json
        from pathlib import Path

        entries = json.loads(Path(path).read_text(encoding="utf-8"))
        for entry in entries:
            if (
                "run" in entry
            ):  # a change setattr cannot express (an entry in a dict): the named function makes it
                holder, name = WorkerPatches.resolve(entry["run"])
                getattr(holder, name)()
                continue
            holder, name = WorkerPatches.resolve(entry["target"])
            setattr(holder, name, WorkerPatches.value(entry))
        return len(entries)


class TestKeyDir:
    """Each test's own cache-key folder, in every process it starts. The scanner decides that folder from the account
    store, never from a variable (`StatePaths.key_dir`), so tests/conftest.py patches it; a patch reaches only the test's
    own process, and a spawned worker checked every seal (the feed overlay, the scan cache) with the real key and read
    them as empty. CORDON_TEST_KEY_DIR is read only here, by the suite; nothing in the package reads it."""

    VARIABLE = "CORDON_TEST_KEY_DIR"

    @staticmethod
    def install(directory: str) -> None:
        from pathlib import Path

        from cordon_scanner.foundation.paths import StatePaths

        StatePaths.key_dir = staticmethod(lambda: Path(directory))  # type: ignore[method-assign]


class UnsignedTestPacks:
    """The suite's default that a hand-made delivered pack needs no signatures (tests/conftest.py,
    `_delivered_packs_need_no_signature_unless_a_test_says_so`), in every process a test starts: set only in the test's
    own process, a spawned worker refused every such pack ("it does not carry both signatures") and found nothing. A
    test of the signatures switches it back on with `worker_patch`, which is applied after this."""

    VARIABLE = "CORDON_TEST_UNSIGNED_PACKS"

    @staticmethod
    def install() -> None:
        from cordon_scanner.rules.feed_floor import FeedFloor

        FeedFloor.REQUIRE_PACK_SIGNATURES = False


if os.environ.get(UnsignedTestPacks.VARIABLE) == "1":
    with contextlib.suppress(ImportError):
        UnsignedTestPacks.install()

if os.environ.get(TestKeyDir.VARIABLE):
    with contextlib.suppress(ImportError):
        TestKeyDir.install(os.environ[TestKeyDir.VARIABLE])


# Only where coverage measures: a child the suite starts under coverage carries
# COVERAGE_PROCESS_CONFIG (pyproject's patch = subprocess), and the pytest process has imported
# coverage by the time tests/conftest.py runs this file. Installed everywhere, it imported the
# scanner's engine at the start of every Python process the suite starts, and the latency job ran
# past two hours (4 Nov). A worker forked from an installed process inherits the patch.
if "COVERAGE_PROCESS_CONFIG" in os.environ or "coverage" in sys.modules:
    with contextlib.suppress(ImportError):
        CoverageInWorkers.install()

if os.environ.get("CORDON_TEST_INTEL_AT_BUILD") == "1":
    # A Python without the scanner on its path has nothing to judge.
    with contextlib.suppress(ImportError):
        IntelAtBuild.install()

if os.environ.get(WorkerPatches.VARIABLE):
    # Last, after the hooks above (IntelAtBuild resets the reuse index it wraps): a test's own patch is what holds. A
    # patch that cannot be applied stops the process, so a test never passes against unpatched workers.
    WorkerPatches.apply(os.environ[WorkerPatches.VARIABLE])
