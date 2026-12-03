"""Shared fixtures.

The cache authentication key deliberately lives under the user's home directory
rather than beside the cache entries, so that redirecting the entries does not
also redirect the key. That is the right production behaviour and the wrong test
behaviour: a suite that writes into the real home directory has a side effect
outside the temporary directory pytest gave it, and worse, every test would
share one key and could only be run serially.

The redirect is therefore done here, once, by patching the method rather than by
setting a variable -- the whole point of `key_dir` is that no variable moves it.
"""

from __future__ import annotations

import stat
from collections.abc import Iterator

import pytest

from cordon_scanner.foundation.paths import StatePaths
from support import ROOT

AMBIENT = ("CI", "CORDON_POLICY", "CORDON_CACHE_DIR", "XDG_CACHE_HOME")
"""Variables the tool reads that a developer's shell may also set.

Every one of them changes behaviour: `CORDON_POLICY` installs an organisation
ceiling over the configuration, `CORDON_CACHE_DIR` and `XDG_CACHE_HOME` move
where results are cached, and `CI` decides whether progress is drawn. A test
that does not set one is asserting whatever the machine happens to say, and
three tests of progress did exactly that -- they passed locally and failed on
every runner, because runners set `CI` and the developer did not.

Cleared for every test rather than fixed one test at a time, because the next
test to read one of these will not know it is doing so. A test that wants a
value sets it with `monkeypatch.setenv`, which then means something.
"""


class SharedFixtures:
    """Fixtures for every test in the suite, registered as a plugin below."""

    #: The bundled code-reuse index as `_bundled_reuse_index_without_its_age` gives it, read on first use.
    _REUSE_INDEX: tuple | None = None

    @pytest.fixture(autouse=True)
    def _clean_environment(self, monkeypatch, tmp_path_factory: pytest.TempPathFactory) -> None:
        for name in AMBIENT:
            monkeypatch.delenv(name, raising=False)
        # The cache root holds what `advisories sync` wrote, and a scan prefers that database to
        # the bundled one: with ~/.cache/cordon as the root, a machine that had synced read
        # express 4.18.2 as vulnerable and failed a VEX test the bundled data passes. Each test
        # starts from an empty cache of its own; one that wants another sets it.
        monkeypatch.setenv("CORDON_CACHE_DIR", str(tmp_path_factory.mktemp("cordon-cache")))
        # A test never writes to the machine's own keychain (a developer's login keychain, a CI runner's): a stored
        # credential is a file in the test's own folder, and the keychain tests drive a fake tool.
        monkeypatch.setenv("CORDON_CREDENTIAL_STORE", "file")

    #: The checkout the suite runs from.
    _CHECKOUT = ROOT

    @pytest.fixture(autouse=True)
    def _checkout_root_kept(self) -> Iterator[None]:
        """A test that changes the checkout root's permissions fails, named, and the permissions are put back.
        A test that handed the working directory to code that makes paths writable before removing them left
        the root write-only: every later test in that process, and pytest itself, could no longer enter it."""
        before = SharedFixtures._CHECKOUT.stat().st_mode
        yield
        after = SharedFixtures._CHECKOUT.stat().st_mode
        if after != before:
            SharedFixtures._CHECKOUT.chmod(stat.S_IMODE(before))
            pytest.fail(
                f"this test changed the checkout root's mode from {stat.filemode(before)} to {stat.filemode(after)}"
            )

    @pytest.fixture(autouse=True)
    def _bundled_reuse_index_without_its_age(self, monkeypatch) -> None:
        """The bundled index of known malware code, judged with its age check off. Its age is the build date against
        today's date, so a test that read it as shipped passed for seven days after the index was built and failed from
        the eighth (main's suite, 19 days after its index, failed every scan expected to be clean). The age rules have
        their own tests (`tests/unit/intel/malware/test_reuse_index.py`), which set the day and the index they judge;
        a test that wants the shipped one as shipped sets `ReuseIndex._SHIPPED` itself, as those do."""
        from cordon_scanner.intel.malware.reuse_index import ReuseIndex

        if SharedFixtures._REUSE_INDEX is None:
            # Read once per run: the file is the same for every test.
            SharedFixtures._REUSE_INDEX = ReuseIndex._load(0)
        monkeypatch.setattr(ReuseIndex, "_SHIPPED", SharedFixtures._REUSE_INDEX)

    @pytest.fixture(autouse=True)
    def _delivered_packs_need_no_signature_unless_a_test_says_so(self, monkeypatch) -> None:
        """The release requires two signatures on every delivered rule pack (`FeedFloor.REQUIRE_PACK_SIGNATURES`) and pins no
        key yet; the many tests that install a hand-made pack read it unsigned. The tests of the signatures (`test_pack_signatures.py`,
        `test_rule_lane.py`) switch it on and pin their own test keys."""
        from cordon_scanner.rules.feed_floor import FeedFloor

        monkeypatch.setattr(FeedFloor, "REQUIRE_PACK_SIGNATURES", False)
        # And in every process the test starts (tests/sitehooks: UnsignedTestPacks).
        monkeypatch.setenv("CORDON_TEST_UNSIGNED_PACKS", "1")

    @pytest.fixture(autouse=True)
    def _fresh_advisory_database(self) -> None:
        """Each test starts with no shared advisory database, as a new process does: one test
        patching or clearing the shipped records must not leave a database built from them for
        the next (`AdvisoryDatabase.bundled` keeps one per process)."""
        from cordon_scanner.intel.advisories.advisories import AdvisoryDatabase

        AdvisoryDatabase.shared = None

    @pytest.fixture(autouse=True)
    def _no_osv_refresh(self, monkeypatch) -> None:
        """A scan refreshes from OSV unless offline; a test must never reach the network. The
        variable reaches a scanner a test starts as a subprocess, which the attribute cannot."""
        monkeypatch.setattr("cordon_scanner.intel.advisories.osv_delta.ENABLED", False)
        monkeypatch.setenv("CORDON_NO_ADVISORY_REFRESH", "1")

    @pytest.fixture(autouse=True)
    def _intel_judged_when_it_was_built(self, monkeypatch) -> None:
        """Intel older than its limit makes a scan incomplete (7 days without a feed), so a test
        that read the wall clock passed the week after an intel refresh and failed the week after
        (`test_scanning_an_empty_directory_is_clean`, 4 Nov). A scan in a test judges its intel a
        minute after it was built, here and in every Python process the test starts (the MCP
        server's scans, 4 Nov); a test about staleness passes its own `now`, which wins."""
        import importlib.util
        import os as _os

        from cordon_scanner.intel.malware.feed import FeedClient
        from support import ROOT

        hooks = ROOT / "tests" / "sitehooks"
        spec = importlib.util.spec_from_file_location(
            "cordon_test_sitehooks", hooks / "sitecustomize.py"
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        monkeypatch.setattr(FeedClient, "status", FeedClient.status)  # restored after the test
        module.IntelAtBuild.install()
        monkeypatch.setenv("CORDON_TEST_INTEL_AT_BUILD", "1")
        paths = [
            str(hooks),
            *[p for p in _os.environ.get("PYTHONPATH", "").split(_os.pathsep) if p],
        ]
        monkeypatch.setenv("PYTHONPATH", _os.pathsep.join(paths))

    @pytest.fixture(autouse=True)
    def _no_fork_server_kept(self) -> Iterator[None]:
        """No fork server outlives the test that started it (`ForkServer`): the next test's workers get its own
        environment, not this one's."""
        yield
        if ForkServer.running():
            ForkServer.restart()

    @pytest.fixture(autouse=True)
    def _isolated_cache_key(self, tmp_path_factory: pytest.TempPathFactory, monkeypatch) -> None:
        directory = tmp_path_factory.mktemp("cordon-key")
        # The one place the key directory is decided: the scan cache, the evidence key and every
        # other key-holder ask StatePaths, so patching it isolates them all.
        monkeypatch.setattr(StatePaths, "key_dir", staticmethod(lambda: directory))
        # And in every process the test starts: a spawned worker checks seals with this key too (tests/sitehooks).
        monkeypatch.setenv("CORDON_TEST_KEY_DIR", str(directory))
        # The key read from the folder is held for the process (`EvidenceKey`): held from an earlier test, this
        # process sealed with that test's key while a fresh worker checked with this test's, and every seal failed.
        from cordon_scanner.foundation.evidence_key import EvidenceKey

        monkeypatch.setattr(EvidenceKey, "_key", None)


class UnixLines:
    """`Path.write_text` writes `\n` as `\n` on every platform while the suite runs.

    The suite's 1,310 `write_text` calls mean LF: they build sources, manifests and fixtures whose
    findings, digests and reference hashes the tests assert. On Windows the default newline wrote
    CRLF, so a recipe's digest, a format's reference hash and every rule anchored at a line end saw
    other bytes than on Linux and macOS (the first full Windows run, 4 Nov). CRLF itself is tested
    where it is the subject (tests/unit/foundation/text/test_line_endings.py). A caller that passes
    `newline` keeps it; on Linux and macOS nothing changes."""

    @staticmethod
    def install() -> None:
        from pathlib import Path

        real = Path.write_text
        if getattr(real, "_unix_lines", False):
            return

        def write_text(self, data, encoding=None, errors=None, newline="\n"):  # type: ignore[no-untyped-def]
            return real(self, data, encoding=encoding, errors=errors, newline=newline)

        write_text._unix_lines = True  # type: ignore[attr-defined]
        # Named as the method it replaces, so a test that pickles `Path.write_text` (a malicious
        # pickle's payload) still finds it by name.
        write_text.__module__, write_text.__qualname__ = real.__module__, real.__qualname__
        Path.write_text = write_text  # type: ignore[method-assign]


class PortableZips:
    """Every `zipfile.ZipInfo` the suite makes records Unix as the system that made it.

    `ZipInfo` writes `create_system` 0 on Windows and 3 elsewhere, so the archives the suite builds
    (the CRX and ZIP references, recorded by sha256 and by YARA-X's listing) were other bytes on
    Windows: 16 CRX cases and the ZIP listing failed there (4 Nov). Same reason, same place, as
    `UnixLines`."""

    @staticmethod
    def install() -> None:
        import zipfile

        real = zipfile.ZipInfo.__init__
        if getattr(real, "_portable", False):
            return

        def init(self, *args, **kwargs):  # type: ignore[no-untyped-def]
            real(self, *args, **kwargs)
            self.create_system = 3

        init._portable = True  # type: ignore[attr-defined]
        zipfile.ZipInfo.__init__ = init  # type: ignore[method-assign]


class Shard:
    """`CORDON_TEST_SHARD=k/N` runs only this shard's tests: those whose id hashes to k modulo N. CI
    splits the Windows and macOS jobs in two this way (each ran 85 to 100 minutes alone, 4 Nov); every
    test runs in exactly one shard, chosen by its id, so the split never changes between runs."""

    @staticmethod
    def keep(items: list[pytest.Item]) -> list[pytest.Item]:
        import os
        import zlib

        spec = os.environ.get("CORDON_TEST_SHARD", "")
        if not spec:
            return items
        index, count = (int(part) for part in spec.split("/"))
        return [item for item in items if zlib.crc32(item.nodeid.encode("utf-8")) % count == index]


class SaysWhyContextFailed:
    """A failed context worker's reason, written to stderr, which pytest prints for a failed test.

    The reason is in the gap's message, but a failed assertion shows the findings cut short, so
    macOS's intermittent context failures reached the log without it (5 Nov). Nothing changes
    for a passing test: its stderr is not shown."""

    @staticmethod
    def install() -> None:
        import sys

        from cordon_scanner.engine.isolation.context import ContextStage

        real = ContextStage._failed
        if getattr(real, "_says_why", False):
            return

        def failed(self, units, acc, ctx, where, why):  # type: ignore[no-untyped-def]
            print(f"context worker failed ({where}): {why}", file=sys.stderr)
            return real(self, units, acc, ctx, where, why)

        failed._says_why = True  # type: ignore[attr-defined]
        ContextStage._failed = failed  # type: ignore[method-assign]


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """The shard's tests only (`Shard`). A hook pytest finds only at module level."""
    items[:] = Shard.keep(items)


def pytest_configure(config: pytest.Config) -> None:
    """Register the shared fixtures. pytest finds hooks only as module-level functions
    in a conftest, so this one function stays one; everything else is a class."""
    UnixLines.install()
    PortableZips.install()
    SaysWhyContextFailed.install()
    config.pluginmanager.register(SharedFixtures(), "cordon-shared-fixtures")


@pytest.fixture
def hardening(monkeypatch: pytest.MonkeyPatch) -> None:
    """Report the hardening tier at full severity, as `--hardening` does.

    The CI, container and infrastructure rules' own tests check what each rule reports; by
    default the engine records those domains at LOW (`Policy.hardening`), which is the tier's
    behaviour and has its own tests (`test_hardening_tier.py`)."""
    from cordon_scanner.engine.pipeline.ceilings import Ceilings

    monkeypatch.setattr(Ceilings, "hardening_tier", staticmethod(lambda findings, policy: findings))


@pytest.fixture
def verdict_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """Scan with the shipped package verdict model off, so a test asserts what a RULE grades, not
    what the verdict then holds. The verdict (`decide/verdict.py`) lowers a minimal synthetic
    fixture whose combination is not what real malware looks like; a rule test that asserts HIGH on
    such a fixture turns the model off here and keeps testing the rule. The verdict's own
    held-as-a-warning behaviour is pinned separately (test_verdict_features.py)."""
    from cordon_scanner.decide.verdict import VerdictModel

    monkeypatch.setattr(VerdictModel, "load", staticmethod(lambda path=None: None))


class ForkServer:
    """The fork server scan workers are forked from (Linux, macOS), stopped so the next scan starts a fresh one.

    It is started once and keeps the environment it started with, so a fork server left by one test ran the next
    test's workers with the first test's `CORDON_CACHE_DIR` and every other variable: isolation by environment held
    only while no fork server outlived its test. Each test now ends by stopping one it started (`_no_fork_server_kept`)."""

    @staticmethod
    def running() -> bool:
        try:
            import multiprocessing.forkserver as forkserver
        except ImportError:
            return False
        return getattr(forkserver._forkserver, "_forkserver_pid", None) is not None

    @staticmethod
    def restart() -> None:
        try:
            import multiprocessing.forkserver as forkserver
        except ImportError:  # no fork server on this platform: every worker is spawned fresh
            return
        stop = getattr(forkserver._forkserver, "_stop", None)
        if stop is not None:
            stop()


@pytest.fixture
def worker_patch(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory):  # type: ignore[no-untyped-def]
    """`worker_patch("module:Class.attr", call="tests_module:function", static=True)` or `worker_patch(target,
    data=value)`: the patch in this process and in every process the test starts, workers spawned or forked alike
    (`WorkerPatches`, tests/sitehooks/sitecustomize.py). A test that patches the scanner and then scans uses this,
    never `monkeypatch` alone, so it runs the same on Linux, macOS and Windows."""
    import importlib.util
    import json
    import os as _os
    import sys as _sys

    from support import ROOT

    sitehooks = str(ROOT / "tests" / "sitehooks")
    if sitehooks not in _sys.path:  # the fakes import by name here as they do in a worker
        _sys.path.append(sitehooks)
    spec = importlib.util.spec_from_file_location(
        "cordon_test_sitehooks_patches", ROOT / "tests" / "sitehooks" / "sitecustomize.py"
    )
    assert spec is not None and spec.loader is not None
    hooks = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hooks)
    store = tmp_path_factory.mktemp("worker-patches") / "patches.json"
    entries: list[dict] = []
    missing = object()

    def patch(
        target: str,
        *,
        call: str | None = None,
        static: bool = False,
        data: object = missing,
        path: object = None,
    ) -> None:
        if target.startswith("run:"):
            # Workers only: the function is called in each new process; the test makes its own change here (with
            # monkeypatch, so it is undone), since a function called here could not be.
            entries.append({"run": target[len("run:") :]})
            store.write_text(json.dumps(entries), encoding="utf-8")
            monkeypatch.setenv(hooks.WorkerPatches.VARIABLE, str(store))
            ForkServer.restart()
            return
        if sum([call is not None, data is not missing, path is not None]) != 1:
            raise TypeError("worker_patch takes one of call=, data= or path=")
        entry: dict = {"target": target}
        if call is not None:
            entry.update(call=call, static=static)
        elif path is not None:
            entry["path"] = str(path)
        else:
            entry["data"] = data
        entries.append(entry)
        store.write_text(json.dumps(entries), encoding="utf-8")
        holder, name = hooks.WorkerPatches.resolve(target)
        monkeypatch.setattr(holder, name, hooks.WorkerPatches.value(entry))
        monkeypatch.setenv(hooks.WorkerPatches.VARIABLE, str(store))
        ForkServer.restart()

    yield patch
    # The fork server that read this test's patches is stopped before the next test, which starts its own.
    _os.environ.pop(hooks.WorkerPatches.VARIABLE, None)
    ForkServer.restart()


@pytest.fixture(params=["template", "forkserver", "spawn"])
def worker_start(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    """The test runs once for each way a scan's workers can start: forked from the scan's template, forked from the
    fork server, spawned fresh (Windows' only way). Where a way does not exist the scanner falls back as it does in use
    (on Windows all three are spawn), so every variant runs everywhere; none skips."""
    import multiprocessing

    from cordon_scanner.engine.isolation.template import Template
    from cordon_scanner.engine.parallel import ParallelScanner

    if request.param != "template":
        monkeypatch.setattr(Template, "available", staticmethod(lambda: False))
    if request.param == "spawn":
        monkeypatch.setattr(
            ParallelScanner,
            "start_context",
            staticmethod(lambda: multiprocessing.get_context("spawn")),
        )
    return str(request.param)
