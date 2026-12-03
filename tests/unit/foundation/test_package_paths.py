"""The scanner finds its own data from the package, not from module depth (`core/paths.py`).

A module moved into a subfolder (reviews 20-PACKAGE-STRUCTURE.md) must still find what it ships
with: each path below exists, wherever the module that names it lives.
"""

from __future__ import annotations

import fnmatch
import tomllib
from pathlib import Path
from typing import ClassVar

import cordon_scanner
from cordon_scanner.decide import intent, verdict
from cordon_scanner.detect.agents.mcp_servers import description_model
from cordon_scanner.detect.binary import imports, rule_files
from cordon_scanner.detect.infra import generated_policies
from cordon_scanner.engine import registry
from cordon_scanner.foundation.paths import PackagePaths
from cordon_scanner.intel.advisories import advisories
from cordon_scanner.intel.malware import feed
from cordon_scanner.intel.registries import real
from cordon_scanner.intel.store import dbsync
from support import ROOT as REPO

PACKAGE = Path(cordon_scanner.__file__).resolve().parent


class TestPackagePaths:
    def test_the_root_is_the_package(self) -> None:
        assert PackagePaths.root() == PACKAGE
        assert registry._PACKAGE_ROOT == PACKAGE

    def test_every_bundled_path_exists(self) -> None:
        files = [
            description_model.MODEL_PATH,
            description_model.SKILL_MODEL_PATH,
            intent.MODEL_PATH,
            rule_files.BUILTIN_PACK,
        ]
        for path in files:
            assert path.is_file(), path
        folders = [
            generated_policies.DATA_DIR,
            imports.ImportCapabilities.DATA,
            real.DATA_DIR,
            advisories.DATA_DIR,
        ]
        for folder in folders:
            assert folder.is_dir(), folder
        # Shipped only with a trained model, and with the feed's key ceremony: their directories.
        assert verdict.MODEL_PATH.parent == PACKAGE / "detect" / "data"
        assert feed.ROOT_FILE.parent == PACKAGE / "intel" / "data"
        assert dbsync.PUBLIC_KEY_FILE.parent == PACKAGE / "intel" / "data"

    #: Not loaded at run time, so not in the wheel: the third-party rules the built-in rule pack is
    #: assembled from, shipped in the sdist with their licence record (MANIFEST.in).
    NOT_IN_WHEEL: ClassVar[tuple[str, ...]] = ("rules/rule_files/upstream/",)

    def test_every_bundled_file_is_declared_for_the_wheel(self) -> None:
        """Every data file in the package must match pyproject's package-data, or an install from
        PyPI runs without it, quietly: until 2026-10-20 the wheel lacked the rule pack and the
        bundled EPSS scores (`intel/data/epss.csv.gz`)."""
        declared = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
        # A native extension's C source is compiled into the wheel, not shipped in it (the sdist
        # carries it), and a built binary is the build's, not a data file.
        native_sources = {
            str(source)
            for ext in declared["tool"]["cordon-build"].get("native", [])
            for source in ext["sources"]
        }
        globs = [
            PACKAGE.joinpath(*package.split(".")[1:]) / pattern
            for package, patterns in declared["tool"]["cordon-build"]["package-data"].items()
            for pattern in patterns
        ]
        data = [
            p
            for p in sorted(PACKAGE.rglob("*"))
            if p.is_file()
            and p.suffix not in (".py", ".pyc", ".so", ".pyd")
            and "__pycache__" not in p.parts
            and not p.relative_to(PACKAGE).as_posix().startswith(self.NOT_IN_WHEEL)
            and p.relative_to(REPO).as_posix() not in native_sources
        ]
        assert len(data) > 50  # a walk that found nothing passes for the wrong reason
        missing = [
            p.relative_to(PACKAGE).as_posix()
            for p in data
            if not any(fnmatch.fnmatch(str(p), str(g)) for g in globs)
        ]
        assert not missing, f"declare these in pyproject package-data: {missing}"

    def test_the_same_paths_as_before_the_anchor(self) -> None:
        assert intent.MODEL_PATH == PACKAGE / "detect" / "data" / "intent.json.gz"
        assert (
            description_model.MODEL_PATH == PACKAGE / "detect" / "data" / "mcp-descriptions.json.gz"
        )
        assert real.DATA_DIR == PACKAGE / "intel" / "data"
        assert advisories.DATA_DIR == PACKAGE / "intel" / "data"
        assert generated_policies.DATA_DIR == PACKAGE / "detect" / "data"


class TestTheKeyFolderIsNotMovedByTheEnvironment:
    """The cache keys sign every cached result and pickled rule pack; a variable that moved them let a build
    plant its own key. POSIX asks the account store, Windows the process token: each platform proves its own."""

    def test_home_variables_do_not_move_it(self, monkeypatch, tmp_path) -> None:
        import os

        from cordon_scanner.foundation.paths import StatePaths, WindowsProfile

        def account_store_answers() -> bool:
            if os.name == "nt":
                return WindowsProfile.directory() is not None
            try:
                import pwd

                pwd.getpwuid(os.getuid())
                return True
            except KeyError:
                return False

        before = StatePaths._home()
        for name in ("HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH"):
            monkeypatch.setenv(name, str(tmp_path / "planted"))
        after = StatePaths._home()
        if account_store_answers():
            assert after == before and tmp_path not in after.parents
        else:
            # A uid with no account entry (a minimal container): the variable is all there is, and the key's
            # binding to its resolved path is what refuses a key from elsewhere (`ScanCache._mac`).
            assert after == tmp_path / "planted"

    def test_the_token_calls_are_declared_with_their_prototypes(self) -> None:
        import ctypes
        from ctypes import wintypes
        from types import SimpleNamespace

        from cordon_scanner.foundation.paths import WindowsProfile

        def call() -> SimpleNamespace:
            return SimpleNamespace(restype=None, argtypes=None)

        kernel = SimpleNamespace(GetCurrentProcess=call(), CloseHandle=call())
        advapi = SimpleNamespace(OpenProcessToken=call())
        userenv = SimpleNamespace(GetUserProfileDirectoryW=call())
        assert WindowsProfile.declared(kernel, advapi, userenv) == (kernel, advapi, userenv)
        assert kernel.GetCurrentProcess.restype is wintypes.HANDLE
        assert advapi.OpenProcessToken.argtypes == [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        assert userenv.GetUserProfileDirectoryW.argtypes[1] is wintypes.LPWSTR
        assert kernel.CloseHandle.argtypes == [wintypes.HANDLE]
