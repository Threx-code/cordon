"""Fakes a test hands to scan workers through `worker_patch` (tests/conftest.py): module-level, so a process that did
not run the test can import them by name. Each keeps the real function it replaces, taken when this module is first
imported, which `WorkerPatches` does before it patches anything."""

from __future__ import annotations

from pathlib import Path
from typing import ClassVar

from cordon_scanner.detect.binary.imports import ImportReader

_REAL_IMPORT_READ = ImportReader.read


class ImportReaderFakes:
    #: A reader that fails on a buffer longer than this, as a reader that cannot take the whole copy would.
    LONG = 10 << 20

    @staticmethod
    def fails_when_long(data):  # type: ignore[no-untyped-def]
        if len(data) > ImportReaderFakes.LONG:
            raise ValueError("a reader that cannot take the long buffer")
        return _REAL_IMPORT_READ(data)


class Broken:
    """A step that fails the way a test says, in whatever process runs it.

    Set `how` first with `worker_patch("worker_fakes:Broken.how", data=...)`, then put `Broken.step` in place of the
    real step: `raises` raises `ValueError(message)`, `oserror` raises `OSError(errno, message)`, `dies` ends the
    process with exit code 9, and `replies` returns `reply`."""

    how = "raises"
    message = "a step blew up"
    errno = 0
    reply: object = None

    @staticmethod
    def step(*args, **kwargs):  # type: ignore[no-untyped-def]
        import os

        if Broken.how == "raises":
            raise ValueError(Broken.message)
        if Broken.how == "oserror":
            raise OSError(Broken.errno, Broken.message)
        if Broken.how == "dies":
            os._exit(9)
        return Broken.reply


class DiskFakes:
    """`shutil.disk_usage` answering a nearly full disk: 16 bytes free of 1 MiB."""

    @staticmethod
    def tiny(path):  # type: ignore[no-untyped-def]
        import shutil

        return shutil._ntuple_diskusage(1 << 20, (1 << 20) - 16, 16)  # type: ignore[attr-defined]


class RuleModuleFakes:
    """A rule module whose reader cannot read the file, in place of the built-in `pe` module."""

    @staticmethod
    def broken(file):  # type: ignore[no-untyped-def]
        raise ValueError("a header the reader could not read")

    @staticmethod
    def break_pe() -> None:
        from cordon_scanner.detect.binary.modules.values import Module
        from cordon_scanner.detect.binary.rule_engine.lang import Rules

        Rules.loaded(None)
        Rules.BUILT_IN["pe"] = Module(Rules.BUILT_IN["pe"].schema, RuleModuleFakes.broken)


class RegistryRefusals:
    """A registry that refuses every package archive, in every process a scan starts."""

    @staticmethod
    def refused(ecosystem, name, version):  # type: ignore[no-untyped-def]
        from cordon_scanner.intel.registry import RegistryError

        raise RegistryError("HTTP 404")


class SkillModelFakes:
    """The skill model's reading fixed: every SKILL.md scored `SCORE` against a block line of 0.9."""

    SCORE = 0.95

    @staticmethod
    def thresholds(channel):  # type: ignore[no-untyped-def]
        return (0.9, 0.5)

    @staticmethod
    def score(text, channel):  # type: ignore[no-untyped-def]
        return SkillModelFakes.SCORE


class AtrFakes:
    """The agent-threat rules replaced by one stub rule of `STATUS` and `SEVERITY`, matching the start of any text."""

    STATUS = "stable"
    SEVERITY = "high"

    @staticmethod
    def evaluate(text, kinds):  # type: ignore[no-untyped-def]
        from cordon_scanner.intel.malware import atr

        rule = atr.AtrRule(
            rule_id="ATR-TEST-0001",
            title="Stub rule",
            category="tool-poisoning",
            severity=AtrFakes.SEVERITY,
            status=AtrFakes.STATUS,
            every=False,
            conditions=(),
            benign_rate=0.0,
        )
        return [atr.AtrMatch(rule=rule, start=0, end=min(len(text), 10))] if text else []


class ReuseFakes:
    """The shipped code-reuse index as a test sets it: parsed from the file at `PATH` (as of `TODAY`), or none, with
    `NOTE` as its note when one is given. `install` is run in each new process (`worker_patch("run:...")`)."""

    PATH = ""
    NOTE = ""
    TODAY = 0

    @staticmethod
    def install() -> None:
        from pathlib import Path

        from cordon_scanner.intel.malware.reuse_index import ReuseIndex

        if ReuseFakes.PATH:
            parsed = ReuseIndex.parse(Path(ReuseFakes.PATH).read_bytes(), today=ReuseFakes.TODAY)
            ReuseIndex._SHIPPED = (parsed[0], ReuseFakes.NOTE) if ReuseFakes.NOTE else parsed
        else:
            ReuseIndex._SHIPPED = (None, ReuseFakes.NOTE)


class SpillFakes:
    """A spill writer that cannot make its first N files (no space left), N kept in the file at `COUNTER` because each
    try is a new process; after that, the real writer."""

    COUNTER = ""

    @staticmethod
    def writer():  # type: ignore[no-untyped-def]
        import errno
        from pathlib import Path

        counter = Path(SpillFakes.COUNTER)
        left = int(counter.read_text(encoding="utf-8"))
        if left > 0:
            counter.write_text(str(left - 1), encoding="utf-8")
            raise OSError(errno.ENOSPC, "No space left on device")
        return _REAL_SPILL_WRITER()


class RealSpill:
    @staticmethod
    def writer():  # type: ignore[no-untyped-def]
        """The real spill writer, taken when this module is first imported (before any patch)."""
        from cordon_scanner.foundation.files.spill import Spill

        return Spill.writer


_REAL_SPILL_WRITER = RealSpill.writer()


class Real:
    """The real functions the fakes below wrap, taken when this module is first imported (before any patch)."""

    @staticmethod
    def take() -> dict:
        from cordon_scanner.analysis.python.pysyntax import PythonSyntax
        from cordon_scanner.detect.binary.rule_engine.lang import Rules
        from cordon_scanner.detect.code.capability.detector import CapabilityDetector
        from cordon_scanner.ecosystems.packages.pypi import PypiEcosystem
        from cordon_scanner.intel.store.datafile import IntelDataFile

        return {
            "parse": PythonSyntax.parse,
            "match": Rules.match,
            "inspect": CapabilityDetector.inspect,
            "parse_included": PypiEcosystem.parse_included,
            "newest": IntelDataFile.newest,
        }


_REAL = Real.take()


class ParseFakes:
    """`PythonSyntax.parse` that records each parse to the file at `RECORD` (one line per parse) and parses as before.
    `MODE` "withheld-aware" records the length of every text actually parsed (not withheld); "large-modules" records
    the digest and length of each module longer than 30,000 characters."""

    RECORD = ""
    MODE = "withheld-aware"

    @staticmethod
    def counting(source, *args, **kwargs):  # type: ignore[no-untyped-def]
        import ast
        import hashlib

        from cordon_scanner.analysis.python.pysyntax import PythonSyntax

        if ParseFakes.MODE == "withheld-aware":
            if getattr(PythonSyntax, "_WITHHELD", {}).get(id(source)) is not source:
                with Path(ParseFakes.RECORD).open("a", encoding="utf-8") as out:
                    out.write(f"{len(source)}\n")
            return _REAL["parse"](source, *args, **kwargs)
        tree = _REAL["parse"](source, *args, **kwargs)
        if isinstance(tree, ast.Module) and len(source) > 30_000:
            raw = source.encode() if isinstance(source, str) else source
            with Path(ParseFakes.RECORD).open("a", encoding="utf-8") as out:
                out.write(f"{hashlib.sha256(raw).hexdigest()} {len(source)}\n")
        return tree


class RulesFakes:
    """`Rules.match` that fails on any data holding `MARK`, as an engine error on one file would."""

    MARK = "EVIL"

    @staticmethod
    def match(self, data, timeout=None):  # type: ignore[no-untyped-def]
        from cordon_scanner.detect.binary.rule_engine import lang

        if RulesFakes.MARK.encode() in data:
            raise lang.RuleError("matching took longer than the time allowed")
        return _REAL["match"](self, data, timeout)


class DetectorFakes:
    """`CapabilityDetector.inspect` that records each file it is given (its name, and whether an install hook runs it)
    to the file at `SIGHTINGS`, and inspects as before."""

    SIGHTINGS = ""

    @staticmethod
    def recording_inspect(self, unit, ctx):  # type: ignore[no-untyped-def]
        with Path(DetectorFakes.SIGHTINGS).open("a", encoding="utf-8") as out:
            out.write(f"{unit.path.rpartition('/')[2]} {ctx.in_install_hook(unit.path)}\n")
        return _REAL["inspect"](self, unit, ctx)


class IncludeFakes:
    """`PypiEcosystem.parse_included` that cannot read the include whose path ends with `FAILS`."""

    FAILS = "extra.txt"

    @staticmethod
    def parse_included(self, content):  # type: ignore[no-untyped-def]
        if content.path.endswith(IncludeFakes.FAILS):
            raise ValueError("an include the parser cannot read")
        return _REAL["parse_included"](self, content)


class IntelFileFakes:
    """`IntelDataFile.newest` with the files in `OVERRIDES` answered: "replace" answers them and gives every other
    file as empty; "merge" lays each over the real file and gives the others as they are."""

    OVERRIDES: ClassVar[dict] = {}
    MODE = "replace"

    @staticmethod
    def newest(name):  # type: ignore[no-untyped-def]
        given = IntelFileFakes.OVERRIDES.get(name)
        if IntelFileFakes.MODE == "replace":
            return given if given is not None else {}
        real = _REAL["newest"](name)
        return {**real, **given} if given is not None else real


class RegistryFakes:
    """The registry's answers fixed: `VERSIONS` for any name's release list; `ARCHIVE` (a file of bytes named `FILE`)
    for any package archive, each fetch recorded to the file at `FETCHES`."""

    VERSIONS: ClassVar[list] = []
    ARCHIVE = ""
    FILE = ""
    FETCHES = ""

    @staticmethod
    def versions(ecosystem, name):  # type: ignore[no-untyped-def]
        return list(RegistryFakes.VERSIONS)

    @staticmethod
    def package_archive(ecosystem, name, version):  # type: ignore[no-untyped-def]
        from pathlib import Path

        from cordon_scanner.intel.registries import registry_client

        with Path(RegistryFakes.FETCHES).open("a", encoding="utf-8") as record:
            record.write(f"{ecosystem} {name} {version}\n")
        return registry_client.PackageArchive(
            ecosystem, name, version, RegistryFakes.FILE, Path(RegistryFakes.ARCHIVE).read_bytes()
        )


class ModelFakes:
    """The MCP description model's score fixed at `SCORE`."""

    SCORE = 0.9

    @staticmethod
    def score(text, channel="description"):  # type: ignore[no-untyped-def]
        return ModelFakes.SCORE


class CampaignFakes:
    """The shipped campaign index replaced by the one built from `DOCUMENT` (its JSON form)."""

    DOCUMENT: ClassVar[dict] = {}

    @staticmethod
    def shipped():  # type: ignore[no-untyped-def]
        from cordon_scanner.intel.malware.campaign import CampaignIndex

        return CampaignIndex.of_document(CampaignFakes.DOCUMENT)
