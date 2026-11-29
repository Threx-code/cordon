"""The binary detector and the format detector on inputs that end a reading early: a unit that is no file, a later part of an
image's strings, an import table that cannot be read whole, a rule's ceiling in rule material, a zip that changed under the reader."""

from __future__ import annotations

import contextlib
import io
import types
import zipfile

import pytest

from cordon_scanner.analysis.shared.source_paths import SourcePaths
from cordon_scanner.detect.base import FileUnit, ScanContext
from cordon_scanner.detect.binary import detector as detector_module
from cordon_scanner.detect.binary import formats, whole_bytes
from cordon_scanner.detect.binary.detector import BinaryDetector
from cordon_scanner.detect.binary.formats import FormatDetector
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.content import FileContent
from cordon_scanner.foundation.files.windows import WindowSourceChanged
from cordon_scanner.foundation.results import Repository
from cordon_scanner.rules.loader import RuleLoader, RuleSet


class Built:
    @staticmethod
    def ctx() -> ScanContext:
        return ScanContext(
            config=Config.default(),
            rules=RuleSet(RuleLoader.load_builtin()),
            offline=True,
            repository=Repository(root="."),
        )

    @staticmethod
    def unit(path: str = "a.bin", data: bytes = b"MZ") -> FileUnit:
        return FileUnit(content=FileContent.from_bytes(path, data), language=None)


class TestAUnitThatIsNoFile:
    def test_neither_detector_reads_it(self) -> None:
        ctx = Built.ctx()
        assert tuple(BinaryDetector().inspect(object(), ctx)) == ()  # type: ignore[arg-type]
        assert tuple(FormatDetector().inspect(object(), ctx)) == ()  # type: ignore[arg-type]


class TestTheStringsOfAnImage:
    def test_a_later_part_of_the_strings_says_nothing_about_the_format(self) -> None:
        ctx = types.SimpleNamespace(image=types.SimpleNamespace(as_strings={}))
        assert BinaryDetector.real_head("layer!x!strings-2", ctx) == b""  # type: ignore[arg-type]


class TestImportsThatCannotBeReadWhole:
    def test_a_gap_is_reported_and_the_prefix_is_read_instead(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.detect.binary import imports

        asked: list[bytes] = []

        def read(data: bytes) -> None:
            asked.append(data)
            if len(asked) == 1:
                raise ValueError("the long copy cannot be parsed")

        @contextlib.contextmanager
        def held(unit: object, budget: object = None, deadline: object = None):
            yield whole_bytes.Whole(b"the whole file, longer than its prefix", "cut short")

        monkeypatch.setattr(whole_bytes.WholeBytes, "held", staticmethod(held))
        monkeypatch.setattr(imports.ImportReader, "read", staticmethod(read))
        unit = Built.unit()
        found = list(
            BinaryDetector()._import_findings(
                unit, Built.ctx(), unit.content, types.SimpleNamespace()
            )  # type: ignore[arg-type]
        )
        assert len(found) == 2 and asked[1] == b"MZ"


class TestARuleInRuleMaterial:
    def test_its_severity_is_held_at_the_ceiling(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(SourcePaths, "is_rule_material_here", staticmethod(lambda *a: True))
        rule = next(r for r in BinaryDetector.declared_rules() if r.category.value != "malicious")
        found = BinaryDetector()._finding(rule.id, Built.unit(), Built.ctx(), "detail")
        assert found.severity <= detector_module.RULE_MATERIAL_CEILING


class TestAZipThatChangedUnderTheReader:
    def test_it_has_no_pickles(self) -> None:
        class Source:
            size = 10

            @contextlib.contextmanager
            def reader(self):
                raise WindowSourceChanged("changed")
                yield

        assert FormatDetector._pickles_from_disk(Source(), False) is None  # type: ignore[arg-type]

    def test_the_pickles_of_a_zip_stop_at_the_limit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("a.pkl", b"x")
            archive.writestr("b.pkl", b"y")
        data = buffer.getvalue()

        class Source:
            size = len(data)

            @contextlib.contextmanager
            def reader(self):
                yield lambda at, n: data[at : at + n]

        monkeypatch.setattr(formats.pickles, "MAX_PICKLES", 1)
        report = FormatDetector._pickles_from_disk(Source(), False)  # type: ignore[arg-type]
        assert report is not None


class TestADocumentWithTheSameSignalTwice:
    def test_it_is_reported_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        signal = types.SimpleNamespace(kind="macro", detail="a macro", where="")
        report = types.SimpleNamespace(signals=[signal, signal])
        monkeypatch.setattr(
            formats.documents.DocumentReader, "read", staticmethod(lambda *a, **k: report)
        )
        found = FormatDetector()._document(Built.unit("a.doc"), Built.ctx())
        assert [f.rule_id for f in found] == ["SUSPECT.DOCUMENT.MACRO.001"]


class TestImportsThatFailOnThePrefix:
    def test_a_reader_that_fails_on_the_prefix_itself_fails(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.detect.binary import imports

        unit = Built.unit()

        @contextlib.contextmanager
        def held(unit: object, budget: object = None, deadline: object = None):
            yield whole_bytes.Whole(unit.content.raw, "")  # type: ignore[attr-defined]

        def read(data: bytes) -> None:
            raise ValueError("unreadable")

        monkeypatch.setattr(whole_bytes.WholeBytes, "held", staticmethod(held))
        monkeypatch.setattr(imports.ImportReader, "read", staticmethod(read))
        with pytest.raises(ValueError, match="unreadable"):
            list(
                BinaryDetector()._import_findings(
                    unit,
                    Built.ctx(),
                    unit.content,
                    types.SimpleNamespace(),  # type: ignore[arg-type]
                )
            )
