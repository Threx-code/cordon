"""The document reader at its edges: what it will not take for a document, a package it cannot open, parts too large to read, a
macro project that cannot be read, relationships to places it cannot name, PDF streams that are too many or are not Flate, and an RTF
object that is not a risk."""

from __future__ import annotations

import zlib

import pytest

from cordon_scanner.analysis.formats import FormatError
from cordon_scanner.analysis.formats import documents as module
from cordon_scanner.analysis.formats.documents import DocumentReader, DocumentReport, PdfStreams
from kits.formatkit import FormatKit


class Built:
    @staticmethod
    def pdf(*streams: bytes) -> bytes:
        body = b"%PDF-1.4\n"
        for number, data in enumerate(streams, start=1):
            body += (
                f"{number} 0 obj\n<< /Filter /FlateDecode /Length {len(data)} >>\nstream\n".encode()
                + data
                + b"\nendstream\nendobj\n"
            )
        return body


class TestWhatIsADocument:
    def test_a_short_rtf_signature_is_rtf(self) -> None:
        assert DocumentReader.kind_of(b"{\\rt1 body}", "note.txt") == "rtf"

    def test_anything_else_is_not_a_document(self) -> None:
        assert DocumentReader.kind_of(b"hello", "note.txt") is None

    def test_reading_what_is_not_a_document_is_refused(self) -> None:
        with pytest.raises(FormatError, match="not a document this reader handles"):
            DocumentReader.read(b"hello", "note.txt")


class TestAnOleFileWithNoMacros:
    def test_it_reports_nothing(self) -> None:
        report = DocumentReport()
        DocumentReader._read_ole(FormatKit.compound({"Data": b"plain"}), report, "")
        assert report.signals == []


class TestAPackageThatCannotBeOpened:
    def test_it_is_refused(self) -> None:
        with pytest.raises(FormatError, match="not a readable OOXML package"):
            DocumentReader.read(b"PK\x03\x04 and then nothing", "a.docx")

    def test_one_that_was_cut_short_is_reported_partial_without_a_refusal(self) -> None:
        report = DocumentReader.read(b"PK\x03\x04 and then nothing", "a.docx", truncated=True)
        assert (report.signals, report.partial) == ([], True)


class TestPartsOfAPackage:
    def test_a_part_past_the_size_limit_is_skipped_and_the_report_is_partial(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(module, "MAX_MEMBER_BYTES", 8)
        raw = FormatKit.ooxml({"word/document.xml": b"x" * 64})
        assert DocumentReader.read(raw, "a.docx").partial is True

    def test_a_macro_project_that_cannot_be_read_is_said_so_and_the_report_is_partial(self) -> None:
        raw = FormatKit.ooxml({"word/vbaProject.bin": b"not an ole file"})
        report = DocumentReader.read(raw, "a.docm")
        assert report.partial is True
        assert [s.detail for s in report.signals] == ["a VBA project that could not be read"]

    def test_a_relationship_to_a_relative_target_is_not_remote(self) -> None:
        raw = FormatKit.ooxml(
            {"word/_rels/document.xml.rels": FormatKit.relationship("oleObject", "embed.bin")}
        )
        assert DocumentReader.read(raw, "a.docx").signals == []


class TestWhereARelationshipPoints:
    @pytest.mark.parametrize(
        ("target", "named"),
        [
            ("\\\\server\\share\\x.dot", "\\\\server"),
            ("whatever", "an external target"),
            ("https://host.example/x", "https://host.example"),
        ],
    )
    def test_it_is_named_by_its_host_when_it_has_one(self, target: str, named: str) -> None:
        assert DocumentReader._host_of(target) == named


class TestPdfStreams:
    def test_streams_past_the_bound_leave_the_report_partial(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(module, "MAX_PDF_STREAMS", 1)
        flate = zlib.compress(b"/JavaScript")
        report = DocumentReader.read(Built.pdf(flate, flate), "a.pdf")
        assert report.partial is True

    def test_a_stream_that_is_not_flate_data_is_passed_over(self) -> None:
        report = DocumentReader.read(Built.pdf(b"not zlib data"), "a.pdf")
        assert (report.signals, report.partial) == ([], False)

    def test_a_dictionary_longer_than_the_bound_is_not_a_stream_header(self) -> None:
        raw = b"<<" + b"a" * 5000 + b">>\nstream\ndata"
        assert list(PdfStreams.headers(raw)) == []

    def test_a_keyword_not_after_a_dictionary_end_is_not_a_header(self) -> None:
        assert list(PdfStreams.headers(b"<< a >>x\nstream\ndata")) == []

    def test_an_opening_after_the_last_dictionary_end_has_no_stream(self) -> None:
        assert list(PdfStreams.headers(b"<< a >>\nstream\ndata << b")) == [(b" a ", 15)]


class TestAnRtfObjectThatIsNotARisk:
    def test_an_object_of_an_ordinary_class_is_not_reported(self) -> None:
        raw = b"{\\rtf1{\\object{\\*\\objclass Paint.Picture}{\\*\\objdata 41424344}}}"
        assert DocumentReader.read(raw, "a.rtf").signals == []


class TestWhatIsAZip:
    def test_a_package_with_bytes_put_before_it_is_still_a_zip(self) -> None:
        assert DocumentReader.is_zip(b"\x00\x00" + FormatKit.ooxml({"word/a.xml": b"x"})) is True

    def test_bytes_with_no_end_record_are_not(self) -> None:
        assert DocumentReader.is_zip(b"just some bytes") is False


class TestAPackageOfManyParts:
    def test_more_parts_than_the_limit_are_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(module, "MAX_MEMBERS", 2)
        raw = FormatKit.ooxml({"word/a.xml": b"x", "word/b.xml": b"y"})
        with pytest.raises(FormatError, match="more than 2 parts"):
            DocumentReader.read(raw, "a.docx")

    def test_a_word_part_with_no_field_to_run_adds_no_signal(self) -> None:
        raw = FormatKit.ooxml({"word/document.xml": b"<w:p>hello</w:p>"})
        assert DocumentReader.read(raw, "a.docx").signals == []


class TestAZipByItsEndRecord:
    """Python 3.14 raises `ValueError` from `zipfile.is_zipfile` for an end record whose directory lies before the bytes held, where
    earlier versions answer True: the reader takes such bytes for a zip (and refuses them as unreadable) on every version."""

    END = b"PK\x05\x06" + b"\0" * 18

    def test_an_end_record_that_the_standard_library_refuses_is_still_a_zip(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuses(_file: object) -> bool:
            raise ValueError("the directory lies before the bytes held")

        monkeypatch.setattr(module.zipfile, "is_zipfile", refuses)
        assert DocumentReader.is_zip(b"prefix" + self.END) is True

    def test_bytes_with_no_end_record_and_no_local_header_are_not_a_zip(self) -> None:
        assert DocumentReader.is_zip(b"not a zip at all") is False
