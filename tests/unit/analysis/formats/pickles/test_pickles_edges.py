"""The pickle reader at its edges: which streams no loader could run anything from, what looks like a pickle, strings read back
through the memo, a memo key set twice, and archives that hold too many pickles or none."""

from __future__ import annotations

import io
import zipfile

import pytest

from cordon_scanner.analysis.formats import FormatError
from cordon_scanner.analysis.formats import pickles as module
from cordon_scanner.analysis.formats.pickles import PickleReader


class Built:
    @staticmethod
    def unicode(value: str) -> bytes:
        return b"\x8c" + bytes([len(value)]) + value.encode()

    @staticmethod
    def archive(*names: str) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for name in names:
                archive.writestr(name, b"N.")
        return buffer.getvalue()


class TestWhichStreamsAreRefusedAtOnce:
    @pytest.mark.parametrize("raw", [b"", b"\x1f\x8bwhatever", b"BZh9data"])
    def test_nothing_or_a_compressed_stream_is_left_to_the_reader(self, raw: bytes) -> None:
        assert PickleReader.refused_at_once(raw) is False

    def test_a_pickle_of_data_alone_is_left_to_the_reader(self) -> None:
        assert PickleReader.refused_at_once(b"\x80\x02]q\x00.") is False

    def test_a_stream_that_reaches_an_import_is_left_to_the_reader(self) -> None:
        assert PickleReader.refused_at_once(b"cos\nsystem\n(S'x'\ntR.") is False

    def test_a_stream_that_breaks_before_any_import_is_refused(self) -> None:
        assert PickleReader.refused_at_once(b"\xff\xff") is True

    def test_a_stream_that_ends_between_opcodes_is_refused(self) -> None:
        assert PickleReader.refused_at_once(b"N") is True

    def test_a_stream_that_breaks_inside_an_import_is_left_to_the_reader(self) -> None:
        assert PickleReader.refused_at_once(b"cos") is False


class TestWhatLooksLikeAPickle:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            (b"\x80\x04N.", True),
            (b"\x80\x06N.", False),
            (b"cos\nsystem\n", True),
            (b"cno newline here", False),
            (b"plain text", False),
        ],
    )
    def test_it_is_a_protocol_marker_or_a_global_with_a_line(
        self, raw: bytes, expected: bool
    ) -> None:
        assert PickleReader.looks_like_pickle(raw) is expected

    def test_a_zip_is_one_only_when_it_names_a_pickle(self) -> None:
        assert PickleReader.looks_like_pickle(Built.archive("model/data.pkl")) is True
        assert PickleReader.looks_like_pickle(Built.archive("model/weights.bin")) is False


class TestStringsReadBackThroughTheStack:
    def test_a_position_past_the_data_is_no_string(self) -> None:
        assert PickleReader._string_at(io.BytesIO(b""), 5) is None

    def test_a_position_that_is_not_a_string_opcode_is_no_string(self) -> None:
        assert PickleReader._string_at(io.BytesIO(b"N."), 0) is None

    def test_a_value_that_is_not_a_position_is_no_string(self) -> None:
        assert PickleReader._string_at(io.BytesIO(b"N."), None) is None

    def test_two_imports_by_name_are_both_read(self) -> None:
        one = Built.unicode("os") + Built.unicode("system") + b"\x93"
        report = PickleReader.read(b"\x80\x04" + one + one + b".")
        assert [(i.module, i.name) for i in report.imports] == [("os", "system")] * 2

    def test_a_memo_key_set_twice_keeps_the_last(self) -> None:
        report = PickleReader.read(b"\x80\x02Nq\x00Nq\x00.")
        assert report.refusal is None


class TestAnArchiveOfPickles:
    def test_more_than_the_limit_are_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(module, "MAX_PICKLES", 1)
        with pytest.raises(FormatError, match="more than 1 pickles"):
            PickleReader._zip_pickles(Built.archive("a/data.pkl", "b/data.pkl"), truncated=False)

    def test_a_cut_archive_with_no_stored_pickle_holds_none(self) -> None:
        with pytest.raises(FormatError, match="no pickle was found in the archive"):
            PickleReader._zip_pickles(b"PK\x03\x04" + b"\x00" * 60, truncated=True)


class TestACutArchiveWithManyPickles:
    def test_only_as_many_as_the_limit_are_taken(self, monkeypatch: pytest.MonkeyPatch) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
            archive.writestr("a/data.pkl", b"N.")
            archive.writestr("b/data.pkl", b"N.")
        whole = buffer.getvalue()
        cut = whole[: whole.index(b"PK\x01\x02")]
        monkeypatch.setattr(module, "MAX_PICKLES", 1)
        found = PickleReader._zip_pickles(cut, truncated=True)
        assert [name for name, _data, _partial in found] == ["a/data.pkl"]
