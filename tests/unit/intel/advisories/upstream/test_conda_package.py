"""How a conda package's recipe is read from the channel: a `.tar.bz2` streamed to its recipe within a size
bound, a `.conda` read by byte ranges through its zip directory (ZIP64 included) to its info archive, and every
answer that is not what a package should be refused rather than guessed from."""

from __future__ import annotations

import io
import struct
import tarfile
import zipfile

import pytest

from cordon_scanner.intel.advisories.upstream import conda
from cordon_scanner.intel.advisories.upstream.conda import CondaPackage, CondaSiblings

URL = "https://conda.anaconda.org/conda-forge/linux-64/x-1.0-0"
RECIPE = "package:\n  name: x\nsource:\n  url: https://example.org/x-1.0.tar.gz\n"


class Channel:
    """Helpers for test_conda_package.py: packages built in memory, and the channel answering byte ranges."""

    @staticmethod
    def tar(files: dict[str, bytes], mode: str = "w:bz2") -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode=mode) as archive:
            for path, body in files.items():
                info = tarfile.TarInfo(path)
                info.size = len(body)
                archive.addfile(info, io.BytesIO(body))
        return buffer.getvalue()

    @staticmethod
    def conda(names: list[str]) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
            for name in names:
                archive.writestr(name, b"x" * 64)
        return buffer.getvalue()

    @staticmethod
    def ranges(monkeypatch: pytest.MonkeyPatch, package: bytes) -> list[str]:
        asked: list[str] = []

        def answer(url: str, header: str, limit: int) -> tuple[bytes, int]:
            asked.append(header)
            spec = header.removeprefix("bytes=")
            if spec.startswith("-"):
                return package[-int(spec[1:]) :], len(package)
            start, end = (int(p) for p in spec.split("-"))
            return package[start : end + 1], len(package)

        monkeypatch.setattr(CondaPackage, "_range", staticmethod(answer))
        return asked


class Response(io.BytesIO):
    def __init__(self, body: bytes, status: int = 206, total: str = "bytes 0-1/99") -> None:
        super().__init__(body)
        self.status = status
        self.headers = {"Content-Range": total}


class TestAByteRange:
    @staticmethod
    def serve(monkeypatch, response: Response) -> None:
        class Opener:
            def open(self, request, timeout: float = 0) -> Response:
                return response

        import urllib.request

        monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: Opener())

    def test_a_partial_answer_gives_its_bytes_and_the_files_size(self, monkeypatch) -> None:
        self.serve(monkeypatch, Response(b"ab"))
        assert CondaPackage._range(URL, "bytes=0-1", 2) == (b"ab", 99)

    def test_a_server_that_ignores_the_range_is_refused(self, monkeypatch) -> None:
        self.serve(monkeypatch, Response(b"ab", status=200))
        with pytest.raises(ValueError, match="byte range"):
            CondaPackage._range(URL, "bytes=0-1", 2)

    def test_an_answer_longer_than_asked_is_refused(self, monkeypatch) -> None:
        self.serve(monkeypatch, Response(b"abc"))
        with pytest.raises(ValueError, match="too large"):
            CondaPackage._range(URL, "bytes=0-1", 2)


class TestTheBoundedStream:
    def test_reading_past_the_bound_fails(self) -> None:
        bounded = CondaPackage._Bounded(io.BytesIO(b"abcdef"), 4)
        assert bounded.readable()
        with pytest.raises(ValueError, match="too large"):
            bounded.read()


class TestATarBz2Package:
    def test_the_recipe_is_read_from_the_stream(self, monkeypatch) -> None:
        body = Channel.tar({"info/recipe/meta.yaml": RECIPE.encode()})
        import urllib.request

        monkeypatch.setattr(urllib.request, "urlopen", lambda request, timeout=0: io.BytesIO(body))
        assert CondaPackage.recipe(URL + ".tar.bz2") == RECIPE

    def test_a_package_past_the_stream_bound_is_refused(self, monkeypatch) -> None:
        body = Channel.tar({"info/recipe/meta.yaml": RECIPE.encode()})
        import urllib.request

        monkeypatch.setattr(urllib.request, "urlopen", lambda request, timeout=0: io.BytesIO(body))
        monkeypatch.setattr(CondaPackage, "MAX_STREAM_BYTES", 8)
        with pytest.raises((ValueError, tarfile.TarError, EOFError, OSError)):
            CondaPackage.recipe(URL + ".tar.bz2")

    def test_another_kind_of_file_has_no_recipe(self) -> None:
        assert CondaPackage.recipe(URL + ".zip") is None


class TestACondaPackage:
    def test_a_file_without_a_zip_directory_is_refused(self, monkeypatch) -> None:
        Channel.ranges(monkeypatch, b"not a zip at all")
        with pytest.raises(ValueError, match="no zip directory"):
            CondaPackage.recipe(URL + ".conda")

    def test_a_zip64_record_with_no_locator_is_refused(self, monkeypatch) -> None:
        end = b"PK\x05\x06" + bytes(8) + struct.pack("<II", 0xFFFFFFFF, 0xFFFFFFFF) + bytes(2)
        Channel.ranges(monkeypatch, end)
        with pytest.raises(ValueError, match="ZIP64"):
            CondaPackage.recipe(URL + ".conda")

    def test_a_package_without_an_info_archive_has_no_recipe(self, monkeypatch) -> None:
        Channel.ranges(monkeypatch, Channel.conda(["metadata.json", "pkg-x.tar.zst"]))
        assert CondaPackage.recipe(URL + ".conda") is None

    def test_an_info_archive_over_the_bound_is_refused(self, monkeypatch) -> None:
        Channel.ranges(monkeypatch, Channel.conda(["info-x.tar.zst"]))
        monkeypatch.setattr(CondaPackage, "MAX_INFO_BYTES", 8)
        with pytest.raises(ValueError, match="info too large"):
            CondaPackage.recipe(URL + ".conda")

    def test_a_directory_before_the_tail_is_read_by_its_own_range(self, monkeypatch) -> None:
        package = Channel.conda(["metadata.json"])
        end = package.rfind(b"PK\x05\x06")
        size, offset = struct.unpack("<II", package[end + 12 : end + 20])
        # Bytes between the directory and its end record put the directory out of the tail's reach.
        padded = package[:end] + bytes(70_000) + package[end:]
        asked = Channel.ranges(monkeypatch, padded)
        assert CondaPackage.recipe(URL + ".conda") is None
        assert asked[1] == f"bytes={offset}-{offset + size - 1}"


class TestTheSiblings:
    def test_a_record_with_no_build_extra_is_not_kept(self) -> None:
        before = dict(CondaSiblings._built)
        CondaSiblings.record(URL, {"extra": "none"})
        CondaSiblings.record(URL, [1])
        assert CondaSiblings._built == before
        assert conda.CondaSiblings is CondaSiblings
