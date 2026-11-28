"""The Go module builder against proxy answers built here: which lines of a version list are versions, what is asked of the
proxy and in which type, the limit on files in an archive, and the two go.sum hashes worked out from the rule.
"""

from __future__ import annotations

import base64
import hashlib
import io
import zipfile
from typing import ClassVar

import pytest
from test_runner_builds import BASE, FakeRegistry

from cordon_scanner.cloud.fix_builders import BuildRefused
from cordon_scanner.cloud.fix_builders import gomod as gomod_module
from cordon_scanner.cloud.fix_builders.gomod import GomodBuilder
from cordon_scanner.intel.base import PrivateRegistry


class Proxy:
    @staticmethod
    def builder() -> GomodBuilder:
        return GomodBuilder(PrivateRegistry(BASE, "ACME_TOKEN"))

    @staticmethod
    def zip_of(members: dict[str, bytes]) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as bundle:
            for name, data in members.items():
                bundle.writestr(name, data)
        return buffer.getvalue()

    @staticmethod
    def h1(files: dict[str, bytes]) -> str:
        text = "".join(
            f"{hashlib.sha256(files[n]).hexdigest()}  {n}\n" for n in sorted(files)
        )
        return "h1:" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()


class TestTheVersionList:
    def test_only_lines_that_are_go_versions_count_and_each_is_stripped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        listing = (
            b"v1.0.0\n  v1.1.0  \nv2\n1.2.0\nv1.3.0+incompatible\nvx\nv1.4.0-rc_1\n"
            + b"v"
            + b"1" * 64
            + b"\n"
            + b"v1"
            + b"1" * 64
            + b"\n"
        )
        registry = FakeRegistry(monkeypatch, {"/example.com/mod/@v/list": listing})
        assert set(Proxy.builder().versions("example.com/mod")) == {
            "v1.0.0",
            "v1.1.0",
            "v2",
            "v1.3.0+incompatible",
            "v1.4.0-rc_1",
            "v" + "1" * 64,
        }
        assert registry.asked == [(f"{BASE}/example.com/mod/@v/list", "text/plain")]

    def test_text_that_is_not_utf8_is_read_around(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        FakeRegistry(monkeypatch, {"/example.com/mod/@v/list": b"\xffv1.0.0\nv1.1.0\n"})
        assert set(Proxy.builder().versions("example.com/mod")) == {"v1.1.0"}

    @pytest.mark.parametrize(
        "name", ["", "a/../b", "..", "-x", "a b", "a;b", "x" * 201]
    )
    def test_a_path_that_is_not_a_module_is_refused(self, name: str) -> None:
        with pytest.raises(BuildRefused, match="not a Go module path"):
            Proxy.builder().versions(name)


class TestThePayload:
    FILES: ClassVar[dict[str, bytes]] = {
        "example.com/mod@v1.1.0/go.mod": b"module example.com/mod\n",
        "example.com/mod@v1.1.0/a.go": b"package a\n",
    }

    def serve(self, monkeypatch: pytest.MonkeyPatch, archive: bytes) -> FakeRegistry:
        return FakeRegistry(
            monkeypatch,
            {
                "/example.com/mod/@v/v1.1.0.zip": archive,
                "/example.com/mod/@v/v1.1.0.mod": b"module example.com/mod\n",
            },
        )

    def build(self) -> dict[str, str]:
        builder = Proxy.builder()
        builder.module = "example.com/mod"
        return builder.payload({}, "v1.0.0", "v1.1.0")

    def test_both_hashes_are_gos_directory_hash_and_the_archive_and_the_mod_file_are_asked_for_in_their_own_types(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = self.serve(monkeypatch, Proxy.zip_of(self.FILES))
        assert self.build() == {
            "h1": Proxy.h1(self.FILES),
            "go_mod_h1": Proxy.h1({"go.mod": b"module example.com/mod\n"}),
        }
        assert registry.asked == [
            (f"{BASE}/example.com/mod/@v/v1.1.0.zip", "application/zip"),
            (f"{BASE}/example.com/mod/@v/v1.1.0.mod", "text/plain"),
        ]

    def test_a_capital_in_the_path_is_asked_for_in_the_proxys_spelling(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = FakeRegistry(
            monkeypatch,
            {
                "/!azure/x/@v/v1.0.0.zip": Proxy.zip_of({"a": b"1"}),
                "/!azure/x/@v/v1.0.0.mod": b"m",
            },
        )
        builder = Proxy.builder()
        builder.module = "Azure/x"
        builder.payload({}, "v0.9.0", "v1.0.0")
        assert registry.asked[0][0] == f"{BASE}/!azure/x/@v/v1.0.0.zip"

    def test_directories_are_not_files_of_the_archive(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.serve(
            monkeypatch,
            Proxy.zip_of({**self.FILES, "example.com/mod@v1.1.0/dir/": b""}),
        )
        assert self.build()["h1"] == Proxy.h1(self.FILES)

    def test_an_archive_of_exactly_the_limit_of_files_is_hashed_and_one_more_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(gomod_module, "MOST_FILES", 2)
        self.serve(monkeypatch, Proxy.zip_of(self.FILES))
        assert self.build()["h1"] == Proxy.h1(self.FILES)
        self.serve(
            monkeypatch,
            Proxy.zip_of({**self.FILES, "example.com/mod@v1.1.0/b.go": b"x"}),
        )
        with pytest.raises(
            BuildRefused, match="the module archive holds too many files"
        ):
            self.build()

    def test_an_archive_that_is_not_a_zip_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.serve(monkeypatch, b"not a zip")
        with pytest.raises(BuildRefused, match="the module archive is not a zip file"):
            self.build()

    def test_a_file_name_with_a_line_break_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.serve(monkeypatch, Proxy.zip_of({"a\nb": b"x"}))
        with pytest.raises(BuildRefused, match="holds a line break"):
            self.build()
