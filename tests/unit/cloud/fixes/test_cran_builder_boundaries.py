"""The CRAN builder against tarballs and listings built here: which stanza and which file is read, what each refusal says, and
the size limits at their boundaries."""

from __future__ import annotations

import gzip
import io
import tarfile

import pytest
from test_runner_builds import BASE, FakeRegistry

from cordon_scanner.cloud.fix_builders import BuildRefused
from cordon_scanner.cloud.fix_builders import cran as cran_module
from cordon_scanner.cloud.fix_builders.cran import CranBuilder
from cordon_scanner.cloud.fix_builders.renv_hash import RenvHash
from cordon_scanner.intel.base import PrivateRegistry

DESCRIPTION = (
    "Package: pkg\nVersion: 1.0\nTitle: A Title\nImports: other (>= 1.0), stats\n"
)
STANZA = b"Package: pkg\nVersion: 1.0\n\nPackage: other\nVersion: 9.9\n"


class Tarballs:
    @staticmethod
    def of(
        description: bytes | None = DESCRIPTION.encode(),
        kind: bytes = tarfile.REGTYPE,
        raw: bool = False,
    ) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            if description is not None:
                info = tarfile.TarInfo("pkg/DESCRIPTION")
                info.type = kind
                if kind == tarfile.SYMTYPE:
                    info.linkname = "elsewhere"
                    tar.addfile(info)
                else:
                    info.size = len(description)
                    tar.addfile(info, io.BytesIO(description))
            else:
                info = tarfile.TarInfo("pkg/NAMESPACE")
                tar.addfile(info, io.BytesIO(b""))
        data = buffer.getvalue()
        return data if raw else gzip.compress(data)


class Serve:
    @staticmethod
    def registry(monkeypatch: pytest.MonkeyPatch, **files: bytes) -> FakeRegistry:
        return FakeRegistry(
            monkeypatch, {path.replace("__", "/"): body for path, body in files.items()}
        )

    @staticmethod
    def builder() -> CranBuilder:
        return CranBuilder(PrivateRegistry(BASE, "ACME_TOKEN"))


class TestVersions:
    def test_only_the_named_packages_stanza_counts_and_each_file_is_asked_for_in_its_own_type(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = FakeRegistry(
            monkeypatch,
            {
                "/src/contrib/PACKAGES": STANZA,
                "/src/contrib/Archive/pkg/": b'<a href="pkg_0.9.tar.gz">x</a><a href="other_0.1.tar.gz">y</a>',
            },
        )
        assert set(Serve.builder().versions("pkg")) == {"1.0", "0.9"}
        assert registry.asked == [
            (f"{BASE}/src/contrib/PACKAGES", "text/plain"),
            (f"{BASE}/src/contrib/Archive/pkg/", "text/html"),
        ]

    def test_text_that_is_not_utf8_is_read_around_not_failed_on(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        FakeRegistry(
            monkeypatch,
            {
                "/src/contrib/PACKAGES": b"Package: pkg\nVersion: 1.0\nTitle: caf\xe9\n",
                "/src/contrib/Archive/pkg/": b'\xff<a href="pkg_0.9.tar.gz">x</a>',
            },
        )
        assert set(Serve.builder().versions("pkg")) == {"1.0", "0.9"}

    def test_a_package_the_repository_does_not_hold_at_all_is_refused_with_the_hosts_name(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        FakeRegistry(
            monkeypatch, {"/src/contrib/PACKAGES": b"Package: other\nVersion: 1.0\n"}
        )
        with pytest.raises(
            BuildRefused,
            match=r"registry\.acme\.example holds no version of this package",
        ):
            Serve.builder().versions("pkg")

    def test_a_version_that_is_not_one_is_not_listed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        FakeRegistry(
            monkeypatch,
            {
                "/src/contrib/PACKAGES": b"Package: pkg\nVersion: x1\n\nPackage: pkg\nVersion: 2.0\n"
            },
        )
        assert set(Serve.builder().versions("pkg")) == {"2.0"}

    def test_a_name_that_is_not_a_package_name_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="not a CRAN package name"):
            Serve.builder().versions("1bad")


class TestTheTarball:
    def prepare(
        self, monkeypatch: pytest.MonkeyPatch, tarball: bytes, current: bool
    ) -> tuple[CranBuilder, FakeRegistry]:
        path = (
            "/src/contrib/pkg_1.0.tar.gz"
            if current
            else "/src/contrib/Archive/pkg/pkg_1.0.tar.gz"
        )
        registry = FakeRegistry(
            monkeypatch,
            {
                "/src/contrib/PACKAGES": (
                    b"Package: pkg\nVersion: 1.0\n"
                    if current
                    else b"Package: pkg\nVersion: 2.0\n"
                ),
                path: tarball,
            },
        )
        builder = Serve.builder()
        found = builder.versions("pkg") if current else {"1.0": None}
        builder.package = "pkg"
        assert ("1.0" in found) is True
        return builder, registry

    def test_the_current_release_is_read_where_the_repository_keeps_it_and_the_gzip_type_is_asked_for(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        builder, registry = self.prepare(monkeypatch, Tarballs.of(), True)
        assert builder.payload({"1.0": None}, "0.9", "1.0")["hash"] == RenvHash.of(
            DESCRIPTION
        )
        assert registry.asked[-1] == (
            f"{BASE}/src/contrib/pkg_1.0.tar.gz",
            "application/gzip",
        )

    def test_an_older_release_is_read_from_the_archive_folder(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        builder, registry = self.prepare(monkeypatch, Tarballs.of(), False)
        builder.payload({"1.0": None}, "0.9", "1.0")
        assert registry.asked[-1][0] == f"{BASE}/src/contrib/Archive/pkg/pkg_1.0.tar.gz"

    def test_the_requirements_leave_out_what_ships_with_r_and_the_versions(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        builder, _ = self.prepare(monkeypatch, Tarballs.of(), True)
        assert builder.payload({"1.0": None}, "0.9", "1.0")["requirements"] == ["other"]

    def test_a_description_that_is_not_utf8_is_read_with_replacement_characters(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        builder, _ = self.prepare(
            monkeypatch,
            Tarballs.of(b"Package: pkg\nVersion: 1.0\nTitle: caf\xe9\n"),
            True,
        )
        assert builder.description("1.0").endswith("caf�\n")

    @pytest.mark.parametrize(
        ("tarball", "message"),
        [
            (Tarballs.of(None), "could not be read"),
            (gzip.compress(b"not a tar file at all" * 100), "could not be read"),
            (b"not gzip", "could not be read"),
            (Tarballs.of(kind=tarfile.SYMTYPE), "no usable DESCRIPTION"),
        ],
        ids=["no-description", "not-a-tar", "not-gzip", "a-link"],
    )
    def test_a_tarball_without_a_usable_description_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, tarball: bytes, message: str
    ) -> None:
        builder, _ = self.prepare(monkeypatch, tarball, True)
        with pytest.raises(BuildRefused, match=message):
            builder.description("1.0")

    def test_a_description_of_one_mebibyte_is_read_and_one_byte_more_is_not(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        head = b"Package: pkg\nVersion: 1.0\nDescription: "
        exact = head + b"a" * ((1 << 20) - len(head))
        builder, _ = self.prepare(monkeypatch, Tarballs.of(exact), True)
        assert len(builder.description("1.0")) == 1 << 20
        builder, _ = self.prepare(monkeypatch, Tarballs.of(exact + b"a"), True)
        with pytest.raises(BuildRefused, match="no usable DESCRIPTION"):
            builder.description("1.0")

    def test_a_tarball_of_exactly_the_limit_is_read_and_one_byte_more_is_not(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        raw = Tarballs.of(raw=True)
        monkeypatch.setattr(cran_module, "MOST_BYTES", len(raw))
        builder, _ = self.prepare(monkeypatch, gzip.compress(raw), True)
        assert builder.description("1.0") == DESCRIPTION
        monkeypatch.setattr(cran_module, "MOST_BYTES", len(raw) - 1)
        builder, _ = self.prepare(monkeypatch, gzip.compress(raw), True)
        with pytest.raises(BuildRefused, match="larger than the fix reads"):
            builder.description("1.0")

    def test_a_description_with_remote_fields_and_one_naming_a_non_package_are_each_refused_with_the_reason(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        builder, _ = self.prepare(
            monkeypatch,
            Tarballs.of(b"Package: pkg\nVersion: 1.0\nRemoteType: github\n"),
            True,
        )
        with pytest.raises(BuildRefused, match="has Remote fields"):
            builder.payload({"1.0": None}, "0.9", "1.0")
        builder, _ = self.prepare(
            monkeypatch,
            Tarballs.of(b"Package: pkg\nVersion: 1.0\nImports: 9bad\n"),
            True,
        )
        with pytest.raises(
            BuildRefused, match="names a dependency that is not a package name"
        ):
            builder.payload({"1.0": None}, "0.9", "1.0")
