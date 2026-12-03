"""`intel/provenance/install_verify`: the refusals and the fallbacks around the installation check
-- a RECORD that does not parse, a compiled cache that cannot be checked, a wheel PyPI does not
serve, a sealed record for another location.

Each case writes a small installation (a package, its dist-info and a RECORD) into a temporary
site-packages, as the offline check reads it."""

from __future__ import annotations

import base64
import hashlib
import importlib.metadata
import io
import json
import subprocess
import sys
import zipfile
from dataclasses import replace
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner.foundation.paths import StatePaths
from cordon_scanner.intel.provenance import install_verify
from cordon_scanner.intel.provenance.install_verify import (
    InstallRecord,
    InstallReport,
    InstallState,
    ReleaseCheck,
    VerifiedRecord,
)
from cordon_scanner.intel.registries.registry_http import RegistryHttp
from cordon_scanner.intel.registries.registry_request import RegistryError
from support import ROOT


class Kit:
    """An installation of cordon-scanner 9.9.9 in a temporary site-packages."""

    FILES: ClassVar[dict[str, str]] = {
        "cordon_scanner/__init__.py": "VERSION = '9.9.9'\n",
        "cordon_scanner/engine/core.py": "def scan():\n    return 0\n",
    }

    @staticmethod
    def row(root: Path, path: str) -> str:
        data = (root / path).read_bytes()
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        return f"{path},sha256={digest},{len(data)}"

    @classmethod
    def install(
        cls,
        root: Path,
        *,
        tags: tuple[str, ...] = ("py3-none-any",),
        extra_rows: tuple[str, ...] = (),
    ) -> Path:
        info = root / "cordon_scanner-9.9.9.dist-info"
        info.mkdir(parents=True)
        for path, text in cls.FILES.items():
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_text(text, encoding="utf-8")
        (info / "METADATA").write_text(
            "Metadata-Version: 2.1\nName: cordon-scanner\nVersion: 9.9.9\n",
            encoding="utf-8",
        )
        (info / "WHEEL").write_text(
            "Wheel-Version: 1.0\n" + "".join(f"Tag: {t}\n" for t in tags),
            encoding="utf-8",
        )
        rows = [
            cls.row(root, p)
            for p in (
                *cls.FILES,
                "cordon_scanner-9.9.9.dist-info/METADATA",
                "cordon_scanner-9.9.9.dist-info/WHEEL",
            )
        ]
        rows.extend(extra_rows)
        rows.append("cordon_scanner-9.9.9.dist-info/RECORD,,")
        (info / "RECORD").write_text("\n".join(rows) + "\n", encoding="utf-8")
        return root

    @staticmethod
    def wheel(root: Path, *, skip_record: bool = False) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for path in (*Kit.FILES, "cordon_scanner-9.9.9.dist-info/METADATA"):
                archive.writestr(path, (root / path).read_bytes())
            if not skip_record:
                archive.writestr(
                    "cordon_scanner-9.9.9.dist-info/RECORD",
                    (root / "cordon_scanner-9.9.9.dist-info/RECORD").read_bytes(),
                )
        return buffer.getvalue()


class TestFindingTheDistribution:
    def test_the_running_one_is_the_one_named_cordon_scanner(self, monkeypatch) -> None:
        seen: list[str] = []

        def distribution(name: str) -> str:
            seen.append(name)
            return "the distribution"

        monkeypatch.setattr(importlib.metadata, "distribution", distribution)
        assert InstallRecord.find(None) == "the distribution"
        assert seen == ["cordon-scanner"]

    def test_nothing_installed_is_none(self, monkeypatch) -> None:
        def missing(name: str) -> Any:
            raise importlib.metadata.PackageNotFoundError(name)

        monkeypatch.setattr(importlib.metadata, "distribution", missing)
        assert InstallRecord.find(None) is None

    def test_another_distribution_in_the_directory_is_passed_over(self, tmp_path) -> None:
        other = tmp_path / "other-1.0.dist-info"
        other.mkdir()
        (other / "METADATA").write_text(
            "Metadata-Version: 2.1\nName: Other_Thing\nVersion: 1.0\n", encoding="utf-8"
        )
        Kit.install(tmp_path)
        found = InstallRecord.find(tmp_path)
        assert found is not None and found.version == "9.9.9"
        assert InstallRecord.find(tmp_path / "empty") is None


class TestReadingRecord:
    GOOD = "a.py,sha256=" + "A" * 43 + ",7"

    def test_rows_are_read_with_the_hash_in_hex_and_blank_lines_passed_over(
        self,
    ) -> None:
        rows = InstallRecord.parse(f"{self.GOOD}\n\nb.pyc,,\nRECORD,,\n")
        assert rows == [("a.py", "00" * 32, 7), ("b.pyc", "", -1), ("RECORD", "", -1)]

    @pytest.mark.parametrize(
        "row",
        [
            "a.py,sha256=" + "A" * 43,
            "a.py,sha256=" + "A" * 43 + ",7,9",
            "a.py,md5=" + "A" * 22 + ",7",
            "a.py,sha256=,7",
            "a.py,sha256=" + "A" * 43 + ",seven",
            "a.py,sha256=" + "A" * 43 + ",-7",
            "a.py,sha256=é,7",
            "a.py,noequalsign,7",
        ],
    )
    def test_a_row_that_does_not_parse_makes_the_whole_record_none(self, row: str) -> None:
        assert InstallRecord.parse(f"{self.GOOD}\n{row}\n") is None


class TestCheckingTheInstallation:
    def test_an_installation_with_no_record_is_unverified_and_says_why(self, tmp_path) -> None:
        root = Kit.install(tmp_path)
        (root / "cordon_scanner-9.9.9.dist-info/RECORD").unlink()
        report = InstallRecord.check(root)
        assert report.state is InstallState.UNVERIFIED
        assert report.version == "9.9.9"
        assert "has no RECORD" in report.reason

    def test_a_console_script_outside_site_packages_is_unchecked_not_missing(
        self, tmp_path
    ) -> None:
        script = "../../bin/cordon,sha256=" + "A" * 43 + ",7"
        root = Kit.install(tmp_path / "sp", extra_rows=(script,))
        report = InstallRecord.check(root)
        assert report.state is InstallState.CONSISTENT
        assert report.problems == ()
        assert (
            report.reason == "not found where RECORD places them, so not checked: ../../bin/cordon"
        )

    def test_a_missing_file_inside_site_packages_is_a_problem(self, tmp_path) -> None:
        root = Kit.install(
            tmp_path, extra_rows=("cordon_scanner/gone.py,sha256=" + "A" * 43 + ",7",)
        )
        report = InstallRecord.check(root)
        assert report.state is InstallState.MODIFIED
        assert report.problems == ("cordon_scanner/gone.py: missing",)

    def test_a_listed_file_that_is_a_symlink_is_not_taken_for_the_file(self, tmp_path) -> None:
        root = Kit.install(tmp_path)
        core = root / "cordon_scanner/engine/core.py"
        real = tmp_path / "elsewhere.py"
        real.write_bytes(core.read_bytes())
        core.unlink()
        core.symlink_to(real)
        assert InstallRecord.check(root).problems == ("cordon_scanner/engine/core.py: missing",)

    def test_a_pth_a_distribution_lists_is_not_reported(self, tmp_path) -> None:
        root = Kit.install(tmp_path)
        (root / "listed.pth").write_text("import os\n", encoding="utf-8")
        other = root / "other-1.0.dist-info"
        other.mkdir()
        (other / "METADATA").write_text(
            "Metadata-Version: 2.1\nName: other\nVersion: 1.0\n", encoding="utf-8"
        )
        (other / "RECORD").write_text("listed.pth,,\n", encoding="utf-8")
        (root / "unlisted.pth").write_text("import sys\n", encoding="utf-8")
        problems = InstallRecord.check(root).problems
        assert problems == ("unlisted.pth: a .pth no installed distribution lists",)


class TestCompiledCaches:
    @staticmethod
    def with_cache(tmp_path: Path) -> Path:
        import py_compile

        root = Kit.install(tmp_path)
        source = root / "cordon_scanner/engine/core.py"
        py_compile.compile(str(source), doraise=True)
        return root

    def test_a_cache_the_check_could_not_run_is_said_to_be_unchecked(
        self, monkeypatch, tmp_path
    ) -> None:
        root = self.with_cache(tmp_path)
        done = subprocess.CompletedProcess([], 1, "", "")
        monkeypatch.setattr(subprocess, "run", lambda *a, **k: done)
        problems = InstallRecord.check(root).problems
        assert len(problems) == 1
        assert problems[0].endswith(".pyc: compiled cache could not be checked")
        assert problems[0].startswith("cordon_scanner/engine/__pycache__/core.")

    @pytest.mark.parametrize(
        "failure",
        [subprocess.TimeoutExpired("x", 1), OSError("no interpreter"), ValueError("x")],
    )
    def test_a_child_that_cannot_answer_leaves_every_cache_unchecked(
        self, monkeypatch, tmp_path, failure
    ) -> None:
        root = self.with_cache(tmp_path)

        def run(*args: object, **kwargs: object) -> None:
            raise failure

        monkeypatch.setattr(subprocess, "run", run)
        problems = InstallRecord.check(root).problems
        assert [p.rsplit(": ", 1)[1] for p in problems] == ["compiled cache could not be checked"]

    def test_a_child_that_prints_what_is_not_json_leaves_the_caches_unchecked(
        self, monkeypatch, tmp_path
    ) -> None:
        root = self.with_cache(tmp_path)
        done = subprocess.CompletedProcess([], 0, "not json", "")
        monkeypatch.setattr(subprocess, "run", lambda *a, **k: done)
        assert InstallRecord.check(root).problems[0].endswith("could not be checked")

    def test_the_child_is_this_interpreter_isolated_and_given_the_pairs(
        self, monkeypatch, tmp_path
    ) -> None:
        root = self.with_cache(tmp_path)
        calls: list[tuple[list[str], dict[str, Any]]] = []

        def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append((argv, kwargs))
            return subprocess.CompletedProcess(argv, 0, "[]", "")

        monkeypatch.setattr(subprocess, "run", run)
        assert InstallRecord.check(root).problems == ()
        ((argv, kwargs),) = calls
        assert argv[:4] == [sys.executable, "-I", "-S", "-c"]
        pairs = json.loads(kwargs["input"])
        assert len(pairs) == 1 and Path(pairs[0][1]).as_posix().endswith(
            "cordon_scanner/engine/core.py"
        )
        assert kwargs["timeout"] == 300 and kwargs["check"] is False

    def test_another_interpreters_cache_is_not_this_ones_to_check(self) -> None:
        tag = sys.implementation.cache_tag
        other = Path(f"/site/pkg/__pycache__/mod.not-{tag}.pyc")
        assert InstallRecord._this_interpreters_cache(other) is None
        assert InstallRecord._this_interpreters_cache(Path("/site/pkg/__pycache__/mod.pyc")) is None

    def test_a_cache_of_this_interpreter_outside_a_pycache_directory_has_no_source(
        self,
    ) -> None:
        tag = sys.implementation.cache_tag
        assert InstallRecord._this_interpreters_cache(Path(f"/site/pkg/mod.{tag}.pyc")) is None

    def test_a_cache_of_this_interpreter_names_its_source(self) -> None:
        tag = sys.implementation.cache_tag
        cached = Path(f"/site/pkg/__pycache__/mod.{tag}.pyc")
        assert InstallRecord._this_interpreters_cache(cached) == Path("/site/pkg/mod.py")

    def test_no_interpreter_cache_tag_means_nothing_to_check(self, monkeypatch) -> None:
        monkeypatch.setattr(sys.implementation, "cache_tag", None, raising=False)
        assert InstallRecord._this_interpreters_cache(Path("/s/__pycache__/m.pyc")) is None


class TestTheWheelsParts:
    def test_the_record_inside_a_wheel_is_read(self, tmp_path) -> None:
        root = Kit.install(tmp_path)
        text = ReleaseCheck.wheel_record(Kit.wheel(root), "cordon_scanner-9.9.9.dist-info")
        assert text is not None and text.startswith("cordon_scanner/__init__.py,sha256=")

    def test_a_wheel_without_one_or_not_a_wheel_gives_none(self, tmp_path) -> None:
        root = Kit.install(tmp_path)
        info = "cordon_scanner-9.9.9.dist-info"
        assert ReleaseCheck.wheel_record(Kit.wheel(root, skip_record=True), info) is None
        assert ReleaseCheck.wheel_record(b"not a zip", info) is None
        assert ReleaseCheck.wheel_record(Kit.wheel(root), "other-1.0.dist-info") is None

    def test_a_record_that_is_not_text_gives_none(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("x-1.dist-info/RECORD", b"\xff\xfe\x00")
        assert ReleaseCheck.wheel_record(buffer.getvalue(), "x-1.dist-info") is None

    def test_the_name_and_dist_info_come_from_the_version_and_the_one_tag(self, tmp_path) -> None:
        root = Kit.install(tmp_path, tags=("cp312-cp312-manylinux_2_28_x86_64",))
        assert ReleaseCheck.wheel_name(root) == (
            "cordon_scanner-9.9.9-cp312-cp312-manylinux_2_28_x86_64.whl",
            "cordon_scanner-9.9.9.dist-info",
        )

    @pytest.mark.parametrize("tags", [(), ("py3-none-any", "py2-none-any")])
    def test_other_than_one_tag_names_no_wheel(self, tmp_path, tags) -> None:
        assert ReleaseCheck.wheel_name(Kit.install(tmp_path, tags=tags)) is None

    def test_nothing_installed_names_no_wheel(self, tmp_path) -> None:
        assert ReleaseCheck.wheel_name(tmp_path) is None

    def test_an_installation_with_no_version_names_no_wheel(self, monkeypatch, tmp_path) -> None:
        class NoVersion:
            version = ""

        monkeypatch.setattr(InstallRecord, "find", staticmethod(lambda target: NoVersion()))
        assert ReleaseCheck.wheel_name(tmp_path) is None


class TestFetching:
    def test_a_pypi_url_is_fetched_through_the_registry_client(self, monkeypatch) -> None:
        asked: list[tuple[str, str]] = []

        def get(url: str, *, accept: str) -> bytes:
            asked.append((url, accept))
            return b"body"

        monkeypatch.setattr(RegistryHttp, "get", staticmethod(get))
        url = "https://files.pythonhosted.org/packages/x.whl"
        assert ReleaseCheck.fetch(url, accept="application/octet-stream") == b"body"
        assert asked == [(url, "application/octet-stream")]

    def test_a_registry_failure_is_an_os_error_with_its_message(self, monkeypatch) -> None:
        def get(url: str, *, accept: str) -> bytes:
            raise RegistryError("HTTP 503")

        monkeypatch.setattr(RegistryHttp, "get", staticmethod(get))
        with pytest.raises(OSError, match="HTTP 503"):
            ReleaseCheck.fetch("https://pypi.org/pypi/x/json")

    @pytest.mark.parametrize(
        "url",
        [
            "https://evil.example/x",
            "http://pypi.org/x",
            "https://pypi.org.evil.example/x",
            "ftp://pypi.org/x",
            "pypi.org/x",
        ],
    )
    def test_a_host_that_is_not_pypis_is_refused_before_any_request(self, monkeypatch, url) -> None:
        def get(url: str, *, accept: str) -> bytes:
            raise AssertionError("requested")

        monkeypatch.setattr(RegistryHttp, "get", staticmethod(get))
        with pytest.raises(OSError, match="refusing to fetch from"):
            ReleaseCheck.fetch(url)


class TestTheOnlineCheck:
    @staticmethod
    def offline(tmp_path: Path) -> tuple[Path, InstallReport]:
        root = Kit.install(tmp_path)
        report = InstallRecord.check(root)
        assert report.state is InstallState.CONSISTENT
        return root, report

    @staticmethod
    def served(monkeypatch, responses: dict[str, bytes]) -> list[tuple[str, str]]:
        asked: list[tuple[str, str]] = []

        def fetch(url: str, *, accept: str = "application/json") -> bytes:
            asked.append((url, accept))
            if url not in responses:
                raise OSError(f"no answer for {url}")
            return responses[url]

        monkeypatch.setattr(ReleaseCheck, "fetch", staticmethod(fetch))
        return asked

    def test_an_installation_that_is_not_consistent_is_returned_as_it_is(self, tmp_path) -> None:
        root, report = self.offline(tmp_path)
        modified = replace(report, state=InstallState.MODIFIED, problems=("x: changed",))
        assert ReleaseCheck.check(modified, root) is modified

    def test_an_unknown_wheel_name_is_unverified(self, tmp_path) -> None:
        root, report = self.offline(tmp_path)
        (root / "cordon_scanner-9.9.9.dist-info/WHEEL").write_text(
            "Wheel-Version: 1.0\n", encoding="utf-8"
        )
        checked = ReleaseCheck.check(report, root, provenance={}, wheel=b"")
        assert checked.state is InstallState.UNVERIFIED
        assert checked.reason == "the installed wheel's name is unknown"

    def test_the_provenance_and_the_wheel_are_fetched_from_the_places_pypi_serves_them(
        self, monkeypatch, tmp_path
    ) -> None:
        root, report = self.offline(tmp_path)
        wheel = Kit.wheel(root)
        name = "cordon_scanner-9.9.9-py3-none-any.whl"
        listing = {
            "urls": [
                {"filename": "other.whl", "url": "u"},
                {"filename": name, "url": "https://files.pythonhosted.org/w"},
            ]
        }
        asked = self.served(
            monkeypatch,
            {
                f"https://pypi.org/integrity/cordon-scanner/9.9.9/{name}/provenance": b"{}",
                "https://pypi.org/pypi/cordon-scanner/9.9.9/json": json.dumps(listing).encode(),
                "https://files.pythonhosted.org/w": wheel,
            },
        )
        monkeypatch.setattr(ReleaseCheck, "provenance_refusal", classmethod(lambda *a: None))
        checked = ReleaseCheck.check(report, root)
        assert checked.state is InstallState.VERIFIED
        assert asked == [
            (
                f"https://pypi.org/integrity/cordon-scanner/9.9.9/{name}/provenance",
                "application/vnd.pypi.integrity.v1+json",
            ),
            ("https://pypi.org/pypi/cordon-scanner/9.9.9/json", "application/json"),
            ("https://files.pythonhosted.org/w", "application/octet-stream"),
        ]

    def test_a_wheel_pypi_does_not_serve_is_unverified_and_named(
        self, monkeypatch, tmp_path
    ) -> None:
        root, report = self.offline(tmp_path)
        self.served(
            monkeypatch,
            {"https://pypi.org/pypi/cordon-scanner/9.9.9/json": b'{"urls": []}'},
        )
        checked = ReleaseCheck.check(report, root, provenance={})
        assert checked.state is InstallState.UNVERIFIED
        assert checked.reason == "PyPI does not serve cordon_scanner-9.9.9-py3-none-any.whl"

    @pytest.mark.parametrize(
        "responses",
        [
            {},
            {
                "https://pypi.org/integrity/cordon-scanner/9.9.9/cordon_scanner-9.9.9-py3-none-any.whl/provenance": b"not json"
            },
        ],
    )
    def test_a_fetch_that_fails_is_unverified_with_its_reason(
        self, monkeypatch, tmp_path, responses
    ) -> None:
        root, report = self.offline(tmp_path)
        self.served(monkeypatch, responses)
        checked = ReleaseCheck.check(report, root)
        assert checked.state is InstallState.UNVERIFIED
        assert checked.reason.startswith("could not fetch: ")

    def test_a_provenance_that_does_not_prove_the_wheel_is_unverified_with_the_reason(
        self, tmp_path
    ) -> None:
        root, report = self.offline(tmp_path)
        checked = ReleaseCheck.check(report, root, provenance={}, wheel=Kit.wheel(root))
        assert checked.state is InstallState.UNVERIFIED
        assert checked.reason == "the provenance holds no attestation Cordon can read"

    def test_an_attested_wheel_with_no_readable_record_is_unverified(
        self, monkeypatch, tmp_path
    ) -> None:
        root, report = self.offline(tmp_path)
        monkeypatch.setattr(ReleaseCheck, "provenance_refusal", classmethod(lambda *a: None))
        checked = ReleaseCheck.check(
            report, root, provenance={}, wheel=Kit.wheel(root, skip_record=True)
        )
        assert checked.state is InstallState.UNVERIFIED
        assert checked.reason == "the attested wheel has no readable RECORD"

    def test_an_installation_that_departs_from_the_attested_wheel_is_modified(
        self, monkeypatch, tmp_path
    ) -> None:
        root, report = self.offline(tmp_path)
        wheel = Kit.wheel(root)
        monkeypatch.setattr(ReleaseCheck, "provenance_refusal", classmethod(lambda *a: None))
        changed = replace(
            report,
            record=(*report.record, ("cordon_scanner/backdoor.py", "e" * 64, 5)),
        )
        checked = ReleaseCheck.check(changed, root, provenance={}, wheel=wheel)
        assert checked.state is InstallState.MODIFIED
        assert checked.problems == (
            "cordon_scanner/backdoor.py: installed, but not in the release's wheel",
        )

    def test_a_verified_installation_says_who_signed_and_keeps_what_the_offline_check_said(
        self, monkeypatch, tmp_path
    ) -> None:
        root, report = self.offline(tmp_path)
        monkeypatch.setattr(ReleaseCheck, "provenance_refusal", classmethod(lambda *a: None))
        wheel = Kit.wheel(root)
        plain = ReleaseCheck.check(report, root, provenance={}, wheel=wheel)
        assert plain.state is InstallState.VERIFIED
        assert plain.reason == "signed by release.yml at v9.9.9"
        noted = replace(report, reason="not found where RECORD places them, so not checked: ../x")
        kept = ReleaseCheck.check(noted, root, provenance={}, wheel=wheel)
        assert kept.reason == (
            "signed by release.yml at v9.9.9; not found where RECORD places them, so not checked: ../x"
        )

    def test_the_wheel_digest_is_what_the_provenance_is_checked_against(
        self, monkeypatch, tmp_path
    ) -> None:
        root, report = self.offline(tmp_path)
        wheel = Kit.wheel(root)
        seen: list[tuple[object, str, str]] = []

        def refusal(cls: type, provenance: object, digest: str, version: str) -> str:
            seen.append((provenance, digest, version))
            return "refused"

        monkeypatch.setattr(ReleaseCheck, "provenance_refusal", classmethod(refusal))
        ReleaseCheck.check(report, root, provenance={"x": 1}, wheel=wheel)
        assert seen == [({"x": 1}, hashlib.sha256(wheel).hexdigest(), "9.9.9")]


class TestWhichAttestationCounts:
    REAL = ROOT / "tests" / "unit" / "data" / "sigstore"

    def real(self) -> dict[str, Any]:
        text = (self.REAL / "pypi-cordon-scanner-0.6.0-provenance.json").read_text(encoding="utf-8")
        return json.loads(text)

    def test_a_signature_that_verifies_but_fails_the_bundle_check_is_refused_with_its_reason(
        self, monkeypatch
    ) -> None:
        from cordon_scanner.intel.provenance.sigstore_bundle import (
            BundleVerifier,
            Rejected,
        )

        original = BundleVerifier.verify
        calls: list[int] = []

        def verify(self: BundleVerifier, *args: Any, **kwargs: Any) -> Any:
            calls.append(1)
            if len(calls) > 1:
                raise Rejected("the log said no")
            return original(self, *args, **kwargs)

        monkeypatch.setattr(BundleVerifier, "verify", verify)
        real = self.real()
        refusal = ReleaseCheck.provenance_refusal(real["provenance"], str(real["sha256"]), "0.6.0")
        assert refusal == "the log said no"


class TestTheSealedRecord:
    def test_the_record_lives_in_the_install_key_directory(self, monkeypatch, tmp_path) -> None:
        monkeypatch.setattr(StatePaths, "key_dir", staticmethod(lambda: tmp_path / "keys"))
        assert VerifiedRecord.path() == tmp_path / "keys" / "install-verified.json"

    def test_a_record_for_another_location_is_not_said(self, monkeypatch, tmp_path) -> None:
        root = Kit.install(tmp_path / "sp")
        monkeypatch.setattr(StatePaths, "key_dir", staticmethod(lambda: tmp_path / "keys"))
        monkeypatch.setattr(
            InstallRecord,
            "find",
            staticmethod(
                lambda target: install_verify.metadata.Distribution.at(
                    root / "cordon_scanner-9.9.9.dist-info"
                )
            ),
        )
        elsewhere = InstallReport(
            InstallState.VERIFIED,
            version="9.9.9",
            root=str(tmp_path / "other"),
            reason="signed",
        )
        VerifiedRecord.write(elsewhere, "t")
        assert VerifiedRecord.line() is None
        here = replace(elsewhere, root=str(root))
        VerifiedRecord.write(here, "t")
        assert VerifiedRecord.line() == "installation verified at t (signed)"


class TestTheReport:
    def test_it_is_said_as_plain_data(self) -> None:
        report = InstallReport(
            InstallState.MODIFIED,
            version="1.2.3",
            root="/sp",
            checked=4,
            problems=("a: changed",),
        )
        assert report.as_dict() == {
            "state": "modified",
            "version": "1.2.3",
            "root": "/sp",
            "checked": 4,
            "problems": ["a: changed"],
            "reason": "",
        }
