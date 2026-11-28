"""conda-forge's fix writer: an exact pin in environment.yml, a conda-lock.yml entry and an explicit lock line move to the
file the fix carries for their platform; a range, a platform with no file and a file that is not the channel's are refused."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

SHARED = json.loads(
    (ROOT / "tests/unit/cloud/fixes/payloads/conda.json").read_text(encoding="utf-8")
)
NEW = SHARED["payload"]["files"][0]
OLD_URL = "https://conda.anaconda.org/conda-forge/noarch/tzdata-2026c-h151e31d_0.conda"
OLD_MD5, OLD_SHA = "0" * 32, "1" * 64


class Kit:
    @staticmethod
    def options(payload: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "ecosystem": "conda",
            "name": "tzdata",
            "from_version": "2026c",
            "to_version": "2026e",
            "branch": "cordon/fix-tzdata-2026e",
            "commit_message": "Bump tzdata from 2026c to 2026e",
            "payload": SHARED["payload"] if payload is None else payload,
        }

    @staticmethod
    def apply(repo: Path, payload: dict[str, Any] | None = None) -> list[str]:
        return DependencyFixer.apply(repo, FixSpec.from_options(Kit.options(payload)))

    @staticmethod
    def bio_files(depends: list[str]) -> dict[str, Any]:
        new = "https://conda.anaconda.org/bioconda/linux-64/samtools-1.20-h50ea8bc_0.tar.bz2"
        entry = {
            "subdir": "linux-64",
            "basename": "samtools-1.20-h50ea8bc_0.tar.bz2",
            "url": new,
            "md5": "c" * 32,
            "sha256": "d" * 64,
            "size": 1,
            "build": "h50ea8bc_0",
            "build_number": 0,
            "depends": depends,
        }
        return {"channel": "bioconda", "files": [entry]}

    @staticmethod
    def bio_options(payload: dict[str, Any]) -> dict[str, Any]:
        return {
            **Kit.options(payload),
            "name": "samtools",
            "from_version": "1.19",
            "to_version": "1.20",
            "branch": "cordon/fix-samtools-1.20",
            "commit_message": "Bump samtools from 1.19 to 1.20",
        }


LOCK = f"""version: 1
package:
- name: tzdata
  version: 2026c
  manager: conda
  platform: noarch
  dependencies: {{}}
  url: {OLD_URL}
  hash:
    md5: {OLD_MD5}
    sha256: {OLD_SHA}
  category: main
  optional: false
- name: tzdata-extra
  version: 2026c
  manager: conda
  platform: noarch
  url: {OLD_URL.replace("tzdata-", "tzdata-extra-")}
  hash:
    md5: {OLD_MD5}
    sha256: {OLD_SHA}
"""


class TestConda:
    def test_exact_pins_in_an_environment_file_move_and_a_range_a_build_and_a_neighbour_do_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "environment.yml").write_text(
            "dependencies:\n  - tzdata=2026c\n  - conda-forge::tzdata==2026c  # pinned\n  - tzdata>=2026c\n"
            "  - tzdata=2026c=h151e31d_0\n  - tzdata-extra=2026c\n",
            encoding="utf-8",
        )
        assert Kit.apply(tmp_path) == ["environment.yml"]
        text = (tmp_path / "environment.yml").read_text(encoding="utf-8")
        assert "  - tzdata=2026e\n" in text and "conda-forge::tzdata==2026e  # pinned" in text
        assert (
            "tzdata>=2026c" in text
            and "tzdata=2026c=h151e31d_0" in text
            and "tzdata-extra=2026c" in text
        )

    def test_a_lock_entry_takes_the_new_version_url_and_both_digests_and_a_neighbour_is_left(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "conda-lock.yml").write_text(LOCK, encoding="utf-8")
        assert Kit.apply(tmp_path) == ["conda-lock.yml"]
        text = (tmp_path / "conda-lock.yml").read_text(encoding="utf-8")
        assert (
            f"  version: 2026e\n  manager: conda\n  platform: noarch\n  dependencies: {{}}\n  url: {NEW['url']}"
            in text
        )
        assert f"    md5: {NEW['md5']}\n    sha256: {NEW['sha256']}\n  category: main" in text
        assert text.count(OLD_MD5) == 1 and "tzdata-extra-2026c" in text

    def test_an_explicit_lock_line_takes_the_new_file_and_its_md5(self, tmp_path: Path) -> None:
        (tmp_path / "conda-linux-64.lock").write_text(
            f"@EXPLICIT\n{OLD_URL}#{OLD_MD5}\nhttps://conda.anaconda.org/conda-forge/noarch/other-1-0_0.conda#{OLD_MD5}\n",
            encoding="utf-8",
        )
        assert Kit.apply(tmp_path) == ["conda-linux-64.lock"]
        text = (tmp_path / "conda-linux-64.lock").read_text(encoding="utf-8")
        assert (
            text.splitlines()[1] == f"{NEW['url']}#{NEW['md5']}"
            and "other-1-0_0.conda#" + OLD_MD5 in text
        )

    def test_a_platform_the_fix_has_no_file_for_is_refused_and_nothing_is_written(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "conda-lock.yml").write_text(
            LOCK.replace("/noarch/", "/linux-64/").replace(
                "platform: noarch", "platform: linux-64"
            ),
            encoding="utf-8",
        )
        before = (tmp_path / "conda-lock.yml").read_text(encoding="utf-8")
        with pytest.raises(FixRefused, match="no file of tzdata 2026e for linux-64"):
            Kit.apply(tmp_path)
        assert (tmp_path / "conda-lock.yml").read_text(encoding="utf-8") == before

    def test_several_builds_none_like_the_old_one_are_refused_but_the_same_family_is_chosen(
        self, tmp_path: Path
    ) -> None:
        other = copy.deepcopy(NEW)
        other.update(
            build="pyh0000000_0",
            basename="tzdata-2026e-pyh0000000_0.conda",
            url=NEW["url"].replace("h5d301ff_0", "pyh0000000_0"),
        )
        (tmp_path / "conda-linux-64.lock").write_text(f"{OLD_URL}#{OLD_MD5}\n", encoding="utf-8")
        with pytest.raises(FixRefused, match="several builds"):
            Kit.apply(
                tmp_path,
                {
                    "channel": "conda-forge",
                    "files": [
                        other,
                        {
                            **NEW,
                            "build": "py_0",
                            "basename": "tzdata-2026e-py_0.conda",
                            "url": NEW["url"].replace("h5d301ff_0", "py_0"),
                        },
                    ],
                },
            )
        assert Kit.apply(tmp_path, {"channel": "conda-forge", "files": [other, NEW]}) == [
            "conda-linux-64.lock"
        ]
        assert (tmp_path / "conda-linux-64.lock").read_text(encoding="utf-8").startswith(NEW["url"])

    @pytest.mark.parametrize(
        "change",
        [
            {"url": "https://evil.example/conda-forge/noarch/tzdata-2026e-h5d301ff_0.conda"},
            {"md5": "x" * 32},
            {"sha256": "A" * 64},
            {
                "basename": "tzdata-2026c-h5d301ff_0.conda",
                "url": NEW["url"].replace("2026e", "2026c"),
            },
            {"subdir": "../x"},
        ],
    )
    def test_a_file_that_is_not_the_channels_own_or_not_of_the_new_version_is_refused(
        self, change: dict
    ) -> None:
        with pytest.raises(FixRefused):
            FixSpec.from_options(
                Kit.options({"channel": "conda-forge", "files": [{**NEW, **change}]})
            )

    def test_a_payload_with_no_files_is_refused(self) -> None:
        with pytest.raises(FixRefused, match="no package files"):
            FixSpec.from_options(Kit.options({"channel": "conda-forge", "files": []}))


BIO_URL = "https://conda.anaconda.org/bioconda/linux-64/samtools-1.19-h50ea8bc_0.tar.bz2"


BIO_LOCK = f"""package:
- name: samtools
  version: '1.19'
  manager: conda
  platform: linux-64
  dependencies:
    libgcc-ng: '>=12'
    version: '1'
    zlib: ''
  url: {BIO_URL}
  hash:
    md5: {OLD_MD5}
    sha256: {OLD_SHA}
  category: main
- name: zlib
  version: '1.3'
  manager: conda
  platform: linux-64
  dependencies: {{}}
  url: https://conda.anaconda.org/conda-forge/linux-64/zlib-1.3-h0.conda
  hash:
    md5: {OLD_MD5}
    sha256: {OLD_SHA}
"""


class TestCondaChannelsAndDependencies:
    def test_another_public_channel_is_read_from_the_entry_and_the_dependencies_map_follows_the_new_file(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "conda-lock.yml").write_text(BIO_LOCK, encoding="utf-8")
        payload = Kit.bio_files(
            ["libgcc-ng >=12", "htslib 1.20.*", "zlib", "ncurses >=6.4 h0_0", "htslib 1.20.*"]
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.bio_options(payload)))
        text = (tmp_path / "conda-lock.yml").read_text(encoding="utf-8")
        assert (
            "  dependencies:\n    libgcc-ng: '>=12'\n    htslib: '1.20.*'\n    zlib: ''\n    ncurses: '>=6.4'\n  url: "
            in text
        )
        assert "version: '1'" not in text and "version: 1.20" in text
        assert (
            "name: zlib\n  version: '1.3'\n  manager: conda\n  platform: linux-64\n  dependencies: {}"
            in text
        )

    def test_a_new_file_with_no_dependencies_leaves_an_empty_map(self, tmp_path: Path) -> None:
        (tmp_path / "conda-lock.yml").write_text(BIO_LOCK, encoding="utf-8")
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.bio_options(Kit.bio_files([]))))
        assert "  dependencies: {}\n  url: " + Kit.bio_files([])["files"][0]["url"] in (
            tmp_path / "conda-lock.yml"
        ).read_text(encoding="utf-8")

    def test_an_entry_on_another_channel_than_the_fix_reads_is_refused_and_nothing_is_written(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "conda-lock.yml").write_text(
            BIO_LOCK.replace("/bioconda/", "/conda-forge/"), encoding="utf-8"
        )
        before = (tmp_path / "conda-lock.yml").read_text(encoding="utf-8")
        with pytest.raises(FixRefused, match="conda-forge channel and the fix reads bioconda"):
            DependencyFixer.apply(
                tmp_path, FixSpec.from_options(Kit.bio_options(Kit.bio_files([])))
            )
        assert (tmp_path / "conda-lock.yml").read_text(encoding="utf-8") == before

    @pytest.mark.parametrize("depends", [["bad'quote"], ["x\ny"], ["a" * 300], [3]])
    def test_a_dependency_that_is_not_a_conda_spec_is_refused(self, depends: list) -> None:
        with pytest.raises(FixRefused, match="not conda specs"):
            FixSpec.from_options(Kit.bio_options(Kit.bio_files(depends)))

    def test_a_channel_that_is_not_a_channel_name_is_refused(self) -> None:
        payload = Kit.bio_files([])
        payload["channel"] = "../x"
        with pytest.raises(FixRefused, match="no usable channel"):
            FixSpec.from_options(Kit.bio_options(payload))
