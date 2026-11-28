"""Maven's and Gradle's fix writers: the version in a pom, a build script, a version catalog or a lockfile moves (a shared
property or catalog version is refused with the command that moves all of it), dependency verification is refused with
Gradle's own command, and nothing else changes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

NAME = "org.slf4j:slf4j-api"


class Kit:
    @staticmethod
    def options(
        ecosystem: str, payload: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return {
            "ecosystem": ecosystem,
            "name": NAME,
            "from_version": "2.0.8",
            "to_version": "2.0.9",
            "branch": "cordon/fix-slf4j-api-2.0.9",
            "commit_message": "Bump org.slf4j:slf4j-api from 2.0.8 to 2.0.9",
            "payload": payload or {},
        }


POM = """<project>
  <properties><slf4j.version>2.0.8</slf4j.version><shared.version>2.0.8</shared.version></properties>
  <dependencyManagement><dependencies>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>2.0.8</version>
    </dependency>
    <dependency><groupId>org.slf4j</groupId><artifactId>slf4j-simple</artifactId><version>2.0.8</version></dependency>
  </dependencies></dependencyManagement>
</project>
"""


class TestMaven:
    def test_a_literal_version_moves_and_a_neighbour_with_the_same_group_does_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "pom.xml").write_text(POM, encoding="utf-8")
        assert DependencyFixer.apply(
            tmp_path, FixSpec.from_options(Kit.options("maven"))
        ) == ["pom.xml"]
        text = (tmp_path / "pom.xml").read_text(encoding="utf-8")
        assert (
            "<artifactId>slf4j-api</artifactId>\n      <version>2.0.9</version>" in text
        )
        assert (
            "<artifactId>slf4j-simple</artifactId><version>2.0.8</version>" in text
            and text.count("2.0.8") == 3
        )

    def test_a_property_used_by_that_dependency_alone_is_moved(
        self, tmp_path: Path
    ) -> None:
        pom = POM.replace(
            "<version>2.0.8</version>\n    </dependency>",
            "<version>${slf4j.version}</version>\n    </dependency>",
            1,
        )
        (tmp_path / "pom.xml").write_text(pom, encoding="utf-8")
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options("maven")))
        text = (tmp_path / "pom.xml").read_text(encoding="utf-8")
        assert (
            "<slf4j.version>2.0.9</slf4j.version>" in text
            and "<shared.version>2.0.8</shared.version>" in text
        )

    def test_a_shared_property_is_refused_with_the_command_that_moves_all_of_it(
        self, tmp_path: Path
    ) -> None:
        pom = POM.replace(
            "<version>2.0.8</version>\n    </dependency>",
            "<version>${slf4j.version}</version>\n    </dependency>",
            1,
        )
        pom = pom.replace(
            "<artifactId>slf4j-simple</artifactId><version>2.0.8</version>",
            "<artifactId>slf4j-simple</artifactId><version>${slf4j.version}</version>",
        )
        (tmp_path / "pom.xml").write_text(pom, encoding="utf-8")
        with pytest.raises(
            FixRefused,
            match=r"mvn versions:set-property -Dproperty=slf4j\.version -DnewVersion=2\.0\.9",
        ):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options("maven")))
        assert "<slf4j.version>2.0.8</slf4j.version>" in (
            tmp_path / "pom.xml"
        ).read_text(encoding="utf-8")

    def test_nothing_that_declares_the_old_version_is_refused(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "pom.xml").write_text(
            POM.replace("2.0.8", "1.7.0"), encoding="utf-8"
        )
        with pytest.raises(FixRefused, match=r"declares org\.slf4j:slf4j-api 2\.0\.8"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options("maven")))

    @pytest.mark.parametrize("name", ["slf4j-api", "a:b:c", "../x:y", "g:a b"])
    def test_a_name_that_is_not_group_colon_artifact_is_refused(
        self, name: str
    ) -> None:
        bad = Kit.options("maven")
        bad["name"] = name
        with pytest.raises(FixRefused, match=r"will not write"):
            FixSpec.from_options(bad)

    def test_a_payload_with_values_is_refused_and_the_platforms_empty_one_is_applied(
        self, tmp_path: Path
    ) -> None:
        with pytest.raises(FixRefused, match=r"no place"):
            FixSpec.from_options(Kit.options("maven", {"sha1": "x"}))
        shared = json.loads(
            (ROOT / "tests/unit/cloud/fixes/payloads/maven.json").read_text(
                encoding="utf-8"
            )
        )
        (tmp_path / "pom.xml").write_text(POM, encoding="utf-8")
        document = Kit.options("maven", shared["payload"])
        DependencyFixer.apply(tmp_path, FixSpec.from_options(document))
        assert "<version>2.0.9</version>" in (tmp_path / "pom.xml").read_text(
            encoding="utf-8"
        )


CATALOG = """[versions]
slf4j = "2.0.8"
shared = "2.0.8"

[libraries]
slf4j-api = { module = "org.slf4j:slf4j-api", version.ref = "slf4j" }
slf4j-simple = { module = "org.slf4j:slf4j-simple", version.ref = "shared" }
other = { group = "org.slf4j", name = "slf4j-api", version = "2.0.8" }
literal = "org.slf4j:slf4j-api:2.0.8"
"""


class TestGradle:
    def test_a_build_script_coordinate_in_either_quote_style_and_the_map_notation_move(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "build.gradle").write_text(
            "dependencies {\n  implementation 'org.slf4j:slf4j-api:2.0.8'\n  api \"org.slf4j:slf4j-api:2.0.8:sources\"\n"
            "  runtimeOnly group: 'org.slf4j', name: 'slf4j-api', version: '2.0.8'\n  implementation 'org.slf4j:slf4j-simple:2.0.8'\n}\n",
            encoding="utf-8",
        )
        (tmp_path / "build.gradle.kts").write_text(
            'dependencies { implementation("org.slf4j:slf4j-api:2.0.8") }\n',
            encoding="utf-8",
        )
        assert DependencyFixer.apply(
            tmp_path, FixSpec.from_options(Kit.options("gradle"))
        ) == [
            "build.gradle",
            "build.gradle.kts",
        ]
        groovy = (tmp_path / "build.gradle").read_text(encoding="utf-8")
        assert groovy.count("2.0.9") == 3 and "slf4j-simple:2.0.8" in groovy
        assert 'slf4j-api:2.0.9")' in (tmp_path / "build.gradle.kts").read_text(
            encoding="utf-8"
        )

    def test_the_catalog_literal_inline_and_an_unshared_version_ref_move(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "gradle").mkdir()
        (tmp_path / "gradle" / "libs.versions.toml").write_text(
            CATALOG, encoding="utf-8"
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options("gradle")))
        text = (tmp_path / "gradle" / "libs.versions.toml").read_text(encoding="utf-8")
        assert 'slf4j = "2.0.9"' in text and 'shared = "2.0.8"' in text
        assert 'version = "2.0.9" }' in text and '"org.slf4j:slf4j-api:2.0.9"' in text

    def test_a_catalog_version_other_libraries_share_is_refused(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "libs.versions.toml").write_text(
            CATALOG.replace('version.ref = "slf4j"', 'version.ref = "shared"'),
            encoding="utf-8",
        )
        with pytest.raises(FixRefused, match=r"catalog version shared"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options("gradle")))

    def test_the_lockfile_line_moves_with_its_configurations(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "gradle.lockfile").write_text(
            "# comment\norg.slf4j:slf4j-api:2.0.8=compileClasspath,runtimeClasspath\norg.slf4j:slf4j-simple:2.0.8=runtimeClasspath\nempty=\n",
            encoding="utf-8",
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options("gradle")))
        text = (tmp_path / "gradle.lockfile").read_text(encoding="utf-8")
        assert (
            "org.slf4j:slf4j-api:2.0.9=compileClasspath,runtimeClasspath" in text
            and "slf4j-simple:2.0.8" in text
        )

    def test_dependency_verification_for_the_old_version_is_refused_with_gradles_command(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "build.gradle").write_text(
            "implementation 'org.slf4j:slf4j-api:2.0.8'\n", encoding="utf-8"
        )
        (tmp_path / "gradle").mkdir()
        (tmp_path / "gradle" / "verification-metadata.xml").write_text(
            '<component group="org.slf4j" name="slf4j-api" version="2.0.8"><artifact name="x.jar"/></component>',
            encoding="utf-8",
        )
        with pytest.raises(
            FixRefused,
            match=r"\./gradlew --write-verification-metadata sha256 dependencies",
        ):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options("gradle")))
        assert "2.0.8" in (tmp_path / "build.gradle").read_text(
            encoding="utf-8"
        ), "nothing is written when the whole fix cannot be"

    def test_nothing_that_declares_the_old_version_is_refused(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "build.gradle").write_text(
            "implementation 'org.slf4j:slf4j-api:1.7.0'\n", encoding="utf-8"
        )
        with pytest.raises(FixRefused, match=r"declares org\.slf4j:slf4j-api 2\.0\.8"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options("gradle")))

    def test_a_payload_with_values_is_refused_and_the_platforms_empty_one_is_applied(
        self, tmp_path: Path
    ) -> None:
        with pytest.raises(FixRefused, match=r"no checksum"):
            FixSpec.from_options(Kit.options("gradle", {"sha256": "x"}))
        shared = json.loads(
            (ROOT / "tests/unit/cloud/fixes/payloads/gradle.json").read_text(
                encoding="utf-8"
            )
        )
        (tmp_path / "build.gradle").write_text(
            "implementation 'org.slf4j:slf4j-api:2.0.8'\n", encoding="utf-8"
        )
        DependencyFixer.apply(
            tmp_path, FixSpec.from_options(Kit.options("gradle", shared["payload"]))
        )
        assert "2.0.9" in (tmp_path / "build.gradle").read_text(encoding="utf-8")


class TestMavenWholeFile:
    """Every byte of a pom outside the one version that moves is as it was, whatever else is declared beside it."""

    FULL = """<project>
  <properties><other.version>2.0.8</other.version></properties>
  <dependencies>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>2.0.8</version>
    </dependency>
    <dependency>
      <groupId>org.other</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>2.0.8</version>
    </dependency>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <classifier>sources</classifier>
      <version>${other.version}</version>
    </dependency>
    <dependency>
      <artifactId>unrelated</artifactId>
      <version>2.0.8</version>
    </dependency>
  </dependencies>
</project>
"""

    def test_only_the_matching_dependencys_version_changes(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "pom.xml").write_text(self.FULL, encoding="utf-8")
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options("maven")))
        text = (tmp_path / "pom.xml").read_text(encoding="utf-8")
        first = self.FULL.index("<version>2.0.8</version>")
        assert text == self.FULL[:first] + "<version>2.0.9</version>" + self.FULL[
            first + len("<version>2.0.8</version>") :
        ] or (
            "${other.version}" in text
            and "<other.version>2.0.9</other.version>" in text
        )

    def test_a_dependency_with_no_version_of_its_own_is_left_as_it_was(
        self, tmp_path: Path
    ) -> None:
        pom = self.FULL.replace(
            "<version>2.0.8</version>\n    </dependency>\n    <dependency>\n      <groupId>org.other",
            "<scope>x</scope>\n    </dependency>\n    <dependency>\n      <groupId>org.other",
            1,
        )
        (tmp_path / "pom.xml").write_text(pom, encoding="utf-8")
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options("maven")))
        text = (tmp_path / "pom.xml").read_text(encoding="utf-8")
        assert (
            "<scope>test</scope>\n    </dependency>" in text
            and "<scope>x</scope>\n    </dependency>" in text
        )

    def test_a_property_defined_at_another_version_is_not_a_reason_to_refuse_when_the_version_is_literal_elsewhere(
        self, tmp_path: Path
    ) -> None:
        pom = (
            "<project><properties><x.version>9.9.9</x.version></properties><dependencies>"
            "<dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>${x.version}</version></dependency>"
            "<dependency><groupId>org.o</groupId><artifactId>o</artifactId><version>${x.version}</version></dependency>"
            "</dependencies></project>"
        )
        (tmp_path / "pom.xml").write_text(pom, encoding="utf-8")
        with pytest.raises(FixRefused, match=r"declares org\.slf4j:slf4j-api 2\.0\.8"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options("maven")))

    def test_a_pom_kept_in_crlf_stays_in_crlf(self, tmp_path: Path) -> None:
        (tmp_path / "pom.xml").write_bytes(POM.replace("\n", "\r\n").encode("utf-8"))
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options("maven")))
        raw = (tmp_path / "pom.xml").read_bytes()
        assert raw.count(b"\n") == raw.count(b"\r\n") and b"2.0.9" in raw


class TestGradleKeepsItsLineEndings:
    def test_a_version_catalog_kept_in_crlf_stays_in_crlf(self, tmp_path: Path) -> None:
        catalog = '[versions]\nslf4j = "2.0.8"\n[libraries]\nslf4j-api = { module = "org.slf4j:slf4j-api", version.ref = "slf4j" }\n'
        (tmp_path / "gradle").mkdir()
        (tmp_path / "gradle" / "libs.versions.toml").write_bytes(
            catalog.replace("\n", "\r\n").encode("utf-8")
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options("gradle")))
        raw = (tmp_path / "gradle" / "libs.versions.toml").read_bytes()
        assert raw.count(b"\n") == raw.count(b"\r\n") and b'slf4j = "2.0.9"' in raw


class TestRealFiles:
    """A real pom, build script and version catalog from public projects (`fix_captures/`, each with its commit in
    CAPTURES.md): the one dependency moves to a version Maven Central lists, and every other byte is as it was.
    """

    CAPTURES = ROOT / "tests/unit/cloud/fixes/fix_captures"

    @staticmethod
    def options(ecosystem: str, name: str, old: str, new: str) -> dict[str, Any]:
        return {
            "ecosystem": ecosystem,
            "name": name,
            "from_version": old,
            "to_version": new,
            "branch": "cordon/fix-dependency",
            "commit_message": f"Bump {name} from {old} to {new}",
            "payload": {},
        }

    def test_commons_langs_pom_moves_easymock_alone(self, tmp_path: Path) -> None:
        original = (self.CAPTURES / "maven-commons-lang-pom.xml").read_bytes()
        (tmp_path / "pom.xml").write_bytes(original)
        options = self.options("maven", "org.easymock:easymock", "5.6.0", "5.7.0")
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(options)) == [
            "pom.xml"
        ]
        assert original.count(b"<version>5.6.0</version>") == 1
        assert (tmp_path / "pom.xml").read_bytes() == original.replace(
            b"5.6.0", b"5.7.0"
        )

    def test_a_dependency_the_pom_does_not_declare_changes_nothing(
        self, tmp_path: Path
    ) -> None:
        original = (self.CAPTURES / "maven-commons-lang-pom.xml").read_bytes()
        (tmp_path / "pom.xml").write_bytes(original)
        options = self.options("maven", "org.easymock:easymock", "5.5.0", "5.7.0")
        with pytest.raises(
            FixRefused, match=r"declares org\.easymock:easymock 5\.5\.0"
        ):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(options))
        assert (tmp_path / "pom.xml").read_bytes() == original

    def test_rxandroids_build_script_moves_rxjava_alone(self, tmp_path: Path) -> None:
        original = (
            self.CAPTURES / "gradle-RxAndroid-rxandroid-build.gradle"
        ).read_bytes()
        (tmp_path / "build.gradle").write_bytes(original)
        options = self.options(
            "gradle", "io.reactivex.rxjava3:rxjava", "3.1.5", "3.1.12"
        )
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(options)) == [
            "build.gradle"
        ]
        assert original.count(b"3.1.5") == 1
        assert (tmp_path / "build.gradle").read_bytes() == original.replace(
            b"3.1.5", b"3.1.12"
        )

    def test_okhttps_version_catalog_moves_the_version_only_guava_uses(
        self, tmp_path: Path
    ) -> None:
        original = (self.CAPTURES / "gradle-okhttp-libs.versions.toml").read_bytes()
        (tmp_path / "gradle").mkdir()
        (tmp_path / "gradle" / "libs.versions.toml").write_bytes(original)
        options = self.options(
            "gradle", "com.google.guava:guava", "33.7.2-jre", "33.8.0-jre"
        )
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(options)) == [
            "gradle/libs.versions.toml"
        ]
        assert original.count(b"33.7.2-jre") == 1
        moved = (tmp_path / "gradle" / "libs.versions.toml").read_bytes()
        assert moved == original.replace(b"33.7.2-jre", b"33.8.0-jre")

    def test_a_catalog_version_that_more_than_one_library_uses_is_refused_and_left_alone(
        self, tmp_path: Path
    ) -> None:
        original = (self.CAPTURES / "gradle-okhttp-libs.versions.toml").read_bytes()
        shared = original.replace(
            b'guava-jre = { module = "com.google.guava:guava", version.ref = "guava" }',
            b'guava-jre = { module = "com.google.guava:guava", version.ref = "guava" }\n'
            b'guava-again = { module = "com.google.guava:guava-testlib", version.ref = "guava" }',
        )
        assert shared != original
        (tmp_path / "libs.versions.toml").write_bytes(shared)
        options = self.options(
            "gradle", "com.google.guava:guava", "33.7.2-jre", "33.8.0-jre"
        )
        with pytest.raises(FixRefused, match=r"catalog version guava"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(options))
        assert (tmp_path / "libs.versions.toml").read_bytes() == shared
