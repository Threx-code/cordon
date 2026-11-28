"""The image fix writer: a reference to the old tag moves in a Dockerfile, a Compose file and a Kubernetes manifest, in any
spelling of the name, carrying the new index digest only where it carried one. The files are written to the formats'
documentation (real ones are on the list); the tag and digest are real (nginx 1.27.4's index, as the registry sent it).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

SHARED = json.loads(
    (ROOT / "tests/unit/cloud/fixes/payloads/image.json").read_text(encoding="utf-8")
)
DIGEST = SHARED["payload"]["digest"]
OLD = "sha256:" + "a" * 64


class Kit:
    @staticmethod
    def options(
        name: str = "nginx", old: str = "1.27.3", payload: dict | None = None
    ) -> dict[str, Any]:
        return {
            "ecosystem": "image",
            "name": name,
            "from_version": old,
            "to_version": "1.27.4",
            "branch": "cordon/fix-nginx-1.27.4",
            "commit_message": "Bump nginx from 1.27.3 to 1.27.4",
            "payload": payload or SHARED["payload"],
        }


DOCKERFILE = f"""ARG V=1
FROM --platform=linux/amd64 nginx:1.27.3@{OLD} AS web
FROM docker.io/library/nginx:1.27.3 AS plain
FROM nginx:1.27.2 AS other
FROM nginx@{OLD} AS bydigest
FROM nginxinc/nginx:1.27.3
COPY --from=web /x /y
"""
COMPOSE = f"""services:
  web:
    image: "nginx:1.27.3"
  pinned:
    image: library/nginx:1.27.3@{OLD}  # keep
  db:
    image: postgres:1.27.3
"""
MANIFEST = f"""spec:
  containers:
    - name: a
      image: nginx:1.27.3@{OLD}
    - image: index.docker.io/library/nginx:1.27.3
"""


class TestTheReferences:
    def test_a_dockerfile_moves_every_spelling_of_the_name_and_carries_the_digest_only_where_it_had_one(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "Dockerfile").write_text(DOCKERFILE, encoding="utf-8")
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == [
            "Dockerfile"
        ]
        lines = (tmp_path / "Dockerfile").read_text(encoding="utf-8").splitlines()
        assert lines[1] == f"FROM --platform=linux/amd64 nginx:1.27.4@{DIGEST} AS web"
        assert lines[2] == "FROM docker.io/library/nginx:1.27.4 AS plain"
        assert (
            lines[3] == "FROM nginx:1.27.2 AS other"
            and lines[4] == f"FROM nginx@{OLD} AS bydigest"
        )
        assert (
            lines[5] == "FROM nginxinc/nginx:1.27.3"
            and lines[6] == "COPY --from=web /x /y"
        )

    def test_a_compose_file_and_a_manifest_move_with_their_quotes_comments_and_indentation(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "docker-compose.yml").write_text(COMPOSE, encoding="utf-8")
        (tmp_path / "k8s").mkdir()
        (tmp_path / "k8s" / "pod.yaml").write_text(MANIFEST, encoding="utf-8")
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == [
            "docker-compose.yml",
            "k8s/pod.yaml",
        ]
        compose = (
            (tmp_path / "docker-compose.yml").read_text(encoding="utf-8").splitlines()
        )
        assert compose[2] == '    image: "nginx:1.27.4"'
        assert compose[4] == f"    image: library/nginx:1.27.4@{DIGEST}  # keep"
        assert compose[6] == "    image: postgres:1.27.3"
        pod = (tmp_path / "k8s" / "pod.yaml").read_text(encoding="utf-8").splitlines()
        assert (
            pod[3] == f"      image: nginx:1.27.4@{DIGEST}"
            and pod[4] == "    - image: index.docker.io/library/nginx:1.27.4"
        )

    def test_a_repository_with_no_such_reference_is_refused(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "Dockerfile").write_text("FROM nginx:1.27.2\n", encoding="utf-8")
        with pytest.raises(FixRefused, match=r"references nginx:1\.27\.3"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))

    @pytest.mark.parametrize(
        "payload",
        [{"digest": "sha256:abc", "tag": "1.27.4"}, {"digest": DIGEST, "tag": "9.9.9"}],
    )
    def test_a_digest_or_tag_that_is_not_the_move_is_refused(
        self, payload: dict
    ) -> None:
        with pytest.raises(FixRefused):
            FixSpec.from_options(Kit.options(payload=payload))


class TestCopyFromAnImage:
    @staticmethod
    def apply(tmp_path: Path, text: str) -> list[str]:
        (tmp_path / "Dockerfile").write_text(text, encoding="utf-8")
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        return (tmp_path / "Dockerfile").read_text(encoding="utf-8").splitlines()

    def test_a_copy_that_takes_files_from_the_image_moves_with_it(
        self, tmp_path: Path
    ) -> None:
        lines = self.apply(
            tmp_path,
            "FROM alpine:3.20 AS build\nCOPY --from=nginx:1.27.3 /etc/nginx/nginx.conf /nginx.conf\n"
            "COPY --from=build /out /out\nCOPY --from=0 /a /b\nCOPY --chown=1:1 --from=nginx:1.27.3 /x /y\n",
        )
        assert lines[1] == "COPY --from=nginx:1.27.4 /etc/nginx/nginx.conf /nginx.conf"
        assert lines[2:4] == ["COPY --from=build /out /out", "COPY --from=0 /a /b"]
        assert lines[4] == "COPY --chown=1:1 --from=nginx:1.27.4 /x /y"

    def test_a_copy_from_another_tag_or_a_path_that_looks_like_a_tag_is_left_alone(
        self, tmp_path: Path
    ) -> None:
        lines = self.apply(
            tmp_path,
            "FROM nginx:1.27.3\nCOPY --from=nginx:1.27.2 /a /b\nCOPY nginx:1.27.3 /c\n",
        )
        assert lines[0] == "FROM nginx:1.27.4"
        assert lines[1:] == ["COPY --from=nginx:1.27.2 /a /b", "COPY nginx:1.27.3 /c"]


class TestRealFiles:
    """A Dockerfile and a Compose file from docker/awesome-compose, with the index digest of the new tag as Docker Hub
    served it (`fix_captures/`): the reference moves and every other byte stays."""

    CAPTURES = ROOT / "tests/unit/cloud/fixes/fix_captures"

    def options(self, name: str, old: str, new: str, index: str) -> dict[str, Any]:
        digest = (
            "sha256:" + hashlib.sha256((self.CAPTURES / index).read_bytes()).hexdigest()
        )
        return {
            "ecosystem": "image",
            "name": name,
            "from_version": old,
            "to_version": new,
            "branch": "cordon/fix-image",
            "commit_message": f"Bump {name} from {old} to {new}",
            "payload": {"digest": digest, "tag": new},
        }

    def test_the_index_file_is_what_the_registry_named_by_its_digest(self) -> None:
        index = (
            self.CAPTURES / "dockerhub-index-mariadb-10.6.5-focal.json"
        ).read_bytes()
        assert hashlib.sha256(index).hexdigest() == (
            "ca31f38b6e325ece985d857db7eba1fe59928b4fd83ff8a55cb912c9684b9e43"
        )

    def test_the_spring_backends_dockerfile_moves_the_maven_stage_and_nothing_else(
        self, tmp_path: Path
    ) -> None:
        original = (
            self.CAPTURES / "awesome-compose-spring-postgres-backend.Dockerfile"
        ).read_bytes()
        (tmp_path / "Dockerfile").write_bytes(original)
        options = self.options(
            "maven",
            "3.8.5-eclipse-temurin-17",
            "3.8.6-eclipse-temurin-17",
            "dockerhub-index-maven-3.8.6-eclipse-temurin-17.json",
        )
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(options)) == [
            "Dockerfile"
        ]
        assert original.count(b"maven:3.8.5-eclipse-temurin-17") == 1
        assert (tmp_path / "Dockerfile").read_bytes() == original.replace(
            b"maven:3.8.5-eclipse-temurin-17", b"maven:3.8.6-eclipse-temurin-17"
        )

    def test_the_wordpress_compose_file_moves_mariadb_and_leaves_the_commented_mysql_line(
        self, tmp_path: Path
    ) -> None:
        original = (
            self.CAPTURES / "awesome-compose-wordpress-mysql-compose.yaml"
        ).read_bytes()
        (tmp_path / "compose.yaml").write_bytes(original)
        options = self.options(
            "mariadb",
            "10.6.4-focal",
            "10.6.5-focal",
            "dockerhub-index-mariadb-10.6.5-focal.json",
        )
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(options)) == [
            "compose.yaml"
        ]
        assert original.count(b"mariadb:10.6.4-focal") == 1
        assert (tmp_path / "compose.yaml").read_bytes() == original.replace(
            b"mariadb:10.6.4-focal", b"mariadb:10.6.5-focal"
        )
