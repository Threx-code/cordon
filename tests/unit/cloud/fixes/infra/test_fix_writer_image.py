"""The image fix writer: a reference to the old tag moves in a Dockerfile, a Compose file and a Kubernetes manifest, in any
spelling of the name, carrying the new index digest only where it carried one. The files are written to the formats'
documentation (real ones are on the list); the tag and digest are real (nginx 1.27.4's index, as the registry sent it)."""

from __future__ import annotations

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
            lines[3] == "FROM nginx:1.27.2 AS other" and lines[4] == f"FROM nginx@{OLD} AS bydigest"
        )
        assert lines[5] == "FROM nginxinc/nginx:1.27.3" and lines[6] == "COPY --from=web /x /y"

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
        compose = (tmp_path / "docker-compose.yml").read_text(encoding="utf-8").splitlines()
        assert compose[2] == '    image: "nginx:1.27.4"'
        assert compose[4] == f"    image: library/nginx:1.27.4@{DIGEST}  # keep"
        assert compose[6] == "    image: postgres:1.27.3"
        pod = (tmp_path / "k8s" / "pod.yaml").read_text(encoding="utf-8").splitlines()
        assert (
            pod[3] == f"      image: nginx:1.27.4@{DIGEST}"
            and pod[4] == "    - image: index.docker.io/library/nginx:1.27.4"
        )

    def test_a_repository_with_no_such_reference_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "Dockerfile").write_text("FROM nginx:1.27.2\n", encoding="utf-8")
        with pytest.raises(FixRefused, match=r"references nginx:1\.27\.3"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))

    @pytest.mark.parametrize(
        "payload", [{"digest": "sha256:abc", "tag": "1.27.4"}, {"digest": DIGEST, "tag": "9.9.9"}]
    )
    def test_a_digest_or_tag_that_is_not_the_move_is_refused(self, payload: dict) -> None:
        with pytest.raises(FixRefused):
            FixSpec.from_options(Kit.options(payload=payload))
