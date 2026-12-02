"""The container images a chart or an action runs, found in its files and fetched beside it, so the run can start them offline.

Reading a name out of a file runs nothing. Each image is fetched the way an `image` package is (`fetch_oci`, the registry's own digests
checked) and handed to the run as `/work/images/<name>.tar`. An image this cannot fetch (another registry, a template that builds its name,
a download that fails) is left out, and the step that wanted it runs its command in the tool's own image and says so.
"""

from __future__ import annotations

import dataclasses
import hashlib
import io
import re
import tarfile
from typing import TYPE_CHECKING, ClassVar, Final

from cordon_sandbox.fetch_oci import Get, OciImage
from cordon_sandbox.isolation import IsolationError

if TYPE_CHECKING:
    from cordon_sandbox.fetch import Artefact

MAX_IMAGES: Final = 3
MAX_FILE_BYTES: Final = 1 << 20


class ImageRefs:
    PLAIN: ClassVar[re.Pattern[str]] = re.compile(
        r"^\s*-?\s*image:\s*[\"']?(?:docker://)?([A-Za-z0-9][A-Za-z0-9._/-]*(?::[A-Za-z0-9._-]+)?)[\"']?\s*$"
    )
    REPOSITORY: ClassVar[re.Pattern[str]] = re.compile(
        r"^\s*repository:\s*[\"']?([A-Za-z0-9][A-Za-z0-9._/-]*)[\"']?\s*$"
    )
    TAG: ClassVar[re.Pattern[str]] = re.compile(r"^\s*tag:\s*[\"']?([A-Za-z0-9._-]+)[\"']?\s*$")
    FROM: ClassVar[re.Pattern[str]] = re.compile(
        r"^FROM\s+(?:--platform=\S+\s+)?([A-Za-z0-9][A-Za-z0-9._/-]*(?::[A-Za-z0-9._-]+)?)(?:\s+AS\s+\S+)?\s*$",
        re.IGNORECASE,
    )

    @classmethod
    def file_name(cls, reference: str) -> str:
        """The file an image is delivered as: the reference with `/` and `:` replaced by `_`, then `.tar`. The scripts spell it the same way."""
        return re.sub(r"[/:]", "_", reference) + ".tar"

    @classmethod
    def in_chart(cls, data: bytes) -> list[str]:
        """Images a chart names: literal `image:` lines of its templates and values, and a `repository:` with the `tag:` that follows it."""
        found: list[str] = []
        for name, text in cls._files(data):
            if not (
                name.endswith(("values.yaml", ".yaml", ".yml", ".tpl"))
                and ("values" in name or "/templates/" in name)
            ):
                continue
            lines = text.splitlines()
            for number, line in enumerate(lines):
                plain = cls.PLAIN.match(line)
                if plain and "{{" not in line:
                    found.append(plain.group(1))
                repo = cls.REPOSITORY.match(line)
                if repo and "{{" not in line:
                    tag = next(
                        (
                            m.group(1)
                            for m in (cls.TAG.match(x) for x in lines[number + 1 : number + 3])
                            if m
                        ),
                        "latest",
                    )
                    found.append(f"{repo.group(1)}:{tag}")
        return cls._unique(found)

    @classmethod
    def in_action(cls, data: bytes) -> list[str]:
        """The image a Docker action runs: a `docker://` image in `action.yml`, or the base of the Dockerfile it names."""
        found: list[str] = []
        for name, text in cls._files(data):
            base = name.rsplit("/", 1)[-1]
            if base in ("action.yml", "action.yaml"):
                for line in text.splitlines():
                    matched = cls.PLAIN.match(line)
                    if matched and "docker://" in line:
                        found.append(matched.group(1))
            elif base == "Dockerfile":
                for line in text.splitlines():
                    matched = cls.FROM.match(line.strip())
                    if matched and matched.group(1).lower() != "scratch":
                        found.append(matched.group(1))
                        break
        return cls._unique(found)

    @staticmethod
    def _unique(items: list[str]) -> list[str]:
        return list(dict.fromkeys(items))[:MAX_IMAGES]

    @staticmethod
    def _files(data: bytes) -> list[tuple[str, str]]:
        files = []
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
                for member in archive:
                    if member.isreg() and member.size <= MAX_FILE_BYTES:
                        handle = archive.extractfile(member)
                        if handle is not None:
                            files.append((member.name, handle.read().decode("utf-8", "replace")))
        except (tarfile.TarError, EOFError, OSError):
            return []
        return files


class FormulaSource:
    """The source archive a Homebrew formula builds, fetched beside it: its first `url "https://..."`, kept only if it hashes to the formula's `sha256`."""

    URL: ClassVar[re.Pattern[str]] = re.compile(r'^\s*url\s+"(https://[^"]+)"', re.MULTILINE)
    SHA: ClassVar[re.Pattern[str]] = re.compile(r'^\s*sha256\s+"([0-9a-f]{64})"', re.MULTILINE)
    UNSAFE: ClassVar[re.Pattern[str]] = re.compile(r"[^A-Za-z0-9._+-]")

    @classmethod
    def attach(cls, artefact: Artefact, get: Get) -> Artefact:
        text = artefact.data.decode("utf-8", "replace")
        url, sha = cls.URL.search(text), cls.SHA.search(text)
        if url is None or sha is None:
            return artefact
        try:
            data = get(url.group(1), {})
        except IsolationError:
            return artefact
        if hashlib.sha256(data).hexdigest() != sha.group(1):
            return artefact
        name = "source-" + cls.UNSAFE.sub("_", url.group(1).rsplit("/", 1)[-1])
        return dataclasses.replace(artefact, images=(*artefact.images, (name, data)))


class ImageDelivery:
    #: The ecosystems whose packages name images, and how each finds them.
    FINDERS: ClassVar[dict[str, str]] = {"helm": "in_chart", "actions": "in_action"}

    @classmethod
    def attach(cls, ecosystem: str, artefact: Artefact, get: Get) -> Artefact:
        if ecosystem == "homebrew":
            return FormulaSource.attach(artefact, get)
        finder = cls.FINDERS.get(ecosystem)
        if finder is None:
            return artefact
        delivered = []
        for reference in getattr(ImageRefs, finder)(artefact.data):
            try:
                _, archive, _ = OciImage.fetch(reference, get)
            except IsolationError:
                continue
            delivered.append((ImageRefs.file_name(reference), archive))
        return dataclasses.replace(artefact, images=tuple(delivered)) if delivered else artefact
