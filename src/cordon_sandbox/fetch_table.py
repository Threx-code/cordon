"""Fetching an artefact from a registry whose answer is a JSON (or plain-text) lookup, described as data.

`fetch.py` keeps one method per ecosystem for the three it was written for. For every other ecosystem the registry's
answer is one or two lookups and a URL, so each is a `FetchSpec` here and one engine reads them all. The engine never
runs anything: it asks `get` (the caller's guarded HTTP) for text, picks fields with a path, builds a URL and a
filename from templates, and hands back what to download and what digest the registry published for it.

A path is a tuple walked over the parsed answer: a string is a key, an int an index, `"last"` the last list item,
`"last_stable"` the last item without a `-` (a pre-release marker), and a dict picks the list item whose fields
equal the dict's values (after the same templating).
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, ClassVar, Final

from cordon_sandbox.isolation import IsolationError

Path = tuple[Any, ...]
Get = Callable[[str], bytes]


@dataclass(frozen=True)
class FetchSpec:
    hosts: frozenset[str]
    url: str
    filename: str
    #: How the package argument splits: "at" (`name@version`), "colon" (`group:artifact[:version]`).
    split: str = "at"
    #: Where the newest version comes from when none was named: a URL template and a path (or a regex for text).
    latest_url: str = ""
    latest: Path = ()
    latest_regex: str = ""
    #: A lookup that names the artefact (and its digest), when the URL is not a template of the name and version.
    meta_url: str = ""
    url_path: Path = ()
    name_path: Path = ()
    #: Put in front of the name the registry gives, when the name alone does not say whose it is.
    name_prefix: str = ""
    digest: Path = ()
    digest_algo: str = "sha256"
    #: Put in front of the URL the registry names (a protocol-relative `//host/..` or a path in a repository).
    url_prefix: str = ""
    #: For a plain-text answer: a regex whose group 1 is the digest, which `url` may use as `{digest}` and `{d2}` (its first two characters).
    meta_regex: str = ""
    #: The answer lists a folder's files (`name`, `download_url`, `sha`): the artefact is those files in one archive.
    folder: str = ""


@dataclass(frozen=True)
class Found:
    url: str
    filename: str
    digest: str | None
    digest_algo: str
    #: For a folder: each file's name, URL and git blob id, in the order served.
    members: tuple[tuple[str, str, str], ...] = ()


class FetchTable:
    MAX_MEMBERS: ClassVar[int] = 64
    MAX_BUNDLE: ClassVar[int] = 8 << 20
    MEMBER: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$")
    GIT_ID: ClassVar[re.Pattern[str]] = re.compile(r"^[0-9a-f]{40}$")
    VERSION: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~!-]{0,127}$")

    #: A project whose source is a tagged repository on GitHub (`owner/repo[@tag]`): the newest release when no tag is named.
    GITHUB: ClassVar[FetchSpec] = FetchSpec(
        hosts=frozenset({"api.github.com", "codeload.github.com"}),
        latest_url="https://api.github.com/repos/{path}/releases/latest",
        latest=("tag_name",),
        url="https://codeload.github.com/{path}/tar.gz/refs/tags/{version}",
        filename="{last}-{version}.tar.gz",
    )

    SPECS: ClassVar[dict[str, FetchSpec]] = {
        "conda": FetchSpec(
            hosts=frozenset({"api.anaconda.org", "conda.anaconda.org"}),
            latest_url="https://api.anaconda.org/package/{ns}/{nm}",
            latest=("latest_version",),
            meta_url="https://api.anaconda.org/package/{ns}/{nm}",
            url_path=("files", {"version": "{version}"}, "download_url"),
            url_prefix="https:",
            digest=("files", {"version": "{version}"}, "sha256"),
            url="",
            filename="{nm}-{version}.conda",
        ),
        "homebrew": FetchSpec(
            hosts=frozenset({"formulae.brew.sh", "raw.githubusercontent.com"}),
            latest_url="https://formulae.brew.sh/api/formula/{enc}.json",
            latest=("versions", "stable"),
            meta_url="https://formulae.brew.sh/api/formula/{enc}.json",
            url_path=("ruby_source_path",),
            url_prefix="https://raw.githubusercontent.com/Homebrew/homebrew-core/HEAD/",
            url="",
            filename="{name}.rb",
        ),
        "opam": FetchSpec(
            hosts=frozenset({"raw.githubusercontent.com", "opam.ocaml.org"}),
            meta_url="https://raw.githubusercontent.com/ocaml/opam-repository/master/packages/{enc}/{enc}.{version}/opam",
            meta_regex=r'checksum:\s{0,4}\[?\s{0,4}"sha512=([0-9a-f]{128})"',
            digest_algo="sha512",
            url="https://opam.ocaml.org/cache/sha512/{d2}/{digest}",
            filename="{name}-{version}.tar.gz",
        ),
        "vcpkg": FetchSpec(
            hosts=frozenset({"api.github.com", "raw.githubusercontent.com"}),
            latest_url="https://api.github.com/repos/microsoft/vcpkg/releases/latest",
            latest=("tag_name",),
            meta_url="https://api.github.com/repos/microsoft/vcpkg/contents/ports/{enc}?ref={version}",
            folder="ports",
            url="",
            filename="{name}-{version}.tar.gz",
        ),
        "helm": FetchSpec(
            hosts=frozenset({"charts.helm.sh"}),
            url="https://charts.helm.sh/stable/packages/{enc}-{version}.tgz",
            filename="{name}-{version}.tgz",
        ),
        "cargo": FetchSpec(
            hosts=frozenset({"crates.io", "static.crates.io"}),
            latest_url="https://crates.io/api/v1/crates/{enc}",
            latest=("crate", "max_stable_version"),
            meta_url="https://crates.io/api/v1/crates/{enc}",
            digest=("versions", {"num": "{version}"}, "checksum"),
            url="https://static.crates.io/crates/{enc}/{enc}-{version}.crate",
            filename="{name}-{version}.crate",
        ),
        "gomod": FetchSpec(
            hosts=frozenset({"proxy.golang.org"}),
            latest_url="https://proxy.golang.org/{bang}/@latest",
            latest=("Version",),
            url="https://proxy.golang.org/{bang}/@v/{version}.zip",
            filename="{last}-{version}.zip",
        ),
        "nuget": FetchSpec(
            hosts=frozenset({"api.nuget.org"}),
            latest_url="https://api.nuget.org/v3-flatcontainer/{lower}/index.json",
            latest=("versions", "last_stable"),
            url="https://api.nuget.org/v3-flatcontainer/{lower}/{version}/{lower}.{version}.nupkg",
            filename="{lower}.{version}.nupkg",
        ),
        "cran": FetchSpec(
            hosts=frozenset({"crandb.r-pkg.org", "cran.r-project.org"}),
            latest_url="https://crandb.r-pkg.org/{enc}",
            latest=("Version",),
            url="https://cran.r-project.org/src/contrib/{enc}_{version}.tar.gz",
            filename="{name}_{version}.tar.gz",
        ),
        "hex": FetchSpec(
            hosts=frozenset({"hex.pm", "repo.hex.pm"}),
            latest_url="https://hex.pm/api/packages/{enc}",
            latest=("latest_stable_version",),
            url="https://repo.hex.pm/tarballs/{enc}-{version}.tar",
            filename="{name}-{version}.tar",
        ),
        "pub": FetchSpec(
            hosts=frozenset({"pub.dev", "storage.googleapis.com"}),
            latest_url="https://pub.dev/api/packages/{enc}",
            latest=("latest", "version"),
            meta_url="https://pub.dev/api/packages/{enc}",
            url_path=("versions", {"version": "{version}"}, "archive_url"),
            digest=("versions", {"version": "{version}"}, "archive_sha256"),
            url="",
            filename="{name}-{version}.tar.gz",
        ),
        "composer": FetchSpec(
            hosts=frozenset({"repo.packagist.org", "api.github.com", "codeload.github.com"}),
            latest_url="https://repo.packagist.org/p2/{name}.json",
            latest=("packages", "{name}", 0, "version"),
            meta_url="https://repo.packagist.org/p2/{name}.json",
            url_path=("packages", "{name}", {"version": "{version}"}, "dist", "url"),
            url="",
            filename="{flat}-{version}.zip",
        ),
        "terraform": FetchSpec(
            hosts=frozenset({"registry.terraform.io", "releases.hashicorp.com"}),
            meta_url="https://registry.terraform.io/v1/providers/{ns}/{nm}/{version}/download/linux/amd64",
            url_path=("download_url",),
            name_path=("filename",),
            name_prefix="{ns}__",
            digest=("shasum",),
            url="",
            filename="{nm}-{version}.zip",
        ),
        "ansible": FetchSpec(
            hosts=frozenset({"galaxy.ansible.com"}),
            latest_url="https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/index/{ns}/{nm}/",
            latest=("highest_version", "version"),
            meta_url="https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/index/{ns}/{nm}/versions/{version}/",
            url_path=("download_url",),
            digest=("artifact", "sha256"),
            url="",
            filename="{ns}-{nm}-{version}.tar.gz",
        ),
        "vscode": FetchSpec(
            hosts=frozenset({"open-vsx.org"}),
            latest_url="https://open-vsx.org/api/{ns}/{nm}",
            latest=("version",),
            meta_url="https://open-vsx.org/api/{ns}/{nm}/{version}",
            url_path=("files", "download"),
            url="",
            filename="{ns}.{nm}-{version}.vsix",
        ),
        "bazel": FetchSpec(
            hosts=frozenset(
                {
                    "bcr.bazel.build",
                    "github.com",
                    "codeload.github.com",
                    "objects.githubusercontent.com",
                }
            ),
            latest_url="https://bcr.bazel.build/modules/{enc}/metadata.json",
            latest=("versions", "last"),
            meta_url="https://bcr.bazel.build/modules/{enc}/{version}/source.json",
            url_path=("url",),
            digest=("integrity",),
            digest_algo="sri-sha256",
            url="",
            filename="{name}-{version}.tar.gz",
        ),
        "maven": FetchSpec(
            hosts=frozenset({"repo1.maven.org"}),
            split="colon",
            latest_url="https://repo1.maven.org/maven2/{group_path}/{artifact}/maven-metadata.xml",
            latest_regex=r"<release>([^<]{1,128})</release>",
            url="https://repo1.maven.org/maven2/{group_path}/{artifact}/{version}/{artifact}-{version}.jar",
            filename="{artifact}-{version}.jar",
        ),
        "gradle": FetchSpec(
            hosts=frozenset({"repo1.maven.org"}),
            split="colon",
            latest_url="https://repo1.maven.org/maven2/{group_path}/{artifact}/maven-metadata.xml",
            latest_regex=r"<release>([^<]{1,128})</release>",
            url="https://repo1.maven.org/maven2/{group_path}/{artifact}/{version}/{artifact}-{version}.jar",
            filename="{artifact}-{version}.jar",
        ),
        "hackage": FetchSpec(
            hosts=frozenset({"hackage.haskell.org"}),
            latest_url="https://hackage.haskell.org/package/{enc}/preferred",
            latest=("normal-version", 0),
            url="https://hackage.haskell.org/package/{enc}-{version}/{enc}-{version}.tar.gz",
            filename="{name}-{version}.tar.gz",
        ),
    }

    #: The ecosystems whose package is a GitHub repository at a tag.
    FROM_GITHUB: ClassVar[tuple[str, ...]] = (
        "actions",
        "swift",
        "nix",
        "julia",
        "conan",
        "cocoapods",
    )

    @classmethod
    def hosts(cls) -> frozenset[str]:
        return frozenset(h for spec in (*cls.SPECS.values(), cls.GITHUB) for h in spec.hosts)

    @classmethod
    def find(cls, ecosystem: str, package: str, get: Get) -> Found:
        """What to download for `package`, and the digest the registry published for it."""
        spec = cls.GITHUB if ecosystem in cls.FROM_GITHUB else cls.SPECS.get(ecosystem)
        if spec is None:
            raise IsolationError(f"no table fetcher is defined for {ecosystem!r}")
        values = cls._names(spec, package)
        if not values["version"]:
            values["version"] = cls._latest(spec, values, get)
        if not cls.VERSION.match(values["version"]):
            raise IsolationError(
                f"a version this fetcher will not build a URL from: {values['version']!r}"
            )
        document = None
        if spec.meta_regex:
            body = get(cls._fill(spec.meta_url, values)).decode("utf-8", "replace")
            hit = re.search(spec.meta_regex, body)
            if hit is None:
                raise IsolationError("the registry's answer names no checksum")
            values["digest"], values["d2"] = hit.group(1), hit.group(1)[:2]
        elif spec.meta_url:
            document = cls._document(get(cls._fill(spec.meta_url, values)))
        if spec.folder:
            return Found(
                cls._fill(spec.meta_url, values),
                cls._fill(spec.filename, values),
                None,
                spec.digest_algo,
                cls._members(document, spec),
            )
        url = (
            cls._fill(spec.url, values)
            if spec.url
            else spec.url_prefix + cls._text(cls._walk(document, spec.url_path, values))
        )
        name = cls._fill(spec.name_prefix, values) + (
            cls._text(cls._walk(document, spec.name_path, values))
            if spec.name_path
            else cls._fill(spec.filename, values)
        )
        digest = (
            values.get("digest")
            if spec.meta_regex
            else cls._walk(document, spec.digest, values)
            if spec.digest
            else None
        )
        return Found(url, name, digest if isinstance(digest, str) else None, spec.digest_algo)

    @classmethod
    def _members(cls, document: Any, spec: FetchSpec) -> tuple[tuple[str, str, str], ...]:
        if not isinstance(document, list) or not 0 < len(document) <= cls.MAX_MEMBERS:
            raise IsolationError("the registry lists no files for this package, or too many")
        members = []
        for item in document:
            if not isinstance(item, dict) or item.get("type") != "file":
                continue
            name, url, sha = item.get("name"), item.get("download_url"), item.get("sha")
            if not (isinstance(name, str) and isinstance(url, str) and isinstance(sha, str)):
                raise IsolationError("a file in the registry's listing lacks a name, URL or id")
            if not cls.MEMBER.match(name) or not cls.GIT_ID.match(sha):
                raise IsolationError(f"a file name or id this fetcher will not use: {name!r}")
            members.append((name, spec.url_prefix + url, sha))
        if not members:
            raise IsolationError("the package folder holds no files")
        return tuple(members)

    @classmethod
    def bundle(cls, found: Found, root: str, get: Get) -> bytes:
        """The folder's files as one gzip tar under `root/`, each checked against the git blob id the listing gave."""
        out = io.BytesIO()
        total = 0
        with tarfile.open(fileobj=out, mode="w:gz") as archive:
            for name, url, sha in found.members:
                data = get(url)
                total += len(data)
                header = b"blob %d\0" % len(data)
                blob = hashlib.sha1(header + data, usedforsecurity=False)
                if total > cls.MAX_BUNDLE or blob.hexdigest() != sha:
                    raise IsolationError(f"{name} does not match the id the registry listed for it")
                info = tarfile.TarInfo(f"{root}/{name}")
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        return out.getvalue()

    @classmethod
    def _names(cls, spec: FetchSpec, package: str) -> dict[str, str]:
        if spec.split == "colon":
            parts = package.split(":")
            if len(parts) not in (2, 3) or not all(parts):
                raise IsolationError(f"expected group:artifact[:version], got {package!r}")
            group, artifact = parts[0], parts[1]
            return {
                "name": f"{group}:{artifact}",
                "group_path": urllib.parse.quote(group, safe=".").replace(".", "/"),
                "artifact": urllib.parse.quote(artifact, safe=""),
                "version": parts[2] if len(parts) == 3 else "",
            }
        name, _, version = (
            package.rpartition("@") if "@" in package.lstrip("@") else (package, "", "")
        )
        first = name.split("/")
        namespace, rest = (
            (first[0], first[-1])
            if "/" in name
            else (name.partition(".")[0], name.partition(".")[2])
        )
        bang = re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), name)
        return {
            "name": name,
            "enc": urllib.parse.quote(name, safe=""),
            "lower": name.lower(),
            "bang": urllib.parse.quote(bang, safe="/!"),
            "path": urllib.parse.quote(name, safe="/"),
            "last": name.rsplit("/", 1)[-1],
            "flat": name.replace("/", "-"),
            "ns": urllib.parse.quote(namespace, safe=""),
            "nm": urllib.parse.quote(rest, safe=""),
            "version": version,
        }

    @classmethod
    def _fill(cls, template: str, values: dict[str, str]) -> str:
        return template.format(**values)

    @classmethod
    def _document(cls, body: bytes) -> Any:
        try:
            return json.loads(body)
        except ValueError as exc:
            raise IsolationError("the registry's answer is not JSON") from exc

    @classmethod
    def _latest(cls, spec: FetchSpec, values: dict[str, str], get: Get) -> str:
        if not spec.latest_url:
            raise IsolationError("this ecosystem needs a version: name@version")
        body = get(cls._fill(spec.latest_url, values))
        if spec.latest_regex:
            found = re.search(spec.latest_regex, body.decode("utf-8", "replace"))
            if found is None:
                raise IsolationError("the registry names no latest version")
            return found.group(1)
        return cls._text(cls._walk(cls._document(body), spec.latest, values))

    @classmethod
    def _text(cls, value: Any) -> str:
        if not isinstance(value, str) or not value:
            raise IsolationError("the registry's answer lacks the field this fetcher reads")
        return value

    @classmethod
    def _walk(cls, node: Any, path: Path, values: dict[str, str]) -> Any:
        for step in path:
            if isinstance(step, dict):
                wanted = {k: cls._fill(v, values) for k, v in step.items()}
                node = next(
                    (
                        item
                        for item in node
                        if isinstance(item, dict)
                        and all(item.get(k) == v for k, v in wanted.items())
                    ),
                    None,
                )
            elif step == "last":
                node = node[-1] if isinstance(node, list) and node else None
            elif step == "last_stable":
                stable = (
                    [v for v in node if isinstance(v, str) and "-" not in v]
                    if isinstance(node, list)
                    else []
                )
                node = stable[-1] if stable else None
            elif isinstance(step, int):
                node = node[step] if isinstance(node, list) and len(node) > step else None
            elif isinstance(node, dict):
                node = node.get(cls._fill(step, values) if isinstance(step, str) else step)
            else:
                node = None
            if node is None:
                raise IsolationError("the registry's answer lacks the field this fetcher reads")
        return node


__all__: Final = ["FetchSpec", "FetchTable", "Found"]
