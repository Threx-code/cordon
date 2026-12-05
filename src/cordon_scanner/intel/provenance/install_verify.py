"""Whether Cordon's own installation is the one its release built (release item 75, note 75).

Cordon checks that its data is genuine -- the shipped advisory digests, the feed's signatures, the
cache's local seal -- but a modified `site-packages/cordon_scanner` (a poisoned CI image, a tampered
wheel cache, a dependency confusion on an internal mirror) would scan on and report clean. This reads
the installation against the wheel's own manifest, the dist-info `RECORD`:

```
  RECORD ──► every listed file: present, its size and sha256 as recorded
        │     a .py or .so inside the package that RECORD does not list: reported
        │     a .pth in site-packages that no installed distribution lists: reported
        ▼
  CONSISTENT (every file as recorded) / MODIFIED (the files, by name) / UNVERIFIED (why)
```

Offline this is never "verified": whoever can edit Cordon's files can edit its RECORD too. Only the
online step (`release_check`) ties the RECORD to the release workflow's signature, and only that is
reported as verified. The strong form runs this from a separate, trusted copy against `--target`.
"""

from __future__ import annotations

import base64
import contextlib
import csv
import hashlib
import io
from dataclasses import dataclass, field
from enum import Enum
from importlib import metadata
from pathlib import Path
from typing import Final

DISTRIBUTION: Final = "cordon-scanner"
PACKAGES: Final = ("cordon_scanner", "cordon_sandbox")
"""The import packages the wheel installs: a file inside one that RECORD does not list was added."""

_CODE_SUFFIXES: Final = (".py", ".pyc", ".so", ".pyd", ".dylib", ".dll")
_READ: Final = 1 << 20


class InstallState(Enum):
    VERIFIED = "verified"
    CONSISTENT = "consistent with its own RECORD"
    MODIFIED = "modified"
    UNVERIFIED = "unverified"


@dataclass(frozen=True)
class InstallReport:
    """What the installation check found. `problems` names each file that differs, and why."""

    state: InstallState
    version: str = ""
    root: str = ""
    checked: int = 0
    problems: tuple[str, ...] = ()
    reason: str = ""
    record: tuple[tuple[str, str, int], ...] = field(default=(), repr=False)

    def as_dict(self) -> dict[str, object]:
        return {
            "state": self.state.value,
            "version": self.version,
            "root": self.root,
            "checked": self.checked,
            "problems": list(self.problems),
            "reason": self.reason,
        }


class InstallRecord:
    """The installed distribution's RECORD, read and checked against the files on disk."""

    @staticmethod
    def find(target: Path | None) -> metadata.Distribution | None:
        """The cordon-scanner distribution installed in `target` (a site-packages directory), or the
        running one's when `target` is None."""
        if target is None:
            try:
                return metadata.distribution(DISTRIBUTION)
            except metadata.PackageNotFoundError:
                return None
        for found in metadata.distributions(path=[str(target)]):
            if (found.metadata["Name"] or "").lower().replace("_", "-") == DISTRIBUTION:
                return found
        return None

    @staticmethod
    def parse(text: str) -> list[tuple[str, str, int]] | None:
        """RECORD's rows as (path, sha256 hex, size); the RECORD itself and .pyc rows carry no hash and
        are kept with an empty one. None when a row is malformed: a RECORD that does not parse is not
        evidence of anything."""
        rows: list[tuple[str, str, int]] = []
        for row in csv.reader(io.StringIO(text)):
            if not row:
                continue
            if len(row) != 3:
                return None
            path, digest, size = row
            if not digest:
                rows.append((path, "", -1))
                continue
            algorithm, _, encoded = digest.partition("=")
            if algorithm != "sha256" or not encoded or not size.isdigit():
                return None
            try:
                raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
            except ValueError:
                return None
            rows.append((path, raw.hex(), int(size)))
        return rows

    @staticmethod
    def _digest(path: Path) -> tuple[str, int]:
        hasher = hashlib.sha256()
        size = 0
        with path.open("rb") as handle:
            while chunk := handle.read(_READ):
                hasher.update(chunk)
                size += len(chunk)
        return hasher.hexdigest(), size

    @classmethod
    def check(cls, target: Path | None = None) -> InstallReport:
        """Every RECORD row against the file on disk, and every code file RECORD does not list."""
        dist = cls.find(target)
        if dist is None:
            return InstallReport(
                InstallState.UNVERIFIED, reason="no cordon-scanner distribution is installed there"
            )
        version = dist.version or ""
        text = dist.read_text("RECORD")
        if text is None:
            return InstallReport(
                InstallState.UNVERIFIED,
                version=version,
                reason="the installation has no RECORD (not a wheel install, or an editable one)",
            )
        rows = cls.parse(text)
        if rows is None:
            return InstallReport(
                InstallState.MODIFIED,
                version=version,
                problems=("RECORD: a row does not parse",),
            )
        root = Path(str(dist.locate_file("")))
        problems: list[str] = []
        unchecked: list[str] = []
        listed: set[str] = set()
        checked = 0
        for path, digest, size in rows:
            listed.add(path)
            if not digest:
                continue
            on_disk = root / path
            if not on_disk.is_file() or on_disk.is_symlink():
                if path.startswith("../"):
                    # A console script, outside site-packages: where the installer put it is not
                    # where the RECORD's relative path leads for a --target or relocated install.
                    # Checked where it is found; never passed silently where it is not.
                    unchecked.append(path)
                else:
                    problems.append(f"{path}: missing")
                continue
            found, length = cls._digest(on_disk)
            checked += 1
            if length != size or found != digest:
                problems.append(f"{path}: changed")
        problems.extend(cls._unlisted(root, listed))
        return InstallReport(
            InstallState.MODIFIED if problems else InstallState.CONSISTENT,
            version=version,
            root=str(root),
            checked=checked,
            problems=tuple(problems),
            reason=(
                "not found where RECORD places them, so not checked: " + ", ".join(unchecked)
                if unchecked
                else ""
            ),
            record=tuple(rows),
        )

    #: Run in a child: `marshal` is not safe against crafted input, and the cache is the attacker's
    #: to write. Code objects compare without their file name, so a cache compiled where the
    #: installation was built still matches its source read from anywhere (`--target`).
    _CHILD: Final = (
        "import json, marshal, sys\n"
        "bad = []\n"
        "for cached, source in json.load(sys.stdin):\n"
        "    try:\n"
        "        body = open(cached, 'rb').read()[16:]\n"
        "        code = compile(open(source, 'rb').read(), source, 'exec', dont_inherit=True)\n"
        "        if marshal.loads(body) != code:\n"
        "            bad.append(cached)\n"
        "    except Exception:\n"
        "        bad.append(cached)\n"
        "print(json.dumps(bad))\n"
    )

    @classmethod
    def _stale_caches(cls, caches: list[tuple[Path, Path]]) -> set[Path] | None:
        """The caches whose code is not their source's, checked in an isolated child; None when the
        child could not answer (it crashed or ran out of time): every cache is then unchecked."""
        import json
        import subprocess
        import sys

        if not caches:
            return set()
        try:
            done = subprocess.run(  # noqa: S603  (fixed argv: this interpreter, a constant script)
                [sys.executable, "-I", "-S", "-c", cls._CHILD],
                input=json.dumps([[str(c), str(s)] for c, s in caches]),
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
            if done.returncode != 0:
                return None
            return {Path(p) for p in json.loads(done.stdout)}
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return None

    @staticmethod
    def _this_interpreters_cache(cached: Path) -> Path | None:
        """The source a `__pycache__/<name>.<tag>.pyc` of this interpreter compiles; None for another
        interpreter's cache, which this one never runs."""
        import importlib.util
        import sys

        tag = sys.implementation.cache_tag
        if not tag or not cached.name.endswith(f".{tag}.pyc"):
            return None
        try:
            return Path(importlib.util.source_from_cache(str(cached)))
        except ValueError:
            return None

    @staticmethod
    def _unlisted(root: Path, listed: set[str]) -> list[str]:
        """Code files inside Cordon's packages that RECORD does not list, and .pth files in the
        site-packages directory that no installed distribution lists (a .pth runs at every start)."""
        out: list[str] = []
        caches: list[tuple[Path, Path]] = []
        for package in PACKAGES:
            base = root / package
            if not base.is_dir():
                continue
            for file in sorted(base.rglob("*")):
                relative = file.relative_to(root).as_posix()
                if "__pycache__" in file.parts:
                    # Written at install, so never in RECORD; but this interpreter runs a cached
                    # .pyc instead of its source when the header matches, so its code must be the
                    # source's own.
                    source = (
                        InstallRecord._this_interpreters_cache(file) if file.is_file() else None
                    )
                    if source is not None:
                        caches.append((file, source))
                    continue
                if file.is_file() and file.suffix in _CODE_SUFFIXES and relative not in listed:
                    out.append(f"{relative}: not in RECORD")
        stale = InstallRecord._stale_caches(caches)
        if stale is None:
            out.extend(
                f"{c.relative_to(root).as_posix()}: compiled cache could not be checked"
                for c, _ in caches
            )
        else:
            out.extend(
                f"{c.relative_to(root).as_posix()}: compiled cache differs from its source"
                for c in sorted(stale)
            )
        owned: set[str] = set()
        for other in metadata.distributions(path=[str(root)]):
            for entry in other.files or ():
                owned.add(entry.as_posix())
        for pth in sorted(root.glob("*.pth")):
            if pth.name not in owned:
                out.append(f"{pth.name}: a .pth no installed distribution lists")
        return out


class ReleaseCheck:
    """The online step: the PEP 740 provenance of this exact wheel, verified with Cordon's own Sigstore
    code against the trust root it ships, then the attested wheel's RECORD against the installed one.

    The identity is the certificate's, never PyPI's unsigned publisher block: issued to GitHub Actions
    for cordonscan/cordon (`SigstoreVerification`), by release.yml at the tag of the installed version
    (Fulcio's Build Signer URI), so a genuine signature from another workflow or release does not pass.
    """

    REPOSITORY: Final = ("github.com", "cordonscan", "cordon")
    SIGNER: Final = "https://github.com/cordonscan/cordon/.github/workflows/release.yml@refs/tags/v"
    #: Releases before 0.8.0 were built while the repository belonged to its first owner, and their
    #: certificates name that repository. Each release is checked against the identity it was
    #: built under, and no other: a 0.8.0 wheel signed under the old name is refused.
    FIRST_REPOSITORY: Final = ("github.com", "Threx-code", "cordon")
    FIRST_SIGNER: Final = (
        "https://github.com/Threx-code/cordon/.github/workflows/release.yml@refs/tags/v"
    )
    FIRST_OWNER_UNTIL: Final = (0, 8)

    @classmethod
    def identity(cls, version: str) -> tuple[tuple[str, str, str], str]:
        """(the repository, the signer prefix) a release of `version` was built under."""
        parts: list[int] = []
        for piece in version.split(".")[:2]:
            digits = "".join(ch for ch in piece if ch.isdigit())
            parts.append(int(digits) if digits else 0)
        if tuple(parts) < cls.FIRST_OWNER_UNTIL:
            return cls.FIRST_REPOSITORY, cls.FIRST_SIGNER
        return cls.REPOSITORY, cls.SIGNER

    SIGNER_URI_OID: Final = "1.3.6.1.4.1.57264.1.9"
    HOSTS: Final = frozenset({"pypi.org", "files.pythonhosted.org"})
    #: What an installer writes beside a wheel's own files, so absent from the wheel's RECORD: its own
    #: metadata, compiled caches (each checked against its source offline) and console scripts.
    _INSTALLER_WRITTEN: Final = ("INSTALLER", "REQUESTED", "direct_url.json", "RECORD")

    @classmethod
    def provenance_refusal(cls, provenance: object, wheel_sha256: str, version: str) -> str | None:
        """None when an attestation in `provenance` (PyPI's integrity response) is signed by the
        release workflow at v<version> for exactly this wheel; otherwise why not."""
        from cordon_scanner.intel.provenance.attest import (
            AttestationDocuments,
            Outcome,
            SigstoreVerification,
        )
        from cordon_scanner.intel.provenance.sigstore_bundle import (
            BundleError,
            BundleVerifier,
            Rejected,
        )

        bundles = AttestationDocuments.extract_bundles(
            "pypi", provenance if isinstance(provenance, dict) else None
        )
        if not bundles:
            return "the provenance holds no attestation Cordon can read"
        why = ""
        repository, signer_prefix = cls.identity(version)
        for bundle in bundles:
            result = SigstoreVerification.verify(
                bundle, digest_hex=wheel_sha256, algorithm="sha256", source_repo=repository
            )
            if result.outcome is not Outcome.VERIFIED:
                why = result.detail
                continue
            try:
                verified = BundleVerifier().verify(
                    bundle, digest_hex=wheel_sha256, algorithm="sha256"
                )
            except (BundleError, Rejected) as exc:
                why = str(exc)
                continue
            certificate = verified.certificate
            signer = (
                certificate.extension_text(cls.SIGNER_URI_OID, der_string=True)
                if certificate is not None
                else None
            )
            if signer != signer_prefix + version:
                why = f"signed by {signer!r}, not release.yml at v{version}"
                continue
            return None
        return why or "no attestation verified"

    @classmethod
    def record_differences(
        cls, wheel_record: str, installed: tuple[tuple[str, str, int], ...]
    ) -> list[str]:
        """Each way the installed RECORD departs from the attested wheel's: a wheel file installed with
        another digest or not at all, and an installed row the wheel has no reason to leave."""
        rows = InstallRecord.parse(wheel_record)
        if rows is None:
            return ["the attested wheel's RECORD does not parse"]
        expected = {path: (digest, size) for path, digest, size in rows if digest}
        have = {path: (digest, size) for path, digest, size in installed}
        out = [
            f"{path}: not as the release built it"
            for path, want in sorted(expected.items())
            if have.get(path) != want
        ]
        for path in sorted(set(have) - set(expected) - {p for p, _, _ in rows}):
            installer = (
                path.rsplit("/", 1)[-1] in cls._INSTALLER_WRITTEN
                or "/__pycache__/" in f"/{path}"
                or path.startswith("../")
            )
            if not installer:
                out.append(f"{path}: installed, but not in the release's wheel")
        return out

    @staticmethod
    def wheel_record(wheel: bytes, dist_info: str) -> str | None:
        """The RECORD inside a wheel's bytes, or None."""
        import zipfile

        try:
            with zipfile.ZipFile(io.BytesIO(wheel)) as archive:
                return archive.read(f"{dist_info}/RECORD").decode("utf-8")
        except (KeyError, OSError, UnicodeDecodeError, zipfile.BadZipFile):
            return None

    @classmethod
    def wheel_name(cls, target: Path | None) -> tuple[str, str] | None:
        """The installed wheel's filename and dist-info directory, from its WHEEL tags."""
        dist = InstallRecord.find(target)
        if dist is None or not dist.version:
            return None
        tags = [
            line.split(":", 1)[1].strip()
            for line in (dist.read_text("WHEEL") or "").splitlines()
            if line.startswith("Tag:")
        ]
        if len(tags) != 1:
            return None
        stem = f"cordon_scanner-{dist.version}"
        return f"{stem}-{tags[0]}.whl", f"{stem}.dist-info"

    @classmethod
    def fetch(cls, url: str, *, accept: str = "application/json") -> bytes:
        """GET a URL on PyPI's own hosts only, through the registry client (HTTPS, no redirects
        followed, retries, a 48 MiB bound); raises OSError for any other host or a failure."""
        import urllib.parse

        from cordon_scanner.intel.registries.registry_http import RegistryHttp
        from cordon_scanner.intel.registries.registry_request import RegistryError

        host = urllib.parse.urlsplit(url).hostname or ""
        if not url.startswith("https://") or host not in cls.HOSTS:
            raise OSError(f"refusing to fetch from {host or url}")
        try:
            return RegistryHttp.get(url, accept=accept)
        except RegistryError as exc:
            raise OSError(str(exc)) from exc

    @classmethod
    def check(
        cls,
        offline: InstallReport,
        target: Path | None,
        *,
        provenance: object | None = None,
        wheel: bytes | None = None,
    ) -> InstallReport:
        """VERIFIED only when the installation is consistent with its RECORD, the provenance is the
        release workflow's for this exact wheel, and the wheel's RECORD is what is installed. Without
        `provenance`/`wheel` given, both are fetched from PyPI."""
        import json
        from dataclasses import replace

        if offline.state is not InstallState.CONSISTENT:
            return offline
        named = cls.wheel_name(target)
        if named is None:
            return replace(
                offline,
                state=InstallState.UNVERIFIED,
                reason="the installed wheel's name is unknown",
            )
        filename, dist_info = named
        version = offline.version
        try:
            if provenance is None:
                provenance = json.loads(
                    cls.fetch(
                        f"https://pypi.org/integrity/cordon-scanner/{version}/{filename}/provenance",
                        accept="application/vnd.pypi.integrity.v1+json",
                    )
                )
            if wheel is None:
                listing = json.loads(
                    cls.fetch(f"https://pypi.org/pypi/cordon-scanner/{version}/json")
                )
                url = next(
                    (f["url"] for f in listing.get("urls", []) if f.get("filename") == filename),
                    None,
                )
                if url is None:
                    return replace(
                        offline,
                        state=InstallState.UNVERIFIED,
                        reason=f"PyPI does not serve {filename}",
                    )
                wheel = cls.fetch(url, accept="application/octet-stream")
        except (OSError, ValueError) as exc:
            return replace(offline, state=InstallState.UNVERIFIED, reason=f"could not fetch: {exc}")
        digest = hashlib.sha256(wheel).hexdigest()
        refusal = cls.provenance_refusal(provenance, digest, version)
        if refusal is not None:
            return replace(offline, state=InstallState.UNVERIFIED, reason=refusal)
        record = cls.wheel_record(wheel, dist_info)
        if record is None:
            return replace(
                offline,
                state=InstallState.UNVERIFIED,
                reason="the attested wheel has no readable RECORD",
            )
        differences = cls.record_differences(record, offline.record)
        if differences:
            return replace(offline, state=InstallState.MODIFIED, problems=tuple(differences))
        signed = f"signed by release.yml at v{version}"
        return replace(
            offline,
            state=InstallState.VERIFIED,
            reason=f"{signed}; {offline.reason}" if offline.reason else signed,
        )


class VerifiedRecord:
    """What a scan says about the installation: only what `verify` found, sealed in this install's key
    directory (`StatePaths.key_dir`, which no environment variable moves), and only while the version
    and the location it verified are the ones running. A scan never claims a check it did not do."""

    LABEL: Final = "install-verified"
    NAME: Final = "install-verified.json"

    @classmethod
    def path(cls) -> Path:
        from cordon_scanner.foundation.paths import StatePaths

        return StatePaths.key_dir() / cls.NAME

    @classmethod
    def write(cls, report: InstallReport, at: str) -> None:
        """Seal a VERIFIED result; any other result removes an earlier record."""
        import json

        from cordon_scanner.foundation.files.seal import LocalSeal

        target = cls.path()
        if report.state is not InstallState.VERIFIED:
            with contextlib.suppress(OSError):
                target.unlink()
            return
        document = {
            "version": report.version,
            "root": report.root,
            "reason": report.reason,
            "at": at,
        }
        with contextlib.suppress(OSError):
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps(LocalSeal.sealed(cls.LABEL, document)), encoding="utf-8")

    @classmethod
    def line(cls) -> str | None:
        """'installation verified at <time> (...)', or None: no record, a seal that does not hold, or
        a version or location other than the running installation's."""
        import json

        from cordon_scanner.foundation.files.seal import LocalSeal

        try:
            document = json.loads(cls.path().read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not LocalSeal.valid(cls.LABEL, document):
            return None
        dist = InstallRecord.find(None)
        if dist is None or document.get("version") != dist.version:
            return None
        if document.get("root") != str(Path(str(dist.locate_file("")))):
            return None
        return f"installation verified at {document.get('at')} ({document.get('reason')})"


__all__ = [
    "DISTRIBUTION",
    "InstallRecord",
    "InstallReport",
    "InstallState",
    "ReleaseCheck",
    "VerifiedRecord",
]
