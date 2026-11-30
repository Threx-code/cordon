"""Generates `docs/07-ECOSYSTEMS.md` from the ecosystems that actually ship.

"Which package managers do you read?" is the first question anyone asks a
supply-chain scanner, and this project answered it nowhere: the README never
named one, and the only enumeration was prose in `docs/01-ARCHITECTURE.md` that
stopped six ecosystems short of what the code registers.

Generated for the same reason `tests/kits/matrix.py` is. A hand-kept support table is
a claim about coverage, and a claim about coverage that nothing checks is the
failure this scanner exists to report in other people's pipelines.
`tests/unit/ecosystems/test_ecosystem_matrix.py` fails when the file on disk disagrees.

Run it after adding an ecosystem, a manifest shape or an advisory feed:

    python tests/kits/ecosystems.py > docs/07-ECOSYSTEMS.md
"""

from __future__ import annotations

from cordon_scanner.detect.supply.provenance import SUPPORTED_ECOSYSTEMS as PROVENANCE_ECOSYSTEMS
from cordon_scanner.detect.supply.registries.detector import REGISTRY_ECOSYSTEMS
from cordon_scanner.ecosystems.registry import EcosystemRegistry
from cordon_scanner.intel.advisories.advisories import AdvisoryDatabase
from cordon_scanner.intel.advisories.nvd import ECOSYSTEMS as NVD_ECOSYSTEMS
from cordon_scanner.intel.advisories.shipped import ShippedAdvisories
from cordon_scanner.intel.advisories.upstream_advisories import SUPPORTED as UPSTREAM_ECOSYSTEMS
from cordon_scanner.intel.registries.popular import PackageIntel
from cordon_scanner.intel.registries.real import RealPackages

HEADER = """# Ecosystems

Every package ecosystem Cordon reads, the files it reads for each, and which
checks that ecosystem gets. Generated from the shipped code -- the manifest and
lockfile patterns are the ones the walker actually matches, and the capability
columns are read from the data and detectors that actually ship.

Regenerate after adding an ecosystem or a feed:

```bash
python tests/kits/ecosystems.py > docs/07-ECOSYSTEMS.md
```

## How to read the columns

```
  MANIFESTS      what a project declares: ranges, no resolved versions
  LOCKFILES      what a project resolved: exact versions, usually hashes
  ADVISORIES     known-malicious and known-vulnerable matching: `yes` from the bundled OSV
                 data, offline; `NVD` from NVD's bundled records, offline, once a package
                 is tied to a CPE product; `upstream` with --online, through the repository,
                 module or archive the package was built from (docs/05-COVERAGE-MATRIX.md)
  TYPOSQUAT      name-similarity checks against that ecosystem's popular set
  REGISTRY       --online only: withdrawal, version distance, hash agreement
  PROVENANCE     --online only: attestation presence, and its verification
  ALLOWLIST      how many package names of that ecosystem are bundled as known to exist: a
                 name on it is never reported as a typosquat of another
```

A dependency whose ecosystem has no advisory feed still gets everything else --
the graph, typosquat and confusion checks, lockfile integrity, licences, install
hooks. What it cannot get is a vulnerability match, and a scan that includes one
says so through `OPERATIONAL.ADVISORY.NO_FEED.001` rather than reporting a clean
result that was never checked.

"""

FOOTER = """
## What is not here

- **Operating-system packages as an ecosystem of a project.** They are read
  where they are installed: `scan image.tar` reads the dpkg, apk, RPM, pacman and
  portage databases inside a saved image, and `scan --host /` reads them on a
  machine (tutorial 23), each matched against distribution advisories.
- **An ecosystem's own resolver.** Nothing here runs `npm install`, `pip
  download` or `conan install` to find out what a range resolves to -- see
  constraint C4 in `docs/01-ARCHITECTURE.md`. A range stays a range, and the
  checks that need an exact version skip it rather than guess.
"""


class EcosystemsPage:
    """The ecosystem coverage page, rendered from what ships."""

    @staticmethod
    def _yes(value: bool) -> str:
        return "yes" if value else "--"

    @staticmethod
    def _advisories(database: AdvisoryDatabase, ecosystem_id: str) -> str:
        """`yes` for a bundled OSV feed; `NVD` where NVD's bundled records match it offline;
        `upstream` where `--online` matches it through what it was built from."""
        if database.covers(ecosystem_id):
            return "yes"
        sources = [
            *(["NVD"] if ecosystem_id in NVD_ECOSYSTEMS else []),
            *(["upstream"] if ecosystem_id in UPSTREAM_ECOSYSTEMS else []),
        ]
        return ", ".join(sources) or "--"

    @staticmethod
    def rows() -> list[tuple[str, ...]]:
        """One row per registered ecosystem, in the order the registry holds them."""
        database = ShippedAdvisories.database()
        collected: list[tuple[str, ...]] = []
        for ecosystem_id in sorted(EcosystemRegistry.BY_ID):
            ecosystem = EcosystemRegistry.get(ecosystem_id)
            if ecosystem is None:  # pragma: no cover - registry cannot hold a None
                continue
            manifests = (
                ", ".join(f"`{EcosystemsPage._basename(g)}`" for g in ecosystem.manifest_globs)
                or "--"
            )
            lockfiles = (
                ", ".join(f"`{EcosystemsPage._basename(g)}`" for g in ecosystem.lockfile_globs)
                or "--"
            )
            collected.append(
                (
                    f"`{ecosystem_id}`",
                    manifests,
                    lockfiles,
                    EcosystemsPage._advisories(database, ecosystem_id),
                    EcosystemsPage._yes(bool(PackageIntel.POPULAR_PACKAGES.get(ecosystem_id))),
                    EcosystemsPage._yes(ecosystem_id in REGISTRY_ECOSYSTEMS),
                    EcosystemsPage._yes(ecosystem_id in PROVENANCE_ECOSYSTEMS),
                    f"{len(RealPackages.real_packages(ecosystem_id)):,}",
                )
            )
        return collected

    @staticmethod
    def _basename(glob: str) -> str:
        """`**/package.json` reads as `package.json` in a table."""
        return glob.removeprefix("**/")

    @staticmethod
    def render() -> str:
        header = (
            "| Ecosystem | Manifests | Lockfiles | Advisories | Typosquat | "
            "Registry | Provenance | Allowlist |"
        )
        divider = "|---|---|---|---|---|---|---|---|"
        body = "\n".join("| " + " | ".join(row) + " |" for row in EcosystemsPage.rows())
        return f"{HEADER}{header}\n{divider}\n{body}\n{FOOTER}"


if __name__ == "__main__":
    print(EcosystemsPage.render(), end="")
