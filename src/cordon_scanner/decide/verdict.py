"""One decision for a scanned package: block or hold -- learned, with a floor it cannot move.

Each rule reports what it sees in one file. Whether a package should fail a build is a different
question, and answering it rule by rule meant any one of 1,400 rules could block alone: measured on
the 234,509-unit benign corpus, single findings blocked 1-7% of most ecosystems while a lot of real
malware also showed only one (review 98). What separates the two is the combination -- which rules,
how strong, where they fired, in what kind of package -- and that is learned on one half of the
data and measured on the other.

```
  findings ──► per rule / family / place / category: strongest severity and count ┐
  package  ──► size, files, hook, dependencies, what it claims and can do          ├─► trees
              (not the cosmetic facts an attacker adds for free: README, licence,  ┘     │
               tests, changelog, repository, description)                     p(malicious)
       │                                                                                 │
       ▼                                                                                 ▼
  floor: known-malware intel, and MALWARE.* rules that never fired on a benign unit,
         are never re-graded
  p >= block of its area (skill, MCP server, npm, PyPI, Open VSX, any other package)
         -> what trips the gate still blocks, and the verdict itself blocks
  p <  block -> every other code finding is held at MEDIUM, suspicious (a warning)
```

The trees are monotone in every finding: a stronger or an extra finding never lowers the score.
Each area's line is set so its own benign units are blocked at most at the shipped share, counted
against every unit of that ecosystem in the corpus (`bench/model/verdict_train.py`).

Without the model file nothing is re-graded; the features are still computed and reported, which is
how the training data is made by the same code that scores it.
"""

from __future__ import annotations

import array
import functools
import gzip
import json
import math
import re
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, ClassVar, Final

from cordon_scanner.decide.feature_schema import FeatureFold, FeatureRecord, FeatureSchema
from cordon_scanner.decide.verdict_features import VerdictFeatures
from cordon_scanner.foundation.models import Category, Confidence, Finding, Severity
from cordon_scanner.foundation.paths import PackagePaths
from cordon_scanner.intel.malware.feed_models import FeedModels

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

MODEL_PATH: Final = PackagePaths.data("detect") / "verdict.json.gz"
#: A model of the PyPI package area's own, fitted on the package-wide code features (0.8.0): a
#: PyPI package answers to it where it ships; every other area keeps `MODEL_PATH`'s model.
PYPI_MODEL_PATH: Final = PackagePaths.data("detect") / "verdict-pypi.json.gz"

_CODE_SUFFIXES: Final = (
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".py",
    ".rb",
    ".php",
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".sh",
    ".ps1",
    ".lua",
    ".pl",
)
_INFRA: Final = ("SUSPECT.IAC.", "SUSPECT.K8S.", "SUSPECT.CFN.")


class VerdictModel:
    """Gradient-boosted trees shipped as data, evaluated here without a dependency.

    `detect/data/verdict.json.gz` (`bench/model/verdict_train.py`): the feature names in order, the
    trees, trees of its own for an area that needs them (`by_area`), a line per area, the floor,
    and a manifest of what it was trained and measured on.

    Format 3 is fitted on folded features (`FeatureFold`) and records the fold it was fitted at
    (`FeatureFold.stamp()`): it is loaded only at this tree's fold, and scored on folded features.
    Format 2, from before the fold, was fitted on the raw features and is scored on them.
    """

    FORMAT: ClassVar[int] = 3
    UNFOLDED: ClassVar[int] = 2

    @staticmethod
    @functools.cache
    def load(path: Path = MODEL_PATH) -> dict[str, Any] | None:
        """The model at `path`, or the signed feed's delivered copy of it when that loads (the same
        format and fold checks as the bundled one) and its `version` is fresher (`FeedModels`)."""
        bundled = VerdictModel._read(path)
        if bundled is None:
            return None
        delivered = FeedModels.delivered(path.name)
        if delivered is None:
            return bundled
        model = VerdictModel._read(delivered)
        if model is None:
            FeedModels.refuse(path.name, VerdictModel._why_unusable(delivered))
        elif not VerdictModel._complete(model):
            FeedModels.refuse(path.name, "incomplete")
        elif FeedModels.newer(model.get("version"), bundled.get("version")):
            FeedModels.accepted(path.name)
            return model
        else:
            versioned = FeedModels.versioned(model.get("version"))
            FeedModels.refuse(path.name, "not_fresher" if versioned else "unversioned")
        return bundled

    @staticmethod
    def _why_unusable(path: Path) -> str:
        """Why the model file at `path` cannot be scored with: it is a model of another feature schema or fold (`other_schema`) or it is not a model (`unreadable`)."""
        try:
            with gzip.open(path, "rt", encoding="utf-8") as handle:
                model: Any = json.load(handle)
        except (OSError, ValueError, EOFError):
            return "unreadable"
        if isinstance(model, dict) and "rules" in model and VerdictModel.undeclared(model):
            return "undeclared"
        return "other_schema" if isinstance(model, dict) else "unreadable"

    @staticmethod
    def _read(path: Path) -> dict[str, Any] | None:
        """The model file at `path` when it is one this tree can score with, else `None`."""
        try:
            with gzip.open(path, "rt", encoding="utf-8") as handle:
                model: Any = json.load(handle)
        except (OSError, ValueError, EOFError):
            return None
        if not isinstance(model, dict):
            return None
        if "rules" in model and VerdictModel.undeclared(model):
            return None  # a schema that declares its rule ids and reads another is not read
        if model.get("format") == VerdictModel.UNFOLDED:
            return model
        if (
            model.get("format") == VerdictModel.FORMAT
            and model.get("fold") == FeatureFold.version()
        ):
            return model
        return None

    @staticmethod
    def reads(model: dict[str, Any]) -> list[str]:
        """The rule ids the model reads: every `r:<rule>` feature of its own trees and of its sections (`by_area`, `registry`)."""
        sections = [
            model,
            *(model.get("by_area") or {}).values(),
            *([model["registry"]] if isinstance(model.get("registry"), dict) else []),
        ]
        names = {
            n
            for s in sections
            if isinstance(s, dict)
            for n in (s.get("features") or ())
            if isinstance(n, str)
        }
        return sorted({n[2:] for n in names if n.startswith("r:") and not n.endswith("#n")})

    @staticmethod
    def undeclared(model: dict[str, Any]) -> list[str]:
        """The rule ids the model reads and its schema does not declare (`rules`): every one of them when it declares none."""
        declared = model.get("rules")
        return [
            r
            for r in VerdictModel.reads(model)
            if not isinstance(declared, list) or r not in declared
        ]

    @staticmethod
    def _complete(model: dict[str, Any]) -> bool:
        """Whether the model holds every section a scan reads when it applies it: the features, the baseline, the trees, a block line for the fallback area and the floor.
        A model without them would end a scan that has findings in an error, so it is not used."""
        areas = model.get("areas")
        return (
            isinstance(model.get("features"), list)
            and isinstance(model.get("trees"), list)
            and isinstance(model.get("baseline"), (int, float))
            and isinstance(areas, dict)
            and Verdict.FALLBACK in areas
            and isinstance(model.get("floor"), list)
        )

    @staticmethod
    def inputs(model: dict[str, Any], features: dict[str, float]) -> dict[str, float]:
        """The features `model` and its sections (`by_area`, `registry`) are scored on: folded for a
        model fitted on folded features, raw for one fitted before the fold."""
        return (
            features
            if model.get("format") == VerdictModel.UNFOLDED
            else FeatureFold.apply(features)
        )

    @staticmethod
    def raw(model: dict[str, Any], features: dict[str, float]) -> float:
        """The trees' sum before the logistic: the log-odds, where one feature's part stays visible after the score has saturated."""
        # In single precision, as the trees were fitted: a value near a split would otherwise fall
        # on the other side of it.
        vector = array.array("f", [features.get(name, 0.0) for name in model["features"]])
        raw = float(model["baseline"])
        for tree in model["trees"]:
            node = 0
            while True:
                n = tree[node]
                if n["leaf"]:
                    raw += n["value"]
                    break
                x = vector[n["feature"]]
                node = (
                    n["left"]
                    if (x <= n["threshold"] if not math.isnan(x) else n["missing_left"])
                    else n["right"]
                )
        return raw

    @staticmethod
    def score(model: dict[str, Any], features: dict[str, float]) -> float:
        raw = VerdictModel.raw(model, features)
        return 1.0 / (1.0 + math.exp(-max(-60.0, min(60.0, raw))))

    @staticmethod
    def drivers(
        model: dict[str, Any], features: dict[str, float], names: Iterable[str], top: int = 5
    ) -> list[tuple[str, float]]:
        """The features among `names` that pushed the score up, strongest first: for each, how much the log-odds fall when it alone is taken away. Ties by name, so the order is the same on every run."""
        base = VerdictModel.raw(model, features)
        found = [
            (name, base - VerdictModel.raw(model, {**features, name: 0.0}))
            for name in names
            if features.get(name, 0.0) != 0.0
        ]
        return sorted(
            (item for item in found if item[1] > 0), key=lambda item: (-item[1], item[0])
        )[:top]


# A models update installed by the feed is read at the next load, not at the next start.
FeedModels.WATCHERS.append(VerdictModel.load.cache_clear)


class Verdict:
    FLOOR_CONFIDENCE: ClassVar[frozenset[Confidence]] = frozenset(
        {Confidence.HIGH, Confidence.CONFIRMED}
    )
    RULE: ClassVar[str] = VerdictFeatures.OWN_RULE
    #: The line every package without one of its own answers to: the strictest of them all.
    FALLBACK: ClassVar[str] = "package"

    #: A fraction of the model's block line, by area, that the package is held to; empty. MCP servers
    #: were held to 0.9 of the shared model's line until the MCP area was fitted on its own rows
    #: (reviews/mcp-98/20): its line is the out-of-fold score the legitimate MCP rows exceed at
    #: 0.05%, the operating point itself, so a scale on top would apply it twice. The six malicious
    #: units the 0.9 had gained stay blocked out of fold.
    LINE_SCALE: ClassVar[dict[str, float]] = {}

    @staticmethod
    def line(areas: dict[str, Any], area: str) -> float:
        """The score at which `area` blocks: the model's line for it, scaled by `LINE_SCALE`."""
        return float(areas.get(area, areas[Verdict.FALLBACK])) * Verdict.LINE_SCALE.get(area, 1.0)

    @staticmethod
    def model_refusals() -> dict[str, str] | None:
        """The delivered models a scan turned down and why, or None when it turned none down: what a scan's stats say about the models it did not use."""
        return FeedModels.refusals() or None

    #: Every ecosystem's verdict area: the line its packages answer to, as the shipped model names it. One
    #: table keyed by ecosystem id: four areas keep the names the model was fitted under (a crate, a Go
    #: module, an Ansible collection, a Composer package, an editor extension), so a refit can rename them
    #: here and nowhere else. MCP servers, agent skills and the fallback are areas too, but of no ecosystem.
    ECOSYSTEM_AREAS: ClassVar[Mapping[str, str]] = MappingProxyType(
        {
            "npm": "npm", "pypi": "pypi", "cargo": "crates", "gomod": "go", "ansible": "galaxy",
            "composer": "packagist", "vscode": "openvsx", "actions": "actions", "rubygems": "rubygems",
            "nuget": "nuget", "maven": "maven", "gradle": "gradle", "conda": "conda", "hex": "hex",
            "image": "image", "cran": "cran", "pub": "pub", "swift": "swift", "cocoapods": "cocoapods",
            "hackage": "hackage", "helm": "helm", "conan": "conan", "vcpkg": "vcpkg", "opam": "opam",
            "julia": "julia", "bazel": "bazel", "nix": "nix", "homebrew": "homebrew",
            "terraform": "terraform",
        }
    )  # fmt: skip

    _PYPI: ClassVar[re.Pattern[str]] = re.compile(r"^[^/]+/PKG-INFO$|^[^/]+\.dist-info/METADATA$")
    #: Each ecosystem's layout, read on the outermost archive only (a jar bundled in a Gradle
    #: repository is not a Maven release), measured on the benign corpus. Release
    #: formats first: a gem's `metadata.gz`, a crate's `Cargo.toml.orig`, a nupkg's `.nuspec`, a
    #: jar's manifest, a Go module zip, a conda package's `info/`, a Hex tarball, an Ansible
    #: collection's `FILES.json`, an image export. Then project layouts, one directory deep at most.
    #: Benign code of each carries different findings by nature, so each answers to its own line.
    _ECOSYSTEMS: ClassVar[tuple[tuple[str, re.Pattern[str]], ...]] = tuple(
        (name, re.compile(layout))
        for name, layout in (
            ("rubygems", r"^metadata\.gz$"),
            ("cargo", r"^[^/]+-\d[^/]*/Cargo\.toml\.orig$"),
            ("nuget", r"^[^/]+\.nuspec$"),
            ("maven", r"^META-INF/(?:MANIFEST\.MF$|maven/)"),
            ("gomod", r"^(?:[^/]+/)*[^/@]+@v\d[^/]*/"),
            ("conda", r"^info/index\.json$|^info-[^/]+\.tar\.zst$"),
            ("hex", r"^metadata\.config$"),
            ("ansible", r"^FILES\.json$"),
            ("image", r"^image-config/|^sha256:[0-9a-f]{64}$|^blobs/sha256/"),
            ("composer", r"^[^/]+/composer\.json$"),
            ("cran", r"^[^/]+/DESCRIPTION$"),
            ("pub", r"^(?:[^/]+/)?pubspec\.yaml$"),
            ("swift", r"^(?:[^/]+/)?Package\.swift$"),
            ("cocoapods", r"^(?:[^/]+/)?[^/]+\.podspec(?:\.json)?$"),
            ("hackage", r"^(?:[^/]+/)?[^/]+\.cabal$"),
            ("helm", r"^(?:[^/]+/)?Chart\.yaml$"),
            ("conan", r"^(?:[^/]+/)?conanfile\.py$"),
            ("vcpkg", r"^(?:[^/]+/)?(?:vcpkg\.json|portfile\.cmake)$"),
            ("opam", r"^(?:[^/]+/)?(?:[^/]+\.opam|opam|dune-project|_oasis|OMakeroot)$"),
            ("julia", r"^(?:[^/]+/)?(?:Julia)?Project\.toml$"),
            ("bazel", r"^(?:[^/]+/)?(?:MODULE\.bazel|WORKSPACE(?:\.bazel)?)$"),
            ("gradle", r"^(?:[^/]+/){0,2}(?:settings|build)\.gradle(?:\.kts)?$"),
            ("nix", r"^(?:[^/]+/)?(?:flake|default)\.nix$"),
            ("homebrew", r"^(?:[^/]+/)?(?:Formula|Casks)/(?:[^/]+/)*[^/]+\.rb$"),
            ("terraform", r"^(?:[^/]+/)?[^/]+\.tf$"),
        )
    )
    #: After skills: an npm tarball whose root folder is the package (`@types/*` use the name, not
    #: `package/`). Only a `.tgz` itself: a directory with a `package.json` in it is not a release.
    _NPM_NAMED_ROOT: ClassVar[re.Pattern[str]] = re.compile(r"^[^/]+/package\.json$")
    #: Last, after skills: nearly every repository has workflows.
    _ACTIONS: ClassVar[re.Pattern[str]] = re.compile(
        r"^(?:[^/]+/)?(?:action\.ya?ml|\.github/workflows/[^/]+\.ya?ml)$"
    )
    _MCP: ClassVar[re.Pattern[bytes]] = re.compile(
        rb"@modelcontextprotocol/sdk|[\"']mcp(?:\[cli\])?[>=<~\"' ]|fastmcp"
    )

    @staticmethod
    def floored(finding: Finding, floor: frozenset[str]) -> bool:
        """Never re-graded: anything that is not a code finding, known-malware intel, and the rules
        the model ships as malicious on their own (they fired on no benign unit of its training
        half, `bench/model/verdict_train.py`)."""
        if not VerdictFeatures.is_code(finding.rule_id):
            return True
        return finding.rule_id in floor and finding.confidence in Verdict.FLOOR_CONFIDENCE

    @staticmethod
    def area(
        names: Sequence[str],
        manifests: dict[str, bytes],
        package: dict[str, float],
        rules: dict[str, int],
    ) -> str:
        """Which line a package answers to: an agent skill, an MCP server, a package of a registry
        recognised by its layout (npm, PyPI, Open VSX, `_ECOSYSTEMS`, `_ACTIONS`), or any other.

        Benign skills, MCP servers and libraries of each registry carry different findings by
        nature, so each has its own line, set on its own benign units. Anything not recognised
        answers to the strictest line, so a wrong guess can only make the verdict more cautious.
        """
        if any(rule.startswith("SUSPECT.MCP.") for rule in rules) or any(
            Verdict._MCP.search(data) for data in manifests.values()
        ):
            return "mcp"
        # A registry package that also ships a skill is still judged as a package of its registry.
        # The outermost archive only: what is bundled inside it is not what it is.
        inner = [parts[-1] for parts in (n.split("!") for n in names) if len(parts) <= 2]
        if any(n in ("extension.vsixmanifest", "extension/package.json") for n in inner):
            return "openvsx"
        if "package/package.json" in inner:
            return "npm"
        if any(Verdict._PYPI.match(n) for n in inner):
            return "pypi"
        for ecosystem, layout in Verdict._ECOSYSTEMS:
            if any(layout.match(n) for n in inner):
                return Verdict.ECOSYSTEM_AREAS[ecosystem]
        if package.get("skill"):
            return "skill"
        if any(
            len(parts) == 2
            and parts[0].endswith(".tgz")
            and Verdict._NPM_NAMED_ROOT.match(parts[1])
            for parts in (n.split("!") for n in names)
        ):
            return "npm"
        if any(Verdict._ACTIONS.match(n) for n in inner):
            return "actions"
        return Verdict.FALLBACK

    #: Findings the verdict never lowers, whatever the content scores: a release held because its
    #: publisher changed or it lost provenance is read from the registry's history, and a hijacked
    #: release of a well-known package is exactly one whose content looks ordinary.
    STANDS: ClassVar[frozenset[str]] = frozenset({"SUSPECT.RELEASE.TAKEOVER_HOLD.001"})
    #: Findings the verdict never lowers where the file they are in runs at install time: a credential sent out by
    #: an install hook is the attack itself, and nothing else in the package can excuse it. Elsewhere in a package the
    #: rule is graded by the model as before (it fires on units the benign corpus holds, none of them in an install hook).
    STANDS_AT_INSTALL: ClassVar[frozenset[str]] = frozenset({"MALWARE.EXFIL.001"})

    @staticmethod
    def _lowers(
        rule_id: str,
        severity: Severity,
        confidence: Confidence,
        category: Category,
        *,
        score: float,
        block: float,
        liftable: bool,
        floor: frozenset[str],
        keep: frozenset[str],
        repository: bool = False,
        installed: bool = False,
    ) -> bool:
        """Whether the package verdict lowers this finding below the gate. The one lowering
        decision the scanner (`decide`) and the trainer (`bench/model/verdict_train.py`) both make,
        so what is measured is what ships. A finding is lowered only in a liftable area whose score
        clears the line, and never when it is kept as untrained (`keep`), floored, or is not a code
        finding already at or below a warning. In a repository scan (no published-package format)
        a MALICIOUS finding is never lowered: the model was fitted on packages, and a repository
        that also holds a `.mcp.json` is scored in area `mcp`."""
        if score >= block or not liftable:
            return False
        if repository and category is Category.MALICIOUS:
            return False
        if rule_id in keep or rule_id in Verdict.STANDS or not VerdictFeatures.is_code(rule_id):
            return False
        if installed and rule_id in Verdict.STANDS_AT_INSTALL:
            return False
        if rule_id in floor and confidence in Verdict.FLOOR_CONFIDENCE:
            return False
        return severity > Severity.MEDIUM or category is Category.MALICIOUS

    @staticmethod
    def decide(
        findings: list[Finding],
        paths_sizes: Sequence[tuple[str, int]],
        manifests: dict[str, bytes],
        sources: Sequence[tuple[str, bytes]] = (),
        profile: dict[str, float] | None = None,
        *,
        repository: bool = False,
        source_facts: Sequence[tuple[str, frozenset[str], frozenset[str]]] | None = None,
        install_paths: frozenset[str] = frozenset(),
    ) -> tuple[list[Finding], dict[str, Any]]:
        """Findings re-graded by the package verdict, and the verdict to report.

        `profile` is what the code that runs on its own can do (`Engine._capability_profile`),
        read as package facts beside the rest. `repository` is a scan of no published-package
        format, where a MALICIOUS finding is never lowered (`_lowers`)."""
        rules = VerdictFeatures.rules(findings)
        package = {
            **VerdictFeatures.package(paths_sizes, manifests, sources, source_facts=source_facts),
            **(profile or {}),
        }
        Verdict._skill_claim(package)
        area = Verdict.area([p for p, _ in paths_sizes], manifests, package, rules)
        # The one record the model reads, versioned (`decide/feature_schema`): every input a score
        # reads, so a score can be reproduced from it, and what a fit trains on.
        features = FeatureRecord.of(findings, package)
        summary: dict[str, Any] = {
            "rules": rules,
            "package": package,
            "area": area,
            "features": {"schema": FeatureSchema.current(), "values": features},
        }
        model = Verdict.model_for(area)
        if model is None:
            return findings, summary
        # The second review (`intel/registry_record.py`): where the registry's record of this
        # release was acquired, its own trees score the package -- content-free malware has no
        # finding for the content verdict to weigh. It may add a block, never lift one.
        scored = VerdictModel.inputs(model, features)
        registry = model.get("registry")
        reviewed = (
            registry is not None and package.get("reg_known") and area in registry.get("areas", {})
        )
        if not rules and not reviewed:
            return findings, summary
        # `reviewed` holds only with a registry section; said again so the type is known here.
        if reviewed and registry is not None:
            summary.update(
                registry_score=round(VerdictModel.score(registry, scored), 4),
                registry_block=float(registry["areas"][area]),
            )
        if not rules:
            return findings, summary
        if "scope" in model and area not in model["scope"]:
            # A model judges only the ecosystems it was trained and measured on; every other
            # package keeps its findings exactly as the rules graded them.
            return findings, summary
        # An area with trees of its own (agent skills read nothing like libraries) is scored by them.
        score = VerdictModel.score(model.get("by_area", {}).get(area, model), scored)
        areas = model["areas"]
        block = Verdict.line(areas, area)
        summary.update(score=round(score, 4), block=block, model=model.get("version", ""))
        # An area the model names in `evidence_areas` blocks on its score only beside a suspicious or
        # malicious finding at HIGH or above (a known-vulnerable dependency is not one): a score
        # carried by the kind of package alone, with no rule that saw anything, is not a reason to
        # fail a build there. Other areas (agent skills, whose malware often has no strong single
        # finding) keep the score-only block.
        if area in model.get("evidence_areas", ()):
            summary["evidence"] = any(
                f.severity >= Severity.HIGH
                and f.category in (Category.SUSPICIOUS, Category.MALICIOUS)
                and f.rule_id != VerdictFeatures.OWN_RULE
                for f in findings
            )
        if score >= block:
            summary["drivers"] = Verdict.explain(
                model.get("by_area", {}).get(area, model), scored, findings
            )
        # The model lowers a block only in an area it was trained to separate (`lift_areas`: the
        # allowlist of areas with enough training malware -- the shipped model lists `npm` and
        # `mcp`). Every other area -- `skill`, `package` and the fallback included -- is add-only: it
        # may add a block, never lift one (review 98, the G7 actions regression came from lifting an
        # untrained `package` row). An older model without the allowlist keeps the former denylist.
        out: list[Finding] = []
        Verdict._graded_findings(
            findings, score, block, Verdict.liftable(model, area), frozenset(model["floor"]),
            frozenset(model.get("keep", ())), area, out, repository=repository, install_paths=install_paths,
        )  # fmt: skip
        return out, summary

    @staticmethod
    def explain(
        model: dict[str, Any], scored: dict[str, float], findings: Sequence[Finding]
    ) -> dict[str, Any]:
        """What drove a block by the model, strongest first: the facts the model reads that pushed the log-odds up, each with the places in the package that hold it (path and line). A fact the scan cannot place (a package-wide capability) is named under `unlocated` and not among the listed ones, so every listed fact can be checked against the files."""
        names = [n for n in model["features"] if scored.get(n, 0.0) != 0.0 and not n.endswith("#n")]
        listed: list[dict[str, Any]] = []
        unlocated: list[str] = []
        for name, gain in VerdictModel.drivers(model, scored, names, top=len(names)):
            places = Verdict.places(name, findings)
            if not places:
                unlocated.append(name)
            elif len(listed) < Verdict.DRIVERS_LISTED:
                listed.append({"fact": name, "contribution": round(gain, 4), "locations": places})
        return {"facts": listed, "unlocated": unlocated[: Verdict.DRIVERS_LISTED]}

    DRIVERS_LISTED: ClassVar[int] = 5

    @staticmethod
    def places(name: str, findings: Sequence[Finding]) -> list[str]:
        """Where a model feature is in the package: the findings it was made from, as `path:line`, five at most."""
        kind, _, key = name.partition(":")
        if kind == "r":
            held = [f for f in findings if f.rule_id == key]
        elif kind == "fam":
            held = [f for f in findings if f.rule_id.rpartition(".")[0] == key]
        elif kind == "cat":
            held = [f for f in findings if f.category.value == key]
        elif name == "w:code":
            held = [f for f in findings if VerdictFeatures.is_code(f.rule_id)]
        elif name in ("gate", "max") and findings:
            top = (
                max(int(f.severity) for f in findings if VerdictFeatures.is_code(f.rule_id))
                if any(VerdictFeatures.is_code(f.rule_id) for f in findings)
                else None
            )
            held = [
                f
                for f in findings
                if top is not None and VerdictFeatures.is_code(f.rule_id) and int(f.severity) == top
            ]
        else:
            held = []
        return sorted({f"{f.location.path}:{f.location.line or 1}" for f in held})[:5]

    LIFT_AREAS_ALLOWED: ClassVar[frozenset[str]] = frozenset({"npm", "pypi"})
    """The only areas the model may lower a block in, whatever the model file lists (S6). MCP is add-only from 0.8.0 (mcp-98 gap 1). npm keeps its measured lift as a recorded
    trade. PyPI lifts from 0.8.0 with its own model (`PYPI_MODEL_PATH`, built into the
    product), the trade measured by the release gate's LOST
    and GAINED on the PyPI sets. A new lift area is a change to this line and to
    test_verdict_bounds.py, never a model file."""

    #: Areas judged by a model of their own, where that model ships.
    OWN_MODELS: ClassVar[dict[str, Path]] = {"pypi": PYPI_MODEL_PATH}

    @staticmethod
    def model_for(area: str) -> dict[str, Any] | None:
        """The model `area` answers to: its own (`OWN_MODELS`) where that ships and loads at this
        tree's fold, else the shared model. npm, MCP, skills and every other area keep exactly the
        model they had."""
        own = Verdict.OWN_MODELS.get(area)
        if own is not None:
            model = VerdictModel.load(own)
            if model is not None:
                return model
        return VerdictModel.load()

    @staticmethod
    def liftable(model: dict[str, Any], area: str) -> bool:
        """Whether the model may lower a block in `area`: listed by the model (or, for an older
        model, not add-only) and in `LIFT_AREAS_ALLOWED`."""
        if area not in Verdict.LIFT_AREAS_ALLOWED:
            return False
        lift_areas = model.get("lift_areas")
        return (
            area in lift_areas if lift_areas is not None else area not in model.get("add_only", ())
        )

    @staticmethod
    def _skill_claim(package: dict[str, float]) -> None:
        """What a skill says it is, from its front matter, for the intent comparison."""
        if package.get("skill_front_matter"):
            # The skill's claim beside what its scripts can do (`VerdictFeatures._skill_claim`).
            reaches = {
                name[len("agent_can_") :]
                for name, v in package.items()
                if name.startswith("agent_can_") and v
            }
            package["skill_unclaimed_network"] = float(
                bool(reaches & {"egress", "network"}) and not package.get("skill_claims_network")
            )
            package["skill_unclaimed_credentials"] = float(
                "credential" in reaches and not package.get("skill_claims_credentials")
            )
            package["skill_unclaimed_process"] = float(
                bool(reaches & {"spawn", "execute", "runs_download"})
                and not package.get("skill_claims_shell")
            )

    @staticmethod
    def _graded_findings(
        findings: list[Finding],
        score: float,
        block: float,
        liftable: bool,
        floor: frozenset[Any],
        keep: frozenset[Any],
        area: str,
        out: list[Finding],
        *,
        repository: bool = False,
        install_paths: frozenset[str] = frozenset(),
    ) -> None:
        """The findings that decide the verdict, each with what it contributes."""
        for finding in findings:
            if Verdict._lowers(
                finding.rule_id,
                finding.severity,
                finding.confidence,
                finding.category,
                score=score,
                block=block,
                liftable=liftable,
                floor=floor,
                keep=keep,
                repository=repository,
                installed=finding.location.path in install_paths,
            ):
                finding = replace(
                    finding,
                    severity=min(finding.severity, Severity.MEDIUM),
                    category=Category.SUSPICIOUS,
                    message=finding.message
                    + f" Held as a warning by the package verdict: {score:.2f} against a blocking "
                    f"line of {block:.2f} for {area}, from every finding in the package and what "
                    "kind of package it is.",
                )
            out.append(finding)
