"""Every count a document states is the count the code has.

The package's strongest asset is that its documents do not overclaim, and the commonest way they
drift into overclaiming is not a false sentence but a true one that aged: "8 exfiltration rules"
was right when written and wrong four rules later, and "47% of everything Cordon ships" stayed in
a tutorial long after the policy table made it five. The coverage matrix and the ecosystem table
are generated, so they cannot drift; the prose around them was not, and did.

Each claim below is a phrase documents use, mapped to the value the shipped code computes. A
document stating any of these phrases with any other number fails here, and the fix is to change
the sentence -- or, if the code is what is wrong, the code.
"""

from __future__ import annotations

import functools
import gzip
import json
import re
from collections import Counter
from collections.abc import Callable
from pathlib import Path

import pytest

from support import ROOT as REPO

ROOT = REPO

WORDS = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8,
    "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14,
    "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19, "twenty": 20,
    "twenty-one": 21, "twenty-two": 22, "twenty-three": 23, "twenty-four": 24, "twenty-five": 25,
    "twenty-six": 26, "twenty-seven": 27, "twenty-eight": 28, "twenty-nine": 29, "thirty": 30,
}  # fmt: skip
NUMBER = r"(?P<n>\d[\d,]*|" + "|".join(WORDS) + r")"


class DocumentTruth:
    """The values the documents' counts must equal, computed from what ships."""

    @staticmethod
    @functools.cache
    def reported_rules() -> tuple[str, ...]:
        from cordon_scanner.detect.catalogue import RuleCatalogue
        from cordon_scanner.engine.registry import Registry
        from cordon_scanner.rules.loader import RuleLoader

        ids = [c.rule.id for p in RuleLoader.load_builtin() for c in p]
        ids += [d.id for d in RuleCatalogue.from_detectors(Registry().detectors())]
        # Capability labels are composite inputs, never reported, and the matrix excludes them.
        return tuple(r for r in ids if not r.startswith(("CAP.", "AST.")))

    @classmethod
    def domain(cls, name: str) -> int:
        from cordon_scanner.foundation.taxonomy import Taxonomy

        return Counter(Taxonomy.domain_of(r).name for r in cls.reported_rules())[name]

    @staticmethod
    def iac(kind: str) -> int:
        from cordon_scanner.detect.infra import generated_policies

        generated = len(generated_policies.GeneratedPolicies.generated_policies())
        total = len(generated_policies.GeneratedPolicies.all_policies())
        return {"total": total, "generated": generated, "curated": total - generated}[kind]

    @staticmethod
    def advisories() -> int:
        meta = ROOT / "src/cordon_scanner/intel/data/advisories-meta.json"
        return int(json.loads(meta.read_text(encoding="utf-8"))["record_count"])

    @staticmethod
    def reason_codes() -> int:
        from cordon_scanner.contracts.reason_codes import ReasonCodes

        return len(ReasonCodes.ALL)

    @staticmethod
    def ecosystems() -> int:
        from cordon_scanner.foundation.dependencies import ECOSYSTEM_IDS

        return len(ECOSYSTEM_IDS)

    @staticmethod
    def agents() -> int:
        """The coding agents the README names: the entries of `AGENTS` in the script that draws its marks."""
        import ast

        tree = ast.parse(
            (ROOT / "scripts/build/render_readme_marks.py").read_text(encoding="utf-8")
        )
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "AGENTS" for t in node.targets
            ):
                return len(node.value.elts)  # type: ignore[attr-defined]
        raise AssertionError("AGENTS is not defined in scripts/build/render_readme_marks.py")

    @staticmethod
    def tutorials() -> int:
        return len([p for p in (ROOT / "tutorials").glob("*.md") if re.match(r"\d\d-", p.name)])

    @staticmethod
    def atr(kind: str) -> int:
        with gzip.open(ROOT / "src/cordon_scanner/intel/data/atr-rules.json.gz") as handle:
            data = json.load(handle)
        # ATR's own rules only: Cordon's supplementary rules (source "cordon") are not ATR's.
        carried = sum(1 for r in data["rules"] if r.get("source") != "cordon")
        supplement = len(data["rules"]) - carried
        dropped = sum(len(v) for v in data["dropped"].values())
        return {"carried": carried, "upstream": carried + dropped, "supplement": supplement}[kind]


#: (phrase, the value it must state). The number is the named group `n`.
CLAIMS: tuple[tuple[str, re.Pattern[str], Callable[[], int]], ...] = (
    (
        "rule badge",
        re.compile(r"badge/rules-(?P<n>\d[\d%2C,]*)-"),
        lambda: len(DocumentTruth.reported_rules()),
    ),
    (
        "secret rules",
        re.compile(rf"\b{NUMBER} secret rules\b", re.I),
        lambda: DocumentTruth.domain("CREDENTIAL"),
    ),
    (
        "exfiltration rules",
        re.compile(rf"\b{NUMBER} exfiltration rules\b", re.I),
        lambda: DocumentTruth.domain("EXFILTRATION"),
    ),
    (
        "pipeline rules",
        re.compile(rf"\b{NUMBER} rules for the pipeline itself\b", re.I),
        lambda: DocumentTruth.domain("CICD"),
    ),
    (
        "pipeline rules in the previous tutorial's link",
        re.compile(rf"\(07-cicd-attacks\.md\)\*\* -- the {NUMBER} rules\b", re.I),
        lambda: DocumentTruth.domain("CICD"),
    ),
    (
        "container rules",
        re.compile(rf"\b{NUMBER} container rules\b", re.I),
        lambda: DocumentTruth.domain("CONTAINER"),
    ),
    (
        "policy controls",
        re.compile(rf"\b{NUMBER} controls\b", re.I),
        lambda: DocumentTruth.iac("total"),
    ),
    (
        "hand-written policies",
        re.compile(rf"\b{NUMBER} of them are written by hand\b", re.I),
        lambda: DocumentTruth.iac("curated"),
    ),
    (
        "generated policies",
        re.compile(rf"\b{NUMBER} (?:are generated|generated policies)\b", re.I),
        lambda: DocumentTruth.iac("generated"),
    ),
    (
        "bundled advisories",
        re.compile(rf"\b{NUMBER} bundled advisories\b", re.I),
        DocumentTruth.advisories,
    ),
    (
        "reason codes",
        re.compile(r"\bThere are (?P<n>\d+) reason codes\b"),
        DocumentTruth.reason_codes,
    ),
    (
        "ecosystem badge",
        re.compile(r"badge/ecosystems-(?P<n>\d+)-"),
        DocumentTruth.ecosystems,
    ),
    (
        "ecosystems heading",
        re.compile(rf"^#+ {NUMBER} ecosystems\s*$", re.I),
        DocumentTruth.ecosystems,
    ),
    (
        "ecosystems in the tutorial map",
        re.compile(r"\ball (?P<n>\d+): the files read"),
        DocumentTruth.ecosystems,
    ),
    (
        "rules detected",
        re.compile(r"DETECT: (?P<n>\d[\d,]*) rules"),
        lambda: len(DocumentTruth.reported_rules()),
    ),
    (
        "rules in the reference tutorial",
        re.compile(r"\bAll (?P<n>\d[\d,]*) detection rules"),
        lambda: len(DocumentTruth.reported_rules()),
    ),
    (
        "rules in the tutorial map",
        re.compile(r"\ball (?P<n>\d[\d,]*) rules and every Agent"),
        lambda: len(DocumentTruth.reported_rules()),
    ),
    (
        "coding agents",
        re.compile(rf"\b{NUMBER} AI coding agents\b", re.I),
        DocumentTruth.agents,
    ),
    (
        "ATR rules the README names",
        re.compile(r"\band (?P<n>\d+) of the$"),
        lambda: DocumentTruth.atr("carried"),
    ),
    (
        "tutorials",
        re.compile(r"tutorials/\s+\((?P<n>\d+) numbered"),
        DocumentTruth.tutorials,
    ),
    (
        "ATR carried",
        re.compile(rf"\bcarries {NUMBER} of its \d[\d,]* rules\b"),
        lambda: DocumentTruth.atr("carried"),
    ),
    (
        "ATR upstream",
        re.compile(r"\bcarries \d[\d,]* of its (?P<n>\d[\d,]*) rules\b"),
        lambda: DocumentTruth.atr("upstream"),
    ),
    (
        "Cordon rules in ATR's format",
        re.compile(rf"\b{NUMBER} of Cordon's own\b"),
        lambda: DocumentTruth.atr("supplement"),
    ),
)


class DocumentClaims:
    @staticmethod
    def documents() -> list[Path]:
        paths = [
            ROOT / "README.md",
            ROOT / "SECURITY.md",
            ROOT / "schemas/README.md",
            ROOT / "bench/README.md",
        ]
        paths += sorted((ROOT / "docs").glob("*.md")) + sorted((ROOT / "tutorials").glob("*.md"))
        return [p for p in paths if p.is_file()]

    @staticmethod
    def number(text: str) -> int:
        lowered = text.lower()
        if lowered in WORDS:
            return WORDS[lowered]
        return int(lowered.replace("%2c", "").replace(",", ""))

    @classmethod
    def stated(cls, pattern: re.Pattern[str]) -> list[tuple[str, int, int]]:
        found = []
        for path in cls.documents():
            for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                for match in pattern.finditer(line):
                    found.append(
                        (
                            path.relative_to(ROOT).as_posix(),
                            line_number,
                            cls.number(match.group("n")),
                        )
                    )
        return found


class TestDocumentCounts:
    @pytest.mark.parametrize("claim, pattern, truth", CLAIMS, ids=[c[0] for c in CLAIMS])
    def test_every_stated_count_is_the_shipped_count(self, claim, pattern, truth) -> None:
        expected = truth()
        wrong = [
            f"{path}:{line} says {value}"
            for path, line, value in DocumentClaims.stated(pattern)
            if value != expected
        ]
        assert not wrong, f"{claim}: the code has {expected:,}; " + "; ".join(wrong)

    @pytest.mark.parametrize("claim, pattern, truth", CLAIMS, ids=[c[0] for c in CLAIMS])
    def test_every_claim_is_still_made_somewhere(self, claim, pattern, truth) -> None:
        """A pattern no document matches checks nothing, and would pass after the sentence it
        guarded was reworded into a form it cannot see."""
        assert DocumentClaims.stated(pattern), (
            f"no document states {claim!r} any more; update or remove the claim"
        )

    def test_word_and_digit_forms_both_parse(self) -> None:
        assert DocumentClaims.number("Thirteen") == 13
        assert DocumentClaims.number("1,082") == 1082
        assert DocumentClaims.number("1%2C333") == 1333

    def test_no_document_states_a_share_of_the_pack(self) -> None:
        """A percentage of the whole moves whenever any domain does, and no generator owns it."""
        share = re.compile(r"\d+% of (?:everything Cordon ships|the pack)\b")
        hits = [
            f"{p.relative_to(ROOT)}:{i}"
            for p in DocumentClaims.documents()
            for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1)
            if share.search(line)
        ]
        assert not hits, hits


class RecordedFigures:
    """The figures docs/08-ACCURACY.md states, read from the records under bench/results/."""

    RESULTS = ROOT / "bench" / "results"
    PAGE = ROOT / "docs" / "08-ACCURACY.md"

    @classmethod
    def record(cls, name: str) -> dict | list:
        return json.loads((cls.RESULTS / name).read_text(encoding="utf-8"))

    @classmethod
    def page(cls) -> str:
        return cls.PAGE.read_text(encoding="utf-8")

    @staticmethod
    def percent(part: int, whole: int) -> str:
        return f"{part / whole * 100:.2f}%"

    @classmethod
    def phrases(cls) -> dict[str, str]:
        records = cls.record("malicious-records.json")
        full = cls.record("full-2026-10-07/results.json")["malware"]["rates"]
        parse = cls.record("full-2026-10-07/parse-agreement.json")["lockfiles"]
        compared = [row for row in parse if row.get("f1") is not None]
        tools = cls.record("tool-agreement-2026-10-10/summary.json")
        images = cls.record("full-2026-10-07/image-agreement.json")["summary"]
        by_type = images["by_type"]
        system = ("deb", "apk", "rpm", "alpm", "ebuild")
        cve = cls.record("cve/results.json")["cve-full"]
        with_figure = [row for row in cve["lockfiles"] if "agreement" in row]
        agents = cls.record("results.json")["agents"]["score"]
        everything = full["cordon"]
        return {
            "known-malicious records": (
                f"{records['records']:,} records, {records['checks']:,} checks, "
                f"{records['checks'] - records['caught']} missed"
            ),
            "real malware, all": (
                f"{everything['total']:,} samples, {everything['blocked']:,} blocked"
            ),
            "real malware rate": cls.percent(everything["blocked"], everything["total"]),
            "real malware by the code alone": cls.percent(
                full["cordon, content only"]["blocked"], full["cordon, content only"]["total"]
            ),
            "GuardDog draw": (
                f"{cls.percent(full['cordon on guarddog' + chr(39) + 's sample']['blocked'], 498)} against GuardDog's "
                f"{cls.percent(full['guarddog']['blocked'], full['guarddog']['total'])}"
            ),
            "lockfile packages": (
                f"{sum(r['cordon'] for r in compared):,} read by Cordon, "
                f"{sum(r['trivy'] for r in compared):,} by Trivy, "
                f"{sum(r['agree'] for r in compared):,} the same"
            ),
            "lockfiles compared": (
                f"{len(compared):,} of {len(parse):,} fetched; "
                f"{sum(1 for r in compared if r['f1'] == 1.0):,} exact"
            ),
            "other ecosystems": (
                f"{sum(r['reference'] for r in tools):,} dependencies, "
                f"{sum(r['repositories'] for r in tools)} repositories, "
                f"{sum(r['repositories_in_full_agreement'] for r in tools)} in full agreement"
            ),
            "operating-system packages": (
                f"{sum(by_type[t]['agree'] for t in system):,} of {sum(by_type[t]['syft'] for t in system):,}"
            ),
            "image mean": f"{images['mean_f1'] * 100:.2f}% mean agreement per image",
            "cve lockfiles": f"{len(with_figure)} lockfiles with a figure, of {len(cve['lockfiles'])} listed",
            "cve mean": f"{cve['mean_agreement'] * 100:.2f}% mean CVE agreement",
            "agent suite": f"{agents['cordon'].split('/')[0]} of {agents['cordon'].split('/')[1]} agent and MCP",
        }

    @classmethod
    def ledger_rows(cls) -> list[list[str]]:
        start = cls.page().index("## The ledger")
        end = cls.page().index("\n## ", start + 5)
        rows = [line for line in cls.page()[start:end].splitlines() if line.startswith("| ")]
        return [[cell.strip() for cell in row.strip("|").split("|")] for row in rows[2:]]


class TestAccuracyFigures:
    @pytest.mark.parametrize("name", sorted(RecordedFigures.phrases()))
    def test_a_recorded_figure_is_the_figure_in_its_record(self, name: str) -> None:
        phrase = RecordedFigures.phrases()[name]
        assert phrase in RecordedFigures.page(), f"{name}: the record gives {phrase!r}"

    def test_every_ledger_row_names_a_record_that_exists_or_says_it_is_unmeasured(self) -> None:
        rows = RecordedFigures.ledger_rows()
        assert rows, "the ledger has no rows"
        for row in rows:
            record = row[-1]
            if record.startswith("unmeasured: "):
                continue
            name = re.match(r"`([^`]+)` \(([0-9a-f]{7,})\)$", record)
            assert name, (
                f"{row[0]}: the record cell is neither a path with its commit nor 'unmeasured: ...'"
            )
            assert (RecordedFigures.RESULTS / name.group(1)).is_file(), (
                f"{row[0]}: {name.group(1)} is not in bench/results"
            )

    def test_an_unmeasured_row_says_why(self) -> None:
        for row in RecordedFigures.ledger_rows():
            if row[-1].startswith("unmeasured"):
                assert len(row[-1]) > len("unmeasured: "), f"{row[0]}: no reason given"


class IntentFigures:
    """The figures docs/13-INTENT.md states about the shipped weights, read from the weights file."""

    @staticmethod
    def weights() -> dict:
        with gzip.open(ROOT / "src/cordon_scanner/detect/data/intent.json.gz") as handle:
            data: dict = json.load(handle)
        return data

    @classmethod
    def phrases(cls) -> dict[str, str]:
        model = cls.weights()
        benign, popular = model["threshold_benign"], model["threshold_popular"]
        return {
            "version": f"(version `{model['version']}`, facts version {model['facts_version']}",
            "rows": f"{len(model['rows'])}",
            "line": f"{model['threshold']:.2f}",
            "cosmetic cap": f"{model['cheap_cap']:.3f}",
            "benign held out": f"{benign['k']} of {benign['n']:,}",
            "benign bound": f"{benign['upper'] * 100:.4f}%",
            "popular": f"{popular['k']} of {popular['n']:,}",
            "popular bound": f"{popular['upper'] * 100:.4f}%",
        }


class TestIntentFigures:
    @pytest.mark.parametrize("name", sorted(IntentFigures.phrases()))
    def test_a_figure_about_the_shipped_weights_is_the_figure_in_the_file(self, name: str) -> None:
        page = (ROOT / "docs" / "13-INTENT.md").read_text(encoding="utf-8")
        phrase = IntentFigures.phrases()[name]
        assert phrase in page, f"{name}: the weights file gives {phrase!r}"


class TestOutputFormats:
    def test_every_report_format_the_scanner_has_is_named_in_the_output_formats_tutorial(
        self,
    ) -> None:
        from cordon_scanner.engine.registry import BUILTIN_REPORTERS

        page = (ROOT / "tutorials" / "15-output-formats.md").read_text(encoding="utf-8")
        missing = [name for name in BUILTIN_REPORTERS if not re.search(rf"\b{name}\b", page)]
        assert not missing, f"tutorial 15 does not name these formats: {missing}"
