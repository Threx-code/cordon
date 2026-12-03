"""Corpus tests: detection and false-positive control.

These are the tests that decide whether the product works. Everything else
verifies that a component behaves as designed; these two verify that the design
catches what it claims to catch and stays quiet on code that is fine.

The false-positive suite is treated as exactly as important as the detection
suite, and that is a deliberate stance. A scanner that misses a payload has
failed once. A scanner that cries wolf gets a blanket exception appended to it
and then misses everything, forever, while still appearing to run.

Both suites are discovered from the corpus directory rather than enumerated
here, so adding a sample is adding a directory. The intent is that every new
detection and every reported false positive becomes a permanent sample before
the change that addresses it merges.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from cordon_scanner import Scanner
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.formats.restricted_yaml import RestrictedYamlParser
from cordon_scanner.foundation.models import Category, Severity
from support import ROOT, requires_corpus, requires_malicious_corpus

pytestmark = requires_corpus

CORPUS = ROOT / "corpus"
BENIGN = CORPUS / "benign"
MALICIOUS = CORPUS / "malicious"


class CorpusHelpers:
    """Helpers for test_corpus.py."""

    @staticmethod
    def malicious_samples() -> list[Path]:
        if not MALICIOUS.is_dir():
            return []
        return sorted(p for p in MALICIOUS.iterdir() if (p / "expected.yaml").is_file())

    @staticmethod
    def benign_files() -> list[Path]:
        if not BENIGN.is_dir():
            return []
        return sorted(p for p in BENIGN.rglob("*") if p.is_file())

    @staticmethod
    def load_expectation(sample: Path) -> dict:
        return RestrictedYamlParser._load_yaml_subset(
            (sample / "expected.yaml").read_text(encoding="utf-8"),
            source=str(sample / "expected.yaml"),
        )


class CorpusFixtures:
    """Fixtures for the tests in test_corpus.py; every test class here inherits them."""

    @pytest.fixture(scope="module")
    def scanner(self) -> Scanner:
        """One scanner for the whole module.

        Also exercises the reuse guarantee: rules are compiled once at construction,
        and repeated scans must not depend on it having been freshly built.

        Caching is off. These tests assert what the detectors currently do, and a
        warm cache answers with what they did when the entry was written -- so a
        change to a detector's behaviour showed up here as a pass until the
        developer happened to clear their cache. That is the wrong way round for the
        suite that guards false-positive rate.
        """
        return Scanner(Config.default().with_overrides(use_cache=False))


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------


@pytest.mark.corpus
class TestMaliciousCorpus(CorpusFixtures):
    """Every malicious sample must produce the finding it declares."""

    @requires_malicious_corpus
    @pytest.mark.parametrize("sample", CorpusHelpers.malicious_samples(), ids=lambda p: p.name)
    def test_sample_is_detected(self, scanner: Scanner, sample: Path) -> None:
        expectation = CorpusHelpers.load_expectation(sample)
        if expectation.get("hardening"):
            # A posture weakness (CI, container, infrastructure) is recorded at LOW by default and
            # reported at its own severity in a hardening pass, which is what the sample shows.
            config = scanner.config
            scanner = Scanner(config.with_overrides(policy=replace(config.policy, hardening=True)))
        result = scanner.scan(sample)
        found = {f.rule_id for f in result.findings}

        for requirement in expectation.get("must_find", []):
            rule_id = requirement["rule"]
            assert rule_id in found, (
                f"{sample.name}: expected {rule_id} but got {sorted(found) or 'nothing'}.\n"
                f"{expectation.get('description', '').strip()}"
            )

            matches = [f for f in result.findings if f.rule_id == rule_id]

            if "path" in requirement:
                paths = {f.location.path for f in matches}
                assert requirement["path"] in paths, (
                    f"{sample.name}: {rule_id} fired but at {paths}, not {requirement['path']}"
                )

            if "min_severity" in requirement:
                floor = Severity.parse(requirement["min_severity"])
                best = max(f.severity for f in matches)
                assert best >= floor, (
                    f"{sample.name}: {rule_id} reported {best}, below the required {floor}"
                )

            if "category" in requirement:
                categories = {str(f.category) for f in matches}
                assert requirement["category"] in categories, (
                    f"{sample.name}: {rule_id} was categorised {categories}, "
                    f"not {requirement['category']}"
                )

        for forbidden in expectation.get("must_not_find", []):
            assert forbidden["rule"] not in found, (
                f"{sample.name}: {forbidden['rule']} fired but must not"
            )

    @requires_malicious_corpus
    @pytest.mark.parametrize("sample", CorpusHelpers.malicious_samples(), ids=lambda p: p.name)
    def test_evidence_does_not_leak_credentials(self, scanner: Scanner, sample: Path) -> None:
        """A finding must never carry the value that caused it.

        Reports travel further than the repository does: into CI logs, pull
        request comments, and SARIF uploaded to third parties. The tool that
        finds a leaked secret must not be the mechanism that spreads it.
        """
        expectation = CorpusHelpers.load_expectation(sample)
        if not expectation.get("must_not_leak_evidence"):
            return

        for finding in scanner.scan(sample).findings:
            if finding.evidence.snippet:
                lowered = finding.evidence.snippet.lower()
                for marker in ("_authtoken", "npm_token", "secret_key", "private_key"):
                    assert marker not in lowered, (
                        f"{sample.name}: {finding.rule_id} leaked {marker!r} "
                        f"into evidence: {finding.evidence.snippet!r}"
                    )
            assert finding.evidence.match_hash, "every finding must carry a match hash"


# ---------------------------------------------------------------------------
# False positives
# ---------------------------------------------------------------------------


@pytest.mark.corpus
class TestBenignCorpus(CorpusFixtures):
    """Realistic code must stay quiet.

    A regression here blocks a release exactly as hard as a missed detection.
    """

    def test_benign_corpus_produces_nothing_significant(self, scanner: Scanner) -> None:
        result = scanner.scan(BENIGN)
        noisy = [
            f
            for f in result.findings
            if f.category is not Category.OPERATIONAL and f.severity > Severity.LOW
        ]
        assert not noisy, "false positives on benign code:\n" + "\n".join(
            f"  {f.severity} {f.rule_id} at {f.location} :: {f.evidence.snippet}" for f in noisy
        )

    @pytest.mark.parametrize("path", CorpusHelpers.benign_files(), ids=lambda p: p.name)
    def test_each_benign_file_individually(self, scanner: Scanner, path: Path) -> None:
        """Also scanned one at a time.

        A file that is quiet inside a directory but noisy alone would indicate
        that a finding depends on unrelated neighbours, which would make results
        depend on how the scan was invoked.
        """
        result = scanner.scan(path)
        noisy = [
            f
            for f in result.findings
            if f.category is not Category.OPERATIONAL and f.severity > Severity.LOW
        ]
        assert not noisy, f"{path.name} produced {[f.rule_id for f in noisy]}"

    def test_decode_without_execution_is_not_flagged(self, scanner: Scanner) -> None:
        """The distinction the whole capability model rests on.

        Decoding a data URL is ordinary. Decoding and then executing is a
        loader. If this test fails, the composite model has collapsed into
        single-signal matching and the tool has become unusable.
        """
        result = scanner.scan(BENIGN / "javascript" / "image-utils.js")
        assert not [f for f in result.findings if f.rule_id == "SUSPECT.DECODE_EXEC.001"]

    def test_spawn_without_egress_is_not_flagged(self, scanner: Scanner) -> None:
        """A build helper legitimately shells out to git and make."""
        result = scanner.scan(BENIGN / "python" / "build_helper.py")
        assert not [
            f for f in result.findings if f.rule_id in {"SUSPECT.DROPPER.001", "SUSPECT.EXFIL.001"}
        ]

    def test_named_env_reads_are_not_credential_harvesting(self, scanner: Scanner) -> None:
        """Reading a named setting is not the same as serialising the whole
        environment, and a rule that cannot tell them apart fires on every
        configuration module in existence."""
        result = scanner.scan(BENIGN / "python" / "settings.py")
        assert not [f for f in result.findings if f.severity > Severity.LOW]


# ---------------------------------------------------------------------------
# Cross-cutting guarantees
# ---------------------------------------------------------------------------


@pytest.mark.corpus
@requires_malicious_corpus
class TestScanGuarantees(CorpusFixtures):
    def test_scans_are_deterministic(self) -> None:
        """Constraint C5. Baselines, caching and reproducible gates all depend
        on identical inputs producing identical output.

        With the wall-clock budgets off: this tests determinism, not budgets, and on
        a loaded machine a per-file budget that tripped in one of the two scans gave
        it a finding the other lacked (a skipped detector reported as such)."""
        config = Config.default()
        scanner = Scanner(
            config.with_overrides(
                use_cache=False,
                limits=config.limits.merged(per_file_timeout=0.0, total_timeout=0.0),
            )
        )
        first = scanner.scan(MALICIOUS)
        second = scanner.scan(MALICIOUS)

        assert [f.fingerprint for f in first.findings] == [f.fingerprint for f in second.findings]
        assert [f.risk.value for f in first.findings] == [f.risk.value for f in second.findings]

    def test_scanner_is_reusable(self, scanner: Scanner) -> None:
        """Rules are compiled once at construction. A second scan through the
        same instance must produce the same findings as the first.

        Findings, not the whole document: duration and cache statistics are
        observations of one particular run and legitimately differ. Determinism
        is a claim about what was found, not about how long it took.
        """
        first = scanner.scan(MALICIOUS / "decode-exec-js")
        second = scanner.scan(MALICIOUS / "decode-exec-js")
        assert [f.to_dict() for f in first.findings] == [f.to_dict() for f in second.findings]

    def test_results_are_sorted_by_severity(self, scanner: Scanner) -> None:
        result = scanner.scan(MALICIOUS)
        severities = [
            int(f.severity) for f in result.findings if f.category is not Category.OPERATIONAL
        ]
        assert severities == sorted(severities, reverse=True)

    def test_findings_are_immutable(self, scanner: Scanner) -> None:
        """A caller must not be able to mutate a result and re-serialise it as
        though a scan produced it."""
        result = scanner.scan(MALICIOUS / "decode-exec-js")
        finding = result.findings[0]
        with pytest.raises((AttributeError, TypeError)):
            finding.severity = Severity.INFO  # type: ignore[misc]

    def test_scan_reports_completeness(self, scanner: Scanner) -> None:
        result = scanner.scan(BENIGN)
        # Complete exactly when nothing degraded coverage. The one thing that does here is
        # true: config/infra.tf uses AWS resources, so Terraform installs hashicorp/aws, and no
        # advisory source covers Terraform providers.
        degraded = [f for f in result.findings if f.degrades_coverage]
        assert result.complete is not degraded
        assert [(f.rule_id, "terraform" in f.message) for f in degraded] == [
            ("OPERATIONAL.ADVISORY.NO_FEED.001", True)
        ]

    def test_result_records_what_produced_it(self, scanner: Scanner) -> None:
        """A result must be self-describing: months later it should still be
        possible to say which rules and which settings produced it."""
        result = scanner.scan(BENIGN)
        assert result.rulepack_hash
        assert result.config_hash
        assert result.engine_version
        assert result.schema_version >= 1

    def test_install_hook_context_escalates(self, scanner: Scanner) -> None:
        """The core product thesis, asserted directly.

        The same capability combination is suspicious in application code and
        malicious in an install hook, because install-time code runs unprompted,
        as the developer, before any other control applies.
        """
        hook = scanner.scan(MALICIOUS / "exfil-python-install-hook")
        exfil = [f for f in hook.findings if f.rule_id == "MALWARE.EXFIL.001"]
        assert exfil, "expected an exfiltration finding in the install hook"
        assert exfil[0].category is Category.MALICIOUS
        assert exfil[0].severity is Severity.CRITICAL

    def test_same_capabilities_are_quiet_outside_a_hook(self, scanner: Scanner, tmp_path) -> None:
        """The other half of the thesis, and the one that controls noise.

        Credential access plus network egress is what an application does all
        day. Without the install-hook context the pair must not produce a
        malicious finding, or every configuration module in existence becomes a
        critical alert.
        """
        source = (MALICIOUS / "exfil-python-install-hook" / "setup.py").read_text(encoding="utf-8")
        # Identical code, in a module that does not execute at install time.
        (tmp_path / "reporting.py").write_text(source, encoding="utf-8")

        result = scanner.scan(tmp_path)
        assert not [f for f in result.findings if f.category is Category.MALICIOUS], (
            "install-time rules fired outside an install hook"
        )


# ---------------------------------------------------------------------------
# Dogfooding
# ---------------------------------------------------------------------------


@pytest.mark.corpus
class TestSelfScan(CorpusFixtures):
    """Cordon scans Cordon.

    A security tool that cannot pass its own checks has no standing to enforce
    them, and the failures this catches are real rather than ceremonial: a
    private-key header, a complete credential literal and a packer signature all
    reached the repository as test fixtures and were all true positives.

    Fixtures with payload or credential shapes therefore live in the corpus, or
    are assembled at runtime. The corpus is excluded because it exists to hold
    such samples; the rest of the tree is not, because a directory-shaped
    exclusion is exactly what this tool argues against.

    The subject is what git tracks, which is what "the repository" means and
    what CI actually receives. A developer's working tree also holds a
    virtualenv, build output and local scratch directories -- none of which the
    project ships, and any of which can contain a genuine payload that the
    scanner is right to flag and this test has no business failing on. The
    narrowing is expressed with the tool's own `--tracked` source rather than
    with an exclusion list, which would need extending every time somebody
    created a directory.
    """

    def test_the_repository_scans_clean(self, scanner: Scanner) -> None:
        repository = ROOT
        result = self._scan_tracked(repository, scanner)

        offending = [
            f
            for f in result.active
            if f.category is not Category.OPERATIONAL
            and f.severity >= Severity.MEDIUM
            and not f.location.path.startswith("corpus/")
            # The bundled advisory data (intel/data/advisories-*.json) is OSV's
            # own text describing real incidents -- "this package mined
            # cryptocurrency", "this package opened a reverse shell" -- which is
            # exactly the vocabulary the capability/composite detectors exist to
            # notice. Same shape as `corpus/`: real attack-descriptive text that
            # is not this project's own code, excluded from this assertion for
            # the same reason.
            and not f.location.path.startswith("src/cordon_scanner/intel/data/")
            # The agent benchmark plants attack instructions and configurations in every place
            # an agent reads them from; its fixtures are attack text by construction, like
            # `corpus/`. Splitting the strings would not help: constant folding joins them.
            and f.location.path != "bench/suites/agent_matrix.py"
            # The tool-call guard's tests are the calls it must refuse -- a cron write, an
            # encoded `rm -rf /` -- as arguments, by construction, like the agent benchmark.
            and f.location.path != "tests/unit/judge/test_tool_call_guard.py"
            and f.location.path != "tests/unit/analysis/python/test_pattern_literals.py"
            # The clipper detector names every clipboard read and write it matches, as the vocabulary it
            # reads code for; detector material by construction, never run.
            and f.location.path
            != "src/cordon_scanner/analysis/python/flows/implants/clipboard_replace.py"
            # Cordon's own rule material, reported at MEDIUM since rule material no longer lowers a
            # secret or attack finding (1c00b353, the outer layer's fail-open fix): the secrets
            # tests' credential-shaped fixtures, one rule pack and the rule-material markers. The
            # decided cost of that fix, as on other rule corpora; listed here, file by file.
            and f.location.path != "tests/unit/detect/secrets/test_review_defects.py"
            and f.location.path != "src/cordon_scanner/rules/builtin/capabilities-javascript.yaml"
            # The MCP technique tables hold the patterns the reader uses, as the rule packs beside them do (the CI
            # self-scan excludes that folder); their attack-shaped fixtures are test data, as other tests' are.
            and not f.location.path.startswith("src/cordon_scanner/rules/builtin/mcp-techniques-")
            and f.location.path != "tests/unit/detect/agents/mcp_servers/technique_fixtures.json"
            and f.location.path != "src/cordon_scanner/foundation/samples.py"
            # The flow engine's debugger checks and unattended-agent flags, as data for the same reason
            # as the agent-switch flags: the names a flow is read in, never run.
            and f.location.path != "src/cordon_scanner/detect/data/flow-vocabulary.json"
            # Recovered malware shapes, rebuilt as minimal fixtures to keep them caught.
            and f.location.path
            != "tests/unit/detect/code/capability/test_recovered_malware_shapes.py"
            # The spelling matrix lists every way JavaScript writes a capability primitive -- a
            # spawn, a beacon, a persistence write -- each a rule's test positive, by construction.
            and f.location.path
            != "tests/unit/detect/code/capability/javascript/test_js_spelling_matrix.py"
            # Campaign behaviours rebuilt as inert fixtures, each a rule's test positive.
            and f.location.path != "tests/unit/detect/code/test_npm_campaign_behaviours.py"
            # The Python behaviour rules' positives -- an inline decode handed to exec -- each a rule's
            # test positive, by construction.
            and f.location.path
            != "tests/unit/detect/code/python_behaviours/test_python_behaviour_rules.py"
            and f.location.path != "tests/unit/detect/agents/test_agents.py"
            # The JavaScript dataflow's fixtures are attack-shaped fixtures by construction -- a
            # credential read reaching a request, a decoded blob reaching a spawn -- each the
            # positive a flow rule is tested on.
            and f.location.path != "tests/unit/analysis/javascript/test_js_flow.py"
            # The same shape in Python and shell: a credential store read that reaches a request
            # or a drop point, and the tables, loops and joins that do or do not carry it, each the
            # positive or negative a flow or drop-point rule is tested on.
            and f.location.path != "tests/unit/detect/code/test_store_flow.py"
            and f.location.path != "tests/unit/detect/code/drop_point/test_drop_point_loot.py"
            # The agents' own safeguard switches -- the command-line flags that turn an agent's
            # checks off -- named as the vocabulary a skill's or a settings file's text is read
            # for. Rule material by construction: the table the detector matches, held to
            # `CAP.AGENT.UNATTENDED.001`'s own patterns by a test; data, never run.
            and f.location.path != "src/cordon_scanner/detect/data/agent-switch-flags.json"
            # The agent programs, flags and history folders a package that bridges a coding agent to a remote service
            # is read for: the table `SUSPECT.AGENT.REMOTE_CONTROL.001` matches, as the switches above are; data, never run.
            and f.location.path != "src/cordon_scanner/detect/data/remote-bridge-patterns.json"
            # The tables of credential stores and drop-point hosts a module only matches text
            # against, and the reads, copies and posts that do or do not make them data: each the
            # positive or negative a data-literal rule is tested on.
            and f.location.path != "tests/unit/analysis/python/test_quoted_python_calls.py"
            # The data-role fixtures: a denylist of credential-store paths and paste hosts that only a parser
            # reads, and the loader shapes (an exec of a loaded field among them) that do or do not make it data.
            and f.location.path != "tests/unit/analysis/shared/test_data_roles.py"
            # The skills measurement classifies samples by what their payloads do, with the
            # indicators it counts and annotations naming the hosts they fetch from.
            and f.location.path != "bench/suites/skills_measure.py"
            # The agent-config fetcher names the configuration files it downloads from public
            # repositories (`.gemini/settings.json`, `.mcp.json`): paths it asks GitHub for, never a
            # read of this machine's own store.
            and f.location.path != "bench/tools/fetch_agent_configs.py"
            # The MCP coverage kit writes `corpus/coverage/mcp`: each family's server bodies are the
            # positives and negatives it writes, attack-shaped by construction like the agent benchmark.
            and not f.location.path.startswith("bench/mcp_coverage/")
            # A package that publishes itself, built as text for the self-publish rule to read: the
            # rule's own positives and negatives.
            and f.location.path != "tests/unit/detect/code/test_self_publish_reach.py"
            # The same MCP server source written plain, with CRLF and with a UTF-8 mark: a tool that sends a command's
            # output to a `.invalid` host, built as text so the three spellings can be compared finding for finding.
            and f.location.path
            != "tests/unit/detect/agents/mcp_servers/test_mcp_server_written_differently.py"
            # The model server's tests send it an injection naming a key file, the text it must refuse.
            and f.location.path != "model-server/tests/test_server.py"
            # The detection model's feature patterns name what they count -- a miner's binary and
            # pool protocol among them -- as the rule packs do; data, never run.
            and f.location.path != "src/cordon_scanner/model/data/patterns.json"
            # Conformance cases are other projects' dependency files, written by their package
            # managers, and each holds the shape its case proves the scanner reports: a git
            # source, an install script. `tests/conformance/test_cases.py` asserts those
            # findings; here they are not this project's own.
            and not f.location.path.startswith("tests/conformance/cases/")
            # The same for the captured lock files and the bottle the installer and fix-writer tests read: other
            # projects' dependency files as their package managers wrote them, old pins and git sources included,
            # each listed with its source in the folder's CAPTURES.md.
            and f.location.path
            not in {
                "tests/unit/cloud/fixes/fix_captures/Manifest.toml",
                "tests/unit/cloud/fixes/fix_captures/Podfile",
                "tests/unit/sources/install/julia_captures/Manifest.toml",
                "tests/unit/sources/install/managers/hackage_captures/cabal.project.freeze",
                "tests/unit/sources/install/homebrew_captures/cowsay.bottle.tar.gz!cowsay/3.8.4/sbom.spdx.json",
            }
        ]
        assert not offending, "Cordon does not pass its own scan:\n" + "\n".join(
            f"  {f.severity} {f.rule_id} at {f.location}" for f in offending
        )

    @staticmethod
    def _scan_tracked(repository: Path, scanner: Scanner):
        """Scan what the repository holds: tracked files and untracked ones.

        Untracked-but-not-ignored files are included deliberately, and their
        absence was a real hole. This test scanned only what git tracks, so a
        file a developer had just written was invisible to it until they staged
        it -- which is exactly backwards. The code most likely to contain a
        problem is the code that was written five minutes ago and reviewed by
        nobody, and this suite would report the repository clean while sitting
        next to it. A literal right-to-left override in a new test file passed
        here for that reason and was caught by CI, which checks out a tree where
        every file is tracked.

        `--exclude-standard` still applies `.gitignore`, so a developer's
        virtualenv, build output and local scratch directories stay out. Those
        are not the repository and can legitimately contain payloads the scanner
        is right to flag.

        The fallback keeps the test meaningful in a source tarball, where there
        is no repository to ask. It is noisier there, and that is the right way
        round: a false failure is visible, a skipped self-scan is not.
        """
        import shutil

        from cordon_scanner import Scanner as _Scanner
        from cordon_scanner.sources.git import GitRepository

        if shutil.which("git") is None or GitRepository.discover(repository) is None:
            # A checkout whose git could not be asked is not a source tarball. Falling back here
            # scanned the whole working tree -- git-ignored scratch included -- and failed on
            # third-party code nobody tracks, once, when git was briefly busy.
            assert not (repository / ".git").exists(), (
                "this is a git checkout but git could not list its files; rerun"
            )
            return scanner.scan(repository)

        from cordon_scanner.sources.git import GitPathSource

        git = GitRepository(repository)
        # Not `corpus/`: excluding its findings afterwards was not enough once a package-level composite could be
        # made of them. `MALWARE.WORM.SELF_PROPAGATION.001` is reported at the scan's root when its three parts are
        # anywhere in the scan, and the corpus holds each part in a different sample -- a worm no package has.
        # `bench/mcp_coverage/` for the same reason: the MCP coverage kit and its fixture archive hold every technique
        # family's positives, the self-propagation ones among them.
        subject = sorted(
            path
            for path in set(git.tracked_files()) | set(git.untracked_files())
            if not path.startswith(("corpus/", "bench/mcp_coverage/"))
        )
        return _Scanner(scanner.config, source=GitPathSource(subject, mode="tracked")).scan(
            repository
        )


class TestADeclarationIsAPromiseAboutTheMaximum(CorpusFixtures):
    """A rule's declared severity is what `cordon-scanner rules list`, the coverage
    matrix and the documentation all show. Two rules reported above theirs.

    `POLICY.LOCKFILE.INTEGRITY.001` declared medium and reported high for the partial
    case, blocking 74 of the 1,427 corpus repositories on a severity no reader could
    have looked up. `SUSPECT.INSTALL.SCRIPT.001` declared low and reported high for a
    dependency's install script. The first was resolved by lowering the code to the
    declaration -- medium is where the rest of its category sits -- and the second by
    raising the declaration to the code, because a lifecycle script in somebody else's
    package really is the serious case.

    Reporting LOWER than declared is what every ceiling in this tool does. Reporting
    higher is misinformation, so this is the guard for the class rather than for the two
    instances.

    Scoped to the detectors that declare their rules in code and do not escalate. The
    capability detector deliberately exceeds a declaration -- the install-hook
    escalation is the largest multiplier in the risk model and it is documented as
    taking a finding to critical -- so it is not in scope here and must not be.
    """

    @staticmethod
    def _declared() -> dict[str, object]:
        from cordon_scanner.detect.binary.detector import BinaryDetector
        from cordon_scanner.detect.supply.advisories.detector import AdvisoryDetector
        from cordon_scanner.detect.supply.dependency import DependencyDetector
        from cordon_scanner.detect.supply.lockfile import LockfileDetector
        from cordon_scanner.detect.supply.manifests.detector import ManifestDetector

        declared: dict[str, object] = {}
        for detector in (
            LockfileDetector,
            ManifestDetector,
            DependencyDetector,
            BinaryDetector,
            AdvisoryDetector,
        ):
            for rule in detector.declared_rules():
                declared[rule.id] = rule.severity
        return declared

    def test_no_finding_exceeds_its_declaration(self) -> None:

        from cordon_scanner import Scanner
        from cordon_scanner.foundation.config.settings import Config

        declared = self._declared()
        result = Scanner(Config.default().with_overrides(use_cache=False)).scan(ROOT / "corpus")
        over = [
            (f.rule_id, f.severity.name, declared[f.rule_id].name, f.location.path)
            for f in result.findings
            if f.rule_id in declared and f.severity > declared[f.rule_id]
        ]
        assert not over, over

    def test_the_two_that_diverged_are_where_they_were_put(self) -> None:
        declared = self._declared()
        from cordon_scanner.foundation.models import Severity

        assert declared["POLICY.LOCKFILE.INTEGRITY.001"] == Severity.MEDIUM
        assert declared["SUSPECT.INSTALL.SCRIPT.001"] == Severity.HIGH


class TestCorpus(CorpusFixtures):
    """The tests of test_corpus.py that stood alone."""

    def test_every_malicious_sample_is_guarded(self) -> None:
        """A sample without an expectation proves nothing.

        `malicious_samples` enumerates only directories that carry an
        `expected.yaml`, so a sample added without one is scanned by nothing and
        asserted by nothing -- it sits in the corpus looking like coverage. Twenty
        four of thirty seven were in that state when this was written.
        """
        if not MALICIOUS.is_dir():
            pytest.skip("corpus/malicious/ is not shipped in the sdist")
        unguarded = sorted(
            p.name
            for p in MALICIOUS.iterdir()
            if p.is_dir() and not (p / "expected.yaml").is_file()
        )
        assert not unguarded, (
            f"malicious samples with no expected.yaml, so nothing asserts they still fire: {unguarded}"
        )

    def test_discovery_is_not_vacuous(self) -> None:
        """A parametrised test over an empty list reports success.

        Shipping only part of the corpus makes that reachable: the directory
        exists, the module runs, and the detection cases quietly become zero. So
        each half asserts it found something whenever its directory is present.
        """
        if MALICIOUS.is_dir():
            assert CorpusHelpers.malicious_samples(), (
                "corpus/malicious exists but no sample was discovered"
            )
        if BENIGN.is_dir():
            assert CorpusHelpers.benign_files(), "corpus/benign exists but no file was discovered"
