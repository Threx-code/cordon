# Architecture

**Product:** Cordon
**Package and CLI:** `cordon_scanner`, `cordon-scanner` (the runtime-analysis component is `cordon_sandbox`, `cordon-sandbox`; see `06-SANDBOX.md`)
**Licence:** Apache-2.0 (open core)
**Implementation:** Python 3.11+, standard library only (no dependencies, no extras)

---

## 1. Architectural style

Cordon is built as **ports and adapters** (hexagonal architecture) around an immutable domain model.

```
  outer                                                                    LAYERS in
   ^   +----------------------------------------------------------------+  test_package_layout.py
   |   | cli  report  mcp  cloud  judge  model  notify      (5)         |
   |   |   user-facing front ends; __main__ is above them   (6)         |
   |   +--------------------------------+-------------------------------+
   |                                    | calls Scanner.scan(target)
   |   +--------------------------------v-------------------------------+
   |   | engine                                         (4)             |
   |   |   phases; reaches adapters only through each layer's           |
   |   |   `base` (protocols) and `registry`                            |
   |   +--------------------------------+-------------------------------+
   |   +--------------------------------v-------------------------------+
   |   | decide                                         (3)             |
   |   |   verdict, intent, points, policy, VEX, decisions              |
   |   +--------------------------------+-------------------------------+
   |   +--------------------------------v-------------------------------+
   |   | adapters (2): detect  ecosystems  intel  images  sources  rules|
   |   +--------------------------------+-------------------------------+
   |   +--------------------------------v-------------------------------+
   |   | analysis                                       (1)             |
   |   |   reading code: facts, never verdicts                          |
   |   +--------------------------------+-------------------------------+
   |   +--------------------------------v-------------------------------+
   |   | foundation  contracts  _native  version        (0)             |
   |   |   shared types; imports nothing above it                       |
   v   +----------------------------------------------------------------+
  inner         an import may point only at the same layer or an inner one
```

- The **domain** (`foundation/models.py`) defines findings, rules, dependencies,
  repositories and results. It imports only other `foundation` modules.
- The **application core** (`engine/engine.py`) orchestrates phases. It depends on
  the domain and on `Protocol` definitions, never on a concrete detector,
  reporter, ecosystem or source.
- The **adapters** implement those protocols. Detectors, reporters and
  notification channels are discovered at runtime through entry points
  (`cordon_scanner.detectors`, `.reporters`, `.notifiers`); the other adapter
  layers are reached through their `registry` module.

Every module's place, and every unit test's (`tests/unit/<place>/`), is listed in
`tests/unit/package_layout.json`; `tests/unit/repository/test_package_layout.py` keeps the table
complete and holds the arrangement to its limits: imports point inward, the engine reaches the
adapters (`detect`, `report`, `ecosystems`, `sources`, `intel`) only through the registry and the
protocols, modules and classes stay within 1,000 lines, functions within 90, directories within 20
modules.

This is not architectural decoration. It buys four specific properties the
product requires:

| Property | How the style delivers it |
|---|---|
| **Extensibility without forking** | A new detector, reporter or notification channel is a class implementing a protocol, registered by entry point; a new ecosystem is a class in `ecosystems/`. The engine never learns its name. |
| **Horizontal scalability** | Detectors are pure functions over immutable inputs with no shared state, so they run unchanged in a thread, a worker process, or a distributed queue. Scaling out is a deployment decision, not a rewrite. |
| **Testability** | Every phase can be driven with a hand-built domain object. Detectors are tested without a filesystem; reporters without a scan. |
| **Auditability** | Detection content lives in versioned data, separate from engine code, so a security team can review rules without reading Python. |

### 1.1 Patterns used, and why

| Pattern | Where | Why here specifically |
|---|---|---|
| Dependency inversion via `Protocol` | detectors, reporters, ecosystems, sources, intel | Structural typing means a third-party plugin implements an interface without importing Cordon's base class, so plugins are not coupled to our release cycle. |
| Plugin registry over entry points | `engine/registry.py` | Built-in components register through the same mechanism third parties use. There is no privileged path, so a broken plugin system fails for us first. |
| Strategy | match kinds, reporters, sources | Adding an output format or a match type is a new class, not a branch in a growing conditional. |
| Pipeline / phases | `engine/engine.py` | Each phase has one input type and one output type, so a phase can be replaced, parallelised or cached in isolation. |
| Immutable value objects | the whole domain | Safe to share across processes, impossible to mutate a result post hoc, and free hashability for deduplication. |
| Specification | `decide/policy.py` | Failure policy is a composable predicate over findings, so gate logic is testable without running a scan. |
| Layered configuration with a ceiling | `foundation/config/settings.py` | Untrusted repository configuration must be able to describe a project without being able to disable its own inspection. |
| Streaming iterators | sources, reporters | Bounds memory on inputs of unknown size, which is a security requirement, not just an efficiency one. |

---

## 2. Governing constraints

Decisions, not preferences. Every later section is downstream of them.

### C1. The core has zero third-party runtime dependencies

Every module of `cordon_scanner` and `cordon_sandbox`, and the build and release
scripts, import only the standard library (`tests/unit/repository/test_no_third_party.py`),
and `pyproject.toml` declares no dependencies and no extras. Provenance is
verified by the project's own code (`intel/provenance`): a dependency's Sigstore
attestation -- the Fulcio certificate and its certificate-transparency timestamp,
the Rekor inclusion proof and signed checkpoint, the DSSE signature over the
pinned digest, and the signer-to-repository identity -- and a Helm chart's or an
Ansible collection's OpenPGP signatures, against the keys the operator gives with
`--keyring`. Keyless signing of uploaded results is the project's own too
(`cloud/keyless`), and so is the JavaScript and TypeScript parser behind the
`kind: ast` rules (`analysis/javascript/front`).

A security tool installs into a privileged position on every developer machine
and CI runner in an organisation, and its dependencies appear in the SBOM of
everyone who adopts it. A supply-chain scanner with a transitive dependency tree
is asking to become the incident it was bought to prevent. This constraint also
makes air-gapped installation a single wheel with nothing to vendor.

### C2. Nothing about the scanned code leaves the machine unless explicitly enabled

A scan never sends the code, its file contents or its dependency names anywhere
by default. The one default request is OSV's list of the advisories changed since the
intel was built (`intel/advisories/osv_delta.py`), plus, in a build that pins a feed
root key, a pull of Cordon's signed intel feed. Neither names a package: both are the
same for everyone, so they reveal nothing about what is scanned, and `--offline` /
`CORDON_OFFLINE=1` removes both. Checks that name a package to a third party (registries, OSV records for a
named package, Amazon's ALAS, an MCP server's package) need `--online`. Advisory data also ships as a local database, so a scan
with no network at all is still a full scan.

There is one network operation and it is not part of scanning: fetching a
`--policy` URL. It requires `--allow-network`, requires a `#sha256=` digest on
the URL, verifies against it, and caches the result so later scans need none. A
configuration file found inside the scanned repository cannot enable it, supply
the URL, or supply the digest.

The feed client is `intel/malware/feed.py`; it makes no request until this build pins a
feed root key (`intel/data/feed-root.json`), and with one it is bounded to three
seconds and never blocks a scan.

### C3. The scan target is untrusted input, including its own configuration

A repository's `cordon.yaml` may **relax nothing** that organisation policy sets.
Precedence is fixed, and the org layer acts as a ceiling rather than a default:

```
CLI flags  >  organisation policy  >  repository cordon.yaml  >  built-in defaults
                     ^ ceiling: a repo setting that breaks it is refused (exit 3), never silently clamped
```

An attacker who can commit to a repository can commit a configuration file. If
that file can add an exclusion, disable a detector or lower a threshold, then
the first thing a payload ships with is a configuration change, and every
control below it is decorative.

### C4. Never execute code from the scan target

No import, no `node`, no `setup.py`, no build tool, no plugin loaded from the
target. Manifests are parsed by Cordon's own parsers; `setup.py` is treated as
source code to analyse, never as a module to import.

Invoking the ecosystem's own tooling to read metadata is the tempting shortcut,
and it is the exact behaviour the product exists to warn about. Once "run the
ecosystem's tool" is an acceptable pattern, the boundary has already moved, and
the end of that road is a resolver executing install hooks.

### C5. Determinism

Identical inputs produce byte-identical findings in a stable order. No timestamps
in finding bodies, sorted iteration everywhere, integer arithmetic in scoring,
and no dependence on worker completion order.

Required for baselines, for diffing two scans, for reproducible CI gates, and for
safe result caching. A cache is only sound if a cache hit is provably identical
to a cold run.

### C6. Anything that produces or suppresses a finding is Python

Other languages appear in exactly two kinds of slot: an optional C extension
(`_native/anchors.c`, the anchor matcher of the YARA-compatible rule engine, section 8.5) whose
pure-Python twin must produce byte-identical output, and packaging shims (the
Action, the Dockerfile, hook shell). Neither decides what is a finding.

### C7. Findings never leak what they found

Evidence is redacted by default: a match span, a hash of the matched bytes, and a
snippet masked according to the rule's evidence policy. A secret detector never
prints the secret. Reports travel further than the repository does.

---

## 3. System overview

```
  CONSUMERS    cordon-scanner CLI | SDK (cordon_scanner.Scanner) | MCP server | cloud agent
                                    |
                                    | Scanner.scan(target) --> ScanResult
                                    v
  +------------------------------------------------------------------------------------+
  | APPLICATION CORE   engine/engine.py   (protocols only, never a concrete adapter)   |
  |                                                                                    |
  |  Source --> Inventory --> Plan --> Execute --> Correlate --> Judge --> Report      |
  +--+-----------+-----------+-----------+------------+-------------+------------+----+
     |           |           |           |            |             |            |
     | files     | manifests | units     | findings   | verdicts,   | model      | bytes
     | + bytes   | lockfiles |           |            | policy gate | review     | of one
     v           v           v           v            v             v            v format
  +---------+ +-----------+ +-----------+ +--------+ +-----------+ +---------+ +----------+
  | sources | | ecosystems| | detect    | | intel  | | decide    | | judge   | | report   |
  | base    | | parse     | | Detector  | | feed + | | points,   | | model   | | Reporter |
  | registry| | manifests | | protocol, | | bundled| | policy,   | | provid- | | protocol |
  |         | | and locks | | pure over | | data,  | | VEX       | | ers     | | text,    |
  |         | |           | | one unit  | | offline| |           | |         | | json,    |
  |         | |           | |           | | first  | |           | |         | | sarif .. |
  +---------+ +-----------+ +-----------+ +--------+ +-----------+ +---------+ +----------+

  Cross-cutting: Limits (foundation/limits.py), cache (engine/cache.py), audit log
  (engine/audit.py), redaction (foundation/text/redact.py), rule packs (rules/).
```

Phases are those named in the `engine/engine.py` docstring; `engine/pipeline/` holds the code of
each (`units`, `facts`, `detection`, `stages`, `graph`, `hooks`, `history`, `results`, ...).

### 3.1 Package layout

Layers, inner to outer; a module imports only its own layer and those inside it. An adapter
layer's ports are its `base` (the protocols) and its `registry` (what implements them); the
engine imports an adapter layer through nothing else.

```
src/cordon_scanner/
  __init__.py             Public SDK surface. Everything else is internal.
  version.py              Engine, rule-pack and schema versions
  __main__.py             `python -m cordon_scanner`

  _native/                The optional C extension (anchors.c), section 8.5
  contracts/              The published record shapes: schemas, reason codes, digests, catalogue
  foundation/             The domain: shared types and utilities; imports nothing above it
    models.py results.py rule_model.py capabilities.py
                          Findings, rules, dependencies, repositories, results
    dependencies.py       A dependency's source and resolution; EcosystemFacts, the port the
                          ecosystems layer answers for it
    errors.py limits.py content.py paths.py
                          Typed errors, resource governance, lazy file content, where files are
    config/               Layered configuration: settings, parser, resolver, policy
    files/                Walking, globs, atomic writes, spill, windows over large files, seals
    formats/ text/        Hardened readers (restricted YAML, XML, JSONC); comments, prose, redaction
  analysis/               Reading code: facts, never verdicts
    javascript/ python/ go/ dotnet/ jvm/ nix/ formats/ gates/ shared/
  detect/                 Detectors: base.py (the contract), catalogue.py, registry.py, then
    code/ agents/ supply/ binary/ infra/ secrets/ source/
  ecosystems/             Package-ecosystem adapters: base.py, registry.py, packages/, infra/
  intel/                  Knowledge from outside the scanned content, offline-first: registry.py,
    advisories/ malware/ registries/ provenance/ store/
  images/                 Container images: layers, OS packages, distribution advisories
  sources/                Where a scan's files come from: base, registry, archive, git, package
  rules/                  Rule loading, validation, compilation; the built-in packs
  decide/                 Package-level decisions: verdict, intent, points, policy, VEX
  engine/                 Running a scan
    engine.py             Phase orchestration
    pipeline/             The phases: units, facts, detection, stages, graph, hooks, results
    registry.py           Plugin discovery and registration (entry points)
    parallel.py cache.py audit.py guard.py incoming.py
                          The worker pool, the incremental cache, the audit log, the guard
  judge/ model/           The optional reviewing model and the verdict model
  notify/                 Notifications: notifier, events, transport, channels/
  report/                 Output adapters, each a Reporter
  cli/                    The command line
    main.py               Dispatch: each command's handler, and the typed exit codes
    parser.py             The parser: every command's own arguments, in help order
    commands/             One module per command, holding its arguments and its code;
                          scan/ (by phase: options, command, enrichment, output, ...)
                          and account/ (login, logout, whoami) as sub-packages
  mcp/                    The MCP server for AI agents
    server.py             The protocol: stdio, tools/list, tools/call, cancellation
    tools/                base.py (what every tool shares), one module per tool
                          family (packages, workspace, agents, machine, knowledge),
                          catalogue.py (the definitions, in a fixed order)
  cloud/                  The cloud agent: sign-in, runner, device inventory, results upload

tests/unit/               Mirrors src: tests/unit/<place>/test_<module>.py, plus
                          repository/ (docs, release, layout), bench/, sandbox/
```

Where each module and each unit test goes is `tests/unit/package_layout.json`; a new file adds
its line there in the same commit.

---

## 4. Domain model

Detailed in `foundation/models.py`. The load-bearing decisions:

### 4.1 Five categories

```
  Category (foundation/models.py)    what the finding claims
  ---------------------------------  ----------------------------------------------
  MALICIOUS    "malicious"           evidence of intent to harm
  SUSPICIOUS   "suspicious"          a capability with no legitimate reason here
  VULNERABLE   "vulnerable"          a known weakness in something depended upon
  POLICY       "policy"              an organisational rule, not a security property
  OPERATIONAL  "operational"         the scan itself was degraded
```

The first four separate problems with different owners and urgencies. The fifth exists because a
scan that timed out, or skipped files it could not read, is neither clean nor
compromised. Without a category for it, a degraded scan has two options and both
are wrong: report success, which is a false negative that looks like a pass, or
fail the build, which trains people to ignore the tool.

### 4.2 Severity and confidence are independent axes

Severity is impact if real. Confidence is probability it is real. Fusing them
into one "priority" number makes a rule set unshippable, because a
dynamic-execution call is high impact and only moderately indicative on its own:
one axis forces the author to choose between never firing and firing constantly.

`Confidence.HIGH` carries an enforced meaning -- the rule was evaluated against
the benign corpus and matched nothing -- so false-positive control is a load-time
invariant rather than a review-time opinion.

### 4.3 Fingerprints exclude position

```
fingerprint = sha256(rule_id NUL package-or-path NUL enclosing_symbol NUL normalised_match)[:16]
```

`normalised_match` is the evidence snippet with whitespace runs collapsed (or the match hash when
there is no snippet); for `SECRET.*` rules it is empty, so a fingerprint never depends on the
secret. A renamed rule keeps the fingerprints it had. Four features depend on this: deduplication, baselines, suppression matching, and
SARIF `partialFingerprints`.

Line numbers are deliberately excluded. Including position is the common mistake
and it is fatal to adoption: adding an import at the top of a file shifts every
line below it, every alert in that file re-fires as new, and people learn to
dismiss the tool in bulk.

---

## 5. Sources

```
  scan TARGET
      |
      +-- directory ---------------> WorkingTreeSource   files as they are on disk
      |                                 |  --tracked / --git-diff REF narrow which files:
      |                                 |  GitPathSource
      +-- --staged ----------------> GitIndexSource      blobs from the git index
      +-- clone / pull ------------> GitTreeSource       one commit's tree from git's objects,
      |                                                  scanned before anything is checked out
      +-- archive file ------------> ArchiveReader       members read in memory, never unpacked
      |                                                  to disk (sources/archive.py)
      `-- pkg:TYPE/NAME@VERSION ---> PackageTarget       registry artefact, digest-checked,
                                       needs --online      then read by the same ArchiveReader
                         |
                         v  FileSource protocol (sources/base.py)
              entries(root, walker) -> WalkEntry      which files
              load(entry, limits)   -> FileContent    their bytes (or Skipped, with a reason)
              parallel_safe, yields_the_whole_walk    may workers re-read from disk?
```

The engine knows only the `FileSource` protocol (`id`, `entries`, `load`, `parallel_safe`,
`yields_the_whole_walk`). Archive suffixes read: `.zip .whl .jar .war .ear .nupkg .vsix .aar .apk
.egg .tar .tar.gz .tgz .tar.bz2 .tbz2 .tar.xz .txz .crate .gem .conda .tar.zst .tzst` (the
`ARCHIVE_SUFFIXES` table in `sources/archive.py`); the same layer also reads RAR and 7-Zip.

**Staged scanning reads the git index, not the working tree.** This is a source
concern rather than a flag threaded through detectors, and it matters: a scanner
that reads from disk in staged mode can be defeated by staging a poisoned file
and restoring the clean version on disk, because the poisoned blob is what gets
committed while the clean one is what gets scanned. `GitIndexSource` reads the
staged blobs and scans those. For the same reason a git-backed source is never
`parallel_safe`: a worker that re-read by path would scan the working tree.

Narrowing applies only to file analysis. Inventory, dependency and manifest checks
always run against the whole tree, because a malicious transitive dependency
appears in no diff.

---

## 6. Detection engine

### 6.1 The detector contract

```python
class Detector(Protocol):
    id: str
    version: str
    categories: frozenset[Category]
    requires: DetectorRequirements   # content, ast, dependencies, repository, network, condemned

    def applicable(self, ctx: ScanContext) -> bool:
        """Cheap check against the inventory. Performs no file reads."""

    def inspect(self, unit: Unit, ctx: ScanContext) -> Iterable[Finding]:
        """Pure. No I/O outside `unit`, no global state, safe to call from a
        worker process."""
```

The engine asserts that returned findings are located within the unit that was
passed, and a detector that declares `requires.network` is skipped when the scan
is offline. This is what makes distributed execution a deployment choice rather
than an engine change.

A unit is a `FileUnit`, a `GraphUnit` (the resolved dependency graph) or a
`RepositoryUnit` (`detect/base.py`).

### 6.2 Detectors

Every built-in detector registers through the `cordon_scanner.detectors` entry point
group in `pyproject.toml`, the same way a third party would, and the engine refuses to run
if any of them cannot be loaded.

| Area (`detect/`) | Detector ids |
|---|---|
| `code` | `capability`, `obfuscation`, `pack-rules`, `code-reuse`, `code-model` |
| `binary` | `binary`, `formats`, `clamav`, `rule-file` |
| `supply` | `manifest`, `lockfile`, `dependency`, `advisory`, `attestation`, `provenance`, `registry`, `sbom`, `slopsquat`, `license`, `os-packages`, `package-policy`, `obfuscated-hook`, `campaign-sibling`, `recipe-digest` |
| `agents` | `agents`, `agent-judge`, `model`, `mcp-live`, `mcp-packages` |
| `infra` | `config` (CI, container and repository configuration), `iac` |
| `secrets` | `secrets` |
| `source` | `vcs` |

The list is `[project.entry-points."cordon_scanner.detectors"]`; the rules each one
reports are in `05-COVERAGE-MATRIX.md`.

### 6.3 Layered execution

```
Layer 0  Inventory      repository shape, languages, ecosystems, hooks    (section 9)
Layer 1  Cheap content  one pass over each file's bytes
Layer 2  Structural     parse manifests, lockfiles, CI configs, Dockerfiles
Layer 3  Semantic       AST rules: Python (stdlib `ast`) and JavaScript/TypeScript (own parser)
Layer 4  Graph          resolved dependency graph, transitive analysis      (section 10)
Layer 5  Correlation    composite rules across layers                       (section 7)
```

Layer 1 is the hot path and its design decides whether the tool is adoptable at
all. A commit-time guard that costs noticeably more than a second gets bypassed,
and a bypassed guard protects nothing:

- Enabled regex rules compile into **combined alternation patterns**
  (`rules/derivations.py`, `rules/anchored.py`), so a file is not matched once per rule.
- **Literal gates** run first (`rules/anchored.py`): a branch is tried only where its
  literal anchor occurs, so a file without the anchors skips the regex work.
- Files are read once as `bytes` and matched as bytes; decoding happens only when
  a match needs evidence.
- Binary files are detected by a NUL byte in the first 8 KiB and excluded from
  content rules, so tracked images cannot produce coincidental matches.
- A file is skipped only for reasons that produce an `OPERATIONAL` finding.

### 6.4 Capability primitives: the portable core

Signature detection does not generalise. A rule written against a campaign's
indicators stops working when the campaign changes a string, and it never worked
for another language at all.

Capability detection generalises, because the primitives are forced by the
attacker's objective rather than chosen by them. To exfiltrate, code must read
something sensitive and send it somewhere. To run a second stage, it must decode
a payload and execute it. Those requirements hold in every language and there are
only a handful of them.

Each language's rule file supplies patterns for the same names. The table
below shows the core ones with illustrative patterns; the full set is the
`Capability` enum in `foundation/capabilities.py`: `DECODE`, `EXECUTE`,
`DECOMPRESS`, `DESERIALIZE`, `SPAWN`, `CREDENTIAL`, `COLLECT`, `LATERAL`, `EXPOSE`,
`RECONNAISSANCE`, `EGRESS`, `PERSIST`, `DYNAMIC_DISPATCH`, `FETCH_EXEC`,
`ANTI_ANALYSIS`, `DELAY`, `WALLET`, `TARGETING`, `DESTROY`, `AGENT`, `FLOW`, `MINE`.

`DESERIALIZE`, `DECOMPRESS`, `WALLET` and `DELAY` exist because a primitive was standing in for a different
act, and each was found the same way: a composite whose own message claimed
something the capability could not support. `DESERIALIZE` was inside `EXECUTE`,
which made "decode and execute" true of base64 wrapped around a pickle -- every
Python cache ever written. `DECOMPRESS` was inside `DECODE`, which made every
self-updater a second-stage loader. `WALLET` was inside `MINE`, which made a
donation button cryptocurrency mining. Splitting a primitive is what the model
does instead of adding an exception.

| Primitive | JavaScript | Python | Shell | Java | Go |
|---|---|---|---|---|---|
| `DECODE` | `atob(`, `Buffer.from(...,'base64')` | `base64.b64decode`, `codecs.decode` | `base64 -d` | `Base64.getDecoder` | `base64.StdEncoding` |
| `DECOMPRESS` | `zlib.gunzip` | `zlib.decompress`, `tarfile.open` | - | - | `gzip.NewReader` |
| `EXECUTE` | `eval(`, `new Function(`, `vm.runIn` | `eval`, `exec`, `compile`, `marshal.loads` | `eval`, `source` | `ScriptEngine`, `defineClass` | `plugin.Open` |
| `DESERIALIZE` | - | `pickle.loads`, unsafe `yaml.load` | - | `readObject` | - |
| `SPAWN` | `child_process`, `execSync` | `subprocess`, `os.system`, `os.popen` | backticks, `$( )` | `Runtime.exec`, `ProcessBuilder` | `exec.Command` |
| `CREDENTIAL` | `process.env`, `.npmrc`, `.ssh/` | `os.environ`, `~/.aws`, `.pypirc` | `$HOME/.ssh` | `System.getenv` | `os.Getenv` |
| `EGRESS` | `fetch(`, `axios`, `sendBeacon(` | `requests`, `urllib`, `socket` | `curl`, `wget`, `/dev/tcp` | `HttpClient` | `http.Get`, `net.Dial` |
| `PERSIST` | shell profile writes, launchd | `crontab`, shell profile | `crontab`, systemd unit | - | - |

Composite rules are written **once**, against the names:

```
SUSPECT.DECODE_EXEC.001    DECODE and (EXECUTE or SPAWN), within 10 lines     file
SUSPECT.EXFIL.001          CREDENTIAL and EGRESS and (EXECUTE or SPAWN)       file
MALWARE.EXFIL.001          CREDENTIAL and EGRESS                              install hook
MALWARE.DROPPER.001        EGRESS and SPAWN (more conditions in the file)     install hook

(shapes simplified: rules/builtin/composites.yaml holds the exact conditions)
```

**Execution context is a severity multiplier, not a separate rule.** The same
capability pair is moderate in application code and critical in a `postinstall`
hook, because install-time code runs unprompted, as the developer, with the
developer's full environment, before any test, review or container boundary
applies. Modelling context as a multiplier rather than duplicating rules is what
keeps the rule set small enough to audit.

### 6.5 Adding a language

```
  new language
      |
      +--> analysis/shared/languages.py    LanguageRegistry.EXTENSIONS: suffix -> language id
      |                                    (shebangs and content sniffing live there too)
      +--> rules/builtin/capabilities-<name>.yaml   capability primitives for that language
      `--> ecosystems/packages/<eco>.py     only if it has manifests; one class per ecosystem,
                                            registered in ecosystems/registry.py
```

Language identification and capability rules are data. No detector or engine
file changes. This is the test the architecture must keep passing.

---

## 7. Correlation, deduplication and risk

### 7.1 Correlation

Layer 5 receives all findings plus the inventory and produces:

- **Composite findings** from n-ary capability rules. Contributing findings are
  retained but demoted to `INFO` and linked, so a reviewer sees one failure with
  a visible chain instead of three unexplained ones.
- **Chain findings** for a malicious transitive dependency: one finding carrying
  the whole path, not one per hop.
- **Escalations** where context raises severity, with the escalation recorded in
  the explanation rather than applied invisibly.

### 7.2 Deduplication

Keyed on fingerprint. Identical fingerprints collapse with an occurrence count;
different rules at one location stay separate because they are different claims;
a composite absorbs its contributors by demotion rather than deletion.

### 7.3 Risk scoring

Explainable by construction: a declared sum of integer factors over a severity
base scaled by a confidence weight, clamped to 0-100.

| Factor | Points | Condition |
|---|---|---|
| base | 10 / 25 / 45 / 70 / 90 | INFO / LOW / MEDIUM / HIGH / CRITICAL |
| confidence weight | x0.5 / x0.75 / x1.0 / x1.1 | LOW / MEDIUM / HIGH / CONFIRMED |
| `install_time` | +15 | Executes during install or build |
| `credential_access` | +12 | Touches environment, key material or cloud tokens |
| `network_egress` | +10 | Outbound network capability present |
| `obfuscated` | +10 | Content is encoded, packed or escaped |
| `transitive_depth` | -2 per hop, floor -6 | Deeper dependencies are less directly controlled |
| `reachable` | +8 | Reachability analysis indicates the path is used |
| `direct_dependency` | +5 | Declared in the project's own manifest |
| `binary_payload` | +8 | Unexpected binary or executable content |
| `no_fix_available` | +5 | Vulnerability with no patched version |
| `dev_only` | -8 | Confined to a development dependency |

Every finding carries the factor list that produced its score, and weights live
in versioned policy. A score nobody can reconstruct is a score nobody trusts, and
a score nobody trusts gets configured away.

---

## 8. Rule engine

### 8.1 Rules are versioned data

Detection rules fail silently by nature. A path filter stops matching, a pattern
is invalidated by a syntax change, an escape is mangled in a refactor: the rule
matches nothing, the scan exits successfully, and no signal anywhere indicates a
problem. The gate looks green precisely because the check is broken.

Rules are therefore authored as YAML, versioned independently of the engine,
content-hashed (and, when delivered through the signed feed, signed), and required to carry
executable self-tests.

### 8.2 Pack format

An abridged rule, in the shape of `rules/builtin/composites.yaml` (the loader is `rules/loader.py`):

```yaml
pack:
  id: cordon.javascript
  version: 1.0.0
  license: Apache-2.0
  requires_engine: ">=1.0,<2.0"

rules:
  - id: SUSPECT.DECODE_EXEC.001
    version: 1.0.0
    category: suspicious
    severity: high
    confidence: medium
    title: Encoded payload decoded and executed in the same file
    message: >
      This file decodes a string and passes the result to a dynamic-execution
      primitive. Together these are the standard second-stage loader shape:
      the payload is not visible in review because it is not present as code
      until runtime.
    remediation: >
      Remove the dynamic execution. If data must be decoded, decode it into a
      value, never into code.
    languages: [javascript, typescript]
    evidence_policy: masked
    match:
      kind: composite
      scope: file
      all:
        - capability: decode
        - any:
            - capability: execute
            - capability: spawn
    tests:
      positive:
        - "const p = atob(BLOB); eval(p);"
      negative:
        - "const decoded = atob(userAvatar); img.src = decoded;"
```

`tests` is mandatory: the loader refuses a rule without them. `provenance` is
mandatory for `category: malicious`, with a kind of `incident`, `research`,
`advisory`, `community` or `synthetic`; incident-derived rules are protected
against silent removal. A rule may not declare `confidence: high` if it has a recorded non-zero
baseline against the benign corpus; the loader refuses the pack.

### 8.3 Match kinds

| Kind | Description | Layer |
|---|---|---|
| `literal` | Exact byte substring. Fastest; used for known indicators. | 1 |
| `regex` | Validated safe subset. No backreferences, no unbounded nesting. | 1 |
| `entropy` | Shannon entropy over a window with a shape guard. | 1 |
| `structural` | Query over a parsed manifest or configuration. | 2 |
| `ast` | Resolved calls. Python (stdlib `ast`) and JavaScript/TypeScript (`analysis/javascript/front`) are built in; other languages are scanned by the regex tier. | 3 |
| `graph` | Predicate over the dependency graph. | 4 |
| `composite` | Boolean expression over other rules, with a scope. | 5 |

Pattern safety is enforced at pack load, not at match time. A rule pack must not
be able to hang the scanner, and organisations author their own rules.

### 8.5 The native accelerator and its Python twins

The YARA-compatible rule engine (`detect/binary/rule_engine`) has one optional C extension,
`cordon_scanner._native._anchors` (`src/cordon_scanner/_native/anchors.c`), built when the wheel's
build has a compiler (`[[tool.cordon-build.native]]` in `pyproject.toml`). Every call it offers has
a Python twin that gives the same answer, so a wheel without it finds exactly what a wheel with it
finds (constraint C6), only more slowly.

```
  rule file + file bytes
          |
          v
  +----------------------+  native?  +--------------------------------+---------------------------+
  | anchoring.automaton  |---------->| C (_anchors)                   | Python twin               |
  +----------------------+           +--------------------------------+---------------------------+
          |                          | Automaton.present / .positions | NeedleSet, bytes.find     |
          |                          | check_text                     | TextCheck.at              |
          |                          | text_hits                      | scan._Hunt, text parts    |
          |                          | hex_hits                       | scan._Hunt + Lanes        |
          |                          +--------------------------------+---------------------------+
          v
  matches (start, length) -- identical either way, held by the properties below
```

- **What runs in C.** Which anchors occur, and where (an Aho-Corasick automaton, case-folded or not).
  The text check at each candidate offset. A text string's whole find (`text_hits`), and a plain hex
  string's whole find (`hex_hits`, a step-for-step port of `threads.Lanes`). Every other string
  (regular expressions, hex with alternatives or heavy jumps, base64, linked parts) is found by the
  Python hunt. A string is found natively only from `NeedleSet.FEW` anchors up.
- **When it is used.** Whenever the extension imports. `CORDON_NO_NATIVE=1` turns it off for a
  process, and the engine reads everything in Python.
- **How to tell.** `cordon-scanner --version` prints a second line: `native: yes, native anchor
  matcher (sha256 <digest of the loaded binary>)`, or `native: no, Python anchor matcher (<why>)`.
  The rule file's load status says the same.
- **Bounds.** The time allowed for a match is read inside the C loops as the hunt reads it (the
  first event and every 4,096th), and every argument the extension takes is bounded on entry
  (ValueError or TypeError, never a read outside the data).
- **Proof that the twins agree.** Hypothesis properties in
  `tests/unit/detect/binary/rule_engine/`: `test_native_anchors` (the automaton and `check_text`),
  `test_text_find`, `test_hex_find`. They run 500 cases by default and 100,000 for the recorded
  proof (`CORDON_TEXTFIND_EXAMPLES` and its siblings). The libFuzzer harness
  `scripts/native/fuzz_anchors.c` runs every call under ASan and UBSan against naive checks of its
  own (`make fuzz-native`, needs clang).

### 8.4 Suppression

```yaml
suppressions:
  - rule: SUSPECT.REGISTRY.SELF_PUBLISH.001
    path: scripts/release.mjs
    justification: >
      The release script publishes this package from the release workflow.
      It is repository tooling, left out of the published files, so nothing
      that installs the package runs it.
    approved_by: security-team
    expires: 2027-01-01
```

A suppression names **a rule and a path together**, never one alone. A rule-only
suppression disables a detection everywhere, including where it would have
mattered. A path-only suppression -- the familiar directory exclusion -- exempts a
location from every rule, and vendored or generated directories are precisely
where a payload prefers to sit.

`justification` and `expires` are mandatory, the maximum lifetime is bounded, an
expired suppression stops suppressing and emits a `POLICY` finding, `MALICIOUS`
findings are not suppressible at repository level, and suppressed findings remain
in the output rather than disappearing from it.

---

## 9. Repository and project detection

Layer 0 produces a `Repository` (`foundation/results.py`), which is what makes detector selection automatic.

```
  files + manifests --> engine/inventory.py --> Repository
                                                 |
     is_git, revision, remote, branch -----------+
     languages        LanguageStat (by bytes) ---+
     ecosystems       ids found                  |
     ci_systems, build_systems, containers, iac -+
     hooks            every install or build hook+--> scoring: install_time (+15)
     file_count, total_bytes                     |
     projects         one Project per root: -----+--> detectors scoped per project
                      path, ecosystem, manifests,
                      lockfiles, languages, framework, name
```

`cordon-scanner inventory` prints it.

**Monorepos are modelled as N projects.** Detectors are selected and scoped per
project, so Python rules never run against a TypeScript subtree. Without this, a
polyglot repository gets the union of every rule applied to every file, producing
both false positives and, worse, false negatives when a noisy rule is disabled
globally to quieten one subtree.

**Install hooks are a first-class inventory output**, because execution context
is the largest risk multiplier in the scoring model.

---

## 10. Dependency analysis

### 10.1 Ecosystem contract

```python
class Ecosystem(Protocol):
    id: str
    purl_type: str
    manifest_globs: tuple[str, ...]
    lockfile_globs: tuple[str, ...]
    registry_hosts: frozenset[str]

    def parse_manifest(self, content: FileContent) -> Manifest: ...
    def parse_lockfile(self, content: FileContent) -> LockGraph: ...
    def normalize_name(self, name: str) -> str: ...
    def to_dependencies(
        self, graph: LockGraph, *, project: str | None = None
    ) -> tuple[Dependency, ...]: ...
    def is_registry_host(self, url: str | None) -> bool: ...
    def qualifiers(self, platform: tuple[str, ...]) -> str: ...
    def not_run_at_install(self, path: str, text: str) -> list[tuple[int, int]]: ...
```

(`ecosystems/base.py`; shown without the docstrings.)

`normalize_name` matters more than it appears. Name equivalence rules differ per
ecosystem -- separator folding, case handling, group-and-artifact composition,
case-encoded module paths -- and typosquat detection is meaningless without them.
Getting this wrong is where most tools generate their false positives.

Each ecosystem is a class under `ecosystems/` and touches no core file.
`docs/07-ECOSYSTEMS.md` is generated from the registry and lists, per ecosystem,
the files read and the checks that reach it -- the list to read rather than any
sentence here, because that one cannot go stale.

### 10.2 Graph construction

Built from the **lockfile**. Never resolved over the network and never by
invoking the package manager (C2, C4): running the ecosystem's resolver means
executing untrusted tooling against attacker-controlled metadata, and it makes
results non-reproducible because a resolver consults a live registry.

The absence of a lockfile is itself a `POLICY` finding, because it means what
will be installed is not knowable in advance.

### 10.3 Analyses

```
  lockfile + manifests --> dependency graph --+--> intel (bundled, offline)   known malicious / vulnerable
                                              +--> names                      typosquat, confusion, unvetted
                                              +--> where it resolves from     source, host, mutable ref
                                              +--> lockfile entries           integrity
                                              `--> release facts (--online)   yanked, deprecated, abandoned
```

| Analysis | What it reads | Rules (`05-COVERAGE-MATRIX.md`) | Category |
|---|---|---|---|
| Known malicious | The dependency's package URL or artefact hash against the local intel database | `MALWARE.DEPENDENCY.KNOWN.001` | `MALICIOUS` |
| Malicious by its own content | A declared dependency's archive, scanned from a `--dependency-store` or fetched with `--online` | `MALWARE.DEPENDENCY.PAYLOAD.001` | `MALICIOUS` |
| Known vulnerable | Range matching against the bundled advisory database | `VULNERABLE.DEPENDENCY.KNOWN.001`, `.EXPLOITED.001` | `VULNERABLE` |
| Typosquat | A name one edit from a popular package that is not itself a known package | `SUSPECT.DEPENDENCY.TYPOSQUAT.001` | `SUSPICIOUS` |
| Invented names | A name that is a documented AI hallucination, is new and unknown, or does not exist on its registry | `SUSPECT.DEPENDENCY.HALLUCINATED.001`, `.UNVETTED.001`, `.UNREGISTERED.001` | `SUSPICIOUS` |
| Dependency confusion | An internal name resolved from a public registry, a private index merged with a public one, a local name shared with a known-malicious one | `SUSPECT.DEPENDENCY.CONFUSION.001`, `.SOURCE_PRIORITY.001`, `.LOCAL_SHADOW.001` | `SUSPICIOUS` |
| Non-registry source | Resolution from a git URL, a URL, a plain-HTTP source or an unknown host, which bypasses lockfile integrity and advisory matching | `POLICY.DEPENDENCY.SOURCE.001`, `SUSPECT.DEPENDENCY.SOURCE.001`, `.UNKNOWN_HOST.001`, `.REMOTE_TARBALL.001`, `POLICY.DEPENDENCY.MUTABLE_REF.001`, `.CLEARTEXT_SOURCE.001` | `POLICY` / `SUSPICIOUS` |
| Integrity | A dependency or lockfile entry with no hash, a value that is not a hash, or one version locked with two different hashes | `POLICY.DEPENDENCY.INTEGRITY.001`, `POLICY.LOCKFILE.INTEGRITY.001`, `SUSPECT.LOCKFILE.INTEGRITY_MALFORMED.001`, `.INTEGRITY_CONFLICT.001` | `POLICY` / `SUSPICIOUS` |
| A pin that should not be held | A version its publisher withdrew or deprecated (for a security reason or not), one far behind the current release, or npm's security placeholder | `SUSPECT.DEPENDENCY.YANKED.001`, `.DEPRECATED_SECURITY.001`, `POLICY.DEPENDENCY.DEPRECATED.001`, `.DOWNGRADE.001`, `.SECURITY_PLACEHOLDER.001` | `POLICY` / `SUSPICIOUS` |
| Abandonment | No release in five years, or abandoned by its maintainer | `POLICY.DEPENDENCY.UNMAINTAINED.001`, `.ABANDONED.001` | `POLICY` |

The integrity conflict is the one worth calling out: one version locked with two different hashes
means the content behind a name that was already reviewed has been replaced. What a release adds
against the one before it (a new install hook, a new capability, a dependency published days ago)
is the `review` command and `--compare-with` (`SUSPECT.RELEASE.NEW_YOUNG_DEPENDENCY.001` is one
of its rules).

---

## 11. Hardening against hostile input

Full treatment in `02-THREAT-MODEL.md`. The architectural hooks:

- `Limits` is passed to every source and detector and is not optional.
- Reaching a limit produces an `OPERATIONAL` finding, never a silent skip, and
  `ScanResult.complete` records whether the scan was whole.
- `sources/archive.py` is the only code that expands an archive into files a scan
  reads. It enforces an incremental compression-ratio ceiling (`Limits.max_archive_ratio`),
  rejects absolute and traversing paths, refuses links, and caps entry count
  (`max_archive_entries`) and nesting depth (`max_archive_depth`). Format
  readers that open their own container in memory (Office documents, APKs, VBA
  projects, model pickles, Helm charts, a JAR's manifest) each read a bounded
  number of members, each to a byte limit.
- No path from the scan target reaches a shell. No call anywhere passes
  `shell=True` or uses `os.system` or `os.popen`; the modules that start a process
  (git, the scanner's own workers, the sandbox's container runtime) pass a fixed
  argument list, with separators and timeouts.

---

## 12. Extension points

```
  third-party package ---- entry point group ----> loaded by engine/registry.py
                                                          |
     cordon_scanner.detectors   Detector      ----+       |  only when allow_plugins is on
     cordon_scanner.reporters   Reporter      ----+-------+  (operator config or policy;
     cordon_scanner.notifiers   Channel       ----+       |   a scanned repository's cordon.yaml
                                                          |   cannot turn it on)
                                                          v
                                          a built-in's name cannot be taken: the entry is
                                          recorded as shadowed, the built-in still loads
```

| Extension | Mechanism | Core change |
|---|---|---|
| New rule | YAML in a pack (`rules/builtin/`) | none |
| New language | an entry in `analysis/shared/languages.py` plus a rule file | none |
| New ecosystem | an `Ecosystem` class in `ecosystems/`, registered in `ecosystems/registry.py` | none to the engine |
| New detector | `Detector` implementation, entry point `cordon_scanner.detectors` | none |
| New reporter | `Reporter` implementation, entry point `cordon_scanner.reporters` | none |
| New notification channel | `Channel` implementation, entry point `cordon_scanner.notifiers` | none |
| Language-model backend | entry point `cordon_scanner.model_providers` (`--judge`) | none |
| Command-line front end | entry point `cordon_scanner.commands` (`cordon-scanner mcp`) | none |
| Organisation policy | YAML (`--policy`) | none |

Third-party plugins are **disabled by default**: `allow_plugins` is `false`, and a
scanned repository's own configuration cannot turn it on (the setting is withheld
from it and reported at HIGH). A scanner that silently loads executable plugins from its
environment has the same shape as the attacks it detects. Plugins are never
loaded from the scanned repository (C3, C4).
