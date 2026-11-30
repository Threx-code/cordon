# Operations

Performance, testing, release and deployment.

---

## 1. Performance and scalability

### 1.1 Performance is a security property

A commit-time guard that costs noticeably more than a second gets bypassed, and a bypassed
guard protects nothing. A CI stage slow enough to be resented acquires an exemption. Latency
is the difference between a control that runs and one that is routed around.

```
  git commit            git push               pull request / push to main      nightly
  +-----------+        +--------------+        +----------------------------+   +---------+
  | pre-commit|        | pre-push     |        | CI scan                    |   | latency |
  | hook:     |  ok    | hook:        |  ok    | cordon-scanner scan        |   | soaks   |
  | scan      |------->| scan         |------->| (cold, or cache restored)  |   +---------+
  | --staged  |        | --tracked    |        +-------------+--------------+
  +-----+-----+        | --history    |                      |
        |              +------+-------+              over the ceiling in
   over 1 s: people    block  |  pass                section 1.1: the
   bypass the hook            v                      latency job fails
```

| Scenario | Target | Ceiling | Measured |
|---|---|---|---|
| Pre-commit, 8 of 5,000 staged | < 300 ms | 1 s | 0.31 s |
| Pre-commit, 2,000 staged | 1 s | 3 s reported; 7.5 s CPU asserted | 3.0 s |
| 1,000-file repository, cold | < 2 s | 5 s | 2.4 s |
| 50,000-file monorepo, cold | < 45 s | 180 s | 32.8 s |
| 50,000-file monorepo, incremental | < 3 s | 10 s | 5.2 s |

The measured column is a four-core container. `tests/perf/test_budgets.py` runs under
`pytest -m perf` (workflow `latency.yml`: pushes to main, release tags, pull requests that touch
`src/`, `tests/perf/`, `pyproject.toml` or `ci/`, and nightly with the memory soaks). Each run
prints its number. Only the ceilings are asserted, not the targets, because a shared runner is
too variable for a 300 ms assertion and a check that fails at random is one people re-run
rather than read. CI asserts a multiple of each ceiling (`CORDON_PERF_ALLOWANCE`); the printed
figures are always the true ones.

**The incremental target is not met, for a structural reason.** A warm scan still opens every
file, because the cache is addressed by content and computing the address means reading the
bytes: about 1.2 s of reading and hashing plus 1.7 s of reading cache entries on the
reference machine, which is roughly the I/O floor. Trusting `(size, mtime)` would skip the
read, and would be a blinding vector: an attacker can pad an edited file back to its former
size and restore its mtime in one call, and the scan would reuse the clean result cached for
the original. So the read stays.

### 1.2 How a scan is organised

```
  files (walk; pruned dirs such as node_modules are not descended into)
     |
     v
  +-----------------------+  hit: findings stored for this exact input
  | cache lookup          |------------------------------------------+
  +-----------+-----------+                                          |
              | miss                                                 |
              v                                                      |
  +-----------------------+   batches sized by bytes                 |
  | worker processes      |   (none below ~400 small files;          |
  |  read file once       |    at most 16; --jobs N overrides)       |
  |  anchor pass: one     |                                          |
  |  Aho-Corasick sweep   |                                          |
  |  for many byte needles|                                          |
  |  detectors, rules     |                                          |
  +-----------+-----------+                                          |
              | findings + input index                               |
              v                                                      v
  +---------------------------------------------------------------------+
  | reorder to input order -> graph passes (dependency, correlation)    |
  | -> ScanResult (sorted by path, rule id, fingerprint)                |
  +---------------------------------------------------------------------+
```

What the diagram rests on:

- **Processes, not threads.** Matching is CPU-bound; each worker has its own memory, which
  bounds what a pathological input can do. Workers are initialised once (rules compiled once
  per worker), not per task. `engine/parallel.py`.
- **Parallelism is off for small scans.** A pool costs tens of milliseconds per worker, more
  than a few hundred files take, and a pre-commit hook must not pay it.
- **Order is restored.** Workers return their input index; the caller reorders, so two runs
  give identical output regardless of scheduling.
- **One anchor matcher.** Rule anchors are matched in one pass by an Aho-Corasick automaton: a
  native C extension when it is importable, else pure Python at roughly nine times the match
  time. The result's `matcher` field and `--version` say which ran, and a stale native build
  prints one stderr warning.
- **`--staged` reads through one `git cat-file --batch` process**, not one `git show` per file
  (a 2,000-file commit would otherwise start 2,000 processes).
- **Advisory data is read per ecosystem**, on the first question about that ecosystem.
- Graph-level analyses (dependency, correlation) are not file-cached; they depend on the whole
  graph.

### 1.3 The cache

```
  key = sha256( cache version | schema version | file content hash | rule pack hash
                | config hash | detector signature | path | hook or plain | language )

  detector signature = each detector's version and the hash of its module,
                       plus a hash of every file of the installed package
```

Any rule, configuration, detector or engine change misses every affected entry. A stale cached
"clean" is a false negative, so over-invalidating (a slower scan) is the chosen failure. The
path, the language and whether the file runs at install time are in the key because identical
code is suspicious in an application module and malicious in an install hook.

```
  ~/.cache/cordon/            entries (CORDON_CACHE_DIR, else $XDG_CACHE_HOME/cordon)
  ~/.cache/cordon/advisories  synced advisory data and feed overlays
  <account home>/.cache/cordon  the entries' authentication key (not movable by the environment)
```

Each entry carries a MAC, so an entry planted by anything that cannot read the key does not
verify. A cache hit produces the same output as a cold scan; the pipeline's `determinism` job
scans the same tree twice and fails if the findings differ, and the cold-versus-warm
comparison is part of it. `--no-cache` ignores the cache; `--cache-dir PATH` moves the entries.

### 1.4 Monorepos

```
  scan .                      all files, one pass
  scan --git-diff REF         only files that differ from REF
  scan --staged | --tracked   index, or tracked files only
```

`--git-diff` narrows the files read; it does not look at a dependency graph, so run a full scan
(or `cordon-scanner review --base REF`, which compares the dependency graphs) where a changed
lockfile must be judged as a whole. There is no per-project selector.

### 1.5 Resource protection

Every limit in `Limits` (file size, total bytes, file count, archive ratio, depth and entries,
per-file and total timeouts) is enforced where it protects, and **reaching a limit always
produces an `OPERATIONAL` finding** and sets `complete` to false. A silent skip is treated as a
bug. `--timeout` and `--per-file-timeout` set the two time budgets; defaults are 900 s and 5 s.

#### 1.5.1 What an `--online` check costs

For an ecosystem OSV has no feed for, `--online` reads what each package was built from
(`docs/05-COVERAGE-MATRIX.md`); proving a release against its tag downloads the release
archive and the tag's tree.

```
  --online proof
     |-- archive download:  30 s per read, 300 s deadline, at most 256 MB
     |-- git pack download: 120 s per read, 900 s deadline, at most 512 MB
     |-- on any limit: that one proof is reported as not made; the scan goes on
     '-- api.github.com: 60 requests an hour without CORDON_GITHUB_TOKEN
```

The token is sent to `api.github.com` alone.

### 1.6 What is deliberately not done

- No incremental re-parse of dependency graphs: correctness over speed.
- No result caching keyed by path: only by content and context.
- No background daemon for the scanner: a long-lived process holding rule state is a larger
  attack surface.

---

## 2. Testing

A detection tool's failure mode is silence: a rule that stops matching produces no error and
no red build. So every claim the tool makes about its own detection is an executable test.

```
  commit / pull request                                        nightly / release
  +--------------------------------------------------+      +---------------------------+
  | lint, attribution check                          |      | latency.yml: soaks        |
  | rules:       cordon-scanner rules test           |      | live-checks.yml: real     |
  | self-scan:   cordon-scanner scan . --fail-on     |      |   registry requests;      |
  |              medium (+ ClamAV, history, records, |      |   release.yml calls it    |
  |              images jobs)                        |      |   before publishing       |
  | determinism: two scans, identical findings       |      +---------------------------+
  | fuzz:        pytest -m fuzz tests/fuzz/          |
  | tests:       Python 3.11-3.15, Linux, macOS,     |
  |              Windows; coverage gate 88%          |
  | latency:     pytest -m perf (ceilings)           |
  +--------------------------------------------------+
```

| Layer | What it proves | Where |
|---|---|---|
| Unit | Parsers, limits, scoring, fingerprints, config merge and clamping | `tests/unit/` |
| Rule self-tests | Every rule fires on its positive samples and not on its negatives; a rule with no tests fails to load | `cordon-scanner rules test`, `RuleLoader` |
| Conformance | Declared cases against the engine | `tests/conformance/` |
| Detection and false-positive corpora | Malicious samples produce their findings; benign ones stay quiet | `corpus/malicious`, `corpus/benign`, `tests/attack/` |
| Integration, end to end | Ecosystem parsers on real manifests; CLI invocation, exit codes, output formats | `tests/integration/`, `tests/e2e/` |
| Determinism | Same input twice, and cold versus cached: identical findings | `determinism` job |
| Fuzz | Every parser either reports the input as unparseable or returns; it must not raise or hang | `tests/fuzz/`, `pytest -m fuzz` |
| Performance | The budgets in section 1.1, plus memory soaks | `tests/perf/` |
| Self-scan | Cordon scans itself, its history, its records and its images | `checks.yml` |
| Documentation | Counts and names in the documents match the code | `tests/unit/repository/documentation/` |

Rules the tests enforce:

1. Every new detection becomes a permanent regression test before the rule merges.
2. A false positive becomes a benign sample before the fix merges.
3. A rule may not declare `confidence: high` while it has a non-zero recorded baseline over the
   benign corpus; the loader (`strict_baseline`) refuses it.
4. A rule with `provenance: incident` is protected: `cordon-scanner rules diff BEFORE [AFTER]`
   marks its removal or weakening `PROTECTED` and exits 1.

---

## 3. Deployment

### 3.1 Distribution

```
  release workflow (.github/workflows/release.yml)
     build (SOURCE_DATE_EPOCH, pure wheel + sdist, native wheels)
        |-> SBOM (CycloneDX, SPDX) -> sign (Sigstore) -> SLSA build provenance
        |-> pin_action_requirements.py --from-dist  -> action/requirements.txt
        |-> publish to PyPI (PEP 740 attestations)
        |-> pin_action_requirements.py --from-pypi --check
        '-> container images -> ghcr.io  (cosign signed, SLSA provenance)
```

| Channel | Artefact | Verification |
|---|---|---|
| PyPI | `cordon-scanner` wheel and sdist; platform wheels for the native matcher (manylinux x86_64 and aarch64, macOS arm64 and x86_64, Windows amd64) | PEP 740 attestations, Sigstore |
| pipx / uvx | `uvx cordon-scanner scan .` | as above |
| Container | `ghcr.io/threx-code/cordon:<ver>`: distroless Python, non-root, linux/amd64 and linux/arm64 | cosign, SLSA provenance, referenced by digest |
| Runner container | `ghcr.io/threx-code/cordon-runner:<ver>`: the scanner plus git, same platforms. The distroless image has no git and cannot run `runner` | cosign, SLSA provenance |
| GitHub Action | composite action, installs the hash-pinned wheel | pin by commit SHA; `verify-install` |
| Advisory bundle | signed advisory database, installed with `advisories sync --bundle` | Ed25519 signature checked against the pinned release key before unpacking |

The wheel is the primary path because it is what makes the SDK usable. There is no standalone
single-file binary.

### 3.2 Air-gapped operation

```
  [internet-connected host]            [air gap]            [inside the perimeter]
  assemble a directory:                                      
    wheel, rule packs,      bundle create SRC -o B.tar.gz
    advisory data, SBOMs  --------------------------->  physical transfer
                                                                |
  sign the bundle (MANIFEST.ed25519 in SIGNATURES/)             v
                                                         bundle verify B.tar.gz
                                                          |             |
                                                       ok: exit 0   refused: exit 3
                                                          v
                                                  bundle install B.tar.gz --into DIR
                                                          v
                                          scan --offline  (CORDON_OFFLINE=1)
                                          scan --advisories PATH   (your own database)
```

`bundle create` packs any directory into a tar.gz with a `MANIFEST.sha256` of every file.
`bundle verify` **fails closed**: a modified file, a missing file, an unlisted extra file, a
traversal member, a symlink or no manifest is refused rather than warned about. `install`
extracts from the very bytes `verify` checked, and never writes signature files.

What the manifest proves is internal consistency: that the bundle is the one its own manifest
describes. Anybody who rewrites a file can rewrite the manifest, so authenticity comes from
a detached signature. `SIGNATURES/MANIFEST.ed25519` is checked against the release's pinned
key, and the result says which of the two checks passed. A Sigstore signature is reported as
present and not verified, because the client for it is not a dependency. `install` prints
"Not authenticated" when no signature verified.

Offline is a mode, not the default: by default a scan may fetch the signed intel feed and the
OSV records changed since the database was built (section 1.2 of `03-INTERFACES.md`).
`--offline` or `CORDON_OFFLINE=1` makes no network attempt. The intel records its own age, and a
scan using intel older than `scan.max_intel_age` (unset: 24 hours when the scan can refresh,
a week when it cannot, as with `--offline`) is incomplete and says so
(`OPERATIONAL.INTEL.STALE`). The index of known malware code files follows the same week with one
difference: in a build with no feed, past its week it is still used and its age is a low note
(`OPERATIONAL.INTEL.REUSE_AGED`) that leaves the scan complete; upgrading Cordon brings a
current one. With a feed, a stale index is refused and the scan is incomplete
(`OPERATIONAL.INTEL.REUSE_STALE`). Stale intel that presents itself as current is the worst
case for an air-gapped site, so it is always reported.

### 3.3 Deployment topologies

```
  1. DEVELOPER   pipx install -> cordon-scanner guard install -> hooks run scan --staged
                 fail-closed hooks in .git/hooks; --global covers every new clone
                 optional: guard shims, so a plain npm/pip install is scanned first

  2. CI          container by digest, read-only source mount, no network
                 SARIF -> platform, JUnit -> test tab, exit code -> gate

  3. CENTRAL     org policy in a git repo, consumed with --policy or CORDON_POLICY
     POLICY      (URL#sha256=... fetched once with config fetch-policy);
                 changes are reviewed pull requests

  4. MIRRORED    internal package mirror; advisories via advisories sync --bundle;
                 nothing reaches the public internet

  5. CLOUD       login / --upload to Cordon Cloud; runner runs Cloud jobs in your network
```

### 3.4 Role-based configuration

Cordon has no user model. Roles are the files each role can change, enforced by version control.

```
  org policy repo ----- ceiling -----> repository cordon.yaml ----- expiring ----> suppressions
  (security team)                      (repository owner)                         (reviewed)
```

| Role | Owns | Enforced by |
|---|---|---|
| Security team | Organisation policy, rule packs, suppression approvals | CODEOWNERS on the policy repository |
| Platform | CI templates, container digests, cache location | CODEOWNERS on `ci/` |
| Repository owner | `cordon.yaml` within the ceiling, suppression requests | Repository CODEOWNERS |
| Developer | Nothing that weakens a control | The ceiling and expiring suppressions |

### 3.5 Audit logging

`--audit-log PATH` appends one JSON line per scan:

```json
{
  "ts": "2026-09-08T14:22:31Z",
  "event": "scan.complete",
  "cordon_version": "0.7.0",
  "rulepack": "cordon-builtin@0.2.0",
  "rulepack_sha256": "9f3a1c...",
  "config_sha256": "1d0e77...",
  "policy": "acme-baseline@2026-09-08",
  "target_kind": "source",
  "repo": "git@github.com:acme/frontend.git",
  "revision": "3601460...",
  "files_scanned": 412,
  "findings": {"critical": 1, "high": 0, "medium": 3, "suppressed": 2},
  "suppressions_applied": [
    {"rule": "SUSPECT.REGISTRY.SELF_PUBLISH.001", "path": "scripts/release.mjs",
     "justification": "...", "approved_by": "security-team", "expires": "2027-01-01"}
  ],
  "suppressions_truncated": 0,
  "complete": true,
  "duration_ms": 2104,
  "exit_code": 1
}
```

It records what was found and what was silenced, never file content; a credential in a git
remote is masked. `suppressions_applied` answers an auditor's first question (what was the
tool told to ignore) without reading every repository's configuration.

### 3.6 Supply-chain security of Cordon itself

```
  build -> pin from the built artefacts -> publish those same artefacts
        -> confirm the index serves what was uploaded
```

`scripts/release/pin_action_requirements.py --from-dist dist` takes the digests from the files
about to be uploaded, so the pin is correct by construction. After publication, `--from-pypi
--check` reads the digests back from the index and fails if they differ. The pin file
`action/requirements.txt` is committed and the release tag moved onto that commit, so pinning the
Action by SHA pins the download too.

- **No third-party runtime dependencies** (`dependencies = []`), and no post-install script or
  build-time code execution: the build backend (`scripts/backend/cordon_build.py`) uses the
  standard library alone.
- **Build and CI dependencies pinned by hash** (`requirements-build.txt`,
  `ci/dev-requirements.txt`); GitHub Actions pinned to commit SHAs.
- **The Action verifies what it installs.** A commit SHA covers `action.yml` and nothing else;
  the Action installs with `--require-hashes`, and a ref with no pin refuses to install unless
  `allow-unverified-install: true` is set in the workflow file, where it is reviewable.
- **The installation can be checked after install**: `verify-install: true` (Action) or
  `cordon-scanner verify --online` checks the wheel's PEP 740 provenance was signed by the
  release workflow for that version and every installed file matches the attested wheel's
  `RECORD`. Offline, `verify` reports only that files are consistent with their own `RECORD`
  (whoever can edit Cordon can edit its `RECORD`); run it from a separate trusted copy with
  `--target <site-packages>` for the strong form.
- **Reproducible build.** `SOURCE_DATE_EPOCH` fixes timestamps so a third party can rebuild
  from the tag and compare digests with the SBOM.
- **SBOM** (CycloneDX and SPDX) generated, and signed with the artefacts (Sigstore); **SLSA
  build provenance** attested for the wheel, sdist and images.
- **Rule packs are signed and versioned separately** (`rules/pack_signatures.py`), so a rule
  update is not a code update.
- **`cordon-scanner guard verify --manifest-only`** runs on Cordon's own repository in CI, and
  Cordon scans Cordon on every commit at `--fail-on medium`.
- **Live checks gate the release**: `live-checks.yml` runs real registry requests and is called
  by `release.yml` before anything publishes.
