# Documentation

Two sets, read differently, and one of them partly written by the code.

```
  +------------------------------ this repository -----------------------------------------+
  |                                                                                        |
  |  tutorials/  (36 numbered, walked by a chain of `Next:` links)                         |
  |     01 first scan -> 02 how detection works -> ... -> 39 from your own code           |
  |     index and map: tutorials/README.md                                                 |
  |                                                                                        |
  |  docs/  (reference: read the one you need)                                             |
  |     written by hand            generated from the code                                 |
  |     +---------------------+    +--------------------------------------------------+  |
  |     | 01 architecture     |    | 05 coverage matrix  <- tests/kits/matrix.py      |  |
  |     | 02 threat model     |    | 07 ecosystems       <- tests/kits/ecosystems.py  |  |
  |     | 03 interfaces       |    | 12 signing keys     <- tests/kits/signing_keys.py|  |
  |     | 04 operations       |    +-------------------------+------------------------+  |
  |     | 06 sandbox          |                              |                           |
  |     | 08 accuracy         |                              | `make matrix` rewrites    |
  |     | 09 integrations     |                              v   05 and 07               |
  |     | 10 configuration    |                       a test regenerates each and        |
  |     | 11 rationale        |                       fails if the file differs          |
  |     | 13 intent           |                                                          |
  |     | 14 notifications    |                                                          |
  |     | 16 decision records |                                                          |
  |     +---------------------+                                                          |
  +----------------------------------------------------------------------------------------+
```

## Reference

| | What it answers |
|---|---|
| [01-ARCHITECTURE.md](01-ARCHITECTURE.md) | How a scan is put together: detectors, rule packs, the engine, and the order things happen in |
| [02-THREAT-MODEL.md](02-THREAT-MODEL.md) | What this defends against, what it does not, and the constraints that follow from scanning untrusted code |
| [03-INTERFACES.md](03-INTERFACES.md) | The command line, the SDK, the GitHub Action, CI integration, the configuration specification and reporting |
| [04-OPERATIONS.md](04-OPERATIONS.md) | Performance, the testing strategy, deployment, and the supply-chain security of Cordon's own release |
| [05-COVERAGE-MATRIX.md](05-COVERAGE-MATRIX.md) | Every rule the tool can emit, generated from the tool itself and asserted by the suite |
| [06-SANDBOX.md](06-SANDBOX.md) | What the sandbox isolates, and what it cannot |
| [07-ECOSYSTEMS.md](07-ECOSYSTEMS.md) | Per ecosystem: the manifests and lockfiles read, and which checks reach it |
| [08-ACCURACY.md](08-ACCURACY.md) | Detection rate by ecosystem and by attack technique, and the method behind each number |
| [09-INTEGRATIONS.md](09-INTEGRATIONS.md) | Pre-commit, GitHub Actions, GitLab, Jenkins, containers, org-wide policy |
| [10-CONFIGURATION.md](10-CONFIGURATION.md) | `.cordon.yaml`, what fails a build, the noise ladder, exit codes |
| [11-RATIONALE.md](11-RATIONALE.md) | What the other tools do, what they do not, and the gap this sits in |
| [12-SIGNING-KEYS.md](12-SIGNING-KEYS.md) | Every key that signs something a Cordon client trusts, and how to check it |
| [13-INTENT.md](13-INTENT.md) | When a package's effects are not explained by what it says it is, and how the weights behind that are measured |
| [14-NOTIFICATIONS.md](14-NOTIFICATIONS.md) | Telling people what a scan found: channels, events, and what is never sent |
| [15-DATA-AND-NETWORK.md](15-DATA-AND-NETWORK.md) | Every call that leaves the machine, what it sends, and the flag that stops it |
| [16-DECISION-RECORDS.md](16-DECISION-RECORDS.md) | The signed decision: its shape in v1 and v2, reason codes and sentences, how to verify it, and what the contracts keep stable |
| [17-VERIFYING-A-RELEASE.md](17-VERIFYING-A-RELEASE.md) | How to check that the wheel, the image, the SBOM, the advisory bundle and the feed are the ones this project built |

## Tutorials

[tutorials/README.md](../tutorials/README.md) is the index. They are numbered and chained:
each ends with a `Next:` link, and the numbering and the chain are asserted by the test suite
(`tests/unit/repository/documentation/test_tutorials.py`) so the order cannot rot.

## Generated, not written

```
  code (rules, ecosystem registry, pinned keys)
        |  tests/kits/matrix.py     tests/kits/ecosystems.py     tests/kits/signing_keys.py
        v                v                    v                        v
  docs/05-COVERAGE-MATRIX.md   docs/07-ECOSYSTEMS.md        docs/12-SIGNING-KEYS.md
        |
        v  a test regenerates the content and compares
  same   -> suite passes
  differs -> suite fails: regenerate, never edit by hand
```

- **docs/05-COVERAGE-MATRIX.md** asks the installed engine what rules it has
  (`tests/unit/cli/test_coverage_matrix.py`). A rule that ships and is missing from the matrix
  fails the suite.
- **docs/07-ECOSYSTEMS.md** comes from the ecosystem registry, so a hand-written list cannot drift
  when a parser is added.
- **docs/12-SIGNING-KEYS.md** comes from the keys pinned in the build.

## The numbers in the README

`scripts/measure/measure_noise.py` runs the scanner over the repository list in
`scripts/data/measurement-corpus.json` and reports what it found. The README's measured table is
the first rows of [08-ACCURACY.md](08-ACCURACY.md), with the release each was measured for and the
method for each beside it; the malicious-package corpora in it are public datasets that do not
ship in this repository.
