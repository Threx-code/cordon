# Accuracy

Every figure below is read from a record kept in this repository, and says which. A figure
with no record here is listed as unmeasured and is not a claim.

```
   WHAT IS ASKED                    HOW IT IS MEASURED              WHERE THE RECORD IS
   +--------------------------+     +-------------------------+     +---------------------+
   | does it catch known      |     | every record planted as |     | malicious-records   |
   | malicious packages?      |---->| a pinned dependency     |---->| .json               |
   +--------------------------+     +-------------------------+     +---------------------+
   | does it catch malware    |     | real samples unpacked   |     | full-2026-10-07/    |
   | it has never seen?       |---->| and read, never run     |---->| results.json        |
   +--------------------------+     +-------------------------+     +---------------------+
   | does it read lockfiles   |     | same files read by      |     | full-2026-10-07/    |
   | like the other tools?    |---->| Trivy, Syft, or the     |---->| parse-agreement,    |
   |                          |     | ecosystem's own tool    |     | image-agreement,    |
   |                          |     |                         |     | tool-agreement-*/   |
   +--------------------------+     +-------------------------+     +---------------------+
   | does it agree on CVEs?   |     | OSV-Scanner and Trivy   |     | cve/results.json    |
   +--------------------------+     +-------------------------+     +---------------------+
```

All records are under `bench/results/`. A record is the output file of the driver named in
its section; it carries no commit of its own, so the commit given is the one that added it.
The first column of every ledger row says what was counted, the last says where.

## The ledger

| Figure | Set | n | Record (commit that added it) |
|---|---|---|---|
| 100% of known-malicious records caught | every malicious-package record in the bundled intel | 249,646 records, 287,899 checks, 0 missed | `malicious-records.json` (bdf286d31) |
| 94.18% of real malware detected | DataDog npm, PyPI, AI-skill and IDE-extension samples, and malregistry | 39,328 samples, 37,039 blocked | `full-2026-10-07/results.json` (519b5d972) |
| 79.74% detected by the code alone | the same samples; a known-release match does not count | 31,361 of 39,328 | `full-2026-10-07/results.json` (519b5d972) |
| 95.18% against GuardDog's 85.54% | one fixed draw of the same samples | 498 | `full-2026-10-07/results.json` (519b5d972) |
| 95.38% against GuardDog's 83.92% | an earlier, different draw | 995 | `results.json` (de58afb02) |
| 1.6% of benign packages blocked, GuardDog 16.8% | popular PyPI and npm packages | 2,001 | `results.json` (de58afb02) |
| 99.6% of packages agree with Trivy | packages in real lockfiles | 190,319 read by Cordon, 191,192 by Trivy, 189,969 the same | `full-2026-10-07/parse-agreement.json` (bdf286d31) |
| 98.86% mean agreement per lockfile | lockfiles both tools read | 1,687 of 1,796 fetched; 1,503 exact | `full-2026-10-07/parse-agreement.json` (bdf286d31) |
| 99.2% recall, 98.6% precision | 14 ecosystems Trivy does not read, against each one's own tool | 11,610 dependencies, 356 repositories, 325 in full agreement | `tool-agreement-2026-10-10/summary.json` (cb584dcb7) |
| 99.8% of operating-system packages agree with Syft | deb, apk, rpm, pacman and portage packages in public images | 21,719 of 21,758 | `full-2026-10-07/image-agreement.json` (772117c50) |
| 93.36% mean agreement per image (95.1% adjusted) | public images both tools read | 175 compared of 182; 7 could not be pulled; 123 images at 98% or above (133 adjusted) | `full-2026-10-07/image-agreement.json` (772117c50) |
| 98.41% mean CVE agreement | lockfiles with at least one CVE, against OSV-Scanner and Trivy | 99 lockfiles with a figure, of 110 listed | `cve/results.json` (a8eddfdd6) |
| 17 of 17 agent and MCP attack-shape cases handled (Trivy 3, GuardDog 3) | the bench's agent suite | 17 cases | `results.json` (de58afb02) |
| 91.08% of npm releases with code blocked by content, 0.96% of benign blocked | 43,627 npm releases | 6,793 malicious, 34,437 benign | unmeasured: no record in this repository |
| 97.7% of agent attacks detected by the agent rules | Agent Threat Rules test cases | 4,034 attacks, 289 evasions, 4,369 benign | unmeasured: no record in this repository |
| 1.1% of real agent configurations blocked | repositories never used for tuning | 372 | unmeasured: no record in this repository |
| 85.4% of widely used repositories pass the default gate | open-source repositories | 1,427 | unmeasured: no record in this repository |
| Reference infrastructure findings | published vendor infrastructure | 13 repositories, 20,310 files | unmeasured: no record in this repository |
| 100% of known-vulnerable pins reported | pinned releases an advisory names | 940 across 11 ecosystems | unmeasured: no record in this repository |
| Advisory coverage for CocoaPods, vcpkg, Conan, conda and Homebrew | packages in real lockfiles | 4,260 / 1,454 / 832 / 13,152 / 531 | unmeasured: no record in this repository |
| Detection by DataDog sub-set (npm, PyPI, skills and extensions) | the three DataDog parts | 25,766 / 2,502 / 326 | unmeasured: the record has no per-part split |
| Detection by attack technique | the labelled corpus | per technique | unmeasured: no record in this repository |

A row marked unmeasured is a figure an earlier version of this page stated. It is kept
here so its absence is visible, and it is not a claim about the current code. The
`measure_noise.py` driver and its repository list (`scripts/data/measurement-corpus.json`)
ship, so the noise figure can be re-measured by anyone.

## Known-malicious records

```
   bundled intel                       lockfile of the record's ecosystem          scan
   +--------------------------+  one pinned dependency per record   +--------------------+
   | malicious-package records|------------------------------------>| record reported?   |
   | (249,646)                |  one check per listed version       | 287,899 / 287,899  |
   +--------------------------+  (287,899 checks)                   +--------------------+
```

Driver: `bench/suites/malicious_records.py`. A record whose only listed version is npm's empty
takedown placeholder is counted and set aside (6 records), because nothing malicious is left
to install.

| Ecosystem | Checks | Caught |
|---|---:|---:|
| npm | 260,391 | 100% |
| PyPI | 17,130 | 100% |
| NuGet | 5,215 | 100% |
| RubyGems | 5,047 | 100% |
| VS Code extensions | 69 | 100% |
| Cargo | 22 | 100% |
| Go | 20 | 100% |
| Maven | 3 | 100% |
| Composer | 1 | 100% |
| Git | 1 | 100% |

This measures the bundled intel against itself: it shows every record is findable, not that a
new package would be caught. The next section is the one that asks that.

## Real malware, never seen before

```
   sample (unpacked, never run)
        |
        v
   +-----------+   known release?    yes ---------------------> blocked, counted in
   | scan      |-------------------->                            the 94.18% only
   +-----------+                     no
        |                             |
        |                             v
        |                      does the code alone block it?
        |                       yes -> blocked, counted in the 94.18% and the 79.74%
        |                       no  -> passed
```

| Set | Samples | Blocked | Rate |
|---|---:|---:|---:|
| All, any reason | 39,328 | 37,039 | 94.18% |
| All, by the code alone | 39,328 | 31,361 | 79.74% |
| DataDog's dataset (npm, PyPI, AI skills, IDE extensions) | 28,594 | 26,586 | 92.98% |
| malregistry | 10,734 | 10,453 | 97.38% |

GuardDog was run on one fixed draw of 498 of these samples: it blocked 426 (85.54%) and Cordon
blocked 474 (95.18%) of the same 498. Rates are the ones recorded in the file; no interval is
recorded with them, so none is given here.

## Packages in real lockfiles, against Trivy

Driver: `bench/tools/parse_agreement.py` over the lockfiles `bench/tools/fetch_lockfiles.py`
fetched from the most-downloaded projects of 14 registries. The comparison is offline.

```
   1,796 lockfiles fetched
        |
        +-- Trivy reads nothing: 109 ---------> not compared
        |
        +-- both read: 1,687 --> 190,319 packages by Cordon, 191,192 by Trivy,
                                 189,969 the same --> 99.6% per package (F1)
                                 98.86% mean per lockfile, 1,503 exact
```

| Registry | Lockfiles compared | Mean agreement |
|---|---:|---:|
| crates.io | 123 | 100.00% |
| hackage.haskell.org | 2 | 100.00% |
| packagist.org | 12 | 100.00% |
| nuget.org | 40 | 99.99% |
| pub.dev | 231 | 99.98% |
| cran.r-project.org | 5 | 99.96% |
| cocoapods.org | 67 | 99.86% |
| rubygems.org | 152 | 99.73% |
| npmjs.org | 247 | 99.62% |
| swiftpackageindex.com | 112 | 99.41% |
| repo1.maven.org | 36 | 99.32% |
| pypi.org | 184 | 99.22% |
| hex.pm | 267 | 96.72% |
| proxy.golang.org | 186 | 96.42% |

The differences, by cause (`full-2026-10-07/parse-gaps.json`, 897 in all):

| Cause | Packages |
|---|---:|
| go.sum records the module by its go.mod hash only; Trivy lists it, Cordon does not | 322 |
| mix.lock entry whose key is not its Hex package; Trivy names the key | 96 |
| In the lockfile and not read by Trivy | 94 |
| npm alias; Trivy names the alias | 76 |
| The project's own workspace package, listed by Trivy | 76 |
| A local `file:` or `link:` dependency, listed by Cordon as local | 20 |
| Not explained (125 Cordon only, 88 Trivy only) | 213 |

## Ecosystems no other scanner reads

Driver: `bench/tools/tool_agreement.py`; each reference tool runs in its own image
(`bench/tool_reference/run.sh`). Homebrew Bundle and Conan evaluate the file they read, so they
run sealed (`bench/tool_reference/sandbox.sh`): no network, no capabilities, the files
read-only.

```
   repository files ---> reference tool (the ecosystem's own) ---> its dependency list
          |                                                              |
          +---------> Cordon ---------------------------------> its list |
                                                                         v
                                              agree / only Cordon / only the tool
   11,610 read by the tool, 11,678 by Cordon, 11,518 the same
   precision 98.6%, recall 99.2%, 356 repositories, 325 in full agreement
```

| Ecosystem | Reference | Repositories | Agree | F1 |
|---|---|---:|---:|---:|
| Terraform | `terraform-config-inspect` | 30 | 182 of 182 | 1.000 |
| Helm | `helm dependency list` | 29 | 176 of 176 | 1.000 |
| opam | `opam show --just-file` | 30 | 282 of 282 | 1.000 |
| vcpkg | `vcpkg format-manifest` | 30 | 1,893 of 1,893 | 1.000 |
| CRAN (renv.lock) | `renv::lockfile_read` | 30 | 4,196 of 4,196 | 1.000 |
| conda | conda's `from_file` | 30 | 546 of 546 | 1.000 |
| Bazel | `bazel mod graph` | 25 | 864 of 864 | 0.997 |
| Nix | `nix flake metadata` | 30 | 431 of 433 | 0.997 |
| Hackage | cabal's install plan | 6 | 1,122 of 1,142 | 0.990 |
| Julia | Pkg | 30 | 129 of 131 | 0.989 |
| GitHub Actions | GitHub's dependency graph | 17 | 66 of 66 | 0.978 |
| Homebrew | `brew bundle list` (sealed) | 12 | 796 of 853 | 0.964 |
| Ansible | `ansible-galaxy` readers | 30 | 62 of 67 | 0.947 |
| Conan | Conan 1 and 2 (sealed) | 27 | 773 of 779 | 0.912 |

Where a tool read only part of what Cordon reads, the comparison covers what both read. Each
repository's differences are in its ecosystem's file under `tool-agreement-2026-10-10/`.

## Container images, against Syft

Driver: `bench/tools/image_agreement.py`. Packages are compared by normalised package URL.

```
   182 public images
      |
      +-- 7 could not be pulled
      |
      +-- 175 compared
             operating-system packages  21,719 of 21,758 the same   99.8%
             every package, per image   93.36% mean raw, 95.1% adjusted
             images at 98% or above     123 raw, 133 adjusted
```

Adjusted leaves out what Syft lists that is not a package: the RPM signing-key entry (31), Go
`(devel)` main modules built from a checkout (128), and .NET assembly file versions (1,862).
`image-agreement.json` is the full run. `image-agreement-first-pass.json` (81 images) and
`image-agreement-second-pass.json` (177 images, 121 compared, 56 errors, mean 0.8905) are other,
smaller runs in the same folder and are not the figure above.

## CVEs, against OSV-Scanner and Trivy

`cve/results.json` lists 110 lockfiles; 99 carry an agreement figure, with a mean of 98.41%.
In the other 11 either no tool reported a CVE or a reference tool failed or returned nothing, so no agreement is computed. Every disagreement is listed in the
file under the lockfile that has it.

## What the content figures are not

```
   a content-only figure       no advisory lookup, no network
        |
        +-- misses: almost-empty packages, a prebuilt binary and nothing else,
                    and a long tail
        +-- those first two are caught by name through the advisory records above
```

The 79.74% is the share blocked by reading the code. It says nothing about how a scan does when
the package is already in the intel, and it is not a rate on today's malware: it is the rate on
the samples in the two datasets named above.

## Re-measuring

| To re-measure | Run |
|---|---|
| Known-malicious records | `bench/suites/malicious_records.py` |
| Real malware | `bench/run.py` over the datasets, inside a container with no network |
| Lockfiles against Trivy | `bench/tools/fetch_lockfiles.py`, then `bench/tools/parse_agreement.py` |
| Other ecosystems | `bench/tools/tool_agreement.py` with `bench/tool_reference/run.sh` |
| Images against Syft | `bench/tools/image_agreement.py` |
| False alarms on maintained repositories | `scripts/measure/measure_noise.py` over `scripts/data/measurement-corpus.json` |
| Attack-technique recall | `scripts/measure/measure_technique_recall.py` |
