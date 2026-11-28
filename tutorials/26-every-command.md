# 26 · Every command

> **For Cordon 0.7.0.** Using another version? Open the tutorials at its tag: `https://github.com/Threx-code/cordon/tree/v<version>/tutorials`. `cordon-scanner --help` prints the link for the version you have installed.

Every command and every option, rendered from the scanner's own argument parser, so nothing
here can name a flag that does not exist. `cordon-scanner help <command>` prints the same for
one command at a terminal.

```
   0  clean            nothing met the failure policy
   1  findings         something did: the build should stop
   2  scanner error    a bug in Cordon; please report it
   3  config error     the invocation or configuration is wrong
   4  incomplete       the scan could not read everything (with --fail-on-incomplete)
```

## Scan and inspect

- `scan`: scan a folder, file or archive
- `clone`: clone, scanned before checkout
- `pull`: pull, scanned before the merge
- `inventory`: what the repository is, and why
- `deps`: dependency graph and findings
- `review`: what a dependency update adds
- `sbom`: CycloneDX or SPDX SBOM
- `report`: re-render a saved JSON result

## scan

Scan a directory, file or archive.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ target                    path to scan (default: .), or a package URL such │
│                           as pkg:npm/name@1.0.0 (npm, pypi, cargo, gem,    │
│                           nuget, golang, hex, pub, maven), or a container  │
│                           image as pkg:docker/nginx@1.27, pulled from its  │
│                           registry; needs --online                         │
│ --host                    read TARGET as the root of an installed system   │
│                           (default /): its OS packages and the language    │
│                           packages installed outside any project, matched  │
│                           for known vulnerabilities and malicious releases │
│                           (OS packages with --online). Files are not       │
│                           content-scanned                                  │
│ --home DIR                with --host, also read this user's own installs  │
│                           (pipx, ~/.local, ~/go/bin, cargo install)        │
│ --history                 also read every blob in git history that is no   │
│                           longer in the tree, for secrets                  │
│ --verify-secrets          ask each found credential's own issuer whether   │
│                           it still works (needs --online)                  │
│ --include GLOB            restrict to matching paths (repeatable)          │
│ --exclude GLOB            skip matching paths (repeatable)                 │
│ --staged                  scan the content staged in git, not the working  │
│                           tree (for pre-commit hooks)                      │
│ --tracked                 scan only files git tracks, skipping build       │
│                           output and ignored paths                         │
│ --git-diff REF            scan only files that differ from REF             │
│ --detector ID             run only these detectors (repeatable)            │
│ --no-detector ID          disable a detector (organisation policy may      │
│                           forbid this)                                     │
│ --rules PATH              additional rule pack (repeatable)                │
│ --advisories PATH         advisory database to use instead of the bundled  │
│                           one, as JSON. How an air-gapped site stays       │
│                           current without network access.                  │
│ --severity LEVEL          report at or above:                              │
│                           info|low|medium|high|critical                    │
│ --confidence LEVEL        report at or above: low|medium|high|confirmed    │
│ --fail-on LEVEL           fail the build at or above this severity         │
│ --fail-on-incomplete      treat a degraded scan as a failure               │
│ --hardening               report pipeline, container and infrastructure    │
│                           hardening findings at their own severity instead │
│                           of recording them at LOW                         │
│ --baseline PATH           treat findings recorded in this file as already- │
│                           known                                            │
│ --vex PATH                an OpenVEX or CycloneDX VEX document             │
│                           (repeatable): a vulnerability a statement rules  │
│                           out (not_affected, fixed) is marked suppressed   │
│                           with its justification                           │
│ --config PATH             repository configuration file                    │
│ --policy PATH             organisation policy file                         │
│ --format, -f FMT[:PATH]   text|json|sarif|junit|markdown|github|codeclimat │
│                           e|vex|facts|statement. Repeatable. Append :PATH  │
│                           to write that format to a file, for example      │
│                           --format sarif:cordon.sarif                      │
│ --output, -o PATH         write to a file (only valid with a single        │
│                           --format)                                        │
│ --evidence MODE           none|masked|hash_only (default: masked). The     │
│                           stricter of this and each rule's own policy      │
│                           wins, so `none` only takes effect for rules that │
│                           permit it -- no shipped rule does.               │
│ --timeout SECONDS         total wall-clock budget                          │
│ --per-file-timeout SECONDS                                                 │
│                           budget for one file (default 5; 0 means none)    │
│ --no-cache                ignore and do not write the incremental cache    │
│ --cache-dir PATH          where to keep the incremental cache              │
│ --jobs, -j N              worker processes (0 or unset means automatic)    │
│ --offline                 forbid all network access, including the signed  │
│                           intel feed (air-gapped use; CORDON_OFFLINE=1     │
│                           does the same). The intel's age is still         │
│                           reported                                         │
│ --online                  permit the detectors that query a package        │
│                           registry (npm and pypi only; other ecosystems    │
│                           are reported as unasked). Off by default; an     │
│                           organisation policy forbidding network access    │
│                           still wins, and a config found inside the scan   │
│                           target can never set it                          │
│ --compare-with PATH       an earlier release of the same package; report   │
│                           what this one adds -- a new install hook, new    │
│                           network or execution capability, new obfuscation │
│                           or binaries. With --online and a published npm   │
│                           or PyPI artefact, the previous release is        │
│                           fetched from the registry instead                │
│ --dependency-store DIR    a directory of package archives                  │
│                           (<ecosystem>/<name>@<version>.<suffix>, a /      │
│                           written _) to resolve the scanned package's      │
│                           declared dependencies from; each is scanned, and │
│                           one whose own content is malicious blocks this   │
│                           package (MALWARE.DEPENDENCY.PAYLOAD.001). With   │
│                           --online the registry is asked instead           │
│ --allow-network           permit the one network operation there is:       │
│                           fetching a --policy URL, which must carry a      │
│                           #sha256= digest. Never used for scanning         │
│ --reachability            annotate vulnerability findings with import      │
│                           reachability: a vuln in a transitive dependency  │
│                           no first-party code imports is lowered and       │
│                           tagged (never dropped). Reads every source file  │
│                           to collect imports                               │
│ --notify CHANNELS         post one message to each channel: webhook,       │
│                           slack, teams (comma-separated; or                │
│                           notify.channels in the config file). URLs come   │
│                           only from CORDON_NOTIFY_WEBHOOK,                 │
│                           CORDON_NOTIFY_SLACK and CORDON_NOTIFY_TEAMS; the │
│                           webhook is signed with                           │
│                           CORDON_NOTIFY_WEBHOOK_SECRET. A failed delivery  │
│                           never changes the exit code                      │
│ --notify-on WHEN          when to post: failed, incomplete, passed (comma- │
│                           separated; or notify.on in the config file).     │
│                           Default failed,incomplete: when the gate fails   │
│ --model SERVER            also have Cordon's own detection model score the │
│                           packages this scan holds (a scanned package      │
│                           archive, archives in the tree, installed         │
│                           node_modules and site-packages): cordon-cloud    │
│                           (`cordon-scanner login`), or the https://        │
│                           address of a cordon-model-server with its token  │
│                           in CORDON_MODEL_TOKEN. Sends features -- counts  │
│                           and hashed identifiers -- never source           │
│ --judge MODEL             also have a language model judge agent-facing    │
│                           text (instruction files, skills, MCP tool        │
│                           descriptions, hook commands): cordon-cloud       │
│                           (recommended; `cordon-scanner login`),           │
│                           anthropic[:<model>], openai:<model>, or          │
│                           ollama:<model> to keep everything on this        │
│                           machine. Off by default; only agent-facing text  │
│                           is sent, and the report says whether it ran      │
│                           (env: CORDON_JUDGE)                              │
│ --judge-blocks            report a malicious verdict from --judge at HIGH, │
│                           inside the default gate (default: it warns)      │
│ --judge-max-calls N       the most model calls --judge may make in one     │
│                           scan (default 200)                               │
│ --registry-token URL=VARIABLE                                              │
│                           with --online, ask a private registry about what │
│                           was resolved from it, presenting the token held  │
│                           in the environment variable named (repeatable;   │
│                           never the token itself). Never set from a        │
│                           repository's configuration (env:                 │
│                           CORDON_REGISTRY_TOKENS)                          │
│ --keyring FILE            with --online, verify a Helm chart's provenance  │
│                           file and an Ansible collection's signatures      │
│                           against the OpenPGP keys in FILE, as `helm       │
│                           verify --keyring` and `ansible-galaxy collection │
│                           verify --keyring` do: armored, binary or a GnuPG │
│                           keybox (repeatable). Never set from a            │
│                           repository's own configuration (env:             │
│                           CORDON_KEYRINGS, separated by the path           │
│                           separator)                                       │
│ --rule-file RULES         also match every file against a cordon-rule rule │
│                           file (`builtin` for the pack shipped with        │
│                           Cordon). Off by default; never set from a        │
│                           repository's own configuration (env:             │
│                           CORDON_RULE_FILE)                                │
│ --rule-module-data MODULE=FILE                                             │
│                           give a rule file's module data for the scan, as  │
│                           `yara -x` does: `cuckoo=report.json` (a Cuckoo   │
│                           sandbox report) answers the cuckoo module's      │
│                           functions (repeatable). Never set from a         │
│                           repository's own configuration                   │
│ --clamav SOCKET           also hand each file to a local ClamAV daemon: a  │
│                           Unix socket path, or tcp://127.0.0.1:3310. Off   │
│                           by default; the report says whether it ran.      │
│                           Never set from a repository's own configuration  │
│                           (env: CORDON_CLAMAV)                             │
│ --upload                  send the results to Cordon Cloud after the scan  │
│                           (K2: an in-toto statement over the JSON results, │
│                           signed keylessly with the CI identity when       │
│                           sigstore is installed). Needs `cordon-scanner    │
│                           login` or a CI OIDC token. A failed upload is    │
│                           reported and never changes the exit code         │
│ --cloud-policy            apply the organisation policy and approved       │
│                           suppressions from Cordon Cloud, verified against │
│                           the policy key pinned at sign-in. Replaces       │
│                           --policy. If no current, verified bundle is      │
│                           available the scan does not run (exit 3)         │
│ --cloud-url URL           Cordon Cloud API base (default:                  │
│                           CORDON_CLOUD_URL, else https://core-             │
│                           api.cordonscan.com)                              │
│ --no-expand               do not open archives found inside a directory    │
│                           scan. Faster, and the scan is then marked        │
│                           incomplete if any archive went unopened          │
│ --quiet, -q               findings only                                    │
│ --verbose, -v             more detail                                      │
│ --no-color                disable colour                                   │
│ --audit-log PATH          append one JSON line per scan recording what ran │
│                           and what was suppressed; never file content      │
│ --progress {auto,always,never}                                             │
│                           show a live progress line on stderr; auto means  │
│                           only when stderr is an interactive terminal      │
└────────────────────────────────────────────────────────────────────────────┘
```

## clone

Clone a repository, scanning it before any file is checked out.

Clone without checking out, scan the commit from git's object store, then check it out. A blocked clone is removed, so nothing of it is left on disk.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ url                       the repository to clone                          │
│ directory                 where to clone it (default: its name)            │
│ --branch, -b NAME         check out this branch                            │
│ --fail-on SEVERITY        also block on findings at or above this severity │
│                           (default: critical; anything malicious always    │
│                           blocks)                                          │
│ --config PATH             your own configuration; the repository's is      │
│                           never read                                       │
└────────────────────────────────────────────────────────────────────────────┘
```

## pull

Fetch, scan what would be merged, and merge only if it passes.

Fetch the branch, scan the incoming commit from git's object store, and merge only when it passes. Findings your checkout already had are not counted again. A blocked pull leaves the checkout exactly as it was.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ remote                    the remote (default: the branch's upstream)      │
│ branch                    the branch on that remote                        │
│ --merge                   allow a merge commit; fast-forward only by       │
│                           default                                          │
│ --fail-on SEVERITY        also block on findings at or above this severity │
│                           (default: critical; anything malicious always    │
│                           blocks)                                          │
│ --config PATH             your own configuration; the incoming code's is   │
│                           never read                                       │
│ -C PATH                   the repository (default: .)                      │
└────────────────────────────────────────────────────────────────────────────┘
```

## inventory

Print what the repository is, and the evidence for it.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ target                                                                     │
│ --format, -f {text,json}                                                   │
└────────────────────────────────────────────────────────────────────────────┘
```

## deps

Dependency graph and per-package findings.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ target                    path to scan (default: .)                        │
│ --format {text,json}                                                       │
│ --direct-only             list direct dependencies only                    │
│ --exclude GLOB            skip matching paths, as `scan --exclude` does    │
│                           (repeatable)                                     │
│ --online                  also ask registries (withdrawal, hashes,         │
│                           provenance)                                      │
└────────────────────────────────────────────────────────────────────────────┘
```

## review

What a dependency update adds, compared with a git revision.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ target                    repository directory (default: .)                │
│ --base REF                the revision to compare with, e.g. origin/main   │
│ --format {text,markdown,json,github,codeclimate,bitbucket}                 │
│                           github: one ::error annotation per blocking      │
│                           reason, titled with its reason code;             │
│                           codeclimate: GitLab's Code Quality report of the │
│                           same; bitbucket: a Code Insights report and its  │
│                           annotations                                      │
│ --online                  fetch each changed package's old and new         │
│                           releases from its registry, verify, scan and     │
│                           compare them                                     │
│ --quiet                   no progress on stderr                            │
│ --annotations FILE        also write the review as GitHub annotations (one │
│                           ::error per blocking reason, titled with its     │
│                           reason code) to FILE, from the same pass         │
└────────────────────────────────────────────────────────────────────────────┘
```

## sbom

Generate or inspect a bill of materials for a scan target.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ sbom generate                 write a CycloneDX or SPDX document from the  │
│                               resolved graph                               │
└────────────────────────────────────────────────────────────────────────────┘
```

### sbom generate

```
┌────────────────────────────────────────────────────────────────────────────┐
│ target                                                                     │
│ --format {cyclonedx,spdx}                                                  │
│ --output, -o PATH                                                          │
│ --exclude GLOB            skip matching paths, as `scan --exclude` does    │
│                           (repeatable)                                     │
│ --ai                      write the AI bill of materials instead           │
│                           (CycloneDX 1.6): agent instruction, skill and    │
│                           prompt files, agent settings, MCP servers,       │
│                           models and AI SDKs                               │
│ --vulnerabilities         embed the advisory matches (CycloneDX            │
│                           `vulnerabilities`), marking those on CISA KEV or │
│                           ENISA EUVD as exploited: the per-release record  │
│                           the EU Cyber Resilience Act asks a manufacturer  │
│                           to keep                                          │
│ --name NAME               root component name (default: directory name)    │
│ --component-version VERSION                                                │
│                           root component version (default: whatever the    │
│                           target's own manifest declares, or 0.0.0 when it │
│                           declares none)                                   │
└────────────────────────────────────────────────────────────────────────────┘
```

## report

Re-render a saved JSON result in another format.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ report convert                render a saved result                        │
└────────────────────────────────────────────────────────────────────────────┘
```

### report convert

```
┌────────────────────────────────────────────────────────────────────────────┐
│ path                      a result written with --format json              │
│ --format, -f FORMAT       text|json|sarif|junit|markdown|github|codeclimat │
│                           e|vex|facts|statement                            │
│ --output, -o OUTPUT       write to a file                                  │
└────────────────────────────────────────────────────────────────────────────┘
```

## Policy

- `rules`: list, test and show the rules
- `config`: check the repo configuration
- `baseline`: record findings, adopt slowly
- `suppress`: reviewed, expiring exceptions
- `guard`: git hooks, shims, integrity
- `verify`: check this install is genuine
- `notify`: test the notification channels

## rules

Inspect and validate rule packs.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ rules list                    list every loaded rule                       │
│ rules test                    run every rule's declared samples            │
│ rules learned                 the learned detectors of the installed       │
│                               bundle, read offline                         │
│ rules diff                    compare rule packs and report removal or     │
│                               weakening                                    │
│ rules show                    show one rule in full                        │
└────────────────────────────────────────────────────────────────────────────┘
```

### rules diff

```
┌────────────────────────────────────────────────────────────────────────────┐
│ before                    a pack file, or a directory of packs             │
│ after                     the pack to compare; defaults to the packs built │
│                           into this install                                │
└────────────────────────────────────────────────────────────────────────────┘
```

### rules show

```
┌────────────────────────────────────────────────────────────────────────────┐
│ rule_id                                                                    │
└────────────────────────────────────────────────────────────────────────────┘
```

## config

Check configuration.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ config validate               validate a configuration file                │
│ config fetch-policy           fetch a digest-pinned organisation policy    │
│                               once, so scans read it offline               │
│ config policy-drift           check a vendored policy copy against the     │
│                               published one (exit 1 when they differ)      │
│ config explain                show effective settings and their origin     │
└────────────────────────────────────────────────────────────────────────────┘
```

### config validate

```
┌────────────────────────────────────────────────────────────────────────────┐
│ path                                                                       │
│ --policy PATH                                                              │
└────────────────────────────────────────────────────────────────────────────┘
```

### config fetch-policy

```
┌────────────────────────────────────────────────────────────────────────────┐
│ url                       https://host/policy.yaml#sha256=<64 hex>         │
└────────────────────────────────────────────────────────────────────────────┘
```

### config policy-drift

```
┌────────────────────────────────────────────────────────────────────────────┐
│ vendored                  the copy in this repository                      │
│ --published PUBLISHED     the published policy: a path, or its URL with    │
│                           #sha256=<hex> (compared by digest, nothing       │
│                           fetched)                                         │
└────────────────────────────────────────────────────────────────────────────┘
```

### config explain

```
┌────────────────────────────────────────────────────────────────────────────┐
│ path                                                                       │
│ --policy PATH                                                              │
└────────────────────────────────────────────────────────────────────────────┘
```

## baseline

Record known findings so a tool can be adopted incrementally.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ baseline create               record the current findings                  │
│ baseline compare              report findings outside the baseline         │
└────────────────────────────────────────────────────────────────────────────┘
```

### baseline create

```
┌────────────────────────────────────────────────────────────────────────────┐
│ target                                                                     │
│ --output, -o OUTPUT       where to write it                                │
│ --policy PATH                                                              │
│ --all-files               include files git ignores; by default a baseline │
│                           inside a repository covers tracked files only    │
└────────────────────────────────────────────────────────────────────────────┘
```

### baseline compare

```
┌────────────────────────────────────────────────────────────────────────────┐
│ target                                                                     │
│ BASELINE                                                                   │
│ --policy PATH                                                              │
│ --all-files               include files git ignores; by default a baseline │
│                           inside a repository covers tracked files only    │
└────────────────────────────────────────────────────────────────────────────┘
```

## suppress

List, add and prune suppressions in the repository config.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ suppress list                 show every suppression and whether it is in  │
│                               force                                        │
│ suppress add                  add a suppression, checked as the scanner    │
│                               checks it                                    │
│ suppress prune                remove expired suppressions and report them  │
└────────────────────────────────────────────────────────────────────────────┘
```

### suppress list

```
┌────────────────────────────────────────────────────────────────────────────┐
│ --root ROOT               repository root (default: .)                     │
│ --config CONFIG           config file to edit (default: the repository's   │
│                           cordon.yaml)                                     │
│ --policy POLICY           organisation policy whose ceiling suppressions   │
│                           must respect                                     │
│ --format {text,json}                                                       │
└────────────────────────────────────────────────────────────────────────────┘
```

### suppress add

```
┌────────────────────────────────────────────────────────────────────────────┐
│ --root ROOT               repository root (default: .)                     │
│ --config CONFIG           config file to edit (default: the repository's   │
│                           cordon.yaml)                                     │
│ --policy POLICY           organisation policy whose ceiling suppressions   │
│                           must respect                                     │
│ rule                      the rule id, e.g.                                │
│                           SUSPECT.REGISTRY.SELF_PUBLISH.001                │
│ path                      the path it applies to (no `**`)                 │
│ --justification JUSTIFICATION                                              │
│                           why this is safe here (at least 40 characters)   │
│ --expires EXPIRES         expiry date, YYYY-MM-DD                          │
│ --days DAYS               expire this many days from today (default 30)    │
│ --approved-by APPROVED_BY who approved it (required when policy demands an │
│                           approver)                                        │
└────────────────────────────────────────────────────────────────────────────┘
```

### suppress prune

```
┌────────────────────────────────────────────────────────────────────────────┐
│ --root ROOT               repository root (default: .)                     │
│ --config CONFIG           config file to edit (default: the repository's   │
│                           cordon.yaml)                                     │
│ --policy POLICY           organisation policy whose ceiling suppressions   │
│                           must respect                                     │
│ --dry-run                 report what would be removed, change nothing     │
└────────────────────────────────────────────────────────────────────────────┘
```

## guard

Scanner self-integrity and git hook installation.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ guard verify                  check that the guard is intact               │
│ guard install                 install fail-closed git hooks                │
│ guard update                  regenerate the guard hash manifest           │
│ guard shims                   route npm, pip, cargo, go, ... through       │
│                               Cordon from any shell                        │
└────────────────────────────────────────────────────────────────────────────┘
```

### guard verify

```
┌────────────────────────────────────────────────────────────────────────────┐
│ path                                                                       │
│ --manifest-only           check only that every file the guard manifest    │
│                           lists matches it; for CI, which has no hooks to  │
│                           check                                            │
└────────────────────────────────────────────────────────────────────────────┘
```

### guard install

```
┌────────────────────────────────────────────────────────────────────────────┐
│ path                                                                       │
│ --global                  install into git's template directory, so every  │
│                           repository cloned or created from now on has the │
│                           hooks                                            │
│ --force                   replace a pre-existing non-cordon hook. Without  │
│                           this such a hook is preserved and a backup is    │
│                           written beside it                                │
└────────────────────────────────────────────────────────────────────────────┘
```

### guard update

```
┌────────────────────────────────────────────────────────────────────────────┐
│ path                                                                       │
└────────────────────────────────────────────────────────────────────────────┘
```

### guard shims

```
┌────────────────────────────────────────────────────────────────────────────┐
│ --dir SHIM_DIR            where to write them                              │
│ --remove                  delete the shims Cordon wrote                    │
└────────────────────────────────────────────────────────────────────────────┘
```

## verify

Check this Cordon installation against the release that built it.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ --target SITE_PACKAGES    verify the installation in this site-packages    │
│                           directory, not the running one                   │
│ --online                  fetch this wheel's PEP 740 provenance and the    │
│                           wheel from PyPI, and verify both                 │
│ --attestation PROVENANCE_JSON                                              │
│                           PyPI's integrity response for the installed      │
│                           wheel, instead of fetching it                    │
│ --wheel WHEEL             the released wheel file, instead of fetching it  │
│ --format {text,json}                                                       │
└────────────────────────────────────────────────────────────────────────────┘
```

## notify

Notification channels: send a test message to each.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ notify test                   send each channel a message marked as a      │
│                               test, print each outcome, and exit non-zero  │
│                               if any did not arrive                        │
└────────────────────────────────────────────────────────────────────────────┘
```

### notify test

```
┌────────────────────────────────────────────────────────────────────────────┐
│ channels                  webhook, slack, teams (comma-separated);         │
│                           default: notify.channels in the configuration.   │
│                           URLs come from CORDON_NOTIFY_WEBHOOK,            │
│                           CORDON_NOTIFY_SLACK and CORDON_NOTIFY_TEAMS      │
│ --config PATH             the configuration file to read                   │
│ --policy PATH             the organisation policy to read                  │
└────────────────────────────────────────────────────────────────────────────┘
```

## Install, checked first

- `npm`: npm install, scanned first
- `pnpm`: pnpm install, scanned first
- `yarn`: yarn install, scanned first
- `pip`: pip install, scanned first
- `pip3`: pip3 install, scanned first
- `uv`: uv add/sync/pip, scanned first
- `poetry`: poetry add/install, scanned
- `cargo`: cargo build/install, scanned
- `go`: go get/build/install, scanned
- `gem`: gem install, scanned first
- `bundler`: bundle install, scanned first
- `dotnet`: restore/build/tool, scanned
- `dart`: dart pub get/add, scanned first
- `flutter`: flutter pub get/add, scanned
- `conda`: conda install/create, scanned
- `mamba`: mamba install/create, scanned
- `composer`: composer install, scanned
- `mvn`: mvn builds, every jar scanned
- `terraform`: terraform init, then scanned
- `tofu`: tofu init, then scanned
- `helm`: helm dependency build, scanned
- `ansible-galaxy`: galaxy install, scanned
- `mix`: mix deps.get from the lock
- `docker`: docker pull/run/create, scanned
- `podman`: podman pull/run/create, scanned
- `code`: code extensions, from Open VSX
- `codium`: codium extensions, scanned
- `cursor`: cursor extensions, scanned
- `brew`: brew install, bottles scanned
- `bazel`: bazel build from the lock
- `bazelisk`: bazelisk build from lock
- `julia`: Pkg.instantiate, scanned
- `nix`: nix build from flake.lock
- `swift`: swift build from the lock
- `Rscript`: renv::restore, scanned
- `R`: renv::restore, scanned
- `pod`: pod install from the lock
- `cabal`: cabal build from the freeze
- `gradle`: gradle with verified artifacts
- `conan`: conan with scanned recipes
- `opam`: opam with checksummed sources
- `vcpkg`: vcpkg install, scanned

## npm

Run npm, scanning every package before anything is installed.

`cordon-scanner npm ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 npm's own arguments                              │
└────────────────────────────────────────────────────────────────────────────┘
```

## pnpm

Run pnpm, scanning every package before anything is installed.

`cordon-scanner pnpm ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 pnpm's own arguments                             │
└────────────────────────────────────────────────────────────────────────────┘
```

## yarn

Run yarn, scanning every package before anything is installed.

`cordon-scanner yarn ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 yarn's own arguments                             │
└────────────────────────────────────────────────────────────────────────────┘
```

## pip

Run pip, scanning every package before anything is installed.

`cordon-scanner pip ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 pip's own arguments                              │
└────────────────────────────────────────────────────────────────────────────┘
```

## pip3

Run pip3, scanning every package before anything is installed.

`cordon-scanner pip3 ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 pip3's own arguments                             │
└────────────────────────────────────────────────────────────────────────────┘
```

## uv

Run uv, scanning every package before anything is installed.

`cordon-scanner uv ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 uv's own arguments                               │
└────────────────────────────────────────────────────────────────────────────┘
```

## poetry

Run poetry, scanning every package before anything is installed.

`cordon-scanner poetry ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 poetry's own arguments                           │
└────────────────────────────────────────────────────────────────────────────┘
```

## cargo

Run cargo, scanning every package before anything is installed.

`cordon-scanner cargo ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 cargo's own arguments                            │
└────────────────────────────────────────────────────────────────────────────┘
```

## go

Run go, scanning every package before anything is installed.

`cordon-scanner go ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 go's own arguments                               │
└────────────────────────────────────────────────────────────────────────────┘
```

## gem

Run gem, scanning every package before anything is installed.

`cordon-scanner gem ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 gem's own arguments                              │
└────────────────────────────────────────────────────────────────────────────┘
```

## bundler

Run bundler, scanning every package before anything is installed.

`cordon-scanner bundler ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 bundler's own arguments                          │
└────────────────────────────────────────────────────────────────────────────┘
```

## dotnet

Run dotnet, scanning every package before anything is installed.

`cordon-scanner dotnet ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 dotnet's own arguments                           │
└────────────────────────────────────────────────────────────────────────────┘
```

## dart

Run dart, scanning every package before anything is installed.

`cordon-scanner dart ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 dart's own arguments                             │
└────────────────────────────────────────────────────────────────────────────┘
```

## flutter

Run flutter, scanning every package before anything is installed.

`cordon-scanner flutter ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 flutter's own arguments                          │
└────────────────────────────────────────────────────────────────────────────┘
```

## conda

Run conda, scanning every package before anything is installed.

`cordon-scanner conda ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 conda's own arguments                            │
└────────────────────────────────────────────────────────────────────────────┘
```

## mamba

Run mamba, scanning every package before anything is installed.

`cordon-scanner mamba ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 mamba's own arguments                            │
└────────────────────────────────────────────────────────────────────────────┘
```

## composer

Run composer, scanning every package before anything is installed.

`cordon-scanner composer ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 composer's own arguments                         │
└────────────────────────────────────────────────────────────────────────────┘
```

## mvn

Run mvn, scanning every package before anything is installed.

`cordon-scanner mvn ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 mvn's own arguments                              │
└────────────────────────────────────────────────────────────────────────────┘
```

## terraform

Run terraform, scanning every package before anything is installed.

`cordon-scanner terraform ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 terraform's own arguments                        │
└────────────────────────────────────────────────────────────────────────────┘
```

## tofu

Run tofu, scanning every package before anything is installed.

`cordon-scanner tofu ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 tofu's own arguments                             │
└────────────────────────────────────────────────────────────────────────────┘
```

## helm

Run helm, scanning every package before anything is installed.

`cordon-scanner helm ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 helm's own arguments                             │
└────────────────────────────────────────────────────────────────────────────┘
```

## ansible-galaxy

Run ansible-galaxy, scanning every package before anything is installed.

`cordon-scanner ansible-galaxy ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 ansible-galaxy's own arguments                   │
└────────────────────────────────────────────────────────────────────────────┘
```

## mix

Run mix, scanning every package before anything is installed.

`cordon-scanner mix ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 mix's own arguments                              │
└────────────────────────────────────────────────────────────────────────────┘
```

## docker

Run docker, scanning every package before anything is installed.

`cordon-scanner docker ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 docker's own arguments                           │
└────────────────────────────────────────────────────────────────────────────┘
```

## podman

Run podman, scanning every package before anything is installed.

`cordon-scanner podman ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 podman's own arguments                           │
└────────────────────────────────────────────────────────────────────────────┘
```

## code

Run code, scanning every package before anything is installed.

`cordon-scanner code ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 code's own arguments                             │
└────────────────────────────────────────────────────────────────────────────┘
```

## codium

Run codium, scanning every package before anything is installed.

`cordon-scanner codium ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 codium's own arguments                           │
└────────────────────────────────────────────────────────────────────────────┘
```

## cursor

Run cursor, scanning every package before anything is installed.

`cordon-scanner cursor ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 cursor's own arguments                           │
└────────────────────────────────────────────────────────────────────────────┘
```

## brew

Run brew, scanning every package before anything is installed.

`cordon-scanner brew ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 brew's own arguments                             │
└────────────────────────────────────────────────────────────────────────────┘
```

## bazel

Run bazel, scanning every package before anything is installed.

`cordon-scanner bazel ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 bazel's own arguments                            │
└────────────────────────────────────────────────────────────────────────────┘
```

## bazelisk

Run bazelisk, scanning every package before anything is installed.

`cordon-scanner bazelisk ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 bazelisk's own arguments                         │
└────────────────────────────────────────────────────────────────────────────┘
```

## julia

Run julia, scanning every package before anything is installed.

`cordon-scanner julia ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 julia's own arguments                            │
└────────────────────────────────────────────────────────────────────────────┘
```

## nix

Run nix, scanning every package before anything is installed.

`cordon-scanner nix ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 nix's own arguments                              │
└────────────────────────────────────────────────────────────────────────────┘
```

## swift

Run swift, scanning every package before anything is installed.

`cordon-scanner swift ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 swift's own arguments                            │
└────────────────────────────────────────────────────────────────────────────┘
```

## Rscript

Run Rscript, scanning every package before anything is installed.

`cordon-scanner Rscript ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 Rscript's own arguments                          │
└────────────────────────────────────────────────────────────────────────────┘
```

## R

Run R, scanning every package before anything is installed.

`cordon-scanner R ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 R's own arguments                                │
└────────────────────────────────────────────────────────────────────────────┘
```

## pod

Run pod, scanning every package before anything is installed.

`cordon-scanner pod ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache. pod refuses often: any pod whose source is a bare git tag is refused (pin :commit), as is one from a podspec URL or another spec repository; pod runs with --deployment.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 pod's own arguments                              │
└────────────────────────────────────────────────────────────────────────────┘
```

## cabal

Run cabal, scanning every package before anything is installed.

`cordon-scanner cabal ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache. cabal builds from a private repository of only the scanned packages (cabal.project.freeze names them), so your own cabal config and extra repositories are not used for a guarded install; a project that sets its own repositories is refused.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 cabal's own arguments                            │
└────────────────────────────────────────────────────────────────────────────┘
```

## gradle

Run gradle, scanning every package before anything is installed.

`cordon-scanner gradle ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 gradle's own arguments                           │
└────────────────────────────────────────────────────────────────────────────┘
```

## conan

Run conan, scanning every package before anything is installed.

`cordon-scanner conan ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 conan's own arguments                            │
└────────────────────────────────────────────────────────────────────────────┘
```

## opam

Run opam, scanning every package before anything is installed.

`cordon-scanner opam ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 opam's own arguments                             │
└────────────────────────────────────────────────────────────────────────────┘
```

## vcpkg

Run vcpkg, scanning every package before anything is installed.

`cordon-scanner vcpkg ...`: resolve without running anything, fetch and verify every file against its registry hash, scan them, and install exactly those files only when nothing is malicious. Other subcommands run unchanged. Cordon's options go first: --cordon-fail-on SEVERITY, --cordon-config PATH, --cordon-registry-token URL=VAR, --cordon-no-cache. vcpkg is guarded in manifest mode only: vcpkg.json needs a builtin-baseline, your clone (VCPKG_ROOT) must hold that commit, and a port whose source is not fetched with vcpkg_from_github or vcpkg_download_distfile is refused. vcpkg then builds from the scanned archives only; tools it downloads itself (CMake, Ninja) must already be installed.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ arguments                 vcpkg's own arguments                            │
└────────────────────────────────────────────────────────────────────────────┘
```

## Threat intel

- `advisories`: the advisory database
- `intel`: the signed threat-intel feed
- `bundle`: offline bundle, air-gapped use
- `policy`: the signed policy bundle
- `decide`: ask for a decision (JSON)
- `pr-comment`: the PR comment for decisions

## advisories

Manage the vulnerability/malicious-package advisory database.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ advisories sync               refresh the local advisory data from OSV's   │
│                               bulk export                                  │
└────────────────────────────────────────────────────────────────────────────┘
```

### advisories sync

```
┌────────────────────────────────────────────────────────────────────────────┐
│ --only ECOSYSTEM          sync only these ecosystems, or nvd for NVD's     │
│                           data (default: all, and NVD)                     │
│ --os FAMILY               also sync these distributions' advisories        │
│                           (debian, ubuntu, alpine, wolfi, chainguard,      │
│                           rocky, almalinux, redhat, suse, opensuse) so     │
│                           image scans match operating-system packages      │
│                           offline                                          │
│ --bundle URL|DIR          install a signed advisory bundle instead of      │
│                           building from OSV: from a release's URL, or from │
│                           a directory holding the two release assets       │
│                           carried across an air gap; either way its        │
│                           Ed25519 signature is verified against the pinned │
│                           release key before anything is unpacked          │
└────────────────────────────────────────────────────────────────────────────┘
```

## intel

The signed threat-intel feed: how current it is, and refreshing it.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ intel status                  show the intel's source, serial and age      │
│                               without fetching anything                    │
│ intel update                  verify and apply the latest signed feed now  │
│ intel acquire                 fetch what a later offline scan compares a   │
│                               published package with: the newest release   │
│                               at least 90 days older, hashed per file      │
│                               (network: registries only)                   │
└────────────────────────────────────────────────────────────────────────────┘
```

### intel status

```
┌────────────────────────────────────────────────────────────────────────────┐
│ --json                    print as JSON                                    │
└────────────────────────────────────────────────────────────────────────────┘
```

### intel update

```
┌────────────────────────────────────────────────────────────────────────────┐
│ --json                    print as JSON                                    │
└────────────────────────────────────────────────────────────────────────────┘
```

### intel acquire

```
┌────────────────────────────────────────────────────────────────────────────┐
│ ARCHIVE                   published package archives                       │
│ --json                    print as JSON                                    │
└────────────────────────────────────────────────────────────────────────────┘
```

## bundle

Build and verify an offline bundle for an air-gapped install.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ bundle create                 build a bundle from a directory              │
│ bundle verify                 check a bundle against its manifest          │
│ bundle install                verify a bundle, then extract it             │
└────────────────────────────────────────────────────────────────────────────┘
```

### bundle create

```
┌────────────────────────────────────────────────────────────────────────────┐
│ source                    directory holding the files to bundle            │
│ --output, -o PATH                                                          │
└────────────────────────────────────────────────────────────────────────────┘
```

### bundle verify

```
┌────────────────────────────────────────────────────────────────────────────┐
│ BUNDLE                                                                     │
└────────────────────────────────────────────────────────────────────────────┘
```

### bundle install

```
┌────────────────────────────────────────────────────────────────────────────┐
│ BUNDLE                                                                     │
│ --into DIR                                                                 │
└────────────────────────────────────────────────────────────────────────────┘
```

## policy

The tenant's signed policy bundle.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ policy pull                   fetch the policy bundle and keep it if it    │
│                               verifies offline                             │
└────────────────────────────────────────────────────────────────────────────┘
```

### policy pull

```
┌────────────────────────────────────────────────────────────────────────────┐
│ --url URL                 the bundle store's https address                 │
│ --root HEX                the tenant's root public key, 64 hex characters  │
│ --delegation FILE         the delegation the root signed (JSON)            │
│ --tenant TENANT           the tenant the bundle is for                     │
│ --store DIR               where the bundle is kept (default: the device    │
│                           store)                                           │
│ --replace-root            trust this root key in place of the one the      │
│                           store first accepted                             │
└────────────────────────────────────────────────────────────────────────────┘
```

## decide

Ask the decision function: JSON in, a decision out.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ --point {cli,ide,agent_hook,firewall,ci_gate,deploy_admission,inventory_sweep} │
│                           where the question comes from                    │
│ --lock                    decide every artifact of a lock at the build     │
│                           gate                                             │
│ --release                 decide a release on its provenance               │
│ --admission               answer a Kubernetes AdmissionReview: every image │
│                           of the workload is decided                       │
└────────────────────────────────────────────────────────────────────────────┘
```

## pr-comment

The pull-request comment for `decide --lock` output (stdin), with its REVIEW notification.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ --base BASE               the platform's https base URL the three links    │
│                           use                                              │
│ --owner OWNER             who a REVIEW result is for: a user or `org/team` │
│ --pr PR                   the pull request, e.g. owner/repo#12             │
│ --notification-out NOTIFICATION_OUT                                        │
│                           write the REVIEW notification record here        │
└────────────────────────────────────────────────────────────────────────────┘
```

## AI agents

- `mcp`: serve Cordon to AI agents (MCP)

## mcp

Serve Cordon to AI agents over the Model Context Protocol (stdio).

```
┌────────────────────────────────────────────────────────────────────────────┐
│ mcp config                    print the configuration that adds this       │
│                               server to an agent                           │
└────────────────────────────────────────────────────────────────────────────┘
```

### mcp config

```
┌────────────────────────────────────────────────────────────────────────────┐
│ --client CLIENT           the agent: amazonq, augment, claude-code,        │
│                           claude-desktop, cline, codex, continue, cursor,  │
│                           gemini, goose, jetbrains, junie, kiro, opencode, │
│                           roo, trae, vscode, windsurf, zed                 │
│ --allow-online            configure the server with --allow-online         │
└────────────────────────────────────────────────────────────────────────────┘
```

```
┌────────────────────────────────────────────────────────────────────────────┐
│ --root DIR                a directory tools may read (repeatable; default: │
│                           the current directory)                           │
│ --allow-online            let tools ask registries, fetch packages, images │
│                           and extensions, and read remote MCP servers      │
│ --allow-machine           let tools read this machine's installed packages │
│                           and AI agent configuration                       │
│ --model SERVER            have Cordon's own model score the packages each  │
│                           scan holds: cordon-cloud, or the https://        │
│                           address of a cordon-model-server (token in       │
│                           CORDON_MODEL_TOKEN). Only features are sent      │
│ --allow-private-network   let online tools connect to private and local    │
│                           addresses (an intranet MCP server or registry);  │
│                           by default a name an agent passes in may lead    │
│                           only to the public network                       │
│ --timeout SECONDS         deadline for one scan (default 600)              │
│ --per-file-timeout SECONDS                                                 │
│                           budget for one file within a scan (default: the  │
│                           scanner's own; 0 means none)                     │
│ --max-concurrent N        scans run at once (default 4)                    │
│ --rate N                  tool calls allowed per minute (default 120)      │
│ --max-findings N          findings returned per call unless the call asks  │
│                           (default 50)                                     │
│ --audit-log PATH          append one JSON line per tool call: tool,        │
│                           verdict, duration (never arguments)              │
└────────────────────────────────────────────────────────────────────────────┘
```

## Cordon cloud

- `login`: sign in to Cordon Cloud (SSO)
- `logout`: end the Cordon Cloud sign-in
- `whoami`: the Cordon Cloud sign-in in use
- `runner`: run Cloud jobs in your network
- `agent`: AI agents and MCP servers (MDM)

## login

Sign in to Cordon Cloud through your organisation's SSO (device flow).

```
┌────────────────────────────────────────────────────────────────────────────┐
│ --url URL                 Cordon Cloud API base                            │
└────────────────────────────────────────────────────────────────────────────┘
```

## logout

Forget the stored Cordon Cloud sign-in.

## whoami

Show the Cordon Cloud sign-in in use.

## runner

Run scan jobs from Cordon Cloud inside your own network (outbound only).

```
┌────────────────────────────────────────────────────────────────────────────┐
│ --url URL                 Cordon Cloud API base                            │
│ --allow-host HOST         a host the runner may clone or download from     │
│                           (repeat); jobs naming any other are refused      │
│ --label LABEL             a label jobs can target (repeat)                 │
│ --git-credential HOST=ENV clone private repositories on HOST with the      │
│                           credential in environment variable ENV: a token, │
│                           or user:token (repeat). For GitLab and           │
│                           Bitbucket, which cannot mint a token per clone   │
│ --id ID                   this runner's name (default: the host name)      │
│ --work-dir WORK_DIR       where job workspaces are created and removed     │
│ --once                    take at most one job, then exit                  │
│ --allow-online            let jobs ask for registry lookups (off: the      │
│                           cloud cannot turn on network use here)           │
│ --registry-token URL=VARIABLE                                              │
│                           with --make-fixes, build a fix's versions and    │
│                           values from this private registry, for a package │
│                           that came from it, presenting the token held in  │
│                           the environment variable named (repeatable;      │
│                           never the token itself). The platform is told    │
│                           what was built, never the token                  │
│ --git-host-type URL=KIND  the kind of git host (github, gitlab or gitea)   │
│                           at a --registry-token URL, for a flake input on  │
│                           it: its own archive of a commit is how the       │
│                           input's tree is hashed (repeatable)              │
│ --make-fixes              also take fix jobs: move one npm or PyPI         │
│                           dependency to a safe version in its lockfile and │
│                           push a branch (no package manager or package     │
│                           code is run). Off by default                     │
└────────────────────────────────────────────────────────────────────────────┘
```

## agent

This machine's AI agents and MCP servers, for an organisation's MDM (read-only, disclosed).

```
┌────────────────────────────────────────────────────────────────────────────┐
│ agent inventory               print exactly what `agent report` would      │
│                               send; sends nothing                          │
│ agent report                  send the inventory with the MDM's device     │
│                               token                                        │
│ agent mcp-approve             record the tools each remote MCP server in   │
│                               the repository serves now (.cordon/mcp-      │
│                               tools.json)                                  │
│ agent hook                    an agent's pre-tool hook: PreToolUse JSON    │
│                               in, allow or deny out                        │
└────────────────────────────────────────────────────────────────────────────┘
```

### agent inventory

```
┌────────────────────────────────────────────────────────────────────────────┐
│ --signed                  instead print a statement THIS device signs of   │
│                           the packages it found (the rest counted, not     │
│                           listed), with a key made now and enrolled for    │
│                           minutes; needs the device's own                  │
│                           CORDON_DEVICE_TOKEN (one per laptop; a token     │
│                           shared by a fleet is not supported)              │
│ --url URL                 Cordon Cloud API base (with --signed)            │
│ --verify-extensions       asks open-vsx.org about each installed extension │
│                           of an editor that installs from it (VSCodium,    │
│                           Cursor, Windsurf) and compares its files with    │
│                           the package Open VSX signed; off by default, so  │
│                           nothing is asked of any registry                 │
└────────────────────────────────────────────────────────────────────────────┘
```

### agent report

```
┌────────────────────────────────────────────────────────────────────────────┐
│ --url URL                 Cordon Cloud API base                            │
│ --verify-extensions       asks open-vsx.org about each installed extension │
│                           of an editor that installs from it (VSCodium,    │
│                           Cursor, Windsurf) and compares its files with    │
│                           the package Open VSX signed; off by default, so  │
│                           nothing is asked of any registry                 │
└────────────────────────────────────────────────────────────────────────────┘
```

### agent mcp-approve

```
┌────────────────────────────────────────────────────────────────────────────┐
│ target                    repository directory (default: .)                │
└────────────────────────────────────────────────────────────────────────────┘
```

## General

- `help`: this screen or a command's help
- `completion`: shell completion script

## help

This screen, or the help for one command.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ COMMAND                   a command, or a command and its action           │
└────────────────────────────────────────────────────────────────────────────┘
```

## completion

Print a shell completion script.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ shell                                                                      │
└────────────────────────────────────────────────────────────────────────────┘
```
Next: **[27 · Every AI agent and MCP location](27-every-agent-location.md)**.
