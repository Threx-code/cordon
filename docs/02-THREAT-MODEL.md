# Security and Threat Model

The scanner runs on developer laptops holding SSH keys, cloud credentials and
sometimes crypto wallets, and on CI runners holding deploy credentials and
registry publish tokens. It is pointed, by design, at code that may be actively
malicious. **It is a higher-value target than most of what it scans.**

The governing assumption is stated once and never relaxed:

> **Everything in the scan target is attacker-controlled.** File contents, file
> names, directory structure, symlinks, archive members, manifest fields,
> lockfile entries, git refs, commit messages, and any configuration file found
> inside the target.

---

## 1. Trust boundaries

```
  MACHINE RUNNING THE SCAN (assumed intact)
  +------------------------------------------------------------------------------+
  |  TRUSTED                                                                     |
  |  +-----------------------+  +----------------------+  +-------------------+  |
  |  | Cordon code and       |  | organisation policy  |  | CLI flags and     |  |
  |  | bundled rule packs    |  | --policy / CORDON_   |  | environment typed |  |
  |  | (content-hashed)      |  | POLICY               |  | by the operator   |  |
  |  +-----------+-----------+  +----------+-----------+  +---------+---------+  |
  |              |                         | ceiling                |            |
  |              |                         v                        |            |
  |  SEMI-TRUSTED: validated against the ceiling (a breach: exit 3) |            |
  |  +------------------------------+   +---------------------------------+     |
  |  | cordon.yaml in the repository|   | third-party rule packs          |     |
  |  | (may narrow, never widen)    |   | (patterns validated at load;    |     |
  |  +--------------+---------------+   |  delivered ones also need two   |     |
  |                 |                   |  signatures)                    |     |
  |                 |                   +----------------+----------------+     |
  |                 | settings                            | rules                 |
  |                 v                                     v                       |
  |  +----------------------------------------------------------------------+    |
  |  |  scanner: parses, never executes                                     |<---+
  |  +----------------------------------+-----------------------------------+    |
  |                 ^ bytes only (no control decisions)                           |
  |  UNTRUSTED      |                                                             |
  |  +--------------+-------------------------------------------------------+     |
  |  | every byte of the scan target, archive members, a fetched --policy   |     |
  |  | document (accepted only if it matches its #sha256= digest)           |     |
  |  +----------------------------------------------------------------------+     |
  +------------------------------------------------------------------------------+
```

The middle tier is where most scanners get this wrong. A repository's own config
must be able to *describe* the repository — where its vendored code lives, which
paths are generated — without being able to *disable the scan of itself*.

---

## 2. Threats and controls

### T1 — Arbitrary code execution via the scan target

**The primary threat.** Realised by: importing target Python to read
`setup.py`; running `node` to parse `package.json`; invoking `npm ls` or
`pip install` to resolve a graph; loading a plugin found in the target; expanding
a rule pack committed to the target.

**Controls.**
- C4 is absolute: nothing in the target is executed, imported, or evaluated.
- All manifests parsed by Cordon's own parsers. `setup.py` is treated as *source
  code to analyse*, never as a module to import; its metadata is recovered by AST
  inspection of literal assignments only.
- Plugins load **only** from Python entry points in the Cordon environment, never
  from the target, and third-party ones only when the `allow_plugins` setting is
  true (default false; an organisation policy can forbid it with `enforce.allow_plugins`).
- No shell anywhere: nothing in `src/cordon_scanner` uses `shell=True`, `os.system`
  or `os.popen`. Git is the one tool run against a target, and it runs through
  `sources/git.py` (and `sources/history.py` for history), with a fixed argument
  list and a `--` separator before any value derived from the target. Other
  modules start processes for their own work (the hooks, installs, the MCP and
  cloud runners), never to run code from a target.

> Reading metadata by invoking the ecosystem's own tooling is the tempting
> shortcut. The parse itself may be safe, but it establishes "run the ecosystem's
> tool" as an acceptable pattern, and the end of that road is a resolver
> executing install hooks inside the scanner.

### T2 — Decompression bombs

**Realised by:** a 42 KB zip expanding to 4.5 PB; a nested archive 20 levels deep;
a tar with a billion 1-byte entries.

**Controls** -- in `sources/archive.py` (reader) and `sources/budget.py` (byte budget), the only
code that expands an archive for a scan:

```
  archive bytes (untrusted)
        |
        v
  +--------------------------------------------------------------------------+
  | ArchiveReader (sources/archive.py), in memory                            |
  |   counting wrapper (sources/budget.py): header sizes are never trusted   |
  |                                                                          |
  |   running ratio > max_archive_ratio ........ stop at once, finding       |
  |   entries > max_archive_entries ............ stop, finding               |
  |   nesting > max_archive_depth .............. finding, not a silent skip  |
  |   bytes > max_uncompressed_bytes ........... stop, finding               |
  |   member > max_file_bytes .................. kept on disk (private 0700  |
  |                                              dir, 0600 files), prefix in |
  |                                              memory                      |
  +------------------------------+-------------------------------------------+
                                 | members as bytes, never extracted by name
                                 v
                          detectors read them
```

- `max_archive_ratio` (default 200:1) is checked **incrementally during the stream**,
  not after extraction.
- `max_archive_entries` (default 50,000), `max_archive_depth` (default 8) and
  `max_uncompressed_bytes` (default 768 MiB) per archive. Past a limit the archive is
  refused with a finding; a refused archive never looks like a clean one.
- Members are held in memory, never written under their own name. A member over
  `max_file_bytes` is spilled to a private directory (`foundation/files/spill.py`).
- Runs of identical filler blocks are metered separately (`max_elided_member_bytes`,
  `max_elided_bytes`), so padding cannot push a payload past the budget unread.

### T3 — Path traversal and link attacks

**Realised by:** archive members named `../../etc/cron.d/x` or `/etc/passwd`; a
symlink in the target pointing at `~/.ssh/id_rsa`, so the scanner reads it and
prints it as evidence; a symlink loop; a hardlink to a file outside the root.

**Controls.**
- Every archive member path is normalised; absolute paths and any `..` segment are
  rejected outright, and members are read in memory, not written under their own name.
- Symlink and hardlink archive members are **never materialised**. A link that points
  outside the archive is rejected with a finding naming it; one that stays inside is
  recorded, not followed.
- During directory traversal, symlinks are not followed. A symlink is inventoried
  as a symlink; its target is scanned only if the target is independently inside
  the scan root.
- Device files, FIFOs and sockets are never opened.
- `max_path_depth` and a visited-inode set bound traversal.

> This threat is also why evidence redaction (C7) is defence in depth rather
> than cosmetics. If traversal protection ever fails, masked evidence means the
> scanner still does not print the contents of a private key into a CI log.

### T4 — CPU exhaustion (ReDoS)

**Realised by:** a file crafted to trigger catastrophic backtracking in a rule's
regex. Especially dangerous because organisations write their own rules.

```
  rule pack (untrusted pattern) --> PatternCompiler (rules/patterns.py) --+--> accepted
                                                                          |
                                                                          +--> refused at load:
                                                                               backreference,
                                                                               unbounded lookbehind,
                                                                               nested quantifier

  scanner's own patterns (detect/, analysis/) --> tests/unit/repository/test_regex_scaling.py
        reads each parse tree for superlinear shapes --+--> linear: passes
                                                       +--> flagged: must be listed (open, bounded,
                                                            specification, linear by timing ladder)
  a file that still stalls a pattern --> total_timeout --> incomplete scan (exit 4 with
                                                          --fail-on-incomplete), never clean
```

**Controls.**
- Rule-pack patterns are validated at **pack load time**, not match time
  (`PatternCompiler`). Rejected: backreferences, lookbehind of unbounded width, and
  nested unbounded quantifiers (`(a+)+`, `(a*)*`, `(a|aa)+`). The validator walks the
  parsed pattern rather than pattern-matching the source string.
- The scanner's own patterns are covered by a repository test
  (`tests/unit/repository/test_regex_scaling.py`) that reads every compiled pattern in
  `detect/` and `analysis/` for superlinear shapes, with a timing ladder
  (`tests/perf/test_regex_ladder.py`) that checks each listed pattern. A flagged
  pattern that is not listed fails the suite.
- No per-file cut: every detector runs on every file, in a directory as on every member of a
  package. A cut on the wall clock made a scan's findings, its complete flag and its exit code
  depend on the machine's load, and a package and its unpacked directory decided differently.
  `total_timeout` (default 900 s) bounds the scan as a whole, the same in both; a scan that
  reaches it is incomplete (`OPERATIONAL.SCAN.TIMEOUT`). `per_file_timeout` is deprecated
  and nothing is cut on it.
- A worker that dies (for example, killed for memory) is reported and its unit is not
  scanned (`engine/isolation/supervisor.py`).
- Regex matching runs against **bytes**. A file over `max_file_bytes` (default 10 MiB)
  gets every rule on its first `max_file_bytes`, then the rules that judge text on each
  following window, up to `max_stream_bytes` (4 GiB); a file read only to that point makes
  the scan incomplete.

**Remaining gap.** Python's `re` cannot be interrupted mid-match, so a pattern that grows
superlinearly on a long crafted line stalls the scan until `total_timeout`. The test above
keeps the list of such patterns; one remains open (`_FRONT_FIELD` in `decide/verdict_features.py`).

### T5 — Memory exhaustion

**Controls.** Files are read, never memory-mapped: a file truncated by another process during a
mapping raises `SIGBUS`, a fatal signal a hostile repository on a shared runner could use to kill
the scanner. A hard `max_findings` cap (default 50,000) is itself reported; the dependency graph
is bounded by `max_dependencies`; the file content a scan holds at once is bounded by
`max_memory_bytes`; worker processes carry an `RLIMIT_AS` on Linux, and on macOS a worker that
passes its memory budget is stopped and its unit run once on its own
(`engine/isolation/platform_limits.py`).

### T6 — Scanner blinding via configuration

**Realised by:** committing a `cordon.yaml` that excludes the malicious directory,
disables the `capability` detector, adds a permanent suppression, or lowers
`severity_threshold` to `critical`.

**Controls (C3).**
- Org policy is a **ceiling**. A repo config can only narrow within what the org
  policy permits, never widen.
- A repo config **cannot**: disable a detector the org policy enables; add a
  suppression without an `expires` and a justification; suppress `MALICIOUS`;
  lower a threshold; enable network access; add rule packs; add plugins; raise a
  limit.
- Each scan appends one line to the audit log (`engine/audit.py`): the rule pack and its hash,
  the hash of the effective configuration, the policy, and every suppression that was applied, so
  what a scan was told to ignore can be answered from the log. `cordon-scanner config explain`
  prints where each effective value came from.
- Exclusions are reported: an exclusion that matches nothing is `POLICY.EXCLUDE.UNMATCHED`,
  and a configuration that drops 80% or more of the files of a tree of 25 or more is
  `POLICY.COVERAGE.BROAD_EXCLUSION`.

> The subtle form of this deserves naming: an exclusion entry for a path that
> does not exist is a hole held open for a file nobody would notice appearing.
> Commit a file at that path and it is skipped by the very check that exists to
> examine it. Exclusion lists must therefore be validated against the tree, and
> an exclusion matching nothing is reported rather than ignored.

### T7 — Tampering with the scanner itself

**Realised by:** deleting the hook, editing the rule pack, setting
`core.hooksPath` elsewhere, dropping the executable bit, or replacing the
installed binary.

**Controls.**
- `cordon-scanner guard install` writes shims into `.git/hooks/` (untracked, so no commit,
  branch switch, merge or `git clean` removes them). Each shim runs the scanner
  itself and **fails closed** if the scanner is not on `PATH`, refusing the
  operation rather than allowing it.
- The shims apply the repository's `cordon-policy.yaml` when there is one, the ceiling CI
  applies; pre-push reads every tracked file and git history, so a secret committed and then
  deleted in a local commit is caught before it is pushed.
- The hooks are `pre-commit`, `commit-msg`, `pre-push`, `post-checkout` and `post-merge`.
  `guard install --global` installs them through `init.templateDir`, so a repository
  cloned later gets them without replacing its own hooks.
- `cordon-scanner guard verify` checks: `core.hooksPath` is unset, each shim is present
  and is really the shim, and every guard file's hash matches the manifest. The manifest
  covers the configuration, the policy, the baselines and every CI pipeline that runs the
  scanner. `guard verify --manifest-only` checks only the manifest, for CI, which has no hooks.
- Rule packs are content-hashed; the hash is recorded in every scan result and in
  SARIF, so a report states which rules produced it.
- Release artefacts are signed keyless (see T10). A rule pack delivered through the signed
  feed is taken only with a gate signature and a pack signature, checked against keys pinned
  in the build (`rules/pack_signatures.py`); no such key is pinned in this source tree.

The limit must be stated honestly: **an attacker who can edit a guard can
regenerate its hash manifest in the same commit, and no self-hosted check can
prevent that.** What the manifest guarantees is that such a change *cannot be
silent*. It must appear as a diff in a file whose only purpose is to be reviewed,
and code-owner rules plus branch protection are what put a human on that diff.
Cordon ships the manifest and the verification; it cannot ship the reviewer.

### T8 — Information disclosure through findings

**Realised by:** a rule matching a line containing a live secret, and the tool
printing that line into a CI log, a PR comment, or a SARIF file uploaded to a
third party.

**Controls (C7).**
- Default `RedactionMode.MASKED`: the snippet retains structure and masks
  high-entropy runs. `--evidence none|masked|hash_only` sets the mode; the stricter of
  the flag and the rule's own policy wins, so `none` (no evidence at all) takes effect only for
  a rule that permits it, and no shipped rule does.
- Findings carry a `match_hash` (sha256), so two scans are comparable and a responder can
  confirm a match without the tool ever transporting the value.
- SARIF `partialFingerprints` carry a hash, never the matched value.
- The audit log records paths and rule ids, never content.

> The failure this prevents is specific and easy to introduce: a rule fires
> *because* a line contains key material, and the tool then prints that line into
> a CI log, a pull-request comment, and a SARIF file uploaded to a third party.
> The tool that finds a leaked secret must not be the tool that spreads it.

### T9 — Malicious or compromised rule packs

**Realised by:** an organisation's private pack, or a community pack, containing a
ReDoS pattern, an exfiltrating `ast` query, or a suppression that silently blanks
a detector.

**Controls.** Packs are declarative only — there is no code execution path in the
pack format. Patterns are validated (T4). A pack may **add** rules and may not
disable another pack's rules; disabling is a policy operation, not a pack one.
A pack given with `--rules` is validated at load and its hash appears in the scan result; a
pack delivered through the signed feed is taken only with both a gate signature and a pack
signature (T7).

### T10 — Supply-chain compromise of Cordon's own distribution

**Controls.** Zero third-party runtime dependencies in the core (C1) — there is
almost nothing to compromise. Reproducible builds with a recorded
`SOURCE_DATE_EPOCH`. SBOM (CycloneDX + SPDX) attached to every release. Sigstore
keyless signing of the wheel, sdist and both SBOMs, and cosign signing of the container
images. SLSA build
provenance. All GitHub Actions pinned to commit SHAs. A CODEOWNERS file names the
reviewer of the guard manifest, the workflows, the entry points and the package layout. The project scans itself with its own scanner in CI, and dogfoods
`cordon-scanner guard verify` on every commit.

### T11 — Denial of service against a CI pipeline

A repository crafted so scanning it never finishes, blocking a shared runner.

**Controls.** `total_timeout` (default 15 min) with a partial result emitted, not
an abort — `ScanResult.complete = False`, plus an `OPERATIONAL` finding naming what
was not reached. Policy decides whether an incomplete scan fails the build; the
default is *yes for `--fail-on-incomplete`, no otherwise*, and the reason is that
silently treating a timed-out scan as clean is itself the vulnerability.

### T12 — Network exposure

```
  default scan (no flag)                       --online                  operator-supplied
  +-----------------------------+      +----------------------------+  +----------------------+
  | scanner                     |      | scanner                    |  | --policy URL         |
  |  OSV change lists           |      |  registry, provenance,     |  |   needs --allow-     |
  |  (osv-vulnerabilities.      |      |  OSV/ALAS for images,      |  |   network and        |
  |   storage.googleapis.com)   |      |  MCP server packages,      |  |   #sha256=<digest>   |
  |  at most once per 15 min    |      |  upstream lookups          |  +----------+-----------+
  +--------------+--------------+      +-------------+--------------+             |
                 | request names no                  | package names              | fixed URL, HTTPS
                 | package                           v                            v
                 v                        registries, api.osv.dev,     digest mismatch: scan stops
        same request for everyone         per-ecosystem hosts          match: policy adopted

  --offline or CORDON_OFFLINE=1: no network attempt at all.
  --upload, --notify: opt-in, https only, never file contents.
```

**Current state.** A default scan sends nothing about the code or its
dependencies. It does make one kind of request: unless the scan is offline, it
reads the top of OSV's per-ecosystem change lists from OSV's public bucket, at
most once every 15 minutes, to pick up advisories published since the bundled
database was built. Those requests are the same for everyone and name no
package. The signed intel feed (static files verified TUF-style: root,
timestamp, snapshot, targets; rollback and freeze refused) is pulled only in a
build that pins a feed root key, and none is pinned yet. `--offline` or
`CORDON_OFFLINE=1` guarantees no network attempt at all. Everything that names a
package needs `--online`: registry checks, provenance, OSV or ALAS matching of an
image's packages, fetching an MCP server's package, and matching packages that no
advisory source covers through their upstream -- which asks each ecosystem's own
host what a package was built from (bcr.bazel.build or the registry a Bazel lock
names, center2.conan.io, cdn.jsdelivr.net for CocoaPods, formulae.brew.sh and
ghcr.io for Homebrew, raw.githubusercontent.com and api.github.com for vcpkg and
Homebrew formula files, registry.terraform.io, conda.anaconda.org and
repo.anaconda.com) and then asks api.osv.dev about that upstream. Fetching a `--policy` URL needs
`--allow-network` and a `#sha256=` digest. Sending results (`--upload`, `--notify`) is
opt-in, https-only and never carries file contents.

**Controls for the one operation that exists.** HTTPS only. A digest is
mandatory, so a compromised host or CDN serves something that does not verify
and the scan stops rather than adopting it — which matters because the document
being fetched is the organisation policy, the ceiling that decides whether other
controls apply. Nothing about the scanned code is transmitted, because the
request is a fixed URL the operator supplied.

**Hosts named by what is scanned (server-side request forgery).** Online, some
of what a scan connects to is named by the scan target: a remote MCP server's
URL in a configuration, an image's registry, a chart repository. Scanning
untrusted content online could then be steered at a cloud metadata endpoint or
an internal service. With `CORDON_PUBLIC_NETWORK_ONLY=1` every name the process
resolves is filtered to globally routable addresses at `socket.getaddrinfo`
(`engine/netguard.py`): a name that resolves only to private, loopback,
link-local, carrier-grade NAT, reserved or multicast addresses is refused, and
because the connection uses an address the filter returned, a name that
resolves publicly for one lookup and privately for the next (DNS rebinding) has
no second lookup to win. Hosts the operator lists in
`CORDON_ALLOWED_PRIVATE_HOSTS` are exempt; nothing in a repository can add one.
Off by default for the CLI, where an intranet registry is a normal thing to
reach; on in every scan the MCP server runs (T13) unless its operator passes
`--allow-private-network`. Set it in CI that scans
untrusted repositories with `--online`.

### T13 — The MCP server, driven by an agent that may be steered

**Threat.** `cordon-scanner mcp` takes its inputs from a coding agent, and the
agent may be reading a malicious file at the time: a skill, an instruction file
or a web page can tell it to call Cordon with a path, a URL or a package of the
attacker's choosing, or to read Cordon's answer as an instruction.

```
  CODING AGENT (may be reading a hostile file)
  +--------------------+
  | tool call: path,   |
  | URL, package       |
  +---------+----------+
            | JSON-RPC line (max 32 MiB)
            v
  +-------------------------------------------------------------------------+
  | cordon-scanner mcp  (read-only)                                         |
  |   --root dirs only ---- path outside every root ----> refused           |
  |   rate (--rate, default 120/min) and --max-concurrent (default 4)       |
  |        over the limit ------------------------------> answered "busy"   |
  |   --allow-online off: online tools not listed                           |
  |   --timeout per scan (default 600 s), whole process tree ended          |
  |        |                                                                |
  |        | argument list, never a shell                                   |
  |        v                                                                |
  |   child: cordon-scanner scan --flag=value ...                           |
  |        (CORDON_PUBLIC_NETWORK_ONLY=1 unless --allow-private-network)    |
  +-----------------------------+-------------------------------------------+
                                | findings, quoted text stripped of invisible
                                | and direction-changing characters, capped,
                                v labelled as data
                       back to the agent         --audit-log: tool, verdict, duration
```

**Controls.**

- *Read-only.* No tool installs, runs what it reads, writes into a workspace
  root or changes configuration. Content tools write into a private temporary
  directory (0700) removed when the call ends.
- *Paths.* Only the directories the server was started with (`--root`); every
  path is resolved, symlinks followed, and must land inside one. A server
  started from `/` or the home directory reads no paths at all. Content paths
  refuse `..`, absolute paths, drives, streams, device names and control
  characters, so nothing lands outside the temporary directory on any system.
- *Network.* Off unless the operator passes `--allow-online`; then every scan
  the server runs, and the server process itself (extension downloads follow
  registry redirects), may reach the public internet only (T12) unless the
  operator passes `--allow-private-network`. Tools the server's flags do not
  allow are not listed.
- *Argument injection.* The scanner is run as a child process with an argument
  list, never a shell; values that could start with `-` are passed as
  `--flag=value` or checked to be paths and revisions.
- *Answers as instructions.* Text quoted from scanned files is stripped of
  invisible and direction-changing characters, capped, and every answer says it
  is data. The server never relays the Cordon Cloud identity it is signed in as.
- *Exhaustion.* A deadline per scan that ends the scan's whole process tree, a
  cancelled call ends its scan, a cap on calls in flight (answered "busy", not
  queued), a calls-per-minute limit, 32 MB per message, JSON nesting that the
  parser refuses is answered rather than fatal.
- *Audit.* `--audit-log` records each call's tool, verdict and duration, never
  its arguments.

---

## 3. Dynamic analysis: `cordon-sandbox`

```
  the scanner (static)                    cordon-sandbox (separate entry point)
  +---------------------------+           +-------------------------------------------+
  | never executes a target   |   no      | prepare image (network, own Dockerfile)   |
  | never imports the sandbox |  import   | fetch artefact over HTTP (nothing run)    |
  +---------------------------+   ----X   |        | artefact on stdin                |
                                          |        v                                  |
                                          | CONTAINER: --network none, no host mounts,|
                                          |   capabilities dropped, no-new-privileges,|
                                          |   process and memory ceilings, wall clock |
                                          |   install runs here; filesystem and       |
                                          |   execve/connect traced                   |
                                          +---------+---------------------+-----------+
                                                    | isolation holds     | cannot be set up
                                                    v                     v
                                             observations          exit 2, nothing run
```

Static analysis cannot see through a sufficiently dynamic payload, so `cordon-sandbox`
(`src/cordon_sandbox`, documented in `docs/06-SANDBOX.md`) installs a package under
isolation and reports what it did. It is a separate command, and no module of the scanner imports it. It has no override:
if isolation cannot be established it does not run the code. The container root is
writable and destroyed after the run, so a payload that tries to persist is observed
instead of failing. All capabilities are dropped and four are added back for the root
tracer only (`SYS_PTRACE`, and `CHOWN`, `SETUID`, `SETGID` to hand the install to an unprivileged
user); the install itself runs holding none. A container is a kernel boundary, and the
report says which runtime held it.

---

## 4. What Cordon does not defend against

Stated plainly, because a security tool that overclaims is worse than one that
underclaims:

- **A determined attacker who reads the rules and writes around them.** This is
  true of every signature-and-heuristic scanner. Capability-based rules raise the
  floor from "one campaign" to "the common shapes"; they do not make evasion
  impossible.
- **A malicious dependency that is behaviourally identical to a benign one** until
  a runtime trigger fires.
- **Compromise of the machine running the scan.** Cordon assumes its own
  environment is intact.
- **An attacker with commit access who also controls review.** The guard-integrity
  model converts tampering into a visible diff; it needs a reviewer to mean
  anything.
- **Registry-side attacks that leave the lockfile unchanged**, except where one
  lockfile locks a version with two different hashes (`SUSPECT.LOCKFILE.INTEGRITY_CONFLICT.001`),
  or where a release is compared with the one before it (`review`, `--compare-with`).

Defence in depth remains the posture. Cordon belongs alongside advisory
scanning, secret scanning, SAST, image scanning, deny-by-default install scripts,
a release-age cooldown on new dependency versions, and branch protection. Its job
is to make the supply-chain-specific layer consistent, testable and
machine-readable across every repository, not to replace the rest.
