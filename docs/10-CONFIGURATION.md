# Configuring it

What to put in `.cordon.yaml`, which findings fail a build and which are
reported without failing one, how to turn the volume down without going
deaf, and what each exit code means.

The ordering matters and is the point of the first section: a repository
being scanned cannot weaken the gate an organisation set.

## Configure it

Cordon runs correctly with no configuration. Add `cordon.yaml` (or `.yml`,
`.cordon.yaml`, `.cordon.yml`) at the tree root; `--config PATH` points elsewhere.

```yaml
version: 1
scan:
  severity_threshold: low        # info | low | medium | high | critical
  confidence_threshold: low      # low | medium | high | confirmed
  exclude: ["vendor/**", "**/*.min.js"]
  include: []                    # empty means everything not excluded
  detectors: {secrets: true, capability: true}   # all on unless named
  minified: ["dist/**"]          # treated as generated, not hand-written
  offline: true                  # the default
  allow_plugins: false           # third-party detectors, off by default
  profile: balanced              # fast | balanced | thorough
  expand_archives: true          # open archives found in a directory scan
  intel_feed: true               # pull the signed intel feed, in a build that pins its root key
  max_intel_age: 86400           # seconds before intel is stale and the scan incomplete. Unset:
                                 # 24 h when the scan can refresh (the feed, or OSV's changes),
                                 # a week when it cannot (--offline). 0: no check, operator only;
                                 # a repository's own file may only shorten it
  limits: {max_file_bytes: 10485760, total_timeout: 900}
policy:
  fail_on: [high, {category: malicious}]
  fail_on_incomplete: false
  min_confidence_to_fail: medium
  advisory_domains: [infrastructure, container, cicd]   # reported, not failed
  accept_no_feed: []             # ecosystems with no advisory source whose gap you accept
evidence: masked                 # none | masked | hash_only
rules:
  packs: [cordon-builtin]
  extra: []                      # additional YAML rule packs
  disabled: []                   # rule ids that must not fire
suppressions:
  - rule: SUSPECT.DECODE_EXEC.001
    path: "src/loader.js"
    justification: "Reviewed by the platform team, tracked in TICKET-42."
    expires: 2026-11-07          # required, at most a year out
    approved_by: "platform-team"
```

Unknown keys are refused with a suggestion - a silently-ignored `sevrity_threshold`
would leave you believing a threshold is in force when the default is.

`accept_no_feed` names ecosystems with no OSV feed -- Helm, which nothing covers, and those
matched through NVD or their upstream instead (Homebrew, vcpkg, Conan, conda, CocoaPods, Bazel,
Terraform, Nix, Ansible) -- whose unchecked packages the project accepts: a Homebrew cask or a
vendor's closed binary that no source names. Their dependencies are still listed as unchecked in
every report (`OPERATIONAL.ADVISORY.NO_FEED.001`), but no longer make the scan incomplete, so
`fail_on_incomplete` keeps meaning "something Cordon was given went unread". Unset, it accepts
nothing. An organisation policy that sets it caps the repository's: only an ecosystem both accept
counts.

An organisation policy may tighten any of the three: `expand_archives` and a shorter
`max_intel_age` win over the repository, and `intel_feed: false` (an air-gapped estate) cannot
be turned back on by one.

### Set by the operator only

Some settings decide where the scan sends bytes or what credentials it uses. A repository's own
configuration is part of the scan target, so these come only from the command line or the
environment:

| Setting | Flag | Environment |
|---|---|---|
| ClamAV daemon to hand files to (Unix socket, or `tcp://` on loopback) | `--clamav` | `CORDON_CLAMAV` |
| No network at all, including the intel feed | `--offline` | `CORDON_OFFLINE=1` |
| Intel feed location | | `CORDON_FEED_URL` |
| Notification channels | `--notify slack,teams,webhook` | `CORDON_NOTIFY_SLACK`, `CORDON_NOTIFY_TEAMS`, `CORDON_NOTIFY_WEBHOOK`, `CORDON_NOTIFY_WEBHOOK_SECRET` |
| When to notify ([14-NOTIFICATIONS.md](14-NOTIFICATIONS.md)) | `--notify-on failed,incomplete,passed`; `notify.channels` and `notify.on` in the config file | |
| Cordon Cloud API | `--cloud-url` | `CORDON_CLOUD_URL` |
| CI identity token to exchange (audience `cordon`) | | `CORDON_ID_TOKEN`; GitHub, Bitbucket and CircleCI tokens are found automatically |
| Runner token | | `CORDON_RUNNER_TOKEN` |
| Device token for `cordon-scanner agent report` | | `CORDON_DEVICE_TOKEN` |

### The four layers

```
   +-----------------------------------------------------------------+
   | 4  COMMAND LINE   highest precedence - still checked vs ceiling |  each layer
   | 3  REPO CONFIG    the file above                                |  can only make
   | 2  ORG POLICY     --policy / $CORDON_POLICY - a CEILING         |  a setting
   | 1  BUILT-IN       safe with no config at all                    |  STRICTER
   +-----------------------------------------------------------------+

   A config discovered INSIDE the scanned tree is untrusted input: it cannot
   raise a limit or add a rule pack, and both attempts are reported. A --config
   file is operator input and keeps those powers.
```

### Suppressions

```
   one rule  +  one path  +  a justification  +  an expiry (<= 1 year)
   wildcards refused. A suppressed finding STAYS in the report, marked - an
   auditor's first question is what the tool was told to ignore.
```

### Limits

| Limit | Default | Bounds |
|---|---|---|
| `max_file_bytes` | 10 MiB | Largest file read in full; beyond it a prefix is scanned and the scan is marked incomplete. |
| `max_stream_bytes` | 4 GiB | How much of a file past `max_file_bytes` is read, in windows, by every rule that judges text: the whole of it up to this. A larger file is read to this point and the scan is incomplete. `0` turns the windows off. At most 16 GiB, in code. |
| `max_stream_total_bytes` | 16 GiB | The most one scan reads in windows, over all its files and workers. A file the total cannot cover is not read in windows and is reported (`OPERATIONAL.FILE.TRUNCATED`), so the scan is incomplete. At most 64 GiB, in code. |
| `max_line_bytes` | 1 MiB | Longest line considered. |
| `max_total_bytes` | 5 GiB | Total bytes traversed. |
| `max_files` | 200,000 | Files walked. |
| `max_findings` | 50,000 | Findings retained. |
| `max_dependencies` | 100,000 | Nodes in the dependency graph. |
| `per_file_timeout` | 5 s | **Deprecated; nothing is cut on it**: every detector runs on every file, in a directory as in a package, on every historical blob of the git-history secret sweep, and in every detector run of a device scan (a wall-clock cut made results depend on machine load). Read for one more release. |
| `total_timeout` | 900 s | Whole scan. `0` means no limit. A backstop, not a budget: it depends on the machine's load, so on a starved machine a scan can stop at it, and is then reported incomplete (`OPERATIONAL.SCAN.TIMEOUT`), never passed. Real scans sit well inside it: the heaviest measured unit takes 124 s quiet on one core (14%). |
| `max_archive_ratio` | 200 | Compression ratio before an archive is refused. |
| `max_archive_entries` | 50,000 | Members extracted. |
| `max_archive_depth` | 8 | Nested archive levels. |
| `max_uncompressed_bytes` | 768 MiB | Bytes one archive may expand to, in total; kept below `max_memory_bytes` on purpose. |
| `max_member_bytes` | 64 MiB | The largest archive member held in memory whole. |
| `max_elided_member_bytes` | 128 MiB | How much of one archive member may be a run of identical 4 KB blocks, which is metered apart from the expansion budget. 0 turns the metering off; never above 8 GiB. |
| `max_elided_bytes` | 256 MiB | The same, for one whole archive. |
| `max_path_depth` | 64 | Directory nesting. |
| `max_path_bytes` | 4096 | Path length. |
| `max_memory_bytes` | 1 GiB | File content held at once. Peak process memory is higher: about three times this for an archive expanded to the ceiling. |
| `max_workers` | 0 (automatic) | Worker processes. Automatic follows the CPUs the process may use, including a container quota. |
| `mmap_threshold` | 1 MiB | Above this a file is memory-mapped instead of read. |

Reaching any limit produces a finding and marks the scan incomplete. **A scan
that stopped early and a scan that found nothing never look the same.**

---

## Tuning what fires

```
   THE NOISE LADDER - least blunt first, and EVERY rung is recorded in the output
   +----------------------------------------------------------------------------+
   | 1  raise the threshold   --severity medium   (cannot hide a failure)       |
   | 2  exclude generated      exclude: ["dist/**","vendor/**"]                 |
   | 3  disable a rule         rules.disabled: [SUSPECT.OBFUSCATION....]          |
   | 4  suppress one finding   one rule + one path + justification + expiry     |
   | 5  disable a detector     scan.detectors: {obfuscation: false}  <- bluntest |
   +----------------------------------------------------------------------------+
     A check turned off and a check that found nothing must not look the same.

   cordon-scanner rules show SUSPECT.DECODE_EXEC.001   # see what a rule does first
```

---

## What fails a build

```
   +-------------------------------+---------------------------------------+
   | FAILS THE BUILD               | REPORTED, DOES NOT FAIL               |
   | (this code is compromised or  | (a posture choice the project made    |
   |  giving something away)       |  about its own infrastructure)        |
   +-------------------------------+---------------------------------------+
   | malware, leaked credentials,  | security group open to the internet,  |
   | obfuscation, exfiltration,    | privileged: true, a Dockerfile doing  |
   | anything category: malicious  | curl | sh                             |
   +-------------------------------+---------------------------------------+
     the split is policy.advisory_domains. How many repositories pass under each
     setting is not measured here: no record is kept in this repository.
```

To fail on everything (pre-0.3 behaviour): `policy: {advisory_domains: []}`. A
`MALWARE.*` rule in one of those domains still fails - its category is the
stronger claim about the same file.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Clean. The scan completed and nothing met the failure policy. |
| 1 | Findings. Something met the failure policy. |
| 2 | Scanner error. Cordon itself failed - report it. |
| 3 | Configuration error. Fix the invocation or the config. |
| 4 | Incomplete, and `--fail-on-incomplete` was set. |

`if cordon-scanner scan .` is correct with no flags; any non-zero fails safe. A
pipeline that cannot tell "the scanner broke" from "your code is bad" gets
configured to ignore both.

---

## Adopting on an existing codebase

```
   turning a scanner on in a mature repo = a day-one backlog nobody can action.
   so: record it, gate on what's NEW.

   baseline create .            -> cordon-baseline.json   (commit it, review it)
   scan . --baseline ....json     -> existing debt marked, not failing
   baseline compare .           -> fails only on new findings
```

Baselined findings stay in the report, marked - debt is visible, not deleted.
**Malicious findings are never baselined:** "we haven't fixed this yet" is not a
coherent position about evidence of intent to harm.

---
