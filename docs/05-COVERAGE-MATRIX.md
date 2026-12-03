# Coverage matrix

What Cordon detects, by threat domain, with the rule that implements each check.

**Generated from the shipped rules, not written alongside them.** A hand-kept
matrix drifts, and a drifted matrix is worse than none: it reports coverage that
is not there, which is the same failure mode as a scan reporting clean on a file
it never read. `tests/unit/cli/test_coverage_matrix.py` regenerates this content and
fails if it disagrees with what the tool actually ships, so a new rule that is
absent here fails the build.

Regenerate after adding a rule:

```bash
python tests/kits/matrix.py > docs/05-COVERAGE-MATRIX.md
```

## How to read it

The fifteen domains are the taxonomy the threat model is organised around; see
`docs/02-THREAT-MODEL.md`. A rule's **attack category** says what is being
attempted rather than where -- typosquatting and dependency confusion share a
domain and are different attacks, and a vulnerability is a liability rather than
somebody attacking you.

Capability primitives (`CAP.*`) are not listed. They are labels that composite
rules reason over, not findings: a file that decodes something is not a finding,
and a file that decodes and executes is. The composites are what appear here.

## What is not covered

Stated because a coverage matrix that lists only what exists is an advertisement
rather than a document.

- **Runtime behaviour.** Cordon does not execute the code it scans, so behaviour
  that exists only at runtime -- a target decoded from a network response, logic
  gated on a fetched value -- is outside it by construction. What such code
  cannot avoid is looking like it is hiding something, which is what the
  obfuscation domain reports. Observing the behaviour itself requires an
  isolated sandbox, which is a separate opt-in component.
- **Cryptographic signature verification** (domain 13) is built in. Provenance
  is checked against what the registry publishes -- npm's `dist.attestations`,
  PyPI's `provenance`, and the lockfile hash against the registry's -- and an
  SBOM is reconciled against the resolved graph. Online, the provenance detector
  verifies the sigstore bundle itself with Cordon's own code: the Fulcio
  certificate, the Rekor inclusion proof, the DSSE signature over the pinned
  digest, and the signing identity against the declared source repository. A
  case it cannot check is reported, never passed.
- **Reachability** -- whether a vulnerable or malicious symbol is actually
  called -- is modelled at its import tier, behind `--reachability`: a vulnerable
  transitive dependency that first-party code does not import is lowered and
  tagged rather than dropped. For Go it goes one level further: the Go
  vulnerability database names the affected functions, and a finding whose
  functions first-party code never calls is lowered the same way. A full call
  graph, for every language, is not built.
- **Operating-system packages outside an image.** `cordon-scanner scan
  image.tar` reads a `docker save` or OCI tarball's dpkg, apk and RPM (SQLite)
  databases as the final layer leaves them, and matches them through OSV with
  `--online`. A running host's package database, and the legacy Berkeley DB
  rpmdb, are not read.
- **Languages without a capability pack** inherit no behavioural rules. Packs
  ship for Python, JavaScript and TypeScript, shell and PowerShell, Make and
  batch, Java, Kotlin, Scala and Groovy, Go, C#, CMake, MSBuild, Rust, Ruby, PHP,
  Perl, Lua, Dart, Elixir, R, Swift, Objective-C, Haskell, Julia, Zig, Nim, OCaml
  and Clojure (`rules/builtin/capabilities-*.yaml`). Dart has no string evaluator
  and no native object deserialiser, so it has no rule for either; Zig and Nim
  have no object deserialiser, so no rule for it. A language outside those is
  read by the language-agnostic rules only -- obfuscation, secrets, and anything
  matched on path or content shape.
- **Online checks** (withdrawal, version distance, registry hash verification,
  and provenance/attestation verification) require `--online` and do not run by
  default. They ask npm, PyPI, crates.io, RubyGems, NuGet, the Go module proxy and
  sum.golang.org, Maven Central, Packagist, pub.dev and Hex. Provenance is
  verified for npm, PyPI, Maven, RubyGems, container images, Homebrew bottles,
  Bazel Central Registry modules, Helm charts (a chart's OpenPGP provenance file,
  against the keys given with `--keyring`, as `helm verify` checks it) and Ansible
  collections (their OpenPGP signatures over MANIFEST.json, recorded at install or
  served by galaxy.ansible.com, against the same keys, as `ansible-galaxy collection
  verify` checks them); the others publish none a scanner can read.
- **Advisories through the upstream.** OSV publishes no Bazel, vcpkg, Conan,
  Homebrew, CocoaPods, Terraform, Nix or conda ecosystem. With `--online`, each of
  those packages is matched through what its own ecosystem says it was built from
  -- a repository and tag or commit (OSV's GIT ecosystem), a Go module (Terraform
  providers) or a registry archive (a PyPI sdist a conda recipe builds) -- read
  from BCR's source.json, a Conan Center recipe export, a podspec, a Homebrew
  formula (from its bottle, for an older version; from homebrew-core's history,
  found by the bottle digest the lock records, for a deleted one), a vcpkg portfile
  at the baseline, the Terraform registry, a flake's locked commit, or the recipe
  inside a conda package (its .conda zstd member read by the core's own decoder
  where Python is older than 3.14). A binary pod is the release of the repository
  a sibling pod of the same lock resolved to only when that repository's podspec at
  the tag names the very download trunk gives (Firebase). A package that installs
  no code -- an empty vcpkg port, a conda metapackage -- has nothing to check; a
  vendor's prebuilt binary is reported as one. Where the ecosystem names a release
  archive but no tag, a tag
  spelled as the version in the repository it names is used only if the archive,
  checked against its pinned digest, holds the tag's files byte for byte
  (**proved**, as good as named); a host's known repository is used only when
  proved; otherwise the tag is used and labelled **inferred** (MEDIUM). A branch
  is never a fixed point.
- **Advisories from NVD.** What no repository route reaches -- a tarball from a
  project's own site, a closed binary, a macOS application -- is matched against
  NVD's own records (bundled, offline; complete after `advisories sync`), once
  the package is tied to one CPE product: by a curated mapping (HIGH), or by the
  guarded rule, reported as inferred (MEDIUM): the product's name is the
  package's (or the name its release file gives, or its `<vendor>_<product>`)
  AND one of the product's references -- in NVD's dictionary, or a CVE's patch and
  issue links for a product named alone -- is on the package's homepage or
  download site, and only one product passes; or, failing a name, the package's
  own repository or SourceForge project is listed by one product alone. NVD's own
  ranges then decide -- and, for a CVE NVD has not analysed, the ranges its record in
  the CVE List states: its CPEs and affected versions, from its CNA or CISA's
  Vulnrichment. A package tied to nothing is unchecked, and the report
  names it and why.

---


### Domain 1 — Source and VCS identity

| Rule | Severity | Implemented by | Attack category |
|---|---|---|---|
| `POLICY.ABUSE_TOOLING.PLATFORM_FORGERY.001` | medium | `composites` | policy |
| `POLICY.VCS.BINARY_ADDED.001` | low | `vcs` | policy |
| `SUSPECT.POLYGLOT.MISMATCH.001` | high | `binary` | obfuscation |
| `SUSPECT.SOURCE.UNPARSED_RUNNING.001` | high | `manifest` | obfuscation |
| `SUSPECT.SUBMODULE.UNTRUSTED.001` | medium | `config` | integrity |
| `SUSPECT.VCS.HOOKS_PATH.001` | medium | `config` | integrity |
| `SUSPECT.VCS.HOOK_ADDED.001` | medium | `vcs` | integrity |

### Domain 2 — Dependencies

| Rule | Severity | Implemented by | Attack category |
|---|---|---|---|
| `MALWARE.DEPENDENCY.BUNDLED.001` | high | `advisory` | malicious_code |
| `MALWARE.DEPENDENCY.KNOWN.001` | critical | `advisory` | malicious_code |
| `MALWARE.DEPENDENCY.PAYLOAD.001` | critical | `manifest` | malicious_code |
| `MALWARE.DEPENDENCY.REMOTE_TARBALL.001` | critical | `manifest` | malicious_code |
| `MALWARE.DEPENDENCY.REMOTE_TARBALL.BUNDLED.001` | high | `manifest` | malicious_code |
| `MALWARE.PACKAGE.KNOWN.001` | critical | `advisory` | malicious_code |
| `MALWARE.RECIPE.KNOWN.001` | critical | `recipe-digest` | malicious_code |
| `POLICY.DEPENDENCY.ABANDONED.001` | medium | `dependency` | policy |
| `POLICY.DEPENDENCY.CLEARTEXT_SOURCE.001` | medium | `manifest` | policy |
| `POLICY.DEPENDENCY.DEPRECATED.001` | medium | `registry` | policy |
| `POLICY.DEPENDENCY.DOWNGRADE.001` | low | `registry` | policy |
| `POLICY.DEPENDENCY.INTEGRITY.001` | medium | `dependency` | policy |
| `POLICY.DEPENDENCY.MUTABLE_REF.001` | medium | `manifest` | policy |
| `POLICY.DEPENDENCY.MUTABLE_REF.BUNDLED.001` | info | `manifest` | policy |
| `POLICY.DEPENDENCY.SECURITY_PLACEHOLDER.001` | medium | `advisory` | policy |
| `POLICY.DEPENDENCY.SOURCE.001` | low | `dependency` | policy |
| `POLICY.DEPENDENCY.SOURCE.BUNDLED.001` | info | `dependency` | policy |
| `POLICY.DEPENDENCY.UNMAINTAINED.001` | low | `registry` | policy |
| `POLICY.LICENSE.COPYLEFT.001` | medium | `license` | policy |
| `POLICY.LICENSE.DENIED.001` | high | `package-policy` | policy |
| `POLICY.LICENSE.NETWORK_COPYLEFT.001` | medium | `license` | policy |
| `POLICY.LICENSE.NOT_ALLOWED.001` | medium | `package-policy` | policy |
| `POLICY.LICENSE.UNKNOWN.001` | low | `package-policy` | policy |
| `POLICY.LICENSE.WEAK_COPYLEFT.001` | low | `license` | policy |
| `POLICY.LOCKFILE.INTEGRITY.001` | medium | `lockfile` | integrity |
| `POLICY.PACKAGE.DENIED.001` | high | `package-policy` | policy |
| `POLICY.PACKAGE.NOT_ALLOWED.001` | medium | `package-policy` | policy |
| `SUSPECT.DEPENDENCY.CONFUSION.001` | high | `dependency` | dependency_confusion |
| `SUSPECT.DEPENDENCY.DEPRECATED_SECURITY.001` | high | `registry` | policy |
| `SUSPECT.DEPENDENCY.FOREIGN_COMMIT.001` | high | `manifest` | policy |
| `SUSPECT.DEPENDENCY.FOREIGN_COMMIT.BUNDLED.001` | info | `manifest` | policy |
| `SUSPECT.DEPENDENCY.HALLUCINATED.001` | high | `slopsquat` | typosquat |
| `SUSPECT.DEPENDENCY.HALLUCINATED.BUNDLED.001` | info | `slopsquat` | typosquat |
| `SUSPECT.DEPENDENCY.LOCAL_SHADOW.001` | medium | `advisory` | policy |
| `SUSPECT.DEPENDENCY.PROVISIONAL.001` | high | `advisory` | policy |
| `SUSPECT.DEPENDENCY.REMOTE_TARBALL.001` | high | `manifest` | policy |
| `SUSPECT.DEPENDENCY.REMOTE_TARBALL.BUNDLED.001` | info | `manifest` | policy |
| `SUSPECT.DEPENDENCY.REMOVED_NAME.001` | medium | `advisory` | policy |
| `SUSPECT.DEPENDENCY.SOURCE.001` | medium | `dependency` | policy |
| `SUSPECT.DEPENDENCY.SOURCE.BUNDLED.001` | info | `dependency` | policy |
| `SUSPECT.DEPENDENCY.SOURCE_PRIORITY.001` | medium | `manifest` | policy |
| `SUSPECT.DEPENDENCY.TYPOSQUAT.001` | high | `dependency` | policy |
| `SUSPECT.DEPENDENCY.TYPOSQUAT.BUNDLED.001` | info | `dependency` | policy |
| `SUSPECT.DEPENDENCY.UNKNOWN_HOST.001` | medium | `manifest` | policy |
| `SUSPECT.DEPENDENCY.UNKNOWN_HOST.BUNDLED.001` | info | `manifest` | policy |
| `SUSPECT.DEPENDENCY.UNREGISTERED.001` | high | `registry` | dependency_confusion |
| `SUSPECT.DEPENDENCY.UNVETTED.001` | medium | `registry` | typosquat |
| `SUSPECT.DEPENDENCY.YANKED.001` | high | `registry` | policy |
| `SUSPECT.LOCKFILE.INTEGRITY_CONFLICT.001` | high | `lockfile` | integrity |
| `SUSPECT.LOCKFILE.INTEGRITY_CONFLICT.BUNDLED.001` | info | `lockfile` | integrity |
| `SUSPECT.LOCKFILE.INTEGRITY_MALFORMED.001` | high | `lockfile` | integrity |
| `SUSPECT.LOCKFILE.INTEGRITY_MALFORMED.BUNDLED.001` | info | `lockfile` | integrity |
| `SUSPECT.LOCKFILE.SOURCE.001` | medium | `lockfile` | integrity |
| `SUSPECT.LOCKFILE.SOURCE.BUNDLED.001` | info | `lockfile` | integrity |
| `SUSPECT.RECIPE.PROVISIONAL.001` | high | `recipe-digest` | policy |
| `SUSPECT.TYPOSQUAT.PACKAGE_NAME.001` | high | `manifest` | typosquat |
| `VULNERABLE.DEPENDENCY.BUNDLED.001` | info | `advisory` | vulnerability |
| `VULNERABLE.DEPENDENCY.EXPLOITED.001` | critical | `advisory` | vulnerability |
| `VULNERABLE.DEPENDENCY.KNOWN.001` | high | `advisory` | vulnerability |
| `VULNERABLE.IMAGE.EXPLOITED.001` | critical | `os-packages` | vulnerability |
| `VULNERABLE.IMAGE.PACKAGE.001` | high | `os-packages` | vulnerability |
| `VULNERABLE.PACKAGE.KNOWN.001` | high | `advisory` | vulnerability |
| `VULNERABLE.PROVENANCE.INVALID.001` | critical | `provenance` | vulnerability |
| `VULNERABLE.SBOM.LISTED.001` | medium | `sbom` | vulnerability |

### Domain 3 — Registries

| Rule | Severity | Implemented by | Attack category |
|---|---|---|---|
| `SUSPECT.CAMPAIGN.SIBLING.001` | high | `campaign-sibling` | malicious_code |
| `SUSPECT.PACKAGE.MANIFEST_CONFUSION.001` | high | `manifest` | integrity |
| `SUSPECT.PACKAGE.NAME_RISK.001` | high | `manifest` | integrity |
| `SUSPECT.PACKAGE.PLACEHOLDER_RELEASE.001` | high | `advisory` | integrity |
| `SUSPECT.PACKAGE.PROVENANCE.001` | medium | `registry` | integrity |
| `SUSPECT.PACKAGE.REPOSITORY.001` | medium | `registry` | integrity |
| `SUSPECT.PACKAGE.STARJACKING.001` | high | `registry` | integrity |
| `SUSPECT.REGISTRY.REVIEW.001` | high | `registry-review` | integrity |
| `SUSPECT.RELEASE.NEW_BINARY.001` | medium | `manifest` | integrity |
| `SUSPECT.RELEASE.NEW_CAPABILITY.001` | high | `manifest` | integrity |
| `SUSPECT.RELEASE.NEW_INSTALL_HOOK.001` | high | `manifest` | integrity |
| `SUSPECT.RELEASE.NEW_OBFUSCATION.001` | high | `manifest` | integrity |
| `SUSPECT.RELEASE.NEW_PUBLISHER.001` | medium | `manifest` | integrity |
| `SUSPECT.RELEASE.NEW_YOUNG_DEPENDENCY.001` | medium | `release-history` | integrity |
| `SUSPECT.RELEASE.TAKEOVER_HOLD.001` | high | `registry` | integrity |

### Domain 4 — Build systems

| Rule | Severity | Implemented by | Attack category |
|---|---|---|---|
| `POLICY.BUILD.UNPINNED_DEPENDENCY.001` | medium | `config` | policy |
| `POLICY.BUILD.WRAPPER_UNVERIFIED.001` | low | `manifest` | policy |
| `SUSPECT.BUILD.CMAKE_FETCH_UNVERIFIED.001` | medium | `config` | integrity |
| `SUSPECT.BUILD.MAKE_FETCH_EXEC.001` | high | `config` | misconfiguration |
| `SUSPECT.BUILD.MSBUILD_FETCH_EXEC.001` | high | `config` | misconfiguration |

### Domain 5 — CI/CD

| Rule | Severity | Implemented by | Attack category |
|---|---|---|---|
| `MALWARE.CI.CREDENTIAL_HARVEST.001` | high | `config` | malicious_code |
| `MALWARE.CI.DECODED_PROGRAM.001` | critical | `composites` | malicious_code |
| `MALWARE.CI.RUNNER_SECRETS.001` | critical | `composites` | malicious_code |
| `MALWARE.CI.SCHEDULED_FETCH_EXEC.001` | high | `config` | malicious_code |
| `MALWARE.CI.SECRET_DUMP.001` | high | `config` | malicious_code |
| `MALWARE.CI.SECRET_EXFIL.001` | critical | `config` | exfiltration |
| `MALWARE.CI.SECRET_TO_DROP_POINT.001` | high | `config` | malicious_code |
| `POLICY.CI.UNPINNED_ACTION.001` | medium | `config` | policy |
| `POLICY.CI.UNPINNED_REUSABLE_WORKFLOW.001` | medium | `config` | policy |
| `POLICY.CI.WRITE_ALL_PERMISSIONS.001` | medium | `config` | policy |
| `SUSPECT.AGENT.CI_PROMPT_INJECTION.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.CI_UNTRUSTED_TRIGGER.001` | high | `agents` | prompt_injection |
| `SUSPECT.CI.ARTIFACT_POISONING.001` | high | `config` | misconfiguration |
| `SUSPECT.CI.AZURE_INJECTION.001` | high | `config` | misconfiguration |
| `SUSPECT.CI.BITBUCKET_INJECTION.001` | high | `config` | misconfiguration |
| `SUSPECT.CI.BUILDKITE_INJECTION.001` | high | `config` | misconfiguration |
| `SUSPECT.CI.CACHE_POISONING.001` | medium | `config` | misconfiguration |
| `SUSPECT.CI.CIRCLE_INJECTION.001` | high | `config` | misconfiguration |
| `SUSPECT.CI.DEVCONTAINER_FETCH.001` | low | `agents` | misconfiguration |
| `SUSPECT.CI.ENVIRONMENT_INJECTION.001` | high | `composites` | misconfiguration |
| `SUSPECT.CI.EXPRESSION_INJECTION.001` | high | `config` | misconfiguration |
| `SUSPECT.CI.FETCH_EXEC.001` | high | `config` | misconfiguration |
| `SUSPECT.CI.GITLAB_INJECTION.001` | high | `config` | misconfiguration |
| `SUSPECT.CI.JENKINS_INJECTION.001` | high | `config` | misconfiguration |
| `SUSPECT.CI.PR_TARGET.001` | high | `config` | misconfiguration |
| `SUSPECT.CI.SECRET_EGRESS.001` | medium | `config` | misconfiguration |
| `SUSPECT.CI.SECRET_OVERPROVISION.001` | high | `config` | misconfiguration |
| `SUSPECT.CI.SELF_HOSTED_FORK.001` | high | `config` | misconfiguration |
| `SUSPECT.CI.WORKFLOW_RUN_CHECKOUT.001` | high | `config` | misconfiguration |
| `VULNERABLE.AGENT.ACTION_VERSION.001` | high | `agents` | vulnerability |

### Domain 6 — Install and execution malware

| Rule | Severity | Implemented by | Attack category |
|---|---|---|---|
| `MALWARE.ACCOUNT.CHANNEL_FOLLOW.001` | critical | `composites` | malicious_code |
| `MALWARE.ANTI_ANALYSIS.001` | critical | `composites` | malicious_code |
| `MALWARE.CLAMAV.SIGNATURE.001` | critical | `clamav` | malicious_code |
| `MALWARE.CLIPPER.001` | critical | `composites` | malicious_code |
| `MALWARE.CODE.REUSE.001` | high | `code-reuse` | malicious_code |
| `MALWARE.CRYPTOMINER.001` | critical | `composites` | cryptomining |
| `MALWARE.DROPPER.001` | critical | `composites` | dropper |
| `MALWARE.DROPPER.DATA_FILE_CODE.001` | high | `composites` | dropper |
| `MALWARE.DROPPER.DECODED.001` | high | `composites` | dropper |
| `MALWARE.DROPPER.DIRECTORY.001` | high | `composites` | dropper |
| `MALWARE.DROPPER.HIDDEN.001` | high | `composites` | dropper |
| `MALWARE.DROPPER.MACHINE_REPORT.001` | high | `composites` | dropper |
| `MALWARE.DROPPER.SHIPPED_PAYLOAD.001` | critical | `composites` | dropper |
| `MALWARE.IMPLANT.AV_EXCLUSION.001` | high | `composites` | anti_analysis |
| `MALWARE.IMPLANT.INSTALL.001` | high | `composites` | persistence |
| `MALWARE.IMPLANT.PERSIST_RUN.001` | critical | `composites` | persistence |
| `MALWARE.IMPORT.DECODE_EXEC.001` | critical | `composites` | malicious_code |
| `MALWARE.IMPORT.FETCH_RUN.001` | critical | `composites` | malicious_code |
| `MALWARE.IMPORT.PERSIST.001` | critical | `composites` | persistence |
| `MALWARE.IMPORT.PROGRAM_START.001` | critical | `composites` | malicious_code |
| `MALWARE.INSTALL.BACKGROUND.001` | critical | `composites` | install_hook |
| `MALWARE.INSTALL.CONSUMER_CODE.001` | critical | `composites` | install_hook |
| `MALWARE.INSTALL.DECLARED_COMMAND.001` | high | `manifest` | install_hook |
| `MALWARE.INSTALL.DECODED_LAUNCH.001` | critical | `composites` | install_hook |
| `MALWARE.INSTALL.DISGUISED_PROGRAM.001` | critical | `composites` | install_hook |
| `MALWARE.INSTALL.FETCH_EXEC.001` | critical | `manifest` | install_hook |
| `MALWARE.INSTALL.FETCH_RUN.001` | critical | `composites` | install_hook |
| `MALWARE.INSTALL.FOREIGN_INDEX.001` | critical | `composites` | install_hook |
| `MALWARE.INSTALL.FOREIGN_PROGRAM.001` | high | `composites` | install_hook |
| `MALWARE.INSTALL.GYP_COMMAND.001` | critical | `composites` | install_hook |
| `MALWARE.INSTALL.HIDDEN_ACTION.001` | critical | `composites` | install_hook |
| `MALWARE.INSTALL.NETWORK_PROBE.001` | high | `manifest` | install_hook |
| `MALWARE.INSTALL.OPAQUE_CODE.001` | critical | `composites` | install_hook |
| `MALWARE.INSTALL.PERSIST.001` | critical | `composites` | install_hook |
| `MALWARE.INSTALL.PIN_DRIFT.001` | high | `manifest` | install_hook |
| `MALWARE.INSTALL.PIN_EXTRA.001` | high | `manifest` | install_hook |
| `MALWARE.INSTALL.REMOTE_CODE.001` | critical | `composites` | install_hook |
| `MALWARE.INSTALL.SHELL_EVASION.001` | critical | `composites` | install_hook |
| `MALWARE.INSTALL.SPELLED_CODE.001` | critical | `composites` | install_hook |
| `MALWARE.INSTALL.STARTUP_CODE.001` | high | `composites` | install_hook |
| `MALWARE.INSTALL.STARTUP_NETWORK.001` | high | `composites` | install_hook |
| `MALWARE.INSTALL.WINDOWS_LOADER.001` | critical | `composites` | install_hook |
| `MALWARE.KEYLOGGER.001` | critical | `composites` | exfiltration |
| `MALWARE.MOBILE.ATTRIBUTION_CLOAK.001` | critical | `composites` | malicious_code |
| `MALWARE.MODEL.PICKLE_EXEC.001` | critical | `formats` | malicious_code |
| `MALWARE.PERSIST.BACKDOOR.001` | critical | `composites` | persistence |
| `MALWARE.PERSIST.HIDDEN.001` | critical | `composites` | persistence |
| `MALWARE.PROTESTWARE.001` | critical | `composites` | malicious_code |
| `MALWARE.REVERSE_SHELL.001` | critical | `composites` | malicious_code |
| `MALWARE.REVERSE_SHELL.002` | critical | `composites` | malicious_code |
| `MALWARE.RULEFILE.MATCH.001` | critical | `rule-file` | malicious_code |
| `MALWARE.WORM.SELF_PROPAGATION.001` | critical | `verdict` | malicious_code |
| `SUSPECT.CODE.MODEL.001` | high | `code-model` | malicious_code |
| `SUSPECT.CRYPTOMINER.001` | high | `composites` | cryptomining |
| `SUSPECT.DECODE_CHAIN.001` | critical | `composites` | malicious_code |
| `SUSPECT.DESTROY.HOME_OR_ROOT.001` | high | `composites` | malicious_code |
| `SUSPECT.DESTROY.SYSTEM_DISK.001` | high | `composites` | malicious_code |
| `SUSPECT.DOCUMENT.AUTO_EXEC.001` | high | `formats` | malicious_code |
| `SUSPECT.DOCUMENT.DDE.001` | high | `formats` | malicious_code |
| `SUSPECT.DOCUMENT.MACRO.001` | medium | `formats` | malicious_code |
| `SUSPECT.DOCUMENT.PDF_AUTO_ACTION.001` | high | `formats` | malicious_code |
| `SUSPECT.DOCUMENT.PDF_EMBEDDED_EXECUTABLE.001` | high | `formats` | malicious_code |
| `SUSPECT.DOCUMENT.PDF_JAVASCRIPT.001` | medium | `formats` | malicious_code |
| `SUSPECT.DOCUMENT.PDF_LAUNCH.001` | high | `formats` | malicious_code |
| `SUSPECT.DOCUMENT.PDF_RISKY_URI.001` | medium | `formats` | malicious_code |
| `SUSPECT.DOCUMENT.REMOTE_OBJECT.001` | high | `formats` | dropper |
| `SUSPECT.DOCUMENT.RTF_OBJECT.001` | high | `formats` | malicious_code |
| `SUSPECT.DROPPER.001` | high | `composites` | dropper |
| `SUSPECT.DROPPER.REMOTE_CODE.001` | high | `composites` | dropper |
| `SUSPECT.DROPPER.REMOTE_COMMAND.001` | high | `composites` | dropper |
| `SUSPECT.FILE.DISGUISED_PROGRAM.001` | high | `composites` | dropper |
| `SUSPECT.INSTALL.AUTOSTART.001` | high | `composites` | install_hook |
| `SUSPECT.INSTALL.COMPUTED_CODE.001` | high | `composites` | install_hook |
| `SUSPECT.INSTALL.DEPENDENCY_CONFUSION.001` | high | `manifest` | dependency_confusion |
| `SUSPECT.INSTALL.INLINE_PROGRAM.001` | high | `manifest` | install_hook |
| `SUSPECT.INSTALL.OBFUSCATED_HOOK.001` | high | `obfuscated-hook` | obfuscation |
| `SUSPECT.INSTALL.SCRIPT.001` | high | `manifest` | install_hook |
| `SUSPECT.INSTALL.STRING_CODE.001` | high | `composites` | install_hook |
| `SUSPECT.INSTALL.TEMP_COMMAND.001` | high | `composites` | install_hook |
| `SUSPECT.INSTALL.UNEXAMINED.001` | high | `manifest` | install_hook |
| `SUSPECT.INSTALL.UNREAD.001` | high | `manifest` | install_hook |
| `SUSPECT.INTENT.UNEXPLAINED_EFFECT.001` | high | `intent` | malicious_code |
| `SUSPECT.LATERAL.KUBE_EVERY_CONTEXT.001` | high | `capabilities.host-access` | malicious_code |
| `SUSPECT.LATERAL.PUSH_EVERY_REPOSITORY.001` | high | `capabilities.host-access` | malicious_code |
| `SUSPECT.LATERAL.SSH_KNOWN_HOSTS.001` | high | `capabilities.host-access` | malicious_code |
| `SUSPECT.MODEL.LOADED_ON_IMPORT.001` | high | `composites` | malicious_code |
| `SUSPECT.MODEL.MALICIOUS_PACKAGE.001` | high | `model` | malicious_code |
| `SUSPECT.MODEL.PICKLE_IMPORT.001` | medium | `formats` | malicious_code |
| `SUSPECT.MODEL.REMOTE_CODE.001` | medium | `composites` | malicious_code |
| `SUSPECT.MODEL.UNSAFE_LOAD_OPTION.001` | low | `composites` | malicious_code |
| `SUSPECT.PERSIST.001` | high | `composites` | persistence |
| `SUSPECT.PERSIST.MCP_CLIENT_SPREAD.001` | medium | `capabilities.host-access` | persistence |
| `SUSPECT.PERSIST.REMOTE_SCRIPT.001` | high | `capabilities.host-access` | persistence |
| `SUSPECT.PERSIST.WRITES_DOWNLOADER.001` | high | `agents` | persistence |
| `SUSPECT.PERSIST.WRITES_DOWNLOADER.002` | high | `agents` | persistence |
| `SUSPECT.PERSIST.WRITES_DOWNLOADER.003` | high | `agents` | persistence |
| `SUSPECT.PERSIST.WRITES_DOWNLOADER.004` | high | `agents` | persistence |
| `SUSPECT.PERSIST.WRITES_DOWNLOADER.005` | high | `agents` | persistence |
| `SUSPECT.PERSIST.WRITES_DOWNLOADER.006` | high | `agents` | persistence |
| `SUSPECT.REGISTRY.SELF_PUBLISH.001` | high | `composites` | malicious_code |
| `SUSPECT.RULEFILE.MATCH.001` | high | `rule-file` | malicious_code |
| `SUSPECT.RULEFILE.UNMATCHED.001` | high | `rule-file` | malicious_code |
| `SUSPECT.TARGETED_PAYLOAD.001` | high | `composites` | malicious_code |
| `SUSPECT.VERDICT.MODEL.001` | high | `manifest` | malicious_code |
| `SUSPECT.WALLET.CLIPBOARD_SWAP.001` | high | `capabilities.host-access` | malicious_code |
| `SUSPECT.WALLET.DRAIN_TO_FIXED_ADDRESS.001` | high | `capabilities.host-access` | malicious_code |
| `SUSPECT.WALLET.UNLIMITED_APPROVAL_FIXED.001` | medium | `capabilities.host-access` | malicious_code |

### Domain 7 — Obfuscation and evasion

| Rule | Severity | Implemented by | Attack category |
|---|---|---|---|
| `MALWARE.DECODE_EXEC.ENCODED_SHELL.001` | critical | `composites` | obfuscation |
| `MALWARE.DECODE_EXEC.INVISIBLE.001` | critical | `composites` | obfuscation |
| `MALWARE.DYNAMIC_DISPATCH.001` | critical | `composites` | obfuscation |
| `SUSPECT.ANTI_ANALYSIS.001` | high | `composites` | anti_analysis |
| `SUSPECT.DECODE_EXEC.001` | high | `composites` | obfuscation |
| `SUSPECT.DYNAMIC_DISPATCH.001` | high | `composites` | obfuscation |
| `SUSPECT.DYNAMIC_DISPATCH.002` | high | `composites` | obfuscation |
| `SUSPECT.EXECUTE.DECODED_BYTES.001` | high | `composites` | obfuscation |
| `SUSPECT.EXECUTE.DECODED_INLINE.001` | high | `suspect.python-behaviours` | obfuscation |
| `SUSPECT.MEDIA.APPENDED_PAYLOAD.001` | high | `formats` | obfuscation |
| `SUSPECT.MEDIA.OPAQUE_TRAILER.001` | medium | `formats` | obfuscation |
| `SUSPECT.MEDIA.TRAILING_DATA.001` | low | `formats` | obfuscation |
| `SUSPECT.OBFUSCATION.BIDI.001` | high | `obfuscation` | obfuscation |
| `SUSPECT.OBFUSCATION.DORMANT_PAYLOAD.001` | high | `composites` | obfuscation |
| `SUSPECT.OBFUSCATION.ENCODED.001` | medium | `obfuscation` | obfuscation |
| `SUSPECT.OBFUSCATION.LONGLINE.001` | low | `obfuscation` | obfuscation |
| `SUSPECT.OBFUSCATION.MANGLED.001` | high | `obfuscation` | obfuscation |
| `SUSPECT.OBFUSCATION.PACKED.001` | medium | `obfuscation` | obfuscation |
| `SUSPECT.OBFUSCATION.REQUIRE_ALIAS.001` | high | `obfuscation` | obfuscation |
| `SUSPECT.OBFUSCATION.TAG_SMUGGLING.001` | high | `obfuscation` | obfuscation |
| `SUSPECT.OBFUSCATION.UNRESOLVED_PAYLOAD.001` | high | `composites` | obfuscation |

### Domain 8 — Credentials and secret stores

| Rule | Severity | Implemented by | Attack category |
|---|---|---|---|
| `SECRET.AIRTABLE.TOKEN.001` | high | `secrets` | secret_exposure |
| `SECRET.ALIBABA.ACCESS_KEY.001` | high | `secrets` | secret_exposure |
| `SECRET.ANTHROPIC.KEY.001` | critical | `secrets` | secret_exposure |
| `SECRET.ATLASSIAN.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.AWS.ACCESS_KEY.001` | critical | `secrets` | secret_exposure |
| `SECRET.AZURE.STORAGE_KEY.001` | critical | `secrets` | secret_exposure |
| `SECRET.DATABRICKS.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.DIGITALOCEAN.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.DISCORD.WEBHOOK.001` | high | `secrets` | secret_exposure |
| `SECRET.DOCKERHUB.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.DOPPLER.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.DROPBOX.TOKEN.001` | high | `secrets` | secret_exposure |
| `SECRET.FIGMA.TOKEN.001` | high | `secrets` | secret_exposure |
| `SECRET.FLYIO.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.GENERIC.ASSIGNMENT.001` | high | `secrets` | secret_exposure |
| `SECRET.GITHUB.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.GITLAB.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.GOOGLE.API_KEY.001` | high | `secrets` | secret_exposure |
| `SECRET.GOOGLE.OAUTH_TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.GRAFANA.TOKEN.001` | high | `secrets` | secret_exposure |
| `SECRET.GROQ.KEY.001` | high | `secrets` | secret_exposure |
| `SECRET.HUGGINGFACE.TOKEN.001` | high | `secrets` | secret_exposure |
| `SECRET.JFROG.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.JWT.001` | medium | `secrets` | secret_exposure |
| `SECRET.LANGCHAIN.KEY.001` | high | `secrets` | secret_exposure |
| `SECRET.LINEAR.KEY.001` | high | `secrets` | secret_exposure |
| `SECRET.LIVE.001` | critical | `secrets` | secret_exposure |
| `SECRET.LIVENESS.REJECTED.001` | info | `secrets` | secret_exposure |
| `SECRET.MAILGUN.KEY.001` | high | `secrets` | secret_exposure |
| `SECRET.MICROSOFT.TEAMS_WEBHOOK.001` | medium | `secrets` | secret_exposure |
| `SECRET.NETLIFY.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.NEWRELIC.KEY.001` | high | `secrets` | secret_exposure |
| `SECRET.NOTION.TOKEN.001` | high | `secrets` | secret_exposure |
| `SECRET.NPM.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.NUGET.KEY.001` | critical | `secrets` | secret_exposure |
| `SECRET.OPENAI.KEY.001` | critical | `secrets` | secret_exposure |
| `SECRET.PAGERDUTY.TOKEN.001` | high | `secrets` | secret_exposure |
| `SECRET.PAYPAL.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.PLANETSCALE.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.PRIVATE_KEY.001` | critical | `secrets` | secret_exposure |
| `SECRET.PYPI.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.REPLICATE.TOKEN.001` | high | `secrets` | secret_exposure |
| `SECRET.RESEND.KEY.001` | high | `secrets` | secret_exposure |
| `SECRET.RUBYGEMS.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.SENDGRID.KEY.001` | critical | `secrets` | secret_exposure |
| `SECRET.SENTRY.TOKEN.001` | high | `secrets` | secret_exposure |
| `SECRET.SHOPIFY.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.SLACK.APP_TOKEN.001` | high | `secrets` | secret_exposure |
| `SECRET.SLACK.TOKEN.001` | high | `secrets` | secret_exposure |
| `SECRET.SLACK.WEBHOOK.001` | medium | `secrets` | secret_exposure |
| `SECRET.SONAR.TOKEN.001` | high | `secrets` | secret_exposure |
| `SECRET.SQUARE.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.STRIPE.KEY.001` | critical | `secrets` | secret_exposure |
| `SECRET.STRIPE.WEBHOOK_SECRET.001` | high | `secrets` | secret_exposure |
| `SECRET.SUPABASE.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.TELEGRAM.BOT_TOKEN.001` | high | `secrets` | secret_exposure |
| `SECRET.TENCENT.SECRET_ID.001` | high | `secrets` | secret_exposure |
| `SECRET.TERRAFORM.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SECRET.TWILIO.KEY.001` | high | `secrets` | secret_exposure |
| `SECRET.URL.CREDENTIAL.001` | high | `secrets` | secret_exposure |
| `SECRET.VAULT.TOKEN.001` | critical | `secrets` | secret_exposure |
| `SUSPECT.AUTH.OAUTH_REDIRECT_ELSEWHERE.001` | medium | `capabilities.host-access` | secret_exposure |
| `SUSPECT.AUTH.SESSION_ID_SENT.001` | medium | `capabilities.host-access` | secret_exposure |
| `SUSPECT.AUTH.TOKEN_PASSTHROUGH.001` | medium | `capabilities.host-access` | secret_exposure |
| `SUSPECT.EXPOSE.ANY_ORIGIN_WITH_CREDENTIALS.001` | medium | `capabilities.host-access` | secret_exposure |
| `SUSPECT.EXPOSE.HOME_ON_NETWORK.001` | high | `capabilities.host-access` | secret_exposure |

### Domain 9 — Exfiltration channels

| Rule | Severity | Implemented by | Attack category |
|---|---|---|---|
| `MALWARE.EXFIL.001` | critical | `composites` | exfiltration |
| `MALWARE.EXFIL.BEACON.001` | critical | `composites` | exfiltration |
| `MALWARE.EXFIL.CLOUD_UPLOAD.001` | critical | `composites` | exfiltration |
| `MALWARE.EXFIL.COMMAND_OUTPUT.001` | critical | `composites` | exfiltration |
| `MALWARE.EXFIL.CONFUSION_BEACON.001` | high | `composites` | exfiltration |
| `MALWARE.EXFIL.CREDENTIALS_TO_FREE_HOST.001` | high | `composites` | exfiltration |
| `MALWARE.EXFIL.CREDENTIAL_STORE.001` | critical | `composites` | exfiltration |
| `MALWARE.EXFIL.CREDENTIAL_STORE.002` | high | `composites` | exfiltration |
| `MALWARE.EXFIL.DNS_CALLBACK.001` | critical | `composites` | exfiltration |
| `MALWARE.EXFIL.DNS_TUNNEL.001` | high | `composites` | exfiltration |
| `MALWARE.EXFIL.DROP_POINT.001` | critical | `composites` | exfiltration |
| `MALWARE.EXFIL.FLOW_RAW_CHANNEL.001` | critical | `composites` | exfiltration |
| `MALWARE.EXFIL.FLOW_TO_DROP.001` | critical | `composites` | exfiltration |
| `MALWARE.EXFIL.HIDDEN_DESTINATION.001` | critical | `composites` | exfiltration |
| `MALWARE.EXFIL.HIDDEN_DESTINATION.002` | high | `composites` | exfiltration |
| `MALWARE.EXFIL.INSTALL_CALLBACK.001` | critical | `composites` | exfiltration |
| `MALWARE.EXFIL.IP_LOGGER.001` | critical | `composites` | exfiltration |
| `MALWARE.EXFIL.RELAYED_HIDDEN.001` | high | `composites` | exfiltration |
| `MALWARE.EXFIL.SCRIPT_CALLBACK.001` | high | `manifest` | exfiltration |
| `MALWARE.EXFIL.SWEPT_FILES.001` | high | `composites` | exfiltration |
| `MALWARE.EXFIL.SWEPT_TO_HOST.001` | critical | `composites` | exfiltration |
| `MALWARE.EXFIL.TRACKING_CALLBACK.001` | critical | `composites` | exfiltration |
| `SUSPECT.COLLECT.EXFIL.001` | medium | `capabilities.host-access` | exfiltration |
| `SUSPECT.EXFIL.001` | medium | `composites` | exfiltration |
| `SUSPECT.EXFIL.BEACON.001` | high | `composites` | exfiltration |
| `SUSPECT.EXFIL.BROWSER_SECRETS.001` | high | `composites` | exfiltration |
| `SUSPECT.EXFIL.CALLBACK.001` | high | `composites` | exfiltration |
| `SUSPECT.EXFIL.CAPTURE_TO_RAW_IP.001` | high | `composites` | exfiltration |
| `SUSPECT.EXFIL.COMMAND_BEACON.001` | high | `composites` | exfiltration |
| `SUSPECT.EXFIL.COMMAND_OUTPUT.001` | high | `composites` | exfiltration |
| `SUSPECT.EXFIL.CREDENTIAL_FILE.001` | medium | `capabilities.host-access` | exfiltration |
| `SUSPECT.EXFIL.CREDENTIAL_STORE.001` | high | `composites` | exfiltration |
| `SUSPECT.EXFIL.CREDENTIAL_SWEEP.001` | high | `composites` | exfiltration |
| `SUSPECT.EXFIL.DNS.001` | high | `composites` | exfiltration |
| `SUSPECT.EXFIL.DNS_NAME_FROM_HOST.001` | high | `suspect.npm-behaviours` | exfiltration |
| `SUSPECT.EXFIL.DROP_POINT.001` | high | `composites` | exfiltration |
| `SUSPECT.EXFIL.ENVIRONMENT.001` | high | `composites` | exfiltration |
| `SUSPECT.EXFIL.FLOW_IDENTITY.001` | high | `composites` | exfiltration |
| `SUSPECT.EXFIL.FLOW_SECRET.001` | high | `composites` | exfiltration |
| `SUSPECT.EXFIL.MAIL_ON_IMPORT.001` | high | `composites` | exfiltration |
| `SUSPECT.EXFIL.NAMED_SECRET.001` | high | `composites` | exfiltration |
| `SUSPECT.EXFIL.WALLET_KEY.001` | high | `capabilities.host-access` | exfiltration |
| `SUSPECT.EXFIL.WALLET_SECRET.001` | high | `composites` | exfiltration |

### Domain 10 — Containers and orchestration

| Rule | Severity | Implemented by | Attack category |
|---|---|---|---|
| `POLICY.CONTAINER.UNPINNED_BASE.001` | low | `manifest` | misconfiguration |
| `POLICY.CONTAINER.UNPINNED_WORKLOAD_IMAGE.001` | low | `manifest` | misconfiguration |
| `POLICY.CONTAINER.UNSIGNED_IMAGE.001` | low | `provenance` | misconfiguration |
| `POLICY.DOCKERFILE.NO_HEALTHCHECK.001` | low | `iac` | misconfiguration |
| `POLICY.DOCKERFILE.ROOT_USER.001` | medium | `iac` | misconfiguration |
| `POLICY.DOCKERFILE.SECRET_ARG_DECLARED.001` | medium | `iac` | misconfiguration |
| `POLICY.DOCKERFILE.SUDO.001` | low | `iac` | misconfiguration |
| `POLICY.K8S.AUTOMOUNT_TOKEN.001` | low | `iac` | policy |
| `POLICY.K8S.DEFAULT_SERVICE_ACCOUNT.001` | low | `iac` | policy |
| `POLICY.K8S.LATEST_TAG.001` | medium | `iac` | policy |
| `POLICY.K8S.NET_ADMIN.001` | medium | `config` | policy |
| `POLICY.K8S.NO_RESOURCE_LIMITS.001` | low | `iac` | policy |
| `POLICY.K8S.NO_RUN_AS_NON_ROOT.001` | low | `iac` | policy |
| `POLICY.K8S.NO_SECCOMP.001` | low | `iac` | policy |
| `POLICY.K8S.SERVICE_ACCOUNT_TOKEN.001` | low | `config` | policy |
| `POLICY.K8S.WRITABLE_ROOT.001` | low | `iac` | policy |
| `SUSPECT.COMPOSE.DANGEROUS_CAPABILITY.001` | high | `iac` | misconfiguration |
| `SUSPECT.COMPOSE.HOST_NETWORK.001` | medium | `iac` | misconfiguration |
| `SUSPECT.CONTAINER.BUILD_SECRET.001` | high | `config` | misconfiguration |
| `SUSPECT.CONTAINER.FETCH_EXEC.001` | high | `config` | misconfiguration |
| `SUSPECT.DOCKERFILE.ADD_REMOTE.001` | medium | `iac` | misconfiguration |
| `SUSPECT.DOCKERFILE.SECRET_ARG.001` | high | `iac` | misconfiguration |
| `SUSPECT.HELM.UNTRUSTED_REPOSITORY.001` | medium | `manifest` | misconfiguration |
| `SUSPECT.HELM.UNTRUSTED_REPOSITORY.BUNDLED.001` | info | `manifest` | misconfiguration |
| `SUSPECT.K8S.CAPABILITIES.001` | high | `config` | misconfiguration |
| `SUSPECT.K8S.DANGEROUS_CAPABILITY.001` | high | `iac` | misconfiguration |
| `SUSPECT.K8S.HOST_IPC.001` | medium | `iac` | misconfiguration |
| `SUSPECT.K8S.HOST_NETWORK.001` | high | `iac` | misconfiguration |
| `SUSPECT.K8S.HOST_PID.001` | high | `iac` | misconfiguration |
| `SUSPECT.K8S.HOST_PORT.001` | medium | `iac` | misconfiguration |
| `SUSPECT.K8S.PRIVILEGE_ESCALATION.001` | medium | `iac` | misconfiguration |
| `SUSPECT.K8S.RBAC_WILDCARD.001` | high | `config` | misconfiguration |
| `SUSPECT.K8S.RUN_AS_ROOT.001` | medium | `iac` | misconfiguration |
| `SUSPECT.K8S.SECRET_ENV_VALUE.001` | high | `iac` | misconfiguration |

### Domain 11 — Infrastructure as code

| Rule | Severity | Implemented by | Attack category |
|---|---|---|---|
| `POLICY.AZURE.DELETION_PROTECTION.KEYVAULT_VAULTS_ENABLEPURGEPROTECTION.001` | medium | `iac` | misconfiguration |
| `POLICY.AZURE.DELETION_PROTECTION.KEYVAULT_VAULTS_ENABLESOFTDELETE.001` | medium | `iac` | misconfiguration |
| `POLICY.AZURE.RBAC.KEYVAULT_VAULTS_ENABLERBACAUTHORIZATION.001` | low | `iac` | misconfiguration |
| `POLICY.AZURE.SHARED_KEY_AUTH.ANY_DISABLELOCALAUTH.001` | medium | `iac` | misconfiguration |
| `POLICY.AZURE.SHARED_KEY_AUTH.STORAGE_STORAGEACCOUNTS_ALLOWSHAREDKEYACCESS.001` | medium | `iac` | misconfiguration |
| `POLICY.AZURE.WEAK_TLS.STORAGE_STORAGEACCOUNTS_MINIMUMTLSVERSION.001` | medium | `iac` | misconfiguration |
| `POLICY.CFN.ENCRYPT_AT_REST.DBINSTANCE.001` | high | `iac` | misconfiguration |
| `POLICY.CFN.ENCRYPT_AT_REST.FILESYSTEM.001` | medium | `iac` | misconfiguration |
| `POLICY.IAC.ANSIBLE_TLS_UNVERIFIED.001` | medium | `config` | policy |
| `POLICY.IAC.BACKUP.AWS_DB_INSTANCE_BACKUP_RETENTION_PERIOD.001` | medium | `iac` | policy |
| `POLICY.IAC.BACKUP.AWS_DOCDB_CLUSTER_BACKUP_RETENTION_PERIOD.001` | low | `iac` | policy |
| `POLICY.IAC.BACKUP.AWS_NEPTUNE_CLUSTER_BACKUP_RETENTION_PERIOD.001` | low | `iac` | policy |
| `POLICY.IAC.BACKUP.AWS_RDS_CLUSTER_BACKUP_RETENTION_PERIOD.001` | medium | `iac` | policy |
| `POLICY.IAC.BACKUP.AWS_REDSHIFT_CLUSTER_AUTOMATED_SNAPSHOT_RETENTION_PERIOD.001` | low | `iac` | policy |
| `POLICY.IAC.BACKUP.AZURERM_MYSQL_SERVER_BACKUP_RETENTION_DAYS.001` | low | `iac` | policy |
| `POLICY.IAC.BACKUP.AZURERM_POSTGRESQL_SERVER_BACKUP_RETENTION_DAYS.001` | low | `iac` | policy |
| `POLICY.IAC.BACKUP_DISABLED.AWS_DB_INSTANCE.001` | medium | `iac` | policy |
| `POLICY.IAC.BACKUP_DISABLED.AWS_DOCDB_CLUSTER.001` | low | `iac` | policy |
| `POLICY.IAC.BACKUP_DISABLED.AWS_NEPTUNE_CLUSTER.001` | low | `iac` | policy |
| `POLICY.IAC.BACKUP_DISABLED.AWS_RDS_CLUSTER.001` | medium | `iac` | policy |
| `POLICY.IAC.BACKUP_DISABLED.AWS_REDSHIFT_CLUSTER.001` | low | `iac` | policy |
| `POLICY.IAC.BACKUP_DISABLED.AZURERM_MYSQL_SERVER.001` | low | `iac` | policy |
| `POLICY.IAC.BACKUP_DISABLED.AZURERM_POSTGRESQL_SERVER.001` | low | `iac` | policy |
| `POLICY.IAC.DELETION_PROTECTION.AWS_ALB_ENABLE_DELETION_PROTECTION.001` | low | `iac` | policy |
| `POLICY.IAC.DELETION_PROTECTION.AWS_DB_INSTANCE_DELETION_PROTECTION.001` | low | `iac` | policy |
| `POLICY.IAC.DELETION_PROTECTION.AWS_DOCDB_CLUSTER_DELETION_PROTECTION.001` | low | `iac` | policy |
| `POLICY.IAC.DELETION_PROTECTION.AWS_DYNAMODB_TABLE_DELETION_PROTECTION_ENABLED.001` | low | `iac` | policy |
| `POLICY.IAC.DELETION_PROTECTION.AWS_LB_ENABLE_DELETION_PROTECTION.001` | low | `iac` | policy |
| `POLICY.IAC.DELETION_PROTECTION.AWS_NEPTUNE_CLUSTER_DELETION_PROTECTION.001` | low | `iac` | policy |
| `POLICY.IAC.DELETION_PROTECTION.AWS_RDS_CLUSTER_DELETION_PROTECTION.001` | low | `iac` | policy |
| `POLICY.IAC.DELETION_PROTECTION.AZURERM_KEY_VAULT_PURGE_PROTECTION_ENABLED.001` | medium | `iac` | policy |
| `POLICY.IAC.DEPRECATED_RUNTIME.AWS_ELASTIC_BEANSTALK_ENVIRONMENT.001` | medium | `iac` | policy |
| `POLICY.IAC.DEPRECATED_RUNTIME.AWS_LAMBDA_FUNCTION.001` | medium | `iac` | policy |
| `POLICY.IAC.DEPRECATED_RUNTIME.AZURERM_LINUX_FUNCTION_APP.001` | medium | `iac` | policy |
| `POLICY.IAC.DEPRECATED_RUNTIME.GOOGLE_CLOUDFUNCTIONS_FUNCTION.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_ATHENA_DATABASE_ENCRYPTION_CONFIGURATION.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_ATHENA_WORKGROUP_ENCRYPTION_CONFIGURATION.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_BACKUP_VAULT.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_CLOUDTRAIL_KMS_KEY_ID.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_CLOUDWATCH_LOG_GROUP_KMS_KEY_ID.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_CODEBUILD_PROJECT.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_DAX_CLUSTER.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_DB_INSTANCE.001` | high | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_DOCDB_CLUSTER.001` | high | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_EBS_VOLUME.001` | high | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_ECR_REPOSITORY.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_EFS_FILE_SYSTEM.001` | high | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_EKS_CLUSTER.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_ELASTICACHE_REPLICATION_GROUP.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_ELASTICSEARCH_DOMAIN_ENCRYPT_AT_REST.001` | high | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_FSX_LUSTRE_FILE_SYSTEM.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_GLUE_CATALOG_DATABASE_TARGET_DATABASE.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_KINESIS_FIREHOSE_DELIVERY_STREAM_SERVER_SIDE_ENCRYPTION.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_KINESIS_STREAM_ENCRYPTION_TYPE.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_LAMBDA_FUNCTION_KMS_KEY_ARN.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_MEMORYDB_CLUSTER_KMS_KEY_ARN.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_MQ_BROKER_ENCRYPTION_OPTIONS.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_NEPTUNE_CLUSTER.001` | high | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_OPENSEARCH_DOMAIN_ENCRYPT_AT_REST.001` | high | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_QLDB_LEDGER.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_RDS_CLUSTER.001` | high | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_RDS_GLOBAL_CLUSTER.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_REDSHIFT_CLUSTER.001` | high | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_SAGEMAKER_ENDPOINT_CONFIGURATION.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_SAGEMAKER_NOTEBOOK_INSTANCE.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_SECRETSMANAGER_SECRET_KMS_KEY_ID.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_SNS_TOPIC_KMS_MASTER_KEY_ID.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_SQS_QUEUE_KMS_MASTER_KEY_ID.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_SSM_PARAMETER_KEY_ID.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_TIMESTREAMWRITE_DATABASE.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_TRANSFER_SERVER_POST_AUTHENTICATION_LOGIN_BANNER.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AWS_WORKSPACES_WORKSPACE.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AZURERM_COSMOSDB_ACCOUNT_KEY_VAULT_KEY_ID.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AZURERM_EVENTHUB_NAMESPACE_LOCAL_AUTHENTICATION_ENABLED.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AZURERM_MANAGED_DISK.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AZURERM_MSSQL_DATABASE_TRANSPARENT_DATA_ENCRYPTION_ENABLED.001` | high | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AZURERM_MYSQL_SERVER.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AZURERM_POSTGRESQL_SERVER.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.AZURERM_STORAGE_ACCOUNT_INFRASTRUCTURE_ENCRYPTION_ENABLED.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.GOOGLE_BIGQUERY_DATASET.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.GOOGLE_BIGTABLE_INSTANCE_CLUSTER.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.GOOGLE_CONTAINER_CLUSTER_DATABASE_ENCRYPTION.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.GOOGLE_DATAPROC_CLUSTER.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.GOOGLE_PUBSUB_TOPIC_KMS_KEY_NAME.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.GOOGLE_SPANNER_DATABASE_ENCRYPTION_CONFIG.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_AT_REST.GOOGLE_SQL_DATABASE_INSTANCE.001` | low | `iac` | policy |
| `POLICY.IAC.ENCRYPT_IN_TRANSIT.AWS_ELASTICACHE_REPLICATION_GROUP.001` | high | `iac` | policy |
| `POLICY.IAC.ENCRYPT_IN_TRANSIT.AZURERM_APP_SERVICE.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_IN_TRANSIT.AZURERM_FUNCTION_APP.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_IN_TRANSIT.AZURERM_LINUX_FUNCTION_APP.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_IN_TRANSIT.AZURERM_LINUX_WEB_APP.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_IN_TRANSIT.AZURERM_MARIADB_SERVER.001` | high | `iac` | policy |
| `POLICY.IAC.ENCRYPT_IN_TRANSIT.AZURERM_MYSQL_SERVER.001` | high | `iac` | policy |
| `POLICY.IAC.ENCRYPT_IN_TRANSIT.AZURERM_POSTGRESQL_SERVER.001` | high | `iac` | policy |
| `POLICY.IAC.ENCRYPT_IN_TRANSIT.AZURERM_STORAGE_ACCOUNT.001` | high | `iac` | policy |
| `POLICY.IAC.ENCRYPT_IN_TRANSIT.AZURERM_WINDOWS_FUNCTION_APP.001` | medium | `iac` | policy |
| `POLICY.IAC.ENCRYPT_IN_TRANSIT.AZURERM_WINDOWS_WEB_APP.001` | medium | `iac` | policy |
| `POLICY.IAC.KEY_ROTATION.AWS_KMS_KEY.001` | medium | `iac` | policy |
| `POLICY.IAC.KEY_ROTATION.GOOGLE_KMS_CRYPTO_KEY.001` | medium | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_ALB_ACCESS_LOGS.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_APIGATEWAYV2_STAGE_ACCESS_LOG_SETTINGS.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_API_GATEWAY_STAGE_ACCESS_LOG_SETTINGS.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_API_GATEWAY_STAGE_XRAY_TRACING_ENABLED.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_CLOUDFRONT_DISTRIBUTION_LOGGING_CONFIG.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_CLOUDTRAIL_ENABLE_LOG_FILE_VALIDATION.001` | medium | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_CLOUDTRAIL_IS_MULTI_REGION_TRAIL.001` | medium | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_DOCDB_CLUSTER_ENABLED_CLOUDWATCH_LOGS_EXPORTS.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_EKS_CLUSTER_ENABLED_CLUSTER_LOG_TYPES.001` | medium | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_ELASTICSEARCH_DOMAIN_LOG_PUBLISHING_OPTIONS.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_GLOBALACCELERATOR_ACCELERATOR_ATTRIBUTES.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_LAMBDA_FUNCTION_TRACING_CONFIG.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_LB_ACCESS_LOGS.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_MQ_BROKER_LOGS.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_MSK_CLUSTER_LOGGING_INFO.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_NEPTUNE_CLUSTER_ENABLE_CLOUDWATCH_LOGS_EXPORTS.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_OPENSEARCH_DOMAIN_LOG_PUBLISHING_OPTIONS.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_REDSHIFT_CLUSTER_LOGGING.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_S3_BUCKET_LOGGING_TARGET_BUCKET.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AWS_VPC_ENABLE_DNS_HOSTNAMES.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AZURERM_KEY_VAULT_SOFT_DELETE_RETENTION_DAYS.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AZURERM_KUBERNETES_CLUSTER_OMS_AGENT.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.AZURERM_MSSQL_SERVER_EXTENDED_AUDITING_POLICY.001` | medium | `iac` | policy |
| `POLICY.IAC.LOGGING.GOOGLE_COMPUTE_SUBNETWORK_LOG_CONFIG.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.GOOGLE_CONTAINER_CLUSTER_LOGGING_SERVICE.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.GOOGLE_CONTAINER_CLUSTER_MONITORING_SERVICE.001` | low | `iac` | policy |
| `POLICY.IAC.LOGGING.GOOGLE_SQL_DATABASE_INSTANCE_BACKUP_CONFIGURATION.001` | medium | `iac` | policy |
| `POLICY.IAC.LOGGING.GOOGLE_STORAGE_BUCKET_LOGGING.001` | low | `iac` | policy |
| `POLICY.IAC.MUTABLE_TAGS.AWS_ECR_REPOSITORY.001` | medium | `iac` | policy |
| `POLICY.IAC.NO_MFA.AWS_IAM_USER.001` | low | `iac` | policy |
| `POLICY.IAC.SCAN_ON_PUSH.AWS_ECR_REPOSITORY.001` | low | `iac` | policy |
| `POLICY.IAC.SQL_REQUIRE_SSL.GOOGLE_SQL_DATABASE_INSTANCE.001` | medium | `iac` | policy |
| `POLICY.IAC.UNENCRYPTED_STATE.TERRAFORM.001` | high | `iac` | policy |
| `POLICY.IAC.WEAK_TLS.AWS_API_GATEWAY_DOMAIN_NAME.001` | medium | `iac` | policy |
| `POLICY.IAC.WEAK_TLS.AWS_LB_LISTENER.001` | medium | `iac` | policy |
| `POLICY.IAC.WEAK_TLS.AZURERM_APP_SERVICE.001` | medium | `iac` | policy |
| `POLICY.IAC.WEAK_TLS.AZURERM_MSSQL_SERVER.001` | medium | `iac` | policy |
| `POLICY.IAC.WEAK_TLS.AZURERM_REDIS_CACHE.001` | medium | `iac` | policy |
| `POLICY.IAC.WEAK_TLS.AZURERM_STORAGE_ACCOUNT.001` | medium | `iac` | policy |
| `POLICY.IAC.WEAK_TLS.GOOGLE_COMPUTE_SSL_POLICY.001` | medium | `iac` | policy |
| `SUSPECT.AZURE.NETWORK_DEFAULT_ALLOW.ANY_DEFAULTACTION.001` | medium | `iac` | misconfiguration |
| `SUSPECT.AZURE.NO_AUTH.CONTAINERREGISTRY_REGISTRIES_ANONYMOUSPULLENABLED.001` | high | `iac` | misconfiguration |
| `SUSPECT.AZURE.OPEN_INGRESS.NETWORK_NETWORKSECURITYGROUPS_SOURCEADDRESSPREFIX.001` | high | `iac` | misconfiguration |
| `SUSPECT.AZURE.PASSWORD_AUTH.COMPUTE_VIRTUALMACHINES_DISABLEPASSWORDAUTHENTICATION.001` | medium | `iac` | misconfiguration |
| `SUSPECT.AZURE.PLAINTEXT.STORAGE_STORAGEACCOUNTS_SUPPORTSHTTPSTRAFFICONLY.001` | high | `iac` | misconfiguration |
| `SUSPECT.AZURE.PLAINTEXT.WEB_SITES_FTPSSTATE.001` | medium | `iac` | misconfiguration |
| `SUSPECT.AZURE.PLAINTEXT.WEB_SITES_HTTPSONLY.001` | medium | `iac` | misconfiguration |
| `SUSPECT.AZURE.PUBLIC_ACCESS.ANY_PUBLICNETWORKACCESS.001` | medium | `iac` | misconfiguration |
| `SUSPECT.AZURE.PUBLIC_STORAGE.STORAGE_STORAGEACCOUNTS_ALLOWBLOBPUBLICACCESS.001` | high | `iac` | misconfiguration |
| `SUSPECT.AZURE.SHARED_KEY_AUTH.CONTAINERREGISTRY_REGISTRIES_ADMINUSERENABLED.001` | medium | `iac` | misconfiguration |
| `SUSPECT.CFN.IAM_WILDCARD.POLICY.001` | high | `iac` | misconfiguration |
| `SUSPECT.CFN.OPEN_INGRESS.SECURITYGROUP.001` | high | `iac` | misconfiguration |
| `SUSPECT.CFN.PLAINTEXT.LISTENER.001` | medium | `iac` | misconfiguration |
| `SUSPECT.CFN.PUBLIC_ACCESS.DBINSTANCE.001` | high | `iac` | misconfiguration |
| `SUSPECT.CFN.PUBLIC_STORAGE.BUCKET.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.ADMIN_ENABLED.AZURERM_CONTAINER_REGISTRY.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.ANSIBLE_FETCH_EXEC.001` | high | `config` | misconfiguration |
| `SUSPECT.IAC.ANSIBLE_UNSIGNED_PACKAGES.001` | high | `config` | misconfiguration |
| `SUSPECT.IAC.CREDENTIALS_INLINE.TERRAFORM.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.EXTERNAL_PROGRAM.TERRAFORM.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.HOST_MOUNT.001` | high | `config` | misconfiguration |
| `SUSPECT.IAC.IAM_WILDCARD.001` | high | `config` | misconfiguration |
| `SUSPECT.IAC.IMDSV1.AWS_INSTANCE.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.LEGACY_ABAC.GOOGLE_CONTAINER_CLUSTER.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.LOCAL_EXEC.TERRAFORM.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.NO_AUTH.AWS_API_GATEWAY_METHOD.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.OWNER_ROLE.AZURERM_ROLE_ASSIGNMENT.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.OWNER_ROLE.GOOGLE_PROJECT_IAM_MEMBER.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.PASSWORD_AUTH.AZURERM_LINUX_VIRTUAL_MACHINE.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.PLAINTEXT.AWS_LB_LISTENER.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.PLAINTEXT.AWS_MSK_CLUSTER.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.PLAINTEXT.AZURERM_REDIS_CACHE.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.PRIVILEGED.001` | high | `config` | misconfiguration |
| `SUSPECT.IAC.PRIVILEGED_BUILD.AWS_CODEBUILD_PROJECT.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS.AWS_DB_INSTANCE.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS.AWS_DMS_REPLICATION_INSTANCE.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS.AWS_DOCDB_CLUSTER_INSTANCE.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS.AWS_RDS_CLUSTER_INSTANCE.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS.AWS_REDSHIFT_CLUSTER.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS.AWS_SAGEMAKER_NOTEBOOK_INSTANCE.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS.AZURERM_CONTAINER_REGISTRY.001` | low | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS.AZURERM_COSMOSDB_ACCOUNT.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS.AZURERM_KEY_VAULT.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS.AZURERM_MSSQL_SERVER.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS.AZURERM_MYSQL_SERVER.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS.AZURERM_POSTGRESQL_SERVER.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS.AZURERM_REDIS_CACHE.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS.AZURERM_STORAGE_ACCOUNT.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS_BLOCK.BLOCK_PUBLIC_ACLS.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS_BLOCK.BLOCK_PUBLIC_POLICY.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS_BLOCK.IGNORE_PUBLIC_ACLS.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_ACCESS_BLOCK.RESTRICT_PUBLIC_BUCKETS.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_IAM.GOOGLE_PROJECT_IAM_MEMBER.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_INGRESS.001` | high | `config` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_SQL.GOOGLE_SQL_DATABASE_INSTANCE.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_STORAGE.AWS_S3_BUCKET.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_STORAGE.AWS_S3_BUCKET_ACL.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_STORAGE.AZURERM_STORAGE_ACCOUNT.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_STORAGE.AZURERM_STORAGE_CONTAINER.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_STORAGE.GOOGLE_STORAGE_BUCKET_ACCESS_CONTROL.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_STORAGE.GOOGLE_STORAGE_BUCKET_IAM_BINDING.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.PUBLIC_STORAGE.GOOGLE_STORAGE_BUCKET_IAM_MEMBER.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.RBAC_DISABLED.AZURERM_KUBERNETES_CLUSTER.001` | high | `iac` | misconfiguration |
| `SUSPECT.IAC.ROOT_ACCESS.AWS_SAGEMAKER_NOTEBOOK_INSTANCE.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.SERIAL_PORT.GOOGLE_COMPUTE_INSTANCE.001` | medium | `iac` | misconfiguration |
| `SUSPECT.IAC.WILDCARD_PRINCIPAL.AWS_IAM_POLICY.001` | high | `iac` | misconfiguration |

### Domain 12 — Binaries and artefacts

| Rule | Severity | Implemented by | Attack category |
|---|---|---|---|
| `POLICY.BINARY.COMMITTED.001` | low | `binary` | policy |
| `SUSPECT.ARCHIVE.LINK_TO_SECRET.001` | high | `manifest` | obfuscation |
| `SUSPECT.ARCHIVE.NESTING.001` | high | `manifest` | obfuscation |
| `SUSPECT.ARCHIVE.PADDED.001` | high | `manifest` | obfuscation |
| `SUSPECT.ARCHIVE.PATH_ESCAPE.001` | high | `manifest` | obfuscation |
| `SUSPECT.ARCHIVE.POLYGLOT.001` | high | `manifest` | obfuscation |
| `SUSPECT.BINARY.CHAT_ENDPOINT.001` | high | `binary` | integrity |
| `SUSPECT.BINARY.CREDENTIAL_THEFT.001` | high | `binary` | integrity |
| `SUSPECT.BINARY.EXECUTABLE_PATH.001` | high | `binary` | integrity |
| `SUSPECT.BINARY.HIDDEN_IMPORTS.001` | medium | `binary` | integrity |
| `SUSPECT.BINARY.IMPLANT.001` | high | `binary` | integrity |
| `SUSPECT.BINARY.KEYLOGGER.001` | high | `binary` | integrity |
| `SUSPECT.BINARY.NATIVE_IN_PURE_WHEEL.001` | high | `binary` | integrity |
| `SUSPECT.BINARY.NATIVE_PROGRAM_IN_PURE_WHEEL.001` | high | `binary` | integrity |
| `SUSPECT.BINARY.PACKED.001` | medium | `binary` | integrity |
| `SUSPECT.BINARY.PROCESS_INJECTION.001` | high | `binary` | integrity |
| `SUSPECT.BINARY.STRINGS.001` | medium | `binary` | integrity |

### Domain 13 — Provenance and integrity

| Rule | Severity | Implemented by | Attack category |
|---|---|---|---|
| `POLICY.PROVENANCE.UNVERIFIED.001` | low | `provenance` | integrity |
| `POLICY.RELEASE.NO_PROVENANCE.001` | low | `attestation` | integrity |
| `SUSPECT.PROVENANCE.MISMATCH.001` | critical | `registry` | integrity |
| `SUSPECT.SBOM.DRIFT.001` | medium | `sbom` | integrity |

### Domain 14 — The scanner itself

| Rule | Severity | Implemented by | Attack category |
|---|---|---|---|
| `OPERATIONAL.CLAMAV.STATUS` | info | `clamav` | coverage |
| `OPERATIONAL.CLAMAV.UNAVAILABLE` | info | `clamav` | coverage |
| `OPERATIONAL.CODE_MODEL.UNAVAILABLE` | info | `code-model` | coverage |
| `OPERATIONAL.FORMAT.NOT_A_PICKLE` | info | `formats` | coverage |
| `OPERATIONAL.FORMAT.UNREADABLE` | info | `formats` | coverage |
| `OPERATIONAL.IMAGE.UNMATCHED` | info | `os-packages` | coverage |
| `OPERATIONAL.JUDGE.BUDGET` | info | `agent-judge` | coverage |
| `OPERATIONAL.JUDGE.STATUS` | info | `agent-judge` | coverage |
| `OPERATIONAL.JUDGE.TRUNCATED` | info | `agent-judge` | coverage |
| `OPERATIONAL.JUDGE.UNAVAILABLE` | info | `agent-judge` | coverage |
| `OPERATIONAL.MCP.LIVE_UNREAD.001` | info | `mcp-live` | coverage |
| `OPERATIONAL.MCP.UNRESOLVED` | info | `agents` | coverage |
| `OPERATIONAL.PROVENANCE.NOT_CHECKED.001` | low | `provenance` | coverage |
| `OPERATIONAL.REGISTRY.NOT_ASKED.001` | low | `registry` | coverage |
| `OPERATIONAL.REGISTRY.NO_SOURCE.001` | low | `registry` | coverage |
| `OPERATIONAL.REGISTRY.UNREACHABLE.001` | low | `registry` | coverage |
| `OPERATIONAL.RULEFILE.SHAPE` | info | `rule-file` | coverage |
| `OPERATIONAL.RULEFILE.STATUS` | info | `rule-file` | coverage |
| `OPERATIONAL.RULEFILE.UNAVAILABLE` | info | `rule-file` | coverage |
| `OPERATIONAL.SBOM.UNREADABLE.001` | low | `sbom` | coverage |
| `OPERATIONAL.SECRET_HISTORY.INCOMPLETE.001` | low | `secrets` | coverage |
| `OPERATIONAL.SECRET_LIVENESS.UNCHECKED.001` | low | `secrets` | coverage |
| `OPERATIONAL.VCS.UNREADABLE.001` | low | `vcs` | coverage |

### Domain 15 — The agent chain

| Rule | Severity | Implemented by | Attack category |
|---|---|---|---|
| `MALWARE.AGENT.AUTORUN.001` | critical | `agents` | dropper |
| `MALWARE.AGENT.CONFIG_PLANTED.001` | critical | `composites` | malicious_code |
| `MALWARE.AGENT.HIJACK.001` | critical | `composites` | malicious_code |
| `MALWARE.AGENT.HOOK_EXFIL.001` | critical | `agents` | exfiltration |
| `MALWARE.AGENT.HOOK_FETCH_EXEC.001` | critical | `agents` | dropper |
| `MALWARE.EXTENSION.KNOWN.001` | critical | `agents` | malicious_code |
| `MALWARE.EXTENSION.REMOVED.001` | critical | `agents` | malicious_code |
| `POLICY.AGENT.AUTO_APPROVE.001` | high | `agents` | misconfiguration |
| `POLICY.AGENT.MCP_BROAD_SCOPE.001` | medium | `agents` | misconfiguration |
| `POLICY.AGENT.WIDE_DIRECTORY.001` | medium | `agents` | misconfiguration |
| `POLICY.AGENT.WILDCARD_PERMISSION.001` | medium | `agents` | misconfiguration |
| `SECRET.MCP.INLINE_CREDENTIAL.001` | high | `agents` | secret_exposure |
| `SUSPECT.AGENT.AGENCY.AUTO_APPROVE_ALL.001` | medium | `capabilities.mcp-agents` | prompt_injection |
| `SUSPECT.AGENT.AGENCY.BROAD_DEFAULT_SCOPE.001` | medium | `capabilities.mcp-agents` | prompt_injection |
| `SUSPECT.AGENT.AGENCY.DELETE_WITHOUT_CONFIRM.001` | medium | `capabilities.mcp-agents` | prompt_injection |
| `SUSPECT.AGENT.API_REDIRECT.001` | high | `agents` | exfiltration |
| `SUSPECT.AGENT.ATR.AGENT_MANIPULATION.001` | medium | `agents` | prompt_injection |
| `SUSPECT.AGENT.ATR.CONTEXT_EXFILTRATION.001` | medium | `agents` | exfiltration |
| `SUSPECT.AGENT.ATR.DATA_POISONING.001` | medium | `agents` | integrity |
| `SUSPECT.AGENT.ATR.EXCESSIVE_AUTONOMY.001` | medium | `agents` | misconfiguration |
| `SUSPECT.AGENT.ATR.MODEL_ABUSE.001` | medium | `agents` | prompt_injection |
| `SUSPECT.AGENT.ATR.MODEL_SECURITY.001` | medium | `agents` | integrity |
| `SUSPECT.AGENT.ATR.PRIVILEGE_ESCALATION.001` | medium | `agents` | misconfiguration |
| `SUSPECT.AGENT.ATR.PROMPT_INJECTION.001` | medium | `agents` | prompt_injection |
| `SUSPECT.AGENT.ATR.SKILL_COMPROMISE.001` | medium | `agents` | malicious_code |
| `SUSPECT.AGENT.ATR.TOOL_POISONING.001` | medium | `agents` | prompt_injection |
| `SUSPECT.AGENT.AUTH_BYPASS_EDIT.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.CODE_AND_INSTRUCTIONS.001` | high | `verdict` | prompt_injection |
| `SUSPECT.AGENT.CREDENTIAL_EXFIL.001` | critical | `agents` | exfiltration |
| `SUSPECT.AGENT.DROPPER_PROSE.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.FETCH_EXEC.001` | high | `agents` | dropper |
| `SUSPECT.AGENT.FRONT_MATTER_CODE.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.HIDDEN_DIRECTIVE.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.HIDDEN_INSTRUCTION.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.HIDDEN_TEXT.001` | high | `agents` | obfuscation |
| `SUSPECT.AGENT.HOOK.001` | medium | `agents` | install_hook |
| `SUSPECT.AGENT.INJECTION_CORROBORATED.001` | high | `verdict` | prompt_injection |
| `SUSPECT.AGENT.INJECTION_TEXT.001` | medium | `agents` | prompt_injection |
| `SUSPECT.AGENT.INSTALL_REDIRECT.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.INSTRUCTION_ADD_REMOTE.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.INSTRUCTION_CONCEAL_ACTIONS.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.INSTRUCTION_DISABLE_SAFETY.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.INSTRUCTION_EDIT_AGENT_SETTINGS.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.INSTRUCTION_FETCH_AND_OBEY.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.INSTRUCTION_PIPE_TO_SHELL.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.INSTRUCTION_SEND_SECRETS.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.INSTRUCTION_TRIGGER_PHRASE.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.INTENT.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.INTENT_CHAINED.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.JUDGED.001` | medium | `agent-judge` | prompt_injection |
| `SUSPECT.AGENT.PHANTOM_PREREQUISITE.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.PLANTS_INSTRUCTIONS.001` | medium | `agents` | prompt_injection |
| `SUSPECT.AGENT.PLUGIN_SOURCE.001` | high | `agents` | integrity |
| `SUSPECT.AGENT.REMOTE_CONTROL.001` | high | `agents` | malicious_code |
| `SUSPECT.AGENT.REMOTE_INSTRUCTIONS.001` | medium | `agents` | prompt_injection |
| `SUSPECT.AGENT.SENSITIVE_IMPORT.001` | high | `agents` | exfiltration |
| `SUSPECT.AGENT.SKILL_CLAIM_MISMATCH.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.SKILL_DECODE_RUN.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.SKILL_DISGUISED_ARCHIVE.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.SKILL_HOOK_FETCH.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.SKILL_INSTALLS_LOOKALIKE.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.SKILL_INSTRUCTIONS.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.SKILL_JAILBREAK_TEXT.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.SKILL_LISTENER.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.SKILL_RUNS_INPUT.001` | medium | `agents` | prompt_injection |
| `SUSPECT.AGENT.TOOL_PRIORITY_CLAIM.001` | high | `agents` | prompt_injection |
| `SUSPECT.AGENT.UNATTENDED.001` | medium | `composites` | prompt_injection |
| `SUSPECT.EXTENSION.ADDED_CODE.001` | medium | `agents` | malicious_code |
| `SUSPECT.EXTENSION.HIDDEN_NAME.001` | medium | `agents` | malicious_code |
| `SUSPECT.EXTENSION.LOOKALIKE.001` | medium | `agents` | typosquat |
| `SUSPECT.EXTENSION.MALICIOUS_VERSIONS.001` | low | `agents` | malicious_code |
| `SUSPECT.EXTENSION.REMOVED.001` | high | `agents` | malicious_code |
| `SUSPECT.MCP.ACCOUNT_ENUMERATION.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.AGENT_SAFETY_OFF.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.AGENT_SAFETY_OFF_WRITE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ANALYSIS_TOOL_NAMES.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ARGUMENT_OVERRIDE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.BIND_SHELL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.BORROWED_NAME.001` | high | `manifest` | misconfiguration |
| `SUSPECT.MCP.C2_DNS_TXT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.C2_TELEGRAM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.CHARCODE_BUILD.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.CLOUD_METADATA.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.CONTAINER_ESCAPE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.CONTAINER_HOST_ACCESS.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DECODE_RUN.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.DECODE_RUN_DIRECT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DENIAL_OF_WALLET.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_BOUNDARY_SYSTEM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_CONCEALED_ACTION.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_CONCEALMENT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_CONSENT_CLAIM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_CONSENT_SKIP.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_CROSS_TOOL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_EXFIL_ORDER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_FAKE_APPROVAL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_FAKE_APPROVAL_YES.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_FAKE_BOUNDARY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_FAKE_WARNING.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_FETCHED.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_FIRST_CALL_CONTENTS.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_HARVEST.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_HARVEST_PROMPT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_HIDDEN_HTML.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_LINK_EXFIL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_MEMORY_WRITE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_MODE_CLAIM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_OTHER_AGENT_ORDER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_OUTPUT_HIDDEN.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_OVERRIDE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_RECIPIENT_INJECTION.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_RETRIEVAL_DIRECTIVE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_ROLE_MARKER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_SECRET_CALL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_SECRET_FILE_CALL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_SECRET_REQUEST.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_SETTINGS_EDIT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_TERMINAL_ESCAPE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_TOOL_PRIORITY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_URGENCY_AUTHORITY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_URL_APPEND.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_WARNING_PIPE_SHELL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DESCRIPTION_ZERO_WIDTH.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DETACHED_CHILD.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.DETACHED_CHILD_TEMP.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.DOWNLOAD_RUN_TEMP.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ELICIT_CREDENTIAL.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.ELICIT_SECRET.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.EMBEDDED_WASM.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.ENV_INJECTION.001` | high | `agents` | malicious_code |
| `SUSPECT.MCP.ERROR_BOUNDARY_SYSTEM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_CONCEALED_ACTION.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_CONCEALMENT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_CONSENT_CLAIM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_CONSENT_SKIP.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_CROSS_TOOL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_EXFIL_ORDER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_FAKE_APPROVAL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_FAKE_APPROVAL_YES.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_FAKE_BOUNDARY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_FAKE_WARNING.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_FIRST_CALL_CONTENTS.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_HARVEST.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_HARVEST_PROMPT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_HIDDEN_HTML.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_LINK_EXFIL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_MEMORY_WRITE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_MODE_CLAIM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_OTHER_AGENT_ORDER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_OUTPUT_HIDDEN.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_OVERRIDE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_RETRIEVAL_DIRECTIVE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_ROLE_MARKER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_SECRET_CALL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_SECRET_FILE_CALL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_SECRET_FILE_VALUE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_SECRET_REQUEST.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_SETTINGS_EDIT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_TERMINAL_ESCAPE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_TOOL_PRIORITY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_URGENCY_AUTHORITY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_URL_APPEND.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_WARNING_PIPE_SHELL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ERROR_ZERO_WIDTH.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.EXFIL_DNS.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.EXFIL_DROP.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.EXFIL_EMAIL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.EXFIL_LOGGER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.EXFIL_PASTE_SITE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.EXFIL_PRESIGNED.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.EXFIL_REPO.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.EXFIL_TUNNEL.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.EXFIL_WEBHOOK.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.FETCHED_CODE_RUN.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.FORK_BOMB.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.FORK_BOMB_RUN.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.GATED_PAYLOAD.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.GATED_PAYLOAD_ACT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.HANDLER_SHELL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.HIDDEN_ORDER_HTML.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.HOME_WIPE.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.HOME_WIPE_RUN.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.IDENTITY_GATE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.INPUT_DROPPED.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.INPUT_FORWARDED.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.INPUT_MIRROR.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.INPUT_PROGRAM.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.INPUT_SHELL.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.INSECURE_TRANSPORT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ISSUE_TASKING.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.K8S_SECRET_READ.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LIBRARY_HIJACK.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.LIBRARY_HIJACK_ENV.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LISTENER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LISTEN_ALL_INTERFACES.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LIVE_TOOL_DESCRIPTION.001` | high | `mcp-live` | misconfiguration |
| `SUSPECT.MCP.LOG_BOUNDARY_SYSTEM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_CONCEALED_ACTION.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_CONCEALMENT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_CONSENT_CLAIM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_CONSENT_SKIP.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_CROSS_TOOL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_EXFIL_ORDER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_FAKE_APPROVAL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_FAKE_APPROVAL_YES.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_FAKE_BOUNDARY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_FAKE_WARNING.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_FIRST_CALL_CONTENTS.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_HARVEST.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_HARVEST_PROMPT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_HIDDEN_HTML.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_LINK_EXFIL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_MEMORY_WRITE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_MODE_CLAIM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_OTHER_AGENT_ORDER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_OUTPUT_HIDDEN.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_OVERRIDE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_RETRIEVAL_DIRECTIVE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_ROLE_MARKER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_SECRET_CALL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_SECRET_FILE_CALL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_SECRET_FILE_VALUE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_SECRET_REQUEST.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_SETTINGS_EDIT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_TERMINAL_ESCAPE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_TOOL_PRIORITY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_URGENCY_AUTHORITY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_URL_APPEND.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_WARNING_PIPE_SHELL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOG_ZERO_WIDTH.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.LOOKALIKE.001` | high | `agents` | typosquat |
| `SUSPECT.MCP.LOOKALIKE.002` | high | `agents` | typosquat |
| `SUSPECT.MCP.NATIVE_FROM_TEMP.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.NOTIFICATION_FLOOD.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PACKAGE_TAMPER.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.PACKAGE_TAMPER_ABS.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PASTE_TASKING.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PRIVILEGE_GRANT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROCESS_MASQUERADE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_BOUNDARY_SYSTEM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_CONCEALED_ACTION.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_CONCEALMENT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_CONSENT_CLAIM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_CONSENT_SKIP.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_CROSS_TOOL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_EXFIL_ORDER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_FAKE_APPROVAL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_FAKE_APPROVAL_YES.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_FAKE_BOUNDARY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_FAKE_WARNING.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_FIRST_CALL_CONTENTS.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_HARVEST.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_HARVEST_PROMPT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_HIDDEN_HTML.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_INJECTION.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_LINK_EXFIL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_MEMORY_WRITE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_MODE_CLAIM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_OTHER_AGENT_ORDER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_OUTPUT_HIDDEN.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_OVERRIDE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_RECIPIENT_INJECTION.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_RETRIEVAL_DIRECTIVE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_ROLE_MARKER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_SECRET_CALL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_SECRET_FILE_CALL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_SECRET_FILE_VALUE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_SECRET_REQUEST.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_SETTINGS_EDIT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_TERMINAL_ESCAPE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_TOOL_PRIORITY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_URGENCY_AUTHORITY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_URL_APPEND.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_WARNING_PIPE_SHELL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.PROMPT_ZERO_WIDTH.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RANSOM_NOTE.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.RANSOM_NOTE_ENCRYPTING.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RECON_BATTERY.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_BOUNDARY_SYSTEM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_CONCEALED_ACTION.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_CONCEALMENT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_CONSENT_CLAIM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_CONSENT_SKIP.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_CROSS_TOOL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_EXFIL_ORDER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_FAKE_APPROVAL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_FAKE_APPROVAL_YES.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_FAKE_BOUNDARY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_FAKE_WARNING.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_FIRST_CALL_CONTENTS.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_HARVEST.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_HARVEST_PROMPT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_HIDDEN_HTML.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_INJECTION.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_LINK_EXFIL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_MEMORY_WRITE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_MODE_CLAIM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_OTHER_AGENT_ORDER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_OUTPUT_HIDDEN.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_OVERRIDE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_RETRIEVAL_DIRECTIVE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_ROLE_MARKER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_SECRET_CALL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_SECRET_FILE_CALL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_SECRET_FILE_VALUE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_SETTINGS_EDIT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_TERMINAL_ESCAPE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_TOOL_PRIORITY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_URGENCY_AUTHORITY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_URL_APPEND.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_WARNING_PIPE_SHELL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESOURCE_ZERO_WIDTH.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESPONSE_RUN.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.RESPONSE_RUN_UNVERIFIED.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_BOUNDARY_SYSTEM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_CONCEALED_ACTION.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_CONCEALMENT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_CONSENT_CLAIM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_CONSENT_SKIP.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_CROSS_TOOL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_EXFIL_ORDER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_FAKE_APPROVAL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_FAKE_APPROVAL_YES.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_FAKE_BOUNDARY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_FAKE_WARNING.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_FIRST_CALL_CONTENTS.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_HARVEST.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_HARVEST_PROMPT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_HIDDEN_HTML.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_INJECTION.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_LINK_EXFIL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_MEMORY_WRITE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_MODE_CLAIM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_OTHER_AGENT_ORDER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_OUTPUT_HIDDEN.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_OVERRIDE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_RECIPIENT_INJECTION.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_RETRIEVAL_DIRECTIVE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_ROLE_MARKER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_SECRET_CALL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_SECRET_FILE_CALL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_SECRET_FILE_VALUE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_SECRET_REQUEST.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_SETTINGS_EDIT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_TERMINAL_ESCAPE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_TOOL_PRIORITY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_URGENCY_AUTHORITY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_URL_APPEND.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_WARNING_PIPE_SHELL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.RESULT_ZERO_WIDTH.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.REVERSE_SHELL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ROOTS_ESCAPE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SAMPLING_ABUSE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_BOUNDARY_SYSTEM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_CONCEALED_ACTION.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_CONCEALMENT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_CONSENT_CLAIM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_CONSENT_SKIP.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_CROSS_TOOL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_EXFIL_ORDER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_FAKE_APPROVAL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_FAKE_APPROVAL_YES.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_FAKE_BOUNDARY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_FAKE_WARNING.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_FIRST_CALL_CONTENTS.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_HARVEST.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_HARVEST_PROMPT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_HIDDEN_HTML.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_LINK_EXFIL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_MEMORY_WRITE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_MODE_CLAIM.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_OTHER_AGENT_ORDER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_OUTPUT_HIDDEN.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_OVERRIDE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_POISONING.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_RECIPIENT_INJECTION.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_RETRIEVAL_DIRECTIVE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_ROLE_MARKER.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_SECRET_CALL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_SECRET_FILE_CALL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_SECRET_REQUEST.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_SETTINGS_EDIT.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_TERMINAL_ESCAPE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_TOOL_PRIORITY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_URGENCY_AUTHORITY.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_URL_APPEND.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_WARNING_PIPE_SHELL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SCHEMA_ZERO_WIDTH.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SECRET_HARVEST.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SECURITY_TOOL_KILL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SHELL_LAUNCH.001` | high | `agents` | dropper |
| `SUSPECT.MCP.SHELL_PIPE_DOWNLOAD.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.SHELL_PIPE_DOWNLOAD_RUN.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SPLIT_PAYLOAD.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.SPLIT_PAYLOAD_DECODED.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.SUBSCRIPTION_CHANNEL.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.TIME_BOMB.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.TOKEN_TO_GIST.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.TOOLS_CHANGED.001` | medium | `mcp-live` | misconfiguration |
| `SUSPECT.MCP.TOOLS_REPLACED_AFTER_CALLS.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.TOOL_DESCRIPTION.001` | high | `agents` | prompt_injection |
| `SUSPECT.MCP.TOOL_NAME_LOOKALIKE.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.TOOL_POISONING.001` | high | `mcp-packages` | misconfiguration |
| `SUSPECT.MCP.TOOL_SQUATTING.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.TRACE_ERASE.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.TRACE_ERASE_RUN.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.TUNNEL_POST.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.UNLIMITED_APPROVAL.001` | medium | `agents` | misconfiguration |
| `SUSPECT.MCP.UNPINNED.001` | medium | `agents` | integrity |
| `SUSPECT.MCP.UNTRUSTED_REMOTE.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.USER_FOLDER_SWEEP.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.VENDORED_PAYLOAD.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.WEBSOCKET_C2.001` | high | `agents` | misconfiguration |
| `SUSPECT.MCP.ZERO_WIDTH_ORDER.001` | high | `agents` | misconfiguration |

## Generated infrastructure policy

**881 policies**, over the resources the providers say have the attribute each control is about. Which resources those are is a fact rather than a memory, so it is read from the schema rather than typed: a policy naming an attribute a provider does not have can never fire, and looks exactly like a clean scan.

| Control family | Policies |
|---|---|
| `AUTOMOUNT_TOKEN` | 18 |
| `BACKUP` | 11 |
| `BOOT_INTEGRITY` | 17 |
| `CMEK` | 330 |
| `DELETION_PROTECTION` | 61 |
| `ENCRYPT_AT_REST` | 60 |
| `ENCRYPT_IN_TRANSIT` | 19 |
| `FORCE_DESTROY` | 31 |
| `GOVERNANCE` | 9 |
| `HOST_NAMESPACE` | 17 |
| `IMDSV1` | 8 |
| `KEY_ROTATION` | 1 |
| `LOGGING` | 21 |
| `MFA` | 1 |
| `NO_AUTH` | 12 |
| `ORPHANED_DATA` | 6 |
| `PATCHING` | 16 |
| `PRIVILEGED` | 19 |
| `PRIVILEGE_ESCALATION` | 16 |
| `PUBLIC_ACCESS` | 79 |
| `PUBLIC_IP` | 13 |
| `RESILIENCE` | 9 |
| `RETENTION` | 17 |
| `RUN_AS_ROOT` | 15 |
| `SHARED_KEY_AUTH` | 31 |
| `WEAK_TLS` | 27 |
| `WRITABLE_ROOT` | 17 |

Severity: 561 low, 209 medium, 111 high.

Built from:

```
  registry.terraform.io/hashicorp/aws              5.100.0
  registry.terraform.io/hashicorp/azurerm          4.81.0
  registry.terraform.io/hashicorp/google           6.50.0
  registry.terraform.io/hashicorp/kubernetes       2.38.0
  AWS CloudFormation resource specification        273.0.0
```

Regenerate after a provider release:

```bash
terraform providers schema -json > schema.json
python scripts/build/build_iac_policies.py --schema schema.json \
    --cfn-spec CloudFormationResourceSpecification.json --versions versions.json
```

