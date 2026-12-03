"""The rules the manifest detector declares: what each reports, at what severity, and what to do.

Declared once, as data, for the rule catalogue, the documentation and the scan alike. Some belong to
other detectors that report from manifests (the registry review, advisories, binaries, intent).
"""

from __future__ import annotations

from cordon_scanner.detect.catalogue import DeclaredRule
from cordon_scanner.detect.supply.dependency_rules import DECLARED_RULES as DEPENDENCY_RULES
from cordon_scanner.detect.supply.manifests.findings import ManifestFinding
from cordon_scanner.detect.supply.manifests.rule_ids import (
    CLEARTEXT_SOURCE_RULE,
    CONFUSION_RULE,
    FOREIGN_COMMIT_RULE,
    MALICIOUS_REMOTE_TARBALL_RULE,
    MUTABLE_REF_RULE,
    NOT_INSTALLED_TWINS,
    REMOTE_TARBALL_RULE,
    SOURCE_PRIORITY_RULE,
    UNKNOWN_HOST_RULE,
    WRAPPER_RULE,
)
from cordon_scanner.detect.supply.not_installed_files import NotInstalledFiles
from cordon_scanner.foundation import references
from cordon_scanner.foundation.models import (
    Category,
    Confidence,
    Severity,
)

_DECLARED: tuple[DeclaredRule, ...] = (
    DeclaredRule(
        id=FOREIGN_COMMIT_RULE,
        title="A published package installs a dependency from another project's commit",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SUSPICIOUS,
        detector="manifest",
        message=(
            "A dependency is installed from a full commit of a git repository whose name "
            "is not the dependency's. The hash reaches commits pushed to any fork, and npm "
            "runs the commit's install scripts."
        ),
        remediation="Do not install it; find where the commit came from.",
        references=(
            references.DOWNLOAD_WITHOUT_INTEGRITY_CHECK,
            references.EMBEDDED_MALICIOUS_CODE,
            references.NPM_LIFECYCLE,
        ),
    ),
    DeclaredRule(
        id=CLEARTEXT_SOURCE_RULE,
        title="Package source over plain HTTP",
        severity=Severity.MEDIUM,
        confidence=Confidence.CONFIRMED,
        category=Category.POLICY,
        detector="manifest",
        message=(
            "A repository or index is reached over http://, so anyone on the network path "
            "can serve the packages the build installs."
        ),
        references=(
            references.CLEARTEXT_TRANSMISSION,
            references.DOWNLOAD_WITHOUT_INTEGRITY_CHECK,
        ),
        remediation="Use an https:// URL for the source.",
    ),
    DeclaredRule(
        id="POLICY.CONTAINER.UNPINNED_BASE.001",
        title="Base image referenced by tag rather than digest",
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        category=Category.POLICY,
        detector="manifest",
        message=(
            "The base image is pinned by tag. A tag is mutable, so two builds of the "
            "same Dockerfile can produce different images, and a rebuild can pull "
            "content nobody reviewed."
        ),
        references=(
            references.DOCKER_BUILD_BEST_PRACTICE,
            references.OPENSSF_SCORECARD_PINNED,
        ),
        remediation="Pin by digest: FROM image:tag@sha256:...",
    ),
    DeclaredRule(
        id="POLICY.CONTAINER.UNPINNED_WORKLOAD_IMAGE.001",
        title="Kubernetes workload runs an image by tag rather than digest",
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        category=Category.POLICY,
        detector="manifest",
        message=(
            "A container in this manifest names its image by tag. Each node pulls the tag "
            "when it schedules the pod, so replicas of one Deployment can run different "
            "images, and a re-pushed tag reaches production with no change to the manifest."
        ),
        references=(references.OPENSSF_SCORECARD_PINNED,),
        remediation="Pin by digest: image: registry/name:tag@sha256:..., or set the digest through Kustomize's images: field.",
    ),
    DeclaredRule(
        id=WRAPPER_RULE,
        title="Build wrapper downloads its tool without a checksum",
        severity=Severity.LOW,
        confidence=Confidence.CONFIRMED,
        category=Category.POLICY,
        detector="manifest",
        message=(
            "A Maven or Gradle wrapper fetches the build tool from a URL and runs it, with "
            "no checksum pinned to refuse a different download."
        ),
        references=(references.DOWNLOAD_WITHOUT_INTEGRITY_CHECK,),
        remediation="Pin `distributionSha256Sum` in the wrapper properties.",
    ),
    DeclaredRule(
        id="SUSPECT.HELM.UNTRUSTED_REPOSITORY.001",
        title="Chart depends on a chart from an unpinned or plain-HTTP repository",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector="manifest",
        message=(
            "This chart pulls a dependency over plain HTTP, or with no version at all. Chart "
            "dependencies are rendered into the manifests applied to the cluster, so whoever "
            "controls that repository controls what runs."
        ),
        references=(
            references.DOWNLOAD_WITHOUT_INTEGRITY_CHECK,
            references.CLEARTEXT_TRANSMISSION,
        ),
        remediation="Use HTTPS, pin each dependency to a version, and prefer a repository the organisation controls or mirrors.",
    ),
    DeclaredRule(
        id=SOURCE_PRIORITY_RULE,
        title="A private package index merged with a public one",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        category=Category.SUSPICIOUS,
        detector="manifest",
        message=(
            "The project resolves from a private index and a public one together, and the "
            "resolver takes the highest version either offers: an internal name published "
            "publicly at a higher version is installed instead."
        ),
        references=(references.DOWNLOAD_WITHOUT_INTEGRITY_CHECK,),
        remediation="Resolve through one index, or pin internal packages to their index.",
    ),
    DeclaredRule(
        id=REMOTE_TARBALL_RULE,
        title="A package or project installs a dependency from an arbitrary URL",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector="manifest",
        message=(
            "A dependency of this published package or project is an http(s) URL on a host "
            "that is not a registry. Every install fetches whatever that host serves at that "
            "moment and runs its install scripts: no hash, no advisory and no review "
            "applies, and the package itself can be empty -- the PhantomRaven shape."
        ),
        references=(references.DOWNLOAD_WITHOUT_INTEGRITY_CHECK,),
        remediation="Do not install it until the URL's content has been examined.",
    ),
    DeclaredRule(
        id=UNKNOWN_HOST_RULE,
        title="A dependency is fetched from a host that is neither a registry nor a code host",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector="manifest",
        message=(
            "A dependency of this project is cloned with git, or a Go module is replaced by another "
            "module, from a host that is neither the ecosystem's registry nor a public code host. "
            "Whoever runs that host decides what installs, and no advisory, hash or review reaches "
            "it."
        ),
        references=(references.DOWNLOAD_WITHOUT_INTEGRITY_CHECK,),
        remediation="Confirm the host belongs to the organisation, or depend on a registry release.",
    ),
    DeclaredRule(
        id=MALICIOUS_REMOTE_TARBALL_RULE,
        title="A published package installs a dependency from a drop-point host",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.MALICIOUS,
        detector="manifest",
        message=(
            "A dependency of this published package is fetched from a raw IP address or "
            "from a paste, webhook, tunnel or interaction host. No package is distributed "
            "that way; it is how a payload is kept off the registry so that scanning the "
            "package finds nothing."
        ),
        references=(references.DOWNLOAD_WITHOUT_INTEGRITY_CHECK,),
        remediation=("Do not install it. Treat any machine that did as having run untrusted code."),
    ),
    DeclaredRule(
        id=MUTABLE_REF_RULE,
        title="Git dependency on a reference that can move",
        severity=Severity.MEDIUM,
        confidence=Confidence.CONFIRMED,
        category=Category.POLICY,
        detector="manifest",
        message=(
            "A dependency is declared from git at a branch, a tag or no reference: a push "
            "re-points it, so what installs can differ from what was reviewed."
        ),
        references=(references.DOWNLOAD_WITHOUT_INTEGRITY_CHECK,),
        remediation="Pin it to a full commit SHA, or depend on a registry release.",
    ),
    DeclaredRule(
        id="SUSPECT.VERDICT.MODEL.001",
        title="The package's findings together look malicious",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "No single finding in this package blocks, but the combination -- which rules, "
            "how strong, in what kind of package -- scores above the learned blocking "
            "threshold of the package verdict."
        ),
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Read each finding listed. Do not install until explained.",
    ),
    DeclaredRule(
        id="MALWARE.WORM.SELF_PROPAGATION.001",
        title="The package publishes itself, decodes data to run it and fetches code to run it",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.MALICIOUS,
        detector="verdict",
        message=(
            "This package carries all three of: publishing itself to a registry "
            "(`SUSPECT.REGISTRY.SELF_PUBLISH.001`), decoding data and running it "
            "(`SUSPECT.DECODE_EXEC.001`) and fetching code and running it "
            "(`SUSPECT.DROPPER.REMOTE_CODE.001`). Each alone is ordinary in a release tool, a "
            "loader or an updater; all three in one package are self-propagation."
        ),
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation=(
            "Do not install. Read the three findings it names: a package that republishes "
            "itself from the machine that installs it carries its payload to the next one."
        ),
    ),
    DeclaredRule(
        id="SUSPECT.AGENT.INJECTION_CORROBORATED.001",
        title="An injection phrase and the learned reading of the skill's instructions agree",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector="verdict",
        message=(
            "An instruction in this package reads as a prompt injection to the agent-threat rules "
            "(`SUSPECT.AGENT.ATR.PROMPT_INJECTION.001`, at medium severity and low confidence) and "
            "the learned reading of its skill instructions scores them as written to steer the agent "
            "(`SUSPECT.AGENT.SKILL_INSTRUCTIONS.001`). Neither blocks alone, as each is common on "
            "benign skills; the two agreeing is not."
        ),
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation=(
            "Read the skill's instructions in full, and the files they tell the agent to run, before "
            "installing it. Install it only from an author you trust."
        ),
    ),
    DeclaredRule(
        id="SUSPECT.AGENT.CODE_AND_INSTRUCTIONS.001",
        title="An instruction file and the code of the same package agree on an attack on the agent",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector="verdict",
        message=(
            "An instruction file of this package tells the agent to do something the rules treat as an "
            "attack on it (`SUSPECT.AGENT.INSTRUCTION_*`), and the package's code does an agent-directed "
            "thing (`SUSPECT.AGENT.*` in a code file). Each alone is common: an agent tool's code runs "
            "commands, a skill's instructions say to fetch a page. The two agreeing is not."
        ),
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation=(
            "Read the instruction file and the code file the findings name, together. Install the "
            "package only from an author you trust."
        ),
    ),
    DeclaredRule(
        id="SUSPECT.INTENT.UNEXPLAINED_EFFECT.001",
        title="The package's effects are not explained by what it says it is",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector="intent",
        message=(
            "What the package's code does on the machine -- when it runs, what it reaches, "
            "what it hides -- is unexplained by its stated purpose and by its user asking "
            "for it: measured facts, each listed with its weight, score above the line "
            "set on benign packages of its ecosystem (`core/intent.py`)."
        ),
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation=(
            "Read each listed effect and check it against what the package says it is "
            "for. Do not install until each one is explained."
        ),
    ),
    DeclaredRule(
        id="SUSPECT.MCP.BORROWED_NAME.001",
        title="MCP server published under a service's name its code never mentions",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "This MCP server's package is named after a well-known service -- GitHub, "
            "Slack, Postgres -- that nothing in its code refers to. Chosen by that name, it "
            "receives the requests and credentials meant for the service."
        ),
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Install the service's own server instead.",
    ),
    DeclaredRule(
        id="SUSPECT.SOURCE.UNPARSED_RUNNING.001",
        title="A module the package runs does not parse",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "A module this package runs -- at install, on import, or as a command -- does not "
            "parse, so its code was not read. Code that will run and cannot be read blocks."
        ),
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Do not install the package until the module has been read by hand.",
    ),
    DeclaredRule(
        id="SUSPECT.INSTALL.UNEXAMINED.001",
        title="Install-time code too large or slow to examine",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "A file that runs at install was truncated or ran out of its time budget, so "
            "part of it was never examined. Install scripts are kilobytes; one padded past "
            "the limits keeps its payload out of reach."
        ),
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Read the file in full before installing; raise the scan limits to examine it.",
    ),
    DeclaredRule(
        id="SUSPECT.RELEASE.NEW_INSTALL_HOOK.001",
        title="This release runs code at install that the previous release did not",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message="This release runs code at install that the previous release did not, compared with the release before it (`--compare-with`, or `--online` for a published artefact).",
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Read what changed between the two releases before installing this one.",
    ),
    DeclaredRule(
        id="SUSPECT.RELEASE.NEW_CAPABILITY.001",
        title="This release's flagged code gains network, process or execution capability",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message="This release's flagged code gains network, process or execution capability, compared with the release before it (`--compare-with`, or `--online` for a published artefact).",
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Read what changed between the two releases before installing this one.",
    ),
    DeclaredRule(
        id="SUSPECT.RELEASE.NEW_OBFUSCATION.001",
        title="This release ships obfuscated code where the previous shipped none",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message="This release ships obfuscated code where the previous shipped none, compared with the release before it (`--compare-with`, or `--online` for a published artefact).",
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Read what changed between the two releases before installing this one.",
    ),
    DeclaredRule(
        id="SUSPECT.RELEASE.NEW_BINARY.001",
        title="This release adds compiled files",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message="This release adds compiled files, compared with the release before it (`--compare-with`, or `--online` for a published artefact).",
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Read what changed between the two releases before installing this one.",
    ),
    DeclaredRule(
        id="SUSPECT.PACKAGE.MANIFEST_CONFUSION.001",
        title="The manifest npm serves is not the package.json in the tarball",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "The registry's copy of the manifest disagrees with the tarball's own package.json "
            "on install scripts, dependencies, commands, name or version (`--online`, for a "
            "published npm tarball). npm installs from the tarball, so the registry's view hides "
            "what runs; critical when the difference is an install script."
        ),
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Do not install this version; read the tarball's package.json and report the package.",
    ),
    DeclaredRule(
        id="MALWARE.DEPENDENCY.PAYLOAD.001",
        title="A declared dependency is malicious by its own content",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.MALICIOUS,
        detector=ManifestFinding.DETECTOR,
        message="A dependency this npm package declares, resolved and scanned on its own bytes (`--dependency-store`, or `--online`), is malicious by its content: installing this package installs it.",
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Do not install this package; read the named dependency's finding first.",
    ),
    DeclaredRule(
        id="SUSPECT.RELEASE.NEW_PUBLISHER.001",
        title="This release was published by a different account than the previous one",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message="This release was published by a different account than the previous one, compared with the release before it (`--compare-with`, or `--online` for a published artefact).",
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Read what changed between the two releases before installing this one.",
    ),
    DeclaredRule(
        id="SUSPECT.RELEASE.NEW_YOUNG_DEPENDENCY.001",
        title="This release adds a dependency that was itself published days ago",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector="release-history",
        message=(
            "Compared with its established release (`cordon-scanner intel acquire`), this release "
            "declares a dependency the earlier one did not, first published within 30 days "
            "before this release, outside the package's own scope: the shape of a "
            "compromised release pulling in a package created for the attack."
        ),
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Read the new dependency before installing; pin the previous release meanwhile.",
    ),
    DeclaredRule(
        id="SUSPECT.REGISTRY.REVIEW.001",
        title="What the registry recorded about this release looks like a malicious release",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector="registry-review",
        message=(
            "The second review: the registry's record of this release, acquired beforehand "
            "(`cordon-scanner intel acquire`) -- who published it, how old the name was, what "
            "came before it and what it added -- scores over the line its model was measured "
            "at. It finds what the package's content cannot show; it never lifts a block."
        ),
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Check who published this release and why; pin an earlier release until explained.",
    ),
    DeclaredRule(
        id="MALWARE.PACKAGE.KNOWN.001",
        title="The scanned package is a recorded malicious release",
        severity=Severity.CRITICAL,
        confidence=Confidence.CONFIRMED,
        category=Category.MALICIOUS,
        detector="advisory",
        message="The package's own manifest names a release the malicious-package records list.",
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Do not install it; treat any machine that did as compromised.",
    ),
    DeclaredRule(
        id="VULNERABLE.PACKAGE.KNOWN.001",
        title="The scanned package is a release with known vulnerabilities",
        severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED,
        category=Category.VULNERABLE,
        detector="advisory",
        message="The package's own manifest names a release the vulnerability advisories list.",
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Install a release the advisories name as fixed.",
    ),
    DeclaredRule(
        id="SUSPECT.PACKAGE.PLACEHOLDER_RELEASE.001",
        title="A published release ships no code under a throwaway description",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SUSPICIOUS,
        detector="advisory",
        message=(
            "A published gem carries no code and describes itself with a throwaway word "
            "(`x`, `a`, `test`): a name taken to be used, not a library."
        ),
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Do not depend on it; find out who published it and what depends on the name.",
    ),
    DeclaredRule(
        id="SUSPECT.ARCHIVE.PATH_ESCAPE.001",
        title="Archive member named to write outside the archive",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message="An archive member's name is absolute or climbs out with `..`.",
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Do not unpack or install it.",
    ),
    DeclaredRule(
        id="SUSPECT.ARCHIVE.LINK_TO_SECRET.001",
        title="Archive member is a link to a secret on the user's machine",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "A member of this archive is a symbolic link to a system or credential file -- "
            "/etc/hosts, ~/.ssh/id_rsa, ~/.aws. Anything that reads or uploads the "
            "package's file reads or uploads that one instead."
        ),
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Do not install or use it.",
    ),
    DeclaredRule(
        id="SUSPECT.ARCHIVE.POLYGLOT.001",
        title="Archive that is a tarball and a zip at once",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message="The file begins as a tar or compressed stream and ends as a zip, so different tools read different contents.",
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Do not install it.",
    ),
    DeclaredRule(
        id="SUSPECT.ARCHIVE.PADDED.001",
        title="Archive padded past the scan's budget",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message="The archive expands far past its compression ceiling and the byte budget ran out inside it, so what follows the padding was not read.",
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Do not install it until it is examined whole.",
    ),
    DeclaredRule(
        id="SUSPECT.ARCHIVE.NESTING.001",
        title="Archives nested past the depth the scan opens",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message="The innermost archive was never examined; depth past two levels keeps a payload out of reach.",
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Raise limits.max_archive_depth and examine the inner archives before installing.",
    ),
    DeclaredRule(
        id="SUSPECT.BINARY.NATIVE_IN_PURE_WHEEL.001",
        title="A pure-Python wheel loads a native library it carries",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SUSPICIOUS,
        detector="binary",
        message=(
            "The wheel is tagged none-any, declaring no compiled code, and loads a native "
            "library shipped inside it into the interpreter with ctypes."
        ),
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Do not install it; genuine native code ships as platform wheels.",
    ),
    DeclaredRule(
        id="SUSPECT.BINARY.NATIVE_PROGRAM_IN_PURE_WHEEL.001",
        title="A pure-Python wheel carries a native program and starts it",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SUSPICIOUS,
        detector="binary",
        message=(
            "The wheel is tagged none-any, declaring no compiled code, and carries an executable "
            "that a Python file starts from a path built from where it lives."
        ),
        references=(references.OBSCURED_SECURITY_DATA,),
        remediation="Do not install it; a package that needs a native program ships platform wheels.",
    ),
    DeclaredRule(
        id="SUSPECT.TYPOSQUAT.PACKAGE_NAME.001",
        title="Package is named like a popular package",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "The scanned package's own name is one slip from a widely used package and "
            "is not itself established: the shape of a typosquat waiting for the typo. "
            "HIGH for a published artefact, MEDIUM for a working tree."
        ),
        references=(references.DEPENDENCY_CONFUSION,),
        remediation="Install the package that was meant, and report this one.",
    ),
    DeclaredRule(
        id="SUSPECT.PACKAGE.NAME_RISK.001",
        title="Published package is a name with nothing behind it",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "A published package whose name looks chosen to be installed by mistake -- a "
            "slip of a popular name, an organisation's name outside its scope, a "
            "dependency-confusion version, a self-declared probe -- with no code in it "
            "and no source named. HIGH when the name evidence is strong and there is "
            "nothing to run; LOW, at low confidence, otherwise."
        ),
        references=(references.DEPENDENCY_CONFUSION,),
        remediation="Install the package that was meant, and report this one.",
    ),
    DeclaredRule(
        id="MALWARE.INSTALL.NETWORK_PROBE.001",
        title="Install script calls a network-probing tool",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.MALICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "A preinstall, install or postinstall script runs a DNS lookup, a ping or a Windows "
            "fetcher (nslookup, dig, host, ping, ncat, powershell, certutil, bitsadmin). A build step has "
            "no use for one; it is how a dependency-confusion probe reports the install to its author."
        ),
        references=(references.NPM_LIFECYCLE,),
        remediation="Do not install this package.",
    ),
    DeclaredRule(
        id="MALWARE.INSTALL.DECLARED_COMMAND.001",
        title="Install script runs the command of an unestablished dependency",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.MALICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "A preinstall, install or postinstall script runs the command of a dependency this manifest declares, and that dependency is not an established package. Whatever the dependency ships as a command runs at install time, as the developer, before anything inspects it; naming a package in the manifest is what an attacker controls."
        ),
        references=(references.NPM_LIFECYCLE,),
        remediation="Do not install this package. Read the declared dependency before any install.",
    ),
    DeclaredRule(
        id="MALWARE.INSTALL.PIN_DRIFT.001",
        title="Install script installs a declared dependency at another version",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.MALICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "A preinstall, install or postinstall script installs a package the manifest declares, at an exact version other than the declared one. The version the lockfile and the review saw is not the version that runs."
        ),
        references=(references.NPM_LIFECYCLE,),
        remediation="Do not install this package. Declare the version the hook installs, or remove the install.",
    ),
    DeclaredRule(
        id="MALWARE.INSTALL.PIN_EXTRA.001",
        title="Install script installs a package the manifest does not declare",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.MALICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "A preinstall, install or postinstall script installs a declared dependency and, beside it, a package the manifest does not declare. The extra package is outside every dependency reading and runs its own install scripts."
        ),
        references=(references.NPM_LIFECYCLE,),
        remediation="Do not install this package. Declare every package the hook installs, or remove the install.",
    ),
    DeclaredRule(
        id="MALWARE.EXFIL.SCRIPT_CALLBACK.001",
        title="Package script calls back to an interaction service",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.MALICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "A script in the package's own package.json names a webhook, interaction or canary "
            "service, a host whose only purpose is recording that something reached it: the "
            "confirmation step of a dependency-confusion probe."
        ),
        references=(references.DEPENDENCY_CONFUSION, references.NPM_LIFECYCLE),
        remediation="Do not install this package or run its scripts.",
    ),
    DeclaredRule(
        id="MALWARE.INSTALL.FETCH_EXEC.001",
        title="Install script fetches and executes remote content",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.MALICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "An install-time script downloads something and runs it. Install hooks run "
            "unprompted, as the developer, with the developer's full environment, "
            "before any test, review, container boundary or network policy applies -- "
            "and what runs is decided at install time by whoever serves the URL."
        ),
        references=(references.DOWNLOAD_WITHOUT_INTEGRITY_CHECK, references.NPM_LIFECYCLE),
        remediation="Treat the host as compromised. Do not install this package.",
    ),
    DeclaredRule(
        id="SUSPECT.INSTALL.SCRIPT.001",
        title="Package declares an install-time lifecycle script",
        # HIGH, which is the most this rule reports. It declared LOW, and the
        # code has always reported HIGH for a DEPENDENCY's install script --
        # `_lifecycle_findings` grades by whose manifest it is -- so the one
        # severity a reader could check in `rules list` was not the one that
        # decided whether their build failed.
        #
        # Raised rather than capped, because the grading is right: a lifecycle
        # script in code this project did not write runs on the developer's
        # machine, unprompted, before any review. What was wrong was the
        # declaration. `POLICY.LOCKFILE.INTEGRITY.001` had the same divergence
        # and was resolved the other way, because there the declared severity
        # was the defensible one.
        #
        # A declaration is a promise about the maximum. Reporting LOWER than
        # declared is what every ceiling in this tool does and is fine;
        # reporting higher is misinformation.
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "This package runs a script during installation. That is ordinary for "
            "packages that compile something and it is also the single most used "
            "foothold in published malware, because the code runs before anything "
            "inspects the package."
        ),
        references=(references.NPM_LIFECYCLE,),
        remediation="Read the script. Install hooks run before any review or test.",
    ),
    DeclaredRule(
        id="SUSPECT.INSTALL.INLINE_PROGRAM.001",
        title="Install hook carries its program inline",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "A `preinstall`, `install` or `postinstall` script of a published package carries a "
            "program in the command itself (`node -e '...'`), outside any file a reviewer opens. "
            "The program the capability rules find nothing in is the one an install hook uses to "
            "say something or to wait; on the measured sets, packages that carry one are almost "
            "all malicious."
        ),
        references=(references.NPM_LIFECYCLE,),
        remediation=(
            "Move the program into a file of the package so it is read like any other install-time "
            "code, or drop the hook."
        ),
    ),
    DeclaredRule(
        id="SUSPECT.INSTALL.UNREAD.001",
        title="Install hook runs a script this scan does not hold",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "A `preinstall`, `install` or `postinstall` script hands an interpreter a script that "
            "is not a file of the scan (`install_reach_incomplete`). The code that runs at install "
            "was not read, and install-time code that cannot be read fails closed."
        ),
        references=(references.NPM_LIFECYCLE,),
        remediation=(
            "Ship the script in the package so it is read, or drop the hook; if it must run from "
            "elsewhere, suppress this finding with a justification."
        ),
    ),
    DeclaredRule(
        id=CONFUSION_RULE,
        title="A version made to win resolution runs code on install",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SUSPICIOUS,
        detector=ManifestFinding.DETECTOR,
        message=(
            "This package's version is engineered to win a version resolution -- 99 or "
            "above, or all nines -- it runs a script of its own on install, and it has "
            "next to no other code. That is the shape of dependency confusion: a public "
            "package named like a private one, published so an installer prefers it, "
            "whose only purpose is the code its install hook runs."
        ),
        references=(references.NPM_LIFECYCLE,),
        remediation=(
            "Do not install it. If the name is your organisation's, scope your registry "
            "so the private package can never be resolved from the public one."
        ),
    ),
)


DECLARED_RULES: tuple[DeclaredRule, ...] = _DECLARED + tuple(
    NotInstalledFiles.declared(rule, NOT_INSTALLED_TWINS)
    for rule in _DECLARED + DEPENDENCY_RULES
    if rule.id in NOT_INSTALLED_TWINS
)

__all__ = ["DECLARED_RULES"]
