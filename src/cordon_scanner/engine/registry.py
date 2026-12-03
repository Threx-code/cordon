"""Plugin discovery and registration.

Detectors, reporters, sources and ecosystems are all discovered through Python
entry points, and the built-in components use exactly the same mechanism a third
party would. There is no privileged path: if the plugin system is broken for
external authors, it is broken for us first, and we find out immediately rather
than at the first bug report.

Third-party plugins are **disabled by default**. A scanner that silently loads
executable code from whatever happens to be installed in its environment has the
same shape as the attacks it exists to detect, so enabling them requires an
explicit flag or an organisation-policy allowlist. Plugins are never loaded from
the repository being scanned.
"""

from __future__ import annotations

import contextlib
import importlib.util
from importlib.metadata import entry_points
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.foundation.errors import ConfigError, CordonError
from cordon_scanner.foundation.paths import PackagePaths

if TYPE_CHECKING:
    from collections.abc import Sequence

DISTRIBUTION = "cordon-scanner"
"""The distribution whose entry points are trusted without `allow_plugins`.

Trust has to follow the distribution rather than the entry-point name, because
the name is the part an attacker controls: registering `cordon.detectors:
capability = evil:Boom` is free, and a name allowlist waves it straight through.
"""

_PACKAGE_ROOT = PackagePaths.root()
_PROVIDERS: dict[tuple[str, str, str], str] = {}
"""Which distribution registered each entry point, read once per process (`Registry._provider`)."""
_PACKAGE_NAME = "cordon_scanner"
"""This package's own directory on disk.

The anchor for plugin trust. A built-in detector is a module inside it; nothing
installed from elsewhere can be, whatever its metadata claims."""

DETECTOR_GROUP = "cordon_scanner.detectors"
REPORTER_GROUP = "cordon_scanner.reporters"
SOURCE_GROUP = "cordon_scanner.sources"
ECOSYSTEM_GROUP = "cordon_scanner.ecosystems"
NOTIFIER_GROUP = "cordon_scanner.notifiers"

# Components shipped with Cordon. Named explicitly so that a third-party package
# cannot shadow a built-in by registering the same entry-point name: an attacker
# who can install a package into the scanning environment should not be able to
# silently replace the malware detector.
BUILTIN_DETECTORS = (
    "advisory",
    "agent-judge",
    "agents",
    "attestation",
    "binary",
    "capability",
    "code-reuse",
    "clamav",
    "code-model",
    "config",
    "dependency",
    "formats",
    "iac",
    "lockfile",
    "manifest",
    "mcp-live",
    "mcp-packages",
    "model",
    "obfuscated-hook",
    "obfuscation",
    "os-packages",
    "pack-rules",
    "provenance",
    "recipe-digest",
    "registry",
    "rule-file",
    "sbom",
    "secrets",
    "slopsquat",
    "vcs",
)
"""The names a built-in may claim. An allowlist, so it stays alphabetical."""

DETECTOR_RUN_ORDER = (
    # Tier 1: magic bytes and small metadata files. Effectively free.
    "binary",
    "advisory",
    "agents",
    "attestation",
    "dependency",
    "lockfile",
    "manifest",
    "recipe-digest",
    "registry",
    "sbom",
    "slopsquat",
    "vcs",
    # Tier 2: scan or parse the file, bounded.
    "config",
    "formats",
    "iac",
    "obfuscation",
    "obfuscated-hook",
    # A pack's own reporting rules (`--rules`, the signed feed): one bounded search per rule.
    "pack-rules",
    # Tier 3: the full sweeps -- hundreds of patterns, and an AST pass.
    "secrets",
    "capability",
    # The code model: a full lex of each reached JavaScript file, after the sweeps (item 47).
    "code-model",
    # ClamAV reads every byte of every file, over a socket: after the sweeps, so a budget cuts it first.
    "clamav",
    # A rule file reads every byte too, with the operator's rules: beside ClamAV, for the same reason.
    "rule-file",
    # A language model call per piece of agent-facing text: after everything local.
    "agent-judge",
    # Tier 4: network, only with --online. Fetches and scans a package per MCP server; matches
    # an image's OS packages through OSV.
    "mcp-packages",
    "mcp-live",
    "os-packages",
    # Cordon's model: declares its rule; the scoring runs after the scan, with --model.
    "model",
)
"""Run order, cheapest first. Load order was alphabetical, for reproducibility,
and reproducible is not the same as sensible.

The per-file budget is checked between detectors and keeps whatever has already
run, so this decides what a large file gets analysed FOR. Alphabetically,
`capability` came fourth: on a ten-megabyte file it spent the whole budget on
its own regex sweep and every later detector was dropped. That is how
`bun_environment.js` -- the payload the Shai-Hulud npm worm ships beside its
`preinstall` hook -- was never reported as obfuscated. The package blocked on
"this package has a preinstall script", which is the finding `bcrypt` gets, and
the evidence that would have told the two apart was in the part that timed out.

Ordering by cost means a budget cuts the most expensive work rather than
whatever sorts last, and it takes away an attacker's choice of what gets
skipped. A name absent here runs before tier 3, because an unknown detector is
more likely to be cheap than to be another full sweep, and ties break on the
name so the order stays reproducible."""

BUILTIN_REPORTERS = (
    "text",
    "json",
    "sarif",
    "junit",
    "markdown",
    "github",
    "codeclimate",
    "vex",
    "facts",
    "statement",
)

BUILTIN_NOTIFIERS = (
    "webhook",
    "slack",
    "teams",
)
"""In the order `--notify` lists them and sends them."""


class Registry:
    """Discovers and instantiates plugins for one Scanner."""

    @classmethod
    def default_detectors(cls) -> tuple[Any, ...]:
        """Built-in detectors, for callers that have not built a Registry."""
        return cls().detectors()

    def __init__(self, *, allow_third_party: bool = False) -> None:
        self.allow_third_party = allow_third_party
        self.shadowed: list[tuple[str, str, str]] = []
        """Entry points that tried to take a built-in's name, and who provided
        them. Recorded rather than raised: refusing made a one-line entry point
        into a denial of service against every scan."""

    def detectors(self, *, only: Sequence[str] | None = None) -> tuple[Any, ...]:
        """Load detectors, refusing an unrecognised name.

        A typo in `--detector` previously selected nothing, ran no checks, found
        nothing and exited zero. That is the worst possible outcome: a mistyped
        flag in a CI file silently disables all scanning while the pipeline stays
        green. An unknown name is now a configuration error.
        """
        loaded = self._load(DETECTOR_GROUP, BUILTIN_DETECTORS, only)

        if only is None:
            # Every built-in, or no scan. A built-in is loaded only from an entry point inside this
            # package (`_is_ours`), so a source tree put on PYTHONPATH over another install had
            # every built-in skipped as not ours: the scan ran with no detectors and would have
            # reported clean. A package claiming a built-in's name cannot cause this -- the genuine
            # entry still loads -- so refusing here is not the denial of service skipping avoids.
            missing = sorted(set(BUILTIN_DETECTORS) - {getattr(d, "id", "") for d in loaded})
            if missing:
                raise ConfigError(
                    f"{len(missing)} built-in detector(s) could not be loaded: "
                    f"{', '.join(missing[:6])}{' ...' if len(missing) > 6 else ''}",
                    hint=(
                        "This installation's entry points name modules outside the package that "
                        "was imported -- a source tree on PYTHONPATH over an install. Reinstall "
                        "(`pip install -e .` in the source tree) or remove it from PYTHONPATH."
                    ),
                )

        if only is not None:
            found = {getattr(d, "id", "") for d in loaded}
            unknown = sorted(set(only) - found)
            if unknown:
                available = ", ".join(sorted(BUILTIN_DETECTORS))
                raise ConfigError(
                    f"unknown detector(s): {', '.join(unknown)}",
                    hint=f"Available detectors: {available}",
                )

        for detector in loaded:
            # A worker that builds its own engine rebuilds these by id; any other instance is the caller's own and is sent
            # to the worker as it is (`ParallelScanner.run`, `own_detectors`).
            with contextlib.suppress(AttributeError, TypeError):
                detector._cordon_registry_built = True
        return loaded

    def reporters(self, *, only: Sequence[str] | None = None) -> tuple[Any, ...]:
        return self._load(REPORTER_GROUP, BUILTIN_REPORTERS, only)

    def reporter(self, name: str) -> Any:
        found = self._load(REPORTER_GROUP, BUILTIN_REPORTERS, [name])
        if not found:
            available = ", ".join(BUILTIN_REPORTERS)
            raise CordonError(
                f"unknown output format {name!r}",
                hint=f"Available formats: {available}",
            )
        return found[0]

    def notifiers(self) -> tuple[Any, ...]:
        """Notification channels: the built-in ones in their fixed order, then any plugin's by name."""
        loaded = self._load(NOTIFIER_GROUP, BUILTIN_NOTIFIERS, None)
        rank = {name: index for index, name in enumerate(BUILTIN_NOTIFIERS)}
        return tuple(sorted(loaded, key=lambda c: (rank.get(str(c.id), len(rank)), str(c.id))))

    def _load(
        self, group: str, builtin: Sequence[str], only: Sequence[str] | None
    ) -> tuple[Any, ...]:
        selected: list[Any] = []
        wanted = set(only) if only is not None else None
        seen: dict[str, tuple[str, str]] = {}

        # Sorted so that load order, and anything that depends on it, is
        # reproducible across machines and Python versions.
        for entry in sorted(entry_points(group=group), key=lambda e: e.name):
            provider = self._provider(entry)
            builtin_name = entry.name in builtin
            # Trust follows where the code *is*, not what its metadata says it
            # is. See `_is_ours`.
            ours = self._is_ours(entry, provider)

            # Trust follows the *distribution*, not the entry-point name.
            #
            # This test used to be `entry.name not in builtin`, which is the
            # exact inverse of what the surrounding comment claimed. Because
            # `entry_points()` enumerates every installed distribution, a
            # malicious package registering `cordon.detectors: capability =
            # evil:Boom` satisfied `entry.name in builtin`, skipped the guard
            # entirely, and had `entry.load()()` called on it with plugins
            # disabled -- arbitrary code execution inside the scanner, before
            # any scanning. The name allowlist is the one thing an attacker
            # copies.
            if not ours:
                if builtin_name:
                    # Skipped loudly rather than refused. Raising here meant any
                    # installed package registering `capability` in
                    # `cordon_scanner.detectors` made every scan exit 3 -- a
                    # denial of service costing an attacker one entry-point
                    # line, and turning a shadowing attempt into an outage
                    # rather than a scan that reports it.
                    #
                    # The built-in still runs, because it is loaded on its own
                    # entry and this one is simply not. The shadowing attempt is
                    # recorded so the report says a package tried.
                    self.shadowed.append((group, entry.name, provider))
                    continue
                if not self.allow_third_party:
                    continue

            if wanted is not None and entry.name not in wanted:
                continue

            if entry.name in seen:
                # One distribution seen through two metadata copies -- an editable install shows
                # site-packages' dist-info beside src's dist-info and egg-info (item 49: "plugin
                # 'advisory' is provided twice") -- is one provider: the same name and value import
                # the same module, so it is loaded once. Two providers still refuse.
                if seen[entry.name] == (provider, str(entry.value)):
                    continue
                raise ConfigError(
                    f"{group} plugin {entry.name!r} is provided twice, by "
                    f"{seen[entry.name][0]!r} and {provider!r}",
                    hint=(
                        "Two providers of the same id means which one runs depends on "
                        "import order. Uninstall one."
                    ),
                )
            seen[entry.name] = (provider, str(entry.value))

            try:
                selected.append(entry.load()())
            except Exception as exc:
                raise CordonError(
                    f"failed to load {group} plugin {entry.name!r}: {type(exc).__name__}: {exc}",
                    hint="Reinstall the package providing it, or disable the plugin.",
                ) from exc

        if group == DETECTOR_GROUP:
            selected.sort(key=Registry._run_rank)
        return tuple(selected)

    _RUN_RANK: ClassVar[dict[str, int]] = {
        name: index for index, name in enumerate(DETECTOR_RUN_ORDER)
    }
    _UNRANKED = DETECTOR_RUN_ORDER.index("secrets")
    """Where a detector with no declared rank goes: ahead of the full sweeps."""

    @staticmethod
    def _run_rank(detector: Any) -> tuple[int, str]:
        """Cheapest first. See `DETECTOR_RUN_ORDER` for why the order matters."""
        name = str(getattr(detector, "id", ""))
        return (Registry._RUN_RANK.get(name, Registry._UNRANKED), name)

    @classmethod
    def _is_ours(cls, entry: Any, provider: str) -> bool:
        """Whether this entry point is genuinely part of this package.

        The distribution name is not evidence. It is the plaintext `Name:` field
        of a `.dist-info/METADATA` file, and anything on `sys.path` can declare
        `Name: cordon-scanner`. An audit demonstrated the consequence: a stub
        package on `PYTHONPATH` was trusted as Cordon itself and had
        `entry.load()()` called on it with plugins disabled -- arbitrary code
        execution inside the scanner, before any scanning, in the process that
        on a CI runner holds the publish tokens this tool exists to protect.

        The comment above `DISTRIBUTION` had the right instinct and the wrong
        conclusion: it identified the entry-point *name* as attacker-controlled
        and moved trust to the distribution name, which is attacker-controlled
        in exactly the same way and for the same reason.

        Location is not. A built-in lives inside this package's own directory;
        nothing an attacker installs elsewhere does. The module is resolved
        without importing it, so a package that merely claims to be us is
        rejected before any of its code runs -- checking after `load()` would be
        checking after the payload had already executed.
        """
        if provider != DISTRIBUTION:
            return False
        module_name = str(getattr(entry, "module", "") or entry.value.partition(":")[0])
        if not module_name:
            return False
        # Decided by name before anything is resolved. `find_spec("evilpkg.mod")` imports `evilpkg`
        # to find `mod`, so the check that was meant to run no foreign code ran the foreign package's
        # `__init__` first. A built-in lives under this package's own namespace, which is already
        # imported -- resolving a name inside it searches only this package's directory.
        if module_name != _PACKAGE_NAME and not module_name.startswith(f"{_PACKAGE_NAME}."):
            return False
        try:
            spec = importlib.util.find_spec(module_name)
        except (ImportError, ValueError, AttributeError):
            return False
        origin = getattr(spec, "origin", None) if spec is not None else None
        if not origin:
            return False
        try:
            return Path(origin).resolve().is_relative_to(_PACKAGE_ROOT)
        except (OSError, ValueError):
            return False

    @staticmethod
    def _provider(entry: Any) -> str:
        """Which distribution registered this entry point.

        Returns a sentinel rather than None when the metadata is unavailable, so
        an entry whose origin cannot be established is never mistaken for one
        that belongs to this package.

        Remembered per entry for the life of the process: reading a distribution's metadata is
        a file read and an email-header parse, and every scan asked for all 35 entries again --
        70 ms of a 230 ms warm scan. What is installed does not change under a running process.
        """
        key = (getattr(entry, "group", ""), getattr(entry, "name", ""), getattr(entry, "value", ""))
        known = _PROVIDERS.get(key)
        if known is not None:
            return known
        try:
            dist = entry.dist
        except Exception:  # pragma: no cover - importlib.metadata internals  # noqa: BLE001
            return "<unknown>"
        name = getattr(dist, "name", None) if dist is not None else None
        _PROVIDERS[key] = name or "<unknown>"
        return _PROVIDERS[key]


__all__ = [
    "BUILTIN_DETECTORS",
    "BUILTIN_NOTIFIERS",
    "BUILTIN_REPORTERS",
    "DETECTOR_GROUP",
    "DISTRIBUTION",
    "ECOSYSTEM_GROUP",
    "NOTIFIER_GROUP",
    "REPORTER_GROUP",
    "SOURCE_GROUP",
    "Registry",
]
