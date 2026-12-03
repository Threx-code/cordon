"""Filesystem traversal.

The walker decides what gets looked at, which makes it the highest-leverage
place in the scanner for something to go wrong quietly. A file that is never
walked is never scanned, never reported, and completely indistinguishable in the
output from a file that was scanned and found clean.

Three properties follow from that:

* **Exclusions are counted and reported.** Not just applied. A scan states how
  many files each pattern removed, and an exclusion matching an implausible
  share of the tree is itself a finding.
* **An exclusion matching nothing is reported.** An entry for a path that does
  not exist is a hole held open for a file nobody would notice appearing:
  commit a file at that path and it is skipped by the very check meant to
  examine it.
* **Symlinks are never followed.** They are recorded as symlinks. Following one
  is how a scanner is induced to read a private key outside the scan root, and
  then print it as evidence into a CI log.

Ignore patterns are evaluated on directories during the walk, so a large
excluded tree is never descended into rather than being walked and filtered.
That is the difference between a fast scan and a slow one on any repository with
vendored dependencies.
"""

from __future__ import annotations

import errno
import os
import re
import stat as stat_module
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.foundation.files.globs import PathGlob
from cordon_scanner.foundation.files.names import Names
from cordon_scanner.foundation.formats.scanned_json import ScannedJson
from cordon_scanner.foundation.limits import DEFAULT_LIMITS, Limits

if TYPE_CHECKING:
    from collections.abc import Generator, Iterator, Sequence

# Directories that are never source and are always large. Excluding them is not
# a security decision, it is an acknowledgement that they are build output or a
# package manager's cache, reproducible from a manifest that IS scanned.
#
# Deliberately NOT here: `vendor`, and anything else that can contain committed
# third-party source. Vendored code is code that ships, it is rarely reviewed,
# and it is therefore one of the better places to hide a payload. Excluding it
# by default would be exactly the wrong default. `build` and `dist` are absent
# for the same reason: a built artefact is a thing that gets published.
#
# Also deliberately absent: any reading of `.gitignore`. It is a natural
# suggestion -- it would have caught the tool caches below without listing them
# -- and it is the wrong mechanism here, because `.gitignore` is written by the
# repository being scanned. Honouring it would hand the scan target a
# one-line, entirely unremarkable way to remove any file from its own scan,
# which is precisely what POLICY.COVERAGE.TARGET_EXCLUSION exists to report.
# This list is the tool's, so an attacker cannot extend it.
DEFAULT_PRUNE_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".tox",
        ".nox",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        # Hypothesis writes generated example data here, including long runs of
        # escaped characters that are a true positive for the obfuscation rule.
        # Its absence made the project's own documented self-scan command fail
        # on any machine where the test suite had been run.
        ".hypothesis",
        ".eggs",
        "htmlcov",
        "node_modules",
        ".next",
        ".nuxt",
        ".turbo",
        ".parcel-cache",
        ".gradle",
        ".idea",
    }
)
"""`.vscode` is not in this list. It holds `tasks.json` (run when a workspace is opened), and agent
configuration read by editors' coding agents: `mcp.json` and `settings.json`. Those are execution
vectors the scan exists to read, and the folder is a handful of small files."""

INSTALLED_CODE_PRUNE_DIRS = frozenset(
    {
        "node_modules",
        ".venv",
        "venv",
        "vendor",
        "bower_components",
        ".idea",
    }
)
"""The subset of the prune list that holds runnable third-party code or an
execution vector, rather than reproducible build output or a tool cache.

`node_modules` and the virtualenvs are where an installed dependency's code and
its lifecycle scripts sit; `.vscode/tasks.json` and `.idea/` run on a workspace
being opened. Skipping any of these means the scan did not read code that runs,
so it marks the result incomplete -- a default scan stays as quiet as before,
but `--fail-on-incomplete` then fails on it, which is the same stance the tool
takes toward an archive pruned past its depth limit. The rest of the prune list
is build output or a cache: reproducible, carrying nothing a scan is for, and
its absence does not narrow coverage."""

PRUNE_PATHS = frozenset(
    {
        # Cargo's build output. Not in `PRUNE_DIRS` because that set is matched
        # against a single directory *name*, so neither of these strings could
        # ever match anything and Rust build output was never pruned at all --
        # two entries that read as coverage and were dead.
        #
        # A bare `target` cannot go in the name set either: it is an ordinary
        # directory name in plenty of projects, and pruning it would hide real
        # source. The relative path is what identifies the artefact directory.
        "target/debug",
        "target/release",
    }
)
"""Build output identified by its path rather than by its name."""


@dataclass(frozen=True, slots=True)
class WalkEntry:
    """One path found during traversal."""

    real_path: Path
    rel_path: str
    size: int
    is_symlink: bool = False


MAX_RECORDED_TOO_DEEP = 50
"""How many over-depth directories to name.

The count is the signal and the names are there so somebody can look. A tree
that is deep everywhere would otherwise put thousands of paths in one finding,
which is a finding nobody reads."""


@dataclass(frozen=True, slots=True)
class WalkError:
    """A path the walk could not reach, and why: `cause` is an OSError's errno name ("EIO",
    "ENAMETOOLONG"), the walker's own reason (`PATH_TOO_LONG`), or `UNKNOWN`. Never the message,
    which a platform or a locale words its own way."""

    path: str
    detail: str
    cause: str

    PATH_TOO_LONG: ClassVar[str] = "path_exceeds_max_path_bytes"
    UNKNOWN: ClassVar[str] = "unknown"

    #: The causes the machine is positively known to own: the scan's own process or disk. Every
    #: other cause, a new or an unknown one included, is the tree's (a content gap, item 27), so a
    #: reason added later blocks rather than passes.
    MACHINE: ClassVar[frozenset[str]] = frozenset(
        {
            "EACCES",
            "EPERM",
            "EIO",
            "ENOMEM",
            "EMFILE",
            "ENFILE",
            "ENOSPC",
            "EAGAIN",
            "EINTR",
            "EBUSY",
            "ESTALE",
            "ETIMEDOUT",
            "ENXIO",
            "ENODEV",
        }
    )

    @staticmethod
    def of(path: str, exc: OSError) -> WalkError:
        cause = (
            errno.errorcode.get(exc.errno, WalkError.UNKNOWN) if exc.errno else WalkError.UNKNOWN
        )
        return WalkError(path, str(exc), cause)

    @property
    def the_machines(self) -> bool:
        return self.cause in WalkError.MACHINE


class Links:
    """What counts as a link the walk never goes through: a symbolic link, and on Windows any reparse point.

    A Windows directory junction is not a symbolic link (`S_ISLNK` is false for it, and `Path.is_symlink()` is false
    before 3.12), so a check for symlinks alone walked into one: `repo/x -> C:\\Users\\me\\.ssh` read the user's
    keys as the repository's files. Python 3.15's `os.walk` skips junctions; 3.11's is not relied on, so the walker
    checks each directory itself.
    """

    #: `FILE_ATTRIBUTE_REPARSE_POINT`, named here because `stat` has it only on Windows.
    REPARSE_POINT: ClassVar[int] = 0x400

    @staticmethod
    def is_link(st: os.stat_result) -> bool:
        return stat_module.S_ISLNK(st.st_mode) or bool(
            getattr(st, "st_file_attributes", 0) & Links.REPARSE_POINT
        )

    @staticmethod
    def named(path: Path) -> bool:
        """Whether `path` itself, not what it points to, is a link or a reparse point. False when it cannot be read."""
        try:
            return Links.is_link(path.lstat())
        except OSError:
            return False


@dataclass
class WalkStats:
    """What the traversal did. Reported, never silently discarded."""

    files_seen: int = 0
    files_yielded: int = 0
    dirs_pruned: int = 0
    symlinks_skipped: int = 0
    #: The named root was itself a link or a junction, and the walk went through it (the engine reports it).
    root_was_link: bool = False
    excluded_by_pattern: dict[str, int] = field(default_factory=dict)
    unmatched_patterns: tuple[str, ...] = ()
    limit_hit: str | None = None
    errors: list[WalkError] = field(default_factory=list)

    # Files dropped by configuration, counted separately from `excluded_by_pattern`
    # because that dict also counts pruned *directories*. Mixing the two makes the
    # share of the tree that was skipped unreportable: one entry there can stand
    # for a directory holding ten thousand files or for none.
    files_excluded: int = 0
    files_not_included: int = 0

    vendored_packages_read: int = 0
    """Packages under a pruned `node_modules` that declare an install script and were entered for it (`Walker.read_vendored`).
    The directory is still counted in `pruned_dirs`: everything else in it was skipped."""

    too_deep: list[str] = field(default_factory=list)
    """Directories abandoned for exceeding `max_path_depth`.

    Kept apart from `dirs_pruned`, which also counts `node_modules` and every
    configured exclusion. Sharing the counter made the two indistinguishable,
    and a depth cut is not an exclusion: nobody asked for it, and everything
    below the cut went unexamined.

    That made it a silent skip against this module's own rule that reaching a
    limit is never one -- `mkdir -p a/a/a/.../payload.py` past the depth cap
    produced `files_scanned: 1`, `complete: true`, no findings and exit 0.
    Recorded here so the engine can say so."""

    pruned_dirs: dict[str, int] = field(default_factory=dict)
    """Directories the built-in prune list skipped, by name, with a count.

    Recorded because they were not. `node_modules`, `.venv`, `.vscode` and the
    rest were skipped without being counted, attributed or reported, which
    contradicts this module's own opening statement that a file never walked is
    indistinguishable in the output from one scanned and found clean.

    `node_modules` is the sharpest case. It is where an installed malicious
    dependency's code and its lifecycle scripts actually live, so a scan run
    after `npm install` -- the shape most CI pipelines use -- could not see any
    of the dependency code it was there to examine, and said nothing about it.
    `.vscode/tasks.json` and `.idea/` are execution vectors in their own right
    and were equally invisible.
    """

    @property
    def total_excluded(self) -> int:
        return sum(self.excluded_by_pattern.values())

    @property
    def files_dropped_by_config(self) -> int:
        """Files that exist and were not examined because of configuration.

        An `include` list is an exclusion written the other way round: whatever
        it does not name is dropped just as surely. Both are counted, because a
        scan blinded by `include: ["docs/**"]` and one blinded by
        `exclude: ["**/*"]` are the same result.
        """
        return self.files_excluded + self.files_not_included


# Counting excluded files stops here. Beyond this the number is no longer
# informative, and the cap is what stops a hostile exclusion pattern from making
# the accounting itself expensive.
DEFAULT_DESCEND_INTO = frozenset({".git/hooks"})
"""Pruned directories to enter anyway, by repository-relative path.

`.git` is pruned, which is right for the object store and wrong for
`.git/hooks`. A malicious `.git/hooks/pre-commit` is a classic persistence
mechanism, it survives `git clean`, and the engine already has a branch that
labels `/.git/hooks/` paths as install hooks -- a branch the walker made
unreachable. Narrow by design: this is a targeted exception, not a decision to
walk version-control internals."""

MAX_COUNTED_EXCLUDED_FILES = 100_000

MAX_RECURSIVE_WILDCARDS = 4
"""Retained as a sanity bound on pattern shape, no longer as a safety control.

It existed because globs were translated to regex and a chain of `**` became a
chain of `.*`, whose cost grew with their count. `GlobMatcher` matches segment
by segment in linear time, so the count no longer buys an attacker anything --
the audit's `**a**a**a**a.zzz` against a 12 KB path now takes two
milliseconds. The cap stays because a pattern with five `**` is almost
certainly a mistake worth naming, which is a usability reason rather than a
security one, and saying which it is matters."""


class Walker:
    """Traverses a directory tree, applying ignore rules and limits.

    Stateless between calls except for the statistics of the most recent walk,
    which are exposed on :attr:`stats`.
    """

    def __init__(
        self,
        *,
        exclude: Sequence[str] = (),
        include: Sequence[str] = (),
        limits: Limits = DEFAULT_LIMITS,
        prune_dirs: frozenset[str] = DEFAULT_PRUNE_DIRS,
        descend_into: frozenset[str] = DEFAULT_DESCEND_INTO,
        follow_symlinks: bool = False,
        vendored_scripts: bool = True,
    ) -> None:
        self.exclude = tuple(exclude)
        self.include = tuple(include)
        self.limits = limits
        self.prune_dirs = prune_dirs
        self.descend_into = descend_into
        self._base_descend = descend_into
        self.follow_symlinks = follow_symlinks
        self.vendored_scripts = vendored_scripts
        self.stats = WalkStats()

    def walk(self, root: str | Path) -> Iterator[WalkEntry]:
        """Yield every file that should be scanned, in deterministic order.

        Sorted at every level. Filesystem order varies between systems and even
        between runs on the same system, and constraint C5 requires that two
        scans of identical content produce identical output.
        """
        # A root that is itself a link (or a Windows junction) is the one link the walk goes through: the operator
        # named it. Counted here, and reported by the engine (`ScanStages.resolve_target`,
        # OPERATIONAL.FILE.SYMLINK_TARGET), since `resolve()` below is what loses it. Links met during the walk are
        # never followed (`_keep_directories`, `_walk_files`).
        named_link = Links.named(Path(root))
        root_path = Path(root).resolve()
        if root_path.is_file():
            yield from self._walk_single_file(root_path)
            return

        self.stats = WalkStats()
        self.descend_into = self._base_descend
        self.stats.root_was_link = named_link
        matched_patterns: set[str] = set()
        total_bytes = 0
        visited: set[tuple[int, int]] = set()

        # A directory os.walk cannot list (a mode-000 directory in an extracted tree: EACCES) was
        # skipped with nothing said, which made its files neither read nor reported.
        def unlisted(exc: OSError) -> None:
            where = Path(exc.filename) if exc.filename else root_path
            self.stats.errors.append(WalkError.of(self._relative(where, root_path) or ".", exc))

        for dirpath, dirnames, filenames in os.walk(root_path, onerror=unlisted, followlinks=False):
            current = Path(dirpath)

            # Loop protection. A directory hardlink or a bind mount can make a
            # tree infinite; the inode pair makes revisits detectable.
            try:
                stat = current.stat()
                key = (stat.st_dev, stat.st_ino)
                if key in visited:
                    dirnames[:] = []
                    continue
                visited.add(key)
            except OSError as exc:
                self.stats.errors.append(
                    WalkError.of(self._relative(current, root_path) or ".", exc)
                )
                dirnames[:] = []
                continue

            rel_dir = self._relative(current, root_path)
            if self._too_deep(rel_dir):
                self.stats.dirs_pruned += 1
                if len(self.stats.too_deep) < MAX_RECORDED_TOO_DEEP:
                    self.stats.too_deep.append(rel_dir)
                dirnames[:] = []
                continue

            self._keep_directories(dirnames, rel_dir, matched_patterns, current)

            stopped, total_bytes = yield from self._walk_files(
                current, rel_dir, filenames, matched_patterns, total_bytes
            )
            if stopped:
                return

        # An exclusion that matched nothing is reported. It is either a mistake
        # in the configuration or a hole held open for a file that does not
        # exist yet, and both are worth surfacing.
        self.stats.unmatched_patterns = tuple(p for p in self.exclude if p not in matched_patterns)

    def _walk_files(
        self,
        current: Path,
        rel_dir: str,
        filenames: list[str],
        matched_patterns: set[str],
        total_bytes: int,
    ) -> Generator[WalkEntry, None, tuple[bool, int]]:
        """One directory's files, each a `WalkEntry` unless a limit, an exclusion or its type says
        otherwise. Returns whether the walk must stop (a limit reached), and the bytes so far."""
        for name in sorted(filenames):
            rel = f"{rel_dir}/{name}" if rel_dir else name
            self.stats.files_seen += 1

            # A declared limit that was never checked. An absurdly long path
            # is not a normal repository, and every downstream consumer --
            # the cache key, SARIF, a terminal -- carries it.
            if len(rel.encode("utf-8", "surrogateescape")) > self.limits.max_path_bytes:
                self.stats.errors.append(
                    WalkError(rel, "path exceeds max_path_bytes", WalkError.PATH_TOO_LONG)
                )
                continue

            if self.stats.files_yielded >= self.limits.max_files:
                self.stats.limit_hit = (
                    f"max_files ({self.limits.max_files}) reached; "
                    f"traversal stopped with files remaining"
                )
                return True, total_bytes

            # Inside a tree entered only to reach a wanted directory, yield
            # only what is actually under it. Entering `.git` to reach
            # `hooks` otherwise also yields `.git/HEAD`, `.git/config` and
            # every other loose file at that level.
            if (
                self._inside_pruned(rel_dir)
                and not any(
                    rel == wanted or rel.startswith(f"{wanted}/") for wanted in self.descend_into
                )
                # An explicit include reaches inside a pruned tree. Without
                # this, `--include 'node_modules/**'` walked into the
                # directory and then dropped every file in it, scanning
                # nothing and reporting NOTHING_SCANNED -- a default that
                # cannot be overridden, which is not a default.
                and not (self.include and self._included(rel))
            ):
                continue

            pattern = self._excluded_by(rel)
            if pattern:
                matched_patterns.add(pattern)
                self.stats.excluded_by_pattern[pattern] = (
                    self.stats.excluded_by_pattern.get(pattern, 0) + 1
                )
                self.stats.files_excluded += 1
                continue

            if self.include and not self._included(rel):
                self.stats.files_not_included += 1
                continue

            full = current / name
            try:
                stat = full.lstat()
            except OSError as exc:
                self.stats.errors.append(WalkError.of(rel, exc))
                continue

            if Links.is_link(stat) and not self.follow_symlinks:
                self.stats.symlinks_skipped += 1
                yield WalkEntry(full, Names.text(rel, backslash=True), 0, is_symlink=True)
                continue

            if not stat_module.S_ISREG(stat.st_mode):
                continue

            total_bytes += stat.st_size
            if total_bytes > self.limits.max_total_bytes:
                self.stats.limit_hit = (
                    f"max_total_bytes ({self.limits.max_total_bytes}) reached; "
                    f"traversal stopped with files remaining"
                )
                return True, total_bytes

            self.stats.files_yielded += 1
            yield WalkEntry(full, Names.text(rel, backslash=True), stat.st_size)
        return False, total_bytes

    def _keep_directories(
        self, dirnames: list[str], rel_dir: str, matched_patterns: set[str], current: Path
    ) -> None:
        """The directories the walk goes on into: pruned and excluded ones are dropped, and said."""
        # Prune in place so os.walk does not descend. This is what makes a
        # repository with a large dependency directory fast rather than
        # merely correct.
        kept: list[str] = []
        for name in sorted(dirnames):
            child_rel = f"{rel_dir}/{name}" if rel_dir else name
            if not self.follow_symlinks:
                try:
                    linked = Links.is_link((current / name).lstat())
                except OSError as exc:
                    self.stats.errors.append(WalkError.of(child_rel, exc))
                    continue
                if linked:
                    # A link to a directory, or a junction: never entered, so nothing outside the root is read.
                    self.stats.symlinks_skipped += 1
                    continue
            if self.vendored_scripts and name == "node_modules" and name in self.prune_dirs:
                self._read_vendored(current / name, child_rel)
            if self._prune(name, child_rel):
                self.stats.dirs_pruned += 1
                # A user exclusion covering an already-pruned directory is
                # redundant, not wrong. Recording it as matched keeps the
                # unmatched-exclusion check from reporting correct
                # configuration as a suspicious hole, which would teach
                # people to delete it.
                covering = self._excluded_by(f"{child_rel}/")
                if covering:
                    matched_patterns.add(covering)
                continue
            pattern = self._excluded_by(f"{child_rel}/")
            if pattern:
                matched_patterns.add(pattern)
                self.stats.excluded_by_pattern[pattern] = (
                    self.stats.excluded_by_pattern.get(pattern, 0) + 1
                )
                self.stats.dirs_pruned += 1
                # Count what the exclusion removed. Without this the tree is
                # pruned before its files are ever seen, so `exclude:
                # ["src/**"]` reports a share of zero and a scan that
                # examined almost nothing looks fully covered. Counting is a
                # readdir pass with no stat and no file read -- far cheaper
                # than scanning -- and it is capped, so a hostile pattern
                # covering an enormous tree cannot turn the accounting into
                # the denial of service it is meant to expose.
                hidden = self._count_files(current / name)
                self.stats.files_seen += hidden
                self.stats.files_excluded += hidden
                continue
            kept.append(name)
        dirnames[:] = kept

    #: Install hooks a package runs when it is installed, and what a script may name as the file it runs.
    _HOOKS: ClassVar[tuple[str, ...]] = ("preinstall", "install", "postinstall")
    _SCRIPT_FILE = re.compile(
        r"(?:^|[\s;&|])(?:node|sh|bash|python3?)(?:[ \t]+-[\w=.-]{1,60}){0,3}[ \t]+(\.?/?[\w@./-]{1,120}\.(?:c?js|mjs|sh|py))\b"
    )
    MAX_VENDORED_PACKAGES = 20_000
    MAX_VENDORED_MANIFEST = 262_144

    def _read_vendored(self, folder: Path, rel: str) -> None:
        """Enter the packages of a pruned `node_modules` that declare an install script, for their manifest and the files
        those scripts name. Everything else stays pruned, and `node_modules` is still counted as pruned."""
        wanted: set[str] = set()
        packages = 0
        try:
            names = sorted(child.name for child in folder.iterdir())
        except OSError as exc:
            self.stats.errors.append(WalkError.of(rel, exc))
            return
        for name in names:
            if name.startswith("."):
                continue
            children = [name]
            if name.startswith("@"):
                try:
                    children = [
                        f"{name}/{c}"
                        for c in sorted(child.name for child in (folder / name).iterdir())
                    ]
                except OSError:
                    continue
            for child in children:
                packages += 1
                if packages > self.MAX_VENDORED_PACKAGES:
                    self.stats.errors.append(
                        WalkError(
                            rel,
                            "more packages than the walk reads install hooks of",
                            WalkError.UNKNOWN,
                        )
                    )
                    break
                wanted |= self._vendored_files(folder / child, f"{rel}/{child}")
        if wanted:
            self.descend_into = self._base_descend | frozenset(wanted)
            # Entered for these files only: the directory is still one the walk did not read, and says so.
            self.stats.pruned_dirs[rel] = self.stats.pruned_dirs.get(rel, 0) + 1

    def _vendored_files(self, package: Path, rel: str) -> set[str]:
        """The manifest and the existing files an install hook of this package names, as walk-relative paths."""
        manifest = package / "package.json"
        try:
            info = manifest.lstat()
            if not stat_module.S_ISREG(info.st_mode) or info.st_size > self.MAX_VENDORED_MANIFEST:
                return set()
            scripts = ScannedJson.loads(manifest.read_text(encoding="utf-8", errors="replace")).get(
                "scripts"
            )
        except (OSError, ValueError, AttributeError):
            return set()
        if not isinstance(scripts, dict):
            return set()
        hooks = [scripts[h] for h in self._HOOKS if isinstance(scripts.get(h), str)]
        if not hooks:
            return set()
        found = {f"{rel}/package.json"}
        for hook in hooks:
            for match in self._SCRIPT_FILE.finditer(hook):
                relative = os.path.normpath(match.group(1))
                if relative.startswith(("..", "/")) or Path(relative).is_absolute():
                    continue
                target = package / relative
                try:
                    if stat_module.S_ISREG(target.lstat().st_mode):
                        found.add(f"{rel}/{Path(relative).as_posix()}")
                except OSError:
                    continue
        self.stats.vendored_packages_read += 1
        return found

    def _walk_single_file(self, path: Path) -> Iterator[WalkEntry]:
        """Yield one named file.

        Exclusions and includes are applied here too. They were not, so
        `--exclude` was silently inert whenever the target was a single file --
        a flag that does nothing is worse than a flag that is missing, because
        the operator believes it worked.
        """
        self.stats = WalkStats(files_seen=1)
        rel = path.name
        if self.is_excluded(rel):
            self.stats.files_excluded += 1
            return
        self.stats.files_yielded = 1
        yield WalkEntry(path, Names.text(rel, backslash=True), path.stat().st_size)

    @staticmethod
    def _relative(path: Path, root: Path) -> str:
        try:
            rel = path.relative_to(root)
        except ValueError:
            return ""
        return "" if str(rel) == "." else rel.as_posix()

    def _prune(self, name: str, child_rel: str) -> bool:
        """Whether to skip this directory entirely.

        Normally: is it in `prune_dirs`. The exception exists for `.git/hooks`.
        `.git` is pruned, which is right for the object store and wrong for the
        hooks directory -- a malicious `.git/hooks/pre-commit` is a classic
        persistence mechanism, survives `git clean`, and the engine already has
        a branch labelling `/.git/hooks/` paths as install hooks that the walker
        made unreachable.

        Descending needs two things. A pruned directory is entered when it lies
        on the path to a wanted one, and once inside such a tree every child not
        also on that path is pruned -- otherwise entering `.git` to reach
        `hooks` would walk the entire object store, which is precisely what
        pruning `.git` is for.
        """
        on_the_way = any(
            wanted == child_rel or wanted.startswith(f"{child_rel}/")
            for wanted in self.descend_into
        )
        if name in self.prune_dirs or child_rel in PRUNE_PATHS:
            # An explicit include reaches in. Pruning is a default about where
            # source usually is not, and an operator who writes
            # `--include 'node_modules/**'` has said otherwise; a default that
            # cannot be overridden is not a default. Without this, asking for
            # node_modules scanned zero files and reported NOTHING_SCANNED.
            if self._wanted_by_include(child_rel):
                return False
            if not on_the_way:
                self.stats.pruned_dirs[child_rel] = self.stats.pruned_dirs.get(child_rel, 0) + 1
            return not on_the_way

        # Inside a tree entered only to reach a wanted path.
        parent = child_rel.rpartition("/")[0]
        if parent and self._inside_pruned(parent):
            return not (
                on_the_way
                or any(child_rel.startswith(f"{w}/") or child_rel == w for w in self.descend_into)
                # ...unless an include asked for this subtree. Entering
                # `node_modules` and then pruning `node_modules/pkg` would walk
                # in and find nothing, which is the same outcome as not
                # entering.
                or self._wanted_by_include(child_rel)
            )
        return False

    def _wanted_by_include(self, rel_dir: str) -> bool:
        """Whether an include pattern explicitly asks for this directory."""
        return any(
            PathGlob.matches(rel_dir, pattern)
            or pattern.startswith(f"{rel_dir}/")
            or PathGlob.matches(f"{rel_dir}/probe", pattern)
            for pattern in self.include
        )

    def _inside_pruned(self, rel_dir: str) -> bool:
        """Whether this directory sits under one that pruning would have cut."""
        return any(part in self.prune_dirs for part in rel_dir.split("/"))

    def _too_deep(self, rel_dir: str) -> bool:
        return bool(rel_dir) and rel_dir.count("/") + 1 > self.limits.max_path_depth

    def _excluded_by(self, rel: str) -> str | None:
        """Return the exclusion pattern that removed this path, if any.

        Returns the pattern rather than a boolean so the caller can attribute
        the exclusion. Counting per pattern is what allows a scan to report
        "excluded 412 files by 6 patterns" and to flag one that removed far more
        than its author can plausibly have intended.
        """
        for pattern in self.exclude:
            if PathGlob.matches(rel, pattern):
                return pattern
        return None

    def _included(self, rel: str) -> bool:
        return any(PathGlob.matches(rel, pattern) for pattern in self.include)

    def is_excluded(self, rel: str) -> bool:
        """Whether configuration removes this path.

        Public because a source may enumerate its own set rather than the
        traversal -- the index source does, since a staged file need not exist
        in the working tree -- and an operator's exclusions must still apply to
        whatever it produces.
        """
        if self._excluded_by(rel) is not None:
            return True
        return bool(self.include) and not self._included(rel)

    def _count_files(self, directory: Path) -> int:
        """Count the files an exclusion removed, without examining them.

        Used only for directories pruned by a *user* pattern. Default prune
        directories are not counted, because they are not a configuration choice
        anybody made about this repository and counting them would make every
        scan of a project with a dependency directory look badly covered.
        """
        total = 0
        for _, dirnames, filenames in os.walk(directory, followlinks=False):
            total += len(filenames)
            if total >= MAX_COUNTED_EXCLUDED_FILES:
                # The exact number stops mattering long before here. What the
                # report needs is "this removed an enormous amount", and the cap
                # is what keeps the accounting bounded.
                return MAX_COUNTED_EXCLUDED_FILES
            dirnames[:] = [d for d in dirnames if d not in self.prune_dirs]
        return total


__all__ = ["DEFAULT_PRUNE_DIRS", "MAX_COUNTED_EXCLUDED_FILES", "WalkEntry", "WalkStats", "Walker"]
