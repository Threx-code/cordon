# Contributing

## Getting set up

```bash
git clone https://github.com/Threx-code/cordon
cd cordon
python -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r ci/dev-requirements.txt
pip install --no-deps -e .

pytest -q
ruff check src/ tests/ scripts/ bench/
ruff format --check src/ tests/ scripts/
cordon-scanner scan .            # the tool scans its own repository
```

After pulling a change to `[project.entry-points]` in `pyproject.toml`, run
`pip install --no-deps -e .` again: the built-in detectors, reporters, notifiers and the ecosystem
facts are found through entry points, and an install made before the change cannot see the new one.

Python 3.11 or newer. There are no runtime dependencies and there will not be
any: it is what makes the air-gapped story real, and every proposal to add one
should assume it will be refused.

## What a change needs

**A test that fails without it.** For a bug fix, the test should reproduce the
bug. For a detection change, add a sample to `corpus/` or an inline rule sample.

**A reason in the code.** Comments and docstrings here explain *why* a decision
was made, not what the line does. A change that alters a security property
should say what it prevents and what it costs.

**No new runtime dependency.**

**Every line and branch covered.** CI fails a source file with an untested line or branch. Code no
input can reach becomes an assert that says why, never a guard on hostile input.

**Tests that pass everywhere** (next section).

## Tests that pass on every platform and Python

CI runs the suite on Linux, macOS and Windows, on Python 3.11 to 3.15. A test written to the rules
below passes on all fifteen; a test that relies on one of them is found only in CI, one push at a time.

Run tests with the project's own configuration (`python -m pytest`, never `-o addopts=`): it turns
warnings into errors, as CI does, so an unclosed file or response fails here and not only there.

**Files and text**
- Open, read and write text with `encoding="utf-8"`. Windows defaults to another encoding.
- Build paths with `pathlib` and the `tmp_path` fixture, never `/tmp/...` or a `/`-joined string; compare
  paths with `.as_posix()` when the test means the POSIX spelling.
- Never give two files in one folder names that differ only by case (`NuGet.Config` and
  `nuget.config`): macOS and Windows hold them as one file.
- Keep test ids short and printable: parametrize with `ids=`. A raw-bytes id can overflow the
  environment variable Windows passes it in.

**Things Windows does not have.** Mark the test with the marker from `tests/support.py`, and give the
reason in one line, when it needs:
- `os.fork` or a forked worker: `requires_forked_workers`;
- Unix permission bits (`0o600`, `stat.S_IMODE`): `requires_posix_modes`;
- symlinks: `requires_symlinks`;
- Unix-only calls (`os.getuid`, `chown`, `AF_UNIX`, `fcntl`, `resource`, most signals): `requires_posix_calls`;
- file names Windows refuses (`:`, `?`, a trailing dot or space): `requires_posix_filenames`;
- case-sensitive file names: `requires_case_sensitive_files`.

When the product itself does something different on Windows, test that behaviour there instead of
skipping it.

**Things that differ by platform even where they exist**
- `resource.getrusage().ru_maxrss` is kilobytes on Linux and bytes on macOS.
- The kernel's parent-death signal is Linux only.
- A venv's interpreter is `bin/python` on POSIX and `Scripts\python.exe` on Windows.

**Things that differ by Python version.** Call these through the project's adapter where one exists,
and assert the behaviour of every version where they differ:
- `zipfile.is_zipfile` raises `ValueError` on 3.14 for some damaged archives (`ZipEntries.has_directory`);
- an `urllib.error.HTTPError` holds an open response: close it where it is caught
  (`NetworkFailure.release`), and in a test build it with a body and close it;
- `shutil.rmtree` takes `onexc` from 3.12 and `onerror` before it: a test double accepts both;
- the tokenizer and the grammar change (`except A, e:` is valid from 3.14): assert per version with
  `sys.version_info`.

**Threads and processes**
- Never call `os.fork()` in a test while threads run: 3.12 and later warn, and the warning is an error.
- Close every server, socket, response and temporary file the test opens; use `with` or a fixture.
- Never assert a timing on a shared machine except in `tests/perf`, which has its own allowance.

## Where code goes

```
  src/cordon_scanner/
    foundation/   shared types and utilities -- imports nothing above it
    analysis/     reading code, per language -- facts, never verdicts
    detect/       detectors, per area: code agents supply binary infra secrets source
    decide/       package-level decisions: verdict, intent, scoring, policy, vex
    engine/       running a scan
    intel/        knowledge from outside the content: advisories malware registries
                  provenance store
    ecosystems/ sources/ images/ rules/ report/ cli/ ...   one purpose each

  tests/unit/<place>/test_<module>.py     beside where the module lives
  tests/unit/repository/ bench/ sandbox/  tests of the repository, the bench, the sandbox
```

A layer imports only the layers inside it (`docs/01-ARCHITECTURE.md`). Every module and every
unit test has one line in `tests/unit/package_layout.json`; add yours in the same commit, and
`tests/unit/repository/test_package_layout.py` fails until you do. The same test, part of every
gate and of CI, holds the rest of the arrangement:

```
  rule                                        fails when
  ──────────────────────────────────────────  ─────────────────────────────────────────────────
  every file has its place                    a module or unit test is not where the table says
  every top-level package has a layer         a new package or module appears in src/ unplaced
  no loose files                              a file at the top of src/cordon_scanner, detect/,
                                              intel/, tests/, scripts/ or bench/ beyond the few
                                              that belong there
  at most 20 modules a directory              a directory in src/ or tests/unit/ grows past it
  at most 1,000 lines a module                a module passes it
  at most 1,000 lines a class                 a class passes it
  at most 90 lines a function                 a function passes it
  the engine reaches adapters through their   engine/ imports a concrete detector, reporter,
    ports only                                  ecosystem, source or intel module: an adapter
                                              layer's `base` (its protocols) and `registry`
                                              (what implements them) are the way in
  imports point inward                        an import from an inner layer to an outer one
  no paths counted from a file's position     a new `__file__`: data is found with PackagePaths
                                              (foundation/paths.py), the repository from
                                              support.ROOT in tests, the checkout from where a
                                              script runs
  the repository root holds what it declares  a tracked entry at the top of the repository
                                              that REPOSITORY_ROOT, in the test, does not name
                                              with its reason
```

Every rule above holds with no exceptions. Until the 0.7.0 restructuring, what exceeded one was
listed in `package_layout.json` and could only shrink; those lists were emptied and deleted.

## Adding a detection rule

Rules live in `src/cordon_scanner/rules/builtin/` as YAML and are data, not code:

```bash
cordon-scanner rules list                  # what exists
cordon-scanner rules show RULE.ID          # one rule in full
cordon-scanner rules test                  # every rule's own samples
```

Every rule declares at least one positive and one negative sample, and the
loader refuses a pack without them. A rule that parses, compiles, loads and
matches nothing is the failure a detection tool cannot see from the inside, so
the samples are what make an inert rule impossible to ship.

`confidence: high` additionally requires a zero baseline over `corpus/benign`.

Patterns are validated at load time and refused if they can backtrack
catastrophically. If yours is rejected, rewrite it rather than working around
the check: Python's `re` cannot be interrupted mid-match, so nothing downstream
can bound a pathological pattern.

## Reporting a false positive

Open an issue with the smallest file that triggers it and the output of
`cordon-scanner rules show <RULE.ID>`. False positives are treated as seriously as
missed detections: a tool people mute is a tool that detects nothing.

## Security issues

Do not open a public issue. See [SECURITY.md](SECURITY.md).

## Licence

Contributions are accepted under Apache-2.0, matching the project.
