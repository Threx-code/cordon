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
mypy                             # strict; the files are listed in [tool.mypy]
cordon-scanner scan .            # the tool scans its own repository (`make scan` excludes corpus/)
```

```
  your change
      |
      v
  make check ---- lint (ruff) -> types (mypy) -> test (pytest) -> scan (Cordon on Cordon)
      |
      v   git push   (`make hooks` installs .githooks: pre-push runs scripts/checks/prepush.sh
      |               in Docker, commit-msg runs scripts/checks/attribution.py)
      v
  CI: checks.yml, tests-linux.yml, tests-macos.yml, tests-windows.yml
      |                                   |
      | all pass                          | any fails
      v                                   v
  reviewable                          fix, push again
```

`make matrix` rewrites the generated `docs/05-COVERAGE-MATRIX.md` and `docs/07-ECOSYSTEMS.md`;
edit those two through the code, never by hand.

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

**Every line covered.** Coverage is measured by line (branch coverage is off), on Linux with Python
3.12, across the whole suite. CI fails when any source file has an untested line: the record
`tests/unit/repository/release/coverage_floors.json`, which `scripts/checks/coverage_floor.py`
checks, lists no file below 100%, and an entry can only be removed, never added. A path that only
another Python or platform takes gets a test that drives it (a monkeypatched call), never a pragma.
Code no input can reach becomes an assert that says why, never a guard on hostile input.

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

**Things Windows does not have.** A test is never skipped for the platform it runs on (`tests/unit/repository/boundary/test_no_platform_skips.py`
fails on a `skipif` or `skip` that reads `os.name` or `sys.platform`). Where the product does something different on Windows or macOS,
the test asserts that: branch on the platform and assert each side, or simulate the platform through the product's own seam (a
patched `os.name`, a refused `os.open`, an `Ownership` answer) so the same test runs everywhere. Helpers for it are in
`tests/support.py`: `Private` (is a file private on this platform), `Unreadable` (a file the account may not read), `Links`
(a symbolic link, failing the job on CI where the runner cannot make one), `NoFork` and `ColdMcp` (what a platform without fork
does instead). List what only a Windows or macOS run can prove in `reviews/release-080/45-CI-ONLY-ASSERTS.md`.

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
    decide/       package-level decisions: verdict, intent, points, policy, vex
    engine/       running a scan
    intel/        knowledge from outside the content: advisories malware registries
                  provenance store
    ecosystems/ sources/ images/ rules/ report/ cli/ ...   one purpose each

  tests/unit/<place>/test_<module>.py     beside where the module lives
  tests/unit/repository/ bench/ sandbox/  tests of the repository, the bench, the sandbox
```

```
  inner ---------------------------------------------------------------------> outer
  0: version foundation _native contracts
     -> 1: analysis
        -> 2: detect ecosystems intel images sources rules
           -> 3: decide
              -> 4: engine
                 -> 5: judge model notify cli report mcp cloud
                    -> 6: __main__

  an import may go left (to its own layer or an inner one), never right
```

A layer imports only the layers inside it (`docs/01-ARCHITECTURE.md`). Every module and every
unit test has one line in `tests/unit/package_layout.json`; add yours in the same commit, and
`tests/unit/repository/test_package_layout.py` fails until you do. The same test, part of every
gate and of CI, holds the rest of the arrangement:

```
  rule                                        fails when
  ------------------------------------------  -------------------------------------------------
  every file has its place                    a module or unit test is not where the table says
  every top-level package has a layer         a new package or module appears in src/ unplaced
  no loose files                              a file at the top of src/cordon_scanner, detect/,
                                              intel/, tests/, tests/unit, scripts/ or bench/
                                              beyond the few that belong there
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

Every rule above holds with no exceptions: no list of allowed overruns exists.

## Adding a detection rule

```
  rule file (YAML)  ---> loader --+--> pack loads: `rules list` shows it,
  rules/builtin/                  |                  `rules test` runs it
                                  |
                                  +--> pack refused when:
                                         a text rule lacks a positive or a negative sample;
                                         confidence: high with a non-zero benign baseline;
                                         a pattern that can backtrack catastrophically
```

Most rules live in `src/cordon_scanner/rules/builtin/` as YAML and are data, not code; the rest
are reported by detectors in `src/cordon_scanner/detect/`, which `rules list` shows alongside:

```bash
cordon-scanner rules list                  # what exists
cordon-scanner rules show RULE.ID          # one rule in full
cordon-scanner rules test                  # every rule's own samples
```

Every text-matching rule declares at least one positive and one negative sample, and the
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
