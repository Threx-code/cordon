# Proof tooling

Small offline tools for proving that a change moved nothing it should not have, and that a build holds what it should. Each is a
class with a `main(argv)`, run as `python -I bench/proof/<tool>.py ...`, and each has its tests in `tests/unit/bench/proof/`.

| Tool | What it proves |
|---|---|
| `proofdiff.py PARENT.jsonl AFTER.jsonl [OUT]` | two scans of the same units agree row by row, apart from the wall-clock `seconds` |
| `wheelcheck.py SNAPSHOT WHEEL` | every data file and every module of `src/cordon_scanner` is in the built wheel |
| `egginfo.py SNAPSHOT` | writes the egg-info plugin registration reads, from the snapshot's own `pyproject.toml` |
| `counts.py` | the detectors and rules a snapshot registers, as a count and a hash |
| `oldpaths.py` | old module names (before the 0.7.0 restructure) still import, for a snapshot from before it |

They hold no sample, no corpus and no per-unit list: the units a proof runs over are named by the one who runs it.
