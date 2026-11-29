"""Each thing a detonation step cannot give is named, and each name holds a strict expected failure.

A gap in `EcosystemRuns.TABLE[...].gaps` is a sentence that says what the step does not do. The test for it
asserts that the sentence is gone, so it fails (expected) while the gap is open and fails loudly the day the
sentence is removed: that is the prompt to delete this entry too. A gap in the table that is not listed here
fails `TestEveryGapIsNamedHere`: none is written down and forgotten.
"""

from __future__ import annotations

import pytest

from cordon_sandbox.runs import EcosystemRuns

#: Every open gap, by ecosystem: what the step cannot give, word for word as the table says it.
GAPS: dict[str, tuple[str, ...]] = {
    "maven": ("a jar with no Main-Class is installed but nothing of it runs",),
    "gomod": (
        "go test runs the module's own tests only: a module with none runs nothing of itself",
    ),
    "pub": ("only the package's bin scripts run: a library with none runs nothing of itself",),
    "nuget": ("only the package's msbuild props and targets run: its assemblies are never loaded",),
    "gradle": (
        "a jar with no gradle-plugins descriptor is put on the classpath but no plugin of it is applied",
    ),
    "hackage": (
        "a package with the simple build type has no Setup.hs of its own, so nothing of it runs at configure",
    ),
    "julia": (
        "Pkg.build is not run: it needs the General registry, which a package-less container cannot read",
    ),
    "swift": (
        "a manifest that starts a child with Foundation's Process hangs the evaluation: only system() children run",
    ),
    "conan": ("conan is pinned by version, not by hash",),
    "vcpkg": ("the vcpkg checkout is pinned by tag, not by commit",),
    "nix": (
        "the build runs with the Nix sandbox off: the container is the boundary, not Nix's own",
    ),
    "bazel": (
        "only a WORKSPACE-mode repository rule runs: bzlmod needs the registry's built-in modules",
    ),
    "cocoapods": ("Xcode-linked build steps cannot run on Linux",),
    "terraform": ("the provider is looked up under a local namespace, not its own",),
    "helm": ("a hook's command runs in this shell, not in the hook's own image",),
    "ansible": (
        "every module runs with no arguments",
        "ansible-core is pinned by version, not by hash",
    ),
    "actions": ("an action that runs a container image runs its entrypoint script, not its image",),
    "image": (
        "cgroups are not created",
        "namespaces are not created",
        "the entrypoint is not PID 1",
        "the image's volumes are not mounted",
        "user mapping is not applied",
        "children of a glibc entrypoint use the host loader and fail when the libc versions differ",
    ),
    "vscode": (
        "there is no workbench: activation events raised by the UI (commands, views, webviews) are not raised",
    ),
    "homebrew": (
        "the image is amd64 only: on an arm64 host it runs emulated and strace does not see its children",
        "the formula's source is not downloaded: its install block runs only when the source is already local",
    ),
}

CASES = [(eco, gap) for eco, gaps in sorted(GAPS.items()) for gap in gaps]


class TestEveryGapIsNamedHere:
    def test_the_table_holds_no_gap_this_list_does_not_name(self) -> None:
        in_table = {(eco, gap) for eco, run in EcosystemRuns.TABLE.items() for gap in run.gaps}
        assert in_table <= set(CASES), sorted(in_table - set(CASES))


class TestEachGapStaysOpenUntilItIsClosed:
    @pytest.mark.parametrize(("ecosystem", "gap"), CASES, ids=[f"{e}: {g[:40]}" for e, g in CASES])
    @pytest.mark.xfail(
        strict=True,
        reason="a named gap in the detonation step: it comes off the table and this list the day it is closed",
    )
    def test_the_gap_is_closed(self, ecosystem: str, gap: str) -> None:
        assert gap not in EcosystemRuns.TABLE[ecosystem].gaps
