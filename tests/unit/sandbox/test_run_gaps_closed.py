"""What each closed gap of the detonation table now does, as the commands it runs (each was also run in its pinned image against a
fixture package whose only action is a marker file, when this was written)."""

from __future__ import annotations

import pytest

from cordon_sandbox.runs import EcosystemRuns


class Steps:
    @staticmethod
    def script(ecosystem: str, phase: str) -> str:
        run = EcosystemRuns.TABLE[ecosystem]
        return "\n".join(getattr(run, phase))


class TestTheRunsReachWhatThePackageHolds:
    @pytest.mark.parametrize(
        ("ecosystem", "phase", "needles"),
        [
            # a jar with a Main-Class is run, any other has every one of its classes loaded and initialised
            (
                "maven",
                "first_use",
                ["Main-Class:", "java -jar", "Class.forName(", ", true, loader)", "java Load.java"],
            ),
            # a module with no tests still has every package compiled into a test binary, which runs its init functions
            (
                "gomod",
                "first_use",
                ["go list -f '{{.Dir}}' ./...", "func TestCordonLoad", "go test ./..."],
            ),
            # a library has its public and private top-level variables read and its parameterless functions called
            (
                "pub",
                "first_use",
                ["dart:mirrors", "lib.getField(", "lib.invoke(", "for f in bin/*.dart"],
            ),
            # the package's assemblies are loaded and every module and type initialiser is run
            (
                "nuget",
                "first_use",
                [
                    "Assembly.LoadFrom",
                    "RunModuleConstructor",
                    "RunClassConstructor",
                    "dotnet build --no-restore",
                ],
            ),
            # a jar without a plugin descriptor has every class that implements Plugin applied
            (
                "gradle",
                "first_use",
                ["org.gradle.api.Plugin.isAssignableFrom", "project.apply(plugin: c)", "/work/jar"],
            ),
            # a package with no Setup.hs is built, which runs what its compiler runs
            ("hackage", "install", ["Setup.hs", "Setup.lhs", "cabal build --offline"]),
            # Pkg.build runs in a project that develops the package, with the registry in the image; a package whose dependencies are not there is built directly
            ("julia", "install", ["Pkg.develop(path=", "Pkg.build()", "deps/build.jl"]),
            ("julia", "prep", ["Registry.add"]),
            # the build asks for Nix's own sandbox where the run is inside the micro-VM, and has it off in the container, which is the boundary
            ("nix", "install", ['--option sandbox "$CORDON_NIX_SANDBOX"']),
            # a bzlmod module resolves from a local registry mirror built in prep, and its own repository rules run
            (
                "bazel",
                "install",
                ["MODULE.bazel", "dump_repo_mapping", "--registry=file:///opt/reg"],
            ),
            ("bazel", "prep", ["/opt/reg", "bazel_registry.json"]),
            # each module is called with the arguments its own documentation marks required
            (
                "ansible",
                "first_use",
                ["ansible-doc -t module -j", 'if spec.get("choices")', "json.dumps(args)"],
            ),
            # the provider is looked up under the namespace the registry names, which the fetched file carries in its name
            (
                "terraform",
                "install",
                ["ns=${file%%__*}", "registry.terraform.io/$ns/$name/$ver", 'source  = "%s/%s"'],
            ),
        ],
    )
    def test_the_commands_do_what_the_gap_said_they_did_not(self, ecosystem, phase, needles):
        text = Steps.script(ecosystem, phase)
        for needle in needles:
            assert needle in text, (ecosystem, needle)

    def test_a_gradle_install_keeps_the_path_of_the_jar_the_first_use_reads(self):
        assert "/work/jar" in Steps.script("gradle", "install")


class TestNixHasItsOwnSandboxWhereTheRunHasThePrivilegeForIt:
    def test_the_container_run_leaves_it_off_and_the_micro_vm_run_turns_it_on(self):
        run = EcosystemRuns.TABLE["nix"]
        assert dict(run.env)["CORDON_NIX_SANDBOX"] == "false"
        assert dict(run.microvm_env) == {"CORDON_NIX_SANDBOX": "true"}
