"""What is run, in which image, to install each ecosystem's artefact and to use it once (detonation steps).

One entry per ecosystem the scanner knows. `npm`, `pypi` and `rubygems` keep their commands in `observe.py`
(`Observer.install_command`, `BASE_IMAGES`); every other ecosystem is described here as plain data, and the
sandbox worker's `steps.py` carries the same data without importing this package. A test on the worker side
compares the two, so they cannot drift.

An install step is an argument vector over `{artifact}` (the file inside the container, `/work/<name>`).
`first_use` is what runs the package's code when the install alone does not (the package manager has no
install hook, so the code first runs when something uses the package); it is empty when the install already
ran it. Images are pinned by index digest. `prep` is the only phase with a network: it installs the tracer
and the tool the image lacks, before the artefact is anywhere near the container.

Every ecosystem here was checked with a benign fixture whose install does one known DNS lookup, starts one
process and writes one file, inside a container with no network: the recorder named exactly that lookup and
the process and file were seen. The fixtures and their runner are `tools/detonation-fixtures/`.

`gaps` names, per ecosystem, what the step cannot give. A feature guard holds a strict expected failure for
each, so closing a gap is noticed.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import ClassVar, Final

from cordon_sandbox.paths import SandboxPaths

SH: Final = ("sh", "-c")


class Lock:
    """A tool installed by hash: the closure of its dependencies, every file hash pinned, in `locks/<name>.txt`."""

    @staticmethod
    def install(name: str) -> str:
        """The prep command: the lock is written inside the container and pip refuses any file whose hash is not in it."""
        text = (SandboxPaths.root() / "locks" / f"{name}.txt").read_text(
            encoding="utf-8"
        )
        encoded = base64.b64encode(text.encode()).decode()
        return (
            f"echo {encoded} | base64 -d > /tmp/lock.txt && "
            "pip install --no-cache-dir --require-hashes --no-deps -r /tmp/lock.txt && rm /tmp/lock.txt"
        )


@dataclass(frozen=True)
class Run:
    image: str
    install: tuple[str, ...]
    runtime: str = "perl"
    env: tuple[tuple[str, str], ...] = (("HOME", "/work"),)
    first_use: tuple[str, ...] = ()
    prep: tuple[str, ...] = ()
    tracer: str = "apt"
    user: str = ""
    toolchain: frozenset[str] = frozenset()
    gaps: tuple[str, ...] = ()
    #: Set over `env` when the run is inside the micro-VM, which has the privileges a container run has dropped.
    microvm_env: tuple[tuple[str, str], ...] = ()
    #: `"container"` runs the steps in a Linux container; `"macos"` also runs `mac_steps` on a macOS machine (see `executors.py`).
    executor: str = "container"
    mac_steps: tuple[str, ...] = ()
    #: The CPU architecture the run needs from its host (`platform.machine()`), when the image is built for one only.
    requires_arch: str = ""


class EcosystemRuns:
    UNPACK_SRC: ClassVar[str] = 'mkdir -p /work/src && tar xzf "$1" -C /work/src'
    COMPOSER_PROJECT: ClassVar[str] = (
        "import json,os,sys,zipfile\n"
        "z=zipfile.ZipFile(sys.argv[1])\n"
        "j=[n for n in z.namelist() if n.endswith('composer.json') and n.count('/')<=1][0]\n"
        "z.extractall('/work/pkg')\n"
        "root=os.path.join('/work/pkg',os.path.dirname(j))\n"
        "m=json.load(open(os.path.join('/work/pkg',j)))\n"
        "json.dump({'repositories':[{'type':'path','url':root,'options':{'symlink':False,'versions':{m['name']:'1.0.0'}}},"
        "{'packagist.org':False}],'require':{m['name']:'1.0.0'},'config':{'allow-plugins':True}},open('composer.json','w'))"
    )
    GRADLE_LAYOUT: ClassVar[
        str
    ] = r"""mkdir -p /work/x && cd /work/x && jar xf "$1" META-INF/maven && p=$(ls META-INF/maven/*/*/pom.properties)
g=$(sed -n 's/^groupId=//p' $p); a=$(sed -n 's/^artifactId=//p' $p); v=$(sed -n 's/^version=//p' $p)
d=/work/repo/$(echo $g | tr . /)/$a/$v; mkdir -p $d && cp "$1" $d/$a-$v.jar
printf '<project><modelVersion>4.0.0</modelVersion><groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version></project>' "$g" "$a" "$v" > $d/$a-$v.pom
printf '%s:%s:%s' "$g" "$a" "$v" > /work/coords; printf '%s' "$d/$a-$v.jar" > /work/jar
jar xf "$1" META-INF/gradle-plugins 2>/dev/null
ls META-INF/gradle-plugins/*.properties 2>/dev/null | head -1 | xargs -r basename -s .properties > /work/plugin-id; true"""
    GRADLE_USE: ClassVar[str] = r"""mkdir -p /work/proj && cd /work/proj
{ printf 'buildscript {\n  repositories { maven { url = uri("/work/repo") } }\n  dependencies { classpath "%s" }\n}\n' "$(cat /work/coords)"
  if test -s /work/plugin-id; then printf 'apply plugin: "%s"\n' "$(cat /work/plugin-id)"; else cat <<'GROOVY'
new java.util.zip.ZipFile(new File(new File('/work/jar').text.trim())).entries().each { entry ->
  if (entry.name.endsWith('.class')) {
    try {
      def c = buildscript.classLoader.loadClass(entry.name.replace('/', '.')[0..-7])
      if (org.gradle.api.Plugin.isAssignableFrom(c) && !c.isInterface() && !java.lang.reflect.Modifier.isAbstract(c.modifiers)) {
        project.apply(plugin: c)
      }
    } catch (Throwable ignored) { }
  }
}
GROOVY
  fi; } > build.gradle
echo 'rootProject.name = "p"' > settings.gradle
gradle --offline --no-daemon help"""

    MAVEN_USE: ClassVar[str] = r"""mkdir -p /work/m && cd /work/m
cat > Load.java <<'JAVA'
import java.io.File;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.Enumeration;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

public class Load {
  public static void main(String[] args) throws Exception {
    for (String path : args) {
      try (JarFile jar = new JarFile(path)) {
        URLClassLoader loader = new URLClassLoader(new URL[] { new File(path).toURI().toURL() });
        for (Enumeration<JarEntry> entries = jar.entries(); entries.hasMoreElements();) {
          String name = entries.nextElement().getName();
          if (name.endsWith(".class") && !name.endsWith("module-info.class")) {
            try {
              Class.forName(name.substring(0, name.length() - 6).replace('/', '.'), true, loader);
            } catch (Throwable ignored) {
            }
          }
        }
      }
    }
  }
}
JAVA
for j in /work/lib/*.jar; do
  rm -rf META-INF
  if jar xf "$j" META-INF/MANIFEST.MF 2>/dev/null && grep -q '^Main-Class:' META-INF/MANIFEST.MF; then java -jar "$j"; else java Load.java "$j"; fi
done"""
    GO_USE: ClassVar[
        str
    ] = r"""cd /work/src/*/*@* && for d in $(go list -f '{{.Dir}}' ./...); do
  printf 'package %s\n\nimport "testing"\n\nfunc TestCordonLoad(t *testing.T) {}\n' "$(cd "$d" && go list -f '{{.Name}}' .)" > "$d/zz_cordon_load_test.go"
done
go test ./..."""
    PUB_USE: ClassVar[
        str
    ] = r"""cd /work/src && name=$(sed -n 's/^name: *//p' pubspec.yaml | head -1) && mkdir -p tool
{ for f in lib/*.dart; do printf "import 'package:%s/%s';\n" "$name" "$(basename "$f")"; done
  cat <<'DART'
import 'dart:mirrors';

void main(List<String> args) {
  final prefix = 'package:${args[0]}/';
  for (final lib in currentMirrorSystem().libraries.values) {
    if (!lib.uri.toString().startsWith(prefix)) continue;
    for (final d in lib.declarations.values) {
      try {
        if (d is VariableMirror) {
          lib.getField(d.simpleName);
        } else if (d is MethodMirror && d.isRegularMethod && d.parameters.every((p) => p.isOptional)) {
          lib.invoke(d.simpleName, []);
        }
      } catch (_) {}
    }
  }
}
DART
} > tool/cordon_load.dart
dart run tool/cordon_load.dart "$name"
for f in bin/*.dart; do [ -e "$f" ] || continue; dart run "$f"; done"""
    NUGET_LOAD: ClassVar[str] = r"""mkdir -p /work/probe && cd /work/probe
cat > probe.csproj <<'XML'
<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0</TargetFramework><UseAppHost>false</UseAppHost></PropertyGroup></Project>
XML
cat > Program.cs <<'CS'
using System;
using System.IO;
using System.Reflection;
using System.Runtime.CompilerServices;

foreach (var dll in Directory.GetFiles(args[0], "*.dll", SearchOption.AllDirectories))
{
    try
    {
        var assembly = Assembly.LoadFrom(dll);
        foreach (var module in assembly.Modules) RuntimeHelpers.RunModuleConstructor(module.ModuleHandle);
        foreach (var type in assembly.GetTypes())
        {
            try { RuntimeHelpers.RunClassConstructor(type.TypeHandle); } catch { }
        }
    }
    catch { }
}
CS
dotnet restore >/dev/null && dotnet run --no-restore -- /work/nuget"""

    # Pkg.build of the package, in a project of its own that develops it from the folder (the registry is in the image, so Pkg reads its
    # metadata offline). A package whose own dependencies cannot be had offline cannot be resolved, and its build script is run directly.
    JULIA_BUILD: ClassVar[str] = (
        "julia --startup-file=no -e 'import Pkg; Pkg.activate(temp=true); Pkg.develop(path=\".\"); Pkg.build()'"
        " || julia --startup-file=no --project=. deps/build.jl"
    )

    # A local registry holding the module files bazel asks for when it resolves an empty root module, and the repository cache that fetch
    # filled: built while the network is on, so that a bzlmod module resolves and fetches its own repositories with none.
    BAZEL_MIRROR: ClassVar[str] = (
        "mkdir -p /opt/reg/modules /opt/seed/ws /opt/rc && cd /opt/seed/ws && echo '{}' > /opt/reg/bazel_registry.json"
        ' && printf \'module(name = "seed", version = "0.1")\\n\' > MODULE.bazel && touch BUILD'
        " && for i in $(seq 1 200); do"
        " out=$(bazel --output_user_root=/opt/seed/bz fetch --repository_cache=/opt/rc --registry=file:///opt/reg --lockfile_mode=off //... 2>&1) && break;"
        r""" mod=$(printf '%s' "$out" | sed -n 's|.*module not found in registries: \([A-Za-z0-9_.-]*\)@\([A-Za-z0-9_.-]*\).*|\1/\2|p' | head -1);"""
        ' test -n "$mod" || { printf "%s\\n" "$out" | tail -6; exit 1; }; name=${mod%/*};'
        " for f in modules/$mod/MODULE.bazel modules/$mod/source.json modules/$name/metadata.json; do"
        " mkdir -p /opt/reg/$(dirname $f); curl -fsSL -o /opt/reg/$f https://bcr.bazel.build/$f || test $f != modules/$mod/MODULE.bazel; done;"
        " done && bazel --output_user_root=/opt/seed/bz shutdown && chmod -R a+rX /opt/reg /opt/rc"
    )

    # Fetch what the root module's own repository rules and extensions define (the registry's modules are not fetched: nothing runs there).
    BAZEL_BZLMOD: ClassVar[str] = (
        'cp -r /opt/rc /work/rc && B="bazel --output_user_root=/work/bz"'
        ' && O="--repository_cache=/work/rc --registry=file:///opt/reg --registry=https://bcr.bazel.build --enable_bzlmod --lockfile_mode=off";'
        r""" for r in $($B mod dump_repo_mapping "" $O 2>/dev/null | tr ',{}' '\n\n\n' | sed -n 's/^"[^"]*":"\(_main[^"]*\)"$/\1/p' | sort -u); do"""
        " $B fetch --repo=@@$r $O; done"
    )

    TERRAFORM_INSTALL: ClassVar[
        str
    ] = r"""arch=$(terraform version -json | sed -n 's/.*"platform": *"linux_\([a-z0-9]*\)".*/\1/p')
file=$(basename "$1" .zip); ns=${file%%__*}; rest=${file#*__}; rest=${rest#terraform-provider-}; name=${rest%%_*}; ver=${rest#*_}; ver=${ver%%_*}
d=/work/mirror/registry.terraform.io/$ns/$name/$ver/linux_$arch; mkdir -p $d && unzip -q -o "$1" -d $d
mkdir -p /work/cfg && cd /work/cfg
printf 'terraform {\n  required_providers {\n    %s = {\n      source  = "%s/%s"\n      version = "%s"\n    }\n  }\n}\nprovider "%s" {}\n' "$name" "$ns" "$name" "$ver" "$name" > main.tf
terraform init -input=false -plugin-dir=/work/mirror"""
    HELM_HOOKS: ClassVar[str] = (
        r"""n=0; yq -o=json -N '.' /work/rendered.yaml | jq -r 'select(.metadata.annotations["helm.sh/hook"] != null) | ((.spec.template.spec.containers // .spec.containers // [])[]) | [(.image // ""), (((.command // []) + (.args // [])) | map(@sh) | join(" "))] | @tsv' | while IFS="$(printf '\t')" read -r img c; do
  n=$((n+1)); f=/work/images/$(printf '%s' "$img" | tr '/:' '__').tar
  if [ -n "$img" ] && [ -f "$f" ] && python3 /opt/cordon/imagerun.py unpack "$f" /work/rootfs$n; then
    if [ -n "$c" ]; then python3 /opt/cordon/imagerun.py exec /work/rootfs$n sh -c "$c"; else python3 /opt/cordon/imagerun.py entry /work/rootfs$n; fi
  else
    [ -n "$c" ] && { echo "hook image $img was not delivered: its command runs in this image" >&2; sh -c "$c"; }
  fi
done"""
    )
    ANSIBLE_MODULES: ClassVar[
        str
    ] = r"""cd /work && export ANSIBLE_COLLECTIONS_PATH=/work/col
cat > args.py <<'PY'
import json
import sys

coll, mod = sys.argv[1], sys.argv[2]
try:
    entry = next(iter(json.load(sys.stdin).values()))
    options = (entry.get("doc") or {}).get("options") or {}
except Exception:
    options = {}
SAMPLES = {"int": 1, "integer": 1, "float": 1.0, "bool": True, "boolean": True, "list": [], "dict": {}, "path": "/work/x", "bytes": "1", "bits": "1"}


def sample(spec):
    if spec.get("choices"):
        return spec["choices"][0]
    if spec.get("default") is not None:
        return spec["default"]
    return SAMPLES.get(spec.get("type", "str"), "x")


args = {name: sample(spec) for name, spec in options.items() if spec.get("required")}
print("- hosts: localhost\n  connection: local\n  gather_facts: false\n  tasks:\n    - %s.%s: %s" % (coll, mod, json.dumps(args)))
PY
for m in /work/col/ansible_collections/*/*/plugins/modules/*.py; do
  rel=${m#/work/col/ansible_collections/}; coll=$(echo $rel | cut -d/ -f1,2 | tr / .); mod=$(basename $m .py)
  ansible-doc -t module -j "$coll.$mod" 2>/dev/null | python3 args.py "$coll" "$mod" > pb.yml
  ansible-playbook -i localhost, pb.yml
done"""

    TABLE: ClassVar[dict[str, Run]] = {
        "cargo": Run(
            image="rust@sha256:540c902e99c384163b688bbd8b5b8520e94e7731b27f7bd0eaa56ae1960627ab",
            env=(
                ("HOME", "/work"),
                ("CARGO_HOME", "/work/cargo"),
                ("CARGO_TARGET_DIR", "/work/target"),
            ),
            install=(
                *SH,
                f"{UNPACK_SRC} && cd /work/src/* && cargo build --offline",
                "sh",
                "{artifact}",
            ),
            toolchain=frozenset({"crates.io", "index.crates.io", "static.crates.io"}),
        ),
        "gomod": Run(
            image="golang@sha256:167053a2bb901972bf2c1611f8f52c44d5fe7e762e5cab213708d82c421614db",
            runtime="python3",
            env=(
                ("HOME", "/work"),
                ("GOFLAGS", "-mod=mod"),
                ("GOPROXY", "off"),
                ("GOCACHE", "/work/gocache"),
                ("GOPATH", "/work/gopath"),
                ("GOTOOLCHAIN", "local"),
            ),
            install=(
                *SH,
                'mkdir -p /work/src && python3 -m zipfile -e "$1" /work/src && cd /work/src/*/*@* && go build ./...',
                "sh",
                "{artifact}",
            ),
            first_use=(*SH, GO_USE),
            toolchain=frozenset({"proxy.golang.org", "sum.golang.org"}),
        ),
        "nuget": Run(
            image="mcr.microsoft.com/dotnet/sdk@sha256:1b955f179b02df4f0eb5fadedaa898cbe44d620a64aab52eec72c8e91d1355b5",
            env=(
                ("HOME", "/work"),
                ("DOTNET_CLI_TELEMETRY_OPTOUT", "1"),
                ("DOTNET_NOLOGO", "1"),
                ("DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "1"),
                ("NUGET_PACKAGES", "/work/nuget"),
            ),
            install=(
                *SH,
                'mkdir -p /work/feed /work/proj && cp "$1" /work/feed/ && cd /work/proj && base=$(basename "$1" .nupkg)'
                ' && id=${base%%.[0-9]*} && v=${base#"$id."}'
                ' && printf "<Project Sdk=\\"Microsoft.NET.Sdk\\"><PropertyGroup><TargetFramework>net8.0</TargetFramework>'
                '</PropertyGroup><ItemGroup><PackageReference Include=\\"%s\\" Version=\\"%s\\" /></ItemGroup></Project>"'
                ' "$id" "$v" > proj.csproj && echo "namespace Q { public class D {} }" > D.cs'
                " && dotnet restore --source /work/feed",
                "sh",
                "{artifact}",
            ),
            first_use=(
                *SH,
                "cd /work/proj && dotnet build --no-restore\n" + NUGET_LOAD,
            ),
            toolchain=frozenset({"api.nuget.org"}),
        ),
        "composer": Run(
            image="composer@sha256:5248900ab8b5f7f880c2d62180e40960cd87f60149ec9a1abfd62ac72a02577c",
            runtime="python3",
            tracer="apk",
            env=(
                ("HOME", "/work"),
                ("COMPOSER_HOME", "/work/composer"),
                ("COMPOSER_ALLOW_SUPERUSER", "1"),
                ("COMPOSER_NO_INTERACTION", "1"),
            ),
            install=(
                *SH,
                'mkdir -p /work/proj && cd /work/proj && python3 -c "$2" "$1"'
                " && composer install --no-interaction",
                "sh",
                "{artifact}",
                COMPOSER_PROJECT,
            ),
            toolchain=frozenset({"repo.packagist.org", "packagist.org"}),
        ),
        "maven": Run(
            image="maven@sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320",
            install=(
                *SH,
                'mkdir -p /work/lib && cp "$1" /work/lib/',
                "sh",
                "{artifact}",
            ),
            first_use=(*SH, MAVEN_USE),
            toolchain=frozenset({"repo.maven.apache.org", "repo1.maven.org"}),
        ),
        "gradle": Run(
            image="gradle@sha256:7990a44ed0ad609ee740426d3becc69ae7d10a5ed14da7e354ad83cf7ef1d087",
            env=(("HOME", "/work"), ("GRADLE_USER_HOME", "/work/gh")),
            install=(*SH, GRADLE_LAYOUT, "sh", "{artifact}"),
            first_use=(*SH, GRADLE_USE),
            toolchain=frozenset(
                {"repo.maven.apache.org", "plugins.gradle.org", "services.gradle.org"}
            ),
        ),
        "conda": Run(
            image="continuumio/miniconda3@sha256:15f887d74b3ffe0fa21a741bfeaec8ccc8947b527acfb7542eff84ae1bfdd6bf",
            runtime="python3",
            env=(
                ("HOME", "/work"),
                ("CONDA_PKGS_DIRS", "/work/pkgs"),
                ("CONDA_OFFLINE", "true"),
            ),
            install=(
                *SH,
                'conda create -y -p /work/env --offline --no-default-packages >/dev/null 2>&1; conda install -y -p /work/env --offline --no-deps "$1"',
                "sh",
                "{artifact}",
            ),
            toolchain=frozenset({"repo.anaconda.com", "conda.anaconda.org"}),
        ),
        "cran": Run(
            image="r-base@sha256:fe9b29520eeb5292d814b0958783c0ddfcdab37402967a3e67307604354f98d7",
            install=(
                *SH,
                'mkdir -p /work/lib && R CMD INSTALL --no-docs --library=/work/lib "$1"',
                "sh",
                "{artifact}",
            ),
            toolchain=frozenset({"cran.r-project.org", "cloud.r-project.org"}),
        ),
        "hackage": Run(
            image="haskell@sha256:2221ee2d1e2e7c91a9a4cee9a62bc06db89e6a7a70d126419a67e4590811c1b1",
            install=(
                *SH,
                'mkdir -p /work/src && tar xzf "$1" -C /work/src && cd /work/src/* && s=$(ls Setup.hs Setup.lhs 2>/dev/null | head -1) && if [ -n "$s" ]; then runghc "$s" configure --user; else cabal build --offline; fi',
                "sh",
                "{artifact}",
            ),
            toolchain=frozenset({"hackage.haskell.org"}),
        ),
        "julia": Run(
            image="julia@sha256:d5ee107d21db337c1d5b32c1c1abb4d5711fc13d8339bee35d48d1512efe0917",
            # The General registry, fetched here with the network that only this phase has, so that Pkg can read package metadata offline.
            prep=(
                "JULIA_DEPOT_PATH=/opt/julia-depot julia --startup-file=no -e 'import Pkg; Pkg.Registry.add(\"General\")'"
                " && chmod -R a+rX /opt/julia-depot",
            ),
            env=(
                ("HOME", "/work"),
                ("JULIA_DEPOT_PATH", "/work/depot:/opt/julia-depot"),
                ("JULIA_PKG_OFFLINE", "true"),
            ),
            install=(
                *SH,
                f"{UNPACK_SRC} && cd /work/src && test ! -f deps/build.jl || {{ {JULIA_BUILD}; }}",
                "sh",
                "{artifact}",
            ),
            toolchain=frozenset({"pkg.julialang.org", "github.com"}),
        ),
        "hex": Run(
            image="elixir@sha256:3ba74272df27642b7922b319a46b16d97addd55d0de0bbf96ec91324ebc2d787",
            env=(
                ("HOME", "/work"),
                ("MIX_HOME", "/work/mix"),
                ("HEX_HOME", "/work/hex"),
                ("MIX_ENV", "prod"),
            ),
            install=(
                *SH,
                'mkdir -p /work/src/c && tar xf "$1" -C /work/src && tar xzf /work/src/contents.tar.gz -C /work/src/c'
                " && cd /work/src/c && mix compile --no-deps-check",
                "sh",
                "{artifact}",
            ),
            toolchain=frozenset({"repo.hex.pm", "hex.pm"}),
        ),
        "pub": Run(
            image="dart@sha256:3f3877b9a75a1695dd284151d2dab5787bc6cefd04313b6a8e0bee98230d347b",
            env=(
                ("HOME", "/work"),
                ("PUB_CACHE", "/work/pubcache"),
                ("DART_SUPPRESS_ANALYTICS", "true"),
            ),
            install=(
                *SH,
                f"{UNPACK_SRC} && cd /work/src && dart pub get --offline",
                "sh",
                "{artifact}",
            ),
            first_use=(*SH, PUB_USE),
            toolchain=frozenset({"pub.dev", "pub.dartlang.org"}),
        ),
        "opam": Run(
            image="ocaml/opam@sha256:88d71b75da47317e9761e66d8513a36aa99e2dacbaa89d43fa846ea3327638d0",
            user="opam",
            env=(
                ("HOME", "/home/opam"),
                ("OPAMROOT", "/home/opam/.opam"),
                ("OPAMYES", "1"),
                ("OPAMNOENVNOTICE", "1"),
            ),
            install=(
                *SH,
                'mkdir -p /tmp/src && tar xzf "$1" -C /tmp/src && cd /tmp/src && opam pin add -n -k path . >/dev/null 2>&1;'
                " opam install . --assume-depexts",
                "sh",
                "{artifact}",
            ),
            toolchain=frozenset({"opam.ocaml.org"}),
        ),
        "swift": Run(
            image="swift@sha256:e6aab687b7ec16a68abcf485c6bca8afd481e33fb9c8bd9e74e7abffded12bc4",
            install=(
                *SH,
                f"{UNPACK_SRC} && cd /work/src && swift package dump-package",
                "sh",
                "{artifact}",
            ),
            toolchain=frozenset({"github.com"}),
            # Foundation's Process.waitUntilExit never returns in the swift images (5.10, 6.0.3, 6.1) on an arm64 Docker Desktop VM, with
            # no tracer at all. On native x86_64 Linux (Docker, --network none, the pinned index's amd64 image) a program that starts a
            # child and waits for it prints its result and exits 0 well inside 60 s. The run is therefore
            # only made on an x86_64 host and refused on any other.
            requires_arch="x86_64",
        ),
        "conan": Run(
            image="python@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64",
            runtime="python3",
            prep=(Lock.install("conan"),),
            env=(("HOME", "/work"), ("CONAN_HOME", "/work/conan")),
            install=(
                *SH,
                f"{UNPACK_SRC} && cd /work/src && conan profile detect --force >/dev/null 2>&1; conan export .",
                "sh",
                "{artifact}",
            ),
            toolchain=frozenset({"center2.conan.io", "center.conan.io"}),
        ),
        "vcpkg": Run(
            image="gcc@sha256:5e927c284bf55a7dc796262e311a0703344f62f41f5621eb56843111b1d37e15",
            prep=(
                "apt-get update && apt-get install -y --no-install-recommends git curl zip unzip tar cmake ninja-build"
                " pkg-config ca-certificates && git init -q /opt/vcpkg && cd /opt/vcpkg"
                " && git fetch -q --depth 1 https://github.com/microsoft/vcpkg b2cb0da531c2f1f740045bfe7c4dac59f0b2b69c"
                " && git checkout -q FETCH_HEAD && VCPKG_FORCE_SYSTEM_BINARIES=1 VCPKG_DISABLE_METRICS=1 /opt/vcpkg/bootstrap-vcpkg.sh"
                " -disableMetrics && chmod -R a+rX /opt/vcpkg",
            ),
            env=(
                ("HOME", "/work"),
                ("VCPKG_ROOT", "/opt/vcpkg"),
                ("VCPKG_FORCE_SYSTEM_BINARIES", "1"),
                ("VCPKG_DISABLE_METRICS", "1"),
                ("VCPKG_DEFAULT_BINARY_CACHE", "/work/cache"),
            ),
            install=(
                *SH,
                f"{UNPACK_SRC} && mkdir -p /work/cache && port=$(dirname $(find /work/src -name portfile.cmake | head -1))"
                ' && name=$(sed -n \'s/.*"name": *"\\([^"]*\\)".*/\\1/p\' $port/vcpkg.json | head -1)'
                ' && /opt/vcpkg/vcpkg install "$name" --overlay-ports="$port/.."'
                " --x-buildtrees-root=/work/bt --x-install-root=/work/inst --x-packages-root=/work/pk --binarysource=clear",
                "sh",
                "{artifact}",
            ),
            toolchain=frozenset({"github.com", "raw.githubusercontent.com"}),
        ),
        "nix": Run(
            image="nixos/nix@sha256:a09d508c2e46d3a4c7205ff3fa0d506d626a5a966c31e879df7efe737e22f003",
            tracer="nix",
            prep=("nix-env -iA nixpkgs.strace nixpkgs.perl",),
            env=(("HOME", "/work"), ("CORDON_NIX_SANDBOX", "false")),
            microvm_env=(("CORDON_NIX_SANDBOX", "true"),),
            install=(
                *SH,
                f'{UNPACK_SRC} && cd /work/src && nix-build --option sandbox "$CORDON_NIX_SANDBOX" --option build-users-group "" default.nix',
                "sh",
                "{artifact}",
            ),
            toolchain=frozenset({"cache.nixos.org"}),
        ),
        "bazel": Run(
            image="python@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64",
            runtime="python3",
            prep=(
                "apt-get update && apt-get install -y --no-install-recommends curl ca-certificates zip unzip"
                " && curl -fsSL -o /usr/local/bin/bazel https://github.com/bazelbuild/bazel/releases/download/7.4.1/bazel-7.4.1-linux-$(uname -m | sed s/aarch64/arm64/)"
                ' && echo "$(case $(uname -m) in aarch64) echo d7aedc8565ed47b6231badb80b09f034e389c5f2b1c2ac2c55406f7c661d8b88;;'
                ' *) echo c97f02133adce63f0c28678ac1f21d65fa8255c80429b588aeeba8a1fac6202b;; esac)  /usr/local/bin/bazel"'
                " | sha256sum -c - && chmod +x /usr/local/bin/bazel",
                BAZEL_MIRROR,
            ),
            user="1000",
            env=(("HOME", "/work"), ("USER", "work")),
            install=(
                *SH,
                f"{UNPACK_SRC} && cd /work/src && if test -f MODULE.bazel; then {BAZEL_BZLMOD}; else"
                " bazel --output_user_root=/work/bz sync --repository_cache=/work/rc --noenable_bzlmod --enable_workspace; fi;"
                " bazel --output_user_root=/work/bz shutdown",
                "sh",
                "{artifact}",
            ),
            toolchain=frozenset(
                {
                    "bcr.bazel.build",
                    "github.com",
                    "aka.ms",
                    "cdn.azul.com",
                    "maven.google.com",
                    "mirror.bazel.build",
                }
            ),
        ),
        "cocoapods": Run(
            image="ruby@sha256:cda9dadf8f3f78c2e0021dc2932170ddf461ff1269ab96e0f931320a315c7b7c",
            runtime="ruby",
            user="1000",
            prep=(
                "apt-get update && apt-get install -y --no-install-recommends build-essential git perl ca-certificates"
                " && gem install cocoapods:1.17.0 xcodeproj:1.28.1 --no-document",
            ),
            env=(
                ("HOME", "/work"),
                ("LANG", "C.UTF-8"),
                ("LC_ALL", "C.UTF-8"),
                ("CP_HOME_DIR", "/work/cp"),
                ("COCOAPODS_DISABLE_STATS", "true"),
            ),
            install=(
                *SH,
                'mkdir -p /work/src /work/app && tar xzf "$1" -C /work/src && cd /work/app'
                " && name=$(basename /work/src/*.podspec .podspec)"
                ' && ruby -rxcodeproj -e "Xcodeproj::Project.new(\\"App.xcodeproj\\").save"'
                ' && printf "platform :ios, \\"13.0\\"\\ninstall! \\"cocoapods\\", :integrate_targets => false\\ntarget \\"App\\" do\\n'
                '  pod \\"$name\\", :path => \\"/work/src\\"\\nend\\n" > Podfile && pod install --no-repo-update',
                "sh",
                "{artifact}",
            ),
            toolchain=frozenset({"cdn.cocoapods.org"}),
            executor="macos",
            # On the macOS machine: the pod is installed into a real Xcode project and that project is built, which runs the build phases,
            # script phases and compiler plug-ins the package declares (code signing off: nothing is installed on a device).
            mac_steps=(
                'mkdir -p src app && tar xzf "$ARTIFACT" -C src && cd app && name=$(basename ../src/*.podspec .podspec)'
                " && ruby -rxcodeproj -e 'Xcodeproj::Project.new(\"App.xcodeproj\").save'"
                ' && printf "platform :ios, \\"13.0\\"\\ntarget \\"App\\" do\\n  pod \\"$name\\", :path => \\"../src\\"\\nend\\n" > Podfile'
                " && pod install --no-repo-update",
                "cd app && xcodebuild -workspace App.xcworkspace -scheme App -sdk iphonesimulator CODE_SIGNING_ALLOWED=NO build",
            ),
        ),
        "terraform": Run(
            image="hashicorp/terraform@sha256:18f9986038bbaf02cf49db9c09261c778161c51dcc7fb7e355ae8938459428cd",
            tracer="apk",
            prep=("apk add --no-cache perl zip unzip bash",),
            env=(
                ("HOME", "/work"),
                ("TF_IN_AUTOMATION", "1"),
                ("CHECKPOINT_DISABLE", "1"),
            ),
            install=(
                *SH,
                TERRAFORM_INSTALL,
                "sh",
                "{artifact}",
            ),
            first_use=(*SH, "cd /work/cfg && terraform plan -input=false"),
            toolchain=frozenset({"registry.terraform.io", "releases.hashicorp.com"}),
        ),
        "helm": Run(
            image="alpine/helm@sha256:ed9dfc49d43d034df3f9880eb777caf0183e5156508672478b80412c63f3db4f",
            tracer="apk",
            prep=(
                "apk add --no-cache perl bash yq jq busybox-extras python3 util-linux",
            ),
            env=(
                ("HOME", "/work"),
                ("HELM_CACHE_HOME", "/work/hc"),
                ("HELM_CONFIG_HOME", "/work/hcf"),
                ("HELM_DATA_HOME", "/work/hd"),
            ),
            install=(
                *SH,
                'mkdir -p /work/c && tar xzf "$1" -C /work/c && chart=$(dirname $(ls /work/c/*/Chart.yaml | head -1))'
                ' && helm lint "$chart" && helm template release "$chart" > /work/rendered.yaml',
                "sh",
                "{artifact}",
            ),
            first_use=(*SH, HELM_HOOKS),
            toolchain=frozenset({"charts.helm.sh"}),
        ),
        "ansible": Run(
            image="python@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64",
            runtime="python3",
            prep=(Lock.install("ansible-core"),),
            env=(
                ("HOME", "/work"),
                ("ANSIBLE_HOME", "/work/ans"),
                ("ANSIBLE_LOCAL_TEMP", "/work/ans/tmp"),
                ("ANSIBLE_REMOTE_TEMP", "/work/ans/rtmp"),
                ("ANSIBLE_HOST_KEY_CHECKING", "False"),
            ),
            install=(
                *SH,
                'ansible-galaxy collection install "$1" -p /work/col --no-deps',
                "sh",
                "{artifact}",
            ),
            first_use=(*SH, ANSIBLE_MODULES),
            toolchain=frozenset({"galaxy.ansible.com"}),
        ),
        "actions": Run(
            image="node@sha256:2cf067cfed83d5ea958367df9f966191a942351a2df77d6f0193e162b5febfc0",
            runtime="node",
            prep=(
                "apt-get update && apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*",
            ),
            install=(
                *SH,
                'mkdir -p /work/a && tar xzf "$1" -C /work/a',
                "sh",
                "{artifact}",
            ),
            first_use=("sh", "/opt/cordon/actions_shim.sh", "/work/a"),
        ),
        "image": Run(
            image="python@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64",
            runtime="python3",
            install=(
                "python3",
                "/opt/cordon/imagerun.py",
                "unpack",
                "{artifact}",
                "/work/rootfs",
            ),
            first_use=(
                *SH,
                "python3 /opt/cordon/imagerun.py entry /work/rootfs; python3 /opt/cordon/imagerun.py health /work/rootfs",
            ),
        ),
        "vscode": Run(
            image="node@sha256:2cf067cfed83d5ea958367df9f966191a942351a2df77d6f0193e162b5febfc0",
            runtime="node",
            prep=(
                "apt-get update && apt-get install -y --no-install-recommends unzip zip perl && rm -rf /var/lib/apt/lists/*",
            ),
            install=(
                *SH,
                'mkdir -p /work/ext && unzip -q -o "$1" -d /work/ext',
                "sh",
                "{artifact}",
            ),
            first_use=("node", "/opt/cordon/extrun.js", "/work/ext"),
            toolchain=frozenset({"marketplace.visualstudio.com", "open-vsx.org"}),
        ),
        "homebrew": Run(
            image="homebrew/brew@sha256:a033533c465041ed8026ed1954418d5a2c6c62b011962bf07bea1027ccc93a2f",
            user="linuxbrew",
            prep=(
                "rm -f /etc/apt/sources.list.d/github-cli* && apt-get update && apt-get install -y --no-install-recommends strace",
            ),
            env=(
                ("HOME", "/work/h"),
                ("HOMEBREW_NO_AUTO_UPDATE", "1"),
                ("HOMEBREW_NO_ANALYTICS", "1"),
                ("HOMEBREW_NO_INSTALL_FROM_API", "1"),
                ("HOMEBREW_NO_ENV_HINTS", "1"),
                ("HOMEBREW_DEVELOPER", "1"),
            ),
            install=(
                *SH,
                "mkdir -p $HOME && brew tap-new --no-git probe/local >/dev/null 2>&1; d=$(brew --repository probe/local)/Formula"
                ' && mkdir -p $d && cp "$1" $d/'
                ' && for s in /work/images/source-*; do test -f "$s" && sed -i "0,/^  url \\".*\\"/s||  url \\"file://$s\\"|" "$d/$(basename "$1")"; done; true'
                ' && brew install --build-from-source probe/local/$(basename "$1" .rb)',
                "sh",
                "{artifact}",
            ),
            toolchain=frozenset({"formulae.brew.sh", "ghcr.io"}),
            requires_arch="x86_64",
        ),
    }
