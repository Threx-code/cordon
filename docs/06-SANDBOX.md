# The sandbox

`cordon-sandbox` installs a package under isolation and reports what it did. It
is the one part of this project that executes untrusted code, and it is kept
separate from the scanner in every way that matters.

```
 cordon-scanner scan ... ---X--->  (no path)  ---X--->  cordon_sandbox
   reads, never runs                                       runs, only when asked

 src/cordon_scanner/   imports nothing from cordon_sandbox   (tests/unit/sandbox/test_sandbox.py)
 src/cordon_sandbox/   imports cordon_scanner.version only (the User-Agent string)
 pyproject.toml        [project.scripts]  cordon-scanner = ...   cordon-sandbox = ...
```

Cordon's core promise is that the scanner never executes the code it scans.
That is a security property, not a limitation, so the component that does run
code has its own entry point, is not imported by the scanner, and is not
reachable from `cordon-scanner scan`.

## Why it exists

The static tiers resolve constant-derived obfuscation (aliased imports, bound
names, spliced strings, computed dispatch) and turn what they cannot resolve
into a signal of its own. What none of that decides is behaviour that only
exists while the code runs: a target decoded from a network response, logic
gated on a fetched value. Only a tool that runs the code observes that.

## Using it

```bash
cordon-sandbox pypi requests==2.31.0 --sandbox
cordon-sandbox npm left-pad --sandbox --json
cordon-sandbox rubygems rake --sandbox --fail-on high
```

| Argument | Meaning |
|---|---|
| `ecosystem` | `npm`, `pypi` or `rubygems` |
| `package` | name, optionally with a version specifier |
| `--sandbox` | required; confirms you mean to execute the package |
| `--clock-shift DAYS` | second install with the install's clock this many days ahead (default 400; 0 skips it) |
| `--json` | the observation record as JSON |
| `--fail-on LEVEL` | `low`, `medium`, `high` or `critical`: exit 1 only for an observation at least this severe |

Exit codes: `0` nothing observed (or nothing at or above `--fail-on`), `1` something
was, `2` the component could not run (no isolation, fetch refused), `3` `--sandbox`
was not given.

## What happens, in order

```
  YOUR MACHINE
  +---------------------------------------------------------------------------------+
  |  cordon-sandbox (SandboxCli.main)                                               |
  |                                                                                 |
  |  1. IsolationRuntime.available_backend()                                        |
  |       podman, then docker; asked for rootless; runsc (gVisor) if configured     |
  |       none usable ------------------------------> exit 2, nothing downloaded    |
  |            | Backend                                                            |
  |            v                                                                    |
  |  2. ArtefactFetcher.fetch()   (no code runs; HTTPS only; fixed host allowlist)  |
  |            |<---- metadata + artefact bytes ---- registry hosts                 |
  |            |       (npm, PyPI, RubyGems; redirects re-checked at every hop)     |
  |            | Artefact (bytes, digest-checked where the registry publishes one)  |
  |            v                                                                    |
  |  3. Observer.prepare_image()   the only step with network, no package present   |
  |            |  image cordon-sandbox-base:<ecosystem>-6 (strace, libfaketime,     |
  |            |  the lookup recorder), built from a base image pinned by digest    |
  |            v                                                                    |
  |  4. Observer.observe()                                                          |
  |     +---------------------------------------------------------------------+     |
  |     |  CONTAINER   --network none  --cap-drop ALL  no-new-privileges      |     |
  |     |  no host path mounted      512m memory   128 pids   120 s limit     |     |
  |     |                                                                     |     |
  |     |   artefact <--- stdin (copied in, never bind-mounted)               |     |
  |     |                                                                     |     |
  |     |   root: strace -f (execve, connect, sendto, sendmsg), lookup        |     |
  |     |         recorder on 127.0.0.1:53, trace in /cordon-run (0700)       |     |
  |     |   uid 10001, no caps: install from the local file, scripts ENABLED  |     |
  |     |         HOME=/work (tmpfs), planted decoy credentials, CI=true      |     |
  |     +---------------------------------------------------------------------+     |
  |            | output + trace + $HOME listing + limits + lookups + decoy reads    |
  |            v                                                                    |
  |  5. second install with the clock --clock-shift days ahead (unless 0)           |
  |            | only what differed is added                                        |
  |            v                                                                    |
  |  6. report: isolation in effect, observations (prose or --json)                 |
  |            |                                                                    |
  |       nothing / below --fail-on        something (at or above --fail-on)        |
  |            v                                        v                           |
  |         exit 0                                   exit 1                         |
  +---------------------------------------------------------------------------------+
```

**Prepare.** The analysis image is built once, with network, from a base image
pinned by digest plus `strace`, `libfaketime` and the lookup recorder (for PyPI
also `setuptools` and `wheel`, pinned by version and hash). Only this project's
own Dockerfile runs here; the package under analysis is not present.

**Fetch.** The artefact is downloaded over HTTP from the registry. Downloading
a tarball executes nothing. This is deliberately not `pip download`, which runs
`setup.py egg_info` to resolve a source distribution and would run the payload
on the host before any sandbox existed. The URL comes from the registry's own
JSON, so scheme and host are checked against a fixed allowlist at every hop,
the file name is cleaned before it becomes a path, and the download is capped at
256 MiB with a 30-second timeout.

**Observe.** The artefact is streamed into a container with no network interface
and no host filesystem, and installed from the local file with the index
disabled (`npm install --offline`, `pip install --no-index`, `gem install
--local`). Lifecycle scripts stay enabled: they are the reason to run anything,
and `--ignore-scripts` would give a clean observation of a package whose whole
payload is a postinstall hook.

## What it refuses to do

If isolation cannot be established, it does not run the code. Not with a
warning, not with reduced isolation, not on the host: it exits `2` and says
why, and there is no override flag. A sandbox that degrades to no sandbox is
worse than none, because the person who asked for it believes they are
protected.

## What the isolation is, and is not

```
  IN THE RUN                                   NOT IN THE RUN
  -----------------------------------------    -------------------------------------
  --network none                               any host path (artefact arrives on stdin)
  --cap-drop ALL, then SYS_PTRACE, CHOWN,      the install holding any capability
    SETUID, SETGID for the root tracer only      (setpriv: uid 10001, no groups,
  --security-opt no-new-privileges               no caps, no_new_privs)
  --memory 512m  --pids-limit 128              a read-only root (see below)
  writable layer capped at 1G (where the       a surviving container: /work and /tmp
    storage driver can enforce it)               are tmpfs, 256m each, discarded
  120 s wall clock
```

- The memory and process ceilings are read back from inside the run. A rootless
  daemon without cgroup delegation accepts the flags and discards them, so the
  report says whether they were enforced and does not assume it.
- The container filesystem is writable on purpose. A read-only root meant a
  payload writing to `/etc/cron.d` simply failed, and the run reported "the
  install failed" rather than "it tried to persist". Nothing on the host is
  reachable either way; that is what the absent mounts do.
- A container boundary is a kernel boundary, and a kernel exploit crosses it. A
  rootless runtime means an escape lands unprivileged; a root-owned one means it
  lands as root. The report says which was used.
- Where gVisor (`runsc`) is configured in the runtime, it is used: the host
  kernel then sees a small fixed surface instead of the whole syscall table. It
  is not required, and whether it was used is printed with the result.
- The tracer, its trace, the lookup log and the run's random nonce belong to
  root, out of the install's reach. Each marker in the output carries the
  nonce, so a package cannot print a forged empty trace. A payload that finds
  the nonce in its own process tree could still forge the channel; that is
  stated in the run's guarantees, and it can only hide what the package did.

## What it observes

```
  install in container
     |-- strace: execve ------------> executed             medium
     |-- strace: connect, resolver --> attempted_egress     high
     |-- lookup recorder (names) ----> attempted_egress     high   (toolchain's own names dropped)
     |-- sendto/sendmsg payload -----> sent_credentials     critical (a decoy value left)
     |-- decoy file access times ----> read_credentials     high
     |-- $HOME and overlay listing --> persistence          high
     |-- wall clock exceeded --------> timeout              medium
     |-- no trace produced ----------> not_traced           medium
     |-- a read-back never arrived --> not_observed         medium
     `-- install exited non-zero ----> install_failed       low
```

Severities are `OBSERVATION_SEVERITY` in `src/cordon_sandbox/observe.py`, on the
scanner's scale, so `--fail-on` gates a dynamic run like a static scan.

- **Trace.** `strace -f` on `execve`, `connect`, `sendto` and `sendmsg`, in the
  prepared image. `execve` is what the package ran; the report names only what
  is not the shell, interpreter or toolchain a build legitimately uses.
  `connect` is what it tried to reach, which is informative here because the
  container has no network at all.
- **Lookups.** A resolver on `127.0.0.1:53` records each name asked and answers
  NXDOMAIN; nothing is forwarded. The package manager's own registry names are
  attributed to it; any other name is reported.
- **Decoy credentials.** Every run plants fake credentials where real ones live
  (`~/.aws/credentials`, `~/.ssh/id_rsa`, `~/.docker/config.json`,
  `~/.git-credentials`, `~/.config/gh/hosts.yml`, `~/.kube/config`, `~/.pypirc`,
  `~/.netrc`, `~/.npmrc`) and in the environment (`NPM_TOKEN`, `GITHUB_TOKEN`,
  the AWS pair), generated for that run and authenticating nowhere. Afterwards
  it checks which files were read and whether a value left the process, raw,
  hex or base64. The installer's own reads (its `.npmrc`, `.netrc`) are not
  reported. The install also sees `CI=true` and the GitHub Actions variables, so
  a payload that waits for CI acts.
- **Persistence.** Writes under `/etc/cron`, `/etc/systemd`, `/etc/rc`,
  `/root/.bashrc`, `/root/.profile`, `/usr/local/bin`, `/etc/ld.so`, and shell
  profile, `.ssh`, `.gnupg`, registry-credential and proxy files under `$HOME`.
- **Clock shift.** The second install runs with `libfaketime` moving only the
  install's clock ahead, so a payload waiting for a date acts while it is
  watched. Only what differs from the first run is added.

Tracing needs `CAP_SYS_PTRACE` and a seccomp policy that permits `ptrace`. A
host that refuses either produces a run with no trace, reported as
`not_traced`, never as "nothing was executed": a check that did not run must
never look like a check that found nothing. When the tracer cannot start, the
install is run again without it, because an install that did not happen is
worth less than one that happened unobserved.

Filesystem effects and a network-free install still establish something where
tracing is unavailable. A package whose own install code fails with the artefact
present and no network needed the network at install time, which is the dropper
precondition. An ordinary build error looks the same from here, so the result
says what happened rather than what it means.

## Other ecosystems

`src/cordon_sandbox/fetch_table.py`, `fetch_oci.py` and `runs.py` describe, as
data, how to fetch and install further ecosystems and container images. The
`cordon-sandbox` command takes only `npm`, `pypi` and `rubygems`.

## The arms race, stated plainly

A payload that sleeps past the 120-second budget defeats this. So does one that
fingerprints the container and stays quiet. That is why the static tiers report
anti-analysis behaviour as a finding of its own: code that checks whether it is
being watched, and then decodes, spawns or reaches the network, has described
its own evasion. The two tiers cover each other's blind spot, and neither is
asked to be complete.
