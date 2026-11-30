# 01 · Your first scan

> **For Cordon 0.7.0.** Using another version? Open the tutorials at its tag: `https://github.com/Threx-code/cordon/tree/v<version>/tutorials`. `cordon-scanner --help` prints the link for the version you have installed.

Install Cordon once, scan the project you are in, read what it says, check a package before it
is installed, and put a hook in git so a commit that adds something hostile never lands. Then
pick the next tutorial for what you run.

```
   pipx install cordon-scanner
   cordon-scanner scan .
```

No config, no network, no setup. Cordon has no third-party runtime dependencies and runs on
Python 3.11 to 3.15.

## 1. What goes where

```
  +------------------------------------ YOUR MACHINE ------------------------------------+
  |                                                                                      |
  |   a package you are      +-----------------------------+                             |
  |   about to add --------->| 7  vet it                   |-- exit 0 --> install it     |
  |   (pkg:npm/...)          |    scan pkg:... --online    |-- exit 1 --> read first     |
  |                          +-----------------------------+-- exit 4 --> not checked    |
  |                                                                                      |
  |   the project you  ----->+-----------------------------+                             |
  |   work on                | 2  scan it                  |-- findings --> the terminal |
  |                          |    scan .                   |                             |
  |                          +-----------------------------+                             |
  |                                                                                      |
  |   every git commit ----->+-----------------------------+-- exit 0 --> commit lands   |
  |                          | 8  guard hook               |                             |
  |                          |    scan --staged            |-- a finding, an unreadable  |
  |                          +-----------------------------+   file, or no scanner at    |
  |                                                            all --> commit refused    |
  +--------------------------------------------------------------------------------------+
```

Cordon reads; it never runs the code it scans.

```
   default     asks OSV for advisories published since this release: the same request for
               everyone, naming nothing you scan
   --offline   makes no request at all (an air gap; tutorial 11)
   --online    also fetches the packages being checked, from their own registries, to read them
```

## 2. How a scan runs

```
   cordon-scanner scan .
        |
        v
   +-----------+   walk the tree    +----------------+
   | your repo |------------------->| identify       |  languages, manifests,
   | (a dir, a |                    | the target     |  lockfiles, CI files
   | file or   |                    +-------+--------+
   | an        |                            |
   | archive)  |                            v
   +-----------+                    +----------------+
                                    | detectors      |  every check that applies
                                    +-------+--------+
                                            |
                                            v
                                    +----------------+
                                    | findings       |  sorted, de-duplicated
                                    +-------+--------+
                                            |
                                            v
                                    +----------------+
                                    | report         |  to your terminal
                                    +----------------+
```

## 3. Reading a finding

```
   CRITICAL   package "left-pad" decodes a payload and executes it   MALWARE.DROPPER.001
   |          |                                                      |
   severity   what it found, in plain language                       rule id (stable)

   Run again with -v for the evidence, how the score was derived, and what to do about it.
```

## 4. Exit codes: the part CI cares about

```
   code   meaning
   ----   -----------------------------------------------------------------------
    0     clean: nothing met the failure policy
    1     findings: something met --fail-on
    2     scanner error: Cordon itself broke (never your code's fault)
    3     configuration error: bad config, policy or override
    4     incomplete: a file could not be read, or intel is older than its limit;
          with --fail-on-incomplete it fails the step
```

An incomplete scan is never a pass. Tutorial 28 explains each coverage note and what to do
about it. Any non-zero exit fails safe: `if cordon-scanner scan . ; then echo ok ; fi`.

## 5. Narrowing and tuning what you scan

```
   cordon-scanner scan . --include "src/**"        only these paths
   cordon-scanner scan . --exclude "vendor/**"     skip these (repeatable)
   cordon-scanner scan . --tracked                 only files git tracks
   cordon-scanner scan . --git-diff origin/main    only what changed against a ref
   cordon-scanner scan . --staged                  only what is staged

   --severity LEVEL      report at or above   info | low | medium | high | critical
   --fail-on LEVEL       fail the build at or above this severity
   --quiet / --verbose   findings only / the evidence and the score derivation
```

## 6. Install it once, apart from what it scans

```
   pipx install cordon-scanner        (or: uv tool install cordon-scanner)
   cordon-scanner --version
   cordon-scanner verify              the installation, checked against its own RECORD
```

`verify` exits 4 rather than 0 when offline: it can say the files match their RECORD, but
whoever can edit the files can edit the RECORD too, so it never claims more than that
(`cordon-scanner help verify` lists every exit code).

## 7. Vet a package before you install it

```
   cordon-scanner scan pkg:npm/left-pad@1.3.0 --online
   cordon-scanner scan pkg:pypi/requests@2.32.3 --online
   cordon-scanner scan pkg:docker/nginx@1.27 --online
   cordon-scanner scan ./left-pad-1.3.0.tgz --offline        a file you already downloaded
```

With `--online` Cordon fetches that release from its own registry, checks its digest, and
reads it. Nothing is installed and nothing runs.

```
   exit 0   nothing at or above the gate: install it
   exit 1   read the findings first (add -v for the evidence and the fix)
   exit 4   something could not be read: treat it as not checked
```

For the project you work on, `cordon-scanner deps .` shows the dependency graph and each
package's verdict.

## 8. Git hooks that fail closed

```
   cordon-scanner guard install            this repository
   cordon-scanner guard install --global   every repository you clone or create from now on
   cordon-scanner guard verify             are the hooks still intact?
   cordon-scanner guard update             record the hooks again after you change them on purpose
```

```
   git commit
       |
       v
   pre-commit ---> cordon-scanner scan --staged ---- exit 0 ----> commit lands
       |
       +-- a finding, an unreadable file, or no scanner at all
               ---> the commit is refused, and the reason is printed
```

The hooks scan only what is staged, so they take seconds. `--global` also checks what
`clone`, `checkout` and `pull` bring in before it lands in the working tree (tutorial 22). A
hook that is edited or removed is reported by `guard verify`.

## 9. Keep the intel current

Every scan asks OSV for advisories published since this release, so new advisories reach you
without an upgrade. Intel older than a week makes the scan incomplete rather than quietly out
of date. On a machine that is often offline:

```
   cordon-scanner advisories sync     the full advisory database, into your cache
   cordon-scanner intel status        where the intel came from, and how old it is
```

## 10. Choose your next tutorial

The tutorials from 31 on are ready-made: each is something you copy into a machine, a
repository or a pipeline and it works. Each level adds to the one before.

```
   +-----------------------------------------------------------------------------------+
   | LEVEL 1  one machine                                                              |
   |   31  Guard your installs .... pnpm, npm and pip: checked before fetch, read      |
   |                                before anything runs                               |
   +-----------------------------------------------------------------------------------+
   | LEVEL 2  every repository's pipeline                                              |
   |   32  GitHub Actions ......... the action, SARIF, dependency review               |
   |   33  GitLab CI .............. the template, code quality, merge gate             |
   |   34  Other CI systems ....... Jenkins, Azure, Bitbucket, CircleCI, Buildkite,    |
   |                                and any shell                                      |
   |   35  Containers and images .. an image before it is pushed or deployed           |
   +-----------------------------------------------------------------------------------+
   | LEVEL 3  the organisation                                                         |
   |   36  Rolling out ............ one policy ceiling, baselines, expiring            |
   |                                suppressions, notifications                        |
   |   37  Air-gapped ............. mirrored intel, offline scans, a verified install  |
   |   38  AI agents .............. the MCP server for each coding agent               |
   |   39  From your own code ..... the Python API and the JSON result                 |
   +-----------------------------------------------------------------------------------+
```

```
   Do you run code from a package registry on this machine?
      |
      +-- yes --> 31: nothing new lands unread
      |
   Does a pipeline build or deploy what you write?
      |
      +-- yes --> 32, 33 or 34, whichever runs your pipeline; 35 if it ships images
      |
   Are there many repositories, or rules you must prove you follow?
      |
      +-- yes --> 36 for the policy; 37 if the machines are offline; 38 if coding
                  agents install things for you; 39 to wire results into your own systems
```

Next: **[02 · How detection works](02-how-detection-works.md)**, to understand *why* a finding fired.
