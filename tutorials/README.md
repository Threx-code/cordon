# Cordon tutorials

> **For Cordon 0.7.0.** Using another version? Open the tutorials at its tag: `https://github.com/Threx-code/cordon/tree/v<version>/tutorials`. `cordon-scanner --help` prints the link for the version you have installed.

Short, diagram-first walkthroughs. Each one is a single use case: read the
picture, run the command, move on. They assume nothing beyond a terminal.

```
                        ┌───────────────────────────────────────────┐
                        │                  CORDON                   │
                        │   supply-chain security for a source tree │
                        └───────────────────────────────────────────┘
                                          │
        reads (never executes) ───────────┼─────────── answers, your code never leaves
                                          │
   ┌──────────────┬───────────────┬───────┴───────┬───────────────┬──────────────┐
   │  source code │  manifests &  │   advisory    │  provenance   │   CI / IaC   │
   │  (per-lang)  │  lockfiles    │   database    │  attestations │   configs    │
   └──────────────┴───────────────┴───────────────┴───────────────┴──────────────┘
```

## The map

```
  START HERE
    │
    ├─ 01  First scan .................. install, scan, vet a package, git hooks, exit codes, where next
    ├─ 02  How detection works ......... the pipeline: sources → detectors → findings
    │
  BY WHAT YOU WANT TO CATCH
    ├─ 03  Malware & vulnerabilities ... advisory DB, typosquats, dependency confusion
    ├─ 04  Reachability ................ cut CVE noise without hiding anything
    ├─ 05  Provenance & attestation .... prove a package was built from its real source
    ├─ 06  Secrets & exfiltration ...... 66 secret rules, 41 exfiltration rules
    ├─ 07  CI/CD pipeline attacks ...... attacks on the pipeline, across seven CI systems
    ├─ 08  Containers, K8s & IaC ....... Dockerfile, compose, Kubernetes, Terraform
    │
  RUNNING IT FOR REAL
    ├─ 09  The advisory database ....... keep the intel fresh (OSV + signed bundle)
    ├─ 10  CI & git hooks .............. fail-on gates, SARIF, fail-closed pre-commit
    ├─ 11  Air-gapped .................. offline bundles, deterministic scans
    ├─ 12  Vetting a package ........... answer "should I install this?" before you do
    │
  GOING DEEPER
    ├─ 13  AST rules & capabilities .... how rules see through obfuscation
    ├─ 14  Config, policy & baselines .. org ceilings, baselines, one policy pinned by digest
    ├─ 15  Output formats .............. text | json | sarif | junit | markdown | github
    ├─ 16  The sandbox ................. the one component that executes, and its isolation
    ├─ 17  Source, build & binaries .... build systems, binaries, licences, scan scope
    ├─ 18  AI agents, MCP & skills ..... every agent's instruction, MCP and hook files
    ├─ 19  Release comparison .......... what changed since the version you trust
    ├─ 20  In the editor ............... findings on the line, in VS Code and JetBrains IDEs
    ├─ 29  The MCP server .............. AI agents check packages, skills and servers first
    ├─ 30  Rule files .................. your own signatures, matched against every file
    │
  ACROSS A TEAM
    ├─ 21  Dependency review ........... what an update adds, on every pull request
    ├─ 22  Incoming code ............... clone and pull, scanned before they land
    ├─ 23  Machines & vendor SBOMs ..... installed packages, images, supplier SBOMs
    │
  PUTTING IT TO WORK: COPY-PASTE IMPLEMENTATIONS, BASIC TO ADVANCED
    ├─ 31  Guard your installs ......... pnpm, npm and pip: read before anything runs
    ├─ 32  GitHub Actions .............. one step to a full workflow, SARIF, PR review
    ├─ 33  GitLab CI ................... the template, code quality, merge-request gate
    ├─ 34  Other CI systems ............ Jenkins, Azure, Bitbucket, CircleCI, Buildkite, shell
    ├─ 35  Containers and images ....... an image before it is pushed or run
    ├─ 36  Rolling out ................. one policy, baselines, expiring suppressions, alerts
    ├─ 37  Air-gapped .................. a verified install and current intel, no network
    ├─ 38  AI agents ................... the MCP server, set up for each coding agent
    ├─ 39  From your own code .......... the Python API and the JSON result
    │
  REFERENCE
    ├─ 24  Every ecosystem ............. all 29: the files read, the checks, the commands
    ├─ 25  Every command ............... every command and option, from the parser itself
    ├─ 26  Every agent location ........ each agent's files, MCP configs, hooks and rules
    ├─ 27  Every rule .................. all 1,845 rules and every Agent Threat Rule
    │
  WHEN SOMETHING GOES WRONG
    └─ 28  Troubleshooting ............. exit codes, coverage notes, CI, hooks, images
```

## The one thing to remember

```
  Cordon READS. It never runs the code it is scanning, and it never sends anything
  about your code or dependencies anywhere unless you ask. By default it asks OSV
  only what advisories changed, the same requests for everyone, naming nothing;
  --offline (or CORDON_OFFLINE=1) makes no request at all. A scan is safe to
  point at hostile packages and safe to run in an air-gap.
```

## Install

```
  pip install cordon-scanner            # everything: zero third-party dependencies
```

Every extra is opt-in and degrades to a *stated* limit when absent — never a
silent gap, never a crash. See tutorials 09 and 05.

What changed in each release: [CHANGELOG.md](../CHANGELOG.md).
