# 14 · Config, policy & baselines

> **For Cordon 0.7.0.** Using another version? Open the tutorials at its tag: `https://github.com/Threx-code/cordon/tree/v<version>/tutorials`. `cordon-scanner --help` prints the link for the version you have installed.

Three layers of settings, a baseline to adopt Cordon on a messy codebase, and one policy
published once and pinned by digest for every repository.

## 1. Three layers, most binding outside

```
   +---------------------------------------------------------------------------+
   |  ORG POLICY   (--policy)       a ceiling: can FORBID weakening            |  most binding
   |  +---------------------------------------------------------------------+  |
   |  |  REPO CONFIG   (--config)   the project's own settings              |  |
   |  |  +---------------------------------------------------------------+  |  |
   |  |  |  CLI FLAGS               the single run                       |  |  |  most local
   |  |  +---------------------------------------------------------------+  |  |
   |  +---------------------------------------------------------------------+  |
   +---------------------------------------------------------------------------+
     A local flag cannot loosen what the org policy pins. --no-detector can be
     FORBIDDEN centrally, so a pipeline cannot quietly disable a check.
```

```
   cordon-scanner scan . --config cordon.yaml --policy org-policy.yaml
   cordon-scanner config validate cordon.yaml          validate without scanning
   cordon-scanner config explain                       the effective settings and where each came from
```

## 2. Baselines: adopt on a messy codebase

```
   DAY 0                                   EVERY DAY AFTER
   +-------------------------------+       +--------------------------------------+
   | baseline create -o base.json  |       | scan . --baseline base.json          |
   |   records ALL current         |       |   known findings   --> silent        |
   |   findings as "already known" |       |   NEW findings     --> fail the build|
   +-------------------------------+       +--------------------------------------+
```

```
   cordon-scanner baseline create -o base.json    snapshot the current findings
   cordon-scanner baseline compare . base.json    report only what is outside the baseline
```

You do not have to fix 400 legacy findings before you start catching the 401st: the baseline
draws the line at today.

## 3. One policy for every repository

An organisation policy is the ceiling: what no repository may disable, suppress or raise.
With more than a handful of repositories it cannot be copied into each one: the copies drift,
and a drifted ceiling is worse than none, because everyone believes it is in force. So the
policy is published once and pinned by digest.

```
             +--------------------------------------------+
             |  https://policy.acme.example/cordon.yaml   |
             +----------------------+---------------------+
                                    | sha256 = <64 hex>
          +-------------------------+-------------------------+
          v                         v                         v
   repo A                      repo B                    CI runner cache
   --policy URL#sha256=...     --policy URL#sha256=...   keyed by the digest:
   verified, then applied      verified, then applied    no network next time
```

```
   cordon-scanner scan . --allow-network \
     --policy "https://policy.acme.example/cordon.yaml#sha256=<64 hex>"
```

```
   +---------------------------------------------------------------------------+
   |  a URL without #sha256=       refused                                     |
   |  served bytes that differ     refused, and the scan stops                 |
   |  network not allowed          refused: fetching needs --allow-network     |
   |  verified once                cached by digest; the next scan is offline  |
   +---------------------------------------------------------------------------+
```

Whoever controls the host, the CDN or a stale DNS entry could otherwise switch the control off
in every repository at once. With the digest the network is only a transport: a compromised
host serves something that does not verify. A local file is pinned the same way,
`path/to/cordon.yaml#sha256=<hex>`.

```
   fetch ahead of time (CI runners, air-gapped machines)
   cordon-scanner config fetch-policy "https://policy.acme.example/cordon.yaml#sha256=<hex>"
       verifies and caches it; an air-gapped site can fill the cache by hand (keyed by digest)

   catch a vendored copy that drifted
   cordon-scanner config policy-drift cordon-policy.yaml \
     --published "https://policy.acme.example/cordon.yaml#sha256=<hex>"
       compared by digest, nothing is fetched; exit 1 when the copy differs
```

## 4. Keeping every pin of Cordon current

Repositories pin the scanner exactly, which means a fix needs the same four edits everywhere.
`scripts/release/bump_cordon_pins.py` makes them, and only them:

```
   uses: <owner>/cordon/action@<40 hex>  # vX.Y.Z   --> the release's commit and tag
   cordon-scanner==X.Y.Z --hash=sha256:...          --> its version and wheel hashes
   rev: <tag or sha>     (.pre-commit-config.yaml)  --> the release tag
   ghcr.io/<owner>/cordon-runner@sha256:<digest>    --> the runner's digest
```

`ci/github/cordon-pin-bump.yml` runs it on a schedule and opens a pull request per repository.
Only pin files are opened, so a version in a README or a test fixture is never rewritten.

## 5. Evidence redaction: safe to share a report

```
   --evidence masked      (default)   a matched secret is shown masked
   --evidence hash_only               only a hash of the match
   --evidence none                    no evidence (only where a rule permits; no shipped
                                      rule permits it)

   The STRICTER of --evidence and each rule's own policy wins.
```

Tutorial 36 builds all of this into an organisation rollout: a policy pinned by digest, a
baseline on day 0, and suppressions that name an approver and expire.

Next: **[15 · Output formats](15-output-formats.md)**.
