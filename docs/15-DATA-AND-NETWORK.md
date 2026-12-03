# Data and network

What leaves the machine, to whom, and how to stop it. The code a scan reads never leaves: every
call below is either a public file fetched the same way for everyone, or something you asked
for by name.

```
  YOUR MACHINE (or CI RUNNER)                                         OUTSIDE
  +-----------------------------------------------------------+
  |  cordon-scanner scan <path>                               |
  |     reads your code, locally, always                      |
  |                                                           |
  |  ON BY DEFAULT                                            |
  |    [1] signed feed ------- GET root/timestamp/snapshot -------> feed.cordonscan.com/v1
  |    [2] OSV changes ------- GET <eco>/modified_id.csv (range)--> osv-vulnerabilities
  |                            GET <eco>/<id>.json                 .storage.googleapis.com
  |                                                           |
  |  ONLY WHEN YOU ASK                                        |
  |    [3] --online ---------- package name + version ---------> npm or PyPI registry
  |    [4] --verify-secrets -- the found credential -----------> the credential's own issuer
  |    [5] --judge MODEL ----- agent-facing text only ---------> cordon-cloud |
  |                                                              api.anthropic.com |
  |                                                              api.openai.com |
  |                                                              (ollama: this machine)
  |    [6] --model ----------- counts, hashed names ----------> cordon-cloud or the https://
  |                                                              model server you name
  |    [7] --upload --------- signed results (in-toto) ---------> Cordon Cloud
  |                            keyless signing (CI) ------------> Sigstore: Fulcio, Rekor
  |    [8] --notify --------- summary, never evidence ---------> Slack, Teams, your webhook
  |    [9] --policy URL#sha256=<hex> ---- GET the policy ------> the URL you give
  |   [10] advisories sync --- GET bulk exports --------------> OSV and NVD
  |   [11] agent report | login | runner ---------------------> Cordon Cloud
  |                                                           |
  |  NEVER: source code, file contents, paths, or the         |
  |  names of your own packages (unless you pass --online     |
  |  for a package it asks the registry about)                |
  +-----------------------------------------------------------+
        --offline  or  CORDON_OFFLINE=1  turns off [1] [2] [3] [4] and every fetch of [9]
```

## One row per call

| # | Call | Default | Sends | Never sends | Turn it off |
|---|---|---|---|---|---|
| 1 | The signed feed, `https://feed.cordonscan.com/v1` (`CORDON_FEED_URL` changes it) | on, in a build that pins its root key | static file requests, the same for everyone; the host learns that somebody fetched | anything about the scan | `--offline`, `CORDON_OFFLINE=1`, `scan.intel_feed: false` in an organisation policy |
| 2 | OSV changes since the intel was built, at most once in 15 minutes | on | range requests on `<ecosystem>/modified_id.csv` and one request per changed record id | a package name, a path, anything from the scan | `--offline`, `CORDON_OFFLINE=1`, `CORDON_NO_ADVISORY_REFRESH=1` |
| 3 | Registry lookups for npm and PyPI packages | off | the package name and version | source code | leave `--online` out |
| 4 | `--verify-secrets`: each found credential is shown to its own issuer to see whether it still works | off, needs `--online` | the credential, to its issuer only | to anyone else | leave the flag out |
| 5 | `--judge MODEL`: a language model reads agent-facing text (instruction files, skills, MCP tool descriptions, hook commands) | off | that text | the rest of the repository | leave `--judge` out; `ollama:<model>` keeps it on this machine |
| 6 | `--model`: the packages the scan holds, scored by a Cordon model server | off | counts and hashed identifiers per package | a file, a path, a name or a line of source | leave `--model` out |
| 7 | `--upload`: the scan's results to Cordon Cloud, signed with the CI job's identity through Sigstore when it is installed | off | the signed JSON results | source code | leave `--upload` out |
| 8 | Notifications | off | rule, severity, path and fingerprint of the worst findings, counts, the target's name and revision | matched text, secrets, code | leave `--notify` out ([14](14-NOTIFICATIONS.md)) |
| 9 | `--policy URL#sha256=<hex>`: an organisation policy that lives elsewhere | off | a GET for the URL | anything about the scan | use a local file |
| 10 | `advisories sync`: bulk advisory exports | never in a scan | GET requests for public exports | anything about the scan | do not run it |
| 11 | `login`, `agent report`, `runner`: Cordon Cloud | never in a scan | what the command says it reports | source code | do not run them |

## The fully offline mode

```
   cordon-scanner scan <path> --offline          or    CORDON_OFFLINE=1
        |
        +--> no feed [1], no OSV changes [2], no registry [3], no policy fetch [9]
        |
        +--> scans with the intel installed with the package (or the last `advisories sync`)
        |
        +--> the report still says how old that intel is, and a scan past
             `max_intel_age` is marked incomplete, never quietly passed
```

`--offline` is the air-gapped mode. A scan without it never sends anything about the code, and
the two calls on by default (1 and 2) carry no name from your repository. The bundled intel can
be refreshed offline by carrying a signed bundle across (`advisories sync --bundle`).

## Two things called offline

```
   config key  scan.offline: true     the default: detectors that ask a registry are off
   --online                           turns that one setting off (call 3)
   --offline / CORDON_OFFLINE=1       no network at all, including calls 1 and 2
```

An organisation policy that forbids network access wins over `--online`, and a configuration
found inside the scanned tree can never turn the network on.

## Where each call is in the code

| # | Module |
|---|---|
| 1 | `cordon_scanner/intel/malware/feed.py` (`FeedClient`) |
| 2 | `cordon_scanner/intel/advisories/osv_delta.py` (`OsvDelta`) |
| 3 | `cordon_scanner/intel/registries/` |
| 5 | `cordon_scanner/judge/providers.py` |
| 6 | `cordon_scanner/model/client.py` |
| 7 | `cordon_scanner/cloud/transport.py`, `cordon_scanner/cloud/keyless.py` |
| 8 | `cordon_scanner/notify/` |
| 9 | `cordon_scanner/foundation/distribution.py` |
| 10 | `cordon_scanner/intel/advisories/osv_import.py`, `nvd_import.py` |
| 11 | `cordon_scanner/cloud/` |
