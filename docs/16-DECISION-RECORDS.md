# 16. Decision records

The signed decision, as an auditor or an integrator meets it: its shape, how a sentence is made
from it, how to check it, and what the contracts promise not to change.

## 1. Where a decision record comes from and where it goes

```
 +----------------------------- a machine that holds a decision key ----------------------------+
 |                                                                                              |
 |  +-----------------+    evidence +   +-------------------------+                             |
 |  | scanner         |--- policy ----->| decide()                |                             |
 |  | cordon-scanner  |    context      | (decide/decision)       |                             |
 |  | scan / guard /  |                 +------------+------------+                             |
 |  | agent hook      |                              | Decision                                 |
 |  +-----------------+                              v                                          |
 |                                       +-------------------------+                            |
 |                                       | DecisionEnvelope.sign   |   Ed25519 key with a       |
 |                                       | (cloud/agent/           |   decision role:           |
 |                                       |  decision_envelope.py)  |   decision.cli / .hook /   |
 |                                       +------------+------------+   .firewall / .gate /      |
 |                                                    |                .cloud                   |
 +----------------------------------------------------|-----------------------------------------+
                                                      | DSSE envelope (signed decision)
                       +------------------------------+-------------------------------+
                       v                              v                               v
            +--------------------+        +----------------------+        +--------------------+
            | upload document    |        | pull request comment |        | auditor / pipeline |
            | cordon.upload.     |        | and agent hook text  |        | verifies offline   |
            | decision/v1        |        | (rendered sentences) |        | (section 5)        |
            +--------------------+        +----------------------+        +--------------------+
```

`decide()` signs nothing. The caller that holds a decision key signs the decision it was given.
The keys a verifier trusts are the ones the tenant's pinned root delegated for a decision role.

## 2. The shape of a signed decision

```
 DSSE envelope                                  payloadType = application/vnd.in-toto+json
 +----------------------------------------------------------------------------------------+
 | payload     base64 of the statement below (at most 1 MiB)                              |
 | signatures  [ { keyid = sha256(raw public key, hex), sig = base64 Ed25519 } ]           |
 |                                                                                        |
 |   in-toto Statement v1                                                                 |
 |   +----------------------------------------------------------------------------------+ |
 |   | _type          https://in-toto.io/Statement/v1                                   | |
 |   | subject        [ { name = subject id, digest = { <algorithm>: <hex> } } ]        | |
 |   | predicateType  https://cordonscan.com/decision/v1   (records already written)    | |
 |   |             or https://cordonscan.com/decision/v2   (reason codes + parameters)  | |
 |   |                                                                                  | |
 |   |   predicate (the decision)                                                       | |
 |   |   +----------------------------------------------------------------------------+ | |
 |   |   | state          ALLOW | ALLOW_WITH_CONDITIONS | REVIEW | BLOCK                | | |
 |   |   | reason_codes   unique codes, each R[1-9]xx, at least one                   | | |
 |   |   | explanation    differs between v1 and v2, see below                        | | |
 |   |   | obligations    [ "O" + 3 digits ]                                          | | |
 |   |   | inputs_digest  sha256:<64 hex>   of what was decided on                    | | |
 |   |   | policy         { id, version, sha256 }                                     | | |
 |   |   | context        { point, environment, relation }          (optional)        | | |
 |   |   | clock_bucket   UTC timestamp, rounded                    (optional)        | | |
 |   |   | relaxations    [ { code, setting, level, environment } ] (optional)        | | |
 |   |   +----------------------------------------------------------------------------+ | |
 |   +----------------------------------------------------------------------------------+ |
 +----------------------------------------------------------------------------------------+
```

The two predicates differ in `explanation` and nowhere else:

```
   decision/v1 explanation                         decision/v2 explanation
   +--------------------------------------+        +--------------------------------------+
   | summary   free text, one line        |        | reasons   [ one object per reason ]  |
   | reasons   [                          |        |   code    R400                       |
   |   code          R400                 |        |   params  { typed values, a closed   |
   |   text          free text sentence   |        |             set per code }           |
   |   rule_id       optional             |        |                                      |
   |   path          optional             |        | no summary, no text, no path:        |
   |   line          optional             |        | nothing a person wrote               |
   |   evidence_hash optional ]           |        |                                      |
   +--------------------------------------+        +--------------------------------------+
   schema: contracts/schemas/decision-v1.json     schema: contracts/schemas/decision-v2.json
```

Schemas refuse any field not listed (`additionalProperties: false`). In `decision/v2` a path or
an evidence block is never carried as text; it is carried as a `sha256:` digest.

- `context.point` is one of `cli`, `ide`, `agent_hook`, `firewall`, `ci_gate`,
  `deploy_admission`, `inventory_sweep`; `relation` is `direct`, `transitive`, `bundled`,
  `runtime` or `tool`.
- `policy.id` in `decision/v2` is a scope of up to 8 segments joined by `/`, each at most 100
  characters from a closed alphabet (`A-Z a-z 0-9 _ . @ : ~ + = % -`), at most 200 characters
  in all. A policy id outside that grammar cannot be signed as v2: signing fails, it is not
  rewritten.
- `relaxations[].setting` is `on_incomplete`, `unresolved`, `on_gaps` or `serve_last_allow`;
  `level` is `warn`, `review` or `allow`.
- A decision with more reasons than fit lists the first reason of every code and drops
  repeats; the schema allows at most 101 reasons and the scanner writes at most 100.

## 3. Reason codes and how a sentence is made

```
   decision/v2 reason                contracts/data/reason-templates-v1.json
   +-------------------------+       +------------------------------------------------------+
   | code   R100             |       | codes[ R100 ]                                        |
   | params {                |       |   params   advisory_id : id, <= 64 chars             |
   |   advisory_id:          |------>|            source      : id, <= 32 chars             |
   |     GHSA-aaaa-bbbb-cccc |       |   variants [ requires [advisory_id, source],         |
   |   source: osv }         |       |              optional [],                            |
   +-------------------------+       |              template "known malware for this        |
                                     |                digest: {advisory_id} ({source})" ]   |
                                     +--------------------------+---------------------------+
                                                                |
                    ReasonTemplates.render                      v
   +--------------------------------------------------------------------------------------+
   | known malware for this digest: GHSA-aaaa-bbbb-cccc (osv)                             |
   +--------------------------------------------------------------------------------------+
                    summary line = "{state}: {code} {reason of the first reason}"
                    BLOCK: R100 known malware for this digest: GHSA-aaaa-bbbb-cccc (osv)

   unknown code on this client       ->  "R### (update Cordon to read this)"
```

The CLI, the agent hook, the pull request comment, the console and the approval screens all
render from this one file, so the same record reads the same everywhere. Rules:

```
   parameter type   what it is
   --------------   ---------------------------------------------------------------------
   enum             one of a listed set of words
   int              a whole number between stated bounds
   digest           sha256: and 64 lower-case hex characters
   id               a string that fully matches a stated pattern, up to a stated length
   id_list          a non-empty list of ids of one pattern, up to a stated count
```

- A reason has at most 8 parameters and no value longer than 128 characters; a decision has at
  most 101 reasons. These limits are in the file (`limits`).
- A code has one or more variants. A reason's parameter names must be the `requires` of one
  variant plus some of its `optional`; the first variant that fits is its shape.
- There are 36 reason codes, in groups: R1xx hard stops (no approval lifts them), R2xx
  incomplete evidence, R3xx quality guard, R4xx content findings, R5xx provenance, R6xx AI
  components, R7xx workflow, R9xx reasons for an allow. Each code's title, severity and meaning
  are in `contracts/data/reason-codes.json`.
- The wording of a template is a product string: changing it changes no signed record, because
  a v2 record holds codes and parameters, not words.

## 4. The two formats and the switch

```
                        DecisionEnvelope.WRITES          who reads it
   +-------------------+---------------------+------------------------------------------+
   | v1  (default)     | decision/v1 record  | any verifier that knows decision/v1       |
   +-------------------+---------------------+------------------------------------------+
   | v2  (chosen by    | decision/v2 record  | a verifier that knows decision/v2 and the |
   | the caller)       |                     | templates file (the platform backend must |
   +-------------------+---------------------+ accept it first)                          |
                                              +------------------------------------------+

   upload document (cordon.upload.decision/v1)

       format v1                                   format v2
   +-------------------------------+          +-------------------------------------------+
   | schema, subject, digest,      |          | schema, subject, digest, version, feed,   |
   | version, feed                 |          | decision_format = "v2"                    |
   | decision  = v1 predicate      |          | signed   = the v2 envelope, when signed   |
   | signed    = envelope (v1),    |          | decision = only when NOT signed: the v2   |
   |             when signed       |          |            predicate (codes + parameters) |
   +-------------------------------+          +-------------------------------------------+
                                              a signed v2 upload carries no unsigned v1 copy,
                                              because the v1 copy would carry sentences
```

- The format a decision is signed in is the `format` of `DecisionEnvelope.sign` (`v1` or `v2`).
  The upload uses the format given to the local runtime (`decision_format`), and both fall back
  to `DecisionEnvelope.WRITES`, which is `v1`.
- `WRITES` stays `v1` until the platform backend accepts both predicate types. Changing it to
  `v2` is a one-line change made on its own, after the backend is deployed, so no device ever
  signs a record its platform refuses.
- A verifier reads either predicate type; `decision/v1` records already written stay readable.
  A v1 record read back has no parameters, so it cannot be re-signed as v2.

## 5. Verifying a signed decision, step by step

```
   input: envelope, the artifact (subject id + digest), the pinned tenant root public key,
          the root's delegation document, the time, (a decision delegation when the root
          names no decision key itself)

   +---------------------------------------------------------------------------------------+
   | 1  payloadType == "application/vnd.in-toto+json"        no -> refuse                  |
   | 2  base64-decode payload (at most 1 MiB); at least one signature present  no -> refuse|
   | 3  keys = delegated keys of role decision.cli | .hook | .firewall | .gate | .cloud,    |
   |    from the root's delegation for this tenant, valid at the time                      |
   |    (keyid = sha256 of the 32-byte public key, hex)                                    |
   | 4  PAE = "DSSEv1" SP len(type) SP type SP len(payload) SP payload                     |
   | 5  for each signature: keyid is in keys, not counted twice, Ed25519 verifies over PAE |
   |    none verifies -> refuse                                                            |
   +------------------------------------------+--------------------------------------------+
                                              | payload is authentic
                                              v
   +---------------------------------------------------------------------------------------+
   | 6  JSON: _type == "https://in-toto.io/Statement/v1"                  no -> refuse     |
   | 7  predicateType is decision/v1 or decision/v2                       no -> refuse     |
   | 8  subject name and digest equal the artifact you asked about        no -> refuse     |
   | 9  predicate against its schema (contracts/schemas/decision-v{1,2}.json)  fails ->    |
   |    refuse                                                                             |
   | 10 v2 only: every reason's params against its code's template; reason_codes equals    |
   |    the set of codes of the reasons                                   fails -> refuse  |
   +------------------------------------------+--------------------------------------------+
                                              v
                      accept: state, reason codes, obligations, policy, rendered sentences
```

With the scanner's own code, steps 1 to 7 are `DecisionEnvelope.verify(envelope, root_public=,
delegation=, tenant=, now=)`, which returns the statement or raises `BundleError`; steps 8 to 10
are `CloudDecisions.decision` and `DecisionV2.read`. A root the customer holds names no decision
key itself: pass the `decision_delegation` the policy key signed, and `min_sequence` (the highest
sequence the verifier has seen) so an older delegation is refused.

A verifier outside Python needs only the shipped data: the schemas, `reason-templates-v1.json`,
`reason-vectors-v1.json` (every reason with its expected sentence and the places it breaks the
contract) and `manifest.json`.

## 6. The contracts version and what stays the same

```
   contracts_version 1.8.0  (CONTRACTS_VERSION in contracts/manifest.py)
   +--------------------------------------------------------------------------------------+
   | contracts/manifest.json       the version, and the sha256 of every file below       |
   | contracts/schemas/*.json      decision-v1, decision-v2, scan-v1, review-v1, ...      |
   | contracts/data/               reason-codes, reason-templates-v1, reason-vectors-v1,  |
   |                               subject-kinds, obligations                             |
   +--------------------------------------------------------------------------------------+
         ^ a consumer keeps its own copy and a test that fails when a file's hash differs
```

```
   what                          rule                                   how it is held
   ---------------------------   ------------------------------------   --------------------
   a reason code                 its number and name never change;      reason_codes.golden
                                 never reused; a new meaning takes a    .json test
                                 new number
   a schema                      within a major version it changes      schema_baseline.json
                                 only by addition: no field removed,    test
                                 retyped or newly required
   a new code, variant or        a new CONTRACTS_VERSION                the manifest
   optional parameter
   a parameter's type, bound     a new version of the templates file    new -v2 file
   or pattern already in use     and of decision/v2: it changes what
                                 a signed record may say
   wording of a template         none: product text, no record changes  the vectors file
   a code that is withdrawn      stays in the registry's `retired`      reason-codes.json
   (retired)                     list, is never listed as active and    `retired`
                                 is never given to another meaning
```

`ContractData.problems` checks that the generated files and the manifest equal what the Python
registries say now. A deliberate break is a new major (a new `-v2` file), not an edit.
