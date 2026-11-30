# 11 · Air-gapped: a verified install and current intel with no network

> **For Cordon 0.7.0.** Using another version? Open the tutorials at its tag: `https://github.com/Threx-code/cordon/tree/v<version>/tutorials`. `cordon-scanner --help` prints the link for the version you have installed.

A machine with no network needs two things carried to it: the scanner, and intel recent enough to
trust. Each crossing has to be checkable at the far end, because "somebody brought a wheel in on a
laptop" is the exact attack Cordon looks for in other people's pipelines.

Cordon never sends anything about the code it scans, which makes an air gap the easy case. A
default scan makes two kinds of request (the signed feed, where the build pins its root, and OSV's
list of what changed; [docs/15](../docs/15-DATA-AND-NETWORK.md) has them all), and neither names
a package. On an air-gapped runner they cannot succeed, so set `CORDON_OFFLINE=1` (or pass
`--offline`) there: no request is attempted at all.

```
   CONNECTED SIDE                          |  AIR GAP  |        ISOLATED SIDE
   ---------------                         |           |        --------------
   the release's wheel                     |           |  pip --require-hashes refuses any
   + action/requirements.txt  ----- carry -|---------->|  wheel whose digest is not in the pin
   (its hash pin, at the tag)              |           |
                                           |           |  advisories sync --bundle DIR
   the signed advisory bundle              |           |  Ed25519 signature checked against the
   cordon-advisories.tar.gz   ----- carry -|---------->|  key pinned in the scanner, before
   cordon-advisories.tar.gz.sig            |           |  anything is unpacked
                                           |           |
                                           |           |  scan --offline: no request at all,
                                           |           |  and stale intel is said
```

## Step 1: install the scanner, hash-verified

On the connected side, fetch the wheel and its pin from the release:

```bash
mkdir cordon-carry && cd cordon-carry
curl -fsSLO https://raw.githubusercontent.com/Threx-code/cordon/v0.7.0/action/requirements.txt
python -m pip download --no-deps --only-binary=:all: --require-hashes -r requirements.txt -d .
```

Carry the folder across. On the isolated side, install from it with the index switched off; pip
refuses any file whose SHA-256 is not the one the release committed:

```bash
python -m venv /opt/cordon && . /opt/cordon/bin/activate
python -m pip install --no-index --find-links ./cordon-carry --require-hashes -r ./cordon-carry/requirements.txt
cordon-scanner --version
cordon-scanner verify          # every installed file against the wheel's RECORD
```

Offline, `verify` exits 4 rather than 0 on purpose: matching the RECORD proves the files were not
changed after install, not who built the wheel. The pin you carried is what ties the wheel to the
release; on the connected side `cordon-scanner verify --online` checks the wheel's PyPI
provenance as well ([docs/17](../docs/17-VERIFYING-A-RELEASE.md)).

## Step 2: keep the intel current

```
   intel older than a week  ---->  the scan is incomplete (exit 4), not quietly out of date
        |
        +-- internal HTTPS mirror of the signed feed ... only when the build pins a feed root
        +-- no network at all ......................... carry the signed bundle
```

### If the machine has no network at all

Carry the release's signed advisory bundle, the two files `cordon-advisories.tar.gz` and
`cordon-advisories.tar.gz.sig` from the release's assets, and install them from the folder:

```bash
cordon-scanner advisories sync --bundle /media/usb/cordon-0.7.0/
```

The signature is checked against the key pinned in the scanner before anything is unpacked; a
bundle that does not verify writes nothing. What makes it trustworthy is the signature, not the
way it travelled, so the folder is as good as a download.

**Do not copy one machine's synced cache to another.** The cache is sealed by the install that
wrote it; copied files are reported as `OPERATIONAL.ADVISORY.TAMPERED` and ignored, and the scan
falls back to the intel the wheel shipped with.

### If the site has an internal mirror (once the signed feed is on)

This release ships with the signed feed off: no feed root is pinned in the build
([docs/12](../docs/12-SIGNING-KEYS.md) says whether yours pins one). When a release pins it, a
site can mirror the feed on its internal HTTPS mirror and point the scanner at it; every byte is
still verified against the pinned root, so the mirror needs no trust:

```bash
export CORDON_FEED_URL=https://mirror.internal.example/cordon-feed/v1
cordon-scanner intel update        # verify and apply the latest signed feed
cordon-scanner intel status        # source, serial and age
```

### If your site refreshes less often than weekly

The week is a default, not a ceiling for the operator. A site that refreshes monthly says so in
its own configuration, passed with `--config`, where reviewers can see it:

```yaml
# /etc/cordon/operator.yaml: the operator's file, not the repository's
version: 1
scan:
  max_intel_age: 2592000     # 30 days, in seconds
```

```bash
cordon-scanner scan . --offline --config /etc/cordon/operator.yaml
```

A repository's own `cordon.yaml` can only make the limit shorter: a longer one there is
withheld and reported, because a scan target must not decide its own intel is never stale.

## A bundle of your own: `bundle`

To carry more than the advisories (the wheel, rule packs, anything), build a bundle, carry it,
and verify it before it is unpacked:

```
   bundle create  <source-dir> -o cordon-bundle.tar     build a bundle from a directory
   bundle verify  cordon-bundle.tar                     check it against its manifest
   bundle install cordon-bundle.tar --into DIR          verify, THEN extract into DIR
```

`bundle verify` fails closed: a bundle with a modified file, or one missing, is refused, and
`install` never unpacks a bundle that fails the check. Extraction refuses path traversal and
symlink escape.

## Step 3: scan with no network

```bash
export CORDON_OFFLINE=1                 # or --offline on each command
cordon-scanner scan . --fail-on high --fail-on-incomplete
```

With `CORDON_OFFLINE` set nothing is attempted, not even the advisory refresh a normal scan
makes. An image's operating-system packages need their distribution's advisories, which are
synced on the scanning machine itself (`advisories sync --os debian`, which needs network);
where that cannot happen they are inventoried and reported as not matched
(`OPERATIONAL.IMAGE.NOT_MATCHED`), never as clean.

```
   same input  +  same rules  +  same advisory data   ---->   byte-identical result
   no network  =  no "it changed between runs"                auditable, cacheable
```

## In CI on an isolated runner

Bake steps 1 and 2 into the runner's image, rebuilt whenever a release or a fresh bundle
arrives, and use the templates' offline jobs: `.cordon-airgapped` in GitLab (tutorial 32), or
`ci/generic/scan.sh`, which runs the scanner image with `--network none` (tutorial 33).

Next: **[12 · Vetting a package before you install it](12-vetting-a-package.md)**.
