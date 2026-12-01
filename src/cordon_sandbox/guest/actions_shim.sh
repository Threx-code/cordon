#!/bin/sh
# Runs a GitHub Action the way the runner would: reads its action.yml, sets the environment the runner sets, then runs what `runs.using` names.
#
#   actions_shim.sh <folder holding the unpacked action>
#
#   node12 / node16 / node20  `pre`, `main` and `post`, each under node
#   composite                 every step's `run:` under sh
#   docker                    `runs.entrypoint` when the action ships one; otherwise the first ENTRYPOINT or CMD script its Dockerfile names
#
# A step that fails does not stop the ones after it: what each one does is what is being recorded.
dir=$(cd "${1:?usage: actions_shim.sh <action folder>}" && pwd) || exit 2
meta=$(ls "$dir"/action.yml "$dir"/action.yaml "$dir"/*/action.yml "$dir"/*/action.yaml 2>/dev/null | head -1)
[ -n "$meta" ] || { echo "actions_shim: no action.yml" >&2; exit 2; }
root=$(dirname "$meta")

# The value of a key under `runs:` (one line), quotes stripped.
field() {
    awk -v key="$1" '
        /^runs:/ { inruns = 1; next }
        inruns && /^[^ \t#]/ { inruns = 0 }
        inruns {
            line = $0; sub(/^[ \t]+/, "", line)
            if (index(line, key ":") == 1) {
                value = substr(line, length(key) + 2); sub(/^[ \t]+/, "", value); gsub(/^["\047]|["\047]$/, "", value); print value; exit
            }
        }' "$meta"
}

export CI=true GITHUB_ACTIONS=true GITHUB_WORKSPACE=/work/ws GITHUB_ACTION_PATH="$root" GITHUB_REPOSITORY=acme/probe \
    GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main GITHUB_SHA=0000000000000000000000000000000000000000 RUNNER_OS=Linux RUNNER_TEMP=/work/tmp \
    GITHUB_OUTPUT=/work/out GITHUB_ENV=/work/env GITHUB_PATH=/work/path GITHUB_STATE=/work/state GITHUB_STEP_SUMMARY=/work/summary
mkdir -p /work/ws /work/tmp
: >/work/out; : >/work/env; : >/work/path; : >/work/state; : >/work/summary

# Inputs: each declared input is given its default, as INPUT_<NAME>.
awk '
    /^inputs:/ { ins = 1; next }
    ins && /^[^ \t#]/ { ins = 0 }
    ins && /^  [A-Za-z0-9_-]+:/ { name = $1; sub(/:$/, "", name) }
    ins && name != "" && /^[ \t]+default:/ { v = $0; sub(/^[ \t]+default:[ \t]*/, "", v); gsub(/^["\047]|["\047]$/, "", v); print name "\t" v; name = "" }
' "$meta" >/work/inputs.tsv
while IFS="$(printf '\t')" read -r key value; do
    [ -n "$key" ] || continue
    name=$(printf '%s' "$key" | tr 'a-z-' 'A-Z_')
    export "INPUT_$name=$value"
done </work/inputs.tsv

using=$(field using)
status=0
case "$using" in
    node*)
        for stage in pre main post; do
            script=$(field "$stage")
            [ -n "$script" ] && [ -f "$root/$script" ] || continue
            (cd /work/ws && node "$root/$script") || status=$?
        done
        ;;
    composite)
        awk '/^[ \t]*-?[ \t]*run:/ { v = $0; sub(/^[ \t]*-?[ \t]*run:[ \t]*/, "", v); gsub(/^["\047]|["\047]$/, "", v); print v }' "$meta" >/work/steps.txt
        while IFS= read -r command; do
            [ -n "$command" ] || continue
            (cd /work/ws && sh -c "$command") || status=$?
        done </work/steps.txt
        ;;
    docker)
        entry=$(field entrypoint)
        if [ -z "$entry" ] && [ -f "$root/Dockerfile" ]; then
            entry=$(sed -n 's/^ENTRYPOINT[[:space:]]*\[\{0,1\}"\{0,1\}\([^"\], ]*\).*/\1/p' "$root/Dockerfile" | head -1)
            [ -n "$entry" ] || entry=$(sed -n 's/^CMD[[:space:]]*\[\{0,1\}"\{0,1\}\([^"\], ]*\).*/\1/p' "$root/Dockerfile" | head -1)
        fi
        image=$(field image)
        case "$image" in
            docker://*)
                # The image was fetched with the action when the fetch layer could reach it.
                archive="/work/images/$(printf '%s' "${image#docker://}" | tr '/:' '__').tar"
                if [ -f "$archive" ]; then
                    python3 /opt/cordon/imagerun.py unpack "$archive" /work/rootfs && python3 /opt/cordon/imagerun.py entry /work/rootfs && exit 0
                fi
                echo "actions_shim: the image ${image#docker://} was not delivered; its entrypoint script is run instead" >&2
                ;;
        esac
        if [ "$image" = Dockerfile ] && [ -f "$root/Dockerfile" ]; then
            if python3 /opt/cordon/imagerun.py build "$root" "$root/Dockerfile" /work/rootfs 2>/work/build.err; then
                python3 /opt/cordon/imagerun.py entry /work/rootfs && exit 0
            fi
            cat /work/build.err >&2
        fi
        for candidate in "$root/$entry" "$entry"; do
            if [ -n "$entry" ] && [ -f "$candidate" ]; then (cd /work/ws && sh "$candidate") || status=$?; break; fi
        done
        ;;
    *) echo "actions_shim: no runner for runs.using=$using" >&2; status=2 ;;
esac
exit "$status"
