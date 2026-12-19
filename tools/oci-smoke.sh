#!/bin/sh
# Smoke-test locally built mimid OCI images without starting a service.
# Usage: tools/oci-smoke.sh [podman|docker]
set -eu

engine=${1:-podman}
case $engine in
    podman | docker) ;;
    *) echo "usage: $0 [podman|docker]" >&2; exit 2 ;;
esac
command -v "$engine" >/dev/null 2>&1 || {
    echo "$0: $engine is not on PATH" >&2
    exit 2
}

for name in mimid mimid-agent mimid-irc; do
    image="localhost/$name:dev"
    user=$($engine image inspect --format '{{.Config.User}}' "$image")
    case $user in
        65532 | 65532:*) ;;
        *) echo "$name: expected image user 65532, got '$user'" >&2; exit 1 ;;
    esac

    # Every program requires a configuration path and prints its usage
    # when given no arguments. That exercises the binary without a
    # configuration, state directory, network or terminal, as user
    # 65532. A service that starts successfully here would be a bug.
    set +e
    output=$($engine run --rm --network=none "$image" 2>&1)
    status=$?
    set -e
    if [ "$status" -eq 0 ]; then
        echo "$name: no-argument run unexpectedly succeeded" >&2
        exit 1
    fi
    if ! printf '%s\n' "$output" | grep -F "usage: $name" >/dev/null; then
        echo "$name: no usage line in no-argument output:" >&2
        printf '%s\n' "$output" >&2
        exit 1
    fi
    printf '%s: ok (image user %s, no-argument exit %s)\n' "$name" "$user" "$status"
done
