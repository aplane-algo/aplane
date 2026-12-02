#!/bin/bash
# Exercise the installer's running-process check against real processes,
# without touching a real installation or daemon.
set -euo pipefail
repo_root="$(cd "$(dirname "$0")/.." && pwd)"
test_root="$(mktemp -d)"
started=()
cleanup() {
    local pid
    for pid in "${started[@]+"${started[@]}"}"; do
        kill "$pid" 2>/dev/null || true
    done
    rm -rf -- "$test_root"
}
trap cleanup EXIT

# Load only the process check from the real installer.
source /dev/stdin <<< "$(sed -n '/^# install_process_exes prints/,/^repair_macos_binary() {/p' "$repo_root/install.sh" | sed '$d')"
RELEASE_BINARIES=(apsigner appass-systemd-creds)
RERUN_CMD="./install.sh"

# start_from runs a copy of sleep from path, as an installed binary would run.
# argv[0] stays "sleep" for a multi-call coreutils build.
sleep_bin="$(command -v sleep)"
start_from() {
    mkdir -p "$(dirname "$1")"
    cp "$sleep_bin" "$1"
    (exec -a sleep "$1" 300) &
    last_pid=$!
    started+=("$last_pid")
    # Wait for the exec, or /proc still shows the shell.
    local i
    for i in $(seq 1 50); do
        [ "$(readlink "/proc/$last_pid/exe" 2>/dev/null || true)" = "$1" ] && return 0
        [ -d /proc/self ] || return 0
        sleep 0.1
    done
    echo "FAIL: $1 did not start" >&2
    exit 1
}

check() {
    (abort_if_install_processes_running "$1") >"$test_root/out" 2>&1
}
expect_allowed() {
    if ! check "$1"; then
        echo "FAIL: refused $1:" >&2
        cat "$test_root/out" >&2
        exit 1
    fi
}
expect_refused() {
    if check "$1"; then
        echo "FAIL: allowed $1 with pid $last_pid running from it" >&2
        exit 1
    fi
    if ! grep -q -F -- "$2" "$test_root/out"; then
        echo "FAIL: the refusal for $1 does not say: $2" >&2
        cat "$test_root/out" >&2
        exit 1
    fi
}

root="$test_root/inst"
mkdir -p "$root"
expect_allowed "$root"

# A process under a sibling whose name only starts with the root's is not
# this install's.
start_from "$test_root/inst-other/apsigner/bin/apsigner"
expect_allowed "$root"

start_from "$root/apsigner/bin/apsigner"
pid=$last_pid
expect_refused "$root" "pid $pid: $root/apsigner/bin/apsigner"
expect_refused "$root/" "pid $pid: "
ln -s "$root" "$test_root/link"
expect_refused "$test_root/link" "pid $pid: "

if [ -d /proc/self ]; then
    # A name longer than pgrep's 15 characters is found too.
    start_from "$root/apsigner/bin/appass-systemd-creds"
    long_pid=$last_pid
    expect_refused "$root" "pid $long_pid: $root/apsigner/bin/appass-systemd-creds"
    kill "$long_pid"
    wait "$long_pid" 2>/dev/null || true

    # The root removed while its processes run, then created again, as rm -rf
    # and a fresh install do: they keep running from deleted files.
    rm -rf -- "$root"
    mkdir -p "$root"
    expect_refused "$root" "pid $pid: $root/apsigner/bin/apsigner (deleted)"
fi

kill "$pid"
wait "$pid" 2>/dev/null || true
expect_allowed "$root"
echo 'Installer process check tests passed.'
