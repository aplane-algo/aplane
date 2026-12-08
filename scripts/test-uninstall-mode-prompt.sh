#!/bin/bash
# Exercise the uninstaller's mode prompt with answers typed on a terminal,
# without touching a real installation.
set -euo pipefail
repo_root="$(cd "$(dirname "$0")/.." && pwd)"
test_root="$(mktemp -d)"
trap 'rm -rf -- "$test_root"' EXIT

command -v script >/dev/null || { echo "test needs script(1) from util-linux" >&2; exit 2; }

# The child loads only the prompt from the real uninstaller and reports the
# mode it chose. Its argument stands in for a detected production data dir.
cat > "$test_root/child.sh" <<EOF
set -euo pipefail
source /dev/stdin <<< "\$(sed -n '/^die() {/,/^}/p' "$repo_root/uninstall.sh")"
source /dev/stdin <<< "\$(sed -n '/^die_prod_mode_required() {/,/^prompt_uninstall_mode() {/p' "$repo_root/uninstall.sh" | sed '\$d')"
source /dev/stdin <<< "\$(sed -n '/^prompt_uninstall_mode() {/,/^}/p' "$repo_root/uninstall.sh")"
is_linux() { return 0; }
PROD_DATA_DIR_INPUT="\$1"
PROD_MODE=0
EXPLICIT_LOCAL_MODE=0
prompt_uninstall_mode
echo "MODE prod=\$PROD_MODE local=\$EXPLICIT_LOCAL_MODE"
EOF

# run_prompt types answer at the prompt and prints what the terminal showed;
# a refused answer ends the child with an error, which the checks then read.
run_prompt() {
    local prod_dir="$1" answer="$2"
    printf '%s\n' "$answer" |
        script -qec "bash $(printf '%q' "$test_root/child.sh") $(printf '%q' "$prod_dir")" /dev/null |
        tr -d '\r' || true
}

fail() {
    echo "FAIL: $1" >&2
    printf '%s\n' "$2" >&2
    exit 1
}

expect_has() {
    case "$2" in *"$1"*) ;; *) fail "missing \"$1\"" "$2" ;; esac
}

expect_lacks() {
    case "$2" in *"$1"*) fail "unexpected \"$1\"" "$2" ;; *) ;; esac
}

# No production install: local by default.
out="$(run_prompt "" "")"
expect_has "[P]roduction" "$out"
expect_has "Choose mode [L/p]" "$out"
expect_has "MODE prod=0 local=1" "$out"
expect_lacks "A production install is in place" "$out"

for answer in p production s systemd; do
    out="$(run_prompt "" "$answer")"
    expect_has "MODE prod=1 local=0" "$out"
done

# A production install is in place: it is named and is the default.
out="$(run_prompt "/var/lib/apsigner" "")"
expect_has "A production install is in place at /var/lib/apsigner." "$out"
expect_has "Choose mode [l/P]" "$out"
expect_has "MODE prod=1 local=0" "$out"

out="$(run_prompt "/var/lib/apsigner" "l")"
expect_has "MODE prod=0 local=1" "$out"

out="$(run_prompt "" "x")"
expect_has "Expected L (local) or P (production)." "$out"
expect_lacks "MODE" "$out"

echo "uninstall mode prompt tests passed"
