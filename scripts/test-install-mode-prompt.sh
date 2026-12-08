#!/bin/bash
# Exercise the installer's mode prompt with answers typed on a terminal,
# without touching a real installation. A fake unit file stands in for a
# production install.
set -euo pipefail
repo_root="$(cd "$(dirname "$0")/.." && pwd)"
test_root="$(mktemp -d)"
trap 'rm -rf -- "$test_root"' EXIT

command -v script >/dev/null || { echo "test needs script(1) from util-linux" >&2; exit 2; }

# The child loads only the prompt functions from the real installer, points
# them at a fake unit file, and replaces the sudo re-run with a marker.
cat > "$test_root/child.sh" <<EOF
set -euo pipefail
source /dev/stdin <<< "\$(sed -n '/^release_metadata_version() {/,/^}/p' "$repo_root/install.sh")"
source /dev/stdin <<< "\$(sed -n '/^PROD_SERVICE_UNIT=/,/^# Default to local mode unless/p' "$repo_root/install.sh" | sed '\$d')"
is_linux() { return 0; }
rerun_in_prod_mode() { echo "RERUN-IN-PROD-MODE"; }
PROD_SERVICE_UNIT="\$1"
PROD_MODE=0
CLIENT_MODE=0
prompt_install_mode
echo "PROMPT-RETURNED"
EOF

# run_prompt types answer at the prompt and prints what the terminal showed;
# a refused answer ends the child with an error, which the checks then read.
run_prompt() {
    local unit="$1" answer="$2"
    printf '%s\n' "$answer" |
        script -qec "bash $(printf '%q' "$test_root/child.sh") $(printf '%q' "$unit")" /dev/null |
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

missing_unit="$test_root/absent.service"

# No production install: the choice is production or local, local by default.
out="$(run_prompt "$missing_unit" "")"
expect_has "[P]roduction" "$out"
expect_has "pass --systemd for production, or a path for local" "$out"
expect_has "Choose mode [L/p]" "$out"
expect_has "PROMPT-RETURNED" "$out"
expect_lacks "RERUN-IN-PROD-MODE" "$out"

for answer in p production s; do
    out="$(run_prompt "$missing_unit" "$answer")"
    expect_has "RERUN-IN-PROD-MODE" "$out"
done

# A production install is in place: it is described and offered for upgrade.
data_dir="$test_root/var/lib/apsigner"
mkdir -p "$data_dir/install"
printf '{\n  "version": "v0.56.0"\n}\n' > "$data_dir/install/release.json"
unit="$test_root/apsigner.service"
printf '[Service]\nExecStart=/usr/local/bin/apsigner\nEnvironment=APSIGNER_DATA=%s\n' "$data_dir" > "$unit"

out="$(run_prompt "$unit" "")"
expect_has "A production install is in place" "$out"
expect_has "Data dir:  $data_dir" "$out"
expect_has "Version:   v0.56.0" "$out"
expect_has "Upgrade the production install? [Y/n]" "$out"
expect_has "RERUN-IN-PROD-MODE" "$out"
expect_lacks "Choose mode" "$out"

out="$(run_prompt "$unit" "n")"
expect_has "Nothing was changed." "$out"
expect_lacks "RERUN-IN-PROD-MODE" "$out"
expect_lacks "PROMPT-RETURNED" "$out"

# A version this user cannot read is left out; the gate runs after sudo.
rm "$data_dir/install/release.json"
out="$(run_prompt "$unit" "y")"
expect_has "A production install is in place" "$out"
expect_lacks "Version:" "$out"
expect_has "RERUN-IN-PROD-MODE" "$out"

echo "install mode prompt tests passed"
