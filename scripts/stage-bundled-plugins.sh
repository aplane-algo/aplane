#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_OS=""
TARGET_ARCH=""
SOURCE_ROOT="$ROOT_DIR/dist/bundled-plugins"
PLUGIN=""

usage() {
    cat <<'EOF'
Usage: scripts/stage-bundled-plugins.sh [--os <linux|darwin>] [--arch <amd64|arm64>] [--source-root <dir>] [--plugin <name>] <dest-plugins-available-dir>

Copies bundled runtime plugin payloads into a release staging plugins.available
catalog directory. They are not loaded by apshell until named in plugins.yaml.
Only manifest.json, checksums.sha256, README.md when present, and the standalone
executable are copied.

With --plugin, only that plugin is staged, and a missing payload is an error.
Without it, every plugin under plugins/ is staged, and one whose payload was
not built for another target is skipped.
EOF
}

die() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

detect_host_os() {
    case "$(uname -s)" in
        Linux) printf '%s\n' linux ;;
        Darwin) printf '%s\n' darwin ;;
        *) printf '%s\n' unknown ;;
    esac
}

detect_host_arch() {
    case "$(uname -m)" in
        x86_64|amd64) printf '%s\n' amd64 ;;
        aarch64|arm64) printf '%s\n' arm64 ;;
        *) printf '%s\n' unknown ;;
    esac
}

while [ $# -gt 0 ]; do
    case "$1" in
        --os)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            TARGET_OS="$2"
            shift 2
            ;;
        --arch)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            TARGET_ARCH="$2"
            shift 2
            ;;
        --source-root)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            SOURCE_ROOT="$2"
            shift 2
            ;;
        --plugin)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            PLUGIN="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            break
            ;;
        -*)
            usage >&2
            exit 2
            ;;
        *)
            break
            ;;
    esac
done

if [ $# -ne 1 ]; then
    usage >&2
    exit 2
fi

AVAILABLE_ROOT="${1%/}"
HOST_OS="$(detect_host_os)"
HOST_ARCH="$(detect_host_arch)"

TARGET_OS="${TARGET_OS:-$HOST_OS}"
TARGET_ARCH="${TARGET_ARCH:-$HOST_ARCH}"

# Every directory under plugins/ is a bundled plugin whose executable has its
# name.
stage_plugin() {
    local plugin="$1"
    local src="$SOURCE_ROOT/$TARGET_OS-$TARGET_ARCH/$plugin"
    local dest="$AVAILABLE_ROOT/$plugin"
    local file

    if [ ! -d "$src" ]; then
        if [ "$TARGET_OS" = "$HOST_OS" ] && [ "$TARGET_ARCH" = "$HOST_ARCH" ]; then
            src="$ROOT_DIR/plugins/$plugin"
        elif [ -n "$PLUGIN" ]; then
            die "Bundled $plugin plugin payload not found for $TARGET_OS/$TARGET_ARCH at $src."
        else
            echo "Bundled $plugin plugin payload not found for $TARGET_OS/$TARGET_ARCH; skipping it."
            return 0
        fi
    fi
    for file in manifest.json checksums.sha256 "$plugin"; do
        if [ ! -f "$src/$file" ]; then
            die "Bundled $plugin plugin is incomplete for $TARGET_OS/$TARGET_ARCH; missing $src/$file."
        fi
    done

    mkdir -p "$dest"
    cp "$src/manifest.json" "$src/checksums.sha256" "$src/$plugin" "$dest/"
    if [ -f "$src/README.md" ]; then
        cp "$src/README.md" "$dest/"
        chmod 644 "$dest/README.md"
    fi
    chmod 755 "$dest/$plugin"
    chmod 644 "$dest/manifest.json" "$dest/checksums.sha256"
    echo "Staged available $plugin plugin at $dest."
}

if [ -n "$PLUGIN" ]; then
    case "$PLUGIN" in
        */*|.*) die "invalid plugin name: $PLUGIN" ;;
    esac
    [ -d "$ROOT_DIR/plugins/$PLUGIN" ] || die "no bundled plugin named $PLUGIN under $ROOT_DIR/plugins"
    stage_plugin "$PLUGIN"
else
    for plugin_dir in "$ROOT_DIR"/plugins/*/; do
        stage_plugin "$(basename "$plugin_dir")"
    done
fi
