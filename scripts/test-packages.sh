#!/usr/bin/env bash
# Prints the packages `make race-cover-test` tests, one per line.
#
# With a base revision, prints only the packages a change since it can affect:
# each package with a changed Go file, every package whose test binary links
# one of them, and test/arch, which reads Go source and docs across the tree.
# A change to a doc adds the packages embedding the docs and the packages
# whose tests name the file; only those packages' own tests read it, so the
# packages importing them are not added. A Markdown file outside docs/, such
# as a binary's README, adds the packages whose tests name it and any package
# that embeds it; test/arch's tree walks read the rest. Any other change, such
# as a script, the Makefile, go.mod or test data, can reach tests the import
# graph does not show, so it prints every package. Go source and go.mod files of a nested
# module (plugins/zerosignal, tools/xmssoracle) affect none of these packages:
# their own CI jobs test them.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
MODULE="$(go list -m)"
BASE="${1:-}"

all_packages() {
    go list ./... | grep -v '/test/integration' | grep -v '/node_modules/' | grep -v "^$MODULE/temp/"
}

every_package() {
    echo "race tests: every package ($1)" >&2
    all_packages
    exit 0
}

if [ -z "$BASE" ]; then
    all_packages
    exit 0
fi

changed="$(git diff --name-only --no-renames "$BASE...HEAD")"

# embedded_by maps each file a package embeds, its own tests' embeds
# included, to that package.
declare -A package_of_dir embedded_by
while IFS='|' read -r dir path embeds; do
    dir="${dir#"$ROOT_DIR"/}"
    package_of_dir["$dir"]="$path"
    for embed in $embeds; do
        embedded_by["$dir/$embed"]="$path"
    done
done < <(go list -f '{{.Dir}}|{{.ImportPath}}|{{join .EmbedFiles " "}} {{join .TestEmbedFiles " "}} {{join .XTestEmbedFiles " "}}' ./...)

# add_readers adds the packages whose tests name file.
add_readers() {
    local name test_file dir
    name="$(basename "$1")"
    while IFS= read -r test_file; do
        dir="$(dirname "${test_file#./}")"
        [ -z "${package_of_dir[$dir]:-}" ] || readers+=("${package_of_dir[$dir]}")
    done < <(grep -rlF --include='*_test.go' -- "$name" . || true)
}

# nested_module succeeds when path lies in a Go module other than the root.
nested_module() {
    local dir
    dir="$(dirname "$1")"
    while [ "$dir" != "." ]; do
        [ -f "$dir/go.mod" ] && return 0
        dir="$(dirname "$dir")"
    done
    return 1
}

seeds=()
readers=()
while IFS= read -r file; do
    [ -n "$file" ] || continue
    case "$file" in
        docs/*)
            seeds+=("$MODULE/internal/docassets")
            add_readers "$file"
            ;;
        *.md)
            [ -z "${embedded_by[$file]:-}" ] || seeds+=("${embedded_by[$file]}")
            add_readers "$file"
            ;;
        *.go|*/go.mod|*/go.sum)
            if nested_module "$file"; then
                continue
            fi
            dir="$(dirname "$file")"
            if [ -n "${package_of_dir[$dir]:-}" ]; then
                seeds+=("${package_of_dir[$dir]}")
            elif [ -e "$dir" ]; then
                every_package "$file is in no package the tests cover"
            fi
            # A deleted package: whatever imported it changed too.
            ;;
        *)
            every_package "$file can reach tests outside the import graph"
            ;;
    esac
done <<< "$changed"

# A package is affected when it changed or its test binary links a package
# that did. go list -test lists each test binary as <package>.test, with
# every package it links in Deps; a test variant of a package appears there
# as "<package> [<package>.test]", whose bracketed half is skipped.
affected="$(
    go list -test -f '{{if not .ForTest}}{{.ImportPath}} {{join .Deps " "}}{{end}}' ./... |
        awk -v seeds="${seeds[*]:-}" '
            BEGIN { n = split(seeds, s, " "); for (i = 1; i <= n; i++) seed[s[i]] = 1 }
            {
                pkg = $1
                sub(/\.test$/, "", pkg)
                if (pkg in seed) { print pkg; next }
                for (i = 2; i <= NF; i++) {
                    if ($i ~ /^\[/) continue
                    if ($i in seed) { print pkg; next }
                }
            }'
    printf '%s\n' "${readers[@]}"
    echo "$MODULE/test/arch"
)"

selected="$(grep -Fxf <(printf '%s\n' "$affected" | sort -u) <(all_packages))"
echo "race tests: $(printf '%s\n' "$selected" | grep -c .) of $(all_packages | grep -c .) packages, those the change can affect" >&2
printf '%s\n' "$selected"
