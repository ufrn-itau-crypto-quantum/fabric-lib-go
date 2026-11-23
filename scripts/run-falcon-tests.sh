#!/bin/bash
#
# Copyright IBM Corp. All Rights Reserved.
#
# SPDX-License-Identifier: Apache-2.0

# Runs the Falcon tests with the race detector and appends one line to
# test-results/falcon/history.tsv. The oqs-provider interoperability test runs
# only when FALCON_OQSPROVIDER_DIR names the directory that holds oqsprovider.so.

set -euo pipefail

cd "$(dirname "$0")/.."
lib_dir=$(pwd)
export PKG_CONFIG_PATH="$lib_dir/scripts/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
export CGO_ENABLED=1

results_dir="test-results/falcon"
mkdir -p "$results_dir"

timestamp=$(date -u +%Y%m%dT%H%M%SZ)
lib_commit=$(git rev-parse --short HEAD)
lib_tree=$(git status --porcelain -- bccsp scripts go.mod go.sum vendor | grep -q . && echo dirty || echo clean)
record="$lib_dir/$results_dir/${timestamp}_${lib_commit}.jsonl"

status=0
go test -count=1 -race -json -run '^TestFalcon' ./bccsp/falcon/ ./bccsp/sw/ ./bccsp/signer/ > "$record" || status=$?

passed=$(grep -cE '"Action":"pass","Package":"[^"]*","Test":' "$record" || true)
failed=$(grep -cE '"Action":"fail","Package":"[^"]*","Test":' "$record" || true)
skipped=$(grep -cE '"Action":"skip","Package":"[^"]*","Test":' "$record" || true)
result=$([ "$status" -eq 0 ] && echo PASS || echo FAIL)
interop=$([ -n "${FALCON_OQSPROVIDER_DIR:-}" ] && echo on || echo off)

printf '%s\tresult=%s\tmodule=fabric-lib-go\tcommit=%s\ttree=%s\tpassed=%s\tfailed=%s\tskipped=%s\tinterop=%s\tgo=%s\tliboqs=%s\trecord=%s\n' \
    "$timestamp" "$result" "$lib_commit" "$lib_tree" "$passed" "$failed" "$skipped" "$interop" \
    "$(go env GOVERSION)" "$(pkg-config --modversion liboqs)" "$(basename "$record")" \
    | tee -a "$results_dir/history.tsv"

if [ "$status" -ne 0 ]; then
    grep '"Action":"fail"' "$record" | sed -E 's/.*"Package":"([^"]*)".*"Test":"([^"]*)".*/FAIL: \1 \2/' | sort -u
fi

exit "$status"
