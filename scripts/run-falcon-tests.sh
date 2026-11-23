#!/bin/bash
#
# Copyright IBM Corp. All Rights Reserved.
#
# SPDX-License-Identifier: Apache-2.0

# Runs the Falcon tests of fabric-lib-go, fabric-ca and fabric with the race detector in
# fabric-lib-go, and appends one line to test-results/falcon/history.tsv. The oqs-provider
# interoperability tests run only when FALCON_OQSPROVIDER_DIR names the directory that holds
# oqsprovider.so. The TLS tests run only when FALCON_GOROOT_TLSEXT names the GOROOT of the go-tlsext
# toolchain, with the tlsext tag.

set -euo pipefail

cd "$(dirname "$0")/.."
lib_dir=$(pwd)
ca_dir=$(cd ../fabric-ca && pwd)
fabric_dir=$(cd ../fabric && pwd)
export CGO_ENABLED=1

results_dir="test-results/falcon"
mkdir -p "$results_dir"

tree_state() {
    git -C "$1" status --porcelain -- "${@:2}" | grep -q . && echo dirty || echo clean
}

timestamp=$(date -u +%Y%m%dT%H%M%SZ)
lib_commit=$(git rev-parse --short HEAD)
lib_tree=$(tree_state "$lib_dir" bccsp scripts go.mod go.sum vendor)
ca_commit=$(git -C "$ca_dir" rev-parse --short HEAD)
ca_tree=$(tree_state "$ca_dir" util lib scripts go.mod go.sum vendor)
fabric_commit=$(git -C "$fabric_dir" rev-parse --short HEAD)
fabric_tree=$(tree_state "$fabric_dir" msp scripts go.mod go.sum vendor)
record="$lib_dir/$results_dir/${timestamp}_${lib_commit}_${ca_commit}_${fabric_commit}.jsonl"

status=0
(cd "$lib_dir" && PKG_CONFIG_PATH="$lib_dir/scripts/pkgconfig" \
    go test -count=1 -race -json -run '^TestFalcon' ./bccsp/falcon/ ./bccsp/sw/ ./bccsp/signer/) > "$record" || status=$?
(cd "$ca_dir" && PKG_CONFIG_PATH="$ca_dir/scripts/pkgconfig" \
    go test -count=1 -json -run '^TestFalcon' ./util/ ./lib/) >> "$record" || status=$?
(cd "$fabric_dir" && PKG_CONFIG_PATH="$fabric_dir/scripts/pkgconfig" \
    go test -count=1 -json -run '^TestFalcon' ./msp/) >> "$record" || status=$?

tlsext=off
if [ -n "${FALCON_GOROOT_TLSEXT:-}" ]; then
    tlsext="$(GOROOT="$FALCON_GOROOT_TLSEXT" "$FALCON_GOROOT_TLSEXT/bin/go" env GOVERSION)"
    tlsgo() {
        GOROOT="$FALCON_GOROOT_TLSEXT" GOTOOLCHAIN=local PKG_CONFIG_PATH="$(pwd)/scripts/pkgconfig" \
            "$FALCON_GOROOT_TLSEXT/bin/go" test -count=1 -json -tags tlsext "$@"
    }
    (cd "$lib_dir" && tlsgo -race -run '^TestFalcon' ./bccsp/falcon/) >> "$record" || status=$?
    (cd "$ca_dir" && tlsgo -run '^TestFalconTLS' ./lib/) >> "$record" || status=$?
    (cd "$fabric_dir" && tlsgo -run '^TestFalconTLS' ./internal/pkg/comm/) >> "$record" || status=$?
fi

passed=$(grep -cE '"Action":"pass","Package":"[^"]*","Test":' "$record" || true)
failed=$(grep -cE '"Action":"fail","Package":"[^"]*","Test":' "$record" || true)
skipped=$(grep -cE '"Action":"skip","Package":"[^"]*","Test":' "$record" || true)
result=$([ "$status" -eq 0 ] && echo PASS || echo FAIL)
interop=$([ -n "${FALCON_OQSPROVIDER_DIR:-}" ] && echo on || echo off)

printf '%s\tresult=%s\tmodule=fabric-lib-go+fabric-ca+fabric\tcommit=%s\ttree=%s\tca_commit=%s\tca_tree=%s\tfabric_commit=%s\tfabric_tree=%s\tpassed=%s\tfailed=%s\tskipped=%s\tinterop=%s\ttlsext=%s\tgo=%s\tliboqs=%s\trecord=%s\n' \
    "$timestamp" "$result" "$lib_commit" "$lib_tree" "$ca_commit" "$ca_tree" "$fabric_commit" "$fabric_tree" \
    "$passed" "$failed" "$skipped" "$interop" "$tlsext" "$(go env GOVERSION)" \
    "$(PKG_CONFIG_PATH="$lib_dir/scripts/pkgconfig" pkg-config --modversion liboqs)" "$(basename "$record")" \
    | tee -a "$results_dir/history.tsv"

if [ "$status" -ne 0 ]; then
    grep '"Action":"fail"' "$record" | sed -E 's/.*"Package":"([^"]*)".*"Test":"([^"]*)".*/FAIL: \1 \2/' | sort -u
fi

exit "$status"
