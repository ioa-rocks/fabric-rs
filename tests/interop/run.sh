#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
cargo build --locked
export FABRIC_RS="$PWD/target/debug/fabric-rs"
tests="$PWD/tests/interop"
cd ../fabric
go test -mod=readonly -count=1 -v "$tests"/*_test.go
