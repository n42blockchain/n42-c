#!/bin/sh
# Usage: sh spec.sh <configured VM build directory> [--native]
set -eu
build=${1:?Expected a configured VM build directory}
shift
cmake -S . -B "$build" -DN42_SPEC_TESTS=ON
cmake --build "$build" --target spec_test
expected="$PWD/spec_native.expected"
cd "$build"
if [ ! -f fixtures.tar.gz ]; then
    curl -fL https://github.com/ethereum/execution-specs/releases/download/tests%40v21.0.3/fixtures.tar.gz -o fixtures.tar.gz.part
    mv fixtures.tar.gz.part fixtures.tar.gz
fi
echo '46bd48fb71a23da084218fe856fe442ab0c8d00c85c1c1aead0d2a965804fd24  fixtures.tar.gz' | shasum -a 256 -c -
ulimit -s 65520
tar -xzf fixtures.tar.gz fixtures/blockchain_tests/for_amsterdam fixtures/state_tests/for_amsterdam
status=0
if [ "${1-}" = --native ]; then
    : >native.summary
    : >native.cases
fi
for suite in blockchain_tests state_tests; do
    dir=fixtures/$suite/for_amsterdam
    if [ "${1-}" = --native ]; then
        ./spec_test "$dir" "$@" >>native.summary 2>>native.cases || [ "$?" -eq 1 ] || exit 1
    else
        ./spec_test "$dir" "$@" || status=$?
    fi
done
if [ "${1-}" = --native ]; then
    export LC_ALL=C
    awk '$1 == "FAIL" {print $NF}' native.cases | sort | uniq -c | awk '{print "different=" $1 " reason=" $2}' >>native.summary
    sort native.cases | shasum -a 256 | awk '{print "cases=" $1}' >>native.summary
    cat native.summary
    diff -u "$expected" native.summary
fi
exit "$status"
