#!/bin/sh
# Usage: sh spec.sh <configured VM build directory> [--native]
set -eu
build=${1:?Expected a configured VM build directory}
shift
cmake -S . -B "$build" -DN42_SPEC_TESTS=ON
cmake --build "$build" --target spec_test
cd "$build"
if [ ! -f fixtures.tar.gz ]; then
    curl -fL https://github.com/ethereum/execution-specs/releases/download/tests%40v21.0.3/fixtures.tar.gz -o fixtures.tar.gz.part
    mv fixtures.tar.gz.part fixtures.tar.gz
fi
echo '46bd48fb71a23da084218fe856fe442ab0c8d00c85c1c1aead0d2a965804fd24  fixtures.tar.gz' | shasum -a 256 -c -
ulimit -s 65520
tar -xzf fixtures.tar.gz fixtures/blockchain_tests/for_amsterdam fixtures/state_tests/for_amsterdam
status=0
for suite in blockchain_tests state_tests; do
    dir=fixtures/$suite/for_amsterdam
    ./spec_test "$dir" "$@" || status=$?
done
exit "$status"
