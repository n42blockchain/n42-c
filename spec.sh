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
if [ "${1-}" != --native ]; then
    tar -xzf fixtures.tar.gz fixtures/blockchain_tests/for_amsterdam fixtures/state_tests/for_amsterdam
    status=0
    for suite in blockchain_tests state_tests; do
        ./spec_test fixtures/$suite/for_amsterdam || status=$?
    done
    exit "$status"
fi
all="state_tests blockchain_tests blockchain_tests_engine blockchain_tests_engine_reorg"
suites=
for suite in $all; do
    # Other blob schedules, and the one fork transition to Amsterdam, which is not supported.
    case $suite in
        state_tests) networks=for_amsterdam ;;
        *_reorg) networks="for_amsterdam for_bpo2toamsterdamattime15k" ;;
        *) networks="for_amsterdam for_amsterdambpodecrease for_amsterdambpoincrease
            for_amsterdamtobpodecreaseattime15k for_amsterdamtobpoincreaseattime15k for_bpo2toamsterdamattime15k" ;;
    esac
    for network in $networks; do suites="$suites $suite/$network"; done
done
tar -xzf fixtures.tar.gz $(printf 'fixtures/%s ' $suites)
rm -f native.*.summary native.*.cases native.failed
for suite in $all; do
    ./spec_test fixtures/$suite --native >native.$suite.summary 2>native.$suite.cases || [ "$?" -eq 1 ] || echo $suite >>native.failed &
done
wait
[ ! -f native.failed ] || exit 1
: >native.summary
: >native.cases
for suite in $all; do
    cat native.$suite.summary >>native.summary
    cat native.$suite.cases >>native.cases
done
export LC_ALL=C
awk '$1 == "FAIL" {print $NF}' native.cases | sort | uniq -c | awk '{print "different=" $1 " reason=" $2}' >>native.summary
sort native.cases | shasum -a 256 | awk '{print "cases=" $1}' >>native.summary
cat native.summary
diff -u "$expected" native.summary
