#!/bin/sh
# Usage: sh spec.sh <configured VM build directory> [--native|--profile1]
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
if [ "${1-}" = --profile1 ]; then
    tar -xzf fixtures.tar.gz fixtures/state_tests/for_osaka fixtures/state_tests/for_amsterdam \
        fixtures/blockchain_tests/for_osaka fixtures/blockchain_tests/for_amsterdam
    ./spec_test fixtures/state_tests --profile1 >profile1.out 2>profile1.cases || [ "$?" -eq 1 ]
    LC_ALL=C sort profile1.cases >profile1.sorted
    # 36 PREVRANDAO and 13 SLOTNUM differences. Pin their full names and differing fields.
    echo '436d71138fd2066a8e7c9585608e9273a430ee3becbd6f4c4b148b9016d2a470  profile1.sorted' | shasum -a 256 -c -
    echo '3443d328f9a7576e9c75ec49fe22ff97f5c4a461ec713ec5bd5ed96dfc27849c  profile1.out' | shasum -a 256 -c -
    ./spec_test fixtures/blockchain_tests --profile1 >profile1.blocks
    echo '3da321bbcde872030e87bccaa277d7055edeba74a6b15eca66f7e03987ecc56b  profile1.blocks' | shasum -a 256 -c -
    exit 0
fi
if [ "${1-}" != --native ]; then
    tar -xzf fixtures.tar.gz fixtures/blockchain_tests/for_amsterdam fixtures/state_tests/for_amsterdam
    status=0
    for suite in blockchain_tests state_tests; do
        ./spec_test fixtures/$suite/for_amsterdam || status=$?
    done
    exit "$status"
fi
all="transaction_tests state_tests blockchain_tests blockchain_tests_engine blockchain_tests_engine_reorg"
rm -rf fixtures native.*
tar -xzf fixtures.tar.gz $(printf 'fixtures/%s ' $all)
mkdir native.d
# Each network of each suite on its own. The exit status of the runner tells only whether there is a difference.
(cd fixtures && ls -d $(printf '%s/for_* ' $all)) | xargs -P 16 -I{} sh -c '
    out=native.d/$(echo {} | tr / .)
    ./spec_test fixtures/{} --native >$out.summary 2>$out.cases || [ "$?" -eq 1 ] || echo {} >>native.failed'
[ ! -f native.failed ] || exit 1
export LC_ALL=C
: >native.summary
for suite in $all; do
    # The counts of its networks together.
    cat native.d/$suite.for_*.summary | awk -v suite=$suite '
        /^tests=/ {for (i = 1; i <= NF; ++i) {split($i, f, "="); if (!(f[1] in n)) order[++k] = f[1]; n[f[1]] += f[2]}; next}
        {split($1, f, "="); sub(/^[^ ]+ /, ""); m[f[1] " " $0] += f[2]}
        END {line = suite; for (i = 1; i <= k; ++i) line = line " " order[i] "=" n[order[i]]; print line
             for (r in m) {split(r, f, " "); sub(/^[^ ]+ /, "", r); print suite " " f[1] "=" m[f[1] " " r] " " r}}' | sort >>native.summary
done
cat native.d/*.cases >native.cases
awk '$1 == "FAIL" {print $NF}' native.cases | sort | uniq -c | awk '{print "different=" $1 " reason=" $2}' >>native.summary
sort native.cases | shasum -a 256 | awk '{print "cases=" $1}' >>native.summary
cat native.summary
diff -u "$expected" native.summary
