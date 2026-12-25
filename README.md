# n42-c

A C++20 implementation of [N42 Profile 1](https://github.com/n42blockchain/N42-rs/blob/b94ac8de89053a770f710f728dd00b3ca14a4467/docs/MIXED_PRODUCTION_STANDARD.md).

The first command rebuilds block zero from a genesis file. Use it offline to compare a network’s genesis hash, state root and configuration digest across clients.

**Development status** — The CLI runs offline. The library checks individual protocol rules. It cannot yet sync a chain, execute EVM transactions, vote or serve RPC requests. Keep real keys and funds out of tests.

## Build

Use CMake 3.24 or later, a C++20 compiler, a C compiler with assembly support, Boost.JSON and OpenSSL with `KECCAK-256`. The build downloads [BLAKE3 1.8.2](https://github.com/BLAKE3-team/BLAKE3/tree/1.8.2) and [blst 0.3.16](https://github.com/supranational/blst/tree/v0.3.16) and checks both archives against pinned SHA-256 digests.

Tested on Apple Silicon with Apple Clang. Run these commands from the repository root.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 4
ctest --test-dir build --output-on-failure
```

A standalone checkout runs two local tests. For the full suite, add the sibling repositories below and rerun CMake.

## Check a genesis file

```sh
./build/n42-c genesis /path/to/genesis.json
```

The command reads Profile 1 JSON with an AM39 configuration digest in `extraData`. It checks the configuration, reconstructs the QMDB state from `alloc`, encodes the 24 header fields in RLP and hashes the result. It prints one JSON object on success and exits with a nonzero status on failure.

For a reproducible example, run `./build/n42-c genesis ../n42-ra/testdata/recorded/contracts-genesis.json` with the fixture revision below.

```json
{
  "genesisHash": "0xef288c4db1bef6ad5cdc138c95e535dada84df37860c6476a2d2430fb3fb4dc7",
  "stateRoot": "0x7eec60e59c590c18821fccbf84a8ac46a9253bbd8d1aaf5cedce1fe78f719316",
  "configDigest": "0x43f1d271fa49e5140b7301277c7f98dd4869f6048cdc4076e6f7afb22bf38295"
}
```

Compare `genesisHash` with the first block’s parent hash from a trusted client. The command does not choose a trusted network for you.

## Cross-client tests

From the repository root, run these commands with unused sibling paths. Existing checkouts at the same revisions also work.

```sh
git clone https://github.com/n42blockchain/n42-ra.git ../n42-ra
git -C ../n42-ra checkout --detach b1a8a2cc936167fcdeef7a660ca918a8b1fb3b21
git clone https://github.com/n42blockchain/N42-rs.git ../N42-rs
git -C ../N42-rs checkout --detach b94ac8de89053a770f710f728dd00b3ca14a4467
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 4
ctest --test-dir build -V
```

With both fixture sets, CTest runs 11 tests. The checks cover the following cases.

| Area | Evidence |
| --- | --- |
| Genesis | Three configuration digests, two recorded genesis hashes, 51 rejected JSON files |
| Scheduling | 264 cases for leader selection, epoch boundaries and timeout rotation |
| Headers | 29 cases across decoding, parent links, gas and time checks, BLS seals, commit certificates and body rewards |
| Execution results | 10 reference roots for rewards and receipts |

The header cases exercise separate checks. An application must supply trusted committee keys, linked ancestors, a clock and independently computed execution results. The tests do not establish full block validity.

## State root benchmark

On Apple Silicon with Clang `-O3`, caching empty subtrees reduced median root computation time for 13 leaves from 178.2 to 2.4 µs. With 2,047 leaves it went from 183.9 to 178.8 µs. This measures QMDB root computation alone.

For each size, insert sequential 64-bit little-endian values starting at zero, using the value padded on the right to 32 bytes as the key. Warm up with 20 calls to `StateTree::root()`, then time 500 calls. Take the median of five runs alternating the old and new builds. All 4,101 intermediate roots matched the [previous implementation](https://github.com/n42blockchain/n42-c/blob/306568e/state.cpp).

## Roadmap

1. Replay recorded N42 blocks through an EVM. Match deferred gas, receipts, rewards and QMDB state roots at every height.
2. Add read-only sync, HotStuff-2 voting and crash recovery. Test a mixed network with N42-gov5, N42-rs, n42-26 and n42-ra.
3. Measure sustained throughput, tail latency, memory and disk writes on fixed workloads. Check every optimization against serial replay.
4. Build Ethereum execution and consensus layers with separate fork rules, state commitments and interoperability tests.

## License

Licensed under either the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT), at your option.

External dependencies and test vectors retain their own licenses. Tests read the vectors from sibling repositories.
See [n42-ra test data](https://github.com/n42blockchain/n42-ra/blob/b1a8a2cc936167fcdeef7a660ca918a8b1fb3b21/testdata/README.md) and [N42-rs gov5 vectors](https://github.com/n42blockchain/N42-rs/blob/b94ac8de89053a770f710f728dd00b3ca14a4467/crates/n42/h2-consensus/testdata/profile1/gov5/README.md).
