# Ethereum consensus tests

This standalone target checks SSZ and state transitions in memory. It does not start a node or connect
to a network. The type table follows [consensus-specs v1.7.4](https://github.com/ethereum/consensus-specs/tree/v1.7.4/specs).
The runner uses Snappy 1.2.2 to read the official compressed vectors.

Extract both [release archives](https://github.com/ethereum/consensus-specs/releases/tag/v1.7.4)
(`minimal.tar.gz` and `mainnet.tar.gz`) into the same directory outside the
source tree. From the repository root, with the node build dependencies installed:

```sh
cmake -S cl -B build/cl -DCMAKE_BUILD_TYPE=Release
cmake --build build/cl --target cl_test -j 4
build/cl/cl_test /path/to/tests ssz_static
build/cl/cl_test /path/to/tests epoch_processing
build/cl/cl_test /path/to/tests operations
```

The argument contains the `minimal` and `mainnet` directories. The runner checks
round trips, roots and invalid inputs for Fulu and Gloas. It also compares
BeaconBlockHeader with the node implementation. A missing directory, a count
mismatch or a failed case returns a nonzero exit status.

| ssz_static | Fulu | Gloas |
| --- | ---: | ---: |
| minimal | 7380 | 9065 |
| mainnet | 300 | 451 |

The epoch processing run checks all 635 individual steps against their expected
post-states or rejections. It uses the node's blst dependency for sync committee
key aggregation. These tests do not exercise a complete chain transition.

The operations run covers 1160 cases across `block_header`, `deposit_request`,
`bls_to_execution_change`, `voluntary_exit`, `voluntary_exit_churn`,
`withdrawal_request`, `consolidation_request`, `builder_deposit_request`,
`builder_exit_request`, `withdrawals`, `proposer_slashing`, `attester_slashing`
and `execution_payload`. The last uses the vector's execution engine verdict. It compares accepted post-states byte for byte and expects
rejection when the vector has no post-state. Other handlers count as not run.
Exit status zero applies only to the supported subset.
