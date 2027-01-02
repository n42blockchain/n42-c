# Ethereum consensus tests

This standalone target checks SSZ and state transitions in memory. It does not start a node or connect
to a network. The type table follows [consensus-specs v1.7.4](https://github.com/ethereum/consensus-specs/tree/v1.7.4/specs).
The runner uses Snappy 1.2.2 for compressed vectors and libyaml for fork-choice
steps. Install the libyaml headers and library (Homebrew `libyaml` or Debian
`libyaml-dev`). The CL target reuses the repository's pinned c-kzg source and
reads its trusted setup from the build tree for Fulu column proofs.

Extract both [release archives](https://github.com/ethereum/consensus-specs/releases/tag/v1.7.4)
(`minimal.tar.gz` and `mainnet.tar.gz`) into the same directory outside the
source tree. From the repository root, with the node build dependencies installed:

```sh
cmake -S cl -B build/cl -DCMAKE_BUILD_TYPE=Release
cmake --build build/cl --target cl_test -j 4
build/cl/cl_test /path/to/tests ssz_static
build/cl/cl_test /path/to/tests epoch_processing
build/cl/cl_test /path/to/tests operations
build/cl/cl_test /path/to/tests fork_choice
build/cl/cl_test /path/to/tests choice_regressions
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

The operations run checks all 1589 cases. It compares accepted post-states
byte for byte and expects rejection when the vector has no post-state.
Fulu tests request the vector’s engine verdict only after local payload checks.

Run `build/cl/cl_test /path/to/tests rewards` for the 184 reward cases. The
runner compares separate source, target, head and inactivity deltas, including
genesis cases where the epoch transition itself skips balance changes.

The chain runners advance empty slots, verify signed blocks and compare state
roots and final states. They assume a valid execution engine response.
The transition runner replays 122 cases across fork boundaries, checking
the final state or the expected rejection of the last block.

```sh
build/cl/cl_test /path/to/tests sanity
build/cl/cl_test /path/to/tests finality
build/cl/cl_test /path/to/tests random
build/cl/cl_test /path/to/tests transition
```

Run `build/cl/cl_test /path/to/tests envelopes` to check the envelope step in
30 Gloas fork-choice fixtures. The runner verifies the block first, then
checks the envelope against the bid and signature before calling a mock
engine. It does not check fork-choice heads or subsequent child blocks.

The fork-choice runner replays 275 cases from their anchor states. It checks
heads, checkpoints, proposer boost, leaf weights and payload votes when supplied.
It prints the six Fulu `get_proposer_head` checks omitted by this follower. All
other steps in those cases run. The tests verify supplied Fulu sidecars locally.
They use a mock engine and do not retrieve data from peers.

Run `build/cl/cl_test /path/to/tests fork` to compare the upgraded state
byte for byte in 130 Electra-to-Fulu and Fulu-to-Gloas cases. Run
`build/cl/cl_test /path/to/tests merkle_proof` to verify the eight Fulu
commitment branches against their block body roots.

Run `build/cl/cl_test /path/to/tests networking` for all 1,114 networking cases.
Both presets have 128 custody groups and one column per group. The runner
checks group selection, column indices and gossip decisions for beacon blocks,
single and aggregated attestations, proposer and attester slashings, voluntary exits,
BLS address changes, sync committee messages,
contributions, Gloas proposer preferences, payload attestations, execution
payload bids and envelopes, and full and partial data columns.
The consensus library tracks duplicates separately for each operation type
and checks exit and attester slashing times. The runner
checks KZG cell proofs and recomputes the Amsterdam execution block hash
locally. It does not retrieve sampled columns from peers or execute transactions.

Run `build/cl/cl_test /path/to/tests sync` for the two Fulu optimistic sync
cases. The runner replays the supplied execution responses and checks the
head after a previously optimistic branch is invalidated.

## Execution client

`engine.cpp` sends payloads and the head to an execution client on 127.0.0.1 with
`engine_newPayloadV4` and `engine_forkchoiceUpdatedV3` for Fulu, V5 and V4 for
Gloas. Each call carries its own JWT and has eight seconds.

`--config NETWORK.yaml` in front of the preset reads the fork versions, the Gloas epoch
and the blob limits of a network that has its own.

With `--engine PORT,JWT_FILE --follow` the follower applies what it gets. Blocks from
ranges, by root and from gossip enter the fork choice with their columns,
optimistically, and aggregate votes one slot after their own. From Gloas on the payload
and its columns come by themselves, and a block that builds on a payload waits for it. The
payloads and then the head go to the execution client on a thread of their own, one
call at a time. A call without a usable answer is repeated after two seconds and
never counts as invalid. Each change prints one line with the head, the justified
epoch, the finalized checkpoint, the payload hash and `valid` or `optimistic`.
Blocks and states that the finalized block has decided are dropped. The runner `pruned`
repeats the fork choice cases with that after every step.

The multiaddr can then be a list separated by commas. The follower keeps to one peer and
dials the next one three seconds after it is lost. SIGINT or SIGTERM ends it. One peer at
a time is a limit of today.

`cl_engine_test /path/to/tests` checks the calls and the answers over HTTP and an
execution client that is silent, fails, accepts or refuses.

## Follower checkpoint

Build the standalone checkpoint loader with `cmake --build build/cl --target cl_follower`.
Supply a trusted beacon block root and two raw SSZ files at the same slot, a
`BeaconState` and an unsigned `BeaconBlock`. For example:

```sh
build/cl/cl_follower minimal fulu "$TRUSTED_BLOCK_ROOT" state.ssz block.ssz
```

Select `minimal` or `mainnet` and `fulu` or `gloas`. The loader checks the slot,
state root and block root and initializes fork choice. Append a static
`/ip4/IP/tcp/PORT/p2p/PEER_ID` to authenticate the peer with Noise and negotiate
yamux. The peer ID must embed an Ed25519 or secp256k1 key. The follower checks
Identify against the authenticated key, exchanges Status v2, checks the fork
digest and known finalized roots, requests Ping and Metadata v3, then fetches
up to 128 slots per range. It checks fork context, slot order and
parent roots and checks the last block by root. It requests Gloas payload
envelopes and checks their linkage. For each block with blobs it requests
eight sampling columns by range and retries missing indices by root. Append
the local 0x-prefixed, 32-byte discovery node ID after the multiaddr for
repeatable sampling. The default random node ID is used only for sampling.

During the requests, the follower subscribes to beacon blocks, aggregate votes,
the four operation topics and its sampled column subnets. Gloas adds payload
envelopes and payload votes. The follower checks incoming messages and filters
duplicates by their topic and Snappy message ID. It does not relay them.

The follower advertises four custody groups and serves no columns.
All eight sampled columns must be distinct and pass proof checks.
Missing data leaves the Fulu block or Gloas payload pending.

Each round checks data for at most four target blocks, earliest due first.
Missing data is retried after 2, 4, 8 and then 16 rounds between attempts.
By default the probe sends Goodbye after one pass. Append `--follow` after
the multiaddr and optional node ID to poll Status on the same connection
once per slot and retry missing data. The follower handles inbound RPCs
and gossip between polls. Each Status request and reply uses the current
fork digest and fork-choice head, never the download cursor.
When the digest changes the follower leaves the old topics and joins the
new ones on the same meshsub stream. With a mainnet Fulu checkpoint,
the follower uses the response fork digest to decode blocks, columns and
envelopes across the Gloas boundary. In the fork choice each block keeps to the rules
of its slot, and a state is upgraded when it goes over the boundary. The runner
`crossing` drives the 66 transition cases through it.
It logs when all 128 pending slots are occupied.
After 64 rounds it drops unresolved targets without marking them invalid.
An inbound frame that began before the end of an idle read has five more
seconds to finish.

SIGINT or SIGTERM stops polling. A disconnect or conflicting head ends the
run. The downloaded slot is local to this run. Without `--engine` the follower
does not advance fork choice. Use an isolated test network. The minimal
preset assumes Electra at genesis and the checkpoint fork is current.
Mainnet uses the v1.7.4 fork and blob schedule.
