# n42-c

A C++20 implementation of [N42 Profile 1](https://github.com/n42blockchain/N42-rs/blob/3b74088129999936b14a06325e5e664a1fbfbaaa/docs/MIXED_PRODUCTION_STANDARD.md).

The `genesis` command rebuilds block zero from a genesis file. Use it offline to compare a network’s genesis hash, state root and configuration digest across clients.

**Development status** — The CLI checks offline data and can query a peer over a supplied stream. The library checks individual protocol rules. It can apply basic transfers to an in-memory account map. The optional VM can follow several pinned IPv4 peers and save confirmed state for restart. The VM library handles bare and raw Snappy Profile 1 consensus messages and reserves votes durably before calling an external signer. It can aggregate batches of signed votes into Prepared and Decide messages. It replays committed blocks and outstanding locks from disk. The VM voter can vote and collect votes across direct GossipSub connections. The VM CLI can vote with an external signer up to a view limit or until interrupted. General EVM execution, autonomous validator recovery and an RPC server are pending. Keep real keys and funds out of tests.

## Build

Use a POSIX system, CMake 3.24 or later, a C++20 compiler, a C compiler with assembly support, Boost.JSON, the Boost.Asio and Boost.Beast headers for the VM build, and OpenSSL with `KECCAK-256`. The build downloads [BLAKE3 1.8.2](https://github.com/BLAKE3-team/BLAKE3/tree/1.8.2), [blst 0.3.16](https://github.com/supranational/blst/tree/v0.3.16) and [libsecp256k1 0.8.0](https://github.com/bitcoin-core/secp256k1/tree/v0.8.0) for state hashing, certificate verification and sender recovery. The VM build also downloads [c-kzg-4844 2.1.8](https://github.com/ethereum/c-kzg-4844/tree/v2.1.8), only for `n42-c-eth`: it holds the setup of Ethereum's ceremony and checks the proofs of blobs, which evmone does not do for whole blobs or cells. CMake checks the archives against pinned SHA-256 digests.

On Debian and Ubuntu releases with OpenSSL 3.2 or later, install `libboost-json-dev` and `libssl-dev` alongside the build tools. The build needs no sibling checkouts. The cross-client tests use the checkouts listed below.

All 44 VM-enabled tests at `52ea433` passed on macOS arm64 and on Debian 13 x86-64 with GCC 14.2 under Docker emulation on Apple silicon.

All 44 VM-enabled tests at `12422a9` passed on macOS arm64 with Apple Clang 21 and in a Debian 13 arm64 container with GCC 14.2. The Linux build used CMake 3.31, Boost.JSON 1.83, OpenSSL 3.5 and the static evmone 0.26.0 interpreter and Keccak implementation. To select GCC, prefix the CMake configuration command with `CC=gcc CXX=g++`.

Run these commands from the repository root.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 4
ctest --test-dir build --output-on-failure
```

A standalone checkout runs eight local tests. For all 44 tests, add the four sibling checkouts below, enable the VM and rerun CMake.

## Check a genesis file

```sh
./build/n42-c genesis /path/to/genesis.json
```

The command reads Profile 1 JSON with an AM39 configuration digest in `extraData`. It checks the configuration, reconstructs the QMDB state from `alloc`, encodes the 24 header fields in RLP and hashes the result. It prints one JSON object on success and exits with a nonzero status on failure.

The shared `genesis-mxa1-am39.json` fixture must hash to `0xc9fbc5b65a59f60c2f814fd6c2fda63bdef50db70149a9658f2da863bbe3ab01`. Its 677 RLP bytes matched N42-gov5 at `947640b1f` on macOS. Element 22 is an empty string, element 23 equals the block number and element 24 is the 32-byte `mobileRegistryRoot`. The decoder retains this root and includes it in both hashes for signed headers. It does not verify registry contents.

For a reproducible example, run `./build/n42-c genesis ../n42-ra/testdata/recorded/contracts-genesis.json` with the fixture revision below.

```json
{
  "genesisHash": "0xef288c4db1bef6ad5cdc138c95e535dada84df37860c6476a2d2430fb3fb4dc7",
  "stateRoot": "0x7eec60e59c590c18821fccbf84a8ac46a9253bbd8d1aaf5cedce1fe78f719316",
  "configDigest": "0x43f1d271fa49e5140b7301277c7f98dd4869f6048cdc4076e6f7afb22bf38295"
}
```

Compare `genesisHash` with the first block’s parent hash from a trusted client. The command does not choose a trusted network for you.

## Check a Profile 1 peer

Run `./build/n42-c peer-status GENESIS` with a trusted genesis file. The parent process must supply a **duplex stream socket on standard input** bridged to a fresh libp2p substream before protocol selection. The bridge must forward the write half-close. The command sets five-second socket I/O timeouts, negotiates `/rpc/status/1/ssz_snappy` with multistream-select and advertises height zero. It checks the response code, Snappy frame checksums, 72-byte SSZ layout, full genesis hash and 64-bit height bounds. It accepts compressed and uncompressed data chunks. It rejects unsupported chunk types.

For the contracts genesis and a peer reporting height 42, stdout is

```json
{"genesisHash":"0xef288c4db1bef6ad5cdc138c95e535dada84df37860c6476a2d2430fb3fb4dc7","peerHeight":42}
```

The height is an unverified peer claim. This command does not dial a node, authenticate the transport, open multiplexed streams or import blocks.

### Import consecutive ranges with the VM

Run `./build/vm/n42-c peer-sync GENESIS RANGE_FD... HEAD_HASH` with a trusted local peer. Supply the status socket on standard input and one or more inherited duplex sockets (descriptors 3 or higher) as separate arguments. For example, `peer-sync GENESIS 3 4 HEAD_HASH` can make two range requests. The parent must dial and authenticate the peer and bridge each socket to a fresh substream on the same connection.

To dial a trusted sibling node directly, run

```sh
./build/vm/n42-c peer-sync GENESIS tcp:PORT noise:PUBLIC_KEY HEAD_HASH
```

Use the node's libp2p port (decimal 1–65535) and the pinned identity key described below. Use `tcp:IPv4:PORT` to dial a numeric IPv4 address. The short form `tcp:PORT` still selects `127.0.0.1`. It requires Noise, ignores standard input and never retries on a different transport. It sets five-second socket send and receive timeouts.

For an existing connection, pass a connected duplex socket on standard input and choose one of these modes.

- `./build/vm/n42-c peer-sync GENESIS noise:PUBLIC_KEY HEAD_HASH` starts at the first byte of a raw connection. Replace `PUBLIC_KEY` with the independently trusted peer identity key in `0x` hex (33-byte compressed secp256k1 or 32-byte Ed25519). The CLI negotiates `/noise`, runs Noise XX with X25519, ChaCha20-Poly1305 and SHA-256, and verifies the pinned key and its signature on the responder's Noise static key. It generates a disposable Ed25519 identity and fresh X25519 keys for each run. It accepts canonical key and signature fields, optionally followed by the exact Noise extension that offers only `/yamux/1.0.0`. It rejects other extensions. The CLI sends no early muxer selection and negotiates yamux after Noise. Authentication failure ends the run without a plaintext retry.
- `./build/vm/n42-c peer-sync GENESIS yamux HEAD_HASH` starts with a plaintext stream after the parent has authenticated the peer with Noise and before multiplexer selection.

On both dialed and supplied single connections the CLI negotiates `/yamux/1.0.0`, checks status on stream 1, requests identify on stream 3 and opens streams 5, 7 and so on for range requests and any status refreshes. It handles one outbound RPC at a time, replenishes the receive window and answers pings. A reset of the active stream or loss of the connection before its FIN fails the run.

While reading yamux frames, the CLI handles up to two inbound streams so the peer can open identify and status together. Its `/ipfs/id/1.0.0` response reports protocol version `/n42/1.0.0`, agent `n42-c` and support for identify and `/rpc/status/1/ssz_snappy`. Noise mode includes the disposable public key used in the handshake. The parent-authenticated mode omits the key. The CLI resets excess streams and unsupported protocols. It does not advertise listening addresses.

Before requesting bodies, the CLI negotiates `/ipfs/id/1.0.0` and closes its write side. It expects one length-prefixed protobuf message of at most 8192 bytes with length-delimited fields and exactly one nonempty public key. In Noise mode the encoded key must match the authenticated handshake key byte for byte. In parent-authenticated mode the CLI has no pin to compare and relies on the parent for authentication. Peers that omit identify, omit the key or send several identify messages are unsupported. Separate sockets do not use identify.

For inbound status, the CLI buffers up to 1024 encoded request bytes until the peer closes its write side. It resets oversized requests. A malformed completed request or a different genesis hash aborts sync. The reply reports the trusted genesis and height zero throughout the run. Staged sync blocks stay private. The voting command serves bodies as described below.

After the genesis check, the CLI requests committed blocks 1 through N with stride 1 over AM30 `/rpc/bodies_by_range/1/ssz_snappy`. By default, N is the reported height on a single connection. With separate sockets N is the smaller of the reported height and 1024 times the number of range sockets. Supply the independently trusted hash of block N as `HEAD_HASH`. The peer must report at least height 2.

If the peer may advance after you obtain the trusted hash, use `HEIGHT:HEAD_HASH` as the final argument in any sync mode. The decimal height sets N exactly. The CLI rejects heights below 2 or above the default N before requesting bodies. For example, with the peer at height 8, this command requests only blocks 1–7 and checks the hash of block 7.

```sh
./build/vm/n42-c peer-sync ../n42-ra/testdata/recorded/requests-genesis.json tcp:PORT noise:PUBLIC_KEY 7:0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96
```

If a sibling is catching up to an independently trusted block, use `follow:HEIGHT:HEAD_HASH` on a single Noise or yamux connection. For example, to follow a peer starting at height 6 to block 7, run

```sh
./build/vm/n42-c peer-sync ../n42-ra/testdata/recorded/requests-genesis.json tcp:PORT noise:PUBLIC_KEY follow:7:0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96
```

The CLI requests blocks through the smaller of the advertised height and the target. If it still needs blocks, it opens a fresh status stream and checks the full genesis hash again. The reported height must increase on each refresh. A stalled or regressing peer fails the run immediately. The CLI keeps the staged VM and resumes at the next missing block. It stops at the pinned height even if the peer advances further. It never waits for new blocks or reconnects.

For continuous sync, create a dedicated empty directory and supply an independently trusted height (at least 2) and hash.

```sh
./build/vm/n42-c peer-sync GENESIS tcp:PORT noise:PUBLIC_KEY [tcp:PORT noise:PUBLIC_KEY ...] watch:HEIGHT:HEAD_HASH --store DIRECTORY
```

The follower polls the pinned peers in order and waits one second between rounds. It first checks the pinned block, then requires a verified commit certificate on the parent of each batch’s final block. That final block serves as a witness. The follower persists headers through its parent and executes through its grandparent. Each successful update prints one JSON line. A refused void view pauses that peer for five minutes. Stop with Ctrl+C and run the same command to resume. The follower rechecks saved headers on each update and retains older checkpoint files. Monitor disk use on long runs.

Each request asks for up to 1024 remaining blocks. After a clean EOF following one or more complete bodies, the CLI requests the next missing height on a fresh stream until it reaches N. Each body needs a success code, the first four genesis bytes and a checksummed Snappy chunk containing at most 64 MiB of decoded block RLP. An empty reply, a truncated body, extra data beyond the requested count, too few streams, a wrong hash or a validation failure discards the entire run.

The CLI checks header links, seals, committee evidence, embedded commit certificates, transactions and rewards with the recording verifier. It stages execution in a private VM and checks each result against the next header. Block N supplies the last confirmation. Its body is checked but its transactions are not executed. By default, state lasts only until the command exits. Without `follow:` or `watch:`, the command takes one status snapshot. The VM limitations below apply.

For the seven-block `requests` fixture, stdout is

```json
{"importedHeight":6,"checkedTransactions":3}
```

### Resume peer sync after restart

Append `--store DIRECTORY` to a single-connection Noise or yamux command. Use a dedicated, trusted directory with one writer. Start with an empty directory. For example, with the recorded chain available from a sibling peer, run these commands in sequence.

```sh
STORE=$(mktemp -d)
GENESIS=../n42-ra/testdata/recorded/requests-genesis.json
./build/vm/n42-c peer-sync "$GENESIS" tcp:PORT noise:PUBLIC_KEY 6:0x1bc690862bb9e7ef6662157371ecb02e951ce443301f9835a6849795f8e3924b --store "$STORE"
./build/vm/n42-c peer-sync "$GENESIS" tcp:PORT noise:PUBLIC_KEY 7:0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96 --store "$STORE"
```

```json
{"importedHeight":5,"checkedTransactions":2}
{"importedHeight":6,"checkedTransactions":1}
```

The first run saves the confirmed state through block 5 and the headers through block 6. Each restart checks peer identity and genesis as before, rechecks the saved ancestry and requests the previous tip again with its body. Its header must match the saved bytes. The CLI checks the saved journal and accounts against the state roots before executing new blocks. Here it requests only blocks 6–7. The height is cumulative and the transaction count covers execution in this run. Status still advertises zero.

The peer and target must both reach the saved tip. After validating the entire range and trusted target, the CLI saves `peer-H.chk` for the new confirmed height H, then replaces `peer.headers` with one hex RLP header per line. Each file uses a separate synced rename. A failed write can leave an unused checkpoint. A directory sync failure after rename can leave the replacement visible with uncertain crash durability. Older checkpoints remain on disk. No bodies are stored. There is no fork switching or automatic repair. To rebuild, start in a new empty directory with a trusted target.

### Peer sync tests

The Unix restart test rejects a wrong target and a damaged checkpoint without success output. Restoring the original checkpoint lets the same suffix succeed.

Run `ctest --test-dir build/vm -R '^peer_sync$' -V` for the Unix socket loopback. It checks the same output for a single reply and a split after block 6. Both separate sockets and yamux also stop at the pinned height 7 when status reports 8. The follow case advances from height 6 to 8 with a target of 7 and rejects a stalled height or a changed genesis on refresh. The Noise case checks protocol selection and rejection of an invalid responder key before yamux. The yamux case splits replies across frames, checks a ping response, interleaves fragmented identify and reverse status requests, checks the height-zero response and resets a third inbound stream. It reads a fragmented identify reply. It rejects a duplicate public key before requesting bodies, a reverse request with a different genesis but the same four-byte prefix and a reset after the last body. The separate-socket cases reject an incomplete range without another socket, a wrong trusted hash, a wrong chain prefix, trailing data, truncation and a missing reward.

The same test rejects an out-of-range port and plaintext TCP mode without writing to standard input. Where binding is allowed, it also listens on an ephemeral loopback port, checks the Noise opening and sends an invalid responder message. If the sandbox denies the bind, the test reports that it skipped this TCP exchange.

With the height pin above, a Unix socket pair test against n42-ra protocol modules reported height 8, opened identify, gossip and reverse status, and accepted refusal of gossip. Its range decoder confirmed (1, 7) and (7, 1). The CLI imported six blocks and checked three transactions. Heights 1 and 9, malformed text and uint64 overflow stopped before any range request.

A separate local harness used n42-ra's `Connection::listen` with a disposable secp256k1 identity, its RPC decoder and its response encoder over a Unix socket pair. It negotiated Noise and yamux, accepted the CLI's identify response with a public key matching the Noise identity, decoded the height-zero reply to its own status request on stream 4, served status on stream 1, answered identify on stream 3 and decoded range requests (start 1, count 7) and (start 7, count 1) on streams 5 and 7. With six recorded blocks followed by one, the CLI produced the output above. A wrong pin stopped the handshake before status. In a separate run the harness used different disposable keys for Noise and identify. The CLI rejected the mismatch after status and before any range request. A changed ciphertext byte or a missing reward in the second reply failed without success output. This tested sibling protocol modules with recorded bodies. A temporary test double for `connect` checked the destination `127.0.0.1:35001` and supplied a Unix socket for the same five cases through the dial command. The sandbox denied TCP bind and connect. A real TCP exchange, a full sibling node and a chain longer than 1024 blocks remain unverified.

### Go libp2p interoperability

From the n42-c root, run this optional test with the VM build, the n42-ra fixtures and a sibling N42-gov5 checkout. It uses the Go toolchain and dependencies from N42-gov5 (reference `368a569d1c6b4988314b1deafeb553bbcf1aa173` with go-libp2p v0.52.0).

```sh
cmake --build build/vm --target n42-c peer_sync_test
go -C ../N42-gov5 run -mod=readonly "$PWD/tools/gov5_peer.go" "$PWD/build/vm"
```

The harness first runs `peer_sync_test --noise-pair` with two Unix socket pairs and distinct Go libp2p responders. Both must authenticate the same C++ sender. The test compares the reported Base58 peer ID and raw Ed25519 public key with the values obtained by Go libp2p. This checks Noise handshakes only. It does not exercise n42-ra block pushes.

The test then connects the CLI to a disposable Ed25519 responder over a Unix socket pair. Go libp2p offers yamux in Noise, then negotiates it over the encrypted connection. The harness loads six recorded `requests` blocks from `peer_sync_test --emit-range` into a temporary gov5 MDBX database. It reads the full block height from gov5 rawdb, checks the genesis and height-zero request with gov5's SSZ decoder and answers identify. It serves canonical blocks 1–6 from rawdb using gov5 RLP and Go Snappy, adds block 7, then answers the second status and serves block 7 alone. It checks both AM30 requests and the JSON above. Two more runs use separate CLI processes and disposable Noise peers with a shared sync directory. The gov5 decoder checks (start 1, count 6) followed by (start 6, count 2), both with step 1. The test checks both restart reports above. The database test needs cgo and a writable temporary directory.

A separate Unix socket test with n42-ra protocol modules and recorded bodies also advanced from 6 to 7. It checked reverse status, decoded requests (1, 6) and (7, 1), and produced the same six imports and three checked transactions. A wrong identity pin, missing reward or changed ciphertext failed without success output. Both tests use disposable responders. A separate live TCP run used four local n42-ra members at revision 7df2b7d with disposable keys and transfers on chain 7742. All four finalized the same block at height 9. With the final hash pinned at height 5, n42-c imported through 4 and checked 20 transactions. A fresh process using the same store and a pin at 9 imported through 8 and checked another 21. The last header confirms its parent.

This local experiment used a temporary rustc build of the n42-ra Rust dialect sources with proof annotations removed and adaptations for Rust and macOS. The standard Rattle build remains unverified.

### Local mixed network on macOS

Two disposable Profile 1 networks used four or seven n42-ra validators (`c5eb233`, adapted rustc build). N42-gov5 (`947640b1f`) and n42-26 (`2a01c6a6`) followed the chain. N42-rs (`0d908112b`) ran an observer and its execution client. The Rust builds used nightly with the filetime feature enabled. The n42-26 test copy widened macOS disk counters to u64 and used its pinned Reth patch set.

All RPC nodes agreed on genesis and on the block hash, parent hash, state root, transaction root and receipts root at each height from 1 through 12. The C++ client pinned hashes from gov5, downloaded from rotating n42-ra peers and restarted with the same store at targets 4, 8 and 12. It confirmed execution through height 11 in both runs, checking 49 and 46 transactions respectively. It did not vote on either network.

On the seven-validator full mesh, some loopback peers closed the connection before Noise negotiation. A different peer served the same chain. The seven-validator run above used a ring between validators. The cause of the full-mesh disconnects remains open.

### Mixed voting experiment

A temporary macOS adapter ran the C++ `ProfileVoter` at `eb8e96d` before one n42-ra validator signed each prepare and commit vote. It reopened the same voter directory on every call. The validator compared the returned bytes with its own signing message and signed only a match. N42-ra still handled proposal construction, timeouts, signing and networking.

With 3 of 4 and 5 of 7 validators online, both phases matched for blocks 1–7 in each run. N42-gov5, n42-26, N42-rs and the active validators agreed on hashes and roots through block 6. With everyone online the adapter could miss a local commit vote when the network finalized first. The local VM test below now covers that ordering. In a subsequent run with all 4 and all 7 validators online, the adapter indexed block bodies and CommitQCs by hash and supplied missing ancestors in order. C++ accepted early decisions through `enter_commit`, reopened the journal and produced subsequent votes. The RPC clients agreed on block and parent hashes, state roots, transaction roots and receipts roots at heights 1–12 in both runs.

In a further run with all 4 and all 7 validators online, the adapter used n42-ra to encode and compress Proposal and Prepared messages from live consensus state. C++ reserved votes before calling the n42-ra signer. N42-ra decoded each compressed C++ reply and checked its phase, view, block, voter and signature. C++ accepted n42-ra E17 Decide envelopes for heights 1–12 in both runs and recovered its journal between calls.

A separate C++ probe fetched blocks 4, 8 and 12 by hash over Noise and Yamux from three different n42-ra peers in each run. It checked the returned headers against the agreed hashes and heights. The voter still read block bodies from the adapter.

### Direct C++ voting on macOS

At `c72a614`, a temporary C++ executable used the VM library and a disposable BLS key for the last seat in each committee. It subscribed to two n42-ra peers over Noise and Yamux. It learned the next view from the first decision and used `vote_peers` to fetch proposals and send both voting phases directly. N42-ra led the rounds.

After block 1 we stopped one n42-ra member in the four-seat run and two in the seven-seat run. Finality then required the C++ vote. The CommitQC signer masks for blocks 2 and 3 were `0x0b` (members 0, 1, 3) and `0x73` (members 0, 1, 4, 5, 6), respectively for the two committees.

N42-gov5, N42-rs, n42-26 and the remaining n42-ra nodes agreed on block and parent hashes and state, transaction and receipt roots at heights 0–3. After removing the test checkpoint, a fresh C++ process recovered the same block 3 hash and rebuilt a byte-identical `confirmed.chk`. This run did not exercise C++ proposal production or autonomous view changes on timeout.

### Five-client voting and restart test

On macOS arm64, seven voters on disposable chain 7742 ran at an eight-second interval with n42-c at f7a9500. Each seat stopped normally once and received SIGKILL once, one at a time, with restart after about 13 seconds. All seven agreed on every block hash and parent through height 500. The longest timestamp gap was 16 seconds. The observed gap is the longest time between observed head advances, including downtime, sampled about every 0.8 seconds. The vote check grouped logged Prepare and Commit votes by signer, view and kind.

| Client | Blocks matched per seat | Led per seat | Longest observed gap | Views with conflicting votes |
| --- | ---: | ---: | ---: | ---: |
| n42-c | 500 | 72 + 72 | 16.46 s | 0 |
| n42-ra | 500 | 77 + 74 | 16.46 s | 0 |
| N42-rs | 500 | 80 | 24.52 s | 0 |
| N42-gov5 | 500 | 78 | 16.46 s | 0 |
| n42-26 | 500 | 47 | 16.46 s | 0 |

### Restart and catch-up at 20,000 blocks

On a local macOS chain with three n42-ra seats and one n42-c seat, each block held one transfer. The table shows the recovered height and time from process launch to the first logged Vote. Resident memory and persistent files were sampled at that vote. The chain kept advancing during startup. File totals exclude temporary writes and include any earlier checkpoints.

| Height | RPC | First vote (s) | RSS (MiB) | Files | Bytes |
| ---: | :--- | ---: | ---: | ---: | ---: |
| 1,005 | off | 0.18 | 11.1 | 1,008 | 1,616,780 |
| 1,006 | on | 1.01 | 13.8 | 1,013 | 1,622,506 |
| 5,000 | off | 0.28 | 18.6 | 5,003 | 8,635,828 |
| 5,001 | on | 10.14 | 32.5 | 5,062 | 8,731,270 |
| 20,000 | off | 1.51 | 30.4 | 20,012 | 38,547,421 |
| 20,009 | on | 101.13 | 56.4 | 20,558 | 39,219,807 |

The first four samples used earlier builds during the run. At 20,009, `5a93ccf` rebuilt the RPC index before voting. With background indexing in `e340918`, a restart at 20,564 took 1.82 s to vote and 100.23 s to serve indexed queries. RSS increased over the run.

A fresh `5a93ccf` follower reached 20,000 in 326.15 s (61.32 blocks/s, peak sampled RSS 45.6 MiB). All 20,000 block bodies matched the voter and the three n42-ra archives. In 20 SIGKILL trials during temporary file writes, the voter resumed from the same directory each time. The longest wait for a vote was 5.20 s. The logs showed no repeated vote for a given phase and view. Power loss was not tested.

## Void views

Pass `--consensus.void-views NUMBER:0xHASH:L:F` to `peer-vote` or `peer-sync`. Use the same value for every member and follower. NUMBER and HASH name the last block before the range. Its commit certificate has view L. Views L+1 through F cannot certify blocks. The voter can sign proposals and votes only above F. Timeout and NewView messages can cross the range when their highest QC is outside it.

The voter directory and sync `--store` keep the canonical value and Keccak checksum in `void-views`. The node checks the stored value and available history before dialing. Restart without the flag to reuse it. Conflicting settings or inconsistent stored history stop startup. A later verified commit that contradicts the configured view exits with status 3 and `void_views_wrong`. A sync session without a store keeps its setting only in memory.

Run `ctest --test-dir build/vm -R 'void_|profile_voting|peer_sync' --output-on-failure`. The shared cases use the sibling N42-rs and n42-ra test vectors. These checks cover the supported Profile 1 network paths. There is no phone packet server or snapshot import command.

## Reserve HotStuff-2 votes

The C++ library exposes `RoundOne` in `voting.hpp`. For a new disposable validator, provision a dedicated, durable empty directory and call `initialize` once with the trusted vote watermarks and a zero CommitVote watermark. Existing Round-1 records with a nonzero CommitVote watermark but no lock fail closed. Use the same directory, chain ID, genesis hash and voter public key on every restart. Never initialize on recovery, restore an older copy or use a second directory for that signer. The checksum detects corruption but cannot detect rollback.

Call `reserve` on a serialized consensus path after validating the block, execution prerequisites and justify certificate. Supply the trusted leader key, committee, current view, lock and verified ancestry. The gate checks proposal binding, lock safety, live time, seal and E10 proposal signature. Under an exclusive directory lock it reloads the record and applies `VoteWatermarks::may_vote`. It saves the advanced marks and block hash in `round1` with file sync, rename and directory sync before returning the 88-byte E10 vote message. Sign only those bytes. Missing or invalid state and storage errors yield no message. A crash before signing can consume a view. A failed directory sync can leave a visible replacement with uncertain crash durability.

For the local two-phase path, set `import_block` to a trusted, idempotent local importer. It must validate the complete raw block, check durable ancestors by hash, independently execute or confirm its own prior import and return the imported header hash. Return no hash on failure. It runs under the directory lock and must not reenter the voter. The caller must keep earlier ancestors durable when replacing the journal entry. Use a fixed trusted committee in genesis order for both certificates.

The CommitQC in a header can name any ancestor. `ProfileVoter` looks for one from before its checkpoint in the decision files. The named block can have an older view than the certificate, since a leader can propose it again. If a member started from a later state and lacks that file, the signatures of the CommitQC decide.

Call `reserve_commit` with the current view, encoded PrepareQC, raw block (up to 64 MiB) and committee keys. This path requires a matching local Round-1 reservation. It verifies the quorum bitmap and aggregate signature in the Round-1 domain, applies `may_commit` and checks the imported hash. It syncs the PrepareQC, block and CommitVote watermark together in `round1` before returning the 120-byte CommitVote message. Later reservations reload and re-import the saved block or fail closed. Round-1 checks both the supplied lock and the saved lock.

`verify_decide` checks a CommitQC against the saved PrepareQC without publishing a decision. Call `decide` to verify both signatures, view and block hash and commit the next block in order from genesis. It syncs the block and both certificates in `decision-H` before publishing height H and its hash in `round1`. Retrying the same decision is safe while the lock is unchanged. After the first decision, new Round-1 reservations require a direct child of the committed tip. Finish each decision before advancing the lock.

On restart, call `recover(keys)` before voting, building or serving. Stage importer effects until success. Recovery checks each published file, each supplied CommitQC and PrepareQC, the final CommitQC and every parent link from genesis, reimports the blocks in order and checks any outstanding lock. It returns the committed tip certificate, or view zero with the genesis hash if no decision was published. A missing or damaged published file stops recovery. Ignore files above the published height. After a storage error, stop and recover before continuing.

A CommitQC certifies block order. The importer must check the parent's execution results against the child header. Only a committed child certifies those results. Recovery returns no execution state or RPC finality tag. `decide` requires a matching saved PrepareQC. Use `enter_commit` with the full block if the PrepareQC is missing. There is no gap filling, automatic view change or network vote exchange. Do not use this path as a live validator.

Run `ctest --test-dir build -R '^voting$' -V`. A disposable one-member chain exercises signed conflicts, both vote phases, two decisions, restart, short writes, directory sync failure and missing history. Its importer recognizes two synthetic empty blocks. The VM and sanitizer builds execute both with STOP system contracts, check the first block's results against the committed child and reject a changed state root. These local tests do not simulate power loss or exercise mixed-client voting.

### Vote on local Profile 1 blocks with the VM

After provisioning, construct `ProfileVoter(round_one, genesis)` from `vm_block.hpp` with the parsed genesis object. It checks the chain ID, genesis hash and voter membership and uses the genesis committee in order. It supplies its own importer. Serialize all calls for a signer. Use this interface for both phases, decision and recovery.

Call `reserve(block, current, view, justify, signature, now)` with the complete RLP block, proposal signature and local time in seconds. Pass empty justify bytes only for genesis. Otherwise supply a PrepareQC or CommitQC for the published tip at its decision view. The proposal justify is separate from the optional CommitQC in the header. The voter applies the same header, evidence, transaction and reward checks as peer sync. It executes the candidate and checks deferred parent results before reserving Round-1. Call `reserve_commit(current, prepare_qc, block)` and then `decide(commit_qc)`. The journal still gates both vote messages. On restart, `recover()` returns the published certificate only after replay also validates any outstanding lock.

Range sync also executes the last block before publishing the range. Execution errors on stderr include the height, block hash, zero-based transaction index and reason. Block-wide failures such as a state root mismatch use `tx=none`. A carried result mismatch names the child that claimed it. Reject that proposal and keep the routes open for later views. If replay of a stored decision fails, stop signing and retain the directory. Retry recovery with the updated binary and the same directory.

A decision at height H confirms execution through H−1. Block 1 confirms genesis. An outstanding lock alone cannot advance the snapshot. The voter keeps the confirmed state in memory. It writes `confirmed.chk` at the first two decisions and then every 32–256 decisions depending on the number of live keys. A thread beside the voting writes the file from a copy of the state, one save at a time, so a vote waits only for the copy. A save that is due while another runs waits for a later decision. A clean stop waits for the running save. Existing decision files form the suffix. A verified range can advance the snapshot in one step.

The snapshot stores accounts, height and a compact tree proof. Active leaves are derived from the accounts. Inactive sibling subtrees within a twig share one hash. On restart, the voter checks the reconstructed root against the certified header, verifies the body, replays the suffix and checks any pending lock. It upgrades a valid legacy journal on recovery. Recording checkpoints retain their original format. Vote watermarks always come from `round1`.

The decision and snapshot are separate writes. If the decision cannot be written, stop and call `recover()` before continuing. A failed snapshot is logged and tried again at its next turn. The older one stays until a new file is complete and synced. A start removes the temporary files of saves that a kill cut short. Keep the decisions for full replay if the snapshot is missing or invalid. When the snapshot is above a void-view anchor, keep the anchor and its child. A fresh voter checks the anchor hash and the commit certificate in the child before resuming.

On macOS arm64, a local harness used four disposable validators, signed empty blocks, rewards and system calls on the requests fixture. Recovery starts at a current checkpoint with warm file caches. Proposal time runs from local validation through durable reservation and BLS signing. Bytes count the decision, three `round1` writes and all snapshot writes, excluding filesystem metadata. The baseline at `f7a9500` uses one restart and five blocks. The snapshot results use median recovery across three processes, median vote time and average bytes over the next 256 blocks. Initial conversion is excluded. A separate restart from height 10,000 with 255 subsequent decisions took 1.35 s.

| Blocks | Restart ms, old → new | Bytes/block, old → new | Proposal to vote ms, old → new |
| ---: | ---: | ---: | ---: |
| 1,000 | 14.0 → 11.6 | 866,071 → 24,207 | 15.2 → 5.6 |
| 10,000 | 106.1 → 75.4 | 7,820,459 → 24,774 | 106.9 → 8.7 |
| 100,000 | 573.4 → 75.0 | 47,681,585 → 24,821 | 570.2 → 8.8 |

At a fixed starting height of 2, the voter now borrows confirmed accounts and tree slots for replay. It copies accounts on access, keeps changes local until the decision is durable and reuses the verified genesis header. The following macOS arm64 run used the same four-validator workload with generated allocations. The baseline at `361f9cc` measured three warm votes per size. The new run measured 256 votes per size. Times are medians. Peak RSS includes startup, recovery and any snapshot writes in the measured process. Bytes per block include snapshots over the 256 new decisions.

| Accounts | Vote ms, old → new | Peak RSS MiB, old → new | New bytes/block | Snapshots |
| ---: | ---: | ---: | ---: | ---: |
| 10,000 | 32.67 → 4.86 | 32.39 → 21.83 | 13,675 | 2 |
| 100,000 | 344.03 → 4.85 | 250.11 → 143.30 | 43,500 | 1 |
| 1,000,000 | 4,882.98 → 5.41 | 2,376.05 → 1,272.83 | 381,000 | 1 |

Each snapshot still writes the full state. The three baseline votes did not cross a snapshot boundary, so their write volume is not comparable. Replay still copies twig metadata and the storage of each account it touches.

Live history contract storage grows until its rings fill. System calls load only the slots they access. Memory and restart cost still depend on live state, twig metadata and the suffix length. Network requests fetch at most 1,024 blocks per range.

When the caller's timer expires, call `reserve_timeout(current)`. It syncs the timeout watermark before returning a 56-byte E10 phase-4 `message` and a separate `high_qc` (the saved PrepareQC or CommitQC, empty at genesis). Sign only `message`. Both vote phases remain barred through that view after restart. A retry in the same view can carry a newer lock with the same signing bytes. A vote floor does not bar a timeout.

For an AM48 in-place update, call `adopt_prepare(current, prepare_qc, block)` with a verified source of the current view. The voter verifies the PrepareQC and replays the full block. It saves a strictly higher lock at or below the current view without reserving a CommitVote. A matching `decide` can then publish the block even if this signer timed out or missed Round-1. The caller owns view tracking.

Call `enter_timeout(current, tc)` with the raw E11 timeout certificate when its HighQC matches the saved QC byte for byte, or is Start when unlocked. For a strictly newer PrepareQC or CommitQC, call `enter_timeout(current, tc, block)` with its full direct successor block. The VM replays the block and applies the same lock checks as `adopt_prepare`. The phase-4 signatures do not bind HighQC, so `verify_timeout` independently verifies the HighQC in the prepare or commit domain. `VerifiedTimeout::high_qc` replaces `prepare` and holds the encoded certificate. Check `phase` when `high` is present.

For a standalone PrepareQC strictly above the current view, call `enter_prepare(current, prepare_qc, block)` with the complete direct successor. Under AM48 §1.2 it verifies the certificate, replays the block and returns the QC view plus one. Entry releases no vote and commits nothing. Use `decide` separately with the matching CommitQC.

Under AM48 §1.3, if the A22 rotation target exceeds the current view, `enter_timeout` takes the greater of that target and HighQC view plus one. Otherwise the TC can advance the view only through a strictly future QC in either domain. If the target is stale and a current or older HighQC raises the lock, `enter_timeout` saves the lock and returns the unchanged current view. A PrepareQC leaves an eligible CommitVote available. A CommitQC raises the vote floor at least through its certified view. Neither publishes a decision. When the HighQC and the lock are the two different certificates of one block and view, an advancing TC moves only the view. The lock stays as it is.

Both entry paths sync the lock, body and vote floor through the last skipped view in one journal replacement before returning the target. Retain the entry evidence externally for retry after recovery. The caller tracks the current view. A TC carrying a newer CommitQC saves a commit-domain lock on the direct successor. Recovery replays it and returns the previous published tip. Call `enter_commit` separately with the returned view, CommitQC and body to publish the decision. A CommitQC matching the published tip and saved lock view preserves the existing lock certificate and domain. A different PrepareQC at the same lock view remains unsupported.

For a Decide that arrives before the local CommitVote, call `enter_commit(current, commit_qc, block)`. It verifies the commit-domain quorum and replays the complete direct successor, including the deferred parent results. Under AM48 §1.2 it returns the greater of the current view and the certificate view plus one. It releases no vote. The caller supplies the trusted current view and tracks the returned view.

The voter syncs `decision-H` first, then publishes the tip, lock, block and vote floor through the preceding view together in `round1`. It retains a matching PrepareQC if available. Otherwise an empty PrepareQC field precedes the genuine CommitQC in both files. Recovery verifies the lock in its original domain. After a storage error, recover and retry the same certificate and body before advancing the lock.

### Handle consensus messages with the VM

Call `ProfileVoter::handle_consensus(message, block, current, now, sign)` with a decompressed E16 bare message from `hotstuff_consensus` and the matching full block obtained separately. The caller tracks the current view and supplies local time in seconds. The handler checks the length prefix, block hash and message fields. It accepts payloads up to 8 KiB. A Proposal requires a canonical Start or a parent QC, the scheduled proposer and a 32-byte transaction hint. Before voting, the voter checks that the hint is zero or matches the transaction root of the proposed block.

Under AM36 item 5, the handler refuses a Proposal whose justify view equals or exceeds the proposal view. For an otherwise well-formed message from the scheduled leader, it checks the proposal signature and independently verifies the PrepareQC or CommitQC. Supply the block named by the QC in this case, or pass an empty block and a sixth argument `lookup(hash)`. When no body is supplied, the handler first tries the outstanding journal lock at the verified proof view. It calls the lookup only if no locked body is available. It must replay as the direct successor of the published tip.

The handler verifies the scheduled leader’s signature, the justify and any attached PrepareQC. The higher certificate wins, with the justify first on a tie. For a current-view Proposal with a proof below the proposal view, the voter replays the journal to check the published tip. If the tip covers the proof, supply the proposed body for normal voting. This adds a history replay before candidate validation. Otherwise supply the certified body for lock adoption, even when the proposed hash differs. Gossip selects the hash automatically. Before requesting a certified body from the peer, the handler checks the unpublished lock by block hash. A newer QC can reuse the same body across views. The voter still replays the block and applies the usual lock rules.

The local four-seat socket test delivers a view 4 Proposal with a view 3 PrepareQC or CommitQC. From view 2 the voter persists the lock and vote floor and enters view 4. From view 4 or 5 it raises the lock in place. With a view 1 lock on the same block, a reopened voter in view 2 also enters view 4 without a peer body. This works for either justify and, during Timeout collection, for an attached view 3 PrepareQC above a view 1 justify. None of these paths signs a block vote. After restart the voter rejects a conflicting CommitQC and finalizes on a separate matching Decide. These cases have not run against live mixed-client peers.

For a higher-view Proposal carrying a PrepareQC for the current view V as its highest proof, the voter checks AM48 §1.2 B+ under the directory lock. Until local timeout or durable view advance, it stays in V while the journal permits a CommitVote for that block, a local CommitVote is pending delivery or the aggregator has an open commit collector for V. For a child Proposal(V+1) justified by that PrepareQC, the hold returns V, an empty vote and `replay_after = V`. It changes neither the lock nor the vote floor. Raw callers must retain the packet. If no matching vote is possible, the voter syncs the lock and vote floor through V and returns V+1 immediately. Entry signs nothing and waits for a separate Decide.

Serialize voter calls. The synchronous peer collector keeps a higher-view Proposal with a highest proof of PrepareQC(V) queued during collection in V. For external work, set `ProfileVoter::pending_commit_view` while holding a CommitVote for delivery and `collecting_commit_view` while aggregating CommitVotes. Set each field to the corresponding view and clear it to zero when that work ends. These fields are in memory. Supply them again on a new voter if the work survives. They do not block Decide, TC entry or a future QC. Raw handler callers must resubmit a held Proposal after CommitVote delivery or a local timeout. Standalone PrepareQC entry still requires a strictly future QC.

The local four-seat socket test covers a missing local vote, a vote for another block, a matching vote followed by Prepared or timeout, and entry with or without a prior lock. It checks directory sync failure and retry, restart, conflict rejection and separate finalization. This path has not run against live mixed-client peers.

If the highest QC on a higher-view Proposal is a CommitQC for the current view V, the voter saves the lock and vote floor through V before returning V+1. It preserves a matching PrepareQC already on disk. It signs nothing and waits for a separate Decide to publish the block. The local four-seat socket test checks entry from view 3 to 4, retry after a directory sync failure, restart, conflict rejection and finalization. This path has not run against live mixed-client peers.

Otherwise, under AM48 §1.2, a higher lock at or below the current view is saved in place. A future QC also raises the durable vote floor through its view and moves the voter to the QC view plus one. Success returns the resulting view with an empty vote. Neither path signs or publishes a decision. The local four-seat socket test checks damaged certificates, wrong bodies, restart, conflicting certificates and separate finalization. It uses throwaway keys and no live mixed-client peers.

For a Prepared from another view, the handler verifies the PrepareQC before requesting its block. If no body was supplied, the handler and timeout collector first check the outstanding journal lock by block hash. A newer certificate can cover the same block. The voter still replays the body and checks the existing lock before saving the new certificate. Under AM48 §1.2, a late certificate above the lock raises it in place. A future certificate saves the lock and vote floor before returning the certificate view plus one. Both paths require a direct successor and return an empty vote. The local four-seat socket test delivers a view 3 Prepared in views 2 and 4. In two more cases, a voter reopens with a view 1 lock and receives Prepared(3) for the same block during direct voting in view 1 or timeout collection in view 2. The peer supplies no body. Both paths enter view 4 without a new block vote. After restart each voter retains the lock, rejects a conflicting CommitQC and finalizes only on a separate matching Decide. This path has not been tested with live peers.

For a current-view Prepared, the voter also checks the outstanding lock by block hash before fetching a missing body. It still requires a signer callback. If the journal rules forbid a CommitVote, the handler can instead save a strictly higher PrepareQC and its replayed block under the same directory lock (AM48 §1.2). It returns the unchanged view and an empty vote without calling the signer or changing the vote watermarks. The public `reserve_commit` remains vote-only.

In the local four-seat socket test, a voter reopens in view 3 with a view 1 lock. The peer sends Prepared(3) for that block without serving its body. The voter stays in view 3 and saves the new lock without signing. After restart it rejects a conflicting CommitQC and finalizes on a matching Decide. This case has not run on a live mixed network.

The local four-seat socket test also delivers a late view 1 Prepared in view 2. After reopening, the voter buffers a single child Proposal justified by either a PrepareQC or a CommitQC for the locked parent. The peer withholds the parent body for both Proposal and Decide. It rejects a wrong parent body, processes a queued Decide, votes on the child, rejects a rival and recovers the finalized child. These cases have not run against live mixed-client peers.

The local four-seat socket test delivers Prepared before the first Proposal. After restart the lock blocks a late first vote. The voter waits for a separate Decide, votes on the buffered child, rejects a conflicting proposal and recovers the finalized child. This ordering has not run against live mixed-client peers.

An eligible current-view Proposal or Prepared uses the same reservation rules as `reserve` or `reserve_commit` respectively. Only after success does the handler call `sign` with the E10 bytes. It checks the returned BLS signature against the configured voter key and returns the current view and a bare Vote or CommitVote with no TC. A failed signer can consume the reservation. Decide uses `enter_commit` and returns the resulting view with an empty vote. An empty optional result authorizes no publication. Follow the recovery rules above on storage errors.

Call `ProfileVoter::collect_votes(votes)` with one batch of bare Votes or CommitVotes with optional attached TCs. The collector verifies each attached TC and its HighQC. The scheduled view after the timeout must be no later than the vote view. All entries must agree on phase, view and block hash. The collector checks each signature in its E10 domain, sets signer bits in genesis order and verifies the aggregate with the existing QC rules. A malformed entry, duplicate signer or insufficient quorum rejects the batch. Success returns a bare Prepared or Decide for `handle_consensus`. Collection alone neither validates the block nor advances local state. The caller buffers votes and routes the result to the matching round.

For E16 payloads on `/n42/<digest>/hotstuff_consensus/ssz_snappy`, call `handle_gossip(packet, lookup, current, now, sign)`. The caller routes the topic using the first four genesis hash bytes in lower-case hex. Supply one raw Snappy block without RPC framing. The decoder limits output to 8,197 bytes. After checking the message kind, length and hash field, the handler calls `lookup(hash)` for the full RLP block. Check the local cache first and bound network requests because the message is still unauthenticated. Return empty bytes on a miss and retry after block delivery. The bare handler checks the body and certificates before releasing a vote.

On a cache miss, the lookup can call `PeerStream(socket, stream_id).block_by_hash(genesis, hash)` on a fresh stream. Set socket deadlines and use a peer whose genesis you have checked. The client negotiates `/rpc/block_by_hash/1/ssz_snappy`, sends the raw 32-byte hash and closes its write side. It accepts one framed block of up to 64 MiB with the expected four-byte genesis prefix, clean stream end and matching header hash. The voter still verifies the body and replays execution. A miss (code 3) or any failure returns empty bytes. Discard the connection on failure because unread frames may remain. `PeerSocket::proposal_block` takes an optional absolute deadline. Past it, the lookup resets its own stream, returns no body and sets `refused`. The connection stays usable unless the peer stopped inside a frame.

On the genesis-scoped topic, `handle_gossip` also accepts E16 NewView (kind 6). It checks the scheduled leader, E10 phase-5 signature, TC, HighQC and rotation target before block lookup. For a HighQC off the committed tip, it first checks for an outstanding lock. It reuses the VM-replayed body if its hash matches the HighQC, even when the lock is from an earlier view. A conflict fails entry. Without an outstanding lock it requests the body by hash and replays it. Entry uses the same journal and lock rules as `enter_timeout`. A stale announcement returns no result if its HighQC neither advances the view nor raises the lock.

On the local four-seat chain, a scripted socket delivers NewView(10) with a block 1 CommitQC in view 11. The voter stays in view 11 without signing. After restart it rejects a conflicting certificate and finalizes only on a separate matching Decide. In view 10 a direct stale TC carrying PrepareQC(10) preserves the matching CommitVote across restart. These cases have not run against live mixed-client peers. The bare `handle_consensus` API does not accept NewView.

The returned vote is a raw Snappy block, or empty after Decide, NewView or adoption of a refused proposal’s justify. Pass a batch of these compressed votes to `collect_gossip(packets)` to obtain a raw Snappy Prepared or Decide. Outgoing packets use one literal. Incoming packets can also use Snappy copies. For dual publication, call `collect_gossip(packets, &decisions)`. Publish the returned packet on the genesis-specific topic. When the batch forms a Decide, also publish `decisions` on `/n42/h2/4/ssz_snappy`. This second raw Snappy packet contains the same bare Decide inside the E17 v4 envelope. Prepared and failed batches leave `decisions` empty.

For the E17 topic only, call `handle_gossip(packet, lookup, current, now, {}, ProfileVoter::Topic::decisions)`. It checks the N42H2V4 marker, chain ID, full genesis hash, zero changes hash, message length and Decide kind before lookup. Both topics use the same CommitQC verification, VM replay and durable decision path. Each rejects the other topic's format. These packet APIs leave transport to the caller.

### Run a local voting session with the VM

To sign inside the node, use a disposable committee and an empty voter directory. Supply a regular file owned by the current user with mode `0600` containing exactly 32 raw bytes of the big-endian BLS secret scalar. The derived public key must be in the genesis committee. Keep the key outside the data directory.

```sh
./build/vm/n42-c run GENESIS DIRECTORY BLS_KEY_FILE forever --noise-key NOISE_PEM listen:PORT noise:PUBLIC_KEY --new
```

Omit `--new` to resume. The voter saves and syncs each vote reservation before sending its signature. The same stop views, pinned routes and void views apply to both commands.

The node writes UTC timestamps with microseconds to standard error. For live votes, compare the proposal, replay, vote and Prepared lines by view. Repeated deliveries can report an existing vote. `run` also logs each signature as `own signature kind=KIND view=N block=0xHASH`, where KIND is `proposal`, `vote`, `commit_vote`, `timeout` or `new_view`. The last two have `block=none`. The seal of a built block has only `kind=seal hash=0xHASH`. The same line can come again when a message is signed again, so two lines conflict only if their hashes differ for one kind and view. A reported clock step leaves the vote history and monotonic deadlines intact. Use SIGINT or SIGTERM to stop `run` at a round boundary. After SIGKILL, resume the same directory without `--new`.

To follow without a committee key, use a separate empty directory. Keep the Noise transport identity when peers pin it.

```sh
./build/vm/n42-c run GENESIS DIRECTORY --follow forever --noise-key NOISE_PEM tcp:PORT noise:PUBLIC_KEY --new
```

Omit `--new` to resume. The follower polls committed heights, verifies certificates and executes blocks before publishing them. It serves other peers on the same connections. Add `listen:PORT noise:PUBLIC_KEY` for an inbound peer. Follower and voter journals use different identities.

For a trusted external signer, use `peer-vote`. Create a dedicated empty directory for a new voter. For example, run these two sessions with the signer attached to standard input and output and a fresh connection each time.

```sh
./build/vm/n42-c peer-vote GENESIS DIRECTORY BLS_PUBLIC_KEY 2 tcp:PORT noise:PUBLIC_KEY --new
./build/vm/n42-c peer-vote GENESIS DIRECTORY BLS_PUBLIC_KEY 3 tcp:PORT noise:PUBLIC_KEY
```

Supply the committee member's 48-byte BLS public key and each peer's Noise pin as 0x-prefixed hex. Repeat the port and pin pair for more peers. The command uses one ephemeral identity per process by default. For a named member, add `--noise-key FILE` immediately after the stop view or `forever`. Supply a dedicated unencrypted Ed25519 PEM file, restrict its permissions and keep it outside the voter directory. The command prints the public peer ID on stderr. Configure that ID on each n42-ra peer to permit block push and reuse the file on restart. Alternatively, pass `yamux:FD` for a fresh trusted duplex socket (descriptor 3 or higher) before Yamux negotiation. This mode skips Noise and relies on the caller to authenticate the peer. Each route uses five-second socket deadlines, advertises the committed height from its journal, checks status and Identify, and subscribes to both gossip topics.

For voting, use `tcp:IPv4:PORT noise:PUBLIC_KEY` to dial or `listen:IPv4:PORT noise:PUBLIC_KEY` to accept a pinned peer. Both short forms default to loopback. Repeat the same listen address and port with a different Noise public key for each inbound peer. The node shares one listener and authenticates up to 32 connections concurrently per listener. Each configured inbound route has one active slot for its named peer. There is no separate fixed total for established peers. A peer needs a configured transport key even when it does not vote. In `forever` mode the port stays open for reconnections. TCP keepalive probes start after one idle second and repeat every second with a two-probe limit. Both sides verify the remote identity before exchanging status. For a stable inbound pin, the dialing voter must also use a named identity.

On one Mac, four C++ voting processes used the non-loopback IPv4 interface and six pinned connections on a disposable chain. They matched all ten block hashes across a leader change. A separate Linux run used four containers with distinct network namespaces and an eight-second interval. All four matched the first five block hashes and voted in both phases at each height. Finite live runs use the view deadline so the five-second idle limit does not cut a slot short. Neither test exercised NAT traversal.

Use `--new` only once. It initializes zero watermarks before connection setup. Even after a dial failure, reuse the initialized directory without that flag. Run one process per signer. The command writes one 0x-prefixed hex signing request per line to stdout and reads a 96-byte BLS signature in the same format from stdin. The signer must use the configured disposable key. The voter verifies each signature. Never supply a private key to the CLI.

Use `forever` in place of the numeric stop view to keep voting until interrupted or an error occurs. With a numeric limit the command stops before work at or above that view. Exit zero means the view bound was reached. A proof can advance the view without finality. Leader ticks use the live slot clock, the pending transaction pool and block push. The leader waits for a due slot before requesting a seal, including after a fast decision in the previous view. During the wait the leader reads peer traffic, answers control frames and queues gossip for consensus processing. In `forever` mode with TCP peers the command negotiates each connection independently. With `--new`, it waits for all configured links or four seconds, whichever comes first, before starting the first view. This allows one retry after an initial connection refusal. A restart from disk skips this wait. Each connection worker receives a copy of the current void-view range. A stalled handshake does not block voting on established connections. After a failed handshake, the next attempt starts at a voting step at least three seconds later. Only the voting thread performs catch-up and requests signatures. When a socket disconnects or delivers an unusable frame or consensus message to `vote_peers`, the validator retries that route and retains its healthy connections. The current deadline and consecutive timeout count survive changes to the connected peers. A new finalized block resets the count. The voter requests missing blocks in descending order of reported peer height. If a peer cannot serve the range, it tries the next peer in the same session. It replays the range against its durable tip. It checks the last block’s commit certificate from a view certificate response or a later header. Recovery checks every parent link up to that certified block. A higher-view commit certificate can replace an unpublished prepare lock on another block. The voter keeps its vote watermarks and never replaces a committed block. An intermediate `decision-H` can have two empty certificate fields when its descendant supplies finality. Older builds cannot recover this format. Without a valid proof it retries. Supplied yamux descriptors require caller-managed reconnection.

In `forever` mode each view has a deadline based on the genesis slot schedule and `baseTimeoutMs`. After each group of min(3, floor((members − 1) / 3) + 1) timeouts, the wait doubles up to the greater of `maxTimeoutMs` and five base periods. Finality resets the count. On expiry the member records and broadcasts a timeout vote and waits for a certificate before advancing. A seven-seat test with the first leader offline advanced from view 1 to view 8 and confirmed three blocks against five n42-ra members.

During replay, each thread retains up to 256 validated public keys and 4,096 successful BLS checks. Reuse requires the same compressed key, message and signature. Messages longer than 120 bytes always go through blst. On the same macOS arm64 host, running the seal test with 500 checks of each of two valid seals took 1.101 s of user CPU time before caching and 0.016 s after caching. This measures repeated checks only.

A separate macOS run on disposable chain 7742 used a one-second genesis interval, eight views per leader, one C++ validator and six n42-ra validators. Seat 0 was offline for 600 seconds. The C++ process received one SIGTERM and five SIGKILLs during rounds, with randomized delays after Vote or CommitVote signing. It restarted from the same directory each time. It led 83 of 513 blocks, including ten full turns after the interrupted first turn. The longest gap between block timestamps was 9 seconds. The longest observed gap between C++ decision files was 8.647 seconds. All 3,078 comparisons against the six peers matched. Across 983 distinct view and vote-phase pairs, no view had conflicting votes of the same kind.

A disposable seven-seat macOS run used one C++ validator and six n42-ra members. N42-gov5, n42-26 and N42-rs followed as observers. After confirmed writes at heights 2 and 4, the test sent SIGTERM and SIGKILL respectively and restarted the C++ member with the same directory. All six decided hashes matched all nine RPC endpoints. The signer saw no conflicting vote hashes in six views. This test covers restarts between rounds.

The local four-seat `profile_voting` test launches two CLI processes on fresh scripted Yamux sockets. It checks both signing requests per view, recovery of each decided block and rejection of conflicting proposals. On macOS the CLI also connected over TCP and Noise to two or four n42-ra members (adapted rustc build at `9818fff`) in four- and seven-seat committees. The first proposal arrived after a wait longer than the two-second future tolerance. A disposable signer handled eight requests per run. The CLI stopped before view 3 and restarted on new connections. The C++ decision hashes matched every active n42-ra member at heights 1–4. This exercise covered follower voting only.

### Share executions between the steps of a round

`run` accepts `--share-executions THREADS` (1–256) directly after the stop view. It is an experiment for large blocks, off by default, and refused except on the test chains 1220, 1300–1399 and 7742.

- The proposal, both votes and the decision use one execution of a block. A kept result belongs to the exact block bytes, which include the parent hash, and to the state root before them. It is dropped when its branch loses.
- Senders of a new block are recovered on up to `THREADS` threads, once per transaction in the voter. The pool still recovers its own on admission.
- A fork groups sender and recipient addresses by first byte and looks up distinct accounts in parallel. Loading them also records their positions in transaction order. Contracts invalidate these positions.
- For blocks of at least 512 type-2 payments with 21,000 gas, existing recipients and disjoint payers and recipients, shards run the ordinary transfer checks on private payer balances in block order. Only after all shards pass do they apply debits, credits and tips. Any unsupported transaction or failed check sends the whole block through ordinary execution.
- For parallel execution without rollback, the state tree consumes a sorted vector of changes directly. Large batches are sorted by key prefix in parallel. Reversible writes and journals retain the ordered map.
- For large batches of transfer receipts the voter writes the RLP in parallel at offsets in block order, then hashes the same bytes as serial execution.
- The transaction root is computed beside that recovery, and the receipts root and the bloom beside the state changes, on one more thread each.
- The logs bloom, and the leaf hashes, whole 2,048-slot twigs and account encodings of the state, are computed on up to `THREADS` threads. The map updates stay on one. The result does not depend on the number.
- Each twig stores its hash and at most one complete subtree hash. A change invalidates only its path. The padded right edge is rebuilt when needed.
- A decision merges the state tree on a second thread beside the accounts, and waits for both. Both the state index and frozen account layers use the previous update to locate the next key in a sorted batch.

For U1-H speed tests on chain 1220 only, use `--vote-header` on the voting seats. It is off by default. With the frame-root workload use `--share-executions 4 --vote-header --frame-root` on each voter and keep the executing leader unchanged. Use fresh directories for the header voters. Do not combine this mode with `--vote-unexecuted`, `--frame-relay`, `--feed`, `--history` or `--rpc-port`.

On chain 1220, `N42_EXEC_TEAM=1` reuses the same workers across the parallel steps of one block execution. The caller counts toward the thread limit. Nested steps run on the calling thread. Workers join before execution returns. This is off by default.

On chain 1220, `N42_FAST_QC=1` checks the aggregate prepare or commit certificate first. If verification fails, the collector checks individual votes, drops the route of a bad vote and continues collecting in the same round. It shortens the time from seal to final block; no gain in throughput was measured. This is off by default.

On chain 1220, set `N42_PUSH_HEADER=1` on the leader and header voters to include the sealed header in the same gossip RPC as the proposal. It is off by default. Only header voters subscribe. Each connection keeps one header and uses the normal lookup on a miss. Vote checks and durable writes are unchanged.

Header voters use `/rpc/test_headers/1` for both hash and range requests. They check header links, time, leader, seal, evidence, reward commitment, proposal signatures and quorum proofs. They sync vote records and keep headers inline for restart. They cannot verify transaction availability, transaction roots against bodies or execution results. They cannot propose. Restart these directories with the same switch. Replay the executing leader's chain to verify the workload. With `N42_ROUND_TIMING=1`, `RoundTiming header` reports the header transfer.

`--vote-unexecuted` directly after `THREADS` is for load tests in which one seat executes and the others vote on its result. It is off by default and refused except on chain 1220. Such a seat checks the seal, leader, view, justifying certificate, parent, number, time, base fee, gas limit and sizes, and the transactions root and rewards of the body. It syncs its vote records as before. It does not recover the senders and does not check the state root, receipts root, logs bloom, requests hash and gas used, so it votes for a wrong result. It logs that at its start, never builds a block, and refuses `--feed`, `--history` and `--rpc-port`. After a restart it checks its blocks again from the genesis. Without the option the same directory is executed.

On chain 1220, set `N42_EARLY_BODY=1` on `--vote-unexecuted` seats to start one body write per view after checking the proposal signature, alongside replay. A failed write blocks the CommitVote for that view. The normal checks and the order of durable writes still apply. This is off by default and does not apply to header voters.

On chain 1220 only, add `--frame-root` after `--share-executions THREADS` (after `--vote-unexecuted` or `--vote-header` if present), before `--feed`. Use it on every seat from genesis and on restart. Append it to `verify-recording` or `execute-recording` for replay. This experiment changes the transactions root. Group signed transactions by block position in groups of 500, with a possibly shorter last group. Hash the concatenated RLP byte strings in each group with Keccak, then hash the concatenated digests in order. For complete groups of 500 the feed workers encode the transactions and hash each group during recovery. The leader copies these pieces directly into the final block. Voters hash the corresponding slices of the validated RLP list without encoding them again. With both `--vote-unexecuted` and `--frame-root`, a voter also skips copying each transaction into a separate buffer. A partial group or an execution refusal causes a rebuild from the selected transactions. Empty blocks keep the empty trie root. Without this option all blocks use the ordinary trie.

On a chain 1220 feed leader, `N42_SHARE_SEALED=1` lets proposal, body sync and execution share the same immutable block. It is off by default. The cache uses the seal hash to select candidates and compares every byte of any other buffer, including the signature.

On a chain 1220 feed leader with `--frame-root`, set `N42_PREPACK=1` to copy complete transaction frames while the next batch executes. This is off by default and uses one extra block buffer during execution. The builder fills the prefix with the actual header. If the prefix length changes or the speculative batch is discarded, it uses normal assembly.

On a chain 1220 feed leader, `N42_FEED_PACE_MS` sets the least time between two proposals, 1 to 1000 ms. The default is 135 with `--frame-root` and 150 without. Values below 125 need `N42_PUSH_HEADER=1` on all seats, because header voters otherwise request one header a block and a connection takes eight requests a second. The program refuses to start with any other value, or on another chain.

On a chain 1220 feed leader, set `N42_REUSE_REPLAY=1` to reuse the proposal check for its own commit vote within one round. This is off by default. It requires identical header and body bytes and an unchanged vote journal. A changed record, failed round or restart requires full replay. The node still verifies the PrepareQC and syncs the vote before signing. Decide can reuse the checked execution only for the lock this round just wrote. It compares the locked block and PrepareQC and verifies the CommitQC before publishing. The next leader round can reuse this tip while both the vote journal and the published decision match byte for byte. It still checks the new candidate in full.

For load tests, add `--frame-relay` immediately after `--frame-root` on all seats. It is off by default. The feed queues complete groups of 500 recovered transactions for peers to send while polling. Before the signed proposal the leader can announce the header, ordered frame hashes and encoded rewards. The reader moves complete single-frame publications into the route cache even during a body request. The ordinary gossip buffer stays at 2 MiB. Each receiver hashes frames locally and keeps up to 3,072 frames and 192 MiB from the last proposer's route, room for four full blocks, and as much from all other routes together. It drops the frames of a block once it has the body, and refuses new frames while the room is full. The signed block hash and header roots determine the order and contents. If frames are missing, the voter waits up to 500 ms while the route sends frames of this block, and up to 100 ms for the next bytes. Then it asks the proposer for up to 16 missing frames by hash in one request. It requests the full block for larger gaps or if reconstruction still fails. The usual body checks, disk sync and vote reservations still apply. With timing enabled, `RoundTiming frames` reports reconstructed bytes and missing frames.

With `--frame-relay` on every seat, set `N42_BATCH_FRAMES=1` on the chain 1220 feed leader to send only the frames of the batch executing ahead, after what a slow route still lacks of the last three batches, up to 192 MiB in all. Older frames are skipped, with a log line for each skip, and such a peer asks for the full body. While waiting for that execution, the leader services the existing peer connections. Voters keep frames by hash without forwarding them. A cold start or a missing frame can still require the full body. This option is off by default.

Set `N42_ROUND_TIMING=1` on the leader and voters to log `RoundTiming` events for block-by-hash requests, vote collection and decisions. `RoundTiming pace` reports the proposal wait and `RoundTiming take` reports the queue wait and selection time. On a cache miss, `RoundTiming save_body` reports `hash_us`, `write_us` and `fsync_us` (file and directory combined). For replay, `history_us` covers recovery, `candidate_us` covers branch selection and attaching the candidate, and `verify_us` covers verification and execution. Shared execution lookup hashes the complete encoded block and checks byte equality before reusing immutable bytes. For an ahead proposal, `encode_seal_us` includes the overlapping body assembly and header seal. `seal_us` measures just signing and verification. For a decision, `journal_us` covers certificate checks and journal publication after replay, `ready_us` covers RPC and pool updates plus waiting for speculative execution, and `merge_us` covers the state and execution cache updates before checkpoint scheduling. It is off by default. All times are in microseconds. Event times use the host's monotonic clock. Compare those timestamps only on the same host. The connection descriptor (`fd`) is local to the process.

- `send` gives the request, reply built, first send call and last successful send return times per stream. Reply construction includes lookup, cache comparison and cache copy. Separate durations cover Noise encryption, copying into Noise frames and time in send calls. `blocked_us` estimates time from observed socket backpressure (would-block or no write readiness) until the next writable poll. It can include scheduling time.
- `fetch` gives the start and end of reading the response and the first and last successful socket reads during it. `wait_us` includes polling and receiving. Decryption and unpacking (including checksum and assembly) are timed separately. Other frames on that connection can interleave with the response.
- `body` reports how long the chain 1220 feed leader still waited for its body write after collecting prepare votes. It starts hashing and syncing the proposed block while the votes arrive. It waits for success before reserving its commit vote. An abandoned proposal can leave an unreferenced body file.
- `vote` records when the collector gets each remote vote. `verify` times the individual signature check at quorum, including the local share. Match by view, phase and signer.

For load tests two more options can follow it, in this order. Both need `--share-executions`.

- `--feed PORT COUNT` listens on 127.0.0.1 for frames of transactions from one program. On chain 1220 a restarted `forever` feed node waits up to four seconds for its configured peers before entering the first view. Blocks take whole frames in the order in which they came, up to `COUNT` transactions each, and the pool is not asked. The leader spaces batch starts by 150 ms (135 ms with `--frame-root`) because a peer answers at most 8 requests a second on a connection. A full batch can start speculative execution early. A smaller one starts when the next slot is due, or at once when a decision waits for its state. The leader still waits for the next slot before using it in a proposal. The node recovers every sender itself before it proposes. `feed.hpp` describes the frames and the answers. A transaction that the execution refuses is left out and lost. While the votes on a block come in, the node executes the next batch on the state after it, and `ahead` in the log marks a block that used this. It is used only on that parent and at the time it was executed for. When it is used, the builder takes its state without first copying the parent state. After a leader change the feed returns an undecided batch to the queue but never requeues a decided one. The feed queue is memory-only. Keep the input until finalization. After a restart, check the recovered chain and any pending lock before resending missing transactions in order. Without frame relay each voter requests the block after receiving the proposal. While collecting votes the feed leader sends prepared block-by-hash replies to up to six peers in parallel, at most 128 KiB each per poll. Lookups and range requests stay on the reader thread.
- `--history FILE` creates `FILE` and appends the nonce and balance that each account had before every decided block that changed it. A worker tracks balances and nonces from immutable account changes, encodes the rows, writes and syncs them, and logs `History height=N accounts=M`. `History::before` in `history.hpp` reads it. The history of a block follows the decision on its child. On restart specify a new file. The node replays durable decisions from genesis to rebuild the history through the parent of the decided tip, even when a newer state checkpoint exists. Existing files are never overwritten. A later gap in the heights ends that file.
- Blocks up to 1 MiB are synced to `body-HASH`, named by their Keccak hash. Larger blocks use `body-p1-HASH`. Hash each 1 MiB piece in parallel, including the final partial piece, then take Keccak of the piece hashes in order. Only then is the vote record or decision that names the hash synced. A record whose body is missing or damaged refuses the start. Without the option, records hold the bytes as before, and the reader also accepts older whole-block names at any supported size. Keep the `body-*` files when copying a directory. The bodies of locked blocks that lost their branch are not removed.

`ctest --test-dir build/vm -R '^shared_work$'` compares this voter with a plain one over transfers, a contract, a replaced branch, restarts and crashes around the two writes.

### Vote with direct GossipSub peers

For a named sender, create one `NoiseIdentity sender` before dialing. Use `sender.peer_id()` for the Base58 name in an n42-ra peer argument such as `127.0.0.1:PORT/PEER_ID`. Configure the receiving nodes with that name before dialing. Use `sender.public_key()` for the raw 32-byte Ed25519 key. Call `socket.noise(pin, sender)` on each connection with that peer's own trusted pin. Noise and Identify use the same sender key. Each handshake generates fresh X25519 keys. Keep the object for reconnects. The identity is memory-only and changes on restart. Omitting the sender creates a new identity per handshake.

Construct `PeerSocket(fd, genesis_hash)` before the handshake so the peer can open its own inbound GossipSub stream during status or identify. Set socket deadlines, authenticate with Noise, check `peer_status(socket, genesis_hash, height, true)` and run `PeerStream(socket, 3).identify()`. An inbound `/meshsub/1.3.0` offer receives `na` so the peer can retry 1.2 on the same stream. Call `socket.subscribe(5)` once. This opens the outbound `/meshsub/1.2.0` stream and sends one RPC with subscriptions and GRAFT requests for both the genesis-scoped consensus topic and the E17 decisions topic. Success means the requests were written. The peer may reject either request with PRUNE. The original single-argument constructor keeps gossip disabled.

The socket applies PRUNE by topic and connection as soon as it buffers a complete RPC, even when the control follows a publication in that RPC or arrives during a block lookup. It stops publishing on that route until it writes a new GRAFT. It ignores peer exchange records. PRUNE leaves inbound subscriptions intact. Votes and decisions can still arrive. If the consensus route is pruned before reservation, `vote_peer` rejects Proposal and Prepared without signing. It does not forward the vote to a different peer. A PRUNE still unread on the network cannot stop a write.

The receive loop tracks a monotonic deadline per connection and topic. As in n42-ra, missing or zero backoff means 60 seconds, positive values are capped at one hour and another PRUNE can extend the wait. While waiting for publications, the loop wakes at the next deadline and sends GRAFT only for expired routes, without repeating subscriptions. A successful write reopens local routing. The peer can still reject the request. Repair does not extend the socket idle timeout. If the call times out first, resume reading on the same socket to retry when due. There is no background timer or backoff across reconnects.

On a leader tick call `voter.lead_peers(peers, current, now, pending, sign, push_stream)`. Supply the active view, Unix time in seconds and a pool snapshot. The voter checks the scheduled seat and recovers the parent CommitQC from the last verified decision during replay. For whole-second intervals it rounds down to the latest genesis-aligned slot and skips a slot already occupied by the parent. For fractional intervals it uses `now` with the existing header rules. It selects transactions in `contract_pool` mode, seals the block and calls `propose_peers` with the same QC. Only the seal can be signed before durable reservation. A failed push can consume the view.

For manual collection pass `result->round.vote` and `*result->block` to `collect_peers`. To run the whole leader round instead, call `voter.lead_round(peers, current, now, pending, sign, push_stream)` with the same inputs. It calls `lead_peers`, collects Votes and uses a current-view Prepared directly to publish a durable CommitVote and collect CommitVotes. An early Decide skips the CommitVote.

The return value is the final compressed consensus packet. Only Decide (7) indicates finality. A proof that advanced the view can end either collection without a decision. On failure recover before retrying, since the vote or decision may already be durable. The caller still drives the clock, view changes and pool updates. The push stream rules below apply.

The local four-seat `profile_voting` test runs `lead_round` with scripted sockets and push disabled. View 1 reaches Decide from two remote votes in each phase without a Prepared echo. A fresh voter reopens the same journal for view 2 and receives Decide during Vote collection. Both rounds check the signature count, recover the expected transaction block and reject a conflicting proposal. A separate four-seat test calls `run_views` with the live clock and push disabled. It checks that no signing request precedes the eight-second slot boundary, completes both phases in two consecutive views on one scripted connection, then reopens the voter and rejects a conflicting proposal. In a disposable seven-seat run the C++ leader produced blocks 1 through 7. All six n42-ra members agreed on those blocks and the next leader’s block 8.

Call `voter.run_views(peers, 0, next, sign)` on a serialized path after a process restart. For a continuing session with a trusted active view, pass that nonzero view instead of zero. It recovers the committed tip and calls `next(view, leading)` before each follower message or full leader round. Use `std::nullopt` for the CLI clock. A follower samples the clock after receiving a message. A leader replays the committed parent and waits for the first genesis-aligned slot after the parent that is still current or upcoming at scheduling time (A17, AM27/AM27a). Entry mid-slot waits for the next boundary. The voter computes the boundary in milliseconds and stamps the block with its whole Unix seconds. For fractional intervals it infers the earliest possible parent slot from the header. The exact sub-second parent slot is unavailable after recovery. The two-second future limit still applies. For a fixed clock, return `ProfileVoter::Tick{now, pending, stream}` with Unix seconds, a pool snapshot valid until the next callback and a fresh odd stream ID. With a fixed clock the caller still schedules each leader tick. An early tick fails without signing. Zero disables leader push. Return `std::nullopt` to stop and receive the active view.

The loop uses `vote_peers` for followers and the same two phases as `lead_round` for leaders. It tracks the finalized view separately from the active view, including late decisions. A follower can switch roles on NewView. When a verified proof interrupts either leader collection phase, the loop resumes at the view entered by the voter. Only Decide advances finality. Recovery, transport and validation failures stop the loop with no value. Reconnect before restarting. When the local deadline expires, return `Tick{now, {}, stream, true}` for either role with a fresh odd lookup stream. The loop calls `timeout_peers` before any proposal or vote for that tick. It resumes at the returned view and updates the finalized view if collection accepted Decide. The caller owns deadlines and reconnection. A tick cannot interrupt a blocking receive or leader round.

With zero, the loop reads the view and tip from the same validated journal replay. It starts at the highest of the finalized view plus one, the vote and timeout watermarks, the lock view and the vote floor plus one. A vote or timeout alone does not prove entry into the next view. A fresh directory initialized with zero marks starts at view 1. Under AM38 item 9, automatic recovery bars proposals through the persisted view, including a view entered by TC before any vote. A matching Prepared can still complete an unfinished voting round. This is a local lower bound. It does not recover the network view, timer backoff or pending messages.

On restart, `leading` is false even for the scheduled leader if the durable vote watermarks or lock rule out a new proposal in this view. Supply a fresh odd lookup stream. The voter can receive Prepared and Decide without rebuilding the proposal. It does not restore a partial vote collection or resend old votes.

Several peers can relay the same Proposal after a leader change. After validating the proposal and replaying its block, the follower checks the durable vote. A matching view and block hash return an empty vote. The loop continues without signing or rewriting the vote. A conflicting proposal still fails. The direct reservation API still rejects a second reservation. If the bearer does not serve the body, the follower asks the other peers in turn, each for at most one second and never past the view's deadline. Frames that have begun when a peer's second ends share another half second in that round. A peer whose frame does not end by then loses the connection.

The local four-seat test reopens the view 1 leader after Vote and after CommitVote. Both cases reject a conflicting proposal before finality. After Vote the peer supplies Prepared and the block, and the voter signs only the matching CommitVote. After CommitVote the peer repeats Prepared in the same view without serving the block. A separate follower test repeats Prepared after the voter missed the proposal and adopted the lock without a vote. The voter verifies the PrepareQC and checks its view, hash and block body against the unpublished lock. A match returns an empty vote without signing again or rewriting the journal. Both runs accept Decide, enter view 2 and recover the same block from disk. These runs use scripted sockets and fresh voter instances. Live mixed-client restart remains unverified.

A leader can propose on the highest locally executed certified block, including a parent with only a PrepareQC. The voter saves earlier pending bodies and proofs in `prepare-N` files as the lock advances. Recovery checks their order, certificates and execution. Only a CommitQC publishes the branch. A child decision finalizes its pending ancestors together. A late Decide below the lock publishes its own block, when that is the lock or one of its pending ancestors, and the lock stays. A late PrepareQC below the lock changes nothing. If two or more blocks stay pending above such a Decide, a version before this rule cannot recover the directory until they are published, so do not downgrade in that state. A verified Decide for another block than the published or locked one at its height is logged as `CONFLICTING DECIDE` with view, height and both hashes. The local four-seat test covers three prepared ancestors, SIGKILL and restart, lookup by hash, a stale rival and a later proposal of the same block by its original leader.

In the local four-seat test, separate forked processes open fresh scripted sockets and resume seat 1 from disk without a caller-supplied view. They vote in both phases in views 1 and 2, then resume in view 3. Either NewView or a local timeout with two peer shares leads to a proposal and Decide in view 10. In a third run, the TC entry is already on disk at restart. Seat 1 resumes in view 10 and accepts Decide without signing. The parent verifies each recovered block and rejects a conflicting proposal. These tests use disposable keys. Live mixed-client process restart and reconnection remain unverified.

In two more local runs, NewView(10) carries CommitQC(12) during Vote or CommitVote collection in view 1. The leader switches to follower in view 13, with genesis still the committed tip. A separate Decide(12) on the same connection finalizes the block. Reopening recovers that block and rejects a conflicting decision. These runs use scripted peers.

To supply the timestamp, parent certificate and batch explicitly, call `voter.build_block(current, commit_qc, slot_time, transactions, sign)`. Supply an ordered span of raw signed transaction envelopes. The default mode (`ProfileVoter::Batch::exact`) requires the entire batch in that order. `build_empty_block(current, commit_qc, slot_time, sign)` passes an empty batch.

Pass `ProfileVoter::Batch::transfer_pool` after `sign` to select transfers from a caller-owned pool snapshot. The builder scans once in input order against the replayed tip. It skips malformed or unprotected transactions, invalid signatures, nonce gaps, stale nonces and duplicates. It checks the base fee and gas rules, reserves each sender's value and maximum gas cost from the parent balance and deducts declared gas from the block budget. A skipped nonce can be retried in the next snapshot. An empty selection produces an empty block.

A self-transfer can cost 12,000 gas under EIP-2780. The builder and replay reader use this minimum to bound the transaction count. If a transfer runs out of gas creating an account, the sender keeps the unused gas above the EIP-8037 regular limit of 16,777,216. The voting test compares transfer charges and balances against evmone and builds a 30,000,000-gas block with 1,429 self-transfers.

Use `ProfileVoter::Batch::contract_pool` to also select contract creations, calls to accounts with code, type 4 authorization transactions and direct calls to Amsterdam precompiles. The VM warms access list entries and accounts for regular and state gas separately. The selector checks code in the parent state. It does not simulate each entry during selection. An unsupported execution can still reject the entire candidate before sealing.

Transfer selection skips type 4 transactions and all precompiles. For type 4, the target can acquire delegated code during execution. The selector shares the AM19 sender and authority checks with `check_inclusion`. It skips a transaction if any recoverable authority would also be a sender in the selected batch, including self-sponsorship. A skipped entry reserves neither funds nor authorities. The caller manages pool storage, ordering and removal after finality. Selection caps raw bytes at 64 MiB. If the encoded block still exceeds the limit, building fails before signing.

The builder commits the ordered transaction trie root and encodes each envelope as an RLP byte string. It enforces the replay count and 64 MiB block limits. Before requesting a seal for a nonempty batch, it executes the candidate against the replayed tip in a temporary VM. An execution error rejects the entire selected batch. For a block from the node's own pool, the leader builds with the other transactions and takes the refused one out of the pool. A valid transaction with a failed receipt can still be included. The next block carries the resulting state root, receipts root, bloom, gas used and requests hash.

Supply the highest pending QC, the committed tip's CommitQC if there is no pending branch, or empty bytes at genesis. The caller schedules the slot and supplies its timestamp in seconds. The builder checks the timestamp against the parent and genesis grid under AM27/AM27a. It replays the committed and prepared blocks and carries the parent's execution results. It computes committee evidence and configured rewards and repeats the parent's mobile registry root under AM23.

The signer receives the 32-byte seal hash. The builder checks the returned BLS seal and returns the complete RLP block. Sealing alone reserves no vote and publishes nothing. Pass the block and the same CommitQC to `propose_peers` for live time, execution and durable voting checks.

The scheduled leader can call `voter.propose_peers(peers, block, current, justify, now, sign)` with a sealed RLP block. Supply an empty justify for genesis or the parent QC used by `reserve`. The voter checks the schedule, seal, parent, execution and lock. It syncs one Round-1 reservation for both the proposal and vote before calling the signer in the E10 proposal and vote domains. This enforces one proposal per view (F6) across restarts. A failure after reservation can consume the view.

The leader verifies both signatures, then sends the bare E16 Proposal followed by its Vote on each open consensus route. The proposal carries an empty attached PrepareQC and a zero transaction hint. Pass the returned `vote` to `collect_peers`. A write failure can leave partial publication. By default the caller supplies the body separately.

In live leader slots, the node publishes its proposal and vote first. For peers subscribed to `/n42/<fork digest>/block/ssz_snappy`, it queues one copy of the RLP block encoded with raw Snappy. The digest is the first four bytes of the genesis hash in lowercase hex. The node publishes on this topic without subscribing to it. It also queues one optional block push per peer and shares each encoding across peers. The gossip reader sends up to 16 KiB per writable turn when no input is ready. It skips a new push if the previous one is still pending. Peers can also fetch the block by hash. A push reply is never required to collect votes. If the push runs out of window credit for five seconds, the node resets only that stream.

A slow block transfer alone does not close the connection. Nor does a message whose verified certificate names a block above a gap in the local chain, or one that its bearer refuses to send: the voter logs `Certificate above a gap`, asks its peers for their heights and downloads the missing blocks, waiting one second and later up to eight before the next attempt at the same height. Meanwhile it votes as usual. It asks all peers for their heights at once and waits one second. That holds for a whole answer, also one that comes in pieces. A frame that has begun by then may still end within another half second, which all peers share. A peer whose frame does not end loses the connection. A peer that does not answer is no source for this catch-up and loses the connection after three such questions in a row. A peer that refuses the blocks, with an answer code or a stream reset, is skipped. One that sends wrong blocks or stays silent loses the connection. The node drops a peer if a waiting vote makes no progress for five seconds, not counting the time in which the node executes a block, or if another write would exceed 256 KiB of unsent wire data or 64 KiB of queued gossip. The disconnect log includes the route, peer, rule, pending bytes and time since the last write.

For a synchronous call that delivers the block before publishing, pass a fresh odd stream ID as the last argument to `propose_peers` after `sign`. Use an ID above all streams opened locally on each selected connection. Zero disables the push. This path supports bodies up to 64 MiB. It sends 64 KiB Snappy chunks and waits for yamux window updates as needed. After durable reservation and signature checks, the leader sends the block to each open consensus route over `/rpc/block_push/1/ssz_snappy` with a zero response code and the four-byte genesis prefix. It accepts an empty FIN or a single zero byte followed by FIN. Neither confirms execution. A failed push suppresses both publications but can consume the view and leave earlier peers with the body. Discard the connections and recover before retrying. A PRUNE received during the push closes that publication route.

A temporary Unix socket harness used two n42-ra protocol responders (c5eb233, adapted rustc build). Each parsed the C++ name with `PeerId::from_text` before the handshake and matched it against Noise and Identify. Both decoded a production `PeerStream::push_block` request with n42-ra's `Answer`, matched all 823 bytes of recorded `requests` block 1 and closed the stream. This checked the wire format and identity. It did not run the node's named-peer admission logic or a voting round.

On the local four-seat chain, `profile_voting` reopens the scheduled voter for each tick. It rejects an early tick without signing. Three seconds into the slot, `lead_peers` builds a transfer block in view 1 and a creation and call under the next leader in view 10. The test checks the exact outbound push before forwarding the leader's socket publication to another voter in views 1 and 10, including two outbound routes in view 10 after NewView. In view 1 the receiver uses the forwarded body directly. In view 10 the script damages the forwarded genesis prefix to exercise hash lookup. Both rounds use the leader's returned vote and reach Decide. In view 17 a nonzero push reply prevents publication and the restarted leader rejects a conflicting proposal. The test rejects a wrong leader, a bad parent state root and a conflicting proposal after recovery. A failed journal directory sync in view 15 allows only the seal and prevents Proposal and Vote signatures. These tests use disposable keys and scripted sockets.

On macOS a temporary C++ driver held seat 1 and led view 8 with three of four and five of seven members online. It built and sealed block 1 with no transactions and the configured rewards. It used one disposable Noise identity across the connections so n42-ra could name the sender for block pushes. The driver pushed the body, called `propose_peers`, collected both voting phases and recovered the decided hash. Every active n42-ra member finalized that same hash in its run. Block construction, sealing, stable identity and outbound pushes were local test code. This experiment covered one block per network.

A later macOS run used the library builder, seal callback, shared Noise identity, push stream and both voting phases with full n42-ra nodes. The temporary driver scheduled slots and used disposable keys. All four or seven members were online. C++ held seat 1, finalized eight transaction-free blocks in views 8–15 and followed the next leader in view 16. The recovered C++ hashes matched every n42-ra member at heights 1–9 in both runs.

The full rotation test kept the same connections open and used the last confirmed view to drain old publications. Each seat led eight views, starting with C++ in view 8. C++ followed the other leaders, then led again in view 40 (four seats) and view 64 (seven seats). Every active n42-ra member agreed with C++ on all 33 and 57 block hashes, respectively. These were local, transaction-free runs using a temporary driver for scheduling, key handling and passing the recovered CommitQC to the builder.

On macOS a temporary driver used the C++ library at `46485a3` as leader in views 8–12 with three or six n42-ra validators. Four runs per committee tested exact transfers, transfer selection, contract creation and a deployment followed by three storage writes. Each run included one signed type 2 transaction per block at heights 1–4 and an empty fifth block to check the last execution commitments. The pool inputs included malformed bytes, a future nonce and a duplicate. Only the expected transaction landed at each height.

Every n42-ra member matched the five C++ block hashes and the four transaction hashes. The first transfer to a new account failed with 21,000 gas. The next succeeded with 204,600 gas used. The recipient ended with 306 wei. In the storage run, each member returned 0, 1, 2 and 3 for slot zero at successive heights. The four sibling clients agreed on block and parent hashes, state, transaction and receipt roots, gas used and transaction lists at heights 0–5. The driver supplied keys, scheduling and pending transactions locally. These runs did not test public transaction submission.

A later macOS run used `run_views` with the same four sibling clients. The driver reopened the voter on the same connections at view 16 and again when C++ resumed leadership at view 40 or 64. C++ deployed a contract, wrote 1, 2 and 3 to slot zero before handoff, then wrote 4 on return. The next block committed the result. All clients agreed through height 34 (four seats) and 58 (seven seats). A separate C++ process recovered the final hash in each run. The driver still supplied the active view, slot timing, transactions and disposable keys.

In a separate macOS test, a supervisor retained the disposable Noise identity while the C++ worker exited at views 12 and 16. Each replacement opened new connections and called `run_views` with zero. The worker recovered the view from disk, followed the other leaders and proposed again in view 40 or 64. Both runs matched through heights 34 and 58 respectively, including the storage write on return. A separate process recovered each final hash. The test used n42-c `96256cc`, n42-ra `7fc9968`, N42-gov5 `947640b1f`, N42-rs `0d908112b` and n42-26 `2a01c6a6`.

Some concurrent runs timed out at the return to leadership. The seven-seat run passed in isolation. Restarting exactly at the saved leader view also skipped that turn as required by the proposal floor. The driver expected consecutive views and stopped at the jump. Recovery through that jump and restart of the supervisor remain unverified.

Call `voter.vote_peer(socket, lookup_stream, current, now, sign)` with a fresh odd stream ID (7, 9, ...). It discards past-view Vote and CommitVote packets, buffers other votes and timeouts, and reads the next unsigned non-vote publication. The voter keeps the last fetched proposal body after successful Round-1 validation. It reuses it by hash across relays and still checks the proposal or certificate before signing. For other bodies it takes a matching pushed block if available and otherwise uses `block_by_hash` on that connection. If a relay lacks the block or resets only the lookup stream for a vote, the voter keeps the peer connections and waits for another copy without signing. It passes the packet and block to the existing voter. A successful Vote or CommitVote has already been written to the consensus stream. Decide and NewView return the new view without publishing. Track the view externally. A successful write does not confirm peer acceptance. An empty result can mean an unsupported message, invalid input, storage failure or transport failure. Discard the connection and recover the journal before retrying. A failed write can consume a vote.

To vote across connections, call `voter.vote_peers(peers, lookup_stream, current, now, sign)` with distinct subscribed sockets on the same chain, for example `std::array peers{std::ref(a), std::ref(b)}`. Use an odd lookup ID fresh on every connection. The voter reads the next non-vote publication from a ready peer and uses that peer for any required push or hash lookup, even for a queued message. It checks for an available consensus route before and after lookup. A pruned source can supply the block if another route remains open. After a durable reservation it signs once and writes the same vote to each open consensus route. Decide needs no outbound route. A write failure can leave earlier peers with the vote. Discard all selected connections and recover before retrying.

For a bare or E17 Decide, `vote_peer` and `vote_peers` first try the journal body if the decision hash matches an unpublished lock, even when the CommitQC is from a later view. This works even without a local CommitVote. If no such body is available, the voter uses the peer as usual. The voter still replays the block and checks the CommitQC and locked hash before publishing finality.

On the local four-seat socket chain, a voter reopens in view 2 with a view 1 PrepareQC. The peer no longer serves the block. A view 3 E17 Decide on the direct path or a bare Decide during timeout collection finalizes that block and advances to view 4. Reopening confirms the tip and a conflicting CommitQC is rejected. These cases have not run against live mixed-client peers.

On the local four-seat socket chain, the peer stops serving the parent after the voter locks it. A fresh voter finalizes the parent, rechecks the queued child on the same connection, votes in both phases and rejects a rival proposal. The queue does not survive a process restart. These cases have not run against live mixed-client peers.

`vote_peer`, `vote_peers` and `collect_peers` accept a final optional argument, the last durably finalized view. Use the view from a recovered tip or a confirmed decision. Leave it at zero when unknown. Never substitute the current view minus one after a timeout. Both paths discard Proposal, Prepared and Decide copies through that confirmed view, including E17 decisions. Late decisions above it still go through verification. Both paths discard Timeout shares from earlier views after checking their HighQC or when they carry no proof above the finalized view. Current and future shares stay available for timeout collection. This keeps old copies from consuming the 32 deferred slots when the next leader takes over.

When a Proposal extends a certified parent, the voter can execute and vote for the child before the parent’s Decide. If both bodies are missing, the peer requests the parent by hash and keeps the Proposal in its 32-slot queue. The next voting call uses a fresh odd stream for the child. The voter rechecks the Proposal against its durable lock and vote floor. Advancing past the proposal view discards it. Reconnecting or restarting loses queued packets.

The same queue retains a child Proposal(V+1) during a B+ hold on its parent PrepareQC(V). The voter can still sign the parent CommitVote on Prepared. After Decide advances the voter, supply the confirmed parent view as above. If the local timer expires first, call `timeout_peers` with the same connection included. After reserving and broadcasting Timeout(V), the collector rechecks the queued child’s proof. It reuses the unpublished parent saved with CommitVote(V) when available. Otherwise it requests the block from the source peer. Successful entry persists the lock and vote floor and returns V+1 with an empty TC. Voting can resume in V+1 with the saved parent.

A B+ hold sets `held_for_commit` even when the Proposal only carries an attached PrepareQC(V) or is too far ahead for child replay. In those cases `replay_after` is zero. The peer keeps the packet to recheck the proof in V and discards it after leaving V. The attachment alone cannot justify a child vote.

In the local four-seat socket test, the peer withholds a second block response while CommitVote(1) delivery is pending. On local timeout, both a held child Proposal and a held Timeout(2) independently advance the voter to view 2 without finalizing. The child can still receive a vote after Decide(1). The Timeout share still counts toward TC(2). These cases use scripted peers and disposable keys.

The local four-seat socket test sends a Proposal with Start and an attached PrepareQC once. It checks entry after CommitVote delivery or local timeout, and a separate case where Decide arrives first. After reopening, the voter accepts a separately justified child, refuses a rival and recovers the finalized child. These cases have not run against live mixed-client peers.

After a durable CommitVote reservation for V, clear the delivery and collection fields when the corresponding work ends. Call `vote_peers` again in V on the same connection. It rechecks the held Proposal once using the journalled parent body, without waiting for a timeout or fetching the parent again. Successful entry saves the vote floor and returns V+1 with an empty vote. The child stays queued for Decide even if the recheck fails.

If the child arrived during external CommitVote collection and the collector closes without a local CommitVote, clear `collecting_commit_view` and call `vote_peers` again in V with a fresh lookup stream. With no pending delivery, the voter rechecks the queued proposal once and may fetch the parent again from the source peer. It stays in V if it can still issue a matching CommitVote. Otherwise it persists the lock and vote floor before returning V+1 without signing. Parent finality still requires Decide.

The local four-seat socket test covers both outcomes after the collector closes, with no second child publication. It also covers a child arriving before CommitVote reservation and during pending delivery. It checks entry without another peer packet once delivery finishes. A separate timeout case sends the child once, withholds peer timeouts and checks entry without a TC. After reopening, the voter retains the parent PrepareQC, refuses a late CommitVote and waits for a separate Decide. It then votes on the buffered child, rejects a conflicting proposal and recovers the finalized child. The test also holds the child during pending CommitVote delivery until Decide, and during external collection until local timeout even without a local vote. These paths have not run against live mixed-client peers.

The four-seat socket test sends the view 2 Proposal once before the view 1 Decide. It covers both immediate entry on a CommitQC and a B+ hold after a matching Round-1 vote. It reopens the journal between calls, votes on the replayed child, rejects a conflict and finalizes the child. This ordering has only been tested locally.

To collect one round on a subscribed connection, call `voter.collect_peer(socket, result->vote)` with the signed packet just returned by `vote_peer`. The first vote must belong to this voter. To form a certificate locally, the peer must supply `q - 1` more votes for the same phase, view and block on the consensus topic, where `q = n - floor((n - 1) / 3)`. The existing batch verifier checks the phase, view, block, distinct signers, signatures and QC before any publication. The collector writes Prepared or Decide on the consensus topic and also writes Decide in the E17 envelope on the decisions topic. It skips pruned routes. Returning Prepared or Decide requires at least one certificate write and returns the compressed consensus packet. For a same-view Prepared result, call `voter.commit_peers(peers, prepared, block, current, sign)` with that compressed packet and the original proposal body. This sends the local CommitVote without waiting for a peer to repeat Prepared or fetching the block again. Pass the returned `vote` to `collect_peers` to finish the round.

`commit_peers` requires all selected connections to be subscribed to this chain and at least one open consensus route. It accepts only current-view Prepared. If the handler only raises the lock, `commit_peers` returns no result and publishes nothing. For an eligible vote it replays the block and checks the PrepareQC and local Vote before saving the lock and CommitVote watermark. It then signs once and writes to every open consensus route. A write failure can leave a durable reservation and partial delivery. Recover before retrying.

The local four-seat socket test completes views 1, 2 and 14 without a Prepared echo, including a peer-supplied PrepareQC in view 2 and three outbound routes in view 14. It checks conflicting bodies, duplicate reservations after reopening, and recovery of the decided hash. A directory sync failure in view 11 prevents signing and publication. These checks use disposable keys and scripted peers. Mixed-client verification of this path is pending.

While collecting Votes, either peer collector can finish early on a bare Prepared for the same view and block. It verifies the PrepareQC in the prepare domain before publishing. Collecting same-view Prepared takes no lock and signs no CommitVote. Pass the returned packet and matching body through the usual voter checks for durable CommitVote reservation.

If you have the raw proposal body, pass it as the third argument to `collect_peer` or `collect_peers`. While collecting Votes, the collector accepts a matching bare or E17 Decide before Prepared. If the caller omits the body, the collector checks the unpublished journal lock by block hash. Without a matching body, it leaves Decide queued. The voter calls `enter_commit` to verify the CommitQC and body and persist finality before publishing both formats on available routes. Check the decoded result kind. For Decide (7), advance to the certified view plus one without signing a CommitVote. For Prepared (4), check its view before continuing. Only a same-view Prepared can lead to a local CommitVote.

On the local four-seat chain, the voter signs a Vote, adopts the PrepareQC without signing a CommitVote and reopens the journal. With only the saved Vote packet and a scripted peer sending either Decide format, it finalizes the locked block and publishes both formats. It rejects a PrepareQC presented as a CommitQC. After restart it votes on the child, rejects a conflicting proposal and recovers the second decision. This path has not run against live mixed-client peers.

While collecting CommitVotes, either peer collector can finish early on a bare or E17 Decide for the same view and block. It checks the envelope when present and verifies the CommitQC against the saved PrepareQC and body. The certificate supplies the quorum independently of the incomplete vote batch. The collector returns the compressed bare Decide after durable finalization and publication on the available routes. It needs no new block lookup.

During either collection round, a bare or E17 Decide for the same block can also finish collection from a higher view. The collector uses `enter_commit` to verify the later CommitQC and replay the block before publication. During CommitVote collection this requires the unpublished journal body. Individual votes still require the original view.

Under AM48 §1.2, Proposal (1) can end either collection round if its justify QC or attached PrepareQC is strictly above the round view. A higher-view Proposal can also end either round with a CommitQC for the round view. Under B+, a higher-view Proposal carrying a PrepareQC for the round view as its highest proof stays queued. The collector checks the leader signature and both proofs, then replays the certified block from the journal or the supplied body. It returns the original compressed Proposal after durable entry at the highest proof view plus one. It does not fetch missing bodies, sign a vote or finalize the block. A child for the new view stays queued on the same connection until its parent is decided.

During Vote collection in V, a Proposal from any view can raise the lock in place with a QC below V. A current or late Proposal can also raise it with a QC at V. The highest proof must exceed the saved lock and the supplied finalized view. The collector verifies the Proposal and replays the certified body as above. It saves the lock before continuing with the votes already received. A current-view child stays queued for replay after its parent commits.

In three local four-seat socket runs, Proposal(1) carries an attached PrepareQC(2), or Proposal(2) or Proposal(3) carries CommitQC(1) between two remote Votes in view 2. Each run forms Prepared, recovers the lock after restart, rejects a conflicting decision and finalizes the matching block separately. The test checks that Proposal(2) stays queued. These cases have not run with live mixed-client peers.

On the local four-seat socket chain, Proposal(12) carries an attached PrepareQC(12) during Vote collection. Proposal(13) carries CommitQC(12) as its justify during CommitVote collection. Both enter view 13. The test checks forged signatures, directory sync failure, conflicts after restart, separate finalization and child retention. This path has not run with live mixed-client peers.

In separate local four-seat runs during Vote and CommitVote collection in view 1, the peer sends either two Proposal(2) messages or two Timeout(2) messages. The first carries PrepareQC(1) and stays queued. The second carries CommitQC(1) and advances the voter to view 2. The connection retains the second Timeout for TC(2). After restart the voter refuses a late CommitVote and a conflicting decision. Only a separate matching Decide finalizes the parent. These cases have not run with live mixed-client peers.

Under AM48 §1.3, NewView (6) can end either collection round. The collector checks the leader and TC through `handle_gossip` and persists view entry before returning the original compressed NewView. Use the greater of the scheduled view and the HighQC view plus one. A current or older NewView needs a strictly future HighQC to end collection. The collector uses the journal or the supplied proposal body for replay. If a required body is unavailable, collection fails without a network lookup. Entry signs and forwards nothing. Even a CommitQC in the TC still needs a separate Decide for finality.

In the local four-seat socket test, NewView(10) carries a view 12 PrepareQC during Vote collection or a view 12 CommitQC during CommitVote collection. The voter rejects a forged leader signature and reports no success on directory sync failure. After restart it rejects a conflicting decision and finalizes the matching block in view 13. This path has not run against live mixed-client peers.

Under AM48 §1.2, an individual Timeout (5) can end either vote collection round if its HighQC is strictly above the round view. A higher-view Timeout can also end either round with a CommitQC for the round view. A higher-view Timeout carrying a PrepareQC for the round view stays queued under B+. The collector verifies the sender and HighQC through `handle_gossip` and replays the matching journal body or the supplied proposal body. Missing bodies fail collection without a peer lookup. After saving the lock and vote floor, the collector returns the original compressed Timeout without signing, forwarding or finalizing. Advance to the HighQC view plus one. If the Timeout is for that view or later, the same connection keeps the share for its own TC.

During Vote collection, a Timeout from any view can raise the durable lock in place with an older HighQC. A current or late Timeout can also do so with a HighQC for the round view. The proof must exceed the saved lock. The collector verifies and saves it before continuing with the votes already received. It retains current and future Timeout shares on the connection for their own TC. CommitVote collection already has a lock at the round view.

In three local four-seat socket runs, the voter receives Timeout(1) or Timeout(3) with CommitQC(1), or Timeout(2) with PrepareQC(2), between two remote Votes in view 2. Each run forms Prepared, recovers the lock after restart, rejects a conflicting decision and finalizes only on a matching CommitQC. The test checks the retained current and future shares. These cases have not run with live mixed-client peers.

On the local four-seat socket chain, Timeout(13) carries PrepareQC(12) during Vote collection and Timeout(2) carries CommitQC(12) during CommitVote collection. Both enter view 13. The test checks forged signatures, directory sync failure, conflict rejection after restart and separate finalization. The retained share completes TC(13) with one more remote share. These cases have not run against live mixed-client peers.

Under AM48 §1.2, a higher-view Prepared for the same block can also finish either collection round. During Vote collection, supply the proposal body or have a matching unpublished lock. During CommitVote collection the collector uses the durable body. Without the required body it leaves the packet queued. The collector verifies the PrepareQC, replays the block and persists the lock and vote floor before forwarding Prepared on the consensus topic. Advance to the certified view plus one. This path signs nothing and leaves finalization to a separate Decide.

The local four-seat socket test delivers Prepared(3) during Vote and CommitVote collection in view 1 after restart. It checks that a directory sync failure suppresses forwarding. A reopened voter retains the new lock, rejects a conflicting decision and finalizes on the matching CommitQC. These cases have not run against live mixed-client peers.

On a local four-seat socket chain, a voter reopens with a view 1 lock and receives a view 3 bare Decide during Vote collection or an E17 Decide during CommitVote collection. Both cases publish both formats without a block lookup, recover the view 3 tip, reject a conflicting decision and carry the CommitQC into view 4. Live mixed-client verification is pending.

For a same-view decision during CommitVote collection, both peer collectors call `decide` with the CommitQC before sending either Decide format. This requires the matching durable PrepareQC and body. The collector saves the decision and confirmed parent execution state without waiting for a peer to echo Decide. The caller still tracks the next view. Storage failure suppresses both publications. A failed call can leave a durable decision, including when all routes are pruned or a write fails. Recover the journal before retrying. The in-memory batch helpers `collect_votes` and `collect_gossip` do not change the journal.

To split collection across subscribed peers on the same chain, pass the same kind of array to `voter.collect_peers(peers, result->vote)`. Select one to `n - 1` distinct connections for an `n`-member committee (one for a single member). Collection stops at `q` distinct signers including the local voter. Extra connections need not supply a vote. The collector checks queued and buffered publications first, then polls the sockets and rotates among ready peers one yamux frame at a time. One peer can supply all `q - 1` remote votes from distinct signers. A partial GossipSub RPC can wait across calls. When forming its own certificate, it checks the entire batch for distinct valid signers, then sends the certificate to every selected peer on each remaining route. The two Decide formats can reach different peers. Collection does not resend the local vote.

When the caller's round timer expires, call `voter.timeout_peers(peers, lookup_stream, current, sign)` with a fresh odd lookup ID. The voter requires an open consensus route, syncs the timeout watermark before signing and sends one identical bare E16 Timeout (kind 5, raw Snappy) to each open consensus route. To form a TC it combines its own signature with `q - 1` distinct peer signatures for the same view. It checks each HighQC separately and keeps the highest QC, preferring its own on a tie. It passes the E11 TC and any new block through `enter_timeout` before returning the new `view` and raw `tc`. Track the returned view externally.

While collecting Timeout shares, `timeout_peers` can enter through a peer's NewView for a higher scheduled view. It uses the normal NewView checks and returns the received TC and the durably entered view without waiting for individual shares or sending another NewView. For a current or earlier scheduled view, the collector also checks the TC’s HighQC view. A strictly future HighQC triggers the same NewView verification and durable entry at the HighQC view plus one (AM48 §1.3). If the HighQC is newer than the saved lock but at or below the current view, the collector verifies NewView and persists the lock in place before reading another share. It carries that QC into the local TC unless it learns a higher one. The old TC contributes no signatures to the current quorum. Other NewView messages stay queued for the voting loop.

On the local four-seat chain, the voter signs a Vote, rejects a conflicting proposal after reopening and signs a CommitVote in view 1. After restart the scripted peer serves no block body. The voter rejects NewView(10) with a conflicting HighQC. During Timeout(2) it accepts NewView(10) with TC(2) carrying the saved PrepareQC, signing only its Timeout. After entry into view 10 it recovers with genesis still published, rejects entry at view 9 and a conflicting CommitQC, and finalizes only on a matching Decide. The same test delivers NewView(10) with TC(2) carrying PrepareQC(12) during Timeout(10) or CommitQC(12) during Timeout(11). Both voters reopen after a view 1 CommitVote and reuse the locked body without a peer lookup. Each signs only its Timeout, enters view 13 without remote timeout shares, returns the received TC and recovers the view 12 lock with genesis still published. Both reject a conflicting CommitQC and finalize only on Decide(12). During Timeout(12) and Timeout(13), the same proofs raise the lock in place. In view 13 a bad Timeout signature interrupts collection before quorum. A fresh voter recovers the CommitQC without a decision. In both cases two valid remote shares complete the local TC with HighQC(12) and advance the voter to view 20. After restart the voter rejects a conflicting CommitQC and finalizes on Decide(12). These cases have not run against live mixed-client peers.

During Timeout(V) collection, a newly received Proposal from any view can carry a justify QC or an attached PrepareQC strictly above V. A proof at V can advance the voter only when the Proposal comes from a higher view. The collector checks the scheduled leader, signature and certificates through the normal Proposal handler and replays the certified block. It saves the lock and vote floor before returning the highest verified QC view plus one with an empty `tc`. It sends no proposal vote and waits for a separate Decide. Under AM48 §1.2, a proof above the saved lock but below V raises the lock in place regardless of the Proposal view. A proof at V raises the lock in place for a current or late Proposal. The voter persists the certified block and QC before reading another share. It uses the higher of the justify and attached PrepareQC in the local TC unless a newer proof arrives. The Proposal contributes no Timeout signature. Proposals that trigger neither entry nor in-place adoption stay queued.

On the local four-seat socket chain, Proposal(12) carries an attached PrepareQC(12) during Timeout(12) or a CommitQC(12) as its justify during Timeout(13). The latter justify fails the proposal view rule, but its independent QC survives an interrupted collection and restart. Proposal(14) also supplies a lower-view PrepareQC(12) during Timeout(14). During Timeout(15), Proposal(16) supplies a CommitQC(12) that survives an interrupted collection and restart. During Timeout(16), Proposal(17) supplies an attached PrepareQC(12). In all five cases two peer shares complete the TC with the learned QC. The voter enters view 20, rejects a conflicting CommitQC after restart and finalizes on matching Decide(12). These cases have not run against live mixed-client peers.

The local four-seat socket test sends Proposal(2) once during Timeout(1), with either PrepareQC(1) or CommitQC(1) and no peer timeout shares. A fresh voter recovers the parent lock with genesis still published and refuses a late CommitVote. After Decide(1), the same connection replays the child. The voter votes, rejects a conflicting proposal, signs its CommitVote and recovers the decided child. This ordering has no live mixed-client coverage.

Before timeout quorum, `timeout_peers` checks a bare Prepared above the highest QC seen so far. It verifies the PrepareQC and its binding to the message view and block hash, then replays the certified block. A future PrepareQC advances the lock and vote floor before returning the certified view plus one with an empty `tc`. A current or earlier PrepareQC raises the lock in place before collection continues (AM48 §1.2). It becomes the local TC's HighQC unless a higher proof arrives. Prepared contributes no Timeout signature, triggers no CommitVote and leaves finality unchanged. Prepared messages at or below the highest QC stay queued.

On a local four-seat socket chain, Prepared(12) arrives during Timeout(12) or Timeout(13). In view 13 one valid peer share and a bad signature interrupt collection. A fresh voter recovers the PrepareQC with genesis still published. In both cases two valid peer shares complete a TC carrying PrepareQC(12) and the voter enters view 20. After restart it rejects a conflicting CommitQC and finalizes only on matching Decide(12). These cases have not run against live mixed-client peers.

The local four-seat socket test delivers Prepared(3) or Proposal(4) carrying PrepareQC(3) during Timeout(2) without remote timeout shares. Proposal(4) names a different block and uses either Start or PrepareQC(1) as its justify. Two more cases deliver Proposal(2) with PrepareQC(3) as its refused justify (AM36 item 5) and Proposal(1) with Start and an attached PrepareQC(3). Only the independent QC drives entry (AM48 §1.2). The voter enters view 4 after signing only its Timeout. After restart it reports genesis and retains the PrepareQC. It rejects a conflicting CommitQC and finalizes on a separate matching Decide. This case has not run against live mixed-client peers.

Before timeout quorum, `timeout_peers` accepts bare and E17 Decide messages at or above the highest QC seen so far. This includes a late Decide that raises the lock or matches an outstanding lock. Decisions below the lock or at the already finalized lock view stay queued for the voting loop. The voter reuses the body fetched for a HighQC. If no body is in memory and the Decide hash matches the outstanding lock, it reads the locked body from the journal, even without a local CommitVote. Otherwise it requests the body from the sender. The normal Decide path checks the CommitQC, replays the block and persists finality before returning `max(current, certified_view + 1)` with an empty `tc`. It signs no additional message. A late decision ends collection in the same view. Resume with a fresh lookup ID if a TC is still needed. An empty `tc` alone does not prove finality because a QC jump can return the same result. Use `recover()` to check the committed tip.

On a local four-seat chain, a restarted voter receives bare and E17 decisions during timeout collection after reserving a CommitVote. The scripted peer withholds the locked body. The voter rejects a PrepareQC presented as a decision, finalizes on a valid CommitQC, votes for the child and rejects its rival. A late E17 decision also finalizes a learned PrepareQC lock without a local CommitVote or a second body fetch. These cases have not run against live mixed-client peers.

The local four-seat socket test withholds all remote Timeout shares and delivers each Decide format separately. It rejects a PrepareQC sent as a CommitQC, recovers the finalized parent after reopening, refuses a late CommitVote, votes in both phases for the child, rejects a rival proposal and recovers the finalized child. In a separate case, a voter collecting Timeout(2) receives Decide(3) in either format and enters view 4. After restart it retains the committed block and its CommitQC, rejects Timeout(2) and refuses a conflicting certificate. During Timeout(5), a bare Decide(3) raises the lock and an E17 Decide(3) completes a saved PrepareQC(3) in separate runs. Both return view 5 without a TC. After restart the voter retains the finalized block and its original timeout watermark, rejects Timeout(4) and refuses a conflicting CommitQC(3). These cases have not run against live mixed-client peers.

During collection, a late Timeout is verified against its own view. Its signature never counts toward the current TC or marks the sender as counted. Its independently verified HighQC can raise the local lock and become the highest proof for the TC.

For a higher-view Timeout carrying a QC at or above the current view V, `handle_gossip`, `vote_peers` and `timeout_peers` verify the sender in the Timeout view and the QC in its own domain before block lookup. During collection, a verified Timeout can reuse the outstanding journal block by hash even when the HighQC is newer than the saved lock. If no body is available locally, the collector requests it from the sender. Under AM48 §1.2 a CommitQC(V) advances to V+1. A PrepareQC(V) uses the same B+ check as a higher-view Proposal. A strictly future QC advances to its view plus one. Entry saves the lock and vote floor without signing a vote or publishing a decision.

The direct peer keeps the verified Timeout in its bounded queue for collection in its own view. If B+ holds, `vote_peers` returns no result. After delivering CommitVote(V), clear `pending_commit_view` and call `vote_peers` again in V on the same connection. Once commit collection has also closed, the voter rechecks the Timeout against the journalled block and can enter V+1 without another signature or block request. If external collection closes without a local CommitVote, clear `collecting_commit_view` and retry on the same connection with a fresh lookup stream. The voter fetches the certified block again. It enters V+1 if no matching CommitVote remains possible. Otherwise it stays in V and can recheck after delivery. The queued share survives these checks but not a socket restart. If the timer expires first, call `timeout_peers` on the same connection. It rechecks the proof after reserving the local Timeout, using the same journal lookup as a held Proposal. Early entry returns an empty TC. Other future Timeouts stay queued. Packet callers must retain and resubmit their own copies.

Before local timeout, `vote_peers` checks a Timeout from any view if its HighQC is above the caller’s finalized view. After signature verification, it first checks the outstanding journal block by hash across views. It requests the block from the peer only if no such body is available. Under AM48 §1.2, `handle_gossip` verifies both signatures and replays the certified block. For a current or late Timeout, a newer QC at or below the current view raises the lock in place. A strictly future QC advances to its view plus one. A higher-view Timeout with an older QC can also raise the lock in place. These updates return an empty vote and leave finality unchanged. The peer retains current and future shares for their own views and discards late shares after inspection. Only the journal survives a process restart.

During timeout collection, a higher-view Timeout can carry a QC below the current view but above the saved lock. `timeout_peers` verifies both signatures, replays the certified block and persists the lock before waiting for more shares. The current TC can include the QC. The sender’s signature stays on the connection for its own view and does not count toward the current quorum. The queue is in memory only.

In three local four-seat socket cases, the voter signs both phases in view 1 and reopens with the block locked. The peer serves no body. Timeout(20) carries CommitQC(12) during collection in view 17 or direct voting in view 19. Timeout(12) carries PrepareQC(12) during direct voting in view 12. The voter recovers the newer lock, rejects a conflicting CommitQC and finalizes only on a matching Decide. These cases have not run against live mixed-client peers.

The local four-seat socket test delivers Timeout(20) with CommitQC(12) during view 17 and PrepareQC(12) during view 18. It interrupts collection in view 17 and checks the saved lock on reopening. In view 19 the voting path saves CommitQC(12) before local timeout without calling the signer. A fresh voter rejects a conflicting certificate. All three current TCs carry the new QC. On the same connection the retained share completes TC(20) with signer mask `0x0b` without retransmission. The voter rejects a conflicting CommitQC and finalizes on a matching Decide. In separate local runs, Timeout(19) and Timeout(18) each deliver CommitQC(12) before local timeout in view 19. Timeout(12) also delivers PrepareQC(12) in view 12. After reopening, the voter rejects a conflicting certificate and forms the current TC with seats 0, 1 and 3. Seat 1’s current share needs no retransmission. Seat 2’s late share does not count. Only the matching Decide finalizes the block. These cases have not run against live mixed-client peers.

The local four-seat socket test delivers Timeout(2) with QC(1) after a matching Vote. It checks forged senders and damaged proofs, the PrepareQC hold through pending CommitVote delivery, entry after delivery or local timeout, immediate CommitQC entry, recovery, conflict rejection and separate finalization. In the restart case, the voter signs CommitVote(1) before receiving Timeout(2) with PrepareQC(1). The peer serves no block. Direct voting enters view 2 without signing again. In a separate restart, Timeout(2) first arrives during Timeout(1) collection. The voter signs only Timeout(1) and enters view 2 without a TC. In both cases the original sender contributes to TC(2) without retransmission (seats 0, 1 and 3). The voter enters view 10 and finalizes only on the matching CommitQC. This path has not run against live mixed-client peers.

The local four-seat socket test delivers a view 1 Timeout during view 2 collection. The same sender then contributes a valid view 2 signature to the verified TC. Separate cases carry a view 3 PrepareQC or CommitQC, enter view 4 without a TC, reject a conflicting QC after restart and finalize separately. Late Timeout handling has not run against live mixed-client peers.

Before quorum, a verified PrepareQC or CommitQC above the lock and at or below the current view triggers in-place adoption (AM48 §1.2). The voter fetches the direct successor from that peer, replays it and syncs the lock and body before waiting for another sender. A CommitQC also raises the vote floor through its view, already covered by the local timeout. A later higher QC must match that body. This write neither enters a view nor publishes a decision. A failed collection can leave a durable timeout, a higher lock and partial publication. Recover before retrying.

If a sender instead supplies a verified QC strictly above the current view before quorum, the collector replays the same direct successor and syncs the lock, body and vote floor through the QC view together. It stops collecting and returns the QC view plus one with an empty `tc`. Entry signs nothing further, sends no NewView and leaves finality unchanged in both domains. A QC first seen on the last required signature goes through TC entry directly.

This path accepts Start, PrepareQC or CommitQC. A Timeout can carry a previous TC. The voter verifies that certificate and its HighQC. A peer answers a member behind it with its last Timeout and its highest TC, so the TC can be of the Timeout view or later. Only the sender’s own share counts toward the current quorum. A voter that received Decide before Prepared can use its saved CommitQC after restart. Each current-view signer counts once. If a retry advertises a higher QC view than the best seen so far, the collector verifies the Timeout signature and HighQC again without adding a signature to the TC. It skips other repeats. Failed verification stops collection. The caller still owns timing and retries. Collection stops at quorum or on early view entry.

After forming a TC, if this voter leads the scheduled rotation target, `timeout_peers` calls `sign` again after durable entry. It verifies the signature and publishes NewView with the TC on each open consensus route. The 56-byte E10 message names the scheduled view even if a higher QC advanced the local view further (AM48). A signing or write failure can leave the new vote floor in place. The caller must recover before retrying.

The four-member `profile_voting` test uses local socket pairs and throwaway keys. It checks that a failed entry sync suppresses NewView, then verifies the leader's broadcast on retry. Two receivers enter view 10 from the view 3 TC, one using a block lookup. The test rejects a wrong leader, wrong rotation target, damaged signature, damaged TC and conflicting body. It checks rejection of view 9 after reopening and continued voting and finalization. After block 10 in view 19, the fourth voter reopens with only a CommitQC, collects a view 20 TC and publishes NewView for view 30. A receiver with a matching PrepareQC enters view 30 and keeps its lock. A conflicting CommitQC or a CommitQC at the same view as an unpublished PrepareQC fails entry.

With only two of four signatures (including its own), a local view 2 voter enters view 4 from a view 3 PrepareQC or CommitQC carried by a Timeout. In both cases it signs only the Timeout. After reopening it reports genesis, rejects a conflicting certified block, retains the learned QC and publishes block 1 on a separate matching Decide.

On the local four-seat socket chain, one sender retries Timeout(2) after Start with CommitQC(1). A bad signature from another sender interrupts collection. The lock survives restart and a matching decision finalizes the block. With a valid third signer the TC advances the voter to view 10. A retry carrying PrepareQC(3) instead advances the voter to view 4 without a TC. These retries have no live mixed-client coverage.

In two local socket tests a voter at genesis receives a view 2 Timeout with a view 1 PrepareQC or CommitQC. The last sender supplies a bad signature. After reopening, the voter still reports genesis, retries the same timeout with the learned QC, rejects a conflicting body and accepts a separate matching Decide. In a successful collection a voter at genesis collects a view 2 TC, fetches block 1 from the peer reporting its CommitQC and enters view 10. After reopening it rejects entry at view 9 and publishes block 1 only on separate decision processing. On the ten-block chain a stale NewView carries a view 17 CommitQC into view 16. The fourth voter retries after a journal sync failure, enters view 18 without signing and recovers block 7 as the published tip. It rejects a conflicting certified block, finalizes block 8 separately and votes in both phases of view 18. These CommitQC paths use scripted sockets and local fixtures only.

In separate four-seat and seven-seat macOS runs, C++ received NewView from n42-ra before block 1 and voted in views 8–10. In the reverse direction, a test n42-ra observer connected only to the C++ leader. Its instrumented log showed successful NewView verification and entry into view 8 from view 1 in both runs.

On macOS a temporary C++ voter connected directly to two n42-ra peers. With only members 0, 1 and 3 online in a four-seat committee, it formed a view 1 TC with signer mask `0x0b`. With members 0–3 and 6 online in a seven-seat committee, the mask was `0x4f`. C++ held the last seat in each run. Both runs required its vote, entered view 8 and finalized blocks 1–3 in views 8–10 under an n42-ra leader. The test driver triggered the timeout and supplied disposable keys.

Set socket deadlines. Each idle poll uses the shortest nonzero receive timeout among the selected sockets and skips routes that are already disconnected. Without one it can wait indefinitely. This is not a round deadline. Reading a partial Noise record or yamux frame and writing to a slow peer can still block. On failure discard all selected connections. Earlier writes may already have reached some peers. The collector discards Vote and CommitVote packets from earlier views so delayed copies cannot fill the 32-message queue. It queues other unmatched vote batches, Timeout, Proposal and unmatched Prepared and Decide packets on the connection. Each connection preserves the order of matching packets. Routing checks only the message shape and identifiers. The receiving handler still checks signatures and certificates. The stream collector counts identical retransmissions once. Different bytes from the same signer in the selected round or a bad signature fail collection.

Each connection holds up to 32 unread publications. On overflow it replaces the oldest unread publication and increments `deferred_evictions`. Publications put back after inspection have a separate limit of 32. In each queue an inspected Timeout without pending work gives way before a pending message. Transactions use their own queue. This queue is separate from the 2 MiB input buffer used during block retrieval. Each protobuf RPC is limited to 1 MiB and each compressed packet to 64 KiB. The smaller decoded handler limit above still applies. Use a trusted disposable peer. It skips incoming subscription fields and controls other than PRUNE and assumes the peer sends full publications. There is no automatic reconnect, mesh balancing, relay, stale vote eviction or concurrent reading. Decisions for other rounds share these limits.

Peers can retrieve a missed proposal, a locked block or one of the last 32 committed blocks through `/rpc/block_by_hash/1/ssz_snappy`. They can request older blocks by height through `/rpc/bodies_by_range/1/ssz_snappy`. The hash request is 32 raw bytes. A range starts at a positive height with step 1. Each connection accepts eight requests per second. Replies resume on yamux window updates. The sender buffers one encoded body at a time per range and returns code 3 for a missing body or one larger than 64 MiB. The library caller binds a voter with `voter.serve(peer)` and keeps the voter alive while the peer processes requests.

If a validator is still in the same view one timeout period after sending its Timeout, it queries all its peers at once over `/rpc/view_cert/1/ssz_snappy`, without waiting for the protocol echo. Answers may take one second in all, as for the heights. The recovery, with the download of a block that a proof names, ends after three. The request carries the current view as a little-endian uint64. The server compares its durable quorum certificate with the latest timeout certificate held in memory. It returns the one that advances the requester furthest, preferring a quorum certificate on a tie, or code 3 if neither advances the requester. Each connection accepts one such request per second. The voter verifies the proof and replays any required block before recording the new view. Only a CommitQC can finalize the last block of a range download.

Each node process shares 512 MiB of reservations for asynchronous block transfers. A lookup reserves 129 MiB for a 64 MiB block and its framed reply. Each range body reserves the same amount, keeps only the encoded buffer charge during transmission and releases it before queuing the next body. An incoming push reserves 193 MiB for up to 129 MiB of wire data and a 64 MiB decoded block. Two such pushes reserve 386 MiB, so a third waits for credit. A cached block keeps only its buffer charge. Each local encoding shared across peers is charged once until its last writer releases it. Consensus messages use separate queues.

Each connection can hold one incoming push and one reply reservation at the same time. The shared reader serves the oldest eligible request first. A request behind a transfer of the same kind on the same connection waits its turn without blocking other peers. A slow transfer keeps its reservation without contention. If a waiting request needs that space, the reader resets only the blocking stream once it has held the reservation for five seconds. This interval starts at admission. Cached pushes give way only when doing so can admit the waiting request.

In addition, each connection may receive its initial 256 KiB push window before admission. Thus the transfer allowance for N connections is 512 MiB plus N × 256 KiB. This counts payload reservations. Process RSS also includes allocator overhead, encoding scratch space, socket buffers, synchronous reads and blocks already passed to execution.

The same connection advertises `/rpc/block_push/1/ssz_snappy` and accepts one push at a time. Send the four-byte genesis prefix and a framed Snappy block, then close the write side. The parser also accepts the leading zero response code used by the n42-ra push fixture. It buffers the request until FIN, with a wire limit of 128 MiB plus 65,555 bytes and a decoded limit of 64 MiB. While waiting for an RPC response, the reader allows up to 16,384 interleaved push and gossip data frames. These frames do not count toward the separate limit of 128 control frames. The gossip buffer remains capped at 2 MiB. A zero reply acknowledges framing, checksum and header decoding only. The latest pushed block stays in memory until replaced. A matching hash can reuse it for both voting phases. A push alone cannot trigger signing or finalization. Proposal, Prepared and Decide still go through the same VM and journal checks. A push arriving during a lookup does not cancel that lookup.

On the local ten-block chain, three of four disposable members use separate journals and fresh voter instances. Eight rounds form Prepared from their signed replies. Six also form Decide from their CommitVotes. The test compares each collected message byte for byte with an independently constructed fixture and feeds it back into the voter. Injected storage failures, a wrong signer and a missed round use fixture decisions for recovery. The test rejects conflicting proposals and malformed batches and recovers all ten decisions. The test passes raw Snappy packets in memory, looks up blocks by hash and rejects truncated packets and missing bodies before signing. It checks the six collected E17 envelopes against independently encoded bytes and delivers decisions on both topics in both orders across fresh voter instances. It rejects a foreign chain or genesis, a nonzero changes hash, malformed lengths, a damaged signature and a conflicting body. Each scripted Unix socket peer checks both subscriptions and both GRAFT requests before forwarding traffic. The test checks fragmented RPCs, eight Vote and six CommitVote publications and all ten E17 decisions over plaintext yamux. For seven Prepared and four Decide batches the script supplies two signed peer votes. In view 2 the script withholds the last Vote and sends an early CommitVote followed by Prepared. The collector rejects a CommitQC wrapped as Prepared without publishing and accepts the valid PrepareQC. In views 2 and 18 it withholds the last CommitVote and supplies an E17 or bare Decide respectively. The script checks all outgoing certificates including the six E17 copies. A fresh voter recovers each decided block before any echo. In views 1 and 2 a forced directory sync failure for the decision file suppresses both publications and recovery returns the parent. Retrying succeeds. View 2 also rejects a damaged CommitQC. Each successful prepare batch leaves a conflicting proposal for a fresh voter to reject. In view 2 a CommitVote arrives between prepare votes and is consumed without retransmission. In views 10 and 14 the voter reads the proposal from the second socket in the polling order. Both peers receive identical local Votes. In view 10 two scripted peers each supply one vote per phase. The second peer appends a consensus PRUNE to its first vote RPC. Only the first receives Prepared. With only the pruned peer selected, Prepared triggers neither lookup nor signing. With both selected, the voter fetches the block from the pruned peer and sends the CommitVote only to the first. The first peer prunes the decisions topic in its commit vote RPC. Only the first receives bare Decide and only the second receives E17. Repeating a signer across connections in either phase produces no publication on either connection. In view 14 the first peer sends just the length of a subscription RPC in each phase. The second supplies both remote votes. During prepare it sends a one-second consensus PRUNE after its first vote and withholds the last vote until it receives a consensus-only GRAFT after backoff. Both peers receive the local CommitVote. In view 14 the collector includes a third subscribed connection in both phases. It supplies no votes. All three receive Prepared and both Decide formats. A foreign local signer, wrong topic, corrupted signature or duplicate voter produces no aggregate. The script splits a push across 131 data frames and supplies both push formats across separate rounds. Two successful proposals and one early decision use pushed bodies without a lookup. A foreign prefix, bad checksum or trailing byte resets the push stream and the proposal falls back to lookup. A pushed rival body remains available while the voter fetches the requested proposal. A fresh voter rejects the conflicting proposal without publishing. A directory sync failure after a push also produces no publication. Separate raw stream checks cover the exact lookup request and write shutdown. A miss, wrong block, wrong genesis prefix, truncation or trailing byte produces no vote. This test uses no live client or Noise handshake.

Ordinary voting accepts a direct successor. Replaying an outstanding lock requires the same body. A verified higher-view certificate can replace an unpublished prepare branch at the same height or at an earlier height above the committed tip. The voter replays the shared certified prefix and the replacement body before saving the new lock. Recovery reads only ancestors below the current lock height. A later extension saves the new parent before publishing its child lock. The VM coverage limits below apply. The mobile registry root participates in the header hash but is not independently recomputed.

With the n42-ra fixtures, run `ctest --test-dir build/vm -R '^profile_voting$' -V`. The test replaces the validator keys in the requests genesis, adjusts tenure and keeps the configured rewards. The local leaders build and seal ten blocks. The leader retries malformed, duplicate and out-of-order entries after each decision. Block 1 includes nonce 0. Block 2 includes a transfer at nonce 1 and an empty-input ECRECOVER call at nonce 2 from the `edges` section of n42-ra's `testdata/execute-blocks.txt`. The test starts address 1 with a balance of 3, checks the final balance of 8 and compares the 24,000 gas charge with the recorded receipt difference. Transfer-only selection skips that call and selects a self-transfer at the same nonce instead. Direct MODEXP selection has no signed fixture in this test. Block 3 (view 10) includes a creation at nonce 3 and a contract call at nonce 4. Transfer-only selection returns an empty block in view 10. Later blocks skip all stale entries. The test loads account `0xc002` from `testdata/genesis/logs.json` and checks both receipts and the contract balance and nonce after CREATE and CREATE2. The other transactions in blocks 1–3 come from the `logs` section of n42-ra's `testdata/execute-blocks.txt`. In view 11 the test adds six signed transactions from the verified `recorded/contracts.txt` recording. The type 4 call appears first and waits for nonce 5. Block 4 deploys the contract and executes four calls. Block 5 (view 13) selects the deferred type 4 call. Transfer-only selection skips it. The test checks receipt success, the authority's delegation code, nonce 1 and storage slot 1 set to 2. The next committed header certifies those results. The test funds the fixture sender, checks the recipient balance and verifies the parent execution results in subsequent headers. Duplicate nonces and altered signatures prevent sealing. A separately sealed duplicate-nonce proposal fails before vote reservation. The test compares each block byte for byte with a separately encoded fixture before using it for voting and recovery. Three-of-four aggregate signatures drive all ten decisions. These transaction rounds use scripted sockets. The earlier rotation runs used empty blocks. The later live transaction runs used a temporary driver. The test checks snapshot roots against committed headers after each network decision and compares current snapshots with an independent VM. It also injects a directory sync failure for `confirmed.chk`, removes the file and verifies that a fresh voter rebuilds it without losing the decision. The fourth signer enters view 10 through a view 3 TC and rejects view 9 after restart. The same TC carrying a view 10 PrepareQC raises its lock in view 10. With a view 11 PrepareQC it enters view 12. A standalone view 13 PrepareQC then takes it to view 14. It recovers the lock, rejects conflicting and skipped votes, finalizes the locked block and votes in both phases of view 14. The test rejects a damaged signature, a CommitQC in place of a PrepareQC, missing or conflicting bodies and stale entry. It retries both entry paths after directory sync failure. Fresh voter instances check recovery and reject a conflicting proposal, malformed body, invalid justify signature and wrong parent state root. In view 15 the fourth signer receives Decide during Vote collection without a PrepareQC. It rejects a conflicting body. A decision file directory sync failure suppresses publication of the bare Decide. Retrying with E17 publishes both formats and a fresh voter recovers the commit-domain lock. It then skips view 16 on a view 17 CommitQC without either local vote, retries after a journal directory sync failure and votes in both phases of view 18. It rejects a conflicting certified block and a certified block with the wrong parent state root. This is a local fixture test. The scripted peer holds no validator key.

## Verify an offline recording

Use a trusted genesis file and the expected final block hash. For the `requests` fixture below, run

```sh
D=../n42-ra/testdata/recorded
./build/n42-c verify-recording "$D/requests-genesis.json" "$D/requests.txt" 0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96
```

```json
{"blocks":7,"certificates":6,"transactions":7,"executionChecked":false}
```

The command accepts the recorded Profile 1 text format with type 2 and 4 transactions and empty access lists. It checks header links, seals, committee evidence, commit certificates, rewards and transaction commitments. A wrong tip, missing body data or malformed row produces a nonzero exit status. The `verify-recording` command skips transaction execution. Use the optional VM build below to execute trusted local recordings.

## Cross-client tests

From the repository root, run these commands with unused sibling paths. Existing checkouts at the same revisions also work.

```sh
git clone https://github.com/n42blockchain/n42-ra.git ../n42-ra
git -C ../n42-ra checkout --detach 9818fff5b3b38f9f2f554635b2d5657519564e51
git clone https://github.com/n42blockchain/N42-rs.git ../N42-rs
git -C ../N42-rs checkout --detach 3b74088129999936b14a06325e5e664a1fbfbaaa
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 4
ctest --test-dir build -V
```

CTest checks each sibling Git checkout against its reference revision. The checks cover the following cases.

| Area | Evidence |
| --- | --- |
| Peer status | Five byte-exact requests and five answers from `../n42-ra/testdata/status.txt` |
| Genesis | Three configuration digests, two recorded genesis hashes, 51 rejected JSON files |
| Scheduling | 282 cases for leader selection, epochs, timeout rotation, vote order and watermark merges |
| Headers | 29 cases across decoding, parent links, gas and time checks, BLS seals, commit certificates and body rewards |
| Execution results | 10 reference roots for rewards and receipts, three V10 transfer receipts, balances and gas exhaustion |
| State updates | Eight state roots and three roots across a 2,048-slot boundary, including replacements and deletions |
| Transactions | Envelope types 0, 1, 2 and 4, sender recovery, eight transaction roots and a 1,000-item trie |
| Pre-vote checks | 16 gas and fee cases plus 126 batch verdicts covering balances, nonces and authorization conflicts |
| Committee evidence | 11 reference roots covering pool growth, plus altered parent receipt roots |
| Recorded chains | 47 blocks, 45 commit certificates, 94 rewards and 174 transactions across two chains |

Run `ctest --test-dir build -R '^peer$' -V` for the status vectors and Unix socket-pair loopback. The test pairs a Noise initiator and responder, checks a wrong initiator pin, and exercises status, Identify and GossipSub on both sides. It also checks negotiation, a peer ahead of the local height, a different chain, refusal, a damaged checksum and truncation. A separate local harness used n42-ra's multistream listener, request decoder and response encoder over a socket pair. The CLI accepted height 42 and rejected a change to the last genesis byte. This was a protocol-module check only. A live sibling node connection remains unverified.

Run `ctest --test-dir build -R replay -V` to check the recorded chains. This test reconstructs headers and signed transactions from RPC rows. It checks links, signatures, fee rules and transaction roots. It also recomputes the B5 evidence root for each header using the genesis committee pool. The seed is public. This check confirms deterministic encoding and provides no proof of a vote. Commit certificates are verified separately. The default build reads post-genesis state roots from the recordings. Enable the VM tests below to recompute them.

The in-memory account map stores balances, nonces, code and storage. Its change set updates the state tree, including deleted accounts and cleared slots. Reversible batches can be undone in reverse order, including across twig boundaries. Persistent historical reads are pending. Pre-vote checks apply before a validator signs a proposal. Importing a certified block requires separate execution checks.

The first linked block must carry the genesis state root, gas used, receipt root, bloom and requests hash, with a zero evidence root. An application must supply trusted committee keys, linked ancestors, a clock and independently computed execution results. For live proposals, `proposal_header_ok` checks that the parent matches the supplied justify certificate, the header view is after the justify view and at most the proposal view, and the same leader owns both views. The caller must verify the proposal and justify signatures separately. Vote watermarks check the current view against previous votes, commits, timeouts and the restart floor. A signer must persist advances before signing. Before a deferred vote, `deferred_lock_ok` checks the current lock against the justify view or a linked ancestor path. These checks do not persist votes or establish full block validity.

### Hold pending transactions

`Pool` in `pool.hpp` keeps signed transactions for later blocks. Voting nodes create an in-memory pool at startup. Followers do not subscribe to transactions. Construct it with the chain ID and `PoolLimits{gas_limit}`. The other defaults follow n42-ra.

- `add(raw, state, base_fee)` checks the envelope, chain ID, signature, gas and lowest accepted prices. The sender must have no code and a balance covering its whole queue. A replacement for the same nonce must raise both the tip and the fee cap by 10%. A refusal returns its reason and changes nothing.
- One sender may hold 64 pending entries within 64 nonces. The pool holds 65,536 entries and about 256 MiB. When full it drops the highest nonce of the sender that owns the lowest-paying entry. Entries behind a nonce gap may use half of the pool.
- `pick(state, number, base_fee, gas, bytes)` returns the best tips first in nonce order, and earlier arrivals first at equal tips. It reads the state only for senders that the order reaches. The sum of declared gas stays within the limit, which bounds regular and state gas. The result passes the AM19 pre-vote rule. That rule forbids an address that both sends and has an authorization carried in the block, even a used one. Priority between the two rotates with the block number modulo 3, as in n42-ra, so tips alone cannot shut out either side.
- Call `advance(changed)` for final blocks only. It removes used nonces, entries that the balance no longer covers and all entries of a sender with code. Entries of a block that is not final stay, so they can be picked again if another branch replaces it.

Refusals that depend on the state or the pool cost one signature recovery each time. On `/n42/<fork digest>/transaction_v2/ssz_snappy`, peers send raw Snappy over a single EIP-2718 envelope or a `0x7e` marker and an RLP list of envelopes. The decoded limit is 256 KiB and the batch limit is 256 entries. The reader queues up to 1 MiB per peer and drops what comes beyond that. While no message waits, the node takes the transactions in steps of about 64 across peers, so votes go first. Each peer has a one-second allowance of 4,096 attempts, and the rest waits. After 16 transactions in a second that no honest peer relays (undecodable, for another chain or with a bad signature), all that waits from that peer is dropped. Only new additions go to other peers.

Selection uses the executed parent state even when the parent is only prepared. A failed execution of the selected transactions triggers an empty proposal. Only a final decision advances the pool. The pool starts empty on restart and can receive new announcements from peers.

Run `ctest --test-dir build -R '^pool$' -V` for the fixed cases and 6,000 seeded additions under tight limits, where each selection is checked with `check_inclusion`.

### Falcon-512 transactions

The `amsterdamTime` of a Profile 1 genesis is the time of the first Amsterdam block, in whole seconds from 0 to 2^53-1. A block follows Amsterdam when its own header time isn't before that time, and Osaka otherwise. Nothing else changes there: the header fields, the seals, the base fee and the system calls stay as they are. The pool judges a transaction by the time of the next slot, and an RPC call follows the block that it names. A leader drops a transaction from its pool when its own block follows Amsterdam and can't hold it any more. `shanghaiTime`, `cancunTime`, `pragueTime` and `osakaTime` must be equal and not after `amsterdamTime`. This client has no rules for a Profile 1 block before them: it logs the reason and neither executes, builds nor votes for one. The configuration digest has always held these times, so zeros keep the digest and the genesis hash. `amsterdam_time_test.hpp` covers the last slot before each time and the time itself.

A Profile 1 genesis can switch on transaction type `0x05`, signed with padded Falcon-512 instead of secp256k1. Set `pqTxBlock` in its `config` to the first block that may have such transactions, a whole number from 0 to 2^53-1. The configuration digest then has version byte 2 and ends with that number as eight bytes, big-endian. Without the key the type is refused everywhere and the digest does not change.

```
0x05 || RLP([chainId, nonce, tipCap, feeCap, gas, to, value, data, accessList, sigAlgo, pubKeyMode, publicKey, signature])
```

`sigAlgo` and `pubKeyMode` are 0, the key has 897 bytes and the signature 666. The signature covers the Keccak-256 hash of the same envelope without it. The sender is the last 20 bytes of the Keccak-256 hash of the key. Contract creation is not possible. Gas, fees and receipts are those of type 2. A block holds at most one such transaction for each 80,000 of its gas limit, so 375 or about 0.6 MB at 30 million, and is invalid with more. The leader leaves the rest in its pool and fills the block with other types. The node checks the signature of each transaction from RPC, gossip, blocks and replay. It never signs. `n42_getPQCapabilities` tells wallets whether the next block takes the type. `n42-c-eth` never does.

The pool, block reader and execution share up to 16,384 successful Falcon checks per process. Each slot holds the full Keccak-256 digest of the fixed-length public key, signature and signing hash. A different digest in the same slot forces a fresh check. Chain, activation, gas and account rules still apply on a cache hit. The binary block reader checks batches of eight or more Falcon transactions on up to eight threads, including the reader. Execution stays in block order.

The verdict on malformed keys and signatures is that of PQClean's `falcon-padded-512` at `0586a824`. `testdata/falcon512.json` has cases of each kind. Falcon's standard, FIPS 206, is a draft, and this makes no claim to conform to it. Votes and connections between nodes do not use Falcon.

### Answer JSON-RPC queries

`Rpc` in `rpc.hpp` answers JSON-RPC 2.0 text, single or batched, over final blocks. The VM build of `run` can serve HTTP and WebSocket requests on the same loopback port. The server is off by default. Put `--rpc-port PORT` before the Noise key and peer addresses. Use `--rpc-states N` directly after the port to keep up to N earlier states (1–4096, default 128). For an explorer, start with 1024.

```sh
./build/vm/n42-c run GENESIS DIRECTORY --follow forever --rpc-port 8545 --rpc-states 1024 --noise-key NOISE_PEM tcp:PORT noise:PUBLIC_KEY
```

The listener binds to `127.0.0.1`. Voting or following can start while RPC rebuilds its index in a separate copy of the state. Until the index catches up, requests return JSON-RPC error `-32000` with the message `not ready`. Retry after a delay.

The index alternates between `rpc-0.chk` and `rpc-1.chk` every 4,096 committed blocks. Startup uses the newest valid checkpoint that leaves at least one full window of history. Its state root must match the next committed header. If neither file qualifies, RPC replays from genesis. The voter uses its own `confirmed.chk`.

A follower serves queries without a transaction pool. A voter offers transactions from its pool to connected peers in up to 16 messages per peer per view. Each message carries at most 256 transactions and 256 KiB before compression. It keeps pending hashes for later views, up to the pool count limit. Relay is best effort. A transaction too large for a single gossip message stays local. For transaction traces use `debug_traceTransaction` with `callTracer`.

To use the library directly, supply your own transport. Call `add` with genesis or a trusted final block, then with each final block and its receipts once the accounts include it. Give each block its `undo(before, after)` from `accounts.hpp` as well, where `after` may be the working fork of `before`, to make the states before it available.

Set `lock` to a `StateLock` to call `answer` from several threads, and hold it to change the accounts or the pool and to call `add`. Each call of a request takes the lock anew. `eth_call`, `eth_estimateGas` and `eth_createAccessList` run the EVM without the lock and take it for each read of the state, which stays that of their block while others are added. When the undo data of that block goes meanwhile, they and the traces fail with error 4444. A change goes before all waiting queries.

On an Apple M1 Max, an `eth_getLogs` over 4,096 blocks that examined one million items and returned 10,000 logs held the lock for 46 ms. Traces also replay without it and copy each account that they touch under it, with all its slots. On an AMD server, a contract with 60,000 slots took 2 to 3 ms to copy and one with a million slots 50 to 70 ms, so that about 1.5 million slots would hold the lock for 100 ms. These measurements are examples, not upper bounds.

| Topic | Methods |
| --- | --- |
| Chain | `eth_chainId`, `net_version`, `web3_clientVersion`, `eth_blockNumber`, `eth_syncing`, `eth_gasPrice`, `eth_maxPriorityFeePerGas`, `eth_feeHistory` |
| Blocks | `eth_getBlockByNumber`, `eth_getBlockByHash`, `eth_getBlockReceipts`, `eth_getBlockTransactionCountByNumber`, `eth_getBlockTransactionCountByHash` |
| Transactions | `eth_getTransactionByHash`, `eth_getRawTransactionByHash`, `eth_getTransactionReceipt`, `eth_sendRawTransaction`, `n42_getPQCapabilities` |
| State | `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt` |
| Execution | `eth_call`, `eth_estimateGas`, `eth_createAccessList` |
| Traces | `debug_traceTransaction`, `debug_traceBlockByNumber`, `debug_traceBlockByHash` with the `callTracer` |
| Pool | `txpool_status`, `txpool_content` |
| Logs | `eth_getLogs` by range or block hash, address and topics; `eth_newFilter`, `eth_getFilterChanges`, `eth_uninstallFilter` |
| Subscriptions, by WebSocket | `eth_subscribe`, `eth_unsubscribe` |

- The tags `latest`, `safe`, `finalized` and `pending` all name the newest final block. `eth_getTransactionCount` with `pending` also counts pooled transactions.
- `eth_syncing` is always false, since the caller has not yet a way to say otherwise. `eth_feeHistory` covers at most 1,024 blocks and takes the gas used from the headers, as the base fee does.
- State and calls are available after the newest block and the 128 before it, as far as the blocks came with their undo data. Older heights return error 4444, as do blocks older than the newest 4,096. `RpcLimits::states` takes up to the number of kept blocks.
- `RpcLimits::memory` bounds the kept blocks and undo data to about 2 GiB together, and the oldest blocks leave first. With 4,096 full blocks of plain transfers, the undo data of 128, 1,024 and 4,096 heights took 0.07, 0.6 and 2.2 GiB in addition to 2.2 GiB for the blocks. Full blocks of calldata took 1.8 GiB, and of logs 3.6 MiB each.
- All of this is in memory. After a restart, blocks, receipts, logs and states start with the block given first, traces with the one after it, and filters are gone. A later block without undo data hides the states before it, but none after it.
- The `stateRoot`, `gasUsed`, `receiptsRoot`, `logsBloom` and `requestsHash` of a block are its Profile 1 header fields, which describe the parent's execution. Receipts describe the block itself.
- Block rewards stand in `withdrawals`, the coinbase before the faucet. `index` is twice the height plus the place in the block, so none repeats, and `amount` is in gwei without the rest. The header and the body keep their own form.
- `txpool_status` counts the whole pool. `txpool_content` lists at most the 1,000 transactions with the best tips and 4 MiB of them. `queued` are those behind a nonce gap.
- `eth_call` runs in the context of the named block with at most 30 million gas and pays nothing without a price. A revert returns error 3 with its data and, for `Error(string)`, its text. State overrides, block overrides, authorizations and blobs are refused. `eth_estimateGas` returns at most 1/64 of the gas cap above the least sufficient gas.
- `eth_createAccessList` runs the call until its list stays the same, then gives the list and the gas used with it. Sender, recipient, precompiles and contracts made by the call are named only with their slots. A call that fails still gets its list and gas, with an `error`.
- A trace replays its block from the state before it and compares each result with the receipt, so it needs the undo data of that block. It lets a change in between two transactions. It takes `onlyTopCall`, but no `withLog` and no other tracer. A call inside a static call is named `STATICCALL`, and one that lacks the balance or exceeds the depth is left out, since evmone does not make it. `gas` and `gasUsed` of inner calls include state gas. A trace of more than 16 MiB is refused.
- One request holds at most 100 calls and runs at most 240 million gas, where a call to a precompile and a replayed transaction count twice. Its log and fee queries look at most at one million blocks, receipts and logs together, where a transaction whose tip is asked for counts 16 times. One log query returns at most 10,000 logs.
- `eth_subscribe` takes `newHeads` and `logs` with an address and topics, at most 32 on one connection. Every block after the subscription is told once and in order, with its own hash as `eth_getBlockByNumber` gives it. Blocks are final, so no log is ever removed.
- A filter returns each log once, from the blocks added after its creation and within its `fromBlock` and `toBlock`. At most 256 filters are kept, and the one asked longest ago makes room for a new one. A filter whose next block is no longer kept returns error 4444. A refused query leaves the filter where it was.

`HttpServer` in `http.hpp` is the transport: `HttpServer server([&](std::string_view text) { return rpc.answer(text); }, 8545);`. It listens on 127.0.0.1 unless given another address.

- It takes `POST` with `Content-Type: application/json` only and sends no CORS header, so a web page can neither ask nor read. A `Host` that is a name must be listed in `HttpLimits::hosts`, by default only `localhost`.
- The defaults are 64 connections, 4 threads that answer, 8 KiB of header and 2 MiB of body. A whole request, with the wait for it, has 10 seconds and an answer 30. A slow caller loses its own connection and does not hold up the others. Connections above the bound are closed at once.
- With a function that makes an `HttpSession` as the last argument, it also takes WebSockets on the same port, and `eth_subscribe` works on them: `[&] { auto s = std::make_shared<RpcSession>(rpc); return HttpSession{[s](std::string_view text) { return s->answer(text); }, [s] { return s->news(); }}; }`. The `Rpc` must outlive the server.
- A WebSocket request that names an `Origin` is refused, so no web page can open one. A connection counts towards the 64. It is pinged when nothing was sent on it for 30 seconds, since the client of Blockscout 9.0.2 fails at any ping. It is dropped when it gives no sign of life for 30 seconds after a ping, takes longer to read a message or falls behind the kept blocks. It looks for new blocks five times a second.
- It has no authentication and no TLS. Put a proxy in front to serve other machines.

Run `ctest --test-dir build -R '^rpc$' -V`. The test replays 40 recorded blocks, sends their transactions through the pool before each block and checks every block, receipt and log query. The `http` and `trace` tests need no sibling repository.

### Restore the QMDB tree

Append the bytes from `encode_batch` for each final write set, starting with genesis. Each RLP batch holds sorted entries of the form `[key, value]` for a write or `[key]` for a deletion. Keep an empty batch for a block with no writes.

Pass the concatenated bytes and one trusted root per batch to `restore_tree`. It verifies every intermediate root and rejects incomplete batches, duplicate or unordered keys, and trailing data. The account test restores after four batches and continues through all eight reference roots.

For an execution checkpoint, use `save_checkpoint(path, journal, roots, accounts)` with one writer per path. It validates the snapshot, writes the account JSON and binary journal to one temporary file in the destination directory, syncs it, renames it and syncs the directory. If the directory sync fails, the new file may already be visible. Use `load_checkpoint(path, roots)` with independently trusted roots to recover the tree, accounts and journal.

The six VM suites reload from disk and continue where blocks remain. A separate test forces a short write in a child process and verifies that the previous checkpoint survives. These are whole-file checkpoints. They do not persist consensus votes or test power loss.

## Ethereum header checks

The execution layer checks canonical RLP fields for a caller-selected header format from Frontier through Prague. Tests reconstruct Mainnet, Sepolia and Holesky genesis headers using the supplied state roots. Holesky matches [Geth v1.15.11](https://github.com/ethereum/go-ethereum/blob/v1.15.11/params/config.go#L29). Using the N42-rs payload fixtures, the test rebuilds transaction and withdrawal roots and verifies one Shanghai and five Prague block hashes. It rejects nonempty ommers, nonzero difficulty and nonzero nonces for these formats. Four consecutive Prague links exercise parent hash, height, timestamp, gas bounds and base fee checks. The link check assumes the same fork and does not validate blob fees. The optional `eth_cancun` test checks Gnosis Deneb block 33,081,545. It reconstructs the header from nine transactions, eight withdrawals and the parent beacon root.

For this extra test, place [N42-gov5 at 368a569d1](https://github.com/n42blockchain/N42-gov5/tree/368a569d1c6b4988314b1deafeb553bbcf1aa173) in `../N42-gov5` and rerun CMake. The fourth reference is [n42-26 at 9bf8c5db](https://github.com/n42blockchain/n42-26/tree/9bf8c5db3eda720f10882ee755684ad4a7760b81) in `../n42-26`. Run `ctest --test-dir build -R ^reference_ --output-on-failure` to check the revisions.

The consensus layer encodes and decodes the 112-byte SSZ `BeaconBlockHeader` and the 208-byte `SignedBeaconBlockHeader`. It verifies the decoded signature over the message signing root. Tests reject truncated and oversized headers. Three cases check SSZ roots, proposer domains and signing roots against fastssz and N42-gov5. The verifier accepts a Go blst test signature and rejects a changed slot, wrong fork domain, altered signature and truncated inputs. Callers must supply the trusted proposer key, fork version and genesis validators root from beacon state. The withdrawal list test uses the Ethereum SSZ limit of 16, including a case with eight entries from the Gnosis fixture. It checks Ethereum encoding of those entries. Fork choice and Ethereum block execution are pending.

## Ethereum execution client

`n42-c-eth` is a separate program, built with the VM. It runs an Ethereum network from any fork on, under a consensus client after the merge:

```sh
openssl rand -hex 32 > jwt.hex
n42-c-eth genesis.json jwt.hex 127.0.0.1 8551 8545
```

The genesis file has go-ethereum's layout. It names each fork of the network, from `homesteadBlock` to `amsterdamTime`, with `mergeNetsplitBlock` as the first block of proof of stake. A `terminalTotalDifficulty` of 0 in its place means proof of stake from the start. The last ones may be missing, but none in between. A network that starts at Amsterdam needs only `amsterdamTime`. `blobSchedule` is needed from Cancun on. The files of N42 chains are refused, and `n42-c` refuses Ethereum's. The first port takes the Engine API and needs the JWT secret. Files of encoded blocks can follow the ports. The program imports them before it opens the ports, and leaves out the rest of a file after a block that it refuses. The second takes `eth_` queries and transactions without a token, single or up to 100 in a batch, whose answers may come in another order. They cover blocks, headers, ommers (as hashes and counts), transactions, receipts, logs, accounts, storage, fees, the pool, `eth_config` and `debug_getRaw*`. `eth_call`, `eth_estimateGas` and `eth_createAccessList` follow the rules of the fork of the block they name, among the newest 129 ones, and `eth_getProof` gives proofs for any block. `debug_traceTransaction`, `debug_traceBlockByNumber`, `debug_traceBlockByHash` and `debug_traceCall` give the instructions, or with `callTracer` the calls. `debug_traceCall` takes state overrides, not block overrides. `eth_simulateV1` builds up to 256 blocks of calls after any known block, with 50,000,000 gas and 16 MiB of output in all. `traceTransfers` needs Amsterdam, whose own logs show the transfers. Simulated blocks before the merge keep the difficulty of the block they follow and have no ommers. Subscriptions are not available. `depositContractAddress` in the genesis file replaces Ethereum's deposit contract.

Each call of the Engine API has the version that belongs to the fork of the block: payloads from V1 for Paris to V5 for Amsterdam, `getPayload` to V6. Another version gets error -38005. Blocks from before the merge come only from files. They run under the rules of their fork, with every root checked, but neither the seal of proof of work nor the ancestry of ommers is. The EVM has no revision for Constantinople and uses Petersburg, so a block that depends on EIP-1283 is refused. The transfers of the DAO fork and the later delays of the difficulty between forks are missing too. The `eth_history` test imports the chain of `../execution-apis` at `074c220c`, which goes through every fork. It also sends the requests in that repository and compares the answers as Hive's `rpc-compat` does, but for the schema and the scripts. That is not a run of Hive.

`eth_sendRawTransaction` takes a blob transaction only with its blobs, at most six, and checks their proofs: one for each cell from Osaka on (EIP-7594), one for each blob before (EIP-4844). The pool keeps up to 1,024 such transactions with their blobs in memory. `engine_getPayload` returns the blobs of the block it built, and `engine_getBlobsV1` to `V3` those in the pool. `engine_getBlobsV4`, which is optional, is missing. `engine_getPayloadBodiesByHash` and `ByRange` give up to 1,024 bodies, the V2 without the access lists, which the node does not keep. `n42-c` refuses blob transactions.

`--p2p=PORT` after the ports connects the node to other Ethereum clients over devp2p, that is RLPx with `eth/69` on IPv4. The node prints its `enode` address and gets a new key at each start. It serves headers and bodies, and shares the transactions of the pool, with their blobs: it announces each new one, and asks a peer for those that it lacks, up to 4,096 waiting ones. When the consensus client asks for a head that the node lacks, or whose ancestors it lacks, it fetches the missing blocks from a peer and checks each body against its header before it runs the block. Then the head moves there, unless the consensus client has chosen another one since. It ignores blocks that peers announce, drops a peer that sends wrong blobs, and serves no receipts. It takes at most 16 peers, 12 of them from outside, and messages of up to 10 MiB. There is no discovery: `admin_addPeer` on the Engine API port connects to a peer once. `--open-admin` allows it on the second port as well, for test networks, where anyone who reaches that port can then make the node connect to any address. It also opens `testing_buildBlockV1` and `testing_commitBlockV1`, which make blocks of given transactions and move the head.

The program stores nothing on disk. All blocks are in memory and are gone when it stops. It keeps the full states of genesis and of 16 blocks, and makes the others again from the changes of each block.

A public network needs more: a database on disk, discovery of peers, a way to the head without a consensus client that knows it, gossip of blocks and transactions, and checks of proof of work. Blocks stay in memory for ever. Each block of `eth_simulateV1`, also an empty one, hashes the whole state, and nothing counts that work. A peer that asks for headers by number makes the node walk back from the head under the lock of the engine, and one slow peer can hold the only turn to fetch for up to 15 seconds an answer.

## Optional Amsterdam VM replay

The VM uses evmone for Amsterdam instruction dispatch. The host supplies the transaction origin, effective gas price, block context and the recent block hashes from the parent and the EIP-2935 history contract. Profile 1 has no blobs and uses a blob base fee of one. An account keeps the hash of its code, so a cold access does not hash the code again. `ecrecover` runs on libsecp256k1 through evmone's own adapter. The `ecrecover` test compares it with evmone's implementation on 5,000 random and edge inputs. Run `build/precompile_test --ecrecover COUNT SEED` for more. Each contract is analyzed for jump destinations once per transaction, not in every call. The `vm_analysis` test compares the results with plain evmone. The `vm_chain` test includes a 37-byte constructor that returns the current block number as runtime code.

The VM build compiles the state transition, journaled host and precompile dispatcher from the evmone source tree, links its full precompile archive and fetches SHA-256 pinned intx v0.16.0.

Build [evmone v0.26.0](https://github.com/ipsilon/evmone/tree/ec946179872b3b9827b855e52b0840c4ea4cb165) separately with CMake 3.25+ and Ninja. Keeping the VM build separate avoids mixing its dependency versions with the node libraries.

```sh
D=$(mktemp -d)
git clone --depth 1 --branch v0.26.0 https://github.com/ipsilon/evmone.git "$D/src"
HUNTER_ROOT="$D/hunter" cmake -G Ninja -S "$D/src" -B "$D/build" -DEVMONE_TOOLS=OFF -DBUILD_SHARED_LIBS=OFF
cmake --build "$D/build" --target evmone --parallel 4
cmake -S . -B build/vm -DCMAKE_BUILD_TYPE=Release -DN42_EVMONE_SOURCE="$D/src" -DN42_EVMONE_BUILD="$D/build"
cmake --build build/vm --parallel 4
ctest --test-dir build/vm --output-on-failure
```

Run the VM only on trusted local fixtures. By default it processes blocks as they arrive, before the final head check.

```sh
D=../n42-ra/testdata/recorded
./build/vm/n42-c execute-recording "$D/requests-genesis.json" "$D/requests.txt" 0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96
```

```json
{"blocks":7,"certificates":6,"transactions":7,"checkedBlocks":6,"checkedTransactions":3,"unconfirmedTipTransactions":4}
```

To export a checkpoint, append a destination path after the trusted head hash, for example `"$D_OUT/requests.chk"` with `D_OUT` set to a writable output directory. The JSON output stays the same. The command saves only after the recording, expected head and tip execution pass. A validation failure leaves the destination untouched. A save error returns a nonzero status. The directory sync caveat above applies.

For `requests`, the checkpoint contains genesis and blocks 1–6. The replay test reloads it with the seven state roots from headers 1–7 in order. Block 7 has no child to confirm its results. The file does not store the trusted head hash. Keep the verified headers for recovery.

### Save each confirmed height

Use an empty directory dedicated to one recording and one writer.

```sh
D_OUT=$(mktemp -d)
./build/vm/n42-c checkpoint-recording "$D/requests-genesis.json" "$D/requests.txt" 0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96 "$D_OUT"
```

This command buffers the full recording in memory and verifies it against the trusted head before writing anything. It replays the same bytes and saves each block after checking its execution against the child header. For `requests`, it writes `1.chk` through `6.chk` and prints the same JSON as `execute-recording`. The unconfirmed tip is never saved.

After successful replay, both forms of `checkpoint-recording` atomically replace `headers.txt` with the verified `block` rows through the last confirmed height. This file and the checkpoints are published separately. A failure may leave newer checkpoints than the header file. Run again with the full recording and `auto` to rebuild the file from a valid checkpoint.

Each `.chk` file contains a full account snapshot and the journal from genesis. Disk usage can grow quadratically. Existing files with matching names are replaced individually. A later execution or write failure stops replay and leaves earlier checkpoints available for `resume-recording`. The replay test forces a write failure at height 6 and resumes from `5.chk`.

### Resume an offline recording

Use a checkpoint from a previously verified execution of the same chain. Supply its last confirmed block height in decimal (0 for genesis), the full recording from block 1 and the trusted hash of the new tip. For example, using the height 5 checkpoint above, run

```sh
./build/vm/n42-c resume-recording "$D/requests-genesis.json" "$D/requests.txt" 0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96 "$D_OUT/5.chk" 5 "$D_OUT/height6.chk"
```

```json
{"blocks":7,"certificates":6,"transactions":7,"resumedHeight":5,"checkedBlocks":1,"checkedTransactions":1,"unconfirmedTipTransactions":4}
```

The command verifies the full recording and checks the checkpoint journal and accounts against the parent state roots in headers 1 through height + 1. It skips VM execution through the saved height, so it does not recompute earlier receipts, gas or requests. Only newly executed blocks with a child count toward `checkedBlocks` and `checkedTransactions`. The height must be below the tip. The same export rules apply. The replay test compares the output byte for byte with a full replay.

To select the highest valid checkpoint from the directory created by `checkpoint-recording`, run

```sh
./build/vm/n42-c resume-recording "$D/requests-genesis.json" "$D/requests.txt" 0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96 "$D_OUT" auto "$D_OUT/recovered.chk"
```

```json
{"blocks":7,"certificates":6,"transactions":7,"resumedHeight":6,"checkedBlocks":0,"checkedTransactions":0,"unconfirmedTipTransactions":4}
```

Automatic recovery buffers the full recording in memory and verifies the trusted head before checking files. It tries regular files named `HEIGHT.chk` from the last confirmed height down to 1, skipping missing files, symlinks and invalid snapshots. If none pass, it exits with an error and leaves the output untouched. It replays the buffered recording from the selected state and does not repair skipped files. The test truncates `6.chk`, then corrupts `5.chk`. Recovery from heights 5 and 4 produces the same checkpoint bytes as full execution.

For read-only replay, omit the output path after the height or `auto`. With the directory above, this prints the same height 6 report without writing checkpoints or headers.

```sh
./build/vm/n42-c resume-recording "$D/requests-genesis.json" "$D/requests.txt" 0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96 "$D_OUT" auto
```

If no checkpoint passes for any confirmed height, read-only `auto` exits with an error and prints no JSON. Restore a verified checkpoint from the same chain and resend the full recording from block 1. The VM test damages all six checkpoints, restores only `3.chk` and retries through a pipe. The report matches explicit height 3 with export. Neither attempt changes the cache.

At an explicit height, read-only `resume-recording` reports `Cannot verify execution checkpoint at height 3` if it cannot load or validate the height 3 checkpoint. The VM test substitutes a valid `contracts` checkpoint at that height while the other five files remain damaged. Both explicit height 3 and `auto` reject it for `requests` and succeed after restoring the original file. The check uses the recorded state roots. It cannot distinguish chains with identical root histories.

The VM test uses `requests` headers through height 6 and damaged checkpoints at 5 and 4. It tests both a `contracts` snapshot at 6 and a missing `6.chk`. Given only block 7, read-only `resume-suffix` with `auto` or explicit height 6 reports `Cannot verify execution checkpoint at height 6` and prints no JSON. In directory mode the error also suggests retrying with `resume-recording` from block 1 using `auto`. The suffix lacks blocks 4–6, so it cannot resume from height 3.

To retry without changing the cache, pipe the full recording from block 1 into `resume-recording` with `auto`. In both cases, read-only replay and replay with export fall back to height 3 and match the explicit height 3 report. The cache stays unchanged throughout. The exported height 6 checkpoint matches full replay byte for byte.

Read-only replay still requires the full recording and trusted head. It leaves damaged checkpoints untouched. Both forms of `resume-recording` accept `-` for standard input. To export the last confirmed checkpoint without updating the source directory, use a separate output path.

```sh
EXPORT_DIR=$(mktemp -d)
cat "$D/requests.txt" |
  ./build/vm/n42-c resume-recording "$D/requests-genesis.json" - 0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96 "$D_OUT" auto "$EXPORT_DIR/recovered.chk"
```

Send the full recording from block 1 and close the pipe. An explicit height streams the input. Automatic recovery buffers it. Neither mode publishes the export until input ends cleanly and verification succeeds.

On a standard input read error, `resume-recording` reports `Retry the full recording from block 1`. A clean close with a missing final reward row fails verification. In either case, rerun the command with the entire recording. The VM test checks both failures without an export path at height 3 and with `auto`. Neither failure prints a success report. A complete retry matches the export report byte for byte. The cache stays unchanged after each attempt.

To continue writing checkpoints in the same directory after an interruption, append `auto` to `checkpoint-recording`. For example, if `5.chk` is valid and `6.chk` is missing, run

```sh
./build/vm/n42-c checkpoint-recording "$D/requests-genesis.json" "$D/requests.txt" 0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96 "$D_OUT" auto
```

This prints the same JSON as the height 5 resume example and writes `6.chk`. The command uses the same automatic selection rules and replaces missing or damaged checkpoints only above the selected height, through the last confirmed block. It leaves earlier gaps untouched. The replay test forces a write failure at height 6 after rebuilding height 5, then retries from height 5 and compares both files with full replay.

If no confirmed checkpoint passes, `checkpoint-recording` with `auto` exits without writing files or printing JSON. It reports `Retry checkpoint-recording from block 1 without auto to rebuild from genesis`. Resend the full recording with the same trusted head. The VM test damages all six `requests` checkpoints and `headers.txt`, checks that the failed attempt leaves them unchanged, then rebuilds all seven files byte for byte against a clean replay.

If a checkpoint write fails after height 1, the command suggests retrying with `auto`. Fix the storage error and resend the full recording from block 1 with the same trusted head. The VM test limits file size to one byte less than `4.chk` during a genesis rebuild. Only checkpoints 1–3 are replaced. The retry resumes at 3 and reproduces all seven files byte for byte. This tests a short write, not power loss.

If the directory sync fails after replacing even the first checkpoint, the command exits with an error and suggests the same `auto` retry. The VM test forces this failure during a genesis rebuild with all seven files damaged. With the new `1.chk` visible, replay resumes at 1. With the old file restored, `auto` leaves the cache unchanged and directs the caller to rebuild without `auto`. Both recovery paths reproduce all seven files byte for byte. The test models both rename outcomes without simulating a crash.

The VM test also interrupts an `auto` repair after it replaces `4.chk` but fails to sync the directory. Checkpoints 1–3 are valid. Checkpoints 5–6 and the headers remain damaged. Resending the full recording with `auto` resumes at 4 if the new file survives or at 3 if the old damaged file returns. The retries check two and three confirmed blocks respectively. Both restore all seven files byte for byte against clean replay.

If writing `headers.txt` fails before rename, `checkpoint-recording` prints no JSON. Any old headers stay in place. On a first write, the file remains absent. With at least one confirmed block, fix the storage error and resend the full recording from block 1 with `auto`. Recovery does not require cached headers.

The VM test sets the file size limit one byte below the new header file size. Both a fresh replay and a repair with headers through height 4 leave six valid checkpoints. In both cases the retry resumes at 6, checks zero additional confirmed blocks and produces all seven files byte for byte as in a clean replay. This tests a short write, not power loss.

If the directory sync fails after replacing `headers.txt`, `checkpoint-recording` exits without printing JSON. When at least one block is confirmed, it suggests resending the full recording from block 1 with `auto` after fixing the storage error. The VM test starts with either an empty directory or headers through height 4. It checks recovery with the new headers through 6 still visible, then models a lost rename by removing the first header file or restoring the old one. In all four cases, `auto` verifies `6.chk`, resumes at 6 and republishes the headers without checking any additional confirmed blocks. The six checkpoints and `headers.txt` match clean replay byte for byte.

The VM test also truncates `6.chk` to one byte after the directory sync fails in each of these four cases. Piping the full recording into read-only `resume-recording` with `auto` resumes at 5 and rechecks block 6, even when the restored `headers.txt` ends at 4. The report matches the height 5 export, and the cache keeps the same files and bytes. A subsequent `checkpoint-recording` retry with `auto` restores all seven files byte for byte. The test models file outcomes without simulating power loss.

With the old headers through 4 restored, the test also appends invalid bytes to `5.chk` and truncates `6.chk`. In read-only `auto` mode, both `resume-recording` with the full recording and `resume-suffix` with only blocks 5–7 resume at 4 and recheck blocks 5 and 6. Neither changes the cache or creates an export. Both reports match the height 4 export byte for byte because blocks 1–4 of `requests` contain no transactions. Starting from the same damaged cache, the test runs two independent repairs with `auto`. It sends the full recording to `checkpoint-recording` and only blocks 5–7 to `checkpoint-suffix`. Both produce the height 4 report and restore all six checkpoints and `headers.txt` byte for byte against clean replay.

Before the suffix repair, the test closes the pipe without the final reward row of block 7. `checkpoint-suffix` exits with status 1, prints no JSON and leaves all seven files unchanged. Its message `Suffix must start at block 5` gives the retry point even when the first block was correct. Resend blocks 5–7 in full.

Both forms of `checkpoint-recording` accept `-` for the full recording on standard input. To recover after a failed suffix replay, send all blocks starting at 1 and close the pipe.

```sh
cat "$D/requests.txt" |
  ./build/vm/n42-c checkpoint-recording "$D/requests-genesis.json" - 0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96 "$D_OUT" auto
```

The command buffers the entire input before verification. A read error leaves the directory unchanged. The VM test starts with headers through 4 and damaged checkpoints 4–6. With `auto`, both `checkpoint-recording` and `resume-recording` reject a pipe read error, a wrong expected head and a missing final reward row. The test compares every cache file and the existing export byte for byte after each rejection. On retry, `resume-recording` with `auto` or explicit height 3 exports the same checkpoint as full replay without changing the cache. Retrying `checkpoint-recording` with `auto` rebuilds checkpoints 4–6 and `headers.txt` byte for byte. If only checkpoint 4 is damaged and 6 is valid, `auto` resumes at 6 and leaves 4 damaged. Omit `auto` to rebuild every confirmed height.

### Resume without earlier block bodies

Use `resume-suffix` with a trusted checkpoint and an explicit height H below the tip. Keep only the `block` rows for heights 1 through H, followed by complete rows from H + 1 onward. For example, using the same checkpoint directory, run

```sh
awk '$1 == "block" { ++n } n > 5 || $1 == "block"' "$D/requests.txt" > "$D_OUT/suffix.txt"
./build/vm/n42-c resume-suffix "$D/requests-genesis.json" "$D_OUT/suffix.txt" 0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96 "$D_OUT/5.chk" 5 "$D_OUT/height6.chk"
```

```json
{"blocks":7,"certificates":6,"transactions":5,"resumedHeight":5,"checkedBlocks":1,"checkedTransactions":1,"unconfirmedTipTransactions":4}
```

All headers are still required for ancestry and checkpoint root checks. The command verifies the header chain, certificates and expected head. It rejects transaction and reward rows through H and relies on prior verification of those bodies and their execution. Only transactions after H count toward `transactions`. The replay test compares the exported checkpoint byte for byte with full execution.

To supply only complete blocks from H + 1 onward, pass the checkpoint directory in place of the checkpoint file. This example produces the same JSON as above.

```sh
awk '$1 == "block" { ++n } n > 5' "$D/requests.txt" > "$D_OUT/tail.txt"
./build/vm/n42-c resume-suffix "$D/requests-genesis.json" "$D_OUT/tail.txt" 0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96 "$D_OUT" 5 "$D_OUT/height6.chk"
```

In directory mode, `resume-suffix` buffers the first H lines of `headers.txt`, then reads the suffix line by line from the file or pipe. It rechecks the combined chain against the trusted head and loads `H.chk` against the parent state roots. It ignores later cached headers. To export a single checkpoint, use a separate output path.

For read-only replay, omit the output path from any `resume-suffix` command. With the directory above, run

```sh
./build/vm/n42-c resume-suffix "$D/requests-genesis.json" "$D_OUT/tail.txt" 0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96 "$D_OUT" 5
```

Both explicit heights and `auto` run the same checks and print the same JSON as replay with export. No checkpoint or header file is written. Block 7 still lacks a child header to confirm its execution.

Read-only `resume-suffix` reports `Cannot open headers.txt` for a missing file and `Missing checkpoint headers` for an empty file or fewer rows than the requested height. With `auto`, a shorter nonempty file sets a lower height. A partial final row still counts toward the height. If a cached row fails verification, both explicit heights and `auto` report its position, for example `Cannot verify headers.txt at height 6`. If the decoded header passes its hash check but has the wrong block number, the error also gives that number. Swapping rows 5 and 6 produces `Cannot verify headers.txt at height 5: found block 6`. Repeating row 5 in place of row 6 produces `Cannot verify headers.txt at height 6: found block 5`. This identifies the first failed check. It does not prove which file is wrong. If the cached rows pass but the suffix fails, `auto` still suggests the starting block based on the row count.

For these failures at a positive height or with `auto`, retry with `resume-recording` from block 1 using `auto` and the same trusted head. The VM test sends block 7 alone with both ordering errors above, missing or empty headers, five complete rows, a partial sixth row, or six complete rows with a changed first block hash. Both explicit height 6 and `auto` fail without printing JSON. In each case, piping the full recording resumes at height 6 and matches the export report. Read-only replay leaves the cache unchanged.

For `resume-suffix`, use `-` as the recording path to read from standard input. This read-only example produces the same JSON without creating `tail.txt`.

```sh
awk '$1 == "block" { ++n } n > 5' "$D/requests.txt" |
  ./build/vm/n42-c resume-suffix "$D/requests-genesis.json" - 0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96 "$D_OUT" 5
```

To export the last confirmed state from the pipe, append a separate output path after the height. The command writes one checkpoint after a clean end of input and successful verification. It does not advance the cache. The VM test streams blocks 5–7 from a height 4 checkpoint. A read error leaves an existing output untouched. Resending the whole suffix and closing the pipe produces a height 6 checkpoint identical byte for byte to full replay.

The input format still depends on the checkpoint argument. With a checkpoint file, include the first H header rows. With a directory, send only the tail and use an explicit height or `auto`. A malformed block header can fail as soon as its row arrives, even while the pipe is open. Close the pipe to finish verification. A truncated chain fails the expected head or body checks.

A standard input read error, including `EAGAIN` on a nonblocking pipe, stops replay without a success report even if the last block is complete. To retry, rerun the command with the entire suffix from H + 1 for directory mode. The VM replay test sends the same suffix in batches, first with the writer open and then with a clean close. It checks that the retry matches the file replay report and leaves the checkpoint and header history unchanged.

The verifier still retains decoded headers and VM state. This is offline replay of one trusted recording, without network sync.

If the cache ends at height 5, the following command produces the same JSON and checkpoint as the explicit height example. It reads the cache without updating it.

```sh
EXPORT_DIR=$(mktemp -d)
./build/vm/n42-c resume-suffix "$D/requests-genesis.json" "$D_OUT/tail.txt" 0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96 "$D_OUT" auto "$EXPORT_DIR/height6.chk"
```

With `auto`, the directory must contain a nonempty `headers.txt`. Its row count sets H. The suffix must start at H + 1 and `H.chk` must pass verification. There is no fallback to earlier checkpoints. If the cache already includes header 6, use explicit height 5 for this tail.

### Extend a checkpoint directory from a suffix

Use `checkpoint-suffix` with a single writer when `headers.txt` ends exactly at height H and `H.chk` is valid. Include the previous unconfirmed tip as the first complete block (H + 1). For a directory confirmed through height 5, use the tail above.

```sh
./build/vm/n42-c checkpoint-suffix "$D/requests-genesis.json" "$D_OUT/tail.txt" 0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96 "$D_OUT" 5
```

To read from standard input, replace the tail path with `-`. For example, starting from the same height 5 directory, run

```sh
awk '$1 == "block" { ++n } n > 5' "$D/requests.txt" |
  ./build/vm/n42-c checkpoint-suffix "$D/requests-genesis.json" - 0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96 "$D_OUT" auto
```

The command buffers the entire suffix in memory. Close the pipe to finish input. A read error leaves checkpoints and headers untouched even if all blocks arrived. Resend the entire suffix to retry.

If `headers.txt` is missing, empty or shorter than the requested height, `checkpoint-suffix` suggests replaying the full recording with `checkpoint-recording` and `auto`. With `auto`, a nonempty file of complete rows sets the resume height even if newer checkpoints exist.

If a cached header fails verification, `checkpoint-suffix` reports its row and, for a block number mismatch, the decoded height. Resending the suffix cannot repair that row. Pipe the full recording from block 1 into `checkpoint-recording` with `auto` and the same trusted head. This requires a valid confirmed checkpoint. The VM test covers a missing file, an empty file, a partial sixth row, swapped rows 5 and 6, and a duplicate of row 5 in place of row 6. Both explicit height 6 and `auto` reject block 7 without changing any files. Full replay with `auto` restores `headers.txt` byte for byte and leaves all six checkpoints unchanged.

The command prints the same JSON as `resume-suffix`. It rejects a longer history to prevent truncation. It verifies the buffered chain and trusted head before writing, saves each newly confirmed execution checkpoint and replaces `headers.txt` only after successful replay. Here it adds `6.chk` and header 6. A directory already confirmed through 6 will reject this example. If a checkpoint write fails, the error reports the failed height and the first block to resend. Fix the write error and resend the entire suffix from H + 1. The VM test pipes blocks 5–7 into a cache confirmed through height 4 and forces the save of `6.chk` to fail. Although `5.chk` was saved, `headers.txt` still ends at 4. After damaging `5.chk`, the test retries with `auto` and compares both new checkpoints and the header file byte for byte with full replay.

If the directory sync fails after renaming a checkpoint, the CLI reports that the file was replaced and exits without a success report. The new checkpoint is visible but may not survive a crash. The header history still ends at H. After fixing the storage error, retry with `auto` from H + 1. If the combined recording fails verification, `checkpoint-suffix` reports the required first block based on the cached header count. The VM test forces this sync failure for `6.chk` while the history still ends at 4. Retrying with only blocks 6–7 fails with `Suffix must start at block 5` and leaves the headers and checkpoints unchanged. The test then damages `6.chk`. Resending blocks 5–7 restores both checkpoints and the history byte for byte against full replay.

If saving `headers.txt` fails before rename, the CLI reports the original height H and the first block to resend. Check the file first. Resend from H + 1 only if it still ends at H. The VM test limits the child process's file size so both checkpoints fit but the header write fails before rename. Retrying with `auto` resumes at 4 despite the two newer checkpoints and matches full replay byte for byte.

If the directory sync fails after renaming `headers.txt`, the command exits with an error and no success report. The new headers are visible, but the rename may not survive a crash. Check the file again after fixing the storage error. When the confirmed height advances, the error lists both possible heights and the first block to resend with `auto` for each. For the new history, resend the unconfirmed tip. For the old history, resend from H + 1. The VM test uses a separate test executable that passes an invalid descriptor to the directory sync after replacing `headers.txt`. It checks that headers through 6 and both new checkpoints match full replay. With this history, both read-only `resume-suffix` and `checkpoint-suffix` in `auto` mode reject blocks 6–7 with `Suffix must start at block 7` and leave the cache unchanged. Resending only block 7 with `checkpoint-suffix` republishes the history. The test also restores the old headers through 4 while keeping both newer checkpoints. Given blocks 5–7, both commands resume at 4. Read-only replay leaves the old history intact, and writing replay reproduces the full replay files byte for byte. This models both file outcomes without simulating power loss.

You can replace the final `5` with `auto` to infer H from the number of rows in a nonempty `headers.txt`. The command rechecks the combined chain against the trusted head and requires a valid checkpoint at exactly H. It ignores newer checkpoint files when choosing H. It cannot fall back to an earlier checkpoint because the suffix lacks the intervening bodies.

If `checkpoint-suffix` cannot load or verify `H.chk`, both an explicit height and `auto` report the failed height. Retry with `checkpoint-recording` from block 1 using `auto` and the same trusted head. If no confirmed checkpoint passes, omit `auto` to rebuild from genesis.

The VM test sends block 7 with a missing `6.chk` or a `contracts` checkpoint in its place. Both height 6 and `auto` reject the suffix without changing the cache. With checkpoints 4 and 5 also damaged and `6.chk` missing, full replay with `auto` resumes at 3 and restores checkpoints 4–6 and the headers byte for byte.

A separate case restores the old headers through height 4, corrupts `4.chk` and resends blocks 5–7. Both suffix commands in `auto` mode exit with `Cannot verify execution checkpoint at height 4`, print no success report and leave the headers and checkpoints 4–6 unchanged.

### VM test coverage

The six execution suites (`state`, `logs`, `edges`, `requests`, `plain`, `jumps`) cover 30 blocks and 211 transactions. They check each state root and all supplied receipt roots, transaction results, gas totals and request hashes. Tests also reject a malformed transaction and a wrong deferred state root, then retry from the original state.

The replay test executes 174 transactions across two recorded chains. Profile 1 carries execution results in the next header. For 45 parent blocks (165 transactions), the test compares the QMDB root, receipt root, log bloom, gas used and requests hash with that header. The two final blocks have nine transactions and no child header to verify their results.

The voter passes Profile 1 transaction types 0, 1, 2 and 4 to the Amsterdam state transition for contract execution. The host reads accounts on demand. Nested calls roll back journal entries, and only the resulting changes are applied to the block. Failed execution produces a failed receipt. Invalid transactions still reject the block.

The VM test runs SLOTNUM and SSTORE with EVMC ABI 19. It checks the returned slot, storage write and separate regular and state gas charges.

### Amsterdam execution-spec tests

Run `sh spec.sh build/vm` from the repository root with a configured VM build. This fetches the SHA-256 checked Ethereum `tests@v21.0.3` archive into the build directory. The optional adapter uses evmone's Ethereum header and Merkle Patricia trie test utilities with the same `n42_state` library as the voter. It does not test Profile 1 decoding, QMDB or consensus. The shared replay tests cover the N42 integration.

On macOS, 16,907 state tests passed. Of 26,417 blockchain tests, 26,413 passed and four were skipped. The input contains 27,066 valid and 5,755 invalid blocks. The loader cannot read four malformed blob blocks without `rlp_decoded` (one contract creation and three full-blob cases). The adapter prints each skipped test and reason.

Run `sh spec.sh build/vm --native` to replay every network of the same archive, from Frontier to Amsterdam, through N42. The runs of the networks go side by side. Blockchain cases import each block from its RLP bytes with `import_eth_block`, which starts from the fixture's genesis. It checks the header against the parent, the blob gas, withdrawals and every root and hash in the header, including the Merkle Patricia state root and the block access list. A refused block must leave the state unchanged, and the reason must match a rule that the fixture names. `EthRules` has a row per fork with what changes about blocks. evmone has the instructions, gas and transaction limits of each. State cases compare the logs hash, the full post-state and the reason of a refusal. Transaction cases compare whether the encoding and the signature are valid, the sender and the hash.

Engine cases send the `engine_newPayload` and `engine_forkchoiceUpdated` calls of their fork as JSON text to `EthEngine`. They compare the status or error code, the latest valid hash of valid payloads, the reason of a refusal, and the last block and its state. The reorg cases also follow the canonical chain, the safe and finalized blocks, account states, receipts, logs and the status of transactions. `EthEngine` takes the payloads of every fork from Paris on. It builds a payload when `engine_getPayloadV6` first asks for it, from the pool that `eth_sendRawTransaction` fills. The pool takes no legacy transactions without a chain id. The `eth_` queries for blocks, accounts, transactions, receipts and logs answer over the chain of the head. These runs are in process and are not Hive results.

Hive runs `n42-c-eth` as a client, at Hive commit `28abc34d`. These groups ran whole at `38d7b67`. `ethereum/engine` covers Paris, Shanghai and Cancun, `ethereum/sync` a Cancun chain, and `rpc-compat` one chain through every fork. The `eels` groups use the fixtures of `tests@v21.0.3` for every network that they hold, and compare whether a block is refused, not the text of the refusal:

| Simulator | Passed | Failed |
|---|---|---|
| `ethereum/engine` | 383 | 0 |
| `ethereum/rpc-compat`, execution-apis `074c220c` | 471 | 0 |
| `ethereum/sync`, from n42-c to n42-c | 2 | 0 |
| `eels/consume-engine` | 83,694 | 0 |
| `eels/consume-enginex` | 83,702 | 0 |
| `eels/consume-rlp` | 104,901 | 0 |
| `eels/consume-reorg` | 416 | 0 |
| `eels/consume-sync` | 18 | 0 |

`consume-engine` and `consume-rlp` ran in parts by network, each case once. 92,051 cases of `consume-rlp` ran on Linux arm64, all others on Linux x86-64. Not run: `eels/consume-wirex` and `eels/execute-blobs`.

Amsterdam's blockchain cases without a block-level error also run the node's transfer path with contract fallback and its system calls. The runner prints the others as `import-only`, with counts by reason.

| Native suite | Passed | Differences | Skipped |
| --- | ---: | ---: | ---: |
| Transaction | 750 | 0 | 0 |
| State | 83,559 | 0 | 0 |
| Blockchain | 104,901 | 0 | 0 |
| Engine | 83,694 | 0 | 0 |
| Engine reorg | 416 | 0 | 0 |

Direct `spec_test DIRECTORY --native` runs return nonzero on differences. The full `spec.sh` command checks the counts by reason in `spec_native.expected` and the SHA-256 of the sorted case IDs and reasons. A new difference fails the check even if another disappears. The build directory retains `native.summary` and `native.cases` for inspection.

The slot, PREVRANDAO, the blob gas limit and fee and the builder deposit and exit requests come from `BlockRules`, which the Ethereum import fills from the block and the runner from each fixture. The node passes no rules and keeps Profile 1: the block number as slot, a zero PREVRANDAO, no blob transactions and only deposit, withdrawal and consolidation requests. A deposit event of `0x00000000219ab540356cbb839cbe05303d7705fa` whose data has another layout than EIP-6110 names makes its block invalid.

## State benchmarks

The open QMDB twig keeps one completed subtree per occupied level. Across 8,192 successive inserts and 222 temporary update and deletion batches, all 8,414 roots matched [the prior version](https://github.com/n42blockchain/n42-c/blob/ba64c94/state.cpp). Each rollback also restored its previous root.

| Inserts per batch and root | Before | After |
| ---: | ---: | ---: |
| 1 | 786.473 ms | 24.005 ms |
| 64 | 15.887 ms | 4.613 ms |
| 2,048 | 4.462 ms | 4.519 ms |

Each run builds batches, inserts 8,192 sequential little-endian 64-bit values starting at zero and reads the root after each batch. Right-pad each value with zeros to 32 bytes for its key. Times are medians of five alternating runs after one warmup on Apple Silicon with Clang `-O3`. They exclude transaction execution and disk I/O. Full-twig batches were 1.3% slower.

With one account and 16,384 storage slots, a single ordered scan reduced median change detection time from 2,400 to 213 µs when one slot changed and from 2,393 to 211 µs when none changed. This measures `changes()` alone on Apple Silicon with Clang `-O3`. The result matched [the prior implementation](https://github.com/n42blockchain/n42-c/blob/34318b1/accounts.cpp) on 1,000 randomized comparisons.

To reproduce, use nonce 1, keys starting with the big-endian two-byte slot index (0 through 16,383) and values starting with byte 1. Zero-fill the remaining bytes. Compare with a copy, then change the first value’s leading byte to 2. Take the median of five alternating runs of 50 calls per case.

On Apple Silicon with Clang `-O3`, caching empty subtrees reduced median root computation time for 13 leaves from 178.2 to 2.4 µs. With 2,047 leaves it went from 183.9 to 178.8 µs. This measures QMDB root computation alone.

For each size, insert sequential 64-bit little-endian values starting at zero, using the value padded on the right to 32 bytes as the key. Warm up with 20 calls to `StateTree::root()`, then time 500 calls. Take the median of five runs alternating the old and new builds. All 4,101 intermediate roots matched the [previous implementation](https://github.com/n42blockchain/n42-c/blob/306568e/state.cpp).

## Maintainer automation

`python3 tools/continue.py` starts a continuous development loop **with automatic commits and pushes to n42blockchain/n42-c main**. Use it only in a clean, dedicated checkout with authorized GitHub access, Codex CLI login and Python 3.9+. Configure the default, VM Release and ASan/UBSan builds in `build`, `build/vm` and `build/san` first. The VM builds use the same evmone inputs. For the sanitizer build, set `CMAKE_CXX_FLAGS` to `-fsanitize=address,undefined -fno-sanitize-recover=all`.

Each segment runs Codex in workspace-write mode. The runner requires a production C++ change, checks the reported file list, builds and tests all three configurations, commits and verifies the pushed SHA. It starts the next segment immediately. One process holds the checkout lock. A failed check, unexpected edit, blocked task or completed roadmap stops the loop. Review the worktree before resuming.

Create `.git/n42-run/STOP` to stop after the current segment. Remove it before restarting. The latest handoff and published history are local to `.git/n42-run/last.json` and `.git/n42-run/history.jsonl`. Each segment consumes Codex usage.

## Roadmap

1. Read-only Profile 1 sync and restart demonstrated against local n42-ra members as described above.
2. Complete HotStuff-2 voting and crash recovery. Local VM voting validates raw proposals and resumes from a verified checkpoint when available. Local timeouts and in-place PrepareQC adoption are journalled. Local TCs and future PrepareQCs received directly or through Prepared can raise the lock and durable vote floor together. A current or future Prepared, a verified Proposal proof or a HighQC in NewView or Timeout can reuse the same block from an earlier durable lock during direct voting or timeout collection. Local Decide messages can advance the view and finalize a block without a local PrepareQC. The VM handles decompressed bare Proposal, Prepared and Decide messages and returns signed votes. It collects bare vote batches into Prepared and Decide. Raw Snappy consensus payloads use a caller-supplied block lookup. The voter handles E17 Decide envelopes alongside bare decisions. The lookup can fetch a block by hash from a peer. The voter reads proposals, Prepared and Decide from ready direct GossipSub peers. It uses pushed blocks or hash lookup on the source connection and sends each signed vote to all selected open consensus routes. It collects interleaved votes from ready direct peers and publishes Prepared on available routes. It can finish Vote collection on Prepared or, with a supplied or durably locked block body, Decide. It can send a CommitVote directly from collected Prepared and the proposal body. A higher-view Prepared or Decide for the same block can finish either collection round. NewView, a Timeout carrying a future HighQC or a Proposal carrying a future QC can also end either round after durable view entry. A higher-view Proposal or Timeout can do the same with a current-view CommitQC. During Vote collection, a Timeout or Proposal can also raise the lock in place without losing votes. The voter persists finality before broadcasting either Decide format. It requests mesh membership on both topics at subscription and skips pruned routes per peer and topic. The receive loop retries GRAFT after backoff on the same connection. The VM voter persists confirmed parent execution state after decisions and rebuilds it on recovery. A caller-triggered timeout can collect a direct peer quorum and enter the TC view locally. During timeout collection before quorum, a higher-view Prepared or a newly received Proposal carrying a future justify QC or attached future PrepareQC can advance the view without finalizing. A higher-view Proposal can also advance it with a current-view QC. A bare or E17 Decide can finalize even in a later timeout round if its QC raises or matches the outstanding lock. The scheduled leader publishes NewView after durable TC entry. During timeout collection, direct peers can enter through a higher NewView or a current or older NewView carrying a future HighQC. Stale TCs received directly or through NewView can raise the lock in place. During timeout collection the voter persists a newer lock from a stale NewView, a current or late Prepared or a Proposal from any view with a QC below the current view and continues collecting current-view shares. It also adopts a current-view QC in place from a current or late Proposal. A CommitQC for the locked, published tip supports timeout rotation after an early Decide. Timeout collection and NewView can raise the lock with a newer CommitQC without publishing a decision. Before local timeout, the direct voting path can raise the lock in place from an older QC in any Timeout or a current-view QC in a current or late Timeout. During collection, individual Timeouts from any view can raise the durable lock before quorum with an older QC. Late and current-view Timeouts can also raise it in place with a current-view QC. A higher-view Timeout with a current-view QC can advance the voter subject to B+. Direct peers recheck a held Timeout after CommitVote delivery or when external commit collection closes. A future QC in any Timeout can advance the voter before quorum without a TC or decision. The voter adopts verified justifies from current proposals with an unpublished parent, late proposals, higher-view proposals with a QC outside the current view and proposals refused under AM36 item 5. A higher-view proposal with a current-view CommitQC advances the voter by one view without signing or finalizing. It also adopts attached PrepareQCs from current and late proposals. A higher-view proposal carrying a current-view PrepareQC can advance the serialized voter before timeout when no matching CommitVote remains possible. Direct peers replay a child Proposal after its parent reaches finality in the same proposal round, including when the voter reopens with the parent locked and the peer no longer serves it. Peers also buffer the next child during a B+ hold and replay it after Decide. Direct peers recheck a held child or a held proposal proof without child replay after CommitVote delivery, after external commit collection closes or during local timeout collection on the same connection. Callers can report pending CommitVote delivery and open commit collection by view for B+. Current-view Prepared can raise the durable lock without a local Round-1 vote. Other rejection paths remain pending. The C++ leader executes caller-selected transactions before sealing and publishes proposals and votes. The leader can push small blocks before publication to named peers. Local collection can use all other committee connections while requiring only a signer quorum. Two Go libp2p responders verified a shared in-memory Noise identity across connections. Two n42-ra protocol responders verified the Base58 name and decoded a pushed block. The local C++ and n42-ra committees completed a full leader rotation. Live n42-ra members verified transaction-bearing proposals and their child commitments. The local leader tick selects transactions and proposes after reopening across a leader change. A blocking leader round now drives both collection phases through finality or view advancement. The serialized voting loop can recover its minimum view from disk and follow NewView into a leader round after a local process restart. The loop also handles caller-triggered timeouts between blocking calls and continues after a proof interrupts leader collection. A separate worker demonstrated restart across rotation with live peers. Exercise consecutive leader slots over Noise with live peers. The leader can select transfers, contract creations, contract calls, type 4 authorization transactions and empty-input ECRECOVER and MODEXP calls from a caller-owned pool snapshot. Extend contract and precompile coverage against recorded results.
3. Benchmark a journal against account snapshots. Measure sustained throughput, tail latency, memory and disk writes on fixed workloads. Check every optimization against serial replay.
4. Build Ethereum execution and consensus layers with separate fork rules, state commitments and interoperability tests.

## License

Licensed under either the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT), at your option.

External dependencies and test vectors retain their own licenses. Tests read the vectors from sibling repositories.
See [n42-ra test data](https://github.com/n42blockchain/n42-ra/blob/9818fff5b3b38f9f2f554635b2d5657519564e51/testdata/README.md) and [N42-rs gov5 vectors](https://github.com/n42blockchain/N42-rs/blob/3b74088129999936b14a06325e5e664a1fbfbaaa/crates/n42/h2-consensus/testdata/profile1/gov5/README.md).
