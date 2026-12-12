# mina-verify

Trustless verification of Mina blocks in Rust.

Point it at an **untrusted** source — a node, an indexer, or a raw gossip message —
and it verifies the block's Pickles/kimchi blockchain SNARK proof against the
network verification key. If the proof verifies, the entire chain history up to that
block is valid by Pickles recursion. No trust in the source is required.

This is the foundation of a client-side system-integrity monitor / light client.

## Crates

| Crate | What it is |
|-------|------------|
| [`mina-verify`](crates/mina-verify) | The verification library: block-proof verification (`Verifier`, any network via `for_network`/`with_index_json`), Samasika fork-choice (`compare_tips`/`select_canonical`), and the windowed `ChainMonitor`. The intended dependency for downstream consumers. |
| [`mina-verify-capture`](crates/mina-verify-capture) | lib + bin: `subscribe_blocks` connects to a network over Mina's libp2p (pnet keyed by chain_id) and streams blocks; the bin saves them. The trust input, obtained without any trusted endpoint. |
| [`mina-verify-cli`](crates/mina-verify-cli) | `mina-verify <file> [<file>…]` — verify a block, or feed several through the chain monitor. |
| [`mina-verify-monitor`](crates/mina-verify-monitor) | Live **verify-before-ingest** monitor: verifies every gossiped block's proof before the chain monitor accepts it. The backend prototype. |
| [`mina-verify-server`](crates/mina-verify-server) | HTTP **verify sidecar**: `POST /verify` a precomputed block, get its proof-backed facts. Warm verifier paid once at startup; built for a trustless indexer to gate ingestion. |
| [`mina-verify-wasm`](crates/mina-verify-wasm) | `wasm-bindgen` bindings: verify a block's proof from JS/TS (browser / node) against the embedded devnet VK. |

## Quick start

```sh
# 1. capture a live devnet block off the gossip network (~1-5 min)
cargo run -p mina-verify-capture          # writes captured/block-0.gossipbin

# 2. verify it
cargo run -p mina-verify-cli -- captured/block-0.gossipbin
# -> devnet block height 526706: verify_block = true
```

## Testing & benchmarks

Most tests are **fast** (no SNARK proof runs) and run on every `cargo test`. The handful
that verify a real proof are `#[ignore]`d — a verification is seconds in release, minutes
in an unoptimized debug build — so they're opt-in:

```sh
cargo test --workspace                       # fast: decode/router/error-path + Merkle unit tests
cargo test --workspace --release -- --ignored  # heavy: real proof verification, end-to-end
cargo bench -p mina-verify                   # decode + verify wall-clock (~0.4 s/block warm)
```

The heavy tests and the benchmark share one fixture, `tests/fixtures/devnet-602788.json`
— a real precomputed devnet block (height 602788) pulled from the public
`mina_network_block_data` bucket. It is intentionally **not strictly UTF-8** (the daemon
emits some byte-string fields raw), so it also exercises the lossy-decode path.

Coverage (the fast suite, via [`cargo-tarpaulin`](https://github.com/xd009642/tarpaulin)):

```sh
# fast decode/Merkle paths — quick, ptrace engine is fine here
cargo tarpaulin -p mina-verify --lib --exclude-files 'openmina/*' 'mina_bridge/*' --out Stdout
# the server router + acceptance test spawns a child process, which tarpaulin's default
# ptrace engine can't follow — use the LLVM engine for those:
cargo tarpaulin -p mina-verify-server --engine llvm --exclude-files 'openmina/*' --out Stdout
```

> Notes:
> - Instrumented coverage recompiles the whole dependency graph (including the large
>   `mina-tree`), so the first run is slow; always pass `--exclude-files 'openmina/*'`
>   so the report measures *our* code, not the vendored proof core.
> - The fast lib tests cover the decode path well (`precomputed.rs` ~92 %); the
>   verify / extract / router paths are exercised by the **heavy `#[ignore]`d** tests,
>   which a coverage run only sees with `--release -- --ignored` (and the LLVM engine).

## How it works

The verification core (`verify_block`, the embedded verification key, the SRS) is
provided by OpenMina's `mina-tree` crate; `mina-verify` is a thin wrapper. The call
is `verify_block(&header, &BlockVerifier::make(), &get_srs::<Fp>())`. Only
`header.protocol_state` and `header.protocol_state_proof` participate.

## Networks

`Verifier::for_network("devnet"|"mainnet")` (or `MINA_NETWORK=…` for the binaries).

Both networks are past the Mesa hardfork, and the crate ships the blockchain
verification key each one uses now (`crates/mina-verify/src/data/*_mesa_blockchain_vk.json`).
The keys are the Pickles `{ commitments, index, data }` JSON a daemon reports as
`blockchainVerificationKey` over GraphQL, and each is pinned by a real block in
`tests/post_mesa_networks.rs`: a devnet block verifies on the devnet key and is rejected
on the mainnet key, and the other way round.

A verification key is the trust root, and a hardfork replaces it. After the next fork,
take the new key from a daemon built for that fork (`blockchainVerificationKey`, or the
OCaml `print_blockchain_snark_vk` tool), replace the file, and add a block from the new
chain to the test. Pre-Mesa keys are no longer shipped.

### Account reads

`account_read` reads one account from an untrusted peer and proves it against a ledger
root taken from a verified block. It speaks the post-Mesa protocol:
`answer_sync_ledger_query` version 5 and the Mesa account, whose zkApp state is 32 field
elements wide (`mesa::wire`). Two walks recorded from a devnet peer pin it in the unit
tests: a plain account, and a zkApp that uses all 32 state elements. Both fold to the
staking epoch ledger root that devnet block 603136 commits to.

The best-tip RPC (`mina-verify-capture`) is `get_best_tip` version 3, read as far as the
tip's header. The header is all the proof covers, and a block body with a zkApp command
is in a layout `mina-p2p-messages` cannot decode.

### Verifying other networks

`Verifier::with_index_json(&str)` loads any network's key (CLI: `MINA_VK_JSON=<file>`),
in either the Pickles form above or the kimchi `VerifierIndex` form mina-tree emits. Use
it for a private network or a fork this crate does not know yet.

## Dependency note

Built on `o1-labs/proof-systems @ ab84160` (kimchi 0.6.0), the proof system Mesa blocks
need, and on a fork of `mina-rust` that compiles against it
(`dkijania/mina-rust @ 49cc4ea`, two commits on top of `o1-labs/mina-rust @ ab69eaed`).
The fork has to move under o1-labs before this is relied on in production, together
with the `o1-labs/rust-libp2p` fork, so a deleted or rewritten upstream cannot break the
build.

## Status

- **Phase 0 — single-tip verification.** Verified a live devnet block end-to-end; a
  one-field tamper is rejected.
- **Phase 1 — consensus fork-choice + windowed monitor + verify-before-ingest.**
  - `Verifier::verify_tip` + `compare_tips`/`select_canonical` wrap Ouroboros
    Samasika (`mina_core::consensus`) over proof-verified tips.
  - `ChainMonitor` keeps a bounded window keyed by state hash, walks
    `previous_state_hash` links, and classifies each verified tip as
    **Extend / Reorg / Fork / Behind / Duplicate / Unlinked** — naming the
    divergence point. Validated on a **real same-height devnet fork** (height
    526718): GENESIS then FORK, common ancestor identified.
  - `mina-verify-monitor` is the **verify-before-ingest** consumer: every gossiped
    block's proof is verified (on a worker thread, off the gossip loop) before it
    enters the monitor; invalid blocks are rejected. Live run ingested consecutive
    devnet blocks 526735→526736 ("extends best"), 0 rejected.

**v1 scope (this round): trustless chain-integrity monitoring.** Verify any block's
proof, choose between competing tips, track the canonical chain, and ingest only
validated blocks. Trustless *reads* (account balances / zkApp state via Merkle
inclusion) are intentionally **out of scope** — that's a separate capability with its
own dependency (a binprot account source via RPC).

### Roadmap

This crate is meant to be a backend other tools build on:
- **mina-indexer "ingest only on validation"** — `mina-verify-monitor` already *is*
  this loop (`subscribe_blocks` → `verify_tip` → `ChainMonitor`); swap the log sink
  for the indexer's store.
- **zkApp-product monitoring backend** — expose `ChainMonitor`'s reorg/fork/health
  signals as a service.
- **Trustless reads (B → C)** — add an RPC block/account source (reliable on mainnet
  + clean binprot accounts), then account/Merkle-inclusion verification on top.
- Mobile (UniFFI/WASM) binding.

## Run the live monitor

```sh
cargo run -p mina-verify-monitor          # verifies every devnet block before ingest
```
