//! Trustless account reads over the sync-ledger RPC — **transport-agnostic**.
//!
//! [`account.rs`](crate::account) is the trust core: given an account + a Merkle path
//! it folds them to the ledger root a verified block commits to. This module is the
//! protocol layer that *obtains* that account + path from an untrusted peer via Mina's
//! `answer_sync_ledger_query` RPC, without trusting the peer — any lie is caught when
//! the assembled path fails to fold to the verified root.
//!
//! It is deliberately transport-free: [`sync_ledger_queries`] returns the RPC *queries*
//! to issue, and [`account_with_path`] / [`verify_account_at_root`] consume the *answers*. The
//! caller supplies the wire (libp2p in `mina-light-node`, but equally a mobile app or
//! the MCP server over any transport). This keeps every trust-critical step in one
//! reusable crate instead of re-derived per consumer.
//!
//! ## The walk
//! A Mina account ledger is a depth-[`LEDGER_DEPTH`] binary Merkle tree; an account
//! sits at a leaf identified by its index. To read it:
//! - one `What_child_hashes` query per level (root→leaf): each returns the two child
//!   hashes, of which the **off-path** one is a sibling on the account's Merkle path;
//! - one `What_contents` query at the leaf: returns the account itself.
//!
//! The siblings collected root→leaf are reversed to leaf→root — the order
//! [`crate::mesa::implied_root`] folds (height 0 = the account's immediate sibling).
//!
//! ## Mesa
//! This speaks the post-Mesa protocol: `answer_sync_ledger_query` version 5
//! ([`crate::mesa::AnswerSyncLedgerQueryV5`]) and the Mesa account, whose zkApp state is
//! 32 field elements wide. Pre-Mesa peers (version 3, 8-wide state) are not supported;
//! devnet and mainnet no longer have any.

use mina_curves::pasta::Fp;
use mina_p2p_messages::number::Number;
use mina_p2p_messages::v2::{LedgerHash, MerkleAddressBinableArgStableV1};
use mina_tree::{AccountIndex, Address, MerklePath};

use crate::mesa::{
    implied_root, MesaAccount as Account, MesaAccountWire, SyncLedgerAnswer as SyncAnswer,
    SyncLedgerQuery as SyncQuery,
};
use crate::BlockHeader;

/// Depth of the Mina account ledger (mainnet / devnet / mesa). An account index is a
/// [`LEDGER_DEPTH`]-bit path from the root; the Merkle path has this many siblings.
pub const LEDGER_DEPTH: usize = 35;

/// Subtree height the live sync-ledger responder serves `What_contents` at: it returns
/// the `2^h` accounts under a subtree rooted at depth `LEDGER_DEPTH - h`. Probed against
/// live devnet — `h = 5` (32 accounts/batch) is served, before and after Mesa. Used
/// to sweep the whole ledger cheaply (≈ `num_accounts / 32` calls) to build a
/// public-key → leaf-index map (an untrusted hint; every read still re-proves inclusion).
pub const CONTENTS_SUBTREE_HEIGHT: usize = 5;

/// Something went wrong reading an account from sync-ledger answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountReadError {
    /// The answer vector length didn't match the query plan (`depth + 1`).
    AnswerCountMismatch { expected: usize, got: usize },
    /// A `What_child_hashes` slot held something other than a `ChildHashesAre` of exactly
    /// two hashes.
    NotChildHashes { level: usize },
    /// The `What_contents` slot held something other than `ContentsAre`, or was empty.
    NotContents,
    /// A ledger hash in an answer wasn't a valid field element.
    BadHash,
    /// The account binprot didn't decode into a ledger account.
    BadAccount,
    /// The account + assembled path did not fold to the verified block's ledger root —
    /// the peer served a wrong account, a wrong path, or a stale ledger.
    NotIncluded,
}

impl std::fmt::Display for AccountReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AccountReadError::AnswerCountMismatch { expected, got } => {
                write!(f, "expected {expected} sync-ledger answers, got {got}")
            }
            AccountReadError::NotChildHashes { level } => {
                write!(f, "answer at level {level} was not two child hashes")
            }
            AccountReadError::NotContents => {
                write!(f, "leaf answer was not a non-empty ContentsAre")
            }
            AccountReadError::BadHash => {
                write!(f, "a sync-ledger hash was not a valid field element")
            }
            AccountReadError::BadAccount => write!(f, "account binprot did not decode"),
            AccountReadError::NotIncluded => {
                write!(
                    f,
                    "account + path do not fold to the block's verified ledger root"
                )
            }
        }
    }
}
impl std::error::Error for AccountReadError {}

/// The address of the depth-`level` node on the path to leaf `index` (its top `level`
/// bits), as the RPC's Merkle-address argument.
fn node_addr(index: u64, depth: usize, level: usize) -> MerkleAddressBinableArgStableV1 {
    let prefix = index >> (depth - level); // top `level` bits
    Address::from_index(AccountIndex(prefix), level).into()
}

/// The sync-ledger queries to read the account at `index` in a depth-`depth` ledger:
/// one `What_child_hashes` per level root→leaf, then `What_contents` for the leaf.
///
/// Issue each against the verified block's ledger root (the RPC pairs it with that
/// hash) and pass the answers, **in the same order**, to [`account_with_path`].
pub fn sync_ledger_queries(index: u64, depth: usize) -> Vec<SyncQuery> {
    let mut queries = Vec::with_capacity(depth + 1);
    for level in 0..depth {
        // depth 1: the node's two direct children
        queries.push(SyncQuery::WhatChildHashes(
            node_addr(index, depth, level),
            Number(1),
        ));
    }
    let leaf = Address::from_index(AccountIndex(index), depth);
    queries.push(SyncQuery::WhatContents(leaf.into()));
    queries
}

/// The **staking epoch** ledger root from a (verified) block header's consensus state — a
/// proven field, and in practice the ledger that live peers actually serve over the
/// sync-ledger RPC (the tip's *staged* root is not served; see [`verify_account_at_root`]).
/// Pair this with [`sync_ledger_queries`] to read finalized, proof-anchored balances.
///
/// Takes the header, not the block: the best-tip RPC yields only a header, and the header
/// is all the proof covers.
pub fn staking_epoch_ledger_hash(header: &BlockHeader) -> LedgerHash {
    header
        .protocol_state
        .body
        .consensus_state
        .staking_epoch_data
        .ledger
        .hash
        .clone()
}

/// The **next epoch** ledger root from a (verified) block header's consensus state — the
/// other proven, peer-served sync-ledger target (see [`staking_epoch_ledger_hash`]).
pub fn next_epoch_ledger_hash(header: &BlockHeader) -> LedgerHash {
    header
        .protocol_state
        .body
        .consensus_state
        .next_epoch_data
        .ledger
        .hash
        .clone()
}

/// The leaf index where the queries from [`ledger_sweep_queries`]`(start_index, …)` begin
/// — `start_index` rounded down to its `What_contents` subtree boundary. Pass this as the
/// `base_index` to [`pubkey_index_pairs`].
pub fn sweep_base_index(start_index: u64) -> u64 {
    (start_index >> CONTENTS_SUBTREE_HEIGHT) << CONTENTS_SUBTREE_HEIGHT
}

/// Queries to sweep the leaves at indices `[start_index, num_accounts)` of a depth-`depth`
/// ledger: one `What_contents` per subtree at depth `depth - CONTENTS_SUBTREE_HEIGHT`, in
/// index order. `start_index = 0` sweeps the whole ledger; a larger `start_index` sweeps
/// only the appended tail (Mina indices are permanent + append-only, so a pubkey→index map
/// is monotonic and only the growth needs re-sweeping). Feed the answers, with
/// [`sweep_base_index(start_index)`](sweep_base_index), to [`pubkey_index_pairs`].
pub fn ledger_sweep_queries(start_index: u64, num_accounts: u64, depth: usize) -> Vec<SyncQuery> {
    let subtree_depth = depth - CONTENTS_SUBTREE_HEIGHT;
    let first = start_index >> CONTENTS_SUBTREE_HEIGHT;
    let last = num_accounts.div_ceil(1u64 << CONTENTS_SUBTREE_HEIGHT);
    (first..last)
        .map(|s| {
            let addr = Address::from_index(AccountIndex(s), subtree_depth);
            SyncQuery::WhatContents(addr.into())
        })
        .collect()
}

/// Parse the answers to [`ledger_sweep_queries`] (same order) into
/// `(public-key address, leaf index)` pairs. `base_index` is the leaf index of the first
/// answer's subtree — [`sweep_base_index`] of the `start_index` you swept from. Subtree
/// `s`'s batch holds the accounts at leaf indices `base_index + s * 2^h + j` for the
/// `j`-th returned account. The mapping is an **untrusted hint** — a wrong pair can't
/// forge a balance, since [`verify_account_at_root`] re-proves the leaf and the caller
/// cross-checks the pubkey.
pub fn pubkey_index_pairs(
    answers: &[SyncAnswer],
    base_index: u64,
    _depth: usize,
) -> Result<Vec<(String, u64)>, AccountReadError> {
    let batch = 1u64 << CONTENTS_SUBTREE_HEIGHT;
    let mut pairs = Vec::new();
    for (s, answer) in answers.iter().enumerate() {
        match answer {
            SyncAnswer::ContentsAre(accounts) => {
                let subtree_base = base_index + s as u64 * batch;
                for (j, a) in accounts.iter().enumerate() {
                    let account = Account::try_from(a).map_err(|_| AccountReadError::BadAccount)?;
                    pairs.push((account.public_key.into_address(), subtree_base + j as u64));
                }
            }
            _ => return Err(AccountReadError::NotContents),
        }
    }
    Ok(pairs)
}

fn hash_to_fp(h: &LedgerHash) -> Result<Fp, AccountReadError> {
    h.to_field::<Fp>().map_err(|_| AccountReadError::BadHash)
}

/// Assemble the account at `index` and its Merkle path from the `answers` to
/// [`sync_ledger_queries(index, depth)`]. **Does not verify** — fold with
/// [`crate::mesa::verify_account_inclusion`] (or call [`verify_account_at_root`]) against a verified
/// block before trusting the result.
pub fn account_with_path(
    index: u64,
    depth: usize,
    answers: &[SyncAnswer],
) -> Result<(Account, Vec<MerklePath>), AccountReadError> {
    if answers.len() != depth + 1 {
        return Err(AccountReadError::AnswerCountMismatch {
            expected: depth + 1,
            got: answers.len(),
        });
    }

    // Child-hash answers, root→leaf. At each level the on-path direction is the
    // corresponding bit of `index` (MSB-first); the *other* child is the sibling.
    let mut root_to_leaf = Vec::with_capacity(depth);
    for (level, answer) in answers[..depth].iter().enumerate() {
        // A depth-1 query is answered with exactly the two children, left then right.
        let (left, right) = match answer {
            SyncAnswer::ChildHashesAre(hashes) => {
                let mut hashes = hashes.iter();
                match (hashes.next(), hashes.next(), hashes.next()) {
                    (Some(l), Some(r), None) => (l, r),
                    _ => return Err(AccountReadError::NotChildHashes { level }),
                }
            }
            _ => return Err(AccountReadError::NotChildHashes { level }),
        };
        let goes_right = (index >> (depth - level - 1)) & 1 == 1;
        root_to_leaf.push(if goes_right {
            MerklePath::Right(hash_to_fp(left)?) // we are the right child; sibling is left
        } else {
            MerklePath::Left(hash_to_fp(right)?) // we are the left child; sibling is right
        });
    }
    root_to_leaf.reverse(); // leaf→root: the order implied_root folds (height 0 first)
    let path = root_to_leaf;

    // Leaf contents: the account at our index. `What_contents` at full leaf depth is a
    // one-account subtree; take the first (and only) account.
    let account = match &answers[depth] {
        SyncAnswer::ContentsAre(accounts) => accounts
            .iter()
            .next()
            .ok_or(AccountReadError::NotContents)
            .and_then(|a: &MesaAccountWire| {
                Account::try_from(a).map_err(|_| AccountReadError::BadAccount)
            })?,
        _ => return Err(AccountReadError::NotContents),
    };

    Ok((account, path))
}

/// Read **and verify** the account at `index` against an explicit proven ledger `root`:
/// assemble the account + path from `answers`, then confirm they fold to `root`. The
/// root's trustworthiness comes from being a field of an already-verified block — e.g.
/// [`staking_epoch_ledger_hash`], which is what live peers actually serve over the
/// sync-ledger RPC (the tip's staged root is not served). A peer that lies about the
/// account, the path, or the ledger is caught here (`NotIncluded`). Returns the trusted
/// account on success.
pub fn verify_account_at_root(
    root: &LedgerHash,
    index: u64,
    depth: usize,
    answers: &[SyncAnswer],
) -> Result<Account, AccountReadError> {
    let (account, path) = account_with_path(index, depth, answers)?;
    let root_fp = root
        .to_field::<Fp>()
        .map_err(|_| AccountReadError::BadHash)?;
    if implied_root(&account, &path) == root_fp {
        Ok(account)
    } else {
        Err(AccountReadError::NotIncluded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesa::testing::{
        ledger_hash, recorded_walk, set_zkapp_state, LedgerPeer, PEER_ACCOUNT_PK,
    };

    // Real walks: the 36 answers a devnet peer gave for one account of the staking epoch
    // ledger block 603136 commits to, exactly as they came off the wire. Account 0 is a
    // plain account; account 92800 is a zkApp that uses all 32 state elements.
    const DEVNET_EPOCH_LEDGER: &str = "jxsWa4MPQrKmkp9BiDjLrxDGwqnqp1nVUAvBNt4sXbc8UioHtff";
    const DEVNET_ACCOUNT0_WALK: &[u8] =
        include_bytes!("../tests/fixtures/devnet-epoch-ledger-account0.bin");
    const DEVNET_ZKAPP_INDEX: u64 = 92800;
    const DEVNET_ZKAPP_WALK: &[u8] =
        include_bytes!("../tests/fixtures/devnet-epoch-ledger-zkapp-92800.bin");

    #[test]
    fn reconstructs_the_ledgers_path_for_every_account() {
        let depth = 10; // small tree; the logic is depth-agnostic
        let peer = LedgerPeer::new(7, depth);
        let wrong_root = ledger_hash(Fp::from(7u64));

        for index in 0..7u64 {
            let answers = peer.serve(&sync_ledger_queries(index, depth));
            assert_eq!(answers.len(), depth + 1);

            let (account, path) = account_with_path(index, depth, &answers).unwrap();
            assert_eq!(path, peer.ledger.merkle_path(index as usize));
            assert_eq!(
                verify_account_at_root(&peer.root(), index, depth, &answers),
                Ok(account)
            );
            assert_eq!(
                verify_account_at_root(&wrong_root, index, depth, &answers),
                Err(AccountReadError::NotIncluded)
            );
        }
    }

    #[test]
    fn wrong_answer_count_is_rejected() {
        assert_eq!(
            account_with_path(0, 10, &[]).unwrap_err(),
            AccountReadError::AnswerCountMismatch {
                expected: 11,
                got: 0
            }
        );
    }

    #[test]
    fn child_hashes_of_the_wrong_arity_are_rejected() {
        let depth = 6;
        let peer = LedgerPeer::new(3, depth);
        let mut answers = peer.serve(&sync_ledger_queries(1, depth));

        // A peer answering a depth-1 query with a deeper subtree's leaves.
        let SyncAnswer::ChildHashesAre(two) = &answers[2] else {
            panic!("level 2 is a child-hashes answer")
        };
        answers[2] = SyncAnswer::ChildHashesAre(two.iter().chain(two.iter()).cloned().collect());

        assert_eq!(
            account_with_path(1, depth, &answers).unwrap_err(),
            AccountReadError::NotChildHashes { level: 2 }
        );
    }

    #[test]
    fn sweep_reconstructs_every_leaf_index() {
        // More accounts than two What_contents batches (2^5 = 32 each).
        let depth = 12;
        let n: u64 = 70;
        let peer = LedgerPeer::new(n, depth);
        let swept_indices = |start: u64| {
            let queries = ledger_sweep_queries(start, n, depth);
            let answers = peer.serve(&queries);
            let pairs = pubkey_index_pairs(&answers, sweep_base_index(start), depth).unwrap();
            assert!(pairs.iter().all(|(addr, _)| addr == PEER_ACCOUNT_PK));
            let mut indices: Vec<u64> = pairs.into_iter().map(|(_, index)| index).collect();
            indices.sort_unstable();
            (queries.len(), indices)
        };

        // A full sweep: one query per 32-account subtree, every leaf exactly once.
        assert_eq!(swept_indices(0), (3, (0..n).collect()));
        // A tail sweep from index 40 starts at its subtree's boundary, 32.
        assert_eq!(swept_indices(40), (2, (32..n).collect()));
    }

    #[test]
    fn a_real_devnet_walk_folds_to_the_epoch_ledger_root() {
        let root: LedgerHash = DEVNET_EPOCH_LEDGER.parse().unwrap();
        let answers = recorded_walk(DEVNET_ACCOUNT0_WALK, LEDGER_DEPTH);

        let account = verify_account_at_root(&root, 0, LEDGER_DEPTH, &answers)
            .expect("account 0 is in the epoch ledger");
        assert_eq!(
            account.public_key.into_address(),
            "B62qiy32p8kAKnny8ZFwoMhYpBppM1DWVCqAPBYNcXnsAHhnfAAuXgg"
        );

        // The same answers, claimed for the neighbouring leaf: the last sibling lands on
        // the wrong side, so the fold misses the root.
        assert_eq!(
            verify_account_at_root(&root, 1, LEDGER_DEPTH, &answers),
            Err(AccountReadError::NotIncluded)
        );
    }

    #[test]
    fn a_real_devnet_zkapp_folds_to_the_epoch_ledger_root() {
        let root: LedgerHash = DEVNET_EPOCH_LEDGER.parse().unwrap();
        let mut answers = recorded_walk(DEVNET_ZKAPP_WALK, LEDGER_DEPTH);

        let account = verify_account_at_root(&root, DEVNET_ZKAPP_INDEX, LEDGER_DEPTH, &answers)
            .expect("the zkApp account is in the epoch ledger");
        let zkapp = account.zkapp.as_ref().expect("a zkApp account");
        assert!(
            zkapp.app_state.iter().all(|field| *field != Fp::from(0u64)),
            "this account uses all 32 state elements"
        );

        // Zero the last state element -- one that only exists since Mesa. The real root
        // no longer accepts the account.
        set_zkapp_state(&mut answers, 31, Fp::from(0u64));
        assert_eq!(
            verify_account_at_root(&root, DEVNET_ZKAPP_INDEX, LEDGER_DEPTH, &answers),
            Err(AccountReadError::NotIncluded)
        );
    }
}
