//! Test support for account reads: a peer that serves a small Mesa ledger over the
//! sync-ledger RPC, and readers for answers recorded from a real one.

use binprot::BinProtRead;
use mina_curves::pasta::Fp;
use mina_p2p_messages::list::List;
use mina_p2p_messages::pseq::PaddedSeq;
use mina_p2p_messages::v2::{
    LedgerHash, MinaBaseAccountBinableArgStableV2, MinaBaseLedgerHash0StableV1,
};
use mina_signer::CompressedPubKey;
use mina_tree::scan_state::currency::Balance;
use mina_tree::{AccountId, Address, MerklePath, TokenId, ZkAppAccount};

use super::{
    hash_node, LedgerParams, MesaAccount, MesaAccountWire, MesaLedger, MesaZkappAccountWire,
    SyncLedgerAnswer, SyncLedgerQuery, MESA,
};

/// The public key of every account a [`LedgerPeer`] serves; the token id tells them apart.
pub(crate) const PEER_ACCOUNT_PK: &str = "B62qnzbXmRNo9q32n4SNu2mpB8e7FYYLH8NmaX6oFCBYjjQ8SbD7uzV";

/// A field element as the ledger hash the RPC carries.
pub(crate) fn ledger_hash(fp: Fp) -> LedgerHash {
    LedgerHash::from(MinaBaseLedgerHash0StableV1(fp.into()))
}

/// A Mesa wire account. mina-tree builds the pre-Mesa layout; the zkApp, when asked for,
/// is widened to 32 state elements, every one of them distinct and non-zero.
pub(crate) fn wire_account(token: u64, with_zkapp: bool) -> MesaAccountWire {
    let pk = CompressedPubKey::from_address(PEER_ACCOUNT_PK).unwrap();
    let id = AccountId::new(pk, TokenId::from(token));
    let mut account = mina_tree::Account::create_with(id, Balance::from_u64(1000 + token));
    if with_zkapp {
        account.zkapp = Some(Box::new(ZkAppAccount::default()));
    }
    let v2: MinaBaseAccountBinableArgStableV2 = (&account).into();

    MesaAccountWire {
        public_key: v2.public_key,
        token_id: v2.token_id,
        token_symbol: v2.token_symbol,
        balance: v2.balance,
        nonce: v2.nonce,
        receipt_chain_hash: v2.receipt_chain_hash,
        delegate: v2.delegate,
        voting_for: v2.voting_for,
        timing: v2.timing,
        permissions: v2.permissions,
        zkapp: v2.zkapp.map(|zkapp| MesaZkappAccountWire {
            app_state: PaddedSeq(std::array::from_fn(|i| {
                Fp::from(token * 100 + i as u64 + 1).into()
            })),
            verification_key: zkapp.verification_key,
            zkapp_version: zkapp.zkapp_version,
            action_state: zkapp.action_state,
            last_action_slot: zkapp.last_action_slot,
            proved_state: zkapp.proved_state,
            zkapp_uri: zkapp.zkapp_uri,
        }),
    }
}

/// The answers of one recorded account walk: `depth + 1` bin_prot values, back to back,
/// exactly as a peer sent them.
pub(crate) fn recorded_walk(mut bytes: &[u8], depth: usize) -> Vec<SyncLedgerAnswer> {
    let answers = (0..=depth)
        .map(|_| SyncLedgerAnswer::binprot_read(&mut bytes).expect("a recorded answer"))
        .collect();
    assert!(bytes.is_empty(), "the fixture is exactly one walk");
    answers
}

/// Replace state element `element` of the zkApp account a walk ends in.
pub(crate) fn set_zkapp_state(answers: &mut [SyncLedgerAnswer], element: usize, value: Fp) {
    let leaf = answers.last_mut().expect("a walk ends in the account");
    let SyncLedgerAnswer::ContentsAre(accounts) = leaf else {
        panic!("the last answer of a walk is the account")
    };
    let mut account = accounts.iter().next().expect("one account").clone();
    account.zkapp.as_mut().expect("a zkApp account").app_state.0[element] = value.into();
    *leaf = SyncLedgerAnswer::ContentsAre(std::iter::once(account).collect());
}

/// A small Mesa ledger and the peer that serves it. Every third account is a zkApp.
pub(crate) struct LedgerPeer {
    pub(crate) ledger: MesaLedger,
    pub(crate) depth: usize,
    wire: Vec<MesaAccountWire>,
    leaves: Vec<Fp>,
    empty_leaf: Fp,
}

impl LedgerPeer {
    pub(crate) fn new(num_accounts: u64, depth: usize) -> Self {
        let params = LedgerParams { depth, ..MESA };
        let wire: Vec<_> = (1..=num_accounts)
            .map(|token| wire_account(token, token % 3 == 0))
            .collect();
        let accounts: Vec<MesaAccount> = wire
            .iter()
            .map(|w| MesaAccount::try_from(w).expect("wire account converts"))
            .collect();

        Self {
            leaves: accounts.iter().map(MesaAccount::hash).collect(),
            empty_leaf: MesaAccount::empty_with_txn_version(params.txn_version).hash(),
            ledger: MesaLedger::new(&accounts, params),
            wire,
            depth,
        }
    }

    pub(crate) fn root(&self) -> LedgerHash {
        ledger_hash(self.ledger.merkle_root())
    }

    /// Answer every query, in order.
    pub(crate) fn serve(&self, queries: &[SyncLedgerQuery]) -> Vec<SyncLedgerAnswer> {
        queries.iter().map(|query| self.answer(query)).collect()
    }

    fn answer(&self, query: &SyncLedgerQuery) -> SyncLedgerAnswer {
        match query {
            SyncLedgerQuery::WhatChildHashes(addr, depth) => {
                assert_eq!(depth.0, 1, "an account read only asks for direct children");
                let node: Address = addr.into();
                let hashes: List<_> = [node.child_left(), node.child_right()]
                    .iter()
                    .map(|child| ledger_hash(self.node_hash(child)))
                    .collect();
                SyncLedgerAnswer::ChildHashesAre(hashes)
            }
            // The filled accounts under the subtree, in leaf-index order (a single
            // account when the address is a full-depth leaf).
            SyncLedgerQuery::WhatContents(addr) => {
                let node: Address = addr.into();
                let span = 1u64 << (self.depth - node.length());
                let base = node.to_index().0 * span;
                let accounts: List<_> = (base..base + span)
                    .filter_map(|i| self.wire.get(i as usize).cloned())
                    .collect();
                SyncLedgerAnswer::ContentsAre(accounts)
            }
            SyncLedgerQuery::NumAccounts => unreachable!("not part of an account read"),
        }
    }

    /// The hash of the node at `addr`: fold its leftmost leaf up to the node's height
    /// along the ledger's own Merkle path.
    fn node_hash(&self, addr: &Address) -> Fp {
        let height = self.depth - addr.length();
        let leaf = (addr.to_index().0 << height) as usize;
        let start = self.leaves.get(leaf).copied().unwrap_or(self.empty_leaf);

        self.ledger.merkle_path(leaf)[..height]
            .iter()
            .enumerate()
            .fold(start, |acc, (h, sibling)| match sibling {
                MerklePath::Left(right) => hash_node(h, acc, *right),
                MerklePath::Right(left) => hash_node(h, *left, acc),
            })
    }
}
