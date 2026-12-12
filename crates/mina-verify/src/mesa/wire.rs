//! Mesa wire types for the sync-ledger RPC, and the RPC itself.
//!
//! `mina-p2p-messages` still describes the pre-Mesa protocol: `answer_sync_ledger_query`
//! version 3, an account whose zkApp state is 8 field elements wide. Mesa daemons serve
//! version **5** only, and it differs in three places (OCaml references are to the Mesa
//! daemon source):
//!
//! - the query's `What_child_hashes` carries a subtree depth
//!   (`Syncable_ledger.Query.Stable.V2`);
//! - the answer's `Child_hashes_are` is an array, not a pair
//!   (`Syncable_ledger.Answer.Stable.V2`);
//! - the account is `Account.Stable.V3`, whose zkApp state is 32 field elements wide.
//!
//! Everything else in the account is byte-for-byte the pre-Mesa layout, so only the zkApp
//! part is mirrored here and the rest reuses the `mina-p2p-messages` types.

use binprot::macros::{BinProtRead, BinProtWrite};
use mina_curves::pasta::Fp;
use mina_p2p_messages::{
    bigint::{BigInt, InvalidBigInt},
    common::LedgerHashV1,
    core,
    list::List,
    number::UInt64,
    pseq::PaddedSeq,
    rpc_kernel::{RpcMethod, RpcResult, RpcTag},
    string::{ByteString, ZkAppUri},
    v2::{
        CurrencyBalanceStableV1, LedgerHash, MerkleAddressBinableArgStableV1,
        MinaBaseAccountBinableArgStableV2, MinaBaseAccountTimingStableV2,
        MinaBasePermissionsStableV2, MinaBaseReceiptChainHashStableV1,
        MinaBaseVerificationKeyWireStableV1, MinaNumbersGlobalSlotSinceGenesisMStableV1,
        MinaNumbersNatMake32StableV1, NonZeroCurvePoint, StateHash, TokenIdKeyHash,
        UnsignedExtendedUInt32StableV1,
    },
    versioned::Ver,
};
use mina_tree::{scan_state::currency::Slot, VerificationKeyWire};

use super::account::{MesaAccount, MesaZkAppAccount, MESA_ZKAPP_STATE_SIZE};

/// `Mina_base.Zkapp_account.Stable.V3`: the pre-Mesa zkApp account with a 32-wide
/// application state.
#[derive(Clone, Debug, PartialEq, BinProtRead, BinProtWrite)]
pub struct MesaZkappAccountWire {
    pub app_state: PaddedSeq<BigInt, MESA_ZKAPP_STATE_SIZE>,
    pub verification_key: Option<MinaBaseVerificationKeyWireStableV1>,
    pub zkapp_version: MinaNumbersNatMake32StableV1,
    pub action_state: PaddedSeq<BigInt, 5>,
    pub last_action_slot: MinaNumbersGlobalSlotSinceGenesisMStableV1,
    pub proved_state: bool,
    pub zkapp_uri: ZkAppUri,
}

/// `Mina_base.Account.Stable.V3`: the pre-Mesa account, except for its zkApp.
#[derive(Clone, Debug, PartialEq, BinProtRead, BinProtWrite)]
pub struct MesaAccountWire {
    pub public_key: NonZeroCurvePoint,
    pub token_id: TokenIdKeyHash,
    pub token_symbol: ByteString,
    pub balance: CurrencyBalanceStableV1,
    pub nonce: UnsignedExtendedUInt32StableV1,
    pub receipt_chain_hash: MinaBaseReceiptChainHashStableV1,
    pub delegate: Option<NonZeroCurvePoint>,
    pub voting_for: StateHash,
    pub timing: MinaBaseAccountTimingStableV2,
    pub permissions: MinaBasePermissionsStableV2,
    pub zkapp: Option<MesaZkappAccountWire>,
}

impl TryFrom<&MesaAccountWire> for MesaAccount {
    type Error = InvalidBigInt;

    fn try_from(wire: &MesaAccountWire) -> Result<Self, Self::Error> {
        // Everything but the zkApp is the pre-Mesa layout: let mina-tree convert it, so
        // those conversions are not re-derived here.
        let base = mina_tree::Account::try_from(&MinaBaseAccountBinableArgStableV2 {
            public_key: wire.public_key.clone(),
            token_id: wire.token_id.clone(),
            token_symbol: wire.token_symbol.clone(),
            balance: wire.balance.clone(),
            nonce: wire.nonce,
            receipt_chain_hash: wire.receipt_chain_hash.clone(),
            delegate: wire.delegate.clone(),
            voting_for: wire.voting_for.clone(),
            timing: wire.timing.clone(),
            permissions: wire.permissions.clone(),
            zkapp: None,
        })?;

        let zkapp = match wire.zkapp.as_ref() {
            Some(zkapp) => Some(Box::new(MesaZkAppAccount::try_from(zkapp)?)),
            None => None,
        };

        Ok(MesaAccount {
            public_key: base.public_key,
            token_id: base.token_id,
            token_symbol: base.token_symbol,
            balance: base.balance,
            nonce: base.nonce,
            receipt_chain_hash: base.receipt_chain_hash,
            delegate: base.delegate,
            voting_for: base.voting_for,
            timing: base.timing,
            permissions: base.permissions,
            zkapp,
        })
    }
}

impl TryFrom<&MesaZkappAccountWire> for MesaZkAppAccount {
    type Error = InvalidBigInt;

    fn try_from(wire: &MesaZkappAccountWire) -> Result<Self, Self::Error> {
        let mut app_state = [Fp::from(0u64); MESA_ZKAPP_STATE_SIZE];
        for (field, wire) in app_state.iter_mut().zip(wire.app_state.0.iter()) {
            *field = wire.to_field()?;
        }

        let mut action_state = [Fp::from(0u64); 5];
        for (field, wire) in action_state.iter_mut().zip(wire.action_state.0.iter()) {
            *field = wire.to_field()?;
        }

        Ok(MesaZkAppAccount {
            app_state,
            verification_key: match wire.verification_key.as_ref() {
                Some(vk) => Some(VerificationKeyWire::new(vk.try_into()?)),
                None => None,
            },
            zkapp_version: wire.zkapp_version.as_u32(),
            action_state,
            last_action_slot: Slot::from_u32(wire.last_action_slot.as_u32()),
            proved_state: wire.proved_state,
            zkapp_uri: (&wire.zkapp_uri).into(),
        })
    }
}

/// `Mina_ledger.Sync_ledger.Query.Stable.V2`.
#[derive(Clone, Debug, PartialEq, BinProtRead, BinProtWrite)]
pub enum SyncLedgerQuery {
    /// The hashes `depth` levels below this address: its two children for `depth = 1`,
    /// the `2^depth` leaves of the subtree otherwise.
    WhatChildHashes(MerkleAddressBinableArgStableV1, UInt64),
    /// The accounts under this address.
    WhatContents(MerkleAddressBinableArgStableV1),
    NumAccounts,
}

/// `Mina_ledger.Sync_ledger.Answer.Stable.V4`.
#[derive(Clone, Debug, PartialEq, BinProtRead, BinProtWrite)]
pub enum SyncLedgerAnswer {
    /// `2^depth` hashes, left to right.
    ChildHashesAre(List<LedgerHash>),
    ContentsAre(List<MesaAccountWire>),
    NumAccounts(UInt64, LedgerHash),
}

/// `answer_sync_ledger_query`, version 5: the only version Mesa daemons serve.
#[derive(Debug)]
pub struct AnswerSyncLedgerQueryV5;

impl RpcMethod for AnswerSyncLedgerQueryV5 {
    const NAME: RpcTag = b"answer_sync_ledger_query";
    const NAME_STR: &'static str = "answer_sync_ledger_query";
    const VERSION: Ver = 5;
    type Query = (LedgerHashV1, SyncLedgerQuery);
    type Response = RpcResult<SyncLedgerAnswer, core::Error>;
}
