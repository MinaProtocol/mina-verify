//! The embedded keys verify real post-Mesa devnet and mainnet blocks.
//!
//! Each network has its own blockchain verification key, and the Mesa hardfork replaced
//! both. These tests pin the keys this crate ships to a block each network actually
//! produced: the block must verify on its own network's key and on no other.
//!
//! A SNARK verification is seconds in release and minutes in an unoptimized debug build,
//! so these are `#[ignore]`d. Run explicitly:
//!
//! ```text
//! cargo test -p mina-verify --release --test post_mesa_networks -- --ignored
//! ```
//!
//! The fixtures are the `protocol_state` and `protocol_state_proof` of two precomputed
//! blocks from the public `mina_network_block_data` bucket (devnet 602788, mainnet 580859);
//! the rest of each block plays no part in proof verification and is left out.

use mina_verify::{Verifier, VerifierError};

const DEVNET_BLOCK: &str = include_str!("fixtures/devnet-602788.json");
const MAINNET_BLOCK: &str = include_str!("fixtures/mainnet-580859.json");

fn verifier(network: &str) -> Verifier {
    Verifier::for_network_offline(network).expect("embedded verification key")
}

#[test]
fn every_supported_network_ships_its_own_key() {
    let keys: Vec<&str> = mina_verify::SUPPORTED_NETWORKS
        .iter()
        .map(|network| Verifier::embedded_index_json(network).expect("embedded key"))
        .collect();
    assert_ne!(keys[0], keys[1], "devnet and mainnet keys differ");
}

#[test]
#[ignore = "heavy: runs a real SNARK verification — run with `--release -- --ignored`"]
fn devnet_block_verifies_on_the_devnet_key() {
    let block = verifier("devnet")
        .verify_precomputed_and_extract(DEVNET_BLOCK)
        .expect("a genuine devnet block must verify");

    assert_eq!(block.height, 602788);
    assert_eq!(
        block.state_hash.to_string(),
        "3NKc9rDwQDjYua93Bmqma4YR3XrxDRujEbBfwadDfcFZfCmGtgoW"
    );
    assert_eq!(
        block.previous_state_hash.to_string(),
        "3NLduCMu65oQ53RbAm3dBPSNb1grCsNiVTRA7eRKXaY7BrQYnfSN"
    );
    assert_eq!(
        block.staged_ledger_hash.to_string(),
        "jxZTrdUZ5sXAgXepjANYDEnpJePj6SqAKpVMHtPUqhYbiWGycby"
    );
}

#[test]
#[ignore = "heavy: runs a real SNARK verification — run with `--release -- --ignored`"]
fn mainnet_block_verifies_on_the_mainnet_key() {
    let block = verifier("mainnet")
        .verify_precomputed_and_extract(MAINNET_BLOCK)
        .expect("a genuine mainnet block must verify");

    assert_eq!(block.height, 580859);
    assert_eq!(
        block.state_hash.to_string(),
        "3NLFZzvrrB5W8FQjBAN92MxhtXmiJMkGXDxQDzJaK7kxtG2WzgKC"
    );
    assert_eq!(
        block.previous_state_hash.to_string(),
        "3NKqbieeuhDzsRzCfQySZQbQ7iGk3xNHNtrtojkBnVJ13XHqhge7"
    );
    assert_eq!(
        block.staged_ledger_hash.to_string(),
        "jxw1ETV4TPki6oVLs7v1VjjBk51yB6TYAfBmCrXJwGTdTtJBqnw"
    );
}

#[test]
#[ignore = "heavy: runs a real SNARK verification — run with `--release -- --ignored`"]
fn a_block_is_rejected_on_the_other_networks_key() {
    for (network, block) in [("mainnet", DEVNET_BLOCK), ("devnet", MAINNET_BLOCK)] {
        match verifier(network).verify_precomputed_and_extract(block) {
            Err(VerifierError::ProofInvalid) => {}
            other => panic!("expected ProofInvalid on the {network} key, got {other:?}"),
        }
    }
}

#[test]
#[ignore = "heavy: runs a real SNARK verification — run with `--release -- --ignored`"]
fn a_tampered_block_is_rejected() {
    // Change the proven block height. The block still decodes, but its public input no
    // longer matches the proof.
    let mut block: serde_json::Value = serde_json::from_str(DEVNET_BLOCK).unwrap();
    block["data"]["protocol_state"]["body"]["consensus_state"]["blockchain_length"] =
        serde_json::json!("999999");

    match verifier("devnet").verify_precomputed_and_extract(&block.to_string()) {
        Err(VerifierError::ProofInvalid) => {}
        other => panic!("expected ProofInvalid for a tampered block, got {other:?}"),
    }
}
