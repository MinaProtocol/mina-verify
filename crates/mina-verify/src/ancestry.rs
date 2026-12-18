//! Proof that one block descends from another, from hashes alone.
//!
//! A block's state hash is the Poseidon hash of its parent's state hash and its own state
//! body hash. Given one block's state hash and the body hashes of the blocks that follow
//! it, every later state hash follows, so that list proves a later block descends from the
//! first. Mina peers serve the list over `get_transition_chain_proof`, for blocks in their
//! transition frontier and root history (a few hundred blocks back).
//!
//! Nothing here touches the blockchain SNARK. The check rests on the hash alone, so it
//! still holds if the proof system is broken: a chain that links to a trusted checkpoint
//! this way cannot be a forged history.

use std::fmt;

use mina_p2p_messages::bigint::BigInt;
use mina_p2p_messages::v2::{MinaBaseStateBodyHashStableV1, StateHash};

/// Why a transition-chain proof was not accepted.
#[derive(Clone, Debug, PartialEq)]
pub enum AncestryError {
    /// A hash in the proof is not a field element.
    InvalidHash,
    /// Folding the proof does not end at the block it was asked for.
    WrongTarget { expected: StateHash, got: StateHash },
}

impl fmt::Display for AncestryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AncestryError::InvalidHash => write!(f, "a hash in the chain is not a field element"),
            AncestryError::WrongTarget { expected, got } => {
                write!(
                    f,
                    "the chain ends at {got}, not at the requested block {expected}"
                )
            }
        }
    }
}

impl std::error::Error for AncestryError {}

/// Check a transition-chain proof for `target`: start at `init` and fold in each body hash
/// to get the next state hash. When the fold ends at `target`, returns every state hash on
/// the chain, oldest first: `init` first, `target` last.
pub fn verify_transition_chain(
    target: &StateHash,
    init: &BigInt,
    body_hashes: &[BigInt],
) -> Result<Vec<StateHash>, AncestryError> {
    let init = StateHash::from_fp(init.to_field().map_err(|_| AncestryError::InvalidHash)?);
    let mut chain = Vec::with_capacity(body_hashes.len() + 1);
    chain.push(init);
    for body_hash in body_hashes {
        let parent = chain.last().expect("the chain starts with init");
        let body_hash = MinaBaseStateBodyHashStableV1(body_hash.clone());
        let next = StateHash::try_from_hashes(parent, &body_hash)
            .map_err(|_| AncestryError::InvalidHash)?;
        chain.push(next);
    }

    let end = chain.last().expect("the chain starts with init");
    if end != target {
        return Err(AncestryError::WrongTarget {
            expected: target.clone(),
            got: end.clone(),
        });
    }
    Ok(chain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use binprot::BinProtRead;

    // A devnet peer's answer to `get_transition_chain_proof` for block 604310: the state
    // hash of block 603720 and the 590 body hashes from there to 604310.
    const PROOF: &[u8] = include_bytes!("../tests/fixtures/devnet-604310-chain-proof.bin");
    const TARGET: &str = "3NLuKQmhHVKQ6s2LSjdEVHqb4uAbeUQuHxKt9v3XVnEqhUnEZdUL";
    const OLDEST: &str = "3NKXguhz9optaYjxSM6TLjvEtfGtFhsfFngiVF24ENUXRd9zpHou";
    /// Block 604015, half way along.
    const MIDDLE: (usize, &str) = (295, "3NKmERGwjk4wgVupZrU3kfWF9KswA2x7McMTxD2eH6sezF26Xaek");

    fn proof() -> (BigInt, Vec<BigInt>) {
        let mut bytes = PROOF;
        let proof = <(BigInt, Vec<BigInt>)>::binprot_read(&mut bytes).expect("a recorded proof");
        assert!(bytes.is_empty());
        proof
    }

    #[test]
    fn a_real_proof_links_every_block_to_the_target() {
        let target: StateHash = TARGET.parse().unwrap();
        let (init, body_hashes) = proof();

        let chain = verify_transition_chain(&target, &init, &body_hashes).unwrap();
        assert_eq!(chain.len(), 591);
        assert_eq!(chain[0].to_string(), OLDEST);
        assert_eq!(chain[MIDDLE.0].to_string(), MIDDLE.1);
        assert_eq!(chain[590], target);
    }

    #[test]
    fn a_proof_for_another_block_is_rejected() {
        let other: StateHash = MIDDLE.1.parse().unwrap();
        let (init, body_hashes) = proof();

        assert!(matches!(
            verify_transition_chain(&other, &init, &body_hashes),
            Err(AncestryError::WrongTarget { .. })
        ));
    }

    #[test]
    fn a_changed_body_hash_breaks_the_chain() {
        let target: StateHash = TARGET.parse().unwrap();
        let (init, mut body_hashes) = proof();
        body_hashes.swap(10, 11);

        assert!(matches!(
            verify_transition_chain(&target, &init, &body_hashes),
            Err(AncestryError::WrongTarget { .. })
        ));
    }
}
