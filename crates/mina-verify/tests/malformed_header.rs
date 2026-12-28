//! A header a peer made up is refused, whatever its shape.
//!
//! Each case changes one field of devnet block 603738 to a length the wire format allows
//! and the protocol does not. The verifier must answer "no", not panic.
//!
//! The proof tests need a release build:
//!   cargo test --release -p mina-verify --test malformed_header -- --include-ignored

use std::sync::Arc;

use binprot::{BinProtRead, BinProtWrite};
use mina_p2p_messages::v2::ConsensusVrfOutputTruncatedStableV1;
use mina_verify::{block_from_binprot, BlockHeader, Verifier};

const DEVNET_603738: &[u8] = include_bytes!("fixtures/devnet-603738-zkapp-block.bin");

/// The number of bytes a VRF output has.
const VRF_OUTPUT_LEN: usize = 32;
/// The number of rounds a wrap proof's bulletproof has.
const WRAP_ROUNDS: usize = 15;

fn header() -> BlockHeader {
    block_from_binprot(DEVNET_603738)
        .expect("the fixture decodes")
        .header
}

/// The header as a peer would receive it.
fn over_the_wire(header: &BlockHeader) -> BlockHeader {
    let mut bytes = Vec::new();
    header.binprot_write(&mut bytes).expect("encodes");
    BlockHeader::binprot_read(&mut bytes.as_slice()).expect("the wire format allows it")
}

fn with_vrf_output_len(len: usize) -> BlockHeader {
    let mut header = header();
    let output = &mut header.protocol_state.body.consensus_state.last_vrf_output;
    let mut bytes = output.to_vec();
    bytes.resize(len, 0);
    *output = ConsensusVrfOutputTruncatedStableV1(bytes.into());
    over_the_wire(&header)
}

fn with_bulletproof_rounds(rounds: usize) -> BlockHeader {
    let mut header = header();
    let proof = Arc::make_mut(&mut header.protocol_state_proof);
    let lr = &mut proof.0.proof.bulletproof.lr;
    *lr = lr.iter().cloned().cycle().take(rounds).collect();
    over_the_wire(&header)
}

/// Whether the proof verifies. A malformed field is a refusal too.
fn accepts(verifier: &Verifier, header: BlockHeader) -> bool {
    matches!(verifier.verify_tip(header), Ok(Some(_)))
}

#[test]
fn a_vrf_output_of_any_length_has_a_state_hash() {
    let expected = header().try_hash().unwrap();
    assert_eq!(
        with_vrf_output_len(VRF_OUTPUT_LEN).try_hash().unwrap(),
        expected
    );
    for len in [0, 1, VRF_OUTPUT_LEN - 1] {
        assert_ne!(with_vrf_output_len(len).try_hash().unwrap(), expected);
    }
}

#[test]
#[ignore = "verifies a real proof; run with --release -- --ignored"]
fn a_header_with_a_short_vrf_output_is_refused() {
    let verifier = Verifier::devnet();
    assert!(accepts(&verifier, with_vrf_output_len(VRF_OUTPUT_LEN)));
    for len in [0, 1, VRF_OUTPUT_LEN - 1] {
        assert!(!accepts(&verifier, with_vrf_output_len(len)), "{len} bytes");
    }
}

#[test]
#[ignore = "verifies a real proof; run with --release -- --ignored"]
fn a_header_with_a_wrong_number_of_bulletproof_rounds_is_refused() {
    let verifier = Verifier::devnet();
    assert!(accepts(&verifier, with_bulletproof_rounds(WRAP_ROUNDS)));
    for rounds in [0, WRAP_ROUNDS - 1, WRAP_ROUNDS + 1] {
        assert!(
            !accepts(&verifier, with_bulletproof_rounds(rounds)),
            "{rounds} rounds"
        );
    }
}
