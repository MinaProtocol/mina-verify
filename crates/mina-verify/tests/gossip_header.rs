//! A gossiped block is verified from its header alone.
//!
//! The fixture is the header of devnet block 603106 followed by the first 64 bytes of its
//! body, as a Mesa peer sent them. That block includes a zkApp command, so its body is in
//! a layout `mina-p2p-messages` cannot decode.
//!
//! The proof test needs a release build:
//!   cargo test --release -p mina-verify --test gossip_header -- --ignored

use mina_verify::{block_from_gossip_payload, header_from_gossip_payload, DecodeError, Verifier};

// Shared with the RPC client's test in mina-verify-capture.
const DEVNET_603106: &[u8] =
    include_bytes!("../../mina-verify-capture/tests/fixtures/devnet-603106-header.bin");
const DEVNET_603106_STATE_HASH: &str = "3NLxc42Z9tTkQHrgGfFEGMcVMy7itndXhbMkzHfu6BFJf8sCFyAm";

/// A consensus-gossip payload: the 8-byte length prefix, the message tag, the message.
fn gossip_payload(tag: u8, message: &[u8]) -> Vec<u8> {
    let mut payload = (1 + message.len() as u64).to_le_bytes().to_vec();
    payload.push(tag);
    payload.extend_from_slice(message);
    payload
}

#[test]
fn the_header_is_read_without_the_body() {
    let payload = gossip_payload(0, DEVNET_603106);

    let header = header_from_gossip_payload(&payload).expect("the header decodes");
    let consensus = &header.protocol_state.body.consensus_state;
    assert_eq!(consensus.blockchain_length.as_u32(), 603106);

    // The whole-block decode needs the body, which this payload does not have.
    assert!(block_from_gossip_payload(&payload).is_err());
}

#[test]
fn only_a_new_state_message_carries_a_header() {
    for pool_diff_tag in [1, 2] {
        let payload = gossip_payload(pool_diff_tag, DEVNET_603106);
        assert!(matches!(
            header_from_gossip_payload(&payload),
            Err(DecodeError::NotABlock)
        ));
    }
    for too_short in [&[][..], &[0u8; 8][..]] {
        assert!(matches!(
            header_from_gossip_payload(too_short),
            Err(DecodeError::TooShort)
        ));
    }
}

#[test]
#[ignore = "verifies a real proof; run with --release -- --ignored"]
fn a_block_with_a_zkapp_command_becomes_a_verified_tip() {
    let header = header_from_gossip_payload(&gossip_payload(0, DEVNET_603106)).unwrap();

    let tip = Verifier::devnet()
        .verify_tip(header)
        .expect("well-formed header")
        .expect("the proof verifies");
    assert_eq!(tip.height(), 603106);
    assert_eq!(tip.state_hash().to_string(), DEVNET_603106_STATE_HASH);
}
