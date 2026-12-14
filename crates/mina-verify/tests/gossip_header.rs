//! A gossiped block is verified from its header alone.
//!
//! The fixture is devnet block 603738, whole, as a Mesa peer sent it. It includes a zkApp
//! command, so its body is in a layout `mina-p2p-messages` cannot decode.
//!
//! The proof test needs a release build:
//!   cargo test --release -p mina-verify --test gossip_header -- --ignored

use mina_verify::{block_from_gossip_payload, header_from_gossip_payload, DecodeError, Verifier};

const DEVNET_603738: &[u8] = include_bytes!("fixtures/devnet-603738-zkapp-block.bin");
const DEVNET_603738_STATE_HASH: &str = "3NKxj76RhTvpmCuqbBvpNohQ494k4u7J5RZ6MjdC9nE9vEn9tvgD";

/// A consensus-gossip payload: the 8-byte length prefix, the message tag, the message.
fn gossip_payload(tag: u8, message: &[u8]) -> Vec<u8> {
    let mut payload = (1 + message.len() as u64).to_le_bytes().to_vec();
    payload.push(tag);
    payload.extend_from_slice(message);
    payload
}

#[test]
fn the_header_is_read_where_the_whole_block_cannot_be() {
    let payload = gossip_payload(0, DEVNET_603738);

    // The body's zkApp command is in the Mesa layout.
    assert!(matches!(
        block_from_gossip_payload(&payload),
        Err(DecodeError::Binprot(_))
    ));

    let header = header_from_gossip_payload(&payload).expect("the header decodes");
    let consensus = &header.protocol_state.body.consensus_state;
    assert_eq!(consensus.blockchain_length.as_u32(), 603738);
}

#[test]
fn only_a_new_state_message_carries_a_header() {
    for pool_diff_tag in [1, 2] {
        let payload = gossip_payload(pool_diff_tag, DEVNET_603738);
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
    let header = header_from_gossip_payload(&gossip_payload(0, DEVNET_603738)).unwrap();

    let tip = Verifier::devnet()
        .verify_tip(header)
        .expect("well-formed header")
        .expect("the proof verifies");
    assert_eq!(tip.height(), 603738);
    assert_eq!(tip.state_hash().to_string(), DEVNET_603738_STATE_HASH);
}
