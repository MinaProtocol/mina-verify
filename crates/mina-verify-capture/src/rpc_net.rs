//! libp2p transport for the RPC client: a minimal `NetworkBehaviour` +
//! `ConnectionHandler` that opens one outbound `coda/rpcs/0.0.1` substream per
//! connection and hands the raw stream up. `fetch_best_tip` dials a peer over the
//! Mina transport, gets the stream, and runs [`crate::rpc::rpc_best_tip`] on it.

use std::collections::VecDeque;
use std::task::{Context, Poll};
use std::time::Duration;

use libp2p::core::upgrade::ReadyUpgrade;
use libp2p::core::Endpoint;
use libp2p::futures::StreamExt;
use libp2p::swarm::handler::{ConnectionEvent, FullyNegotiatedOutbound};
use libp2p::swarm::{
    ConnectionDenied, ConnectionHandler, ConnectionHandlerEvent, ConnectionId, FromSwarm,
    KeepAlive, NetworkBehaviour, PollParameters, Stream, StreamProtocol, SubstreamProtocol,
    SwarmEvent, THandler, THandlerInEvent, THandlerOutEvent, ToSwarm,
};
use libp2p::{Multiaddr, PeerId, Swarm};
use void::Void;

use crate::rpc::RpcConn;
use crate::transport::ed25519::{Keypair as EdKeypair, SecretKey};
use binprot::{BinProtRead, BinProtWrite};
use mina_p2p_messages::common::{LedgerHashV1, StateBodyHashV1, StateHashV1};
use mina_p2p_messages::core;
use mina_p2p_messages::rpc::GetTransitionChainProofV1ForV2;
use mina_p2p_messages::rpc_kernel::{RpcMethod, RpcResult};
use mina_p2p_messages::v2::{LedgerHash, MinaBlockHeaderStableV2, StateHash};

const RPC_PROTOCOL: StreamProtocol = StreamProtocol::new("coda/rpcs/0.0.1");

/// Opens one outbound RPC substream and delivers the negotiated stream up.
#[derive(Default)]
struct RpcHandler {
    requested: bool,
    ready: VecDeque<Stream>,
}

impl ConnectionHandler for RpcHandler {
    type FromBehaviour = Void;
    type ToBehaviour = Stream;
    type Error = Void;
    type InboundProtocol = ReadyUpgrade<StreamProtocol>;
    type OutboundProtocol = ReadyUpgrade<StreamProtocol>;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = ();

    fn listen_protocol(&self) -> SubstreamProtocol<ReadyUpgrade<StreamProtocol>, ()> {
        SubstreamProtocol::new(ReadyUpgrade::new(RPC_PROTOCOL), ())
    }

    fn connection_keep_alive(&self) -> KeepAlive {
        KeepAlive::Yes
    }

    fn on_behaviour_event(&mut self, _: Void) {}

    fn poll(
        &mut self,
        _cx: &mut Context<'_>,
    ) -> Poll<ConnectionHandlerEvent<ReadyUpgrade<StreamProtocol>, (), Stream, Void>> {
        if !self.requested {
            self.requested = true;
            return Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest {
                protocol: SubstreamProtocol::new(ReadyUpgrade::new(RPC_PROTOCOL), ()),
            });
        }
        if let Some(stream) = self.ready.pop_front() {
            return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(stream));
        }
        Poll::Pending
    }

    fn on_connection_event(
        &mut self,
        event: ConnectionEvent<
            Self::InboundProtocol,
            Self::OutboundProtocol,
            Self::InboundOpenInfo,
            Self::OutboundOpenInfo,
        >,
    ) {
        if let ConnectionEvent::FullyNegotiatedOutbound(FullyNegotiatedOutbound {
            protocol: stream,
            ..
        }) = event
        {
            self.ready.push_back(stream);
        }
    }
}

/// Surfaces each opened RPC stream as a behaviour event.
#[derive(Default)]
struct RpcBehaviour {
    streams: VecDeque<Stream>,
}

impl NetworkBehaviour for RpcBehaviour {
    type ConnectionHandler = RpcHandler;
    type ToSwarm = Stream;

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(RpcHandler::default())
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(RpcHandler::default())
    }

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        stream: THandlerOutEvent<Self>,
    ) {
        self.streams.push_back(stream);
    }

    fn poll(
        &mut self,
        _: &mut Context<'_>,
        _: &mut impl PollParameters,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        if let Some(s) = self.streams.pop_front() {
            Poll::Ready(ToSwarm::GenerateEvent(s))
        } else {
            Poll::Pending
        }
    }

    fn on_swarm_event(&mut self, _: FromSwarm<Self::ConnectionHandler>) {}
}

/// Connect to a peer over Mina's transport, RPC `get_best_tip`, return the tip's header
/// (see [`crate::rpc::GetBestTipHeaderV3`] for why not the whole block).
pub async fn fetch_best_tip(
    chain_id: &str,
    peers: &[&str],
    deadline: Duration,
) -> Result<MinaBlockHeaderStableV2, String> {
    let addrs: Vec<Multiaddr> = peers
        .iter()
        .map(|s| s.parse().expect("multiaddr"))
        .collect();
    let local_key: libp2p::identity::Keypair = EdKeypair::from(SecretKey::generate()).into();
    let pnet_input = format!("/coda/0.0.1/{chain_id}");

    let mut swarm = crate::transport::swarm(
        local_key,
        pnet_input.as_bytes(),
        Vec::<Multiaddr>::new(),
        addrs.iter().cloned(),
        RpcBehaviour::default(),
    );

    let run = async {
        // Drive the swarm until a peer opens the RPC stream.
        let stream = loop {
            match swarm.next().await {
                Some(SwarmEvent::Behaviour(stream)) => break stream,
                _ => {}
            }
        };
        // Run the RPC while keeping the swarm polled (drives the muxer).
        let mut rpc = std::pin::pin!(crate::rpc::rpc_best_tip(stream));
        loop {
            tokio::select! {
                _ = swarm.next() => {}
                r = &mut rpc => return r,
            }
        }
    };

    tokio::select! {
        r = run => r,
        _ = tokio::time::sleep(deadline) => Err("deadline reached before fetching best tip".into()),
    }
}

/// Connect to a peer and issue a batch of `answer_sync_ledger_query` queries against one
/// ledger root, returning the answers in query order. The transport for trustless account
/// reads on-device: pair with `mina_verify::sync_ledger_queries` /
/// `mina_verify::verify_account_at_root`. Runs the queries over one persistent [`RpcConn`]
/// while keeping the swarm polled, exactly as [`fetch_best_tip`].
///
/// `M` is the RPC to speak. It is a parameter because the Mesa query, answer and account
/// types live with the account model in `mina-verify`, which this crate does not depend
/// on: pass `mina_verify::mesa::AnswerSyncLedgerQueryV5`.
pub async fn fetch_sync_ledger_answers<M, Q, A>(
    chain_id: &str,
    peers: &[&str],
    ledger_hash: LedgerHash,
    queries: &[Q],
    deadline: Duration,
) -> Result<Vec<A>, String>
where
    M: RpcMethod<Query = (LedgerHashV1, Q), Response = RpcResult<A, core::Error>>,
    Q: BinProtWrite + Clone,
    A: BinProtRead,
{
    let addrs: Vec<Multiaddr> = peers
        .iter()
        .map(|s| s.parse().expect("multiaddr"))
        .collect();
    let local_key: libp2p::identity::Keypair = EdKeypair::from(SecretKey::generate()).into();
    let pnet_input = format!("/coda/0.0.1/{chain_id}");

    let mut swarm = crate::transport::swarm(
        local_key,
        pnet_input.as_bytes(),
        Vec::<Multiaddr>::new(),
        addrs.iter().cloned(),
        RpcBehaviour::default(),
    );

    let root = ledger_hash.0.clone();

    let run = async {
        let stream = loop {
            match swarm.next().await {
                Some(SwarmEvent::Behaviour(stream)) => break stream,
                _ => {}
            }
        };
        let walk = async {
            let mut conn = RpcConn::open(stream).await?;
            let mut answers = Vec::with_capacity(queries.len());
            for query in queries {
                let resp = conn.call::<M>(&(root.clone(), query.clone())).await?;
                let answer = resp
                    .0
                    .map_err(|e| format!("sync-ledger rpc error: {e:?}"))?;
                answers.push(answer);
            }
            Ok::<_, String>(answers)
        };
        let mut walk = std::pin::pin!(walk);
        loop {
            tokio::select! {
                _ = swarm.next() => {}
                r = &mut walk => return r,
            }
        }
    };

    tokio::select! {
        r = run => r,
        _ = tokio::time::sleep(deadline) => Err("deadline reached before sync-ledger answers".into()),
    }
}

/// Connect to a peer, make one RPC call and return its response.
async fn call_once<M>(
    chain_id: &str,
    peers: &[&str],
    query: M::Query,
    deadline: Duration,
) -> Result<M::Response, String>
where
    M: RpcMethod,
    M::Query: BinProtWrite + Clone,
    M::Response: BinProtRead,
{
    let mut swarm = rpc_swarm(chain_id, peers)?;
    let run = async {
        let stream = first_rpc_stream(&mut swarm).await;
        let call = async {
            let mut conn = RpcConn::open(stream).await?;
            conn.call::<M>(&query).await
        };
        while_polling(&mut swarm, call).await
    };
    tokio::select! {
        r = run => r,
        _ = tokio::time::sleep(deadline) => Err(format!("deadline reached before {} answered", M::NAME_STR)),
    }
}

/// A swarm that dials `peers` on `chain_id`'s private network and opens one RPC stream on
/// each connection.
fn rpc_swarm(chain_id: &str, peers: &[&str]) -> Result<Swarm<RpcBehaviour>, String> {
    let addrs: Vec<Multiaddr> = peers
        .iter()
        .map(|s| s.parse().map_err(|e| format!("peer {s}: {e}")))
        .collect::<Result<_, _>>()?;
    let local_key: libp2p::identity::Keypair = EdKeypair::from(SecretKey::generate()).into();
    let pnet_input = format!("/coda/0.0.1/{chain_id}");
    Ok(crate::transport::swarm(
        local_key,
        pnet_input.as_bytes(),
        Vec::<Multiaddr>::new(),
        addrs,
        RpcBehaviour::default(),
    ))
}

/// Drive the swarm until the first peer connects and its RPC stream is open.
async fn first_rpc_stream(swarm: &mut Swarm<RpcBehaviour>) -> Stream {
    loop {
        if let Some(SwarmEvent::Behaviour(stream)) = swarm.next().await {
            return stream;
        }
    }
}

/// Run `work` while still polling the swarm. libp2p does nothing on its own: dials finish,
/// connection events are delivered and other peers' connections get handled only while the
/// swarm is polled. A swarm left alone during a call can stall it.
async fn while_polling<T>(
    swarm: &mut Swarm<RpcBehaviour>,
    work: impl std::future::Future<Output = T>,
) -> T {
    let mut work = std::pin::pin!(work);
    loop {
        tokio::select! {
            _ = swarm.next() => {}
            r = &mut work => return r,
        }
    }
}

/// Ask a peer to prove that `target` descends from an older block
/// (`get_transition_chain_proof`, version 1). The answer is the older block's state hash
/// and the body hashes of the blocks from there to `target`; check it with
/// `mina_verify::verify_transition_chain`. `None` when the peer does not have `target`.
///
/// Peers rate-limit this RPC (three calls a minute each).
pub async fn fetch_transition_chain_proof(
    chain_id: &str,
    peers: &[&str],
    target: &StateHash,
    deadline: Duration,
) -> Result<Option<(StateHashV1, Vec<StateBodyHashV1>)>, String> {
    let query: StateHashV1 = target.inner().0.clone();
    let proof =
        call_once::<GetTransitionChainProofV1ForV2>(chain_id, peers, query, deadline).await?;
    Ok(proof.map(|(init, body_hashes)| (init, body_hashes.into_iter().collect())))
}
