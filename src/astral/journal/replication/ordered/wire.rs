//! Lab only. One request per pinned libp2p stream. Disconnects are
//! retryable. A malformed response is a test failure.
use super::{Command, Outcome, Placement};
use crate::{Config, Event, Node};
use anyhow::{Result, ensure};
use fabric_replica::ordered::{Reply, Request, Transport};
use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::{Multiaddr, PeerId, Stream, StreamProtocol, identity::Keypair, multiaddr::Protocol};
use libp2p_stream::Control;
use serde::{Serialize, de::DeserializeOwned};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    time::Duration,
};
use tokio::{task::JoinHandle, time::timeout};

const VOTE: StreamProtocol = StreamProtocol::new("/fabric/lab/vote/1");
const CLIENT: StreamProtocol = StreamProtocol::new("/fabric/lab/ordered-board/1");
const LIMIT: usize = fabric_replica::MAX_PAGE;

async fn write(stream: &mut Stream, msg: &impl Serialize) -> Result<()> {
    let mut bytes = Vec::new();
    ciborium::into_writer(msg, &mut bytes)?;
    ensure!(bytes.len() <= LIMIT, "frame too large");
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}

async fn read<T: DeserializeOwned>(stream: &mut Stream) -> Result<T> {
    let mut size = [0; 4];
    stream.read_exact(&mut size).await?;
    let size = u32::from_be_bytes(size) as usize;
    ensure!(size <= LIMIT, "frame too large");
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes).await?;
    Ok(ciborium::from_reader(bytes.as_slice())?)
}

#[derive(Clone)]
pub(super) struct Link {
    control: Control,
    pub isolated: Arc<AtomicBool>,
}

impl Link {
    async fn roundtrip<T: DeserializeOwned>(
        &mut self,
        to: PeerId,
        protocol: StreamProtocol,
        msg: &impl Serialize,
    ) -> Result<Option<T>> {
        let wait = if protocol == VOTE { 1 } else { 4 };
        let send = async {
            let Ok(mut stream) = self.control.open_stream(to, protocol).await else {
                return Ok::<_, anyhow::Error>(None);
            };
            write(&mut stream, msg).await?;
            Ok(Some(read(&mut stream).await?))
        };
        match timeout(Duration::from_secs(wait), send).await {
            Err(_) => Ok(None),
            Ok(Err(e)) if e.is::<std::io::Error>() => Ok(None),
            Ok(result) => result,
        }
    }

    pub async fn request(
        &mut self,
        order: &[PeerId],
        cmd: &Command,
    ) -> Result<Option<(PeerId, Outcome)>> {
        for &peer in order {
            match self.roundtrip(peer, CLIENT, cmd).await? {
                None | Some(Outcome::Unavailable) => continue,
                Some(result) => return Ok(Some((peer, result))),
            }
        }
        Ok(None)
    }
}

impl Transport for Link {
    async fn call(&mut self, peer: &str, req: Request) -> Result<Option<Reply>> {
        if self.isolated.load(SeqCst) {
            return Ok(None);
        }
        self.roundtrip(peer.parse()?, VOTE, &req).await
    }
}

pub(super) struct Endpoint {
    pub addr: Multiaddr,
    pub isolated: Arc<AtomicBool>,
    pub lose_reply: Arc<AtomicBool>,
    task: JoinHandle<Result<()>>,
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Endpoint {
    pub async fn start(
        key: Keypair,
        ids: &[PeerId],
        connect: &[&Endpoint],
        server: Option<(Placement, PeerId)>,
    ) -> Result<(Self, Link)> {
        let mut node = Node::new(
            key,
            Config {
                members: ids.iter().copied().collect(),
                ..Default::default()
            },
        )?;
        let streams = &node.swarm.behaviour().streams;
        let mut votes = streams.new_control().accept(VOTE)?;
        let mut clients = streams.new_control().accept(CLIENT)?;
        let isolated = Arc::new(AtomicBool::new(false));
        let lose_reply = Arc::new(AtomicBool::new(false));
        let link = Link {
            control: streams.new_control(),
            isolated: isolated.clone(),
        };
        let mut net = Link {
            control: streams.new_control(),
            isolated: isolated.clone(),
        };
        node.listen("/ip4/127.0.0.1/tcp/0".parse()?)?;
        let addr = loop {
            if let Event::NewListenAddr { address, .. } = node.next_event().await {
                break address.with(Protocol::P2p(node.id()));
            }
        };
        for endpoint in connect {
            node.dial(endpoint.addr.clone())?;
            loop {
                if let Event::ConnectionEstablished { peer_id, .. } = node.next_event().await {
                    ensure!(
                        endpoint.addr.iter().last() == Some(Protocol::P2p(peer_id)),
                        "unexpected connection"
                    );
                    break;
                }
            }
        }
        let drop_once = lose_reply.clone();
        // Keep draining libp2p's incoming stream while a proposal waits
        // on votes. Bound the queue and let callers retry overflow.
        let (enqueue, mut queued) = tokio::sync::mpsc::channel::<(PeerId, Stream)>(16);
        let task = tokio::spawn(async move {
            let serve = async {
                let Some((mut replica, client)) = server else {
                    return std::future::pending::<Result<()>>().await;
                };
                loop {
                    tokio::select! {
                        Some((peer, mut stream)) = votes.next() => {
                            if net.isolated.load(SeqCst) { continue; }
                            let reply = replica.receive(&peer.to_string(), read(&mut stream).await?)?;
                            write(&mut stream, &reply).await?;
                        }
                        Some((peer, mut stream)) = queued.recv() => {
                            ensure!(peer == client, "untrusted client");
                            let command: Command = read(&mut stream).await?;
                            let outcome = replica.execute(&mut net, command).await?;
                            if !drop_once.swap(false, SeqCst) {
                                write(&mut stream, &outcome).await?;
                            }
                        }
                    }
                }
            };
            tokio::pin!(serve);
            loop {
                tokio::select! {
                    _ = node.next_event() => {},
                    Some(request) = clients.next() => {let _ = enqueue.try_send(request);},
                    result = &mut serve => {
                        if let Err(ref error) = result { eprintln!("endpoint stopped: {error:#}"); }
                        return result
                    },
                }
            }
        });
        Ok((
            Self {
                addr,
                isolated,
                lose_reply,
                task,
            },
            link,
        ))
    }

    pub async fn stop(self) {
        let mut this = self;
        this.task.abort();
        if let Ok(result) = (&mut this.task).await {
            result.unwrap();
        }
    }
}
