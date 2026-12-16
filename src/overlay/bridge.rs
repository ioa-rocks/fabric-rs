//! Each direction uses its own long-lived stream. Each destination has a
//! bounded queue so one stalled stream cannot stall the entire interface.
use super::routes::Routes;
use crate::{auth, wire};
use futures::StreamExt;
use libp2p::{PeerId, Stream, StreamProtocol};
use libp2p_stream::{Control, IncomingStreams};
use std::{collections::HashMap, io, sync::Arc, time::Duration};
use tokio::{
    sync::{mpsc, watch},
    task::{AbortHandle, JoinSet},
    time::{sleep, timeout},
};

pub const PROTOCOL: StreamProtocol = StreamProtocol::new("/fabric/tun/1");
const DEADLINE: Duration = Duration::from_secs(5);
const MAX_PACKET: usize = 65535;
const QUEUE: usize = 64;
type View = watch::Receiver<Routes>;

pub(super) trait Device: Send + Sync + 'static {
    fn receive(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
    fn inject(&self, packet: &[u8]) -> io::Result<usize>;
}

fn now() -> u64 {
    auth::now().unwrap_or(u64::MAX)
}

async fn inbound(device: Arc<impl Device>, peer: PeerId, mut stream: Stream, view: View) {
    while let Ok(mut pkt) = wire::read(MAX_PACKET, &mut stream).await {
        if !view.borrow().to_device(peer, &mut pkt, now()) {
            continue;
        }
        match device.inject(&pkt) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
    }
}

async fn outbound(
    mut control: Control,
    peer: PeerId,
    mut packets: mpsc::Receiver<Vec<u8>>,
    view: View,
) {
    let mut stream = None;
    while let Some(packet) = packets.recv().await {
        if stream.is_none() {
            match timeout(DEADLINE, control.open_stream(peer, PROTOCOL)).await {
                Ok(Ok(opened)) => stream = Some(opened),
                _ => {
                    sleep(DEADLINE).await;
                    while packets.try_recv().is_ok() {}
                    continue;
                }
            }
        }
        // Recheck after any queueing or protocol negotiation.
        if view.borrow().outbound(&packet, now()) != Some(peer) {
            continue;
        }
        let Some(target) = stream.as_mut() else {
            continue;
        };
        if !matches!(
            timeout(DEADLINE, wire::write(MAX_PACKET, target, packet)).await,
            Ok(Ok(()))
        ) {
            stream = None;
        }
    }
}

struct Sender {
    queue: mpsc::Sender<Vec<u8>>,
    worker: AbortHandle,
}

pub(super) async fn run(
    device: impl Device,
    control: Control,
    mut incoming: IncomingStreams,
    mut view: View,
) -> io::Result<()> {
    let device = Arc::new(device);
    let mut workers = JoinSet::new();
    let mut writers = HashMap::<PeerId, Sender>::new();
    let mut readers = HashMap::<PeerId, AbortHandle>::new();
    let mut buf = vec![0; MAX_PACKET];
    loop {
        tokio::select! {
            result = view.changed() => {
                if result.is_err() {
                    return Ok(());
                }
                let routes = view.borrow_and_update();
                let at = now();
                writers.retain(|peer, writer| {
                    if routes.online(peer, at) {
                        return true;
                    }
                    writer.worker.abort();
                    false
                });
                readers.retain(|peer, reader| {
                    if routes.online(peer, at) {
                        return true;
                    }
                    reader.abort();
                    false
                });
            }
            result = device.receive(&mut buf) => {
                let size = result?;
                if size == 0 {
                    return Ok(());
                }
                let packet = &mut buf[..size];
                let Some(peer) = view.borrow().device_packet(packet, now()) else {
                    continue;
                };
                let writer = writers.entry(peer).or_insert_with(|| {
                    let (queue, packets) = mpsc::channel(QUEUE);
                    let worker = workers.spawn(outbound(control.clone(), peer, packets, view.clone()));
                    Sender { queue, worker }
                });
                // IP is lossy. Drop on saturation instead of blocking other peers.
                let _ = writer.queue.try_send(packet.to_vec());
            }
            next = incoming.next() => {
                let Some((peer, stream)) = next else {
                    return Ok(());
                };
                if !view.borrow().online(&peer, now()) {
                    continue;
                }
                let reader = workers.spawn(inbound(device.clone(), peer, stream, view.clone()));
                if let Some(previous) = readers.insert(peer, reader) {
                    previous.abort();
                }
            }
            _ = workers.join_next(), if !workers.is_empty() => {}
        }
    }
}
