//! Optional Linux interface. One owner ties all worker lifetimes to the mesh.
mod bridge;
mod dns;
mod link;
pub(crate) use link::Link;
mod routes;
#[cfg(test)]
mod tests;
mod translate;

use crate::auth::Member;
use anyhow::{Result, ensure};
use ipnet::Ipv4Net;
use libp2p::PeerId;
use libp2p_stream::Control;
use routes::Routes;
use std::{
    collections::{HashMap, HashSet},
    io,
    path::Path,
};
use tokio::{
    sync::watch,
    task::{AbortHandle, JoinSet},
};
use tun_rs::{AsyncDevice, DeviceBuilder};

impl bridge::Device for AsyncDevice {
    async fn receive(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.recv(buf).await
    }
    fn inject(&self, packet: &[u8]) -> io::Result<usize> {
        self.try_send(packet)
    }
}

fn open(link: &Link, local: Ipv4Net) -> Result<AsyncDevice> {
    ensure!(local.prefix_len() > 0, "refusing a default route");
    ensure!(
        !Path::new("/sys/class/net").join(&link.name).try_exists()?,
        "{} already exists",
        link.name
    );
    Ok(DeviceBuilder::new()
        .name(&link.name)
        .mtu(1400)
        .ipv4(local.addr(), local.prefix_len(), None)
        .enable(true)
        .build_async()?)
}

pub(crate) struct Overlay {
    pub link: Link,
    view: watch::Sender<Routes>,
    bridge: AbortHandle,
    dns: Option<AbortHandle>,
    _tasks: JoinSet<()>,
}

impl Overlay {
    pub fn active(&self) -> bool {
        !self.bridge.is_finished()
    }

    pub fn serving_dns(&self) -> bool {
        self.active() && self.dns.as_ref().is_some_and(|task| !task.is_finished())
    }

    pub fn network(&self) -> Ipv4Net {
        self.view.borrow().interface
    }

    pub fn local_ip(&self, m: &Member, now: u64) -> Option<Ipv4Net> {
        self.view.borrow().local_ip(m.peer, m.tun?.addr(), now)
    }

    pub async fn start(
        local: PeerId,
        members: &HashMap<PeerId, &Member>,
        mut control: Control,
        dns: bool,
        link: Link,
    ) -> Result<Option<Self>> {
        let Some(mut routes) = Routes::build(local, members, HashSet::new(), link.peers.as_ref())
        else {
            return Ok(None);
        };
        let (address, device) = link.open_network(routes.local, |addr| open(&link, addr))?;
        routes.interface = address;
        let streams = control.accept(bridge::PROTOCOL)?;
        let (view, reader) = watch::channel(routes);
        let mut tasks = JoinSet::new();
        let bridge_view = reader.clone();
        let bridge = tasks.spawn(async move {
            if let Err(e) = bridge::run(device, control, streams, bridge_view).await {
                eprintln!("TUN stopped: {e}");
            }
        });
        println!(
            "TUN {} up {address} (signed {})",
            link.name,
            view.borrow().local
        );
        let mut server_task = None;
        if dns {
            match dns::Server::bind(address.addr(), 53).await {
                Err(e) => eprintln!("DNS unavailable: {e}"),
                Ok(server) => {
                    println!("DNS serving .{} at {}:53", link.suffix, address.addr());
                    let suffix = link.suffix.clone();
                    server_task = Some(tasks.spawn(async move {
                        if let Err(e) = server.run(reader, suffix).await {
                            eprintln!("DNS stopped: {e}")
                        }
                    }));
                    let name = link.name.clone();
                    let suffix = link.suffix.clone();
                    tasks.spawn(async move {
                        if let Err(e) = dns::register(address.addr(), &name, &suffix).await {
                            eprintln!("DNS registration unavailable: {e}")
                        }
                    });
                }
            }
        }
        Ok(Some(Self {
            link,
            view,
            bridge,
            dns: server_task,
            _tasks: tasks,
        }))
    }

    /// A local renumber or scope withdrawal invalidates the kernel interface.
    pub fn update(
        &self,
        local: PeerId,
        members: &HashMap<PeerId, &Member>,
        connected: HashSet<PeerId>,
    ) -> bool {
        let Some(mut next) = Routes::build(local, members, connected, self.link.peers.as_ref())
        else {
            return false;
        };
        if next.local != self.view.borrow().local {
            return false;
        }
        next.interface = self.network();
        self.view.send_if_modified(|prev| {
            if *prev == next {
                return false;
            }
            *prev = next;
            true
        });
        true
    }
}
