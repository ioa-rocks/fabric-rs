//! Gate discovery. DNS can supply a peer pin, but cannot replace the
//! independently supplied circle DID.
use super::files::Workspace;
use crate::{Node, autorelay};
use anyhow::{Context, Result, ensure};
use hickory_proto::rr::RData;
use hickory_resolver::TokioResolver;
use libp2p::{Multiaddr, PeerId, multiaddr::Protocol, swarm::dial_opts::DialOpts};
use std::path::Path;

pub(crate) fn hostname(input: &str) -> Result<&str> {
    let host = input.strip_suffix('.').unwrap_or(input);
    ensure!(
        host.len() <= 245
            && host.split('.').all(|part| (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')),
        "invalid gate hostname"
    );
    Ok(host)
}

fn txt(peer: PeerId, circle: &str) -> String {
    format!("v=fabric1; peer={peer}; ns={circle}")
}

pub fn announce(state: &Path, host: &str) -> Result<()> {
    let host = hostname(host)?;
    let workspace = Workspace::open(state, false)?;
    let (card, _, _) = workspace.load()?;
    let record = txt(workspace.device.public().to_peer_id(), &card.did);
    println!("_fabric.{host}. 300 IN TXT \"{record}\"");
    Ok(())
}

fn parse(record: &str, circle: &str) -> Result<Option<PeerId>> {
    let mut peer = None;
    for field in record.split(|c: char| c == ';' || c.is_whitespace()) {
        match field.split_once('=') {
            Some(("peer", id)) => {
                ensure!(peer.is_none(), "duplicate DNS peer pin");
                peer = Some(id.parse()?);
            }
            Some(("ns", did)) => ensure!(did == circle, "DNS circle mismatch"),
            Some(("v", v)) if v != "fabric1" => return Ok(None),
            _ => {}
        }
    }
    Ok(peer)
}

pub(super) struct Contact {
    pub peer: PeerId,
    addresses: Vec<Multiaddr>,
}

impl Contact {
    pub async fn resolve(input: &str, circle: &str) -> Result<Self> {
        if input.starts_with('/') {
            let (peer, addr) = autorelay::split_pin(input.parse()?)?;
            return Ok(Self {
                peer,
                addresses: vec![addr],
            });
        }
        let resolver = TokioResolver::builder_tokio()?.build()?;
        Self::lookup(&resolver, input, circle).await
    }

    async fn lookup(resolver: &TokioResolver, input: &str, circle: &str) -> Result<Self> {
        let (host, port) = match input.split_once(':') {
            Some((host, p)) => (hostname(host)?, p.parse::<u16>()?),
            None => (hostname(input)?, 4517),
        };
        ensure!(port > 0, "invalid gate port");
        let query = format!("_fabric.{host}.");
        let records = resolver
            .txt_lookup(query.clone())
            .await
            .with_context(|| format!("looking up {query}"))?;
        let mut found = None;
        for record in records.answers() {
            let RData::TXT(text) = &record.data else {
                continue;
            };
            let Ok(text) = String::from_utf8(text.txt_data.concat()) else {
                continue;
            };
            if let Some(id) = parse(&text, circle)? {
                ensure!(found.is_none_or(|prev| prev == id), "conflicting gate pins");
                found = Some(id);
            }
        }
        Ok(Self {
            peer: found.context("missing DNS peer pin")?,
            addresses: vec![
                format!("/dns4/{host}/udp/{port}/quic-v1").parse()?,
                format!("/dns4/{host}/tcp/{port}").parse()?,
            ],
        })
    }

    pub fn pins(&self) -> Vec<String> {
        self.addresses
            .iter()
            .map(|a| a.clone().with(Protocol::P2p(self.peer)).to_string())
            .collect()
    }

    pub fn dial(&self, node: &mut Node) -> Result<()> {
        let opts = DialOpts::peer_id(self.peer)
            .addresses(self.addresses.clone())
            .build();
        node.swarm.dial(opts)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::Message,
        rr::{Record, rdata::TXT},
    };
    use hickory_resolver::{
        config::{NameServerConfig, ResolverConfig},
        net::runtime::TokioRuntimeProvider,
    };
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn discovers_both_transports_from_split_txt_and_checks_circle() -> Result<()> {
        let peer = PeerId::random();
        let record = txt(peer, "circle");
        assert!(parse(&record, "other").is_err());
        assert!(parse(&format!("{record}; peer={peer}"), "circle").is_err());
        let server = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = server.local_addr()?;
        let mut ns = NameServerConfig::udp(addr.ip());
        ns.connections[0].port = addr.port();
        let config = ResolverConfig::from_parts(None, vec![], vec![ns]);
        let resolver =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default()).build()?;
        let worker = tokio::spawn(async move {
            let mut buf = [0; 1024];
            let (size, client) = server.recv_from(&mut buf).await?;
            let query = Message::from_vec(&buf[..size])?;
            let name = query.queries[0].name.clone();
            assert_eq!(name.to_string().to_ascii_lowercase(), "_fabric.gate.test.");
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            response.queries = query.queries;
            let data = TXT::try_new(record.as_bytes().chunks(16))?;
            response
                .answers
                .push(Record::from_rdata(name, 30, RData::TXT(data)));
            server.send_to(&response.to_vec()?, client).await?;
            Ok::<_, anyhow::Error>(())
        });
        let gate = Contact::lookup(&resolver, "gate.test:1234", "circle").await?;
        worker.await??;
        assert_eq!(
            gate.pins(),
            [
                format!("/dns4/gate.test/udp/1234/quic-v1/p2p/{peer}"),
                format!("/dns4/gate.test/tcp/1234/p2p/{peer}")
            ]
        );
        Ok(())
    }
}
