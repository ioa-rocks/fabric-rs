//! Authoritative single-label per-circle answers. Never forward or recurse.
use super::routes::Routes;
use crate::auth;
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{DNSClass, RData, Record, RecordType, rdata::A},
};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    process::Command,
    sync::watch,
    task::JoinSet,
    time::timeout,
};

const MAX_QUERY: usize = 4096;

fn answer(raw: &[u8], routes: &Routes, zone: &str, now: u64) -> Option<Vec<u8>> {
    let query = Message::from_vec(raw).ok()?;
    if query.metadata.message_type != MessageType::Query {
        return None;
    }
    let mut response = Message::response(query.metadata.id, query.metadata.op_code);
    response.metadata.authoritative = true;
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.metadata.response_code = match query.queries.as_slice() {
        [q] if query.metadata.op_code == OpCode::Query && q.query_class == DNSClass::IN => {
            response.queries.push(q.clone());
            let labels = q.name.iter().collect::<Vec<_>>();
            match &labels[..] {
                [host, suffix]
                    if suffix.eq_ignore_ascii_case(zone.as_bytes()) && host.is_ascii() =>
                {
                    if let Some(ip) = routes.resolve(std::str::from_utf8(host).ok()?, now) {
                        if q.query_type == RecordType::A {
                            response.answers.push(Record::from_rdata(
                                q.name.clone(),
                                30,
                                RData::A(A(ip)),
                            ));
                        }
                        ResponseCode::NoError
                    } else {
                        ResponseCode::NXDomain
                    }
                }
                _ => ResponseCode::Refused,
            }
        }
        [_] => ResponseCode::Refused,
        _ => ResponseCode::FormErr,
    };
    response.to_vec().ok()
}

async fn tcp(mut socket: TcpStream, view: watch::Receiver<Routes>, zone: String) -> io::Result<()> {
    let mut buf = [0; MAX_QUERY];
    loop {
        let len = usize::from(socket.read_u16().await?);
        if len > buf.len() {
            return Ok(());
        }
        socket.read_exact(&mut buf[..len]).await?;
        let reply = answer(
            &buf[..len],
            &view.borrow(),
            &zone,
            auth::now().unwrap_or(u64::MAX),
        );
        let Some(reply) = reply else { return Ok(()) };
        socket.write_u16(reply.len() as u16).await?;
        socket.write_all(&reply).await?;
    }
}

pub(super) struct Server {
    udp: UdpSocket,
    tcp: TcpListener,
}

impl Server {
    #[cfg(test)]
    pub fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.tcp.local_addr()
    }

    pub async fn bind(ip: Ipv4Addr, port: u16) -> io::Result<Self> {
        let tcp = TcpListener::bind(SocketAddrV4::new(ip, port)).await?;
        let udp = UdpSocket::bind(tcp.local_addr()?).await?;
        Ok(Self { tcp, udp })
    }

    pub async fn run(self, view: watch::Receiver<Routes>, zone: String) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        let mut buf = [0; MAX_QUERY];
        loop {
            tokio::select! {
                result = self.udp.recv_from(&mut buf) => {
                    let (n, src) = result?;
                    let now = auth::now().unwrap_or(u64::MAX);
                    let reply = answer(&buf[..n], &view.borrow(), &zone, now);
                    if let Some(reply) = reply {
                        let _ = self.udp.send_to(&reply, src).await;
                    }
                }
                result = self.tcp.accept(), if tasks.len() < 32 => {
                    let (socket, _) = result?;
                    tasks.spawn(timeout(Duration::from_secs(10), tcp(socket, view.clone(),zone.clone())));
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    }
}

pub async fn register(ip: Ipv4Addr, name: &str, zone: &str) -> io::Result<()> {
    // Install the routing domain first. If this fails, don't register
    // a server on an unscoped link.
    for (setting, value) in [("domain", format!("~{zone}")), ("dns", ip.to_string())] {
        let status = timeout(
            Duration::from_secs(5),
            Command::new("/usr/bin/resolvectl")
                // Older resolvectl versions reject --no-ask-password. The service
                // has no interactive terminal and the command has a fixed timeout.
                .stdin(std::process::Stdio::null())
                .args([setting, name, &value])
                .kill_on_drop(true)
                .status(),
        )
        .await??;
        if !status.success() {
            return Err(io::Error::other(format!("resolvectl {setting} failed")));
        }
    }
    println!("Registered ~{zone} on {name}");
    Ok(())
}
