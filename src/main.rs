use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use fabric_rs::circle::{cli, selection::Selection};
use fabric_rs::{BehaviourEvent, Config, Event, Node};
use libp2p::{Multiaddr, PeerId, identity::Keypair};

#[derive(Parser)]
#[command(version = fabric_rs::VERSION, about = "Fabric networking and circle administration")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Manage durable queues, deliver work and collect replies.
    Astral(fabric_rs::astral::cli::Astral),
    /// Manage signed Vault buckets and their contents.
    Bucket(fabric_rs::vault::cli::Bucket),
    /// Check or upgrade installed Rust services over SSH.
    Deploy(fabric_rs::operations::Deploy),
    /// Import a stopped single-circle Go gate into a new Rust workspace.
    ImportGate(fabric_rs::circle::import::Gate),
    /// Manage resolver permissions for the native system service.
    #[command(subcommand)]
    Dns(fabric_rs::operations::Dns),
    /// Create or show a native device DID.
    Device(cli::Device),
    /// Manage the workspace's circle.
    Circle(cli::Circle),
    /// Inspect or change persistent settings for the next native startup.
    Config(fabric_rs::circle::config::Command),
    /// Install a signed admission or explicitly accept co-ownership.
    Join(cli::Join),
    /// Print this node's _fabric DNS record for a gate hostname.
    AnnounceTxt {
        #[command(flatten)]
        selection: Selection,
        host: String,
    },
    /// Ask a listed gate for admission to a pinned circle.
    Request(fabric_rs::circle::request::Request),
    /// List or decide requests through an authenticated gate.
    Queue(fabric_rs::circle::operator::Queue),
    /// Show the live roster, listeners and authenticated links as JSON.
    Status {
        #[command(flatten)]
        selection: Selection,
        /// Include each enabled, unavailable and retired circle.
        #[arg(long, conflicts_with = "in_circle")]
        all: bool,
    },
    /// Show live links observed by this node and connected circle members.
    Graph {
        #[command(flatten)]
        selection: Selection,
        #[arg(long)]
        json: bool,
    },
    /// Run the native mesh and follow signed local changes.
    Up {
        #[arg(long)]
        state: PathBuf,
        /// List service paths without starting the node.
        #[arg(long)]
        paths: bool,
        /// Host a listed join queue managed through the local socket.
        #[arg(long)]
        queue: bool,
        /// Host a listed join queue managed by this authenticated remote PeerId.
        #[arg(long, conflicts_with = "queue")]
        queue_admin: Option<PeerId>,
        /// Accept incoming introductions from peers absent from the roster.
        #[arg(long)]
        listed: bool,
        /// Serve circuit-v2 over connections authenticated to this circle.
        #[arg(long)]
        relay: bool,
        /// Public direct TCP or QUIC multiaddr, without a PeerId. Repeat as needed.
        #[arg(long)]
        announce: Vec<Multiaddr>,
        /// Additional bootstrap multiaddr ending in /p2p/ID.
        #[arg(long)]
        pin: Vec<Multiaddr>,
        #[arg(long)]
        no_tun: bool,
        #[arg(long)]
        no_dns: bool,
        /// Leave the local Vault service disabled.
        #[arg(long)]
        no_vault: bool,
    },
    /// Create a new Ed25519 device key and print its PeerId.
    Init { key: PathBuf },
    /// Check signed Go state or run a bounded, read-only peer trial.
    Probe {
        #[arg(long)]
        state: PathBuf,
        /// Validate the roster and addresses offline, without binding or dialing.
        #[arg(long)]
        check: bool,
        #[arg(long, default_value_t=12, value_parser=clap::value_parser!(u64).range(1..=60))]
        seconds: u64,
    },
    /// Sync one circle, using Go state as read-only input and a separate Rust store.
    Mesh {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        store: PathBuf,
        /// Skip the optional Linux IPv4 bridge.
        #[arg(long)]
        no_tun: bool,
        /// Skip the .fabric resolver.
        #[arg(long)]
        no_dns: bool,
        /// Trial a listed relay and queue with the saved announcements and this operator.
        #[arg(long, value_name = "OPERATOR_PEER_ID", requires = "seconds")]
        gate_trial: Option<PeerId>,
        /// Defer direct connections to this member for six seconds to exercise a circuit.
        #[arg(long, value_name = "PEER_ID")]
        relay_first: Option<PeerId>,
        /// Stop after a bounded trial. By default the mesh runs until Ctrl-C.
        #[arg(long, value_parser=clap::value_parser!(u64).range(1..=3600))]
        seconds: Option<u64>,
    },
    /// Run a node until Ctrl-C. Repeat address and peer flags as needed.
    Run {
        key: PathBuf,
        #[arg(long)]
        member: Vec<PeerId>,
        #[arg(long)]
        revoked: Vec<PeerId>,
        /// Give unknown inbound peers a 30-second grace period.
        #[arg(long)]
        listed: bool,
        /// Offer circuit-v2 service to members at an announced address.
        #[arg(long)]
        relay: bool,
        #[arg(long, default_values = ["/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/udp/0/quic-v1"])]
        listen: Vec<Multiaddr>,
        #[arg(long)]
        announce: Vec<Multiaddr>,
        /// Direct address ending in /p2p/ID of a configured member.
        #[arg(long)]
        lighthouse: Vec<Multiaddr>,
        /// Cap pending and active relay reservations. Zero disables them.
        #[arg(long, default_value_t = 2)]
        slots: usize,
        #[arg(long)]
        dial: Vec<Multiaddr>,
    },
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Astral(client) => client.run().await?,
        Command::Bucket(cmd) => cmd.run().await?,
        Command::Deploy(deploy) => deploy.run()?,
        Command::ImportGate(gate) => gate.run()?,
        Command::Dns(cmd) => cmd.run()?,
        Command::Device(device) => device.run()?,
        Command::Circle(circle) => circle.run()?,
        Command::Config(config) => config.run().await?,
        Command::Join(join) => join.run()?,
        Command::Graph { selection, json } => {
            println!(
                "{}",
                fabric_rs::control::graph(&selection.root()?, json).await?
            )
        }
        Command::Status { selection, all } => {
            let root = selection.root()?;
            let report = if all {
                fabric_rs::control::all_status(&root).await?
            } else {
                fabric_rs::control::status(&root).await?
            };
            println!("{report}");
        }
        Command::AnnounceTxt { selection, host } => {
            fabric_rs::circle::bootstrap::announce(&selection.root()?, &host)?
        }
        Command::Request(request) => request.run().await?,
        Command::Queue(queue) => queue.run().await?,
        Command::Up {
            state,
            paths,
            queue_admin,
            queue,
            listed,
            relay,
            announce,
            pin,
            no_tun,
            no_dns,
            no_vault,
        } => {
            if paths {
                for row in fabric_rs::operations::paths(&state, no_vault)? {
                    println!("{row}");
                }
                return Ok(());
            }
            fabric_rs::mesh::up(
                &state,
                fabric_rs::mesh::Options {
                    no_tun,
                    no_dns,
                    no_vault,
                    queue_admin,
                    queue,
                    listed,
                    relay,
                    announce,
                    pin,
                    ..Default::default()
                },
            )
            .await?
        }
        Command::Mesh {
            state,
            store,
            gate_trial,
            relay_first,
            no_tun,
            no_dns,
            seconds,
        } => {
            let options = fabric_rs::mesh::Options {
                queue_admin: gate_trial,
                relay: gate_trial.is_some(),
                relay_first,
                no_tun,
                no_dns,
                ..Default::default()
            };
            let mesh = fabric_rs::mesh::run_with_options(&state, &store, options);
            if let Some(seconds) = seconds {
                match tokio::time::timeout(std::time::Duration::from_secs(seconds), mesh).await {
                    Ok(result) => result?,
                    Err(_) => println!("Mesh trial finished after {seconds}s"),
                }
            } else {
                mesh.await?;
            }
        }
        Command::Probe {
            state,
            check,
            seconds,
        } => {
            fabric_rs::probe::run(&state, check, seconds).await?;
        }
        Command::Init { key } => {
            let identity = Keypair::generate_ed25519();
            let bytes = identity.to_protobuf_encoding()?;
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&key)
                .with_context(|| format!("creating {}", key.display()))?
                .write_all(&bytes)?;
            println!("{}", identity.public().to_peer_id());
        }
        Command::Run {
            key,
            member,
            revoked,
            listed,
            relay,
            listen,
            announce,
            lighthouse,
            slots,
            dial,
        } => {
            let bytes = fs::read(&key).with_context(|| format!("reading {}", key.display()))?;
            let mut node = Node::new(
                Keypair::from_protobuf_encoding(&bytes)?,
                Config {
                    members: member.into_iter().collect(),
                    revoked: revoked.into_iter().collect(),
                    listed,
                    serve_relay: relay,
                    lighthouses: lighthouse,
                    max_reservations: slots,
                },
            )?;
            println!("Peer {}", node.id());
            for addr in listen {
                node.listen(addr)?;
            }
            for addr in announce {
                node.announce(addr)?;
            }
            for addr in dial {
                node.dial(addr)?;
            }
            loop {
                tokio::select! {
                    result = tokio::signal::ctrl_c() => { result?; break; }
                    event = node.next_event() => match event {
                        Event::NewListenAddr { address, .. } => println!("Listening {}", address.with_p2p(node.id()).expect("own address")),
                        Event::ConnectionEstablished { peer_id, endpoint, .. } => println!("Connected {peer_id} via {}", endpoint.get_remote_address()),
                        Event::ConnectionClosed { peer_id, .. } => println!("Disconnected {peer_id}"),
                        Event::IncomingConnectionError { error, .. } => eprintln!("Inbound failed {error}"),
                        Event::OutgoingConnectionError { error, .. } => eprintln!("Outbound failed {error}"),
                        Event::ListenerClosed { reason, .. } => eprintln!("Listener closed {reason:?}"),
                        Event::Behaviour(BehaviourEvent::Gate(event)) => println!("Relay {event:?}"),
                        Event::Behaviour(BehaviourEvent::Ping(ping)) => println!("Ping {} {:?}", ping.peer, ping.result),
                        Event::Behaviour(BehaviourEvent::Nat(event)) => println!("AutoNAT {event:?}"),
                        Event::Behaviour(BehaviourEvent::Punch(event)) => println!("DCUtR {event:?}"),
                        _ => {}
                    }
                }
            }
        }
    }
    Ok(())
}
