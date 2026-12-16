//! Operator settings for native workspaces. Apply changes at startup so a
//! running gate never silently changes its exposure or queue operator.
use super::files::{self, Workspace};
use crate::participation::{Access, Rule};
use crate::{autorelay, mesh::Options, state::State};
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand, ValueEnum};
use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};

#[derive(Args)]
pub struct Command {
    #[command(flatten)]
    selection: super::selection::Selection,
    /// Save even when a new announcement reaches a different libp2p identity.
    #[arg(long, global = true)]
    force: bool,
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Show saved settings as JSON.
    Show,
    /// Change only the named settings.
    Set(Changes),
    /// Replace the local rule for one full bucket ID. Repeat --peer to restrict direct peers.
    Bucket {
        id: String,
        access: Access,
        #[arg(long = "peer")]
        peers: Vec<PeerId>,
    },
    /// Let this bucket follow the local default again.
    ForgetBucket { id: String },
    /// Limit TUN and DNS to these PeerIds, or reset with --all.
    TunPeers {
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        peers: Vec<PeerId>,
        #[arg(long)]
        all: bool,
    },
    /// Append one address if absent.
    Add { kind: Address, address: String },
    /// Forget one address.
    Remove { kind: Address, address: String },
}

#[derive(Clone, Copy, ValueEnum)]
enum Address {
    Pin,
    Announce,
}

#[derive(Clone, Copy, ValueEnum)]
enum Switch {
    On,
    Off,
}

impl Switch {
    fn enabled(self) -> bool {
        matches!(self, Self::On)
    }

    fn mode(self) -> String {
        if self.enabled() {
            String::new()
        } else {
            "off".into()
        }
    }
}

#[derive(Args)]
#[command(arg_required_else_help = true)]
struct Changes {
    /// Host a local queue, authorize a remote operator, or disable the queue.
    #[arg(long, value_name = "local|PEER_ID|off")]
    queue: Option<String>,
    #[arg(long)]
    listed: Option<Switch>,
    #[arg(long)]
    relay: Option<Switch>,
    #[arg(long)]
    tun: Option<Switch>,
    #[arg(long)]
    dns: Option<Switch>,
    #[arg(long)]
    vault: Option<Switch>,
    /// Default local access for buckets without an explicit rule.
    #[arg(long)]
    vault_default: Option<Access>,
    /// Enable or disable this circle's Astral service.
    #[arg(long)]
    astral: Option<Switch>,
    /// Reserve fabricN for home when another local service owns fabric0.
    #[arg(long)]
    home_tun_slot: Option<std::num::NonZeroU16>,
    /// Pin the signed circle subnet before local translation (required for a secondary TUN).
    #[arg(long)]
    network: Option<ipnet::Ipv4Net>,
    /// Local DNS suffix, one label. Defaults to fabric or the secondary label.
    #[arg(long)]
    dns_suffix: Option<String>,
    /// Replace the listener list. Repeat for multiple addresses.
    #[arg(long)]
    listen: Vec<Multiaddr>,
    /// Replace the extra announcements. Repeat for multiple addresses.
    #[arg(long)]
    announce: Vec<String>,
    /// Replace bootstrap pins. Repeat for multiple addresses.
    #[arg(long)]
    pin: Vec<Multiaddr>,
}

impl Changes {
    fn update(self, state: &mut State) {
        if let Some(queue) = self.queue {
            state.queue_host = queue != "off";
            state.queue_admin = (!matches!(queue.as_str(), "local" | "off")).then_some(queue);
        }
        if let Some(value) = self.listed {
            state.listed = value.enabled();
        }
        if let Some(value) = self.relay {
            state.relay = value.enabled();
        }
        if let Some(value) = self.tun {
            state.tun = if value.enabled() { "on" } else { "off" }.into();
        }
        if let Some(value) = self.dns {
            state.dns = value.mode();
        }
        if let Some(value) = self.vault {
            state.no_vault = !value.enabled();
        }
        let policy = &mut state.participation;
        if let Some(access) = self.vault_default {
            policy.vault_default = access;
        }
        if let Some(value) = self.astral {
            policy.no_astral = !value.enabled();
        }
        if let Some(network) = self.network {
            policy.network = Some(network.to_string());
        }
        if let Some(suffix) = self.dns_suffix {
            policy.dns_suffix = Some(suffix.to_ascii_lowercase());
        }
        if !self.listen.is_empty() {
            state.listen_addrs = self.listen.iter().map(ToString::to_string).collect();
        }
        if !self.pin.is_empty() {
            state.bootstrap = Some(self.pin.iter().map(ToString::to_string).collect());
        }
        if !self.announce.is_empty() {
            state.announce_addrs = Some(self.announce);
        }
    }
}

impl Command {
    pub async fn run(self) -> Result<()> {
        let lock = std::fs::File::open(self.selection.home()?)?;
        if self.selection.secondary() && !matches!(self.action, Action::Show) {
            lock.try_lock()
                .context("another circle operation is in progress")?;
        }
        let ws = Workspace::open(&self.selection.root()?, false)?;
        let (mut state, _) = State::open(&ws.node)?;
        let previous = crate::mesh::announce::expand(
            state.announce_addrs.as_deref().unwrap_or_default(),
            &state.listen_addrs,
        )
        .unwrap_or_default();
        let adding = matches!(self.action, Action::Add { .. });
        match self.action {
            Action::Show => {
                println!("{}", serde_json::to_string_pretty(&state)?);
                return Ok(());
            }
            Action::Set(changes) => {
                if let Some(slot) = changes.home_tun_slot {
                    ensure!(!self.selection.secondary(), "select the home workspace");
                    let slot = slot.get();
                    ensure!(
                        !super::selection::held(self.selection.home()?)?
                            .iter()
                            .skip(1)
                            .any(|circle| circle.tun_slot == Some(slot)),
                        "fabric{slot} is reserved by a secondary circle"
                    );
                    state.participation.tun_slot = Some(slot);
                }
                changes.update(&mut state);
            }
            Action::Bucket { id, access, peers } => {
                let peers =
                    (!peers.is_empty()).then(|| peers.into_iter().map(|p| p.to_string()).collect());
                state
                    .participation
                    .buckets
                    .insert(id, Rule { access, peers });
            }
            Action::TunPeers { peers, all } => {
                state.participation.tun_peers =
                    (!all).then(|| peers.into_iter().map(|p| p.to_string()).collect());
            }
            Action::ForgetBucket { id } => {
                ensure!(
                    state.participation.buckets.remove(&id).is_some(),
                    "no local rule for this ID"
                );
            }
            Action::Add { kind, address } | Action::Remove { kind, address } => {
                let entries = match kind {
                    Address::Announce => &mut state.announce_addrs,
                    Address::Pin => &mut state.bootstrap,
                }
                .get_or_insert_default();
                if adding {
                    if !entries.contains(&address) {
                        entries.push(address);
                    }
                } else {
                    entries.retain(|a| a != &address);
                }
            }
        }
        state.participation.validate()?;
        self.selection.configure_link(&mut state)?;
        let local = ws.device.public().to_peer_id();
        let mut addresses = validate(&state, local)?;
        addresses.retain(|addr| !previous.contains(addr));
        super::verify::announcements(addresses, local, self.force).await?;
        files::write(
            &ws.node.join("config.json"),
            &serde_json::to_vec_pretty(&state)?,
            true,
        )?;
        println!("Saved for the next startup");
        Ok(())
    }
}

pub(super) fn validate(state: &State, local: PeerId) -> Result<Vec<Multiaddr>> {
    let mut options = Options::default();
    apply(state, &mut options)?;
    ensure!(
        options.queue_admin != Some(local),
        "use --queue local for this device"
    );
    ensure!(
        !options.relay || !options.announce.is_empty(),
        "relay needs an announced address"
    );
    ensure!(!state.listen_addrs.is_empty(), "no listeners");
    for text in &state.listen_addrs {
        let addr: Multiaddr = text.parse()?;
        let mut parts = addr.iter();
        ensure!(
            matches!(parts.next(), Some(Protocol::Ip4(_) | Protocol::Ip6(_)))
                && matches!(
                    (parts.next(), parts.next(), parts.next()),
                    (Some(Protocol::Tcp(_)), None, None)
                        | (Some(Protocol::Udp(_)), Some(Protocol::QuicV1), None)
                ),
            "expected TCP or QUIC listener, got {addr}"
        );
    }
    for text in state.bootstrap.iter().flatten() {
        let mut addr: Multiaddr = text.parse()?;
        let Some(Protocol::P2p(id)) = addr.pop() else {
            anyhow::bail!("pin must end in /p2p/PEER_ID");
        };
        ensure!(id != local, "cannot pin the local node");
        if let Some(Protocol::Dns4(host) | Protocol::Dns6(host) | Protocol::Dns(host)) =
            addr.iter().next()
        {
            super::bootstrap::hostname(&host)?;
            ensure!(
                autorelay::has_transport(&addr),
                "invalid bootstrap pin {text}"
            );
        } else {
            ensure!(autorelay::is_direct(&addr), "invalid bootstrap pin {text}");
        }
    }
    Ok(options.announce)
}

// Runtime addresses extend persistent ones. An explicit queue flag selects
// exactly one operator for this launch, even if another is configured.
pub(crate) fn apply(state: &State, options: &mut Options) -> Result<()> {
    if !options.queue && options.queue_admin.is_none() {
        options.queue = state.queue_host;
        options.queue_admin = state
            .queue_admin
            .as_deref()
            .map(str::parse)
            .transpose()
            .context("invalid queue operator")?;
        ensure!(
            options.queue_admin.is_none() || options.queue,
            "queue operator requires queue hosting"
        );
    }
    options.listed |= state.listed;
    options.relay |= state.relay;
    options.no_vault |= state.no_vault;
    let mut entries = state.announce_addrs.clone().unwrap_or_default();
    entries.extend(options.announce.iter().map(ToString::to_string));
    options.announce = crate::mesh::announce::expand(&entries, &state.listen_addrs)?;
    Ok(())
}
