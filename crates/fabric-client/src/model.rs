//! The fields displayed by a local monitor. Other node diagnostics may grow independently.
use serde::Deserialize;

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Node {
    pub local: String,
    pub circle: String,
    #[serde(default)]
    pub circle_name: String,
    #[serde(skip)]
    pub name: String,
    #[serde(skip)]
    pub ip: String,
    pub agent: String,
    pub nat: String,
    pub overlay: bool,
    pub dns: bool,
    pub interface: Option<String>,
    pub dns_suffix: Option<String>,
    pub astral: Option<bool>,
    pub queue_host: bool,
    pub relay: bool,
    pub listed: bool,
    pub vault: bool,
    #[serde(default)]
    pub pending_admissions: usize,
    #[serde(default)]
    pub downloads: Vec<String>,
    pub members: Vec<Device>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Device {
    pub peer: String,
    pub name: String,
    pub ip: Option<String>,
    pub expires_soon: bool,
    pub ip_conflict: bool,
    pub links: Vec<Link>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Link {
    pub path: String,
    pub transport: String,
    pub rtt_ms: Option<f64>,
}

impl Node {
    pub(super) fn parse(json: &str) -> anyhow::Result<Self> {
        let mut node: Node = serde_json::from_str(json)?;
        if let Some(index) = node.members.iter().position(|m| m.peer == node.local) {
            let own = node.members.swap_remove(index);
            node.name = own.name;
            node.ip = own.ip.unwrap_or_default();
        }
        for m in &mut node.members {
            m.links.sort_by_key(|l| l.path != "direct");
        }
        node.members.sort_by(|a, b| {
            (a.links.is_empty(), &a.name, &a.peer).cmp(&(b.links.is_empty(), &b.name, &b.peer))
        });
        Ok(node)
    }

    pub fn connected(&self) -> usize {
        self.members.iter().filter(|m| !m.links.is_empty()).count()
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Bucket {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default, rename = "sub")]
    pub placement: String,
    pub files: u64,
    pub held: u64,
    pub objects: u64,
    #[serde(default)]
    pub conflicts: u64,
    #[serde(default)]
    pub held_deletions: u64,
    #[serde(default)]
    pub folder: String,
    #[serde(default)]
    pub mounts: Vec<String>,
    pub storage_available: Option<bool>,
    pub participation: Option<String>,
    pub cache_bytes: Option<u64>,
    pub cache_unconfirmed: Option<u64>,
    pub keep: Option<u64>,
    #[serde(default)]
    pub peers: Vec<Replica>,
}

/// A peer's last placement report. It may have disconnected since reporting.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Replica {
    pub peer_id: String,
    pub name: String,
    /// Local receipt time, Unix nanoseconds.
    pub at: i64,
    pub mode: String,
    pub folder: bool,
    pub files: u64,
    pub held: u64,
    pub connected: bool,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Astral {
    #[serde(default)]
    pub hosted: Vec<Subject>,
    #[serde(default)]
    pub placements: Vec<Placement>,
    pub outbox: u64,
    #[serde(default)]
    pub outbox_failed: u64,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Subject {
    pub name: String,
    #[serde(default)]
    pub delivery: String,
    #[serde(default)]
    pub draining: bool,
    pub pending: u64,
    #[serde(default)]
    pub calls: u64,
    pub last_seq: Option<u64>,
    #[serde(default)]
    pub spread: bool,
}

/// An effective route. A selected host can remain pinned while offline.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Placement {
    pub name: String,
    pub host: String,
    #[serde(default)]
    pub selected: bool,
    #[serde(default)]
    pub spread: bool,
    #[serde(default)]
    pub draining: bool,
}

#[test]
fn separates_local_device_and_prefers_direct_links() {
    let node = Node::parse(
        r#"{
      "local":"a","agent":"fabric-rs","circle":"home","nat":"unknown",
      "queue_host":false,"relay":false,"listed":false,"vault":true,"dns":false,"overlay":false,
      "members":[
        {"peer":"a","name":"desk","ip":null,"expires_soon":false,"ip_conflict":false,"links":[]},
        {"peer":"b","name":"laptop","ip":null,"expires_soon":false,"ip_conflict":false,
          "links":[{"path":"relay","transport":"tcp"},{"path":"direct","transport":"quic"}]}
      ]
    }"#,
    )
    .unwrap();
    assert_eq!(node.name, "desk");
    assert_eq!(node.connected(), 1);
    assert_eq!(node.members.len(), 1);
    assert_eq!(node.members[0].links[0].path, "direct");
}

#[test]
fn desktop_can_monitor_nodes_without_board_or_participation_fields() {
    let astral: Astral = serde_json::from_str(
        r#"{"hosted":[{"name":"subject:jobs","delivery":"shared","pending":4}],"outbox":0}"#,
    )
    .unwrap();
    assert_eq!(astral.hosted[0].last_seq, None);
    assert!(astral.placements.is_empty());
    let bucket: Bucket =
        serde_json::from_str(r#"{"id":"photos","name":"Photos","files":1,"held":0,"objects":1}"#)
            .unwrap();
    assert_eq!(bucket.participation, None);
    assert!(bucket.peers.is_empty());
}
