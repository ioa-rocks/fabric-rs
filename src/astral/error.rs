//! Journal failures with distinct outcomes for callers and routing.
//! User-facing messages may change without changing the HTTP contract.
use std::fmt;

#[derive(Debug)]
pub(super) enum Failure {
    Denied(&'static str),
    Missing(&'static str),
    Gone(&'static str),
    Conflict(&'static str),
    Quota,
    Unverified,
    Offline,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Denied(msg) | Self::Missing(msg) | Self::Gone(msg) | Self::Conflict(msg) => msg,
            Self::Quota => "too many requests waiting for replies",
            Self::Offline => "Astral host unreachable",
            Self::Unverified => "unverified reply signer",
        })
    }
}

impl std::error::Error for Failure {}

// Go sends application refusals as text. Distinguish an explicit
// refusal from a transport outage, especially when retrying a cast.
impl Failure {
    pub fn remote(msg: &str) -> anyhow::Error {
        let err = if msg.contains("unknown subject") {
            Self::Missing("unknown subject")
        } else if msg.contains("board journal changed") {
            Self::Conflict("board journal changed")
        } else if msg.contains("cursor beyond journal") {
            Self::Conflict("cursor beyond journal")
        } else if msg.contains("board post ID already used") {
            Self::Conflict("board post ID already used")
        } else if msg.contains("subject is draining") {
            Self::Conflict("subject is draining")
        } else if msg.contains("no reply is kept")
            || msg.contains("unknown event")
            || msg.contains("no such event")
            || msg.contains("astral: no event")
        {
            Self::Missing("event or call absent")
        } else if msg.contains("without a reply") {
            Self::Gone("request was acknowledged without a reply")
        } else if msg.contains("subject expired") {
            Self::Gone("subject expired")
        } else if msg.contains("denied") || msg.contains("principal") || msg.contains("claimant") {
            Self::Denied("permission denied")
        } else {
            return anyhow::Error::msg(msg.to_owned());
        };
        anyhow::Error::new(err).context(msg.to_owned())
    }
}
