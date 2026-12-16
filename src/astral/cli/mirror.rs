use super::{Request, Subcommand};

#[derive(Subcommand)]
pub(super) enum Mirror {
    /// Snapshot a persistent local board and queue changes for one peer.
    Send {
        name: String,
        peer: String,
        /// Maximum unconfirmed log bytes, including the initial snapshot.
        #[arg(long, default_value_t = 16 << 20)]
        bytes: u32,
    },
    /// Accept a passive copy from a specific writer and session.
    Receive {
        name: String,
        peer: String,
        session: String,
        /// Maximum retained projection bytes.
        #[arg(long, default_value_t = 64 << 20)]
        bytes: u32,
    },
    /// Check a passive board and sign its state for a planned move.
    Prepare { name: String, session: String },
    /// Permanently retire the writer after checking the mirror's preparation.
    Fence {
        name: String,
        session: String,
        ready: String,
    },
    /// Activate the checked copy after receiving the old writer's signed fence.
    Promote {
        name: String,
        session: String,
        receipt: String,
    },
    /// Inspect local progress, quota and last transfer failure.
    Status { name: String },
    /// Forget this session here, deleting its log or passive copy.
    Drop { name: String, session: String },
}

impl Mirror {
    pub(super) fn request(self) -> (&'static str, Request) {
        let base = Request::default();
        match self {
            Self::Send { name, peer, bytes } => (
                "mirror-send",
                Request {
                    name,
                    host: peer,
                    mirror_bytes: bytes,
                    ..base
                },
            ),
            Self::Receive {
                name,
                peer,
                session,
                bytes,
            } => (
                "mirror-receive",
                Request {
                    name,
                    host: peer,
                    journal: session,
                    mirror_bytes: bytes,
                    ..base
                },
            ),
            Self::Prepare { name, session } => (
                "mirror-prepare",
                Request {
                    name,
                    journal: session,
                    ..base
                },
            ),
            Self::Fence {
                name,
                session,
                ready,
            } => (
                "mirror-fence",
                Request {
                    name,
                    journal: session,
                    value: ready,
                    ..base
                },
            ),
            Self::Promote {
                name,
                session,
                receipt,
            } => (
                "mirror-promote",
                Request {
                    name,
                    journal: session,
                    value: receipt,
                    ..base
                },
            ),
            Self::Status { name } => ("mirror-status", Request { name, ..base }),
            Self::Drop { name, session } => (
                "mirror-drop",
                Request {
                    name,
                    journal: session,
                    ..base
                },
            ),
        }
    }
}
