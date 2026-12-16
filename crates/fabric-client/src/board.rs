//! Independent, durable readers of a single hosted Astral board.
//! Local requests run with the device's authority.
use crate::{Client, http};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::time::Duration;
use tokio::time::timeout;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoardPost {
    /// Host-assigned order within this incarnation of the board.
    pub seq: i64,
    /// Principal authenticated by the host. Source is only a display label.
    pub author: String,
    pub id: String,
    pub kind: String,
    pub source: String,
    pub content: String,
    pub payload_ref: String,
    pub correlation_id: String,
    pub reply_target: String,
    pub at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoardPage {
    pub journal: String,
    pub after: i64,
    pub posts: Vec<BoardPost>,
}

/// A one-way Astral event. Use a stable, unique ID across retries.
#[derive(Debug, Default, Serialize)]
pub struct Publication<'a> {
    pub id: &'a str,
    pub kind: &'a str,
    pub content: &'a str,
    pub source: &'a str,
    pub payload_ref: &'a str,
    pub correlation_id: &'a str,
}

#[derive(Debug, Deserialize)]
pub struct PublishReceipt {
    pub id: String,
    pub fresh: bool,
    /// True when only the local outbox has accepted the event.
    #[serde(default)]
    pub parked: bool,
}

pub struct BoardReader<'a> {
    client: &'a Client,
    name: String,
    cursor: String,
    journal: Option<String>,
}

impl Client {
    /// Declare a local board with a single accepted event kind.
    /// Like the CLI subject command this updates settings on an existing board.
    pub async fn host_board(&self, name: &str, kind: &str) -> Result<()> {
        ensure!(!kind.is_empty(), "a board needs an event kind");
        let dir = self.workspace().join("store/astral");
        let body = json!({"name": name, "delivery": "board", "accepts": [kind]});
        let _: serde_json::Value = timeout(
            Duration::from_secs(10),
            http::post(&dir, "/v0/subjects", &body),
        )
        .await??;
        Ok(())
    }

    /// Append to a hosted subject (board or work queue) via this device.
    pub async fn publish(&self, name: &str, event: &Publication<'_>) -> Result<PublishReceipt> {
        ensure!(!event.id.is_empty(), "a retryable publication needs an ID");
        let dir = self.workspace().join("store/astral");
        let body = json!({"name": name, "event": event});
        timeout(
            Duration::from_secs(10),
            http::post(&dir, "/v0/append", &body),
        )
        .await?
    }

    /// Use a stable label per local consumer, e.g. "timeline".
    pub fn board_reader(
        &self,
        name: impl Into<String>,
        cursor: impl Into<String>,
    ) -> BoardReader<'_> {
        BoardReader {
            client: self,
            name: name.into(),
            cursor: cursor.into(),
            journal: None,
        }
    }
}

impl BoardReader<'_> {
    /// Supply the journal saved with the local projection before resuming.
    pub fn with_journal(mut self, journal: impl Into<String>) -> Self {
        self.journal = Some(journal.into());
        self
    }

    async fn request(&self, path: &str, after: i64, n: u32) -> Result<BoardPage> {
        let body = json!({"name":self.name, "cursor":self.cursor,
            "journal":self.journal.as_deref().unwrap_or_default(),"after":after,"n":n});
        let dir = self.client.workspace().join("store/astral");
        timeout(Duration::from_secs(10), http::post(&dir, path, &body)).await?
    }

    /// Read after the saved position. Repeating without committing replays the page.
    pub async fn read(&mut self, n: u32) -> Result<BoardPage> {
        let page = self.request("/v0/board-read", 0, n).await?;
        self.journal = Some(page.journal.clone());
        Ok(page)
    }

    /// Call only after applying this page durably. A lagging commit never rewinds.
    pub async fn commit(&self, page: &BoardPage) -> Result<i64> {
        ensure!(
            self.journal.as_ref() == Some(&page.journal),
            "page from another journal"
        );
        Ok(self.request("/v0/board-commit", page.after, 0).await?.after)
    }
}
