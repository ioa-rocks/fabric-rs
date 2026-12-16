-- One locally configured writer or passive copy per resource and origin.
-- Each feed is bound to a specific incarnation. No automatic replacement.
CREATE TABLE IF NOT EXISTS replica_feeds (
    id BLOB PRIMARY KEY,
    resource TEXT NOT NULL, incarnation TEXT NOT NULL, source TEXT NOT NULL,
    mirror TEXT NOT NULL, writing INTEGER NOT NULL,
    budget INTEGER NOT NULL CHECK(budget > 0),
    used INTEGER NOT NULL DEFAULT 0 CHECK(used BETWEEN 0 AND budget),
    confirmed INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    UNIQUE(resource,source)
) STRICT;
CREATE TABLE IF NOT EXISTS replica_changes (
    feed BLOB NOT NULL REFERENCES replica_feeds(id),
    revision INTEGER NOT NULL CHECK(revision > 0),
    digest BLOB NOT NULL CHECK(length(digest) = 32),
    payload BLOB NOT NULL,
    PRIMARY KEY(feed,revision)
) STRICT, WITHOUT ROWID;

-- Compaction preserves the exact prefix the next page must extend.
CREATE TABLE IF NOT EXISTS replica_bases (
    feed BLOB PRIMARY KEY REFERENCES replica_feeds(id),
    revision INTEGER NOT NULL CHECK(revision > 0),
    digest BLOB NOT NULL CHECK(length(digest) = 32)
) STRICT;
