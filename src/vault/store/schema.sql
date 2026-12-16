PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;

CREATE TABLE IF NOT EXISTS buckets (
  id TEXT PRIMARY KEY, circle TEXT NOT NULL, name TEXT NOT NULL,
  genesis BLOB NOT NULL, policy BLOB NOT NULL,
  mode TEXT NOT NULL CHECK(mode IN ('full','cache','none'))
);
CREATE TABLE IF NOT EXISTS objects (
  bucket TEXT REFERENCES buckets(id), id TEXT, name TEXT NOT NULL,
  deleted INTEGER NOT NULL, body BLOB NOT NULL, PRIMARY KEY(bucket,id)
);
CREATE INDEX IF NOT EXISTS names ON objects(bucket,name);
CREATE TABLE IF NOT EXISTS versions (
  bucket TEXT, object TEXT, replaced INTEGER, hash TEXT, revision BLOB NOT NULL,
  PRIMARY KEY(bucket,object,replaced,hash),
  FOREIGN KEY(bucket,object) REFERENCES objects(bucket,id)
);
CREATE TABLE IF NOT EXISTS head_refs (
  bucket TEXT, object TEXT, hash TEXT, PRIMARY KEY(bucket,object,hash),
  FOREIGN KEY(bucket,object) REFERENCES objects(bucket,id)
);
CREATE INDEX IF NOT EXISTS referenced ON head_refs(bucket,hash);
CREATE TABLE IF NOT EXISTS held (
  bucket TEXT, object TEXT, body BLOB NOT NULL, sender TEXT NOT NULL, seen INTEGER NOT NULL,
  PRIMARY KEY(bucket,object), FOREIGN KEY(bucket,object) REFERENCES objects(bucket,id)
);
CREATE TABLE IF NOT EXISTS recent_deletes (
  bucket TEXT REFERENCES buckets(id), seen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS locations (
  bucket TEXT REFERENCES buckets(id), hash TEXT, node TEXT, form TEXT NOT NULL, ts INTEGER NOT NULL,
  PRIMARY KEY(bucket,hash,node)
);
-- Cache policy, read times and the last completed pass are device local.
CREATE TABLE IF NOT EXISTS cache_limits (
  bucket TEXT PRIMARY KEY REFERENCES buckets(id), keep INTEGER NOT NULL CHECK(keep>0),
  bytes INTEGER NOT NULL DEFAULT 0, unconfirmed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS cache_reads (
  bucket TEXT REFERENCES buckets(id), hash TEXT, at INTEGER NOT NULL,
  PRIMARY KEY(bucket,hash)
);

CREATE TABLE IF NOT EXISTS scrub_progress (
  id INTEGER PRIMARY KEY CHECK(id=1), completed INTEGER NOT NULL,
  next_shard INTEGER NOT NULL CHECK(next_shard BETWEEN 0 AND 255)
);
INSERT OR IGNORE INTO scrub_progress VALUES(1,0,0);

-- Each workspace owns a separate namespace on any external disk.
CREATE TABLE IF NOT EXISTS storage_identity (
  id INTEGER PRIMARY KEY CHECK(id=1), token TEXT NOT NULL
);
INSERT OR IGNORE INTO storage_identity VALUES(1,lower(hex(randomblob(16))));
CREATE TABLE IF NOT EXISTS placement_roots (
  bucket TEXT PRIMARY KEY REFERENCES buckets(id), path TEXT NOT NULL
);

-- Working copies and observed versions are device-local, never advertised.
CREATE TABLE IF NOT EXISTS folders (
  bucket TEXT PRIMARY KEY REFERENCES buckets(id), dir TEXT NOT NULL UNIQUE,
  last_scan INTEGER NOT NULL DEFAULT 0, ignored INTEGER NOT NULL DEFAULT 0,
  excluded INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '',
  damaged INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS folder_entries (
  bucket TEXT REFERENCES folders(bucket) ON DELETE CASCADE,
  path TEXT, body BLOB NOT NULL, PRIMARY KEY(bucket,path)
);

CREATE TABLE IF NOT EXISTS mounts (
  dir TEXT PRIMARY KEY, bucket TEXT NOT NULL REFERENCES buckets(id),
  writable INTEGER NOT NULL CHECK(writable IN (0,1))
);
