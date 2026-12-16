PRAGMA foreign_keys=ON;
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;

CREATE TABLE IF NOT EXISTS subjects (
  id INTEGER PRIMARY KEY,
  circle TEXT NOT NULL, name TEXT NOT NULL,
  delivery TEXT NOT NULL, accepts TEXT NOT NULL,
  created INTEGER NOT NULL, touched INTEGER NOT NULL, idle INTEGER NOT NULL,
  capacity INTEGER NOT NULL, spread INTEGER NOT NULL, draining INTEGER NOT NULL DEFAULT 0,
  last_seq INTEGER NOT NULL DEFAULT 0, UNIQUE(circle,name)
);
-- Each new board gets an independent identity, even if SQLite reuses a rowid.
CREATE TABLE IF NOT EXISTS boards (
  subject INTEGER PRIMARY KEY REFERENCES subjects ON DELETE CASCADE,
  journal TEXT NOT NULL UNIQUE DEFAULT (lower(hex(randomblob(16))))
);
-- Each publisher proof names one immutable journal. A fresh board at
-- the same subject refuses that proof even after these rows disappear.
CREATE TABLE IF NOT EXISTS withdrawn_publishers (
  subject INTEGER NOT NULL REFERENCES boards(subject) ON DELETE CASCADE,
  grant_id BLOB NOT NULL PRIMARY KEY, parent BLOB NOT NULL, expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS publisher_parent ON withdrawn_publishers(parent);
CREATE INDEX IF NOT EXISTS publisher_expiry ON withdrawn_publishers(expires);
CREATE TABLE IF NOT EXISTS expired (
  circle TEXT, name TEXT, at INTEGER NOT NULL, PRIMARY KEY(circle,name)
);
CREATE TABLE IF NOT EXISTS events (
  subject INTEGER REFERENCES subjects ON DELETE CASCADE,
  seq INTEGER NOT NULL, id TEXT NOT NULL, body TEXT NOT NULL,
  acked_by TEXT, PRIMARY KEY(subject,id), UNIQUE(subject,seq)
);
CREATE INDEX IF NOT EXISTS pending ON events(subject,seq) WHERE acked_by IS NULL;
CREATE TABLE IF NOT EXISTS leases (
  subject INTEGER, id TEXT, principal TEXT NOT NULL, proof BLOB NOT NULL,
  consumer TEXT NOT NULL, deadline INTEGER NOT NULL,
  PRIMARY KEY(subject,id), FOREIGN KEY(subject,id) REFERENCES events ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS calls (
  subject INTEGER, id TEXT, caller TEXT NOT NULL, touched INTEGER NOT NULL,
  closed INTEGER NOT NULL DEFAULT 0, result TEXT, proof BLOB,
  PRIMARY KEY(subject,id), FOREIGN KEY(subject,id) REFERENCES events ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS callers ON calls(caller);
CREATE TABLE IF NOT EXISTS cursors (
  subject INTEGER REFERENCES subjects ON DELETE CASCADE,
  principal TEXT, label TEXT, seq INTEGER NOT NULL, PRIMARY KEY(subject,principal,label)
);
CREATE TABLE IF NOT EXISTS registers (
  circle TEXT, name TEXT, value TEXT NOT NULL, author TEXT NOT NULL, at INTEGER NOT NULL,
  PRIMARY KEY(circle,name)
);

-- Each member replaces its own snapshot. Keep offline routes so
-- unsigned, one-way publications can be retried after a restart.
CREATE TABLE IF NOT EXISTS placements (
  circle TEXT, name TEXT, host TEXT, spread INTEGER NOT NULL, draining INTEGER NOT NULL,
  PRIMARY KEY(circle,name,host)
);
CREATE TABLE IF NOT EXISTS outbox (
  circle TEXT, name TEXT, id TEXT, event TEXT NOT NULL, failure TEXT,
  PRIMARY KEY(circle,name,id)
);
CREATE TABLE IF NOT EXISTS origins (
  circle TEXT, name TEXT, id TEXT, principal TEXT, kind TEXT, host TEXT NOT NULL,
  touched INTEGER NOT NULL, PRIMARY KEY(circle,name,id,principal,kind)
);

CREATE TABLE IF NOT EXISTS heartbeats (
  circle TEXT, entity TEXT, generation INTEGER NOT NULL,
  deadline INTEGER NOT NULL, notified INTEGER NOT NULL,
  PRIMARY KEY(circle,entity)
);
CREATE TABLE IF NOT EXISTS watches (
  circle TEXT, entity TEXT, watcher TEXT, principal TEXT NOT NULL, proof BLOB NOT NULL,
  PRIMARY KEY(circle,entity,watcher)
);

-- Explicit operator selection survives registry refresh. Every use
-- still needs live signed host permission.
CREATE TABLE IF NOT EXISTS selections (
  circle TEXT, name TEXT, host TEXT NOT NULL, PRIMARY KEY(circle,name)
);
CREATE VIEW IF NOT EXISTS effective_placements AS
  SELECT p.circle,p.name,p.host,p.spread,p.draining,0 AS selected
  FROM placements p WHERE NOT EXISTS (
    SELECT 1 FROM selections s WHERE s.circle=p.circle AND s.name=p.name
  )
  UNION ALL
  SELECT s.circle,s.name,s.host,0,coalesce(p.draining,0),1
  FROM selections s LEFT JOIN placements p USING(circle,name,host);

-- A passive projection is never a subject, host placement or worker queue.
CREATE TABLE IF NOT EXISTS mirror_sessions (
  name TEXT PRIMARY KEY, circle TEXT NOT NULL, session TEXT NOT NULL UNIQUE,
  source TEXT NOT NULL, mirror TEXT NOT NULL, writing INTEGER NOT NULL,
  budget INTEGER NOT NULL, ready INTEGER NOT NULL DEFAULT 0,
  posts INTEGER NOT NULL DEFAULT 0, used INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE IF NOT EXISTS mirror_items (
  name TEXT NOT NULL REFERENCES mirror_sessions(name) ON DELETE CASCADE,
  kind TEXT NOT NULL, key TEXT NOT NULL, body BLOB NOT NULL, expires INTEGER,
  PRIMARY KEY(name,kind,key)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS mirror_expiry ON mirror_items(expires) WHERE expires IS NOT NULL;
CREATE TRIGGER IF NOT EXISTS mirror_add AFTER INSERT ON mirror_items BEGIN
  UPDATE mirror_sessions SET used=used+length(new.body) WHERE name=new.name;
END;
CREATE TRIGGER IF NOT EXISTS mirror_delete AFTER DELETE ON mirror_items BEGIN
  UPDATE mirror_sessions SET used=used-length(old.body) WHERE name=old.name;
END;
CREATE TRIGGER IF NOT EXISTS mirror_update AFTER UPDATE OF body ON mirror_items BEGIN
  UPDATE mirror_sessions SET used=used+length(new.body)-length(old.body) WHERE name=new.name;
END;

-- Keep the source data for inspection. A fenced journal stays unavailable
-- even if the operator retries the handoff or the daemon restarts.
CREATE TABLE IF NOT EXISTS board_fences (
  subject INTEGER PRIMARY KEY REFERENCES boards(subject) ON DELETE RESTRICT,
  session TEXT NOT NULL UNIQUE, receipt TEXT NOT NULL
) STRICT;
CREATE VIEW IF NOT EXISTS active_subjects AS
  SELECT * FROM subjects WHERE id NOT IN (SELECT subject FROM board_fences);

-- Preserve withdrawals through the signed cut until promotion or cancellation.
CREATE TABLE IF NOT EXISTS mirror_prepared (
  session TEXT NOT NULL REFERENCES mirror_sessions(session) ON DELETE CASCADE,
  authority BLOB NOT NULL, records BLOB NOT NULL, PRIMARY KEY(session,authority)
) STRICT;
-- Ignore delayed placement announcements from the fenced predecessor.
CREATE TABLE IF NOT EXISTS board_predecessors (
  subject INTEGER PRIMARY KEY REFERENCES boards(subject) ON DELETE CASCADE,
  host TEXT NOT NULL, session TEXT NOT NULL, receipt TEXT NOT NULL
) STRICT;
