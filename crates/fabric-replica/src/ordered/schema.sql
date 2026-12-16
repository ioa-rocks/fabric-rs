-- One fixed placement per lab database. Only the next slot can be undecided.
CREATE TABLE ordered_state (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    placement BLOB NOT NULL, voter INTEGER NOT NULL,
    promised INTEGER NOT NULL DEFAULT 0,
    accepted INTEGER, value BLOB,
    CHECK ((accepted IS NULL) = (value IS NULL)),
    CHECK (accepted > 0 AND accepted <= promised)
);
CREATE TABLE ordered_log (
    slot INTEGER PRIMARY KEY CHECK(slot>0), digest BLOB NOT NULL, value BLOB NOT NULL
);
