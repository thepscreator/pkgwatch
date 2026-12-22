-- Node.js runtime alerts. Forward-only. Never edit this file once released; add 0006_*.sql.

-- Last successfully fetched copy of each runtime feed. A failed fetch never writes here; the time
-- of the last success is in `sync_state` under the same feed name.
CREATE TABLE runtime_feeds (
  feed TEXT PRIMARY KEY,
  json TEXT NOT NULL
) STRICT;

-- What the user has already been told, so no pop-up repeats.
CREATE TABLE runtime_alerts (
  root         TEXT NOT NULL,
  version      TEXT NOT NULL,
  cve          TEXT NOT NULL,
  alerted_at   INTEGER NOT NULL,
  available_at INTEGER,              -- told that the fix is installable
  PRIMARY KEY (root, version, cve)
) STRICT, WITHOUT ROWID;
