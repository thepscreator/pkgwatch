-- Delivery is acknowledged only after the macOS dialog returns.
CREATE TABLE notification_state (
  identity TEXT PRIMARY KEY,
  priority INTEGER NOT NULL,
  fixed INTEGER NOT NULL,
  remind_after INTEGER
) STRICT, WITHOUT ROWID;

CREATE TABLE notification_batches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at INTEGER NOT NULL,
  digest INTEGER NOT NULL,
  payload TEXT NOT NULL,
  action TEXT CHECK(action IN ('done','later')),
  answered_at INTEGER
) STRICT;
CREATE INDEX notification_digest ON notification_batches(digest,action,answered_at);
