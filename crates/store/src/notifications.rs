//! Notification history is independent of scans and remediation. A dialog carries
//! only a batch ID. Its contents and the delivery keys stay in the private DB.
use crate::{Result, Store};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoticeKey {
    pub identity: String,
    pub priority: i64,
    pub fixed: bool,
}
pub struct NoticeState {
    pub priority: i64,
    pub fixed: bool,
    pub remind_after: Option<i64>,
}
impl Store {
    pub fn notification_state(&self) -> Result<HashMap<String, NoticeState>> {
        let mut stmt = self
            .conn
            .prepare("SELECT identity,priority,fixed,remind_after FROM notification_state")?;
        Ok(stmt
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    NoticeState {
                        priority: r.get(1)?,
                        fixed: r.get(2)?,
                        remind_after: r.get(3)?,
                    },
                ))
            })?
            .collect::<rusqlite::Result<_>>()?)
    }
    pub fn last_digest(&self) -> Result<Option<i64>> {
        Ok(self.conn.query_row(
            "SELECT MAX(answered_at) FROM notification_batches WHERE digest=1 AND action='done'",
            [],
            |r| r.get(0),
        )?)
    }
    pub fn enqueue_notification(&mut self, now: i64, digest: bool, payload: &str) -> Result<i64> {
        let tx = self.conn.transaction()?;
        // Keep one month of detail pages, preserving the most recent digest clock.
        tx.execute("DELETE FROM notification_batches WHERE created_at < ?1 AND id != COALESCE((SELECT MAX(id) FROM notification_batches WHERE digest=1 AND action='done'),0)",[now-30*86_400_000])?;
        tx.execute(
            "INSERT INTO notification_batches(created_at,digest,payload) VALUES(?,?,?)",
            params![now, digest, payload],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(id)
    }
    /// Small, read-only menu history. Avoid decoding thousands of entries per dialog.
    pub fn recent_notifications(&self) -> Result<Vec<(i64, String)>> {
        let mut stmt = self.conn.prepare(
            "SELECT id,json_extract(payload,'$.title') FROM notification_batches ORDER BY id DESC LIMIT 20"
        )?;
        Ok(stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn notification(&self, id: i64) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT payload FROM notification_batches WHERE id=?",
                [id],
                |r| r.get(0),
            )
            .optional()?)
    }
    pub fn answer_notification(
        &mut self,
        id: i64,
        now: i64,
        remind_after: Option<i64>,
        keys: &[NoticeKey],
    ) -> Result<bool> {
        let tx = self.conn.transaction()?;
        if tx.execute(
            "UPDATE notification_batches SET action=?,answered_at=? WHERE id=? AND action IS NULL",
            params![
                if remind_after.is_some() {
                    "later"
                } else {
                    "done"
                },
                now,
                id
            ],
        )? == 0
        {
            return Ok(false);
        }
        {
            let mut write=tx.prepare("INSERT INTO notification_state(identity,priority,fixed,remind_after) VALUES(?,?,?,?)
                ON CONFLICT(identity) DO UPDATE SET priority=MAX(priority,excluded.priority),
                fixed=MAX(fixed,excluded.fixed),remind_after=excluded.remind_after")?;
            for key in keys {
                write.execute(params![key.identity, key.priority, key.fixed, remind_after])?;
            }
        }
        tx.commit()?;
        Ok(true)
    }
}
