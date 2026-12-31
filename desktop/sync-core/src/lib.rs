pub mod worker;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum SyncError {
    #[error("sqlite error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("http error: {0}")]
    Http(String),
    #[error("checksum mismatch for {object_id}: expected {expected}, actual {actual}")]
    ChecksumMismatch {
        object_id: String,
        expected: String,
        actual: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum OutboxOp {
    Put,
    Delete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub id: i64,
    pub object_id: String,
    pub op: OutboxOp,
    pub local_path: Option<String>,
    pub idempotency_key: String,
    pub sha256: Option<String>,
    pub attempts: i64,
    pub next_retry_epoch: i64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteChange {
    pub change_seq: i64,
    pub object_id: String,
    pub version: i64,
    pub status: String,
    pub size_bytes: i64,
    pub checksum_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum PlannedActionKind {
    Download,
    DeleteLocal,
    ConflictCopy,
    SkipFiltered,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlannedAction {
    pub change_seq: i64,
    pub object_id: String,
    pub version: i64,
    pub kind: PlannedActionKind,
    pub target_rel_path: String,
    pub conflict_backup_rel_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictRecord {
    pub id: i64,
    pub object_id: String,
    pub backup_rel_path: String,
    pub remote_status: String,
    pub change_seq: i64,
    pub detected_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncStatusSummary {
    pub cursor: i64,
    pub pending_uploads: i64,
    pub pending_deletes: i64,
    pub indexed_files: i64,
    pub open_conflicts: i64,
    pub selective_prefixes: Vec<String>,
}

pub struct SyncStore {
    conn: Connection,
}

impl SyncStore {
    pub fn open(db_path: &Path) -> Result<Self, SyncError> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS sync_state (
                 key   TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS local_index (
                 object_id    TEXT PRIMARY KEY,
                 rel_path     TEXT NOT NULL,
                 version      INTEGER NOT NULL,
                 sha256       TEXT NOT NULL,
                 synced_at    INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS outbox (
                 id               INTEGER PRIMARY KEY AUTOINCREMENT,
                 object_id        TEXT NOT NULL,
                 op               TEXT NOT NULL,
                 local_path       TEXT,
                 idempotency_key  TEXT NOT NULL,
                 sha256           TEXT,
                 attempts         INTEGER NOT NULL DEFAULT 0,
                 next_retry_epoch INTEGER NOT NULL DEFAULT 0,
                 last_error       TEXT,
                 status           TEXT NOT NULL DEFAULT 'PENDING'
             );
             CREATE INDEX IF NOT EXISTS idx_outbox_pending ON outbox (status, next_retry_epoch);
             CREATE TABLE IF NOT EXISTS conflicts (
                 id              INTEGER PRIMARY KEY AUTOINCREMENT,
                 object_id       TEXT NOT NULL,
                 backup_rel_path TEXT NOT NULL,
                 remote_status   TEXT NOT NULL,
                 change_seq      INTEGER NOT NULL,
                 detected_at     INTEGER NOT NULL
             );",
        )?;
        Ok(Self { conn })
    }

    pub fn open_in_memory() -> Result<Self, SyncError> {
        Self::open(Path::new(":memory:"))
    }

    pub fn cursor(&self) -> Result<i64, SyncError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM sync_state WHERE key = 'cursor'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(raw.and_then(|v| v.parse::<i64>().ok()).unwrap_or(0))
    }

    pub fn set_cursor(&self, next_cursor: i64) -> Result<i64, SyncError> {
        let current = self.cursor()?;
        let monotonic = current.max(next_cursor);
        self.conn.execute(
            "INSERT INTO sync_state (key, value) VALUES ('cursor', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![monotonic.to_string()],
        )?;
        Ok(monotonic)
    }

    pub fn selective_prefixes(&self) -> Result<Vec<String>, SyncError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM sync_state WHERE key = 'selective_prefixes'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(json) => Ok(serde_json::from_str(&json)?),
            None => Ok(Vec::new()),
        }
    }

    pub fn set_selective_prefixes(&self, prefixes: &[String]) -> Result<(), SyncError> {
        let cleaned: Vec<String> = prefixes
            .iter()
            .map(|p| p.trim().trim_start_matches('/').to_string())
            .filter(|p| !p.is_empty())
            .collect();
        let json = serde_json::to_string(&cleaned)?;
        self.conn.execute(
            "INSERT INTO sync_state (key, value) VALUES ('selective_prefixes', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![json],
        )?;
        Ok(())
    }

    pub fn enqueue_put(
        &self,
        object_id: &str,
        local_path: &Path,
        idempotency_key: &str,
        sha256: Option<&str>,
    ) -> Result<i64, SyncError> {
        let safe_key = sanitize_object_id(object_id)?;
        let path_str = local_path.to_string_lossy().to_string();
        self.conn.execute(
            "INSERT INTO outbox (object_id, op, local_path, idempotency_key, sha256, status)
             VALUES (?1, 'PUT', ?2, ?3, ?4, 'PENDING')",
            params![safe_key, path_str, idempotency_key, sha256],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn enqueue_delete(&self, object_id: &str, idempotency_key: &str) -> Result<i64, SyncError> {
        let safe_key = sanitize_object_id(object_id)?;
        self.conn.execute(
            "INSERT INTO outbox (object_id, op, local_path, idempotency_key, status)
             VALUES (?1, 'DELETE', NULL, ?2, 'PENDING')",
            params![safe_key, idempotency_key],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn pending_outbox(&self, now_epoch: i64, limit: usize) -> Result<Vec<OutboxEntry>, SyncError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, object_id, op, local_path, idempotency_key, sha256, attempts, next_retry_epoch, last_error
             FROM outbox
             WHERE status = 'PENDING' AND next_retry_epoch <= ?1
             ORDER BY id ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![now_epoch, limit as i64], |row| {
            let op_str: String = row.get(2)?;
            let op = if op_str == "DELETE" {
                OutboxOp::Delete
            } else {
                OutboxOp::Put
            };
            Ok(OutboxEntry {
                id: row.get(0)?,
                object_id: row.get(1)?,
                op,
                local_path: row.get(3)?,
                idempotency_key: row.get(4)?,
                sha256: row.get(5)?,
                attempts: row.get(6)?,
                next_retry_epoch: row.get(7)?,
                last_error: row.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn mark_outbox_done(&self, id: i64) -> Result<(), SyncError> {
        self.conn.execute(
            "UPDATE outbox SET status = 'DONE', last_error = NULL WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    pub fn record_outbox_error(&self, id: i64, now_epoch: i64, err: &str) -> Result<i64, SyncError> {
        let current_attempts: i64 = self.conn.query_row(
            "SELECT attempts FROM outbox WHERE id = ?1",
            params![id],
            |row| row.get(0),
        )?;
        let next_attempts = current_attempts + 1;
        let backoff_secs = (2_i64.saturating_pow(next_attempts.min(10) as u32)).min(300);
        let next_retry = now_epoch + backoff_secs;
        self.conn.execute(
            "UPDATE outbox SET attempts = ?1, next_retry_epoch = ?2, last_error = ?3 WHERE id = ?4",
            params![next_attempts, next_retry, err, id],
        )?;
        Ok(next_retry)
    }

    pub fn record_synced(
        &self,
        object_id: &str,
        rel_path: &str,
        version: i64,
        sha256: &str,
        synced_at: i64,
    ) -> Result<(), SyncError> {
        let safe_key = sanitize_object_id(object_id)?;
        self.conn.execute(
            "INSERT INTO local_index (object_id, rel_path, version, sha256, synced_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(object_id) DO UPDATE SET
               rel_path = excluded.rel_path,
               version = excluded.version,
               sha256 = excluded.sha256,
               synced_at = excluded.synced_at",
            params![safe_key, rel_path, version, sha256, synced_at],
        )?;
        Ok(())
    }

    pub fn remove_indexed(&self, object_id: &str) -> Result<(), SyncError> {
        self.conn.execute(
            "DELETE FROM local_index WHERE object_id = ?1",
            params![object_id],
        )?;
        Ok(())
    }

    pub fn get_indexed_sha256(&self, object_id: &str) -> Result<Option<String>, SyncError> {
        let sha = self
            .conn
            .query_row(
                "SELECT sha256 FROM local_index WHERE object_id = ?1",
                params![object_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(sha)
    }

    pub fn record_conflict(
        &self,
        object_id: &str,
        backup_rel_path: &str,
        remote_status: &str,
        change_seq: i64,
        detected_at: i64,
    ) -> Result<i64, SyncError> {
        self.conn.execute(
            "INSERT INTO conflicts (object_id, backup_rel_path, remote_status, change_seq, detected_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![object_id, backup_rel_path, remote_status, change_seq, detected_at],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn list_conflicts(&self) -> Result<Vec<ConflictRecord>, SyncError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, object_id, backup_rel_path, remote_status, change_seq, detected_at
             FROM conflicts
             ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ConflictRecord {
                id: row.get(0)?,
                object_id: row.get(1)?,
                backup_rel_path: row.get(2)?,
                remote_status: row.get(3)?,
                change_seq: row.get(4)?,
                detected_at: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub(crate) fn plan_remote_changes_without_advancing(
        &self,
        changes: &[RemoteChange],
        sync_root: &Path,
    ) -> Result<Vec<PlannedAction>, SyncError> {
        let prefixes = self.selective_prefixes()?;
        let mut actions = Vec::with_capacity(changes.len());

        for ch in changes {
            let safe_rel = sanitize_object_id(&ch.object_id)?;
            if !matches_selective_prefix(&safe_rel, &prefixes) {
                actions.push(PlannedAction {
                    change_seq: ch.change_seq,
                    object_id: safe_rel.clone(),
                    version: ch.version,
                    kind: PlannedActionKind::SkipFiltered,
                    target_rel_path: safe_rel,
                    conflict_backup_rel_path: None,
                });
                continue;
            }

            let local_path = sync_root.join(&safe_rel);
            let indexed_sha = self.get_indexed_sha256(&safe_rel)?;
            let local_exists = local_path.exists();
            let local_sha = if local_exists {
                Some(sha256_file(&local_path)?)
            } else {
                None
            };

            let is_dirty = match (&indexed_sha, &local_sha) {
                (Some(synced), Some(actual)) => synced != actual,
                (None, Some(actual)) => actual != &ch.checksum_sha256,
                _ => false,
            };

            if ch.status.eq_ignore_ascii_case("TOMBSTONED") {
                if is_dirty {
                    let backup = conflict_rel_path(&safe_rel, ch.change_seq);
                    actions.push(PlannedAction {
                        change_seq: ch.change_seq,
                        object_id: safe_rel.clone(),
                        version: ch.version,
                        kind: PlannedActionKind::ConflictCopy,
                        target_rel_path: safe_rel,
                        conflict_backup_rel_path: Some(backup),
                    });
                } else {
                    actions.push(PlannedAction {
                        change_seq: ch.change_seq,
                        object_id: safe_rel.clone(),
                        version: ch.version,
                        kind: PlannedActionKind::DeleteLocal,
                        target_rel_path: safe_rel,
                        conflict_backup_rel_path: None,
                    });
                }
            } else if is_dirty && local_sha.as_deref() != Some(ch.checksum_sha256.as_str()) {
                let backup = conflict_rel_path(&safe_rel, ch.change_seq);
                actions.push(PlannedAction {
                    change_seq: ch.change_seq,
                    object_id: safe_rel.clone(),
                    version: ch.version,
                    kind: PlannedActionKind::ConflictCopy,
                    target_rel_path: safe_rel,
                    conflict_backup_rel_path: Some(backup),
                });
            } else {
                actions.push(PlannedAction {
                    change_seq: ch.change_seq,
                    object_id: safe_rel.clone(),
                    version: ch.version,
                    kind: PlannedActionKind::Download,
                    target_rel_path: safe_rel,
                    conflict_backup_rel_path: None,
                });
            }
        }

        Ok(actions)
    }

    /// Plans local filesystem actions for a batch of remote `/api/v1/sync/changes` deltas.
    /// When a local file has been modified offline relative to its last synced SHA-256,
    /// produces a deterministic conflict copy instead of overwriting or deleting user work.
    pub fn plan_remote_changes(
        &self,
        changes: &[RemoteChange],
        sync_root: &Path,
    ) -> Result<(Vec<PlannedAction>, i64), SyncError> {
        let actions = self.plan_remote_changes_without_advancing(changes, sync_root)?;
        let mut max_seq = self.cursor()?;
        for ch in changes {
            if ch.change_seq > max_seq {
                max_seq = ch.change_seq;
            }
        }
        let updated_cursor = self.set_cursor(max_seq)?;
        Ok((actions, updated_cursor))
    }

    pub fn status(&self) -> Result<SyncStatusSummary, SyncError> {
        let pending_uploads: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM outbox WHERE status = 'PENDING' AND op = 'PUT'",
            [],
            |row| row.get(0),
        )?;
        let pending_deletes: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM outbox WHERE status = 'PENDING' AND op = 'DELETE'",
            [],
            |row| row.get(0),
        )?;
        let indexed_files: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM local_index", [], |row| row.get(0))?;
        let open_conflicts: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM conflicts", [], |row| row.get(0))?;
        Ok(SyncStatusSummary {
            cursor: self.cursor()?,
            pending_uploads,
            pending_deletes,
            indexed_files,
            open_conflicts,
            selective_prefixes: self.selective_prefixes()?,
        })
    }
}

pub fn sanitize_object_id(object_id: &str) -> Result<String, SyncError> {
    let trimmed = object_id.trim().replace('\\', "/");
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.contains('\0') {
        return Err(SyncError::InvalidPath(object_id.to_string()));
    }
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(SyncError::InvalidPath(object_id.to_string()));
        }
    }
    Ok(trimmed)
}

pub fn matches_selective_prefix(object_id: &str, prefixes: &[String]) -> bool {
    if prefixes.is_empty() {
        return true;
    }
    prefixes.iter().any(|p| object_id.starts_with(p))
}

pub fn conflict_rel_path(rel_path: &str, seq: i64) -> String {
    let pb = PathBuf::from(rel_path);
    let parent = pb.parent().and_then(|p| p.to_str()).unwrap_or("");
    let stem = pb.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = pb.extension().and_then(|e| e.to_str());
    let name = match ext {
        Some(e) => format!("{stem}.conflict-{seq}.{e}"),
        None => format!("{stem}.conflict-{seq}"),
    };
    if parent.is_empty() {
        name
    } else {
        format!("{parent}/{name}")
    }
}

pub fn sha256_file(path: &Path) -> Result<String, SyncError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn outbox_enqueue_and_retry_backoff() {
        let store = SyncStore::open_in_memory().unwrap();
        let id = store
            .enqueue_put("docs/a.txt", Path::new("/tmp/a.txt"), "idem-1", Some("abc"))
            .unwrap();
        let due = store.pending_outbox(100, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, id);

        let next_retry = store.record_outbox_error(id, 100, "offline").unwrap();
        assert_eq!(next_retry, 102);
        assert!(store.pending_outbox(101, 10).unwrap().is_empty());
        assert_eq!(store.pending_outbox(102, 10).unwrap().len(), 1);

        store.mark_outbox_done(id).unwrap();
        assert!(store.pending_outbox(999, 10).unwrap().is_empty());
    }

    #[test]
    fn delta_cursor_is_monotonic() {
        let store = SyncStore::open_in_memory().unwrap();
        assert_eq!(store.cursor().unwrap(), 0);
        assert_eq!(store.set_cursor(12).unwrap(), 12);
        assert_eq!(store.set_cursor(7).unwrap(), 12);
        assert_eq!(store.cursor().unwrap(), 12);
    }

    #[test]
    fn selective_folder_filter_skips_excluded_prefixes() {
        let dir = TempDir::new().unwrap();
        let store = SyncStore::open_in_memory().unwrap();
        store
            .set_selective_prefixes(&["finance/".to_string()])
            .unwrap();
        let changes = vec![
            RemoteChange {
                change_seq: 1,
                object_id: "finance/q4.pdf".to_string(),
                version: 1,
                status: "ACTIVE".to_string(),
                size_bytes: 10,
                checksum_sha256: "0".repeat(64),
            },
            RemoteChange {
                change_seq: 2,
                object_id: "media/video.mp4".to_string(),
                version: 1,
                status: "ACTIVE".to_string(),
                size_bytes: 99,
                checksum_sha256: "1".repeat(64),
            },
        ];
        let (planned, cursor) = store.plan_remote_changes(&changes, dir.path()).unwrap();
        assert_eq!(cursor, 2);
        assert_eq!(planned[0].kind, PlannedActionKind::Download);
        assert_eq!(planned[1].kind, PlannedActionKind::SkipFiltered);
    }

    #[test]
    fn conflict_copy_preserves_offline_edit() {
        let dir = TempDir::new().unwrap();
        let file_path = dir.path().join("docs/report.pdf");
        fs::create_dir_all(file_path.parent().unwrap()).unwrap();
        fs::write(&file_path, b"offline-user-edit").unwrap();

        let store = SyncStore::open_in_memory().unwrap();
        store
            .record_synced("docs/report.pdf", "docs/report.pdf", 1, &"a".repeat(64), 10)
            .unwrap();

        let changes = vec![RemoteChange {
            change_seq: 5,
            object_id: "docs/report.pdf".to_string(),
            version: 2,
            status: "ACTIVE".to_string(),
            size_bytes: 12,
            checksum_sha256: "b".repeat(64),
        }];
        let (planned, _) = store.plan_remote_changes(&changes, dir.path()).unwrap();
        assert_eq!(planned[0].kind, PlannedActionKind::ConflictCopy);
        assert_eq!(
            planned[0].conflict_backup_rel_path.as_deref(),
            Some("docs/report.conflict-5.pdf")
        );
    }

    #[test]
    fn tombstone_deletes_clean_file_and_preserves_dirty_file() {
        let dir = TempDir::new().unwrap();
        let clean_path = dir.path().join("clean.txt");
        fs::write(&clean_path, b"synced-content").unwrap();
        let clean_sha = sha256_file(&clean_path).unwrap();

        let dirty_path = dir.path().join("dirty.txt");
        fs::write(&dirty_path, b"local-unsaved").unwrap();

        let store = SyncStore::open_in_memory().unwrap();
        store
            .record_synced("clean.txt", "clean.txt", 1, &clean_sha, 10)
            .unwrap();
        store
            .record_synced("dirty.txt", "dirty.txt", 1, &"c".repeat(64), 10)
            .unwrap();

        let changes = vec![
            RemoteChange {
                change_seq: 10,
                object_id: "clean.txt".to_string(),
                version: 2,
                status: "TOMBSTONED".to_string(),
                size_bytes: 0,
                checksum_sha256: "TOMBSTONE".to_string(),
            },
            RemoteChange {
                change_seq: 11,
                object_id: "dirty.txt".to_string(),
                version: 2,
                status: "TOMBSTONED".to_string(),
                size_bytes: 0,
                checksum_sha256: "TOMBSTONE".to_string(),
            },
        ];
        let (planned, _) = store.plan_remote_changes(&changes, dir.path()).unwrap();
        assert_eq!(planned[0].kind, PlannedActionKind::DeleteLocal);
        assert_eq!(planned[1].kind, PlannedActionKind::ConflictCopy);
        assert_eq!(
            planned[1].conflict_backup_rel_path.as_deref(),
            Some("dirty.conflict-11.txt")
        );
    }

    #[test]
    fn rejects_path_traversal_object_ids() {
        let store = SyncStore::open_in_memory().unwrap();
        assert!(store
            .enqueue_put("../etc/passwd", Path::new("/tmp/x"), "idem-bad", None)
            .is_err());
        assert!(store.enqueue_delete("/abs/path", "idem-abs").is_err());
    }
}
