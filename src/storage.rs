//! SQLite-backed session storage.
//!
//! Each inAD run is recorded as a session. Sessions store:
//!
//! - `session_id` (UUID v4, generated)
//! - `domain` (the target domain)
//! - `started_at` / `finished_at` timestamps
//! - `status` (`running`, `completed`, `failed`, `partial`)
//! - `modules` (comma-separated enabled module names)
//! - `read_only` (whether the run was read-only)
//! - `output_dir` (where the on-disk results live)
//! - `notes` (operator free-form notes)
//!
//! The database lives at `$INAD_CONFIG_DIR/inad.db` or `~/.inad/inad.db`.
//! The schema is created on first open.

use crate::error::{InadError, Result};
use chrono::{DateTime, Utc};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// One session row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub session_id: String,
    pub domain: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub status: SessionStatus,
    pub modules: Vec<String>,
    pub read_only: bool,
    /// Directory the session archive was written to.
    pub output_dir: String,
    /// Path of the session ZIP archive.
    pub archive: Option<String>,
    pub notes: Option<String>,
}

/// Session lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionStatus {
    Running,
    Completed,
    Failed,
    Partial,
}

impl SessionStatus {
    /// The status as stored and printed.
    pub fn as_str(&self) -> &'static str {
        match self {
            SessionStatus::Running => "running",
            SessionStatus::Completed => "completed",
            SessionStatus::Failed => "failed",
            SessionStatus::Partial => "partial",
        }
    }

    fn from_str(s: &str) -> Self {
        match s {
            "completed" => SessionStatus::Completed,
            "failed" => SessionStatus::Failed,
            "partial" => SessionStatus::Partial,
            _ => SessionStatus::Running,
        }
    }
}

/// A session storage backed by SQLite.
pub struct SessionStore {
    conn: Connection,
}

impl SessionStore {
    /// Open (and initialise) a session store at `path`.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(InadError::Io)?;
        }
        let conn = Connection::open(path)
            .map_err(|e| InadError::Storage(format!("open {}: {}", path.display(), e)))?;
        Self::init_schema(&conn)?;
        Self::migrate(&conn)?;
        Ok(Self { conn })
    }

    /// Default path: `$INAD_CONFIG_DIR/inad.db` or `~/.inad/inad.db`.
    pub fn default_path() -> PathBuf {
        if let Ok(dir) = std::env::var("INAD_CONFIG_DIR") {
            return PathBuf::from(dir).join("inad.db");
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(".inad").join("inad.db");
        }
        PathBuf::from(".inad").join("inad.db")
    }

    fn init_schema(conn: &Connection) -> Result<()> {
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS sessions (
                session_id   TEXT PRIMARY KEY,
                domain       TEXT NOT NULL,
                started_at   TEXT NOT NULL,
                finished_at  TEXT,
                status       TEXT NOT NULL,
                modules      TEXT NOT NULL,
                read_only    INTEGER NOT NULL,
                output_dir   TEXT NOT NULL,
                notes        TEXT
            );
            "#,
        )
        .map_err(|e| InadError::Storage(format!("init schema: {}", e)))?;
        Ok(())
    }

    /// Add columns introduced after the first release.
    fn migrate(conn: &Connection) -> Result<()> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(sessions)")
            .map_err(|e| InadError::Storage(format!("read schema: {}", e)))?;
        let columns: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| InadError::Storage(format!("read schema: {}", e)))?
            .filter_map(|r| r.ok())
            .collect();
        drop(stmt);
        if !columns.iter().any(|c| c == "archive") {
            conn.execute_batch("ALTER TABLE sessions ADD COLUMN archive TEXT")
                .map_err(|e| InadError::Storage(format!("migrate schema: {}", e)))?;
        }
        Ok(())
    }

    /// Record where a session's archive was written.
    pub fn set_archive(&self, session_id: &str, path: &std::path::Path) -> Result<()> {
        let affected = self
            .conn
            .execute(
                "UPDATE sessions SET archive = ?1 WHERE session_id = ?2",
                rusqlite::params![path.display().to_string(), session_id],
            )
            .map_err(|e| InadError::Storage(format!("set archive: {}", e)))?;
        if affected == 0 {
            return Err(InadError::Storage(format!(
                "session '{}' not found",
                session_id
            )));
        }
        Ok(())
    }

    /// Insert a new session record and return its id.
    pub fn create(
        &self,
        domain: &str,
        modules: &[String],
        read_only: bool,
        output_dir: &str,
    ) -> Result<String> {
        let id = Uuid::new_v4().to_string();
        let started = Utc::now();
        self.conn
            .execute(
                "INSERT INTO sessions (session_id, domain, started_at, finished_at, status, modules, read_only, output_dir, notes)
                 VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6, ?7, NULL)",
                rusqlite::params![
                    id,
                    domain,
                    started.to_rfc3339(),
                    SessionStatus::Running.as_str(),
                    modules.join(","),
                    read_only as i64,
                    output_dir,
                ],
            )
            .map_err(|e| InadError::Storage(format!("insert session: {}", e)))?;
        Ok(id)
    }

    /// Mark a session finished with a status.
    pub fn finish(
        &self,
        session_id: &str,
        status: SessionStatus,
        notes: Option<&str>,
    ) -> Result<()> {
        let finished = Utc::now();
        let affected = self
            .conn
            .execute(
                "UPDATE sessions SET finished_at = ?1, status = ?2, notes = COALESCE(?3, notes) WHERE session_id = ?4",
                rusqlite::params![
                    finished.to_rfc3339(),
                    status.as_str(),
                    notes,
                    session_id,
                ],
            )
            .map_err(|e| InadError::Storage(format!("update session: {}", e)))?;
        if affected == 0 {
            return Err(InadError::Storage(format!(
                "session '{}' not found",
                session_id
            )));
        }
        Ok(())
    }

    /// Load one session by id.
    pub fn get(&self, session_id: &str) -> Result<Session> {
        let mut stmt = self
            .conn
            .prepare("SELECT session_id, domain, started_at, finished_at, status, modules, read_only, output_dir, archive, notes FROM sessions WHERE session_id = ?1")
            .map_err(|e| InadError::Storage(format!("prepare get: {}", e)))?;
        let row = stmt
            .query_row(rusqlite::params![session_id], row_to_session)
            .map_err(|e| InadError::Storage(format!("session not found: {}", e)))?;
        Ok(row)
    }

    /// List all sessions, newest first.
    pub fn list(&self) -> Result<Vec<Session>> {
        let mut stmt = self
            .conn
            .prepare("SELECT session_id, domain, started_at, finished_at, status, modules, read_only, output_dir, archive, notes FROM sessions ORDER BY started_at DESC")
            .map_err(|e| InadError::Storage(format!("prepare list: {}", e)))?;
        let rows = stmt
            .query_map([], row_to_session)
            .map_err(|e| InadError::Storage(format!("query list: {}", e)))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| InadError::Storage(format!("row: {}", e)))?);
        }
        Ok(out)
    }
}

fn row_to_session(row: &rusqlite::Row<'_>) -> rusqlite::Result<Session> {
    let session_id: String = row.get(0)?;
    let domain: String = row.get(1)?;
    let started_str: String = row.get(2)?;
    let finished_str: Option<String> = row.get(3)?;
    let status_str: String = row.get(4)?;
    let modules_str: String = row.get(5)?;
    let read_only_i: i64 = row.get(6)?;
    let output_dir: String = row.get(7)?;
    let archive: Option<String> = row.get(8)?;
    let notes: Option<String> = row.get(9)?;

    let started_at = DateTime::parse_from_rfc3339(&started_str)
        .map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
        })?
        .with_timezone(&Utc);
    let finished_at = finished_str
        .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
        .map(|d| d.with_timezone(&Utc));

    Ok(Session {
        session_id,
        domain,
        started_at,
        finished_at,
        status: SessionStatus::from_str(&status_str),
        modules: modules_str
            .split(',')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        read_only: read_only_i != 0,
        output_dir,
        archive,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    /// A store in a temporary directory that lives as long as the test, so
    /// nothing is left behind in the system's temporary directory.
    fn open_temp() -> (tempfile::TempDir, SessionStore) {
        let dir = tempdir().unwrap();
        let store = SessionStore::open(&dir.path().join("inad.db")).unwrap();
        (dir, store)
    }

    #[test]
    fn create_and_get_session() {
        let (_dir, store) = open_temp();
        let id = store
            .create(
                "EXAMPLE.CORP",
                &["ldap".to_string(), "dns".to_string()],
                true,
                "/tmp/out",
            )
            .unwrap();
        let s = store.get(&id).unwrap();
        assert_eq!(s.domain, "EXAMPLE.CORP");
        assert_eq!(s.modules, vec!["ldap", "dns"]);
        assert!(s.read_only);
        assert_eq!(s.status, SessionStatus::Running);
    }

    #[test]
    fn finish_sets_status_and_notes() {
        let (_dir, store) = open_temp();
        let id = store.create("X", &[], false, "/tmp").unwrap();
        store
            .finish(&id, SessionStatus::Completed, Some("all good"))
            .unwrap();
        let s = store.get(&id).unwrap();
        assert_eq!(s.status, SessionStatus::Completed);
        assert_eq!(s.notes.as_deref(), Some("all good"));
        assert!(s.finished_at.is_some());
    }

    #[test]
    fn list_returns_newest_first() {
        let (_dir, store) = open_temp();
        let id1 = store.create("A", &[], false, "/tmp").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(10));
        let id2 = store.create("B", &[], false, "/tmp").unwrap();
        let list = store.list().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].session_id, id2);
        assert_eq!(list[1].session_id, id1);
    }

    #[test]
    fn archive_path_is_recorded_and_read_back() {
        let (_dir, store) = open_temp();
        let id = store.create("LAB.CORP", &[], true, "/tmp").unwrap();
        assert_eq!(store.get(&id).unwrap().archive, None);
        store
            .set_archive(
                &id,
                std::path::Path::new("/tmp/INAD-Session-lab_corp-abcd1234.zip"),
            )
            .unwrap();
        assert_eq!(
            store.get(&id).unwrap().archive.as_deref(),
            Some("/tmp/INAD-Session-lab_corp-abcd1234.zip")
        );
        assert!(store
            .set_archive("missing", std::path::Path::new("/x"))
            .is_err());
    }

    #[test]
    fn get_missing_session_errors() {
        let (_dir, store) = open_temp();
        let err = store.get("does-not-exist");
        assert!(err.is_err());
    }
}
