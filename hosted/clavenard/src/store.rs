//! Durable owner-bound goal records in a private local SQLite database.

use crate::goals::{GoalId, GoalSummary, MAX_GOALS};
use crate::local::{ensure_private_directory, lock_directory, open_private_file};
use rusqlite::{Connection, OpenFlags, params};
use std::fs::File;
use std::io;
use std::path::Path;
use std::time::Duration;

const APPLICATION_ID: u32 = u32::from_be_bytes(*b"CLV1");
const SCHEMA_VERSION: u32 = 1;

pub struct Store {
    connection: Connection,
    _lock: File,
}

impl Store {
    pub fn open(directory: &Path) -> io::Result<Self> {
        ensure_private_directory(directory)?;
        let lock = lock_directory(directory, "state.lock")?;
        let path = directory.join("goals.sqlite3");
        open_private_file(&path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let mut connection = Connection::open_with_flags(path, flags).map_err(io::Error::other)?;
        connection
            .busy_timeout(Duration::from_millis(200))
            .map_err(io::Error::other)?;
        connection
            .execute_batch(
                "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
            )
            .map_err(io::Error::other)?;
        initialize(&mut connection).map_err(io::Error::other)?;
        Ok(Self {
            connection,
            _lock: lock,
        })
    }

    pub fn load(&self, owner: libc::uid_t) -> io::Result<Vec<GoalSummary>> {
        let mut statement = self
            .connection
            .prepare("SELECT id, owner, summary FROM goals ORDER BY id LIMIT ?1")
            .map_err(io::Error::other)?;
        let mut rows = statement
            .query(params![(MAX_GOALS + 1) as i64])
            .map_err(io::Error::other)?;
        let mut goals = Vec::new();
        while let Some(row) = rows.next().map_err(io::Error::other)? {
            let id: String = row.get(0).map_err(io::Error::other)?;
            let stored_owner: u32 = row.get(1).map_err(io::Error::other)?;
            let summary: String = row.get(2).map_err(io::Error::other)?;
            let summary: GoalSummary = serde_json::from_str(&summary)?;
            if stored_owner != owner || id != summary.id.as_str() || goals.len() == MAX_GOALS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid owner or goal record in Hosted state",
                ));
            }
            goals.push(summary);
        }
        Ok(goals)
    }

    pub fn insert(&self, owner: libc::uid_t, summary: &GoalSummary) -> io::Result<()> {
        self.write(
            "INSERT INTO goals(id,owner,summary) VALUES (?1,?2,?3)",
            owner,
            summary,
        )
    }

    pub fn update(&self, owner: libc::uid_t, summary: &GoalSummary) -> io::Result<()> {
        self.write(
            "UPDATE goals SET summary=?3 WHERE id=?1 AND owner=?2",
            owner,
            summary,
        )
    }

    pub fn remove(&self, owner: libc::uid_t, id: &GoalId) -> io::Result<()> {
        let changed = self
            .connection
            .execute(
                "DELETE FROM goals WHERE id=?1 AND owner=?2",
                params![id.as_str(), owner],
            )
            .map_err(io::Error::other)?;
        verify_change(changed)
    }

    fn write(&self, sql: &str, owner: libc::uid_t, summary: &GoalSummary) -> io::Result<()> {
        let text = serde_json::to_string(summary)?;
        let changed = self
            .connection
            .execute(sql, params![summary.id.as_str(), owner, text])
            .map_err(io::Error::other)?;
        verify_change(changed)
    }
}

fn initialize(connection: &mut Connection) -> rusqlite::Result<()> {
    let identity: u32 = connection.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let version: u32 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    match (identity, version) {
        (APPLICATION_ID, SCHEMA_VERSION) => Ok(()),
        (0, 0) => {
            let objects: u32 =
                connection.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))?;
            if objects != 0 {
                return Err(rusqlite::Error::InvalidQuery);
            }
            let tx = connection.transaction()?;
            tx.execute_batch(
                "CREATE TABLE goals (
                id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 32),
                owner INTEGER NOT NULL,
                summary TEXT NOT NULL
            ) STRICT;",
            )?;
            tx.pragma_update(None, "application_id", APPLICATION_ID)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            tx.commit()
        }
        _ => Err(rusqlite::Error::InvalidQuery),
    }
}

fn verify_change(changed: usize) -> io::Result<()> {
    if changed == 1 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "goal record no longer matches the state database",
        ))
    }
}
