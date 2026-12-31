//! SQLite WAL `STRICT` 6-table schema and idempotent migration runner.

use blood_core::{BloodError, Result, now_ms};
use rusqlite::{Connection, params};

/// Current schema version.
pub const SCHEMA_VERSION: i64 = 1;

const MIGRATION_V1_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at_ms INTEGER NOT NULL,
    description TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    name TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    active_branch TEXT NOT NULL,
    metadata_json TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS branches (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    head_step_id TEXT,
    base_step_id TEXT,
    created_at_ms INTEGER NOT NULL,
    UNIQUE(session_id, name)
) STRICT;

CREATE TABLE IF NOT EXISTS steps (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    branch_id TEXT NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
    parent_step_id TEXT REFERENCES steps(id),
    seq INTEGER NOT NULL,
    kind TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    summary TEXT NOT NULL,
    payload_blob TEXT,
    tree_blob TEXT,
    metadata_json TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS file_snapshots (
    step_id TEXT NOT NULL REFERENCES steps(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    blob_hash TEXT NOT NULL,
    size INTEGER NOT NULL,
    mode INTEGER NOT NULL,
    executable INTEGER NOT NULL,
    change_kind TEXT NOT NULL,
    PRIMARY KEY (step_id, path)
) STRICT;

CREATE TABLE IF NOT EXISTS line_provenance (
    step_id TEXT NOT NULL REFERENCES steps(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    line_number INTEGER NOT NULL,
    origin_step_id TEXT NOT NULL REFERENCES steps(id),
    content_preview TEXT NOT NULL,
    PRIMARY KEY (step_id, path, line_number)
) STRICT;

CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    step_id TEXT REFERENCES steps(id) ON DELETE SET NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    blob_hash TEXT NOT NULL,
    size INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    metadata_json TEXT
) STRICT;

CREATE INDEX IF NOT EXISTS idx_branches_session ON branches(session_id);
CREATE INDEX IF NOT EXISTS idx_steps_session_seq ON steps(session_id, seq);
CREATE INDEX IF NOT EXISTS idx_steps_branch_seq ON steps(branch_id, seq);
CREATE INDEX IF NOT EXISTS idx_steps_parent ON steps(parent_step_id);
CREATE INDEX IF NOT EXISTS idx_file_snapshots_blob ON file_snapshots(blob_hash);
CREATE INDEX IF NOT EXISTS idx_file_snapshots_path ON file_snapshots(path);
CREATE INDEX IF NOT EXISTS idx_line_provenance_path_step ON line_provenance(path, step_id);
CREATE INDEX IF NOT EXISTS idx_line_provenance_origin ON line_provenance(origin_step_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_session ON artifacts(session_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_blob ON artifacts(blob_hash);
"#;

/// Applies required SQLite pragmas: busy_timeout=5000 FIRST (so WAL switch waits on locks),
/// then WAL mode, foreign keys, and synchronous=NORMAL.
pub fn configure_connection(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA synchronous = NORMAL;",
    )
    .map_err(|e| BloodError::Storage(format!("failed to configure SQLite pragmas: {e}")))?;
    Ok(())
}

/// Runs all pending schema migrations idempotently inside a `BEGIN IMMEDIATE` transaction
/// so concurrent processes opening the database never race on DDL/version writes.
///
/// Fast-paths without acquiring a write lock when the database is already at [`SCHEMA_VERSION`].
pub fn run_migrations(conn: &Connection) -> Result<()> {
    configure_connection(conn)?;

    // Fast read-only version check before acquiring a write lock via `BEGIN IMMEDIATE`.
    let fast_version: Option<i64> = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
        .ok();
    if fast_version.is_some_and(|v| v >= SCHEMA_VERSION) {
        return Ok(());
    }

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| BloodError::Storage(format!("failed to begin migration transaction: {e}")))?;

    let migration_result = (|| -> Result<()> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at_ms INTEGER NOT NULL,
                description TEXT NOT NULL
            ) STRICT;",
        )
        .map_err(|e| BloodError::Storage(format!("failed to ensure schema_migrations: {e}")))?;

        let current_version: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .map_err(|e| BloodError::Storage(format!("failed to query schema version: {e}")))?;

        if current_version < 1 {
            conn.execute_batch(MIGRATION_V1_SQL)
                .map_err(|e| BloodError::Storage(format!("failed to apply v1 schema: {e}")))?;
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at_ms, description) VALUES (?1, ?2, ?3)",
                params![1_i64, now_ms(), "Initial 6-table STRICT schema"],
            )
            .map_err(|e| BloodError::Storage(format!("failed to record v1 migration: {e}")))?;
        }
        Ok(())
    })();

    match migration_result {
        Ok(()) => {
            conn.execute_batch("COMMIT;").map_err(|e| {
                BloodError::Storage(format!("failed to commit migration transaction: {e}"))
            })?;
            Ok(())
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn migrations_create_strict_tables_and_wal() -> Result<()> {
        let dir = tempdir()?;
        let db_path = dir.path().join("blood.db");
        let conn = Connection::open(&db_path).map_err(|e| BloodError::Storage(e.to_string()))?;

        run_migrations(&conn)?;
        // Idempotent second run
        run_migrations(&conn)?;

        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .map_err(|e| BloodError::Storage(e.to_string()))?;
        assert_eq!(journal_mode.to_lowercase(), "wal");

        let fk: i64 = conn
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .map_err(|e| BloodError::Storage(e.to_string()))?;
        assert_eq!(fk, 1);

        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            )
            .map_err(|e| BloodError::Storage(e.to_string()))?;
        let tables: Vec<String> = stmt
            .query_map([], |row| row.get(0))
            .map_err(|e| BloodError::Storage(e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        assert_eq!(
            tables,
            vec![
                "artifacts",
                "branches",
                "file_snapshots",
                "line_provenance",
                "schema_migrations",
                "sessions",
                "steps",
            ]
        );
        Ok(())
    }
}
