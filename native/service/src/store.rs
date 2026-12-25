use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JobState {
    Planned,
    Confirmed,
    Running,
    CompletionEvidencePending,
    Verifying,
    AwaitingValidation,
    Completed,
    Qualified,
    Failed,
    Interrupted,
    Unverified,
    DestructionRequired,
}

impl JobState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Confirmed => "confirmed",
            Self::Running => "running",
            Self::CompletionEvidencePending => "completion-evidence-pending",
            Self::Verifying => "verifying",
            Self::AwaitingValidation => "awaiting-validation",
            Self::Completed => "completed",
            Self::Qualified => "qualified",
            Self::Failed => "failed",
            Self::Interrupted => "interrupted",
            Self::Unverified => "unverified",
            Self::DestructionRequired => "destruction-required",
        }
    }

    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "planned" => Ok(Self::Planned),
            "confirmed" => Ok(Self::Confirmed),
            "running" => Ok(Self::Running),
            "completion-evidence-pending" => Ok(Self::CompletionEvidencePending),
            "verifying" => Ok(Self::Verifying),
            "awaiting-validation" => Ok(Self::AwaitingValidation),
            "completed" => Ok(Self::Completed),
            "qualified" => Ok(Self::Qualified),
            "failed" => Ok(Self::Failed),
            "interrupted" => Ok(Self::Interrupted),
            "unverified" => Ok(Self::Unverified),
            "destruction-required" => Ok(Self::DestructionRequired),
            other => Err(format!("unknown job state: {other}")),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobRecord {
    pub id: String,
    pub plan_id: String,
    pub principal_id: String,
    pub stable_id: String,
    pub method: String,
    pub scope: String,
    pub state: JobState,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub owner_pid: Option<u32>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobEvent {
    pub seq: i64,
    pub job_id: String,
    pub state: String,
    pub message: String,
    pub at_ms: i64,
}

pub struct JobStore {
    conn: Connection,
}

impl JobStore {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| format!("create store dir: {e}"))?;
            }
        }
        let conn = Connection::open(path).map_err(|e| format!("sqlite open: {e}"))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| format!("sqlite memory: {e}"))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, String> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS plans (
               plan_id TEXT PRIMARY KEY,
               principal_id TEXT NOT NULL,
               stable_id TEXT NOT NULL,
               method TEXT NOT NULL,
               scope TEXT NOT NULL,
               expected_confirmation TEXT NOT NULL,
               expires_at_ms INTEGER NOT NULL,
               consumed INTEGER NOT NULL DEFAULT 0,
               created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS jobs (
               id TEXT PRIMARY KEY,
               plan_id TEXT NOT NULL,
               principal_id TEXT NOT NULL,
               stable_id TEXT NOT NULL,
               method TEXT NOT NULL,
               scope TEXT NOT NULL,
               state TEXT NOT NULL,
               created_at_ms INTEGER NOT NULL,
               updated_at_ms INTEGER NOT NULL,
               owner_pid INTEGER,
               detail TEXT
             );
             CREATE TABLE IF NOT EXISTS job_events (
               seq INTEGER PRIMARY KEY AUTOINCREMENT,
               job_id TEXT NOT NULL REFERENCES jobs(id),
               state TEXT NOT NULL,
               message TEXT NOT NULL,
               at_ms INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS markers_backup (
               job_id TEXT PRIMARY KEY REFERENCES jobs(id),
               payload_json TEXT NOT NULL,
               created_at_ms INTEGER NOT NULL
             );",
        )
        .map_err(|e| format!("sqlite schema init: {e}"))?;
        Ok(Self { conn })
    }

    pub fn save_plan(
        &self,
        plan_id: &str,
        principal_id: &str,
        stable_id: &str,
        method: &str,
        scope: &str,
        expected_confirmation: &str,
        expires_at_ms: i64,
        now_ms: i64,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO plans (plan_id, principal_id, stable_id, method, scope, expected_confirmation, expires_at_ms, consumed, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)",
                params![plan_id, principal_id, stable_id, method, scope, expected_confirmation, expires_at_ms, now_ms],
            )
            .map_err(|e| format!("save_plan: {e}"))?;
        Ok(())
    }

    /// Atomically verifies plan existence, non-expiry, principal match, confirmation match, and marks consumed=1.
    pub fn consume_plan(
        &mut self,
        plan_id: &str,
        principal_id: &str,
        confirmation: &str,
        now_ms: i64,
    ) -> Result<(String, String, String), String> {
        let tx = self.conn.transaction().map_err(|e| format!("tx: {e}"))?;
        let row: (String, String, String, String, String, i64, i64) = tx
            .query_row(
                "SELECT principal_id, stable_id, method, scope, expected_confirmation, expires_at_ms, consumed FROM plans WHERE plan_id = ?1",
                params![plan_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .map_err(|_| "plan not found".to_string())?;
        if row.6 != 0 {
            return Err("plan already consumed (replay rejected)".into());
        }
        if row.0 != principal_id {
            return Err("plan belongs to a different OS principal".into());
        }
        if now_ms > row.5 {
            return Err("plan expired".into());
        }
        if row.4 != confirmation {
            return Err("confirmation mismatch".into());
        }
        let changed = tx
            .execute("UPDATE plans SET consumed = 1 WHERE plan_id = ?1 AND consumed = 0", params![plan_id])
            .map_err(|e| format!("consume update: {e}"))?;
        if changed != 1 {
            return Err("plan already consumed".into());
        }
        tx.commit().map_err(|e| format!("commit: {e}"))?;
        Ok((row.1, row.2, row.3))
    }

    pub fn create_job(
        &mut self,
        job_id: &str,
        plan_id: &str,
        principal_id: &str,
        stable_id: &str,
        method: &str,
        scope: &str,
        initial_state: JobState,
        owner_pid: Option<u32>,
        detail: &str,
        now_ms: i64,
    ) -> Result<(), String> {
        let tx = self.conn.transaction().map_err(|e| format!("tx: {e}"))?;
        let st = initial_state.as_str();
        tx.execute(
            "INSERT INTO jobs (id, plan_id, principal_id, stable_id, method, scope, state, created_at_ms, updated_at_ms, owner_pid, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8, ?9, ?10)",
            params![job_id, plan_id, principal_id, stable_id, method, scope, st, now_ms, owner_pid.map(|p| p as i64), detail],
        )
        .map_err(|e| format!("insert job: {e}"))?;
        tx.execute(
            "INSERT INTO job_events (job_id, state, message, at_ms) VALUES (?1, ?2, ?3, ?4)",
            params![job_id, st, detail, now_ms],
        )
        .map_err(|e| format!("insert event: {e}"))?;
        tx.commit().map_err(|e| format!("commit: {e}"))?;
        Ok(())
    }

    pub fn transition_job(
        &mut self,
        job_id: &str,
        new_state: JobState,
        message: &str,
        now_ms: i64,
    ) -> Result<(), String> {
        let tx = self.conn.transaction().map_err(|e| format!("tx: {e}"))?;
        let st = new_state.as_str();
        let n = tx
            .execute(
                "UPDATE jobs SET state = ?1, updated_at_ms = ?2, detail = ?3 WHERE id = ?4",
                params![st, now_ms, message, job_id],
            )
            .map_err(|e| format!("update job: {e}"))?;
        if n != 1 {
            return Err(format!("job {job_id} not found"));
        }
        tx.execute(
            "INSERT INTO job_events (job_id, state, message, at_ms) VALUES (?1, ?2, ?3, ?4)",
            params![job_id, st, message, now_ms],
        )
        .map_err(|e| format!("insert event: {e}"))?;
        tx.commit().map_err(|e| format!("commit: {e}"))?;
        Ok(())
    }

    /// Marks orphaned in-flight jobs as `interrupted` after a crash/restart without replaying commands.
    pub fn recover_on_startup(&mut self, now_ms: i64) -> Result<usize, String> {
        let tx = self.conn.transaction().map_err(|e| format!("tx: {e}"))?;
        let mut stmt = tx
            .prepare("SELECT id FROM jobs WHERE state IN ('running', 'completion-evidence-pending', 'verifying')")
            .map_err(|e| format!("prepare: {e}"))?;
        let ids: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .map_err(|e| format!("query: {e}"))?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);

        let msg = "service restarted while job was active; marked interrupted without replaying commands";
        for id in &ids {
            tx.execute(
                "UPDATE jobs SET state = 'interrupted', updated_at_ms = ?1, detail = ?2 WHERE id = ?3",
                params![now_ms, msg, id],
            )
            .map_err(|e| format!("recover update: {e}"))?;
            tx.execute(
                "INSERT INTO job_events (job_id, state, message, at_ms) VALUES (?1, 'interrupted', ?2, ?3)",
                params![id, msg, now_ms],
            )
            .map_err(|e| format!("recover event: {e}"))?;
        }
        tx.commit().map_err(|e| format!("commit: {e}"))?;
        Ok(ids.len())
    }

    pub fn get_job(&self, job_id: &str) -> Result<Option<(JobRecord, Vec<JobEvent>)>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, plan_id, principal_id, stable_id, method, scope, state, created_at_ms, updated_at_ms, owner_pid, detail FROM jobs WHERE id = ?1")
            .map_err(|e| format!("prepare: {e}"))?;
        let mut rows = stmt
            .query_map(params![job_id], |r| {
                let st_s: String = r.get(6)?;
                let pid: Option<i64> = r.get(9)?;
                Ok(JobRecord {
                    id: r.get(0)?,
                    plan_id: r.get(1)?,
                    principal_id: r.get(2)?,
                    stable_id: r.get(3)?,
                    method: r.get(4)?,
                    scope: r.get(5)?,
                    state: JobState::from_str(&st_s).unwrap_or(JobState::Unverified),
                    created_at_ms: r.get(7)?,
                    updated_at_ms: r.get(8)?,
                    owner_pid: pid.map(|v| v as u32),
                    detail: r.get(10)?,
                })
            })
            .map_err(|e| format!("query job: {e}"))?;
        let Some(job) = rows.next().transpose().map_err(|e| format!("row: {e}"))? else {
            return Ok(None);
        };
        let mut ev_stmt = self
            .conn
            .prepare("SELECT seq, job_id, state, message, at_ms FROM job_events WHERE job_id = ?1 ORDER BY seq ASC")
            .map_err(|e| format!("prepare events: {e}"))?;
        let events = ev_stmt
            .query_map(params![job_id], |r| {
                Ok(JobEvent {
                    seq: r.get(0)?,
                    job_id: r.get(1)?,
                    state: r.get(2)?,
                    message: r.get(3)?,
                    at_ms: r.get(4)?,
                })
            })
            .map_err(|e| format!("query events: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("collect events: {e}"))?;
        Ok(Some((job, events)))
    }

    pub fn list_jobs(&self) -> Result<Vec<JobRecord>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, plan_id, principal_id, stable_id, method, scope, state, created_at_ms, updated_at_ms, owner_pid, detail FROM jobs ORDER BY created_at_ms DESC LIMIT 200")
            .map_err(|e| format!("prepare: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                let st_s: String = r.get(6)?;
                let pid: Option<i64> = r.get(9)?;
                Ok(JobRecord {
                    id: r.get(0)?,
                    plan_id: r.get(1)?,
                    principal_id: r.get(2)?,
                    stable_id: r.get(3)?,
                    method: r.get(4)?,
                    scope: r.get(5)?,
                    state: JobState::from_str(&st_s).unwrap_or(JobState::Unverified),
                    created_at_ms: r.get(7)?,
                    updated_at_ms: r.get(8)?,
                    owner_pid: pid.map(|v| v as u32),
                    detail: r.get(10)?,
                })
            })
            .map_err(|e| format!("query: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("collect: {e}"))?;
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durable_plan_consumption_crash_recovery_and_immutable_events() {
        let mut store = JobStore::open_in_memory().unwrap();
        store
            .save_plan("p1", "S-1-5-21-1", "STABLE1", "nvme-sanitize", "device", "SER1 device nvme-sanitize", 5000, 1000)
            .unwrap();
        // Wrong principal fails
        assert!(store.consume_plan("p1", "S-1-5-21-2", "SER1 device nvme-sanitize", 2000).is_err());
        // Expired fails
        assert!(store.consume_plan("p1", "S-1-5-21-1", "SER1 device nvme-sanitize", 6000).is_err());
        // Valid consumes once; replay fails
        let (st, m, sc) = store.consume_plan("p1", "S-1-5-21-1", "SER1 device nvme-sanitize", 2000).unwrap();
        assert_eq!((st.as_str(), m.as_str(), sc.as_str()), ("STABLE1", "nvme-sanitize", "device"));
        assert!(store.consume_plan("p1", "S-1-5-21-1", "SER1 device nvme-sanitize", 2001).is_err());

        // Crash recovery turns running job to interrupted
        store
            .create_job("j1", "p1", "S-1-5-21-1", "STABLE1", "nvme-sanitize", "device", JobState::Running, Some(1234), "started", 2000)
            .unwrap();
        let recovered = store.recover_on_startup(3000).unwrap();
        assert_eq!(recovered, 1);
        let (job, events) = store.get_job("j1").unwrap().unwrap();
        assert_eq!(job.state, JobState::Interrupted);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].state, "running");
        assert_eq!(events[1].state, "interrupted");
    }
}
