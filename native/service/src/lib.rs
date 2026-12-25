pub mod cert;
pub mod exec;
pub mod ipc;
pub mod policy;
pub mod protocol;
pub mod store;

use crate::cert::{verify_certificate, SigningKey};
use crate::ipc::Principal;
use crate::policy::{assess_plan_readiness, LeaseAndReplayGuard, ServiceInventory, PLAN_TTL_MS};
use crate::protocol::{parse_request, ServiceOp, ServiceResponse};
use crate::store::{JobState, JobStore};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub struct ServiceState {
    pub store: JobStore,
    pub guard: LeaseAndReplayGuard,
    pub signing_key: SigningKey,
    pub inventory: Option<ServiceInventory>,
}

pub fn handle_request(
    state: &Arc<Mutex<ServiceState>>,
    principal: &Principal,
    raw: &[u8],
) -> Vec<u8> {
    let req = match parse_request(raw) {
        Ok(r) => r,
        Err(e) => {
            return serde_json::to_vec(&ServiceResponse::err("unknown", e)).unwrap();
        }
    };
    let rid = req.request_id.clone();
    if !principal.is_authorized_for_read() {
        return serde_json::to_vec(&ServiceResponse::err(rid, "unauthorized principal")).unwrap();
    }

    let resp: Value = match req.op {
        ServiceOp::Ping => serde_json::to_value(ServiceResponse::ok(
            rid,
            json!({
                "service": "flash-eraser-service",
                "principal": principal,
            }),
        ))
        .unwrap(),
        ServiceOp::Links { disk } => match native_probe::discovery::query_links(disk) {
            Ok(d) => serde_json::to_value(ServiceResponse::ok(rid, d)).unwrap(),
            Err(e) => serde_json::to_value(ServiceResponse::err(rid, e)).unwrap(),
        },
        ServiceOp::Mounts => match native_probe::discovery::query_mounts() {
            Ok(d) => serde_json::to_value(ServiceResponse::ok(rid, d)).unwrap(),
            Err(e) => serde_json::to_value(ServiceResponse::err(rid, e)).unwrap(),
        },
        ServiceOp::Temp { disk } => match native_probe::discovery::query_temp(disk) {
            Ok(d) => serde_json::to_value(ServiceResponse::ok(rid, d)).unwrap(),
            Err(e) => serde_json::to_value(ServiceResponse::err(rid, e)).unwrap(),
        },
        ServiceOp::DiskPerf { disk, device } => {
            match native_probe::perf::query_disk_perf(disk, device.as_deref()) {
                Ok(d) => serde_json::to_value(ServiceResponse::ok(rid, d)).unwrap(),
                Err(e) => serde_json::to_value(ServiceResponse::err(rid, e)).unwrap(),
            }
        }
        ServiceOp::VerifyCert { cert_json } => match serde_json::from_str::<Value>(&cert_json) {
            Ok(v) => serde_json::to_value(ServiceResponse::ok(rid, verify_certificate(&v))).unwrap(),
            Err(e) => serde_json::to_value(ServiceResponse::err(rid, format!("invalid cert JSON: {e}"))).unwrap(),
        },
        ServiceOp::ListJobs => {
            let st = state.lock().unwrap();
            match st.store.list_jobs() {
                Ok(jobs) => serde_json::to_value(ServiceResponse::ok(rid, json!({ "jobs": jobs }))).unwrap(),
                Err(e) => serde_json::to_value(ServiceResponse::err(rid, e)).unwrap(),
            }
        }
        ServiceOp::JobStatus { job_id } => {
            let st = state.lock().unwrap();
            match st.store.get_job(&job_id) {
                Ok(Some((job, events))) => {
                    serde_json::to_value(ServiceResponse::ok(rid, json!({ "job": job, "events": events }))).unwrap()
                }
                Ok(None) => serde_json::to_value(ServiceResponse::err(rid, "job not found")).unwrap(),
                Err(e) => serde_json::to_value(ServiceResponse::err(rid, e)).unwrap(),
            }
        }
        ServiceOp::PlanErase {
            identity,
            scope,
            method,
        } => {
            let st = state.lock().unwrap();
            let Some(ref inv) = st.inventory else {
                return serde_json::to_vec(&ServiceResponse::err(rid, "service inventory unavailable")).unwrap();
            };
            let t = now_ms();
            let assess = assess_plan_readiness(principal, &identity, &scope, &method, inv, t);
            if !assess.eligible {
                return serde_json::to_vec(&ServiceResponse::ok(
                    rid,
                    json!({ "eligible": false, "reasons": assess.reasons }),
                ))
                .unwrap();
            }
            let plan_id = Uuid::new_v4().to_string();
            let method_s = serde_json::to_value(&method).unwrap().as_str().unwrap_or("").to_string();
            let scope_s = serde_json::to_value(&scope).unwrap().as_str().unwrap_or("").to_string();
            if let Err(e) = st.store.save_plan(
                &plan_id,
                &principal.os_user_id,
                &identity.stable_id,
                &method_s,
                &scope_s,
                &assess.expected_confirmation,
                (t + PLAN_TTL_MS) as i64,
                t as i64,
            ) {
                return serde_json::to_vec(&ServiceResponse::err(rid, e)).unwrap();
            }
            serde_json::to_value(ServiceResponse::ok(
                rid,
                json!({
                    "eligible": true,
                    "planId": plan_id,
                    "expiresAtMs": t + PLAN_TTL_MS,
                    "expectedConfirmation": assess.expected_confirmation,
                }),
            ))
            .unwrap()
        }
        ServiceOp::ConfirmAndStart {
            plan_id,
            confirmation,
        } => {
            if !principal.is_authorized_for_destructive() {
                return serde_json::to_vec(&ServiceResponse::err(rid, "elevated OS principal required")).unwrap();
            }
            let mut st = state.lock().unwrap();
            let t = now_ms() as i64;
            let (stable_id, method, scope) =
                match st.store.consume_plan(&plan_id, &principal.os_user_id, &confirmation, t) {
                    Ok(v) => v,
                    Err(e) => return serde_json::to_vec(&ServiceResponse::err(rid, e)).unwrap(),
                };
            if let Err(e) = st.guard.consume_plan_once(&plan_id) {
                return serde_json::to_vec(&ServiceResponse::err(rid, e)).unwrap();
            }
            let job_id = Uuid::new_v4().to_string();
            if let Err(e) = st.guard.acquire_lease(&stable_id, &job_id) {
                return serde_json::to_vec(&ServiceResponse::err(rid, e)).unwrap();
            }
            let gate_msg = "not executed: no device executor is built in this service";
            let _ = st.store.create_job(
                &job_id,
                &plan_id,
                &principal.os_user_id,
                &stable_id,
                &method,
                &scope,
                JobState::Qualified,
                principal.pid,
                gate_msg,
                t,
            );
            st.guard.release_lease(&stable_id, &job_id);
            serde_json::to_value(ServiceResponse::ok(
                rid,
                json!({
                    "jobId": job_id,
                    "state": "qualified",
                    "executed": false,
                    "reason": gate_msg,
                }),
            ))
            .unwrap()
        }
    };
    serde_json::to_vec(&resp).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::SafetySnapshotDevice;
    use crate::protocol::{EraseMethod, EraseScope, TargetIdentity};

    fn test_state() -> Arc<Mutex<ServiceState>> {
        let store = JobStore::open_in_memory().unwrap();
        let dir = std::env::temp_dir().join(format!("fe-svc-test-{}", Uuid::new_v4()));
        let key_path = dir.join("signing.pkcs8");
        let signing_key = SigningKey::load_or_create(&key_path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let t = now_ms();
        let inv = ServiceInventory {
            observed_at_ms: t,
            devices: vec![SafetySnapshotDevice {
                identity: TargetIdentity {
                    model: "M1".into(),
                    serial: "SER1".into(),
                    stable_id: "STABLE1".into(),
                    size: 4096,
                },
                scope: EraseScope::Device,
                system: Some(false),
                boot: Some(false),
                mounted: Some(false),
                in_use: Some(false),
                read_only: Some(false),
                shared: Some(false),
                paging_active: Some(false),
                firmware_busy: Some(false),
                unaddressable_ranges: Some(false),
                scope_uncertain: Some(false),
                virtual_mount: Some(false),
                supported_methods: vec![EraseMethod::NvmeSanitize],
            }],
        };
        Arc::new(Mutex::new(ServiceState {
            store,
            guard: LeaseAndReplayGuard::default(),
            signing_key,
            inventory: Some(inv),
        }))
    }

    #[test]
    fn end_to_end_plan_confirm_replay_and_cert_verify() {
        let state = test_state();
        let admin = Principal {
            os_user_id: "S-1-5-21-1".into(),
            pid: Some(42),
            is_elevated: true,
            auth_mechanism: "windows-named-pipe-sid",
        };
        let plan_req = br#"{"schemaVersion":1,"requestId":"r1","op":"plan-erase","identity":{"model":"M1","serial":"SER1","stableId":"STABLE1","size":4096},"scope":"device","method":"nvme-sanitize"}"#;
        let plan_resp: Value = serde_json::from_slice(&handle_request(&state, &admin, plan_req)).unwrap();
        assert_eq!(plan_resp["ok"], true);
        let plan_id = plan_resp["data"]["planId"].as_str().unwrap().to_string();

        let confirm_req = serde_json::to_vec(&json!({
            "schemaVersion": 1,
            "requestId": "r2",
            "op": "confirm-and-start",
            "planId": plan_id,
            "confirmation": "SER1 device nvme-sanitize",
        }))
        .unwrap();
        let c1: Value = serde_json::from_slice(&handle_request(&state, &admin, &confirm_req)).unwrap();
        assert_eq!(c1["ok"], true);
        assert_eq!(c1["data"]["executed"], false);
        let job_id = c1["data"]["jobId"].as_str().unwrap().to_string();

        // Replay of same planId MUST fail
        let c2: Value = serde_json::from_slice(&handle_request(&state, &admin, &confirm_req)).unwrap();
        assert_eq!(c2["ok"], false);

        // Job status is durably recorded
        let st_req = serde_json::to_vec(&json!({
            "schemaVersion": 1,
            "requestId": "r3",
            "op": "job-status",
            "jobId": job_id,
        }))
        .unwrap();
        let st_resp: Value = serde_json::from_slice(&handle_request(&state, &admin, &st_req)).unwrap();
        assert_eq!(st_resp["ok"], true);
        assert_eq!(st_resp["data"]["events"].as_array().unwrap().len(), 1);
    }
}
