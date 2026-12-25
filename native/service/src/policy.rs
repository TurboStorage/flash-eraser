use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

use crate::ipc::Principal;
use crate::protocol::{EraseMethod, EraseScope, TargetIdentity};

pub const PLAN_TTL_MS: u64 = 30_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafetySnapshotDevice {
    pub identity: TargetIdentity,
    pub scope: EraseScope,
    pub system: Option<bool>,
    pub boot: Option<bool>,
    pub mounted: Option<bool>,
    pub in_use: Option<bool>,
    pub read_only: Option<bool>,
    pub shared: Option<bool>,
    pub paging_active: Option<bool>,
    pub firmware_busy: Option<bool>,
    pub unaddressable_ranges: Option<bool>,
    pub scope_uncertain: Option<bool>,
    pub virtual_mount: Option<bool>,
    pub supported_methods: Vec<EraseMethod>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceInventory {
    pub observed_at_ms: u64,
    pub devices: Vec<SafetySnapshotDevice>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanAssessment {
    pub eligible: bool,
    pub reasons: Vec<String>,
    pub expected_confirmation: String,
}

/// Ports `safety.js` (`assessOperationReadiness`) to Rust: unknown or true protection flags
/// fail closed, duplicate/ambiguous serials or stableIds fail closed, and stale inventories fail closed.
pub fn assess_plan_readiness(
    principal: &Principal,
    identity: &TargetIdentity,
    scope: &EraseScope,
    method: &EraseMethod,
    inventory: &ServiceInventory,
    now_ms: u64,
) -> PlanAssessment {
    let mut reasons = Vec::new();
    if !principal.is_authorized_for_destructive() {
        reasons.push("principal-not-elevated-or-unauthorized".into());
    }
    if identity.model.trim().is_empty()
        || identity.serial.trim().is_empty()
        || identity.stable_id.trim().is_empty()
        || identity.size == 0
    {
        reasons.push("invalid-identity".into());
    }
    if inventory.observed_at_ms > now_ms
        || now_ms.saturating_sub(inventory.observed_at_ms) > PLAN_TTL_MS
    {
        reasons.push("inventory-stale-or-invalid".into());
    }

    let matches: Vec<&SafetySnapshotDevice> = inventory
        .devices
        .iter()
        .filter(|d| {
            d.identity.stable_id.eq_ignore_ascii_case(&identity.stable_id)
                || d.identity.serial.eq_ignore_ascii_case(&identity.serial)
        })
        .collect();

    if matches.is_empty() {
        reasons.push("device-missing".into());
    } else if matches.len() > 1 {
        reasons.push("ambiguous-identity".into());
    } else {
        let target = matches[0];
        if target.identity != *identity {
            reasons.push("identity-changed".into());
        }
        if target.scope != *scope {
            reasons.push("scope-changed-or-unknown".into());
        }
        let flags: [(&str, Option<bool>); 10] = [
            ("system", target.system),
            ("boot", target.boot),
            ("mounted", target.mounted),
            ("inUse", target.in_use),
            ("readOnly", target.read_only),
            ("shared", target.shared),
            ("pagingActive", target.paging_active),
            ("firmwareBusy", target.firmware_busy),
            ("unaddressableRanges", target.unaddressable_ranges),
            ("scopeUncertain", target.scope_uncertain),
        ];
        for (name, val) in flags {
            match val {
                Some(false) => {}
                Some(true) => reasons.push(format!("{name}-blocked")),
                None => reasons.push(format!("{name}-unknown")),
            }
        }
        if target.virtual_mount == Some(true) {
            reasons.push("virtual-mount-blocked".into());
        }
        if !target.supported_methods.contains(method) {
            reasons.push("method-not-confirmed".into());
        }
    }

    let expected_confirmation = format!(
        "{} {} {}",
        identity.serial,
        serde_json::to_value(scope).unwrap().as_str().unwrap_or(""),
        serde_json::to_value(method).unwrap().as_str().unwrap_or("")
    );

    PlanAssessment {
        eligible: reasons.is_empty(),
        reasons,
        expected_confirmation,
    }
}

/// Exclusive per-device lease registry + single-use plan confirmation replay guard.
#[derive(Debug, Default)]
pub struct LeaseAndReplayGuard {
    active_leases: HashMap<String, String>, // stable_id -> job_id
    consumed_plans: HashSet<String>,        // plan_id
}

impl LeaseAndReplayGuard {
    pub fn acquire_lease(&mut self, stable_id: &str, job_id: &str) -> Result<(), String> {
        if let Some(holder) = self.active_leases.get(stable_id) {
            return Err(format!("device {stable_id} already leased by job {holder}"));
        }
        self.active_leases.insert(stable_id.to_string(), job_id.to_string());
        Ok(())
    }

    pub fn release_lease(&mut self, stable_id: &str, job_id: &str) {
        if self.active_leases.get(stable_id).map(String::as_str) == Some(job_id) {
            self.active_leases.remove(stable_id);
        }
    }

    pub fn consume_plan_once(&mut self, plan_id: &str) -> Result<(), String> {
        if !self.consumed_plans.insert(plan_id.to_string()) {
            return Err(format!("plan {plan_id} already consumed (replay rejected)"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_device() -> SafetySnapshotDevice {
        SafetySnapshotDevice {
            identity: TargetIdentity {
                model: "SSD".into(),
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
        }
    }

    fn admin() -> Principal {
        Principal {
            os_user_id: "S-1-5-21-1".into(),
            pid: Some(100),
            is_elevated: true,
            auth_mechanism: "windows-named-pipe-sid",
        }
    }

    #[test]
    fn policy_fails_closed_on_unprivileged_unknown_stale_or_duplicate() {
        let dev = clean_device();
        let inv = ServiceInventory {
            observed_at_ms: 1000,
            devices: vec![dev.clone()],
        };
        let ok = assess_plan_readiness(
            &admin(),
            &dev.identity,
            &EraseScope::Device,
            &EraseMethod::NvmeSanitize,
            &inv,
            1000,
        );
        assert!(ok.eligible);
        assert_eq!(ok.expected_confirmation, "SER1 device nvme-sanitize");

        // Unprivileged principal rejected
        let user = Principal { is_elevated: false, ..admin() };
        let r_unpriv = assess_plan_readiness(
            &user,
            &dev.identity,
            &EraseScope::Device,
            &EraseMethod::NvmeSanitize,
            &inv,
            1000,
        );
        assert!(!r_unpriv.eligible);
        assert!(r_unpriv.reasons.contains(&"principal-not-elevated-or-unauthorized".into()));

        // Unknown flag rejected
        let mut unk = dev.clone();
        unk.system = None;
        let r_unk = assess_plan_readiness(
            &admin(),
            &dev.identity,
            &EraseScope::Device,
            &EraseMethod::NvmeSanitize,
            &ServiceInventory { observed_at_ms: 1000, devices: vec![unk] },
            1000,
        );
        assert!(r_unk.reasons.contains(&"system-unknown".into()));

        // Stale inventory rejected
        let r_stale = assess_plan_readiness(
            &admin(),
            &dev.identity,
            &EraseScope::Device,
            &EraseMethod::NvmeSanitize,
            &inv,
            1000 + PLAN_TTL_MS + 1,
        );
        assert!(r_stale.reasons.contains(&"inventory-stale-or-invalid".into()));
    }

    #[test]
    fn lease_and_plan_replay_guard_enforces_exclusivity() {
        let mut g = LeaseAndReplayGuard::default();
        g.acquire_lease("STABLE1", "job-1").unwrap();
        assert!(g.acquire_lease("STABLE1", "job-2").is_err());
        g.release_lease("STABLE1", "job-1");
        g.acquire_lease("STABLE1", "job-2").unwrap();

        g.consume_plan_once("plan-1").unwrap();
        assert!(g.consume_plan_once("plan-1").is_err());
    }
}
