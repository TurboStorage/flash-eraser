use serde::{Deserialize, Serialize};

pub const SERVICE_SCHEMA_VERSION: u32 = 1;
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024; // 1 MiB hard cap

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EraseMethod {
    Overwrite,
    AtaSanitize,
    NvmeSanitize,
    ScsiSanitize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EraseScope {
    Device,
    Controller,
    Subsystem,
    Namespace,
    Lun,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TargetIdentity {
    pub model: String,
    pub serial: String,
    pub stable_id: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ServiceOp {
    Ping,
    Links {
        disk: Option<u32>,
    },
    Mounts,
    Temp {
        disk: u32,
    },
    #[serde(rename_all = "camelCase")]
    DiskPerf {
        disk: Option<u32>,
        device: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    PlanErase {
        identity: TargetIdentity,
        scope: EraseScope,
        method: EraseMethod,
    },
    #[serde(rename_all = "camelCase")]
    ConfirmAndStart {
        plan_id: String,
        confirmation: String,
    },
    #[serde(rename_all = "camelCase")]
    JobStatus {
        job_id: String,
    },
    ListJobs,
    #[serde(rename_all = "camelCase")]
    VerifyCert {
        cert_json: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceRequest {
    pub schema_version: u32,
    pub request_id: String,
    #[serde(flatten)]
    pub op: ServiceOp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceResponse<T: Serialize> {
    pub schema_version: u32,
    pub request_id: String,
    pub ok: bool,
    pub data: Option<T>,
    pub error: Option<String>,
}

impl<T: Serialize> ServiceResponse<T> {
    pub fn ok(request_id: impl Into<String>, data: T) -> Self {
        Self {
            schema_version: SERVICE_SCHEMA_VERSION,
            request_id: request_id.into(),
            ok: true,
            data: Some(data),
            error: None,
        }
    }
}

impl ServiceResponse<serde_json::Value> {
    pub fn err(request_id: impl Into<String>, msg: impl Into<String>) -> Self {
        Self {
            schema_version: SERVICE_SCHEMA_VERSION,
            request_id: request_id.into(),
            ok: false,
            data: None,
            error: Some(msg.into()),
        }
    }
}

pub fn parse_request(bytes: &[u8]) -> Result<ServiceRequest, String> {
    if bytes.is_empty() || bytes.len() > MAX_MESSAGE_BYTES {
        return Err(format!("request size out of bounds (1..={MAX_MESSAGE_BYTES})"));
    }
    let raw_val: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid JSON: {e}"))?;
    let obj = raw_val.as_object().ok_or("request must be a JSON object")?;
    let req: ServiceRequest =
        serde_json::from_value(raw_val.clone()).map_err(|e| format!("invalid typed request: {e}"))?;
    let allowed: &[&str] = match &req.op {
        ServiceOp::Ping | ServiceOp::Mounts | ServiceOp::ListJobs => &["schemaVersion", "requestId", "op"],
        ServiceOp::Links { .. } | ServiceOp::Temp { .. } => &["schemaVersion", "requestId", "op", "disk"],
        ServiceOp::DiskPerf { .. } => &["schemaVersion", "requestId", "op", "disk", "device"],
        ServiceOp::PlanErase { .. } => &["schemaVersion", "requestId", "op", "identity", "scope", "method"],
        ServiceOp::ConfirmAndStart { .. } => &["schemaVersion", "requestId", "op", "planId", "confirmation"],
        ServiceOp::JobStatus { .. } => &["schemaVersion", "requestId", "op", "jobId"],
        ServiceOp::VerifyCert { .. } => &["schemaVersion", "requestId", "op", "certJson"],
    };
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("unknown field `{k}`"));
        }
    }
    if req.schema_version != SERVICE_SCHEMA_VERSION {
        return Err(format!("unsupported schemaVersion {}", req.schema_version));
    }
    if req.request_id.trim().is_empty() || req.request_id.len() > 128 {
        return Err("invalid requestId".into());
    }
    Ok(req)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_fields_bad_versions_and_oversized_frames() {
        assert!(parse_request(&[]).is_err());
        let big = vec![b' '; MAX_MESSAGE_BYTES + 1];
        assert!(parse_request(&big).is_err());

        let bad_ver = br#"{"schemaVersion":99,"requestId":"r1","op":"ping"}"#;
        assert!(parse_request(bad_ver).is_err());

        // Arbitrary extra field must be rejected by deny_unknown_fields
        let extra = br#"{"schemaVersion":1,"requestId":"r1","op":"ping","rawIoctl":"0x1234"}"#;
        assert!(parse_request(extra).is_err());

        // Unknown op rejected
        let bad_op = br#"{"schemaVersion":1,"requestId":"r1","op":"exec-shell"}"#;
        assert!(parse_request(bad_op).is_err());
    }

    #[test]
    fn parses_valid_typed_requests() {
        let ping = br#"{"schemaVersion":1,"requestId":"r1","op":"ping"}"#;
        let req = parse_request(ping).unwrap();
        assert_eq!(req.op, ServiceOp::Ping);

        let plan = br#"{"schemaVersion":1,"requestId":"r2","op":"plan-erase","identity":{"model":"M","serial":"S","stableId":"U","size":4096},"scope":"device","method":"nvme-sanitize"}"#;
        let req2 = parse_request(plan).unwrap();
        assert!(matches!(req2.op, ServiceOp::PlanErase { .. }));
    }
}
