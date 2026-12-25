use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

/// Canonical JSON serialization (sorted object keys, no whitespace) matching `certificate.js`.
pub fn canonical_json(v: &Value) -> String {
    match v {
        Value::Array(arr) => {
            let parts: Vec<String> = arr.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap(), canonical_json(&map[k])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        other => serde_json::to_string(other).unwrap(),
    }
}

pub fn sha256_canonical(v: &Value) -> String {
    let mut h = Sha256::new();
    h.update(canonical_json(v).as_bytes());
    format!("{:x}", h.finalize())
}

pub struct SigningKey {
    pair: Ed25519KeyPair,
    pub key_id: String,
    pub public_key_b64: String,
}

impl SigningKey {
    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        if path.exists() {
            let pkcs8 = std::fs::read(path).map_err(|e| format!("read signing key: {e}"))?;
            return Self::from_pkcs8(&pkcs8);
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| format!("create key dir: {e}"))?;
            }
        }
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "Ed25519 keygen failed".to_string())?;
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| format!("create key file: {e}"))?;
            f.write_all(doc.as_ref()).map_err(|e| format!("write key: {e}"))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::write(path, doc.as_ref()).map_err(|e| format!("write key: {e}"))?;
        }
        Self::from_pkcs8(doc.as_ref())
    }

    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, String> {
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| "invalid PKCS#8 Ed25519 key".to_string())?;
        let pub_bytes = pair.public_key().as_ref();
        let mut h = Sha256::new();
        h.update(pub_bytes);
        let key_id = format!("{:x}", h.finalize())[..16].to_string();
        Ok(Self {
            public_key_b64: B64.encode(pub_bytes),
            key_id,
            pair,
        })
    }

    pub fn sign_certificate(&self, cert: &mut Value) -> Result<(), String> {
        let obj = cert.as_object_mut().ok_or("certificate must be a JSON object")?;
        obj.remove("signature");
        obj.remove("checksum");
        let checksum_val = sha256_canonical(&Value::Object(obj.clone()));
        obj.insert(
            "checksum".into(),
            json!({
                "algorithm": "SHA-256",
                "of": "canonical JSON of every field except checksum and signature",
                "value": checksum_val,
            }),
        );
        let payload = canonical_json(&Value::Object(obj.clone()));
        let sig = self.pair.sign(payload.as_bytes());
        obj.insert(
            "signature".into(),
            json!({
                "algorithm": "Ed25519",
                "keyId": self.key_id,
                "publicKeyBase64": self.public_key_b64,
                "value": B64.encode(sig.as_ref()),
            }),
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertVerification {
    pub checksum_ok: bool,
    pub signature_ok: bool,
    pub key_id: Option<String>,
    pub reason: Option<String>,
}

pub fn verify_certificate(cert: &Value) -> CertVerification {
    let Some(obj) = cert.as_object() else {
        return CertVerification {
            checksum_ok: false,
            signature_ok: false,
            key_id: None,
            reason: Some("certificate must be a JSON object".into()),
        };
    };
    let mut body_no_sig = obj.clone();
    let sig_obj = body_no_sig.remove("signature");

    let mut body_no_sum = body_no_sig.clone();
    let sum_obj = body_no_sum.remove("checksum");
    let expected_sum = sum_obj
        .as_ref()
        .and_then(|s| s.get("value"))
        .and_then(|v| v.as_str());
    let checksum_ok = expected_sum
        .map(|s| s == sha256_canonical(&Value::Object(body_no_sum)))
        .unwrap_or(false);

    let Some(sig) = sig_obj else {
        return CertVerification {
            checksum_ok,
            signature_ok: false,
            key_id: None,
            reason: Some("missing signature".into()),
        };
    };
    let key_id = sig.get("keyId").and_then(|v| v.as_str()).map(String::from);
    let Some(pub_b64) = sig.get("publicKeyBase64").and_then(|v| v.as_str()) else {
        return CertVerification {
            checksum_ok,
            signature_ok: false,
            key_id,
            reason: Some("missing publicKeyBase64".into()),
        };
    };
    let Some(sig_b64) = sig.get("value").and_then(|v| v.as_str()) else {
        return CertVerification {
            checksum_ok,
            signature_ok: false,
            key_id,
            reason: Some("missing signature value".into()),
        };
    };

    let (Ok(pub_bytes), Ok(sig_bytes)) = (B64.decode(pub_b64), B64.decode(sig_b64)) else {
        return CertVerification {
            checksum_ok,
            signature_ok: false,
            key_id,
            reason: Some("invalid base64 in signature".into()),
        };
    };
    let payload = canonical_json(&Value::Object(body_no_sig));
    let signature_ok = UnparsedPublicKey::new(&ED25519, &pub_bytes)
        .verify(payload.as_bytes(), &sig_bytes)
        .is_ok();

    CertVerification {
        checksum_ok,
        signature_ok,
        key_id,
        reason: if checksum_ok && signature_ok {
            None
        } else if !checksum_ok {
            Some("checksum mismatch".into())
        } else {
            Some("Ed25519 signature verification failed".into())
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;

    #[test]
    fn canonical_json_and_ed25519_signing_detects_tampering() {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = SigningKey::from_pkcs8(doc.as_ref()).unwrap();

        let mut cert = json!({
            "schema": 2,
            "certificateId": "cert-1",
            "outcome": "completed",
            "drive": { "serial": "SER1", "model": "M1" }
        });
        key.sign_certificate(&mut cert).unwrap();
        let ok = verify_certificate(&cert);
        assert!(ok.checksum_ok);
        assert!(ok.signature_ok);

        // Tamper with outcome and even recompute checksum: signature MUST still fail!
        let mut tampered = cert.clone();
        tampered["outcome"] = json!("tampered");
        let mut body_no_sig = tampered.as_object().unwrap().clone();
        body_no_sig.remove("signature");
        let mut body_no_sum = body_no_sig.clone();
        body_no_sum.remove("checksum");
        let new_sum = sha256_canonical(&Value::Object(body_no_sum));
        tampered["checksum"]["value"] = json!(new_sum);

        let bad = verify_certificate(&tampered);
        assert!(bad.checksum_ok);
        assert!(!bad.signature_ok);
    }
}
