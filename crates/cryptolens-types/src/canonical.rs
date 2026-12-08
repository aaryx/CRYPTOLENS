use crate::error::CryptolensError;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Computes `sha256:<64 lowercase hex>` over exact byte slices.
#[must_use]
pub fn sha256_prefixed(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    format!("sha256:{}", hex::encode(digest))
}

fn sort_json_value(v: Value) -> Result<Value, CryptolensError> {
    match v {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, val) in map {
                sorted.insert(k, sort_json_value(val)?);
            }
            let out: serde_json::Map<String, Value> = sorted.into_iter().collect();
            Ok(Value::Object(out))
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(sort_json_value(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Number(ref n) => {
            if n.as_f64().is_some_and(|f| !f.is_finite()) {
                return Err(CryptolensError::SerializationError(
                    "non-finite float cannot be canonically serialized".to_string(),
                ));
            }
            Ok(v)
        }
        other => Ok(other),
    }
}

/// Canonical deterministic JSON serializer sorting object keys recursively
/// with compact formatting (`sort_keys=true`, `separators=(",",":")`), matching Python `canonical_json`.
pub fn canonical_json_string<T: Serialize>(value: &T) -> Result<String, CryptolensError> {
    let raw = serde_json::to_value(value)
        .map_err(|e| CryptolensError::SerializationError(e.to_string()))?;
    let sorted = sort_json_value(raw)?;
    serde_json::to_string(&sorted)
        .map_err(|e| CryptolensError::SerializationError(e.to_string()))
}
