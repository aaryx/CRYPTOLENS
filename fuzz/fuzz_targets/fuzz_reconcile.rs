#![no_main]

use cryptolens_policy::reconcile;
use cryptolens_types::{EvidenceRecord, PolicyConfig};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(records) = serde_json::from_slice::<Vec<EvidenceRecord>>(data) {
        let policy = PolicyConfig::default();
        let _ = reconcile(&records, &policy);
    }
});
