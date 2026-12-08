#![no_main]

use cryptolens_policy::TrustPolicyConfig;
use cryptolens_provenance::{verify_c2pa_asset_bytes, C2paInspectOptions};
use cryptolens_types::PolicyConfig;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let policy = PolicyConfig::default();
    let tp = TrustPolicyConfig::research_only_default(1_765_200_000);
    let opts = C2paInspectOptions::default();
    let _ = verify_c2pa_asset_bytes(data, None, &policy, &tp, &opts);
});
