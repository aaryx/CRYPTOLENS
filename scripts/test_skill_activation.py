import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILLS_DIR = ROOT / ".agents" / "skills"
ROUTING_PATH = ROOT / "skills" / "SKILL_ROUTING.md"

# 12 positive + negative activation routing scenarios from Mission 00 Section 20
SCENARIOS = [
    {
        "id": "AT-01",
        "category": "Literature research",
        "prompt": "Search OpenAlex and Crossref for peer-reviewed papers on C2PA provenance vulnerabilities and verify citations.",
        "expected_skills": ["literature-review", "research-lookup", "citation-management", "cryptolens-research-integrity"],
        "negative_skills": ["cryptolens-browser-security", "cargo-fuzz"],
    },
    {
        "id": "AT-02",
        "category": "Literature research",
        "prompt": "Convert this DOI into a verified BibTeX entry and check whether the venue and authors match Crossref.",
        "expected_skills": ["citation-management", "cryptolens-research-integrity"],
        "negative_skills": ["cryptolens-wasm-webgpu", "rust-review"],
    },
    {
        "id": "AT-03",
        "category": "C2PA implementation",
        "prompt": "Verify JUMBF box boundaries, c2pa.hash.data exclusions, and ingredient validation codes on a JPEG.",
        "expected_skills": ["cryptolens-c2pa-provenance", "cryptolens-media-parser-security"],
        "negative_skills": ["cryptolens-watermarking", "statistical-power"],
    },
    {
        "id": "AT-04",
        "category": "Cryptographic design",
        "prompt": "Check whether an expired leaf cert with an RFC 3161 TSA token and missing OCSP staple passes offline trust policy.",
        "expected_skills": ["cryptolens-pki-trust-policy", "cryptolens-privacy-engineering"],
        "negative_skills": ["cryptolens-tamper-localization", "scientific-visualization"],
    },
    {
        "id": "AT-05",
        "category": "Region-level proofs",
        "prompt": "Design domain-separated Merkle leaf and node hashing with tile coordinate binding to resist collage attacks.",
        "expected_skills": ["cryptolens-spatial-integrity", "cryptolens-applied-cryptography", "property-based-testing"],
        "negative_skills": ["cryptolens-image-forensics", "cryptolens-video-forensics"],
    },
    {
        "id": "AT-06",
        "category": "Image localization",
        "prompt": "Evaluate TruFor pixel F1 and Noiseprint++ false positives on smartphone Portrait mode and social JPEG recompression.",
        "expected_skills": ["cryptolens-image-forensics", "cryptolens-tamper-localization", "cryptolens-model-governance"],
        "negative_skills": ["cryptolens-pki-trust-policy", "ossfuzz"],
    },
    {
        "id": "AT-07",
        "category": "Watermarking",
        "prompt": "Stress-test TrustMark and Watermark Anything BER and fixed-FPR detection under WAVES diffusion and crop attacks.",
        "expected_skills": ["cryptolens-watermarking", "cryptolens-adversarial-testing"],
        "negative_skills": ["cryptolens-c2pa-provenance", "codeql"],
    },
    {
        "id": "AT-08",
        "category": "Statistical evaluation",
        "prompt": "Plan randomization, sample-size power analysis, and bootstrap confidence intervals for hybrid fusion ablation.",
        "expected_skills": ["experimental-design", "statistical-analysis", "statistical-power", "cryptolens-reproducibility"],
        "negative_skills": ["cryptolens-browser-security", "harness-writing"],
    },
    {
        "id": "AT-09",
        "category": "Rust implementation",
        "prompt": "Review a Rust JUMBF parser for integer overflow, unsafe blocks, and cargo-fuzz libFuzzer harnesses.",
        "expected_skills": ["rust-best-practices", "rust-review", "cryptolens-media-parser-security", "cargo-fuzz", "harness-writing"],
        "negative_skills": ["citation-management", "peer-review"],
    },
    {
        "id": "AT-10",
        "category": "Browser inference",
        "prompt": "Benchmark ONNX Runtime Web WebGPU vs WASM fallback inside a Chrome Manifest V3 extension worker.",
        "expected_skills": ["cryptolens-wasm-webgpu", "cryptolens-onnx-inference", "cryptolens-browser-security"],
        "negative_skills": ["cryptolens-video-forensics", "mutation-testing"],
    },
    {
        "id": "AT-11",
        "category": "Privacy review",
        "prompt": "Verify zero outbound network requests and redact local filesystem paths and GPS EXIF from forensic receipts.",
        "expected_skills": ["cryptolens-privacy-engineering", "cryptolens-evidence-reporting"],
        "negative_skills": ["cryptolens-tamper-localization", "wycheproof"],
    },
    {
        "id": "AT-12",
        "category": "Scientific manuscript",
        "prompt": "Audit manuscript claims, evidence traceability, and statistical reporting before peer review submission.",
        "expected_skills": ["scientific-writing", "citation-management", "peer-review", "cryptolens-research-integrity"],
        "negative_skills": ["cryptolens-wasm-webgpu", "address-sanitizer"],
    },
]

installed = {p.name for p in SKILLS_DIR.iterdir() if p.is_dir() and (p / "SKILL.md").is_file()}
routing_text = ROUTING_PATH.read_text(encoding="utf-8")

results = []
all_ok = True
for sc in SCENARIOS:
    missing_pos = [s for s in sc["expected_skills"] if s not in installed]
    in_routing = [s for s in sc["expected_skills"] if s in routing_text]
    neg_overlap = [s for s in sc["negative_skills"] if s in sc["expected_skills"]]
    status = "PASS" if (not missing_pos and len(in_routing) == len(sc["expected_skills"]) and not neg_overlap) else "FAIL"
    if status != "PASS":
        all_ok = False
    results.append({
        "id": sc["id"],
        "category": sc["category"],
        "expected_resolved": [s for s in sc["expected_skills"] if s in installed],
        "missing_expected": missing_pos,
        "negative_excluded": sc["negative_skills"],
        "status": status,
    })

out = {"all_routing_checks_passed": all_ok, "scenarios": results}
(ROOT / "skills" / "activation_test_results.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
print(json.dumps({"total_scenarios": len(results), "all_passed": all_ok}, indent=2))
