# CRYPTOLENS Adversarial C2PA Corpus (`M02-T12`)

- **Generator:** [build_adversarial_corpus.py](build_adversarial_corpus.py)
- **Evaluated Scenarios:** `42` distinct deterministic C2PA & bounded-container variants (`ADV-01`..`ADV-42`)
- **Private Keys Stored:** `0` (all ECDSA P-256 leaf & CA keys generated strictly ephemerally in memory; only public non-production `*.test` root anchor saved in [anchors/research_ca_public.crt](anchors/research_ca_public.crt))
- **Verification Engine:** Native Rust `cryptolens-fixtures` (`cryptolens-provenance` + `c2pa 0.92.5` `rust_native_crypto` + `cryptolens-policy`)

See [adversarial_corpus_manifest.json](adversarial_corpus_manifest.json) for SHA-256 digests, exit codes, raw validation codes, and normalized outputs for every variant.
