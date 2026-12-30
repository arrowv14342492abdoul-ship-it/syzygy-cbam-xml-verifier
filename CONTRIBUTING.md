# Contributing to `@syzygy-pqc/cbam-xml-verifier`

Thank you for contributing to `@syzygy-pqc/cbam-xml-verifier`, maintained under the Apache License 2.0 by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).

## Engineering Standards
- **Minimal Audited Dependency Floor:** Only `@noble/post-quantum` is permitted as a runtime dependency; XML parsing, CBAM rule evaluation, SARIF 2.1.0, and CycloneDX 1.6 CBOM generation must remain pure Node.js (`>= 22.0.0`) ESM.
- **Real Cryptographic Verification Only:** Never stub or skip `ml_dsa87.verify()` cryptographic checks; every signature test must verify rejection of random, all-zero, and 1-bit-flipped signatures.
- **XXE Defense-in-Depth:** Any XML parser enhancement must reject `<!DOCTYPE>`, `<!ENTITY>`, and custom entity expansion fail-closed.
- **Statutory Fidelity:** Cite exact `Reg (EU) 2023/956` and `Reg (EU) 2025/2083` articles and Annex I CN codes for all regulatory changes.

## Local Verification
```bash
node --test test/cbamXmlVerifier.test.mjs
node bin/cbam-xml-verifier.mjs selftest
npm pack --dry-run
```
