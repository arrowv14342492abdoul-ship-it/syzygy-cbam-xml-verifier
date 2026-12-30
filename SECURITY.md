# Security Policy — `@syzygy-pqc/cbam-xml-verifier`

- **Maintainer:** Syzygy Holdings B.V. (Netherlands · Standalone EU Entity)
- **Cryptographic Floor:** `SHA-512 || SHA3-512` dual-family transcripts + real `FIPS 204 ML-DSA-87` (`4,627`-byte signature / `2,592`-byte public key) verified via our single audited runtime dependency `@noble/post-quantum` (`^0.8.0`).
- **XML Hardening:** `<!DOCTYPE>`, `<!ENTITY>`, external `SYSTEM`/`PUBLIC` entities, and custom entity expansion are rejected fail-closed (`CbamXmlSecurityError`) prior to parsing.
- **Reporting:** Report vulnerabilities via GitHub Security Advisories (`arrowv14342492abdoul-ship-it/syzygy-cbam-xml-verifier`) or `security@syzygy-pqc.eu`. Zero telemetry or network calls are performed by this offline verifier.
