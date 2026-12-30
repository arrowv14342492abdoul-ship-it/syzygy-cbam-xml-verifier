# `@syzygy-pqc/cbam-xml-verifier`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fcbam-xml-verifier?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/cbam-xml-verifier)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=cbam-xml-verifier&cliff=cbam-edip-battery-feb&sku=syz-cbam-sme-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Apache-2.0 (`€0 Forever`) Offline EU CBAM Definitive Regime (`Reg (EU) 2023/956`) Stoichiometric & Post-Quantum (`FIPS 204 ML-DSA-87 · 4,627 B`) XML Passport Verifier.**

Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity) as part of Studio `#190` (`SYZ-CBAM-SMELTER-TWIN`).

## Capabilities
- Enforces exact `H2-DRI` hydrogen stoichiometry (`>= 54.15 kg H2/t Fe`) and flags fossil-grid crossovers above `350 gCO2/kWh`.
- Enforces irreducible `0.526 tCO2/t` clinker `CaCO3` calcination floors on `LC3-50` and `OPC` cement declarations.
- Hard-blocks unapproved Eurocode `EN 206` structural poured biocement claims.
- Verifies `SHA-512 || SHA3-512` dual-family transcripts and exact `4,627`-byte `FIPS 204 ML-DSA-87` signature envelopes with zero external npm dependencies (`Node >= 22`).

## Usage
```bash
node bin/cbam-xml-verifier.mjs selftest
node bin/cbam-xml-verifier.mjs verify passport.json
node --test test/cbamXmlVerifier.test.mjs
```

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/cbam-xml-verifier` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €249/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=cbam-xml-verifier&cliff=cbam-edip-battery-feb&sku=syz-cbam-sme-starter-mo) |
| **Enterprise Suite (`SYZ-CBAM-SMELTER-TWIN`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=cbam-xml-verifier&cliff=cbam-edip-battery-feb&sku=syz-cbam-sme-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/cbam-xml-verify`) | **Micro-metered** | [`cbam-xml-verify`](https://syzygy-pqc.eu/api/x402/invoke/cbam-xml-verify) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
