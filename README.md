# `@syzygy-pqc/cbam-xml-verifier`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fcbam-xml-verifier?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/cbam-xml-verifier)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Runtime Deps: 1 (@noble/post-quantum)](https://img.shields.io/badge/deps-1%20(%40noble%2Fpost--quantum)-0ea5e9.svg)](./package.json)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=cbam-xml-verifier&cliff=cbam-edip-battery-feb&sku=syz-cbam-sme-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Apache-2.0 (`€0 Forever`) Offline EU CBAM Definitive Regime (`Reg (EU) 2023/956` & Omnibus `Reg (EU) 2025/2083`) XML/JSON, 50-Tonne De Minimis, Stoichiometric Physics & Real FIPS 204 `ML-DSA-87` (`4,627 B`) Verifier.**

Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity) as part of Studio `#190` (`SYZ-CBAM-SMELTER-TWIN`).

## Capabilities (`v1.1.0`)
- **Real XXE-Safe XML & JSON Parsing (`src/xmlParser.mjs`):** Parses real `.xml` and `.json` EU CBAM passports with hard rejection of `<!DOCTYPE>`, `<!ENTITY>`, external `SYSTEM`/`PUBLIC` references, custom entity expansion ("Billion Laughs"), and full 5-character XML escaping.
- **Real Cryptographic FIPS 204 `ML-DSA-87` Verification (`1` audited runtime dependency: `@noble/post-quantum`):** Cryptographically verifies `4,627`-byte `ML-DSA-87` signatures against `2,592`-byte public keys over `SHA-512 || SHA3-512` canonical transcripts on Node.js 22+ (rejecting all-zero/forged signatures and missing attestations in `--strict` mode).
- **2025 CBAM Omnibus (`Reg (EU) 2025/2083`) `50 t` Threshold & Anti-Circumvention:** Enforces the `50`-tonne annual mass-based de minimis threshold (noting `hydrogen` & `electricity` are non-exemptible), detects importer **shell-splitting** across linked EORI consignments (`Art. 27`), validates the **1 Feb 2027** certificate sales start & **30 Sept 2027** annual surrender deadline, and quantifies `€100/tCO2e` (`Art. 26(1)`) non-surrender exposure.
- **Annex I CN Codes & EU/EEA/CH ETS Exemption Guard (`Art. 2(3)`):** Validates 4/6/8-digit CN codes across all 6 CBAM sectors (`iron_steel`, `cement`, `aluminium`, `fertilisers`, `hydrogen`, `electricity`) and rejects EU-27 / EEA / CH origins as exempt from third-country CBAM certificates.
- **Thermodynamic & Electrochemical Physics Bounds:** Enforces `H2-DRI` (`>= 54.15 kg H2/t Fe`), **Molten Oxide Electrolysis (`MOE`, `>= 2.60 MWh/t Fe` + inert anode check)**, `> 350 gCO2/kWh` fossil-grid crossover warnings, irreducible `0.526 tCO2/t` clinker `CaCO3` calcination floor (`LC3-50`/`OPC`), and hard-blocks unapproved Eurocode `EN 206` structural poured biocement.
- **Statutory `Art. 31` + `Art. 9` Tariff Math & Standards Exporters:** Computes free-allocation benchmark offsets (`SEE - FreeAllocBenchmark × (1 - phaseIn)`) with third-country carbon-price deductions (`Art. 9`), and emits **OASIS SARIF 2.1.0** (`--sarif`) and **CycloneDX 1.6 CBOM** (`--cbom`).

## Usage
```bash
yarn add @syzygy-pqc/cbam-xml-verifier
yarn cbam-xml-verifier selftest
yarn cbam-xml-verifier sample --format xml --out passport.xml
yarn cbam-xml-verifier verify passport.xml --strict
yarn cbam-xml-verifier verify passport.xml --sarif --out cbam.sarif
yarn cbam-xml-verifier verify passport.xml --cbom --out cbam-cbom.cdx.json
```

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI (`1` dep: `@noble/post-quantum`), GitHub Actions, SARIF 2.1.0 & CycloneDX 1.6 CBOM | **€0 Forever** | `yarn add @syzygy-pqc/cbam-xml-verifier` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €249/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=cbam-xml-verifier&cliff=cbam-edip-battery-feb&sku=syz-cbam-sme-starter-mo) |
| **Enterprise Suite (`SYZ-CBAM-SMELTER-TWIN`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=cbam-xml-verifier&cliff=cbam-edip-battery-feb&sku=syz-cbam-sme-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/cbam-xml-verify`) | **Micro-metered** | [`cbam-xml-verify`](https://syzygy-pqc.eu/api/x402/invoke/cbam-xml-verify) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
