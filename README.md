# `@syzygy-pqc/cbam-xml-verifier`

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
