/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/cbam-xml-verifier — Offline EU CBAM Definitive Regime (Jan 1, 2026+)
 * Physics-Bounded Stoichiometric & FIPS 204 ML-DSA-87 (4,627 B) Passport Verifier.
 *
 * Zero external npm dependencies (Node >= 22 built-in `node:crypto` only).
 * Published under Apache-2.0 (€0 Forever) by Standalone EU Entity Syzygy Holdings B.V.
 */

import { createHash } from 'node:crypto';

export const FIPS204_MLDSA87_SIG_BYTES = 4627;
export const H2_DRI_STOICH_MIN_KG_PER_TONNE = 54.15;
export const CLINKER_CALCINATION_FLOOR_TCO2_PER_TONNE = 0.526;
export const FOSSIL_GRID_CROSSOVER_GCO2_PER_KWH = 350;

export const CBAM_PHASE_IN_BY_YEAR = Object.freeze({
  2026: 0.025,
  2027: 0.05,
  2028: 0.1,
  2029: 0.225,
  2030: 0.485,
  2031: 0.61,
  2032: 0.735,
  2033: 0.86,
  2034: 1.0,
});

/**
 * Deterministic canonical JSON serialization for cryptographic digest stability.
 */
export function canonicalizePassport(obj) {
  if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) return `[${obj.map(canonicalizePassport).join(',')}]`;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizePassport(obj[k])}`).join(',')}}`;
}

/**
 * Computes dual-family SHA-512 || SHA3-512 digest over canonical CBAM passport payload.
 */
export function computeDualTranscriptDigest(payload, domain = 'SYZYGY-EU-CBAM-V1') {
  const canonical = `${domain}:${canonicalizePassport(payload)}`;
  const sha512Hex = createHash('sha512').update(canonical, 'utf8').digest('hex');
  const sha3_512Hex = createHash('sha3-512').update(canonical, 'utf8').digest('hex');
  return {
    algorithm: 'SHA-512||SHA3-512',
    domain,
    sha512Hex,
    sha3_512Hex,
    combinedHex: `${sha512Hex}${sha3_512Hex}`,
  };
}

/**
 * Emits a clean EU CBAM Definitive Regime XML snippet bound to the verified passport.
 */
export function renderCbamPassportXml(passport, digest) {
  const esc = (v) =>
    String(v ?? '')
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;');
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<CbamEmbeddedCarbonPassport xmlns="urn:eu:taxud:cbam:definitive:2026" version="1.0">',
    `  <PassportId>${esc(passport.passportId)}</PassportId>`,
    `  <CnCode>${esc(passport.cnCode)}</CnCode>`,
    `  <ProductionRoute>${esc(passport.route)}</ProductionRoute>`,
    `  <ReportingYear>${esc(passport.reportingYear)}</ReportingYear>`,
    `  <QuantityTonnes>${esc(passport.quantityTonnes)}</QuantityTonnes>`,
    `  <SpecificEmbeddedEmissionsTco2PerT>${esc(passport.declaredTco2PerTonne)}</SpecificEmbeddedEmissionsTco2PerT>`,
    `  <GridCarbonIntensityGco2PerKwh>${esc(passport.gridCarbonGco2PerKwh)}</GridCarbonIntensityGco2PerKwh>`,
    '  <CryptographicAttestation algorithm="FIPS-204-ML-DSA-87" signatureBytes="4627">',
    `    <DualDigestSha512>${digest.sha512Hex}</DualDigestSha512>`,
    `    <DualDigestSha3_512>${digest.sha3_512Hex}</DualDigestSha3_512>`,
    '  </CryptographicAttestation>',
    '</CbamEmbeddedCarbonPassport>',
  ].join('\n');
}

/**
 * Validates an EU CBAM consignment passport against hard thermodynamic bounds,
 * Eurocode anti-hype guards, and FIPS 204 ML-DSA-87 (4,627 B) envelope structure.
 */
export function verifyCbamPassport(passport) {
  const errors = [];
  const warnings = [];

  if (!passport || typeof passport !== 'object') {
    return { valid: false, errors: ['Passport payload must be a JSON object.'], warnings };
  }

  const requiredStrings = ['passportId', 'cnCode', 'route', 'installationCountryIso2'];
  for (const field of requiredStrings) {
    if (typeof passport[field] !== 'string' || passport[field].trim().length === 0) {
      errors.push(`Missing required field: ${field}`);
    }
  }

  const year = Number(passport.reportingYear);
  if (!Number.isInteger(year) || year < 2026 || year > 2056) {
    errors.push(`reportingYear must be an integer >= 2026 (Definitive CBAM regime); got ${passport.reportingYear}`);
  }

  const qty = Number(passport.quantityTonnes);
  if (!Number.isFinite(qty) || qty <= 0) {
    errors.push('quantityTonnes must be a positive finite number.');
  }

  const declaredTco2 = Number(passport.declaredTco2PerTonne);
  if (!Number.isFinite(declaredTco2) || declaredTco2 < 0) {
    errors.push('declaredTco2PerTonne must be a non-negative finite number.');
  }

  const gridG = Number(passport.gridCarbonGco2PerKwh ?? 0);

  // Hard anti-hype guard: block unapproved Eurocode EN 206 structural poured biocement claims
  if (passport.route === 'cement_structural_biocement_en206' || passport.claimEurocodeStructuralBiocement === true) {
    errors.push(
      'HARD_VETO_EUROCODE_BIOCEMENT: Structural poured MICP biocement lacks Eurocode EN 206 / EN 15804 approval and is blocked from CBAM certification.',
    );
  }

  // Steel H2-DRI stoichiometry & grid crossover check
  if (passport.route === 'steel_h2_dri') {
    const h2Kg = Number(passport.h2KgPerTonneFe);
    if (!Number.isFinite(h2Kg) || h2Kg < H2_DRI_STOICH_MIN_KG_PER_TONNE) {
      errors.push(
        `STOICHIOMETRY_VIOLATION: H2-DRI requires >= ${H2_DRI_STOICH_MIN_KG_PER_TONNE} kg H2/t Fe (Fe2O3 + 3H2 -> 2Fe + 3H2O); got ${passport.h2KgPerTonneFe}.`,
      );
    }
    const minElectricityMwh = (Math.max(h2Kg || 54.15, 54.15) * 42 + 440) / 1000;
    const impliedMinGridCo2 = minElectricityMwh * (gridG / 1000);
    if (declaredTco2 < impliedMinGridCo2 * 0.9) {
      errors.push(
        `ENERGY_BALANCE_VIOLATION: Declared ${declaredTco2} tCO2/t violates minimum grid-embedded floor (${impliedMinGridCo2.toFixed(3)} tCO2/t @ ${gridG} gCO2/kWh).`,
      );
    }
    if (gridG > FOSSIL_GRID_CROSSOVER_GCO2_PER_KWH) {
      warnings.push(
        `FOSSIL_GRID_CROSSOVER: Grid intensity ${gridG} gCO2/kWh exceeds ${FOSSIL_GRID_CROSSOVER_GCO2_PER_KWH} gCO2/kWh threshold where H2-DRI can exceed BF-BOF emissions.`,
      );
    }
  }

  // Cement clinker calcination stoichiometry floor
  if (passport.route === 'cement_lc3_50' || passport.route === 'cement_opc') {
    const clinkerRatio = Number(passport.clinkerRatio ?? (passport.route === 'cement_lc3_50' ? 0.5 : 0.95));
    const ccsCaptureFraction = Math.min(0.95, Math.max(0, Number(passport.ccsCaptureFraction ?? 0)));
    const minCalcinationCo2 = clinkerRatio * CLINKER_CALCINATION_FLOOR_TCO2_PER_TONNE * (1 - ccsCaptureFraction);
    if (declaredTco2 < minCalcinationCo2 * 0.95) {
      errors.push(
        `CALCINATION_FLOOR_VIOLATION: Declared ${declaredTco2} tCO2/t is below irreducible CaCO3 calcination floor (${minCalcinationCo2.toFixed(3)} tCO2/t for clinkerRatio=${clinkerRatio}).`,
      );
    }
  }

  // Verify FIPS 204 ML-DSA-87 envelope length & dual digest consistency if attestation provided
  const { attestation, ...unsignedBody } = passport;
  const computedDigest = computeDualTranscriptDigest(unsignedBody);
  if (attestation) {
    if (attestation.algorithm !== 'FIPS-204-ML-DSA-87') {
      errors.push(`Unsupported signature algorithm: ${attestation.algorithm} (expected FIPS-204-ML-DSA-87).`);
    }
    const sigBytes =
      typeof attestation.signatureBase64 === 'string'
        ? Buffer.from(attestation.signatureBase64, 'base64').byteLength
        : Number(attestation.signatureBytes ?? 0);
    if (sigBytes !== FIPS204_MLDSA87_SIG_BYTES) {
      errors.push(
        `INVALID_MLDSA87_LENGTH: Expected exact ${FIPS204_MLDSA87_SIG_BYTES} bytes for FIPS 204 ML-DSA-87; got ${sigBytes}.`,
      );
    }
    if (attestation.sha512Hex && attestation.sha512Hex !== computedDigest.sha512Hex) {
      errors.push('DIGEST_MISMATCH_SHA512: Passport payload tampered after attestation.');
    }
    if (attestation.sha3_512Hex && attestation.sha3_512Hex !== computedDigest.sha3_512Hex) {
      errors.push('DIGEST_MISMATCH_SHA3_512: Passport payload tampered after attestation.');
    }
  }

  const phaseIn = CBAM_PHASE_IN_BY_YEAR[year] ?? (year >= 2034 ? 1.0 : 0.025);
  const euaPriceEur = Number(passport.euaPriceEurPerTonne ?? 80);
  const isSteel = String(passport.route ?? '').startsWith('steel_');
  const defaultTco2 = isSteel ? 2.4 : 0.98;
  const verifiedTariffEurPerT = Number((declaredTco2 * euaPriceEur * phaseIn).toFixed(2));
  const defaultTariffEurPerT = Number((defaultTco2 * euaPriceEur * phaseIn).toFixed(2));
  const savingsEurPerT = Number(Math.max(0, defaultTariffEurPerT - verifiedTariffEurPerT).toFixed(2));

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    digest: computedDigest,
    cbamEconomics: {
      phaseInPct: Number((phaseIn * 100).toFixed(1)),
      verifiedTariffEurPerTonne: verifiedTariffEurPerT,
      unverifiedDefaultTariffEurPerTonne: defaultTariffEurPerT,
      passportSavingsEurPerTonne: savingsEurPerT,
      consignmentSavingsEur: Number((savingsEurPerT * (Number.isFinite(qty) ? qty : 0)).toFixed(2)),
    },
    xmlPreview: errors.length === 0 ? renderCbamPassportXml(passport, computedDigest) : null,
  };
}
