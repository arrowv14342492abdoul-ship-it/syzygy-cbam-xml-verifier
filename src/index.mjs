/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/cbam-xml-verifier v1.1.0 — Offline EU CBAM Definitive Regime
 * (Reg (EU) 2023/956 & Omnibus Reg (EU) 2025/2083) XML, Stoichiometry, 50t De Minimis
 * & Real FIPS 204 ML-DSA-87 (4,627 B) Passport Verifier.
 *
 * Runtime dependencies: 1 audited library (`@noble/post-quantum` for portable FIPS 204 ML-DSA-87).
 * Published under Apache-2.0 (€0 Forever) by Standalone EU Entity Syzygy Holdings B.V.
 */

import { createHash, timingSafeEqual } from 'node:crypto';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  CbamXmlSecurityError,
  CbamXmlSyntaxError,
  escapeXml,
  parseCbamInputAuto,
  parseCbamPassportXml,
  parseCbamXmlDocument,
} from './xmlParser.mjs';

export {
  CbamXmlSecurityError,
  CbamXmlSyntaxError,
  escapeXml,
  parseCbamInputAuto,
  parseCbamPassportXml,
  parseCbamXmlDocument,
};

export const PACKAGE_NAME = '@syzygy-pqc/cbam-xml-verifier';
export const PACKAGE_VERSION = '1.1.0';
export const PACKAGE_AUTHOR = 'Syzygy Holdings B.V. (Netherlands · Standalone EU Entity)';
export const REPO_URL = 'https://github.com/arrowv14342492abdoul-ship-it/syzygy-cbam-xml-verifier';

export const FIPS204_MLDSA87_SIG_BYTES = 4627;
export const FIPS204_MLDSA87_PK_BYTES = 2592;
export const H2_DRI_STOICH_MIN_KG_PER_TONNE = 54.15;
export const MOE_MIN_ELECTRICITY_MWH_PER_TONNE = 2.6;
export const CLINKER_CALCINATION_FLOOR_TCO2_PER_TONNE = 0.526;
export const FOSSIL_GRID_CROSSOVER_GCO2_PER_KWH = 350;

/** Reg (EU) 2025/2083 (CBAM Omnibus, OJ 17 Oct 2025) annual mass-based de minimis threshold. */
export const CBAM_OMNIBUS_DE_MINIMIS_TONNES = 50;
/** Reg (EU) 2023/956 Art. 26(1) statutory penalty floor per un-surrendered tCO2e certificate. */
export const CBAM_ART26_PENALTY_EUR_PER_TCO2 = 100;
/** Reg (EU) 2025/2083 definitive certificate sale start date for FY 2026 imports. */
export const CBAM_CERT_SALES_OPEN_ISO = '2027-02-01';
/** Reg (EU) 2025/2083 first annual CBAM declaration & certificate surrender deadline. */
export const CBAM_FIRST_SURRENDER_DEADLINE_ISO = '2027-09-30';

/** EU ETS free-allocation phase-out = CBAM factor (Dir 2003/87/EC Art. 10a(1a) & Reg 2023/956 Art. 31). */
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

/** EU-27 Member States + EEA (IS, LI, NO) + Switzerland (CH): covered by EU/linked ETS, exempt from CBAM (Art. 2(3) & Annex III). */
export const CBAM_EXEMPT_EU_ETS_COUNTRIES = Object.freeze(
  new Set([
    'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR',
    'DE', 'GR', 'HU', 'IE', 'IT', 'LV', 'LT', 'LU', 'MT', 'NL',
    'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE',
    'IS', 'LI', 'NO', 'CH',
  ]),
);

/** Sector defaults & EU ETS free-allocation benchmarks (tCO2e per tonne, or tCO2e/MWh for electricity). */
export const CBAM_SECTOR_DEFAULTS = Object.freeze({
  iron_steel: Object.freeze({ defaultSee: 2.4, freeAllocBenchmark: 1.328, omnibus50tExemptible: true }),
  cement: Object.freeze({ defaultSee: 0.98, freeAllocBenchmark: 0.693, omnibus50tExemptible: true }),
  aluminium: Object.freeze({ defaultSee: 8.6, freeAllocBenchmark: 1.464, omnibus50tExemptible: true }),
  fertilisers: Object.freeze({ defaultSee: 3.1, freeAllocBenchmark: 1.57, omnibus50tExemptible: true }),
  hydrogen: Object.freeze({ defaultSee: 10.4, freeAllocBenchmark: 6.84, omnibus50tExemptible: false }),
  electricity: Object.freeze({ defaultSee: 0.72, freeAllocBenchmark: 0.0, omnibus50tExemptible: false }),
});

export const ALLOWED_CBAM_ROUTES = Object.freeze({
  steel_h2_dri: 'iron_steel',
  steel_moe: 'iron_steel',
  steel_bf_bof: 'iron_steel',
  steel_scrap_eaf: 'iron_steel',
  cement_lc3_50: 'cement',
  cement_opc: 'cement',
  cement_structural_biocement_en206: 'cement',
  aluminium_primary_hall_heroult: 'aluminium',
  aluminium_secondary_recycled: 'aluminium',
  fertiliser_ammonia_smr: 'fertilisers',
  fertiliser_ammonia_green: 'fertilisers',
  hydrogen_electrolysis: 'hydrogen',
  hydrogen_smr: 'hydrogen',
  electricity_grid_import: 'electricity',
});

export const CBAM_VERIFY_RULES = Object.freeze([
  Object.freeze({ id: 'CBAM-001', severity: 'CRITICAL', title: 'Required CBAM Passport Schema Fields', basis: 'Reg (EU) 2023/956 Art. 6' }),
  Object.freeze({ id: 'CBAM-002', severity: 'CRITICAL', title: 'Annex I Combined Nomenclature (CN) Code Validation', basis: 'Reg (EU) 2023/956 Annex I' }),
  Object.freeze({ id: 'CBAM-003', severity: 'CRITICAL', title: 'Known Production Route & Sector Alignment', basis: 'Reg (EU) 2023/956 Annex IV' }),
  Object.freeze({ id: 'CBAM-004', severity: 'CRITICAL', title: 'Valid ISO 3166-1 Alpha-2 Country of Origin', basis: 'Reg (EU) 2023/956 Art. 6(2)' }),
  Object.freeze({ id: 'CBAM-005', severity: 'CRITICAL', title: 'Third-Country Scope vs EU/EEA/CH ETS Exemption Guard', basis: 'Reg (EU) 2023/956 Art. 2(3) & Annex III' }),
  Object.freeze({ id: 'CBAM-006', severity: 'HIGH', title: 'Omnibus 50-Tonne Annual De Minimis & Authorised Declarant Gate', basis: 'Reg (EU) 2025/2083 (CBAM Omnibus)' }),
  Object.freeze({ id: 'CBAM-007', severity: 'CRITICAL', title: 'Anti-Circumvention Importer Shell-Splitting Aggregation', basis: 'Reg (EU) 2023/956 Art. 27 & Reg (EU) 2025/2083' }),
  Object.freeze({ id: 'CBAM-008', severity: 'HIGH', title: 'Definitive Regime Calendar (1 Jan 2026 / 1 Feb 2027 Sales / 30 Sept 2027 Surrender)', basis: 'Reg (EU) 2025/2083 Arts. 6 & 20' }),
  Object.freeze({ id: 'CBAM-009', severity: 'CRITICAL', title: 'Non-Negative Quantity, Embedded Emissions & Grid Intensity Bounds', basis: 'Reg (EU) 2023/956 Annex IV' }),
  Object.freeze({ id: 'CBAM-010', severity: 'CRITICAL', title: 'Steel H2-DRI Stoichiometry (>=54.15 kg H2/t Fe) & Energy Balance', basis: 'Thermodynamic First Principles (Fe2O3 + 3H2 -> 2Fe + 3H2O)' }),
  Object.freeze({ id: 'CBAM-011', severity: 'CRITICAL', title: 'Steel MOE Electrochemical Floor (>=2.60 MWh/t Fe) & Inert Anode Check', basis: 'Faraday Electrochemistry / CBAM Verification' }),
  Object.freeze({ id: 'CBAM-012', severity: 'CRITICAL', title: 'Cement CaCO3 Calcination Floor (0.526 tCO2/t Clinker) & Eurocode EN 206 Biocement Veto', basis: 'IPCC Stoichiometry & Eurocode EN 206' }),
  Object.freeze({ id: 'CBAM-013', severity: 'HIGH', title: 'Fossil-Grid Crossover Advisory (>350 gCO2/kWh for Electrified Steel)', basis: 'EU CBAM Electricity Indirect / Direct Carbon Parity' }),
  Object.freeze({ id: 'CBAM-014', severity: 'CRITICAL', title: 'Dual-Family SHA-512 || SHA3-512 Canonical Payload Digest Integrity', basis: 'NIST FIPS 180-4 & FIPS 202' }),
  Object.freeze({ id: 'CBAM-015', severity: 'CRITICAL', title: 'Real FIPS 204 ML-DSA-87 Cryptographic Signature Verification (@noble/post-quantum)', basis: 'NIST FIPS 204 (Category 5)' }),
  Object.freeze({ id: 'CBAM-016', severity: 'HIGH', title: 'Art. 31 Free-Allocation Phase-In & Art. 9 Origin Carbon-Price Deduction Bounds', basis: 'Reg (EU) 2023/956 Arts. 9, 26 & 31' }),
]);

/**
 * Resolves a 4-, 6-, or 8-digit CN code to its Reg (EU) 2023/956 Annex I sector, or null if out of scope/invalid.
 */
export function resolveCbamSectorForCnCode(cnCode) {
  if (typeof cnCode !== 'string') return null;
  const digits = cnCode.replace(/\s+/g, '');
  if (!/^\d{4}(\d{2})?(\d{2})?$/.test(digits)) return null;
  const p4 = digits.slice(0, 4);
  const p6 = digits.slice(0, 6);

  if (digits === '2716' || digits === '271600' || digits === '27160000') return 'electricity';
  if (digits === '280410' || digits === '28041000') return 'hydrogen';
  if (p4 === '2523' || digits === '25070080') return 'cement';
  if (
    p4 === '2808' ||
    p4 === '2814' ||
    p6 === '283421' ||
    p4 === '3102' ||
    (p4 === '3105' && p6 !== '310560')
  ) {
    return 'fertilisers';
  }
  const n4 = Number(p4);
  if ((n4 >= 7601 && n4 <= 7616) && n4 !== 7602) return 'aluminium';
  if ((n4 >= 7201 && n4 <= 7229 && n4 !== 7204) || (n4 >= 7301 && n4 <= 7318) || n4 === 7326) {
    // Exclude non-CBAM ferro-alloys other than FeMn/FeCr/FeNi under Annex I
    if (p4 === '7202' && digits.length >= 6 && !['720211', '720219', '720241', '720249', '720260'].includes(p6)) {
      return null;
    }
    return 'iron_steel';
  }
  return null;
}

/**
 * Deterministic canonical JSON serialization (RFC 8785-aligned key sort + -0 normalization).
 */
export function canonicalizePassport(obj) {
  if (obj === null) return 'null';
  if (typeof obj === 'number') {
    if (!Number.isFinite(obj)) throw new Error('Non-finite number cannot be canonicalized.');
    return Object.is(obj, -0) ? '0' : JSON.stringify(obj);
  }
  if (typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) return `[${obj.map(canonicalizePassport).join(',')}]`;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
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

function buildMlDsaSigningTranscript(digest) {
  return new TextEncoder().encode(
    `SYZYGY-EU-CBAM-MLDSA87-V1:${digest.domain}:${digest.sha512Hex}:${digest.sha3_512Hex}`,
  );
}

function timingSafeHexMatch(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = Buffer.from(a.toLowerCase(), 'utf8');
  const bb = Buffer.from(b.toLowerCase(), 'utf8');
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

/**
 * Generates a real FIPS 204 ML-DSA-87 keypair via @noble/post-quantum.
 * @param {Uint8Array} [seed32] Optional 32-byte deterministic seed (for reproducible test fixtures).
 */
export function generateCbamMlDsa87KeyPair(seed32) {
  const kp = seed32 ? ml_dsa87.keygen(seed32) : ml_dsa87.keygen();
  return {
    publicKey: kp.publicKey,
    secretKey: kp.secretKey,
    publicKeyBase64: Buffer.from(kp.publicKey).toString('base64'),
    publicKeyBytes: kp.publicKey.length,
  };
}

/**
 * Signs an unsigned CBAM passport payload with real FIPS 204 ML-DSA-87 via @noble/post-quantum.
 */
export function signCbamPassport(unsignedPassport, { secretKey, publicKey, keyId = 'syzygy-cbam-mldsa87-2026' }) {
  const { attestation: _ignored, ...cleanBody } = unsignedPassport;
  const digest = computeDualTranscriptDigest(cleanBody);
  const transcript = buildMlDsaSigningTranscript(digest);
  const sig = ml_dsa87.sign(transcript, secretKey);
  return {
    ...cleanBody,
    attestation: {
      algorithm: 'FIPS-204-ML-DSA-87',
      keyId,
      publicKeyBase64: Buffer.from(publicKey).toString('base64'),
      signatureBase64: Buffer.from(sig).toString('base64'),
      signatureBytes: sig.length,
      sha512Hex: digest.sha512Hex,
      sha3_512Hex: digest.sha3_512Hex,
    },
  };
}

/**
 * Emits a clean, properly escaped EU CBAM Definitive Regime XML passport that round-trips
 * bit-identically through `parseCbamPassportXml()` and `verifyCbamXml()`.
 */
export function renderCbamPassportXml(passport, digest) {
  const lines = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<CbamEmbeddedCarbonPassport xmlns="urn:eu:taxud:cbam:definitive:2026" version="1.1">',
    `  <PassportId>${escapeXml(passport.passportId)}</PassportId>`,
    `  <CnCode>${escapeXml(passport.cnCode)}</CnCode>`,
    `  <ProductionRoute>${escapeXml(passport.route)}</ProductionRoute>`,
    `  <InstallationCountryIso2>${escapeXml(passport.installationCountryIso2)}</InstallationCountryIso2>`,
    `  <ReportingYear>${escapeXml(passport.reportingYear)}</ReportingYear>`,
    `  <QuantityTonnes>${escapeXml(passport.quantityTonnes)}</QuantityTonnes>`,
    `  <SpecificEmbeddedEmissionsTco2PerT>${escapeXml(passport.declaredTco2PerTonne)}</SpecificEmbeddedEmissionsTco2PerT>`,
  ];
  const optFields = [
    ['annualCumulativeTonnes', 'AnnualCumulativeTonnes'],
    ['h2KgPerTonneFe', 'H2KgPerTonneFe'],
    ['electricityMwhPerTonne', 'ElectricityMwhPerTonne'],
    ['gridCarbonGco2PerKwh', 'GridCarbonIntensityGco2PerKwh'],
    ['clinkerRatio', 'ClinkerRatio'],
    ['ccsCaptureFraction', 'CcsCaptureFraction'],
    ['euaPriceEurPerTonne', 'EuaPriceEurPerTonne'],
    ['originCarbonPricePaidEurPerTco2', 'OriginCarbonPricePaidEurPerTco2'],
    ['freeAllocationBenchmarkTco2PerT', 'FreeAllocationBenchmarkTco2PerT'],
    ['importerEori', 'ImporterEori'],
    ['authorisedDeclarantId', 'AuthorisedDeclarantId'],
    ['certificatePurchaseDateIso', 'CertificatePurchaseDateIso'],
    ['surrenderDateIso', 'SurrenderDateIso'],
    ['inertAnodeAttested', 'InertAnodeAttested'],
  ];
  for (const [key, tag] of optFields) {
    if (passport[key] !== undefined && passport[key] !== null) {
      lines.push(`  <${tag}>${escapeXml(passport[key])}</${tag}>`);
    }
  }
  if (Array.isArray(passport.relatedImporterConsignments) && passport.relatedImporterConsignments.length > 0) {
    lines.push('  <RelatedImporterConsignments>');
    for (const c of passport.relatedImporterConsignments) {
      lines.push('    <Consignment>');
      lines.push(`      <ImporterEori>${escapeXml(c.importerEori)}</ImporterEori>`);
      if (c.beneficialOwnerId) lines.push(`      <BeneficialOwnerId>${escapeXml(c.beneficialOwnerId)}</BeneficialOwnerId>`);
      lines.push(`      <QuantityTonnes>${escapeXml(c.quantityTonnes)}</QuantityTonnes>`);
      if (c.cnCode) lines.push(`      <CnCode>${escapeXml(c.cnCode)}</CnCode>`);
      lines.push('    </Consignment>');
    }
    lines.push('  </RelatedImporterConsignments>');
  }
  const att = passport.attestation;
  if (att) {
    lines.push(
      `  <CryptographicAttestation algorithm="${escapeXml(att.algorithm || 'FIPS-204-ML-DSA-87')}" keyId="${escapeXml(att.keyId || '')}" signatureBytes="${escapeXml(att.signatureBytes ?? FIPS204_MLDSA87_SIG_BYTES)}">`,
    );
    lines.push(`    <DualDigestSha512>${escapeXml(digest.sha512Hex)}</DualDigestSha512>`);
    lines.push(`    <DualDigestSha3_512>${escapeXml(digest.sha3_512Hex)}</DualDigestSha3_512>`);
    if (att.publicKeyBase64) lines.push(`    <PublicKeyBase64>${escapeXml(att.publicKeyBase64)}</PublicKeyBase64>`);
    if (att.signatureBase64) lines.push(`    <SignatureBase64>${escapeXml(att.signatureBase64)}</SignatureBase64>`);
    lines.push('  </CryptographicAttestation>');
  }
  lines.push('</CbamEmbeddedCarbonPassport>');
  return lines.join('\n');
}

/**
 * Validates an EU CBAM Definitive Regime consignment passport against Annex I CN codes,
 * third-country origin rules, Reg (EU) 2025/2083 50t de minimis & shell-splitting rules,
 * thermodynamic/electrochemical bounds (H2-DRI, MOE, LC3-50, Eurocode EN 206), Art. 31/Art. 9
 * financial math, and REAL FIPS 204 ML-DSA-87 cryptographic signature verification.
 *
 * @param {object} passport
 * @param {{ strict?: boolean, requireSignature?: boolean, allowEuOriginBenchmark?: boolean }} [options]
 */
export function verifyCbamPassport(passport, options = {}) {
  const strict = Boolean(options.strict);
  const requireSignature = options.requireSignature ?? strict;
  const allowEuOriginBenchmark = Boolean(options.allowEuOriginBenchmark);
  const errors = [];
  const warnings = [];
  const findings = [];

  const recordFinding = (ruleId, status, message) => {
    findings.push({ ruleId, status, message });
    if (status === 'FAIL') errors.push(`[${ruleId}] ${message}`);
    if (status === 'WARN') warnings.push(`[${ruleId}] ${message}`);
  };

  if (!passport || typeof passport !== 'object' || Array.isArray(passport)) {
    recordFinding('CBAM-001', 'FAIL', 'Passport payload must be a non-null JSON/XML object.');
    return { valid: false, errors, warnings, findings, digest: null, omnibus50t: null, cbamEconomics: null, xmlPreview: null };
  }

  // CBAM-001: Required fields
  const requiredStrings = ['passportId', 'cnCode', 'route', 'installationCountryIso2'];
  for (const field of requiredStrings) {
    if (typeof passport[field] !== 'string' || passport[field].trim().length === 0) {
      recordFinding('CBAM-001', 'FAIL', `Missing required field: ${field}`);
    }
  }

  // CBAM-002: Official Annex I CN code validation
  const cnSector = resolveCbamSectorForCnCode(passport.cnCode);
  if (!cnSector) {
    recordFinding(
      'CBAM-002',
      'FAIL',
      `INVALID_CN_CODE: "${String(passport.cnCode ?? '')}" is not a valid Reg (EU) 2023/956 Annex I 4/6/8-digit CBAM CN code.`,
    );
  }

  // CBAM-003: Known production route & sector alignment
  const routeSector = ALLOWED_CBAM_ROUTES[String(passport.route ?? '')];
  if (!routeSector) {
    recordFinding(
      'CBAM-003',
      'FAIL',
      `UNKNOWN_PRODUCTION_ROUTE: "${String(passport.route ?? '')}" is not a recognized CBAM production route.`,
    );
  } else if (cnSector && routeSector !== cnSector) {
    recordFinding(
      'CBAM-003',
      'FAIL',
      `ROUTE_SECTOR_MISMATCH: Route "${passport.route}" belongs to sector "${routeSector}" but CN code "${passport.cnCode}" maps to "${cnSector}".`,
    );
  }
  const effectiveSector = cnSector || routeSector || 'iron_steel';

  // CBAM-004 & CBAM-005: ISO 3166-1 alpha-2 origin & EU/EEA/CH ETS exemption guard
  const countryRaw = typeof passport.installationCountryIso2 === 'string' ? passport.installationCountryIso2.trim().toUpperCase() : '';
  if (!/^[A-Z]{2}$/.test(countryRaw)) {
    recordFinding(
      'CBAM-004',
      'FAIL',
      `INVALID_COUNTRY_ISO2: Expected 2-letter ISO 3166-1 alpha-2 country code; got "${String(passport.installationCountryIso2 ?? '')}".`,
    );
  } else if (CBAM_EXEMPT_EU_ETS_COUNTRIES.has(countryRaw) && !allowEuOriginBenchmark) {
    recordFinding(
      'CBAM-005',
      'FAIL',
      `EU_ETS_EXEMPT_ORIGIN: Installation country "${countryRaw}" is inside the EU/EEA/CH ETS customs scope (Reg (EU) 2023/956 Art. 2(3) & Annex III) and is exempt from CBAM third-country import certificates.`,
    );
  }

  // CBAM-008: Reporting year & Omnibus calendar (1 Jan 2026 start, 1 Feb 2027 sales, 30 Sept 2027 surrender)
  const year = Number(passport.reportingYear);
  if (!Number.isInteger(year) || year < 2026 || year > 2056) {
    recordFinding(
      'CBAM-008',
      'FAIL',
      `INVALID_REPORTING_YEAR: reportingYear must be an integer >= 2026 (Definitive CBAM regime); got ${String(passport.reportingYear)}.`,
    );
  }
  if (typeof passport.certificatePurchaseDateIso === 'string' && passport.certificatePurchaseDateIso.trim().length > 0) {
    const buyMs = Date.parse(passport.certificatePurchaseDateIso);
    const openMs = Date.parse(`${CBAM_CERT_SALES_OPEN_ISO}T00:00:00Z`);
    if (!Number.isFinite(buyMs)) {
      recordFinding('CBAM-008', 'FAIL', `Invalid certificatePurchaseDateIso: ${passport.certificatePurchaseDateIso}`);
    } else if (buyMs < openMs) {
      recordFinding(
        'CBAM-008',
        'FAIL',
        `PREMATURE_CERTIFICATE_PURCHASE: CBAM certificates cannot be purchased prior to ${CBAM_CERT_SALES_OPEN_ISO} under Omnibus Reg (EU) 2025/2083.`,
      );
    }
  }
  if (typeof passport.surrenderDateIso === 'string' && passport.surrenderDateIso.trim().length > 0 && Number.isInteger(year)) {
    const surMs = Date.parse(passport.surrenderDateIso);
    const deadlineIso = `${year + 1}-09-30`;
    const deadlineMs = Date.parse(`${deadlineIso}T23:59:59Z`);
    if (!Number.isFinite(surMs)) {
      recordFinding('CBAM-008', 'FAIL', `Invalid surrenderDateIso: ${passport.surrenderDateIso}`);
    } else if (surMs > deadlineMs) {
      recordFinding(
        'CBAM-008',
        'FAIL',
        `LATE_SURRENDER_PENALTY: Surrender date ${passport.surrenderDateIso} breaches ${deadlineIso} statutory deadline (EUR ${CBAM_ART26_PENALTY_EUR_PER_TCO2}/tCO2e Art. 26(1) penalty).`,
      );
    }
  }

  // CBAM-009: Quantity, SEE & Grid bounds
  const qty = Number(passport.quantityTonnes);
  if (!Number.isFinite(qty) || qty <= 0) {
    recordFinding('CBAM-009', 'FAIL', 'quantityTonnes must be a positive finite number.');
  }
  const declaredTco2 = Number(passport.declaredTco2PerTonne);
  if (!Number.isFinite(declaredTco2) || declaredTco2 < 0) {
    recordFinding('CBAM-009', 'FAIL', 'declaredTco2PerTonne must be a non-negative finite number.');
  }
  const hasGrid = passport.gridCarbonGco2PerKwh !== undefined && passport.gridCarbonGco2PerKwh !== null;
  const gridG = hasGrid ? Number(passport.gridCarbonGco2PerKwh) : 0;
  if (!Number.isFinite(gridG) || gridG < 0) {
    recordFinding('CBAM-009', 'FAIL', `INVALID_GRID_INTENSITY: gridCarbonGco2PerKwh must be a non-negative finite number; got ${String(passport.gridCarbonGco2PerKwh)}.`);
  }

  // CBAM-006 & CBAM-007: Omnibus 50t Annual De Minimis & Shell-Splitting Aggregation
  const sectorMeta = CBAM_SECTOR_DEFAULTS[effectiveSector] ?? CBAM_SECTOR_DEFAULTS.iron_steel;
  const safeQty = Number.isFinite(qty) && qty > 0 ? qty : 0;
  const relatedList = Array.isArray(passport.relatedImporterConsignments) ? passport.relatedImporterConsignments : [];
  const relatedTonnes = relatedList.reduce((acc, row) => {
    const q = Number(row?.quantityTonnes ?? 0);
    return acc + (Number.isFinite(q) && q > 0 ? q : 0);
  }, 0);
  const declaredAnnual = Number(passport.annualCumulativeTonnes ?? 0);
  const aggregatedAnnualTonnes = Number(
    Math.max(safeQty + relatedTonnes, Number.isFinite(declaredAnnual) && declaredAnnual > 0 ? declaredAnnual : 0).toFixed(3),
  );
  const shellSplittingDetected =
    sectorMeta.omnibus50tExemptible &&
    safeQty < CBAM_OMNIBUS_DE_MINIMIS_TONNES &&
    relatedList.length > 0 &&
    safeQty + relatedTonnes >= CBAM_OMNIBUS_DE_MINIMIS_TONNES;
  if (shellSplittingDetected) {
    recordFinding(
      'CBAM-007',
      'FAIL',
      `CBAM_SHELL_SPLITTING_DETECTED: Single consignment (${safeQty} t < 50 t) aggregates with ${relatedList.length} linked importer consignment(s) to ${aggregatedAnnualTonnes} t >= 50 t Omnibus threshold (Reg (EU) 2023/956 Art. 27 & Reg (EU) 2025/2083).`,
    );
  }
  const deMinimisExempt =
    sectorMeta.omnibus50tExemptible &&
    !shellSplittingDetected &&
    aggregatedAnnualTonnes > 0 &&
    aggregatedAnnualTonnes < CBAM_OMNIBUS_DE_MINIMIS_TONNES;
  const authorisedDeclarantRequired = !deMinimisExempt;
  if (authorisedDeclarantRequired && (!passport.authorisedDeclarantId || String(passport.authorisedDeclarantId).trim().length === 0)) {
    recordFinding(
      'CBAM-006',
      strict ? 'FAIL' : 'WARN',
      `AUTHORISED_DECLARANT_REQUIRED: Aggregated annual imports (${aggregatedAnnualTonnes} t, sector=${effectiveSector}) require Authorised CBAM Declarant ID (3x-5x Art. 26(2) penalty exposure if missing).`,
    );
  }

  // CBAM-012: Hard Eurocode EN 206 structural biocement veto + cement calcination floor
  if (passport.route === 'cement_structural_biocement_en206' || passport.claimEurocodeStructuralBiocement === true) {
    recordFinding(
      'CBAM-012',
      'FAIL',
      'HARD_VETO_EUROCODE_BIOCEMENT: Structural poured MICP biocement lacks Eurocode EN 206 / EN 15804 approval and is blocked from CBAM certification.',
    );
  }
  if (passport.route === 'cement_lc3_50' || passport.route === 'cement_opc') {
    const clinkerRatio = Number(passport.clinkerRatio ?? (passport.route === 'cement_lc3_50' ? 0.5 : 0.95));
    const ccsCaptureFraction = Math.min(0.95, Math.max(0, Number(passport.ccsCaptureFraction ?? 0)));
    if (!Number.isFinite(clinkerRatio) || clinkerRatio <= 0 || clinkerRatio > 1) {
      recordFinding('CBAM-012', 'FAIL', `INVALID_CLINKER_RATIO: clinkerRatio must be in (0, 1]; got ${String(passport.clinkerRatio)}.`);
    } else {
      const minCalcinationCo2 = clinkerRatio * CLINKER_CALCINATION_FLOOR_TCO2_PER_TONNE * (1 - ccsCaptureFraction);
      if (Number.isFinite(declaredTco2) && declaredTco2 < minCalcinationCo2 * 0.95) {
        recordFinding(
          'CBAM-012',
          'FAIL',
          `CALCINATION_FLOOR_VIOLATION: Declared ${declaredTco2} tCO2/t is below irreducible CaCO3 calcination floor (${minCalcinationCo2.toFixed(3)} tCO2/t for clinkerRatio=${clinkerRatio}).`,
        );
      }
    }
  }

  // CBAM-010 & CBAM-013: Steel H2-DRI stoichiometry, energy balance & fossil-grid crossover
  if (passport.route === 'steel_h2_dri') {
    const h2Kg = Number(passport.h2KgPerTonneFe);
    if (!Number.isFinite(h2Kg) || h2Kg < H2_DRI_STOICH_MIN_KG_PER_TONNE) {
      recordFinding(
        'CBAM-010',
        'FAIL',
        `STOICHIOMETRY_VIOLATION: H2-DRI requires >= ${H2_DRI_STOICH_MIN_KG_PER_TONNE} kg H2/t Fe (Fe2O3 + 3H2 -> 2Fe + 3H2O); got ${String(passport.h2KgPerTonneFe)}.`,
      );
    }
    const minElectricityMwh = (Math.max(Number.isFinite(h2Kg) ? h2Kg : 54.15, 54.15) * 42 + 440) / 1000;
    const impliedMinGridCo2 = minElectricityMwh * (Math.max(0, gridG) / 1000);
    if (Number.isFinite(declaredTco2) && declaredTco2 < impliedMinGridCo2 * 0.9) {
      recordFinding(
        'CBAM-010',
        'FAIL',
        `ENERGY_BALANCE_VIOLATION: Declared ${declaredTco2} tCO2/t violates minimum grid-embedded floor (${impliedMinGridCo2.toFixed(3)} tCO2/t @ ${gridG} gCO2/kWh).`,
      );
    }
    if (gridG > FOSSIL_GRID_CROSSOVER_GCO2_PER_KWH) {
      recordFinding(
        'CBAM-013',
        'WARN',
        `FOSSIL_GRID_CROSSOVER: Grid intensity ${gridG} gCO2/kWh exceeds ${FOSSIL_GRID_CROSSOVER_GCO2_PER_KWH} gCO2/kWh threshold where H2-DRI can exceed BF-BOF emissions.`,
      );
    }
  }

  // CBAM-011: Steel MOE (Molten Oxide Electrolysis) Faraday energy floor & inert anode check
  if (passport.route === 'steel_moe') {
    const elecMwh = Number(passport.electricityMwhPerTonne);
    if (!Number.isFinite(elecMwh) || elecMwh < MOE_MIN_ELECTRICITY_MWH_PER_TONNE) {
      recordFinding(
        'CBAM-011',
        'FAIL',
        `MOE_ENERGY_FLOOR_VIOLATION: Molten Oxide Electrolysis requires >= ${MOE_MIN_ELECTRICITY_MWH_PER_TONNE} MWh/t Fe; got ${String(passport.electricityMwhPerTonne)}.`,
      );
    } else {
      const inertAnode = passport.inertAnodeAttested === true;
      const anodeProcessFloor = inertAnode ? 0 : 0.35;
      const minMoeCo2 = elecMwh * (Math.max(0, gridG) / 1000) + anodeProcessFloor;
      if (Number.isFinite(declaredTco2) && declaredTco2 < minMoeCo2 * 0.9) {
        recordFinding(
          'CBAM-011',
          'FAIL',
          `MOE_CARBON_FLOOR_VIOLATION: Declared ${declaredTco2} tCO2/t is below MOE thermodynamic/grid floor (${minMoeCo2.toFixed(3)} tCO2/t; inertAnode=${inertAnode}).`,
        );
      }
      if (!inertAnode) {
        recordFinding(
          'CBAM-011',
          'WARN',
          'MOE_NON_INERT_ANODE: inertAnodeAttested is not true; carbon-anode process emissions floor (0.35 tCO2/t Fe) enforced.',
        );
      }
    }
    if (gridG > FOSSIL_GRID_CROSSOVER_GCO2_PER_KWH) {
      recordFinding(
        'CBAM-013',
        'WARN',
        `FOSSIL_GRID_CROSSOVER: Grid intensity ${gridG} gCO2/kWh exceeds ${FOSSIL_GRID_CROSSOVER_GCO2_PER_KWH} gCO2/kWh for MOE steel.`,
      );
    }
  }

  // CBAM-014 & CBAM-015: Real SHA-512 || SHA3-512 + Real FIPS 204 ML-DSA-87 Verification (@noble/post-quantum)
  const { attestation, ...unsignedBody } = passport;
  const computedDigest = computeDualTranscriptDigest(unsignedBody);
  let cryptographicSignatureVerified = false;
  if (attestation && typeof attestation === 'object') {
    if (attestation.algorithm !== 'FIPS-204-ML-DSA-87') {
      recordFinding(
        'CBAM-015',
        'FAIL',
        `UNSUPPORTED_SIGNATURE_ALGORITHM: Got "${String(attestation.algorithm)}" (expected FIPS-204-ML-DSA-87).`,
      );
    }
    if (!attestation.sha512Hex || !timingSafeHexMatch(attestation.sha512Hex, computedDigest.sha512Hex)) {
      recordFinding('CBAM-014', 'FAIL', 'DIGEST_MISMATCH_SHA512: Passport payload tampered or missing SHA-512 digest.');
    }
    if (!attestation.sha3_512Hex || !timingSafeHexMatch(attestation.sha3_512Hex, computedDigest.sha3_512Hex)) {
      recordFinding('CBAM-014', 'FAIL', 'DIGEST_MISMATCH_SHA3_512: Passport payload tampered or missing SHA3-512 digest.');
    }
    const sigBuf =
      typeof attestation.signatureBase64 === 'string' && attestation.signatureBase64.trim().length > 0
        ? Buffer.from(attestation.signatureBase64.trim(), 'base64')
        : null;
    const pkBuf =
      typeof attestation.publicKeyBase64 === 'string' && attestation.publicKeyBase64.trim().length > 0
        ? Buffer.from(attestation.publicKeyBase64.trim(), 'base64')
        : null;

    if (!sigBuf || sigBuf.byteLength !== FIPS204_MLDSA87_SIG_BYTES) {
      recordFinding(
        'CBAM-015',
        'FAIL',
        `INVALID_MLDSA87_LENGTH: Expected exact ${FIPS204_MLDSA87_SIG_BYTES} bytes for FIPS 204 ML-DSA-87; got ${sigBuf ? sigBuf.byteLength : 0}.`,
      );
    }
    if (!pkBuf || pkBuf.byteLength !== FIPS204_MLDSA87_PK_BYTES) {
      recordFinding(
        'CBAM-015',
        'FAIL',
        `INVALID_MLDSA87_PUBKEY: Expected exact ${FIPS204_MLDSA87_PK_BYTES}-byte FIPS 204 ML-DSA-87 publicKeyBase64; got ${pkBuf ? pkBuf.byteLength : 0}.`,
      );
    }
    if (
      attestation.algorithm === 'FIPS-204-ML-DSA-87' &&
      sigBuf &&
      sigBuf.byteLength === FIPS204_MLDSA87_SIG_BYTES &&
      pkBuf &&
      pkBuf.byteLength === FIPS204_MLDSA87_PK_BYTES
    ) {
      try {
        const transcript = buildMlDsaSigningTranscript(computedDigest);
        const ok = ml_dsa87.verify(new Uint8Array(sigBuf), transcript, new Uint8Array(pkBuf));
        if (!ok) {
          recordFinding(
            'CBAM-015',
            'FAIL',
            'INVALID_MLDSA87_SIGNATURE: Real FIPS 204 ML-DSA-87 cryptographic signature verification FAILED.',
          );
        } else {
          cryptographicSignatureVerified = true;
        }
      } catch (err) {
        recordFinding(
          'CBAM-015',
          'FAIL',
          `MLDSA87_VERIFY_ERROR: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }
  } else if (requireSignature) {
    recordFinding(
      'CBAM-015',
      'FAIL',
      'MISSING_MLDSA87_ATTESTATION: Strict mode requires a valid FIPS 204 ML-DSA-87 cryptographic signature.',
    );
  } else {
    recordFinding(
      'CBAM-015',
      'WARN',
      'UNSIGNED_PASSPORT_WARNING: Passport has no ML-DSA-87 attestation (pass --strict to enforce cryptographic signature).',
    );
  }

  // CBAM-016: Statutory Art. 31 Free-Allocation Phase-In + Art. 9 Origin Carbon-Price Deduction
  const phaseIn = CBAM_PHASE_IN_BY_YEAR[year] ?? (year >= 2034 ? 1.0 : 0.025);
  const euaPriceEur = Number(passport.euaPriceEurPerTonne ?? 80);
  const originCarbonPriceEur = Number(passport.originCarbonPricePaidEurPerTco2 ?? 0);
  if (!Number.isFinite(euaPriceEur) || euaPriceEur <= 0) {
    recordFinding('CBAM-016', 'FAIL', `INVALID_EUA_PRICE: euaPriceEurPerTonne must be positive; got ${String(passport.euaPriceEurPerTonne)}.`);
  }
  if (!Number.isFinite(originCarbonPriceEur) || originCarbonPriceEur < 0) {
    recordFinding('CBAM-016', 'FAIL', `INVALID_ORIGIN_CARBON_PRICE: originCarbonPricePaidEurPerTco2 must be >= 0; got ${String(passport.originCarbonPricePaidEurPerTco2)}.`);
  }

  const benchmarkSee =
    passport.freeAllocationBenchmarkTco2PerT !== undefined && Number.isFinite(Number(passport.freeAllocationBenchmarkTco2PerT))
      ? Math.max(0, Number(passport.freeAllocationBenchmarkTco2PerT))
      : sectorMeta.freeAllocBenchmark;
  const freeAllocationOffset = benchmarkSee * (1 - phaseIn);
  const safeSee = Number.isFinite(declaredTco2) && declaredTco2 >= 0 ? declaredTco2 : 0;
  const safeEua = Number.isFinite(euaPriceEur) && euaPriceEur > 0 ? euaPriceEur : 80;
  const safeOriginPrice = Number.isFinite(originCarbonPriceEur) && originCarbonPriceEur > 0 ? originCarbonPriceEur : 0;

  const netChargeableSee = deMinimisExempt ? 0 : Math.max(0, safeSee - freeAllocationOffset);
  const defaultNetChargeableSee = deMinimisExempt ? 0 : Math.max(0, sectorMeta.defaultSee - freeAllocationOffset);
  const grossVerifiedTariffPerT = netChargeableSee * safeEua;
  const originCreditEurPerT = Math.min(grossVerifiedTariffPerT, netChargeableSee * safeOriginPrice);
  const verifiedTariffEurPerT = Number(Math.max(0, grossVerifiedTariffPerT - originCreditEurPerT).toFixed(2));
  const defaultTariffEurPerT = Number((defaultNetChargeableSee * safeEua).toFixed(2));
  const savingsEurPerT = Number(Math.max(0, defaultTariffEurPerT - verifiedTariffEurPerT).toFixed(2));
  const art26PenaltyExposureEur = Number((netChargeableSee * safeQty * CBAM_ART26_PENALTY_EUR_PER_TCO2).toFixed(2));

  return {
    valid: errors.length === 0,
    verdict: errors.length === 0 ? (warnings.length > 0 ? 'VERIFIED_WITH_WARNINGS' : 'CBAM_COMPLIANT_VERIFIED') : 'CBAM_NON_COMPLIANT_REJECTED',
    sector: effectiveSector,
    cryptographicSignatureVerified,
    errors,
    warnings,
    findings,
    digest: computedDigest,
    omnibus50t: {
      deMinimisThresholdTonnes: CBAM_OMNIBUS_DE_MINIMIS_TONNES,
      sectorExemptible: sectorMeta.omnibus50tExemptible,
      consignmentTonnes: safeQty,
      relatedConsignmentsCount: relatedList.length,
      aggregatedAnnualTonnes,
      shellSplittingDetected,
      deMinimisExempt,
      authorisedDeclarantRequired,
      certificateSalesOpenIso: CBAM_CERT_SALES_OPEN_ISO,
      surrenderDeadlineIso: Number.isInteger(year) ? `${year + 1}-09-30` : CBAM_FIRST_SURRENDER_DEADLINE_ISO,
    },
    cbamEconomics: {
      phaseInPct: Number((phaseIn * 100).toFixed(1)),
      freeAllocationBenchmarkTco2PerT: benchmarkSee,
      freeAllocationOffsetTco2PerT: Number(freeAllocationOffset.toFixed(4)),
      netChargeableSeeTco2PerT: Number(netChargeableSee.toFixed(4)),
      originCarbonCreditEurPerTonne: Number(originCreditEurPerT.toFixed(2)),
      verifiedTariffEurPerTonne: verifiedTariffEurPerT,
      unverifiedDefaultTariffEurPerTonne: defaultTariffEurPerT,
      passportSavingsEurPerTonne: savingsEurPerT,
      consignmentSavingsEur: Number((savingsEurPerT * safeQty).toFixed(2)),
      art26NonSurrenderPenaltyExposureEur: art26PenaltyExposureEur,
    },
    xmlPreview: errors.length === 0 ? renderCbamPassportXml(passport, computedDigest) : null,
  };
}

/**
 * Parses and verifies an EU CBAM XML string (rejecting XXE/DTD/ENTITY attacks fail-closed).
 */
export function verifyCbamXml(xmlText, options = {}) {
  try {
    const passport = parseCbamPassportXml(xmlText);
    return verifyCbamPassport(passport, options);
  } catch (err) {
    const code = err?.code || 'XML_PARSE_ERROR';
    const msg = err instanceof Error ? err.message : String(err);
    return {
      valid: false,
      verdict: 'CBAM_NON_COMPLIANT_REJECTED',
      sector: null,
      cryptographicSignatureVerified: false,
      errors: [`[CBAM-XML] ${code}: ${msg}`],
      warnings: [],
      findings: [{ ruleId: 'CBAM-001', status: 'FAIL', message: `${code}: ${msg}` }],
      digest: null,
      omnibus50t: null,
      cbamEconomics: null,
      xmlPreview: null,
    };
  }
}

/**
 * Builds a deterministic, cryptographically signed (real FIPS 204 ML-DSA-87) valid third-country
 * CBAM sample passport (origin TR — Turkey, non-EU third-country steel exporter into EU customs territory).
 */
export function createSampleValidCbamPassport(overrides = {}) {
  const seed32 = createHash('sha256').update('SYZYGY-CBAM-SAMPLE-MLDSA87-SEED-V11').digest();
  const kp = generateCbamMlDsa87KeyPair(seed32);
  const body = {
    passportId: 'CBAM-TR-2030-H2DRI-001',
    cnCode: '7208',
    route: 'steel_h2_dri',
    installationCountryIso2: 'TR',
    reportingYear: 2030,
    quantityTonnes: 1000,
    annualCumulativeTonnes: 4500,
    authorisedDeclarantId: 'NL-CBAM-AD-2026-00421',
    importerEori: 'NL867123456',
    h2KgPerTonneFe: 60.0,
    gridCarbonGco2PerKwh: 65,
    declaredTco2PerTonne: 0.75,
    euaPriceEurPerTonne: 85,
    originCarbonPricePaidEurPerTco2: 0,
    certificatePurchaseDateIso: '2030-03-15',
    surrenderDateIso: '2031-09-15',
    ...overrides,
  };
  return signCbamPassport(body, {
    secretKey: kp.secretKey,
    publicKey: kp.publicKey,
    keyId: 'syzygy-cbam-sample-mldsa87-2026',
  });
}

/**
 * Emits an OASIS SARIF 2.1.0 report covering all 16 deterministic CBAM rules.
 */
export function formatCbamSarif(result, targetFile = 'passport.xml') {
  const ruleIdx = new Map();
  const rules = CBAM_VERIFY_RULES.map((r, i) => {
    ruleIdx.set(r.id, i);
    return {
      id: r.id,
      name: r.id.replace(/-/g, ''),
      shortDescription: { text: r.title },
      help: { text: `Statutory Basis: ${r.basis}` },
      defaultConfiguration: { level: r.severity === 'CRITICAL' ? 'error' : 'warning' },
      properties: { statutoryBasis: r.basis, tags: ['eu-cbam', 'pqc', 'ml-dsa-87'] },
    };
  });

  const uri = String(targetFile || 'passport.xml').replace(/^\/+/, '');
  const results = (result.findings || [])
    .filter((f) => f.status !== 'PASS')
    .map((f) => ({
      ruleId: f.ruleId,
      ruleIndex: ruleIdx.get(f.ruleId) ?? 0,
      level: f.status === 'FAIL' ? 'error' : 'warning',
      message: { text: `[${f.status}] ${f.message}` },
      locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 1 } } }],
    }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            informationUri: REPO_URL,
            rules,
          },
        },
        results,
      },
    ],
  };
}

/**
 * Emits a CycloneDX 1.6 Cryptography Bill of Materials (CBOM) dynamically reflecting
 * the cryptographic algorithms verified in the CBAM passport.
 */
export function formatCbamCycloneDxCbom(result, targetFile = 'passport.xml') {
  const components = [
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto-sha512',
      name: 'SHA-512',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: { primitive: 'hash', parameterSetIdentifier: '512', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 2 },
        oid: '2.16.840.1.101.3.4.2.3',
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto-sha3-512',
      name: 'SHA3-512',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: { primitive: 'hash', parameterSetIdentifier: '512', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 2 },
        oid: '2.16.840.1.101.3.4.2.10',
      },
    },
  ];
  if (result?.cryptographicSignatureVerified) {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': 'crypto-ml-dsa-87',
      name: 'ML-DSA-87',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: '87',
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
        oid: '2.16.840.1.101.3.4.3.19',
      },
    });
  }
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${createHash('sha256').update(`${PACKAGE_NAME}:${targetFile}:${result?.digest?.sha512Hex || 'none'}`).digest('hex').replace(/^(.{8})(.{4})(.{3})(.{3})(.{12}).*$/, '$1-$2-4$3-a$4-$5')}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          { type: 'application', name: PACKAGE_NAME, version: PACKAGE_VERSION, publisher: PACKAGE_AUTHOR },
        ],
      },
      component: {
        type: 'data',
        name: targetFile,
        properties: [
          { name: 'syzygy:cbam:verdict', value: String(result?.verdict || 'UNKNOWN') },
          { name: 'syzygy:cbam:mlDsa87Verified', value: String(Boolean(result?.cryptographicSignatureVerified)) },
        ],
      },
    },
    components,
  };
}
