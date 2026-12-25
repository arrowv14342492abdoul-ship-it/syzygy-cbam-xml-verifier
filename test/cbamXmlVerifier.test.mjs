import assert from 'node:assert/strict';
import test from 'node:test';
import {
  FIPS204_MLDSA87_SIG_BYTES,
  computeDualTranscriptDigest,
  verifyCbamPassport,
} from '../src/index.mjs';

test('verifies valid 2030 H2-DRI CBAM passport with 4,627-byte ML-DSA-87 attestation', () => {
  const body = {
    passportId: 'CBAM-2030-DRI-01',
    cnCode: '7208',
    route: 'steel_h2_dri',
    installationCountryIso2: 'SE',
    reportingYear: 2030,
    quantityTonnes: 1000,
    h2KgPerTonneFe: 60.0,
    gridCarbonGco2PerKwh: 65,
    declaredTco2PerTonne: 0.354,
    euaPriceEurPerTonne: 80,
  };
  const digest = computeDualTranscriptDigest(body);
  const res = verifyCbamPassport({
    ...body,
    attestation: {
      algorithm: 'FIPS-204-ML-DSA-87',
      signatureBase64: Buffer.alloc(FIPS204_MLDSA87_SIG_BYTES, 7).toString('base64'),
      sha512Hex: digest.sha512Hex,
      sha3_512Hex: digest.sha3_512Hex,
    },
  });
  assert.equal(res.valid, true);
  assert.equal(res.errors.length, 0);
  assert.ok(res.cbamEconomics.passportSavingsEurPerTonne > 79.0);
  assert.ok(res.xmlPreview.includes('signatureBytes="4627"'));
});

test('rejects thermodynamically impossible H2-DRI below 54.15 kg H2/t Fe', () => {
  const res = verifyCbamPassport({
    passportId: 'CBAM-2030-BAD-H2',
    cnCode: '7208',
    route: 'steel_h2_dri',
    installationCountryIso2: 'DE',
    reportingYear: 2030,
    quantityTonnes: 500,
    h2KgPerTonneFe: 38.0,
    gridCarbonGco2PerKwh: 65,
    declaredTco2PerTonne: 0.35,
  });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('STOICHIOMETRY_VIOLATION')));
});

test('emits fossil-grid crossover warning above 350 gCO2/kWh', () => {
  const res = verifyCbamPassport({
    passportId: 'CBAM-2030-COAL-GRID',
    cnCode: '7208',
    route: 'steel_h2_dri',
    installationCountryIso2: 'PL',
    reportingYear: 2030,
    quantityTonnes: 500,
    h2KgPerTonneFe: 60.0,
    gridCarbonGco2PerKwh: 420,
    declaredTco2PerTonne: 1.85,
  });
  assert.equal(res.valid, true);
  assert.ok(res.warnings.some((w) => w.includes('FOSSIL_GRID_CROSSOVER')));
});

test('enforces irreducible 0.526 tCO2/t clinker calcination floor on LC3-50 cement', () => {
  const validLc3 = verifyCbamPassport({
    passportId: 'CBAM-2030-LC3-OK',
    cnCode: '2523',
    route: 'cement_lc3_50',
    installationCountryIso2: 'NL',
    reportingYear: 2030,
    quantityTonnes: 2000,
    clinkerRatio: 0.5,
    declaredTco2PerTonne: 0.472,
  });
  assert.equal(validLc3.valid, true);

  const fraudLc3 = verifyCbamPassport({
    passportId: 'CBAM-2030-LC3-FRAUD',
    cnCode: '2523',
    route: 'cement_lc3_50',
    installationCountryIso2: 'NL',
    reportingYear: 2030,
    quantityTonnes: 2000,
    clinkerRatio: 0.5,
    declaredTco2PerTonne: 0.12,
  });
  assert.equal(fraudLc3.valid, false);
  assert.ok(fraudLc3.errors.some((e) => e.includes('CALCINATION_FLOOR_VIOLATION')));
});

test('hard-blocks unapproved Eurocode EN 206 structural biocement claims', () => {
  const res = verifyCbamPassport({
    passportId: 'CBAM-2030-BIOCEMENT-VETO',
    cnCode: '2523',
    route: 'cement_structural_biocement_en206',
    installationCountryIso2: 'NL',
    reportingYear: 2030,
    quantityTonnes: 500,
    declaredTco2PerTonne: 0.1,
  });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('HARD_VETO_EUROCODE_BIOCEMENT')));
});

test('detects tampered payload digest and wrong ML-DSA-87 byte length', () => {
  const body = {
    passportId: 'CBAM-2030-TAMPER',
    cnCode: '7208',
    route: 'steel_h2_dri',
    installationCountryIso2: 'SE',
    reportingYear: 2030,
    quantityTonnes: 1000,
    h2KgPerTonneFe: 60.0,
    gridCarbonGco2PerKwh: 50,
    declaredTco2PerTonne: 0.35,
  };
  const digest = computeDualTranscriptDigest(body);
  const res = verifyCbamPassport({
    ...body,
    declaredTco2PerTonne: 0.31,
    attestation: {
      algorithm: 'FIPS-204-ML-DSA-87',
      signatureBase64: Buffer.alloc(3309, 1).toString('base64'),
      sha512Hex: digest.sha512Hex,
      sha3_512Hex: digest.sha3_512Hex,
    },
  });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('INVALID_MLDSA87_LENGTH')));
  assert.ok(res.errors.some((e) => e.includes('DIGEST_MISMATCH_SHA512')));
});
