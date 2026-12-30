import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  CBAM_OMNIBUS_DE_MINIMIS_TONNES,
  CBAM_VERIFY_RULES,
  CbamXmlSecurityError,
  CbamXmlSyntaxError,
  FIPS204_MLDSA87_PK_BYTES,
  FIPS204_MLDSA87_SIG_BYTES,
  canonicalizePassport,
  computeDualTranscriptDigest,
  createSampleValidCbamPassport,
  escapeXml,
  formatCbamCycloneDxCbom,
  formatCbamSarif,
  generateCbamMlDsa87KeyPair,
  parseCbamInputAuto,
  parseCbamPassportXml,
  renderCbamPassportXml,
  resolveCbamSectorForCnCode,
  signCbamPassport,
  verifyCbamPassport,
  verifyCbamXml,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../bin/cbam-xml-verifier.mjs');

function runCli(args) {
  try {
    const stdout = execFileSync(process.execPath, [CLI_PATH, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, SYZYGY_QUIET: '1' },
    });
    return { status: 0, stdout, stderr: '' };
  } catch (err) {
    return {
      status: err.status ?? 1,
      stdout: String(err.stdout || ''),
      stderr: String(err.stderr || ''),
    };
  }
}

const TEST_SEED = crypto.createHash('sha256').update('CBAM-UNIT-TEST-KEY-SEED-V11').digest();
const TEST_KP = generateCbamMlDsa87KeyPair(TEST_SEED);

function makeSigned(overrides = {}) {
  return signCbamPassport(
    {
      passportId: 'CBAM-TR-2030-STEEL-01',
      cnCode: '7208',
      route: 'steel_h2_dri',
      installationCountryIso2: 'TR',
      reportingYear: 2030,
      quantityTonnes: 1000,
      annualCumulativeTonnes: 2000,
      authorisedDeclarantId: 'NL-CBAM-AD-2026-0001',
      importerEori: 'NL123456789',
      h2KgPerTonneFe: 60.0,
      gridCarbonGco2PerKwh: 65,
      declaredTco2PerTonne: 0.75,
      euaPriceEurPerTonne: 80,
      ...overrides,
    },
    { secretKey: TEST_KP.secretKey, publicKey: TEST_KP.publicKey },
  );
}

// 1-6: Real FIPS 204 ML-DSA-87 Cryptographic Verification
test('1. verifies valid 2030 third-country (TR) H2-DRI passport with real ML-DSA-87 signature', () => {
  const passport = makeSigned();
  const res = verifyCbamPassport(passport, { strict: true });
  assert.equal(res.valid, true);
  assert.equal(res.cryptographicSignatureVerified, true);
  assert.equal(res.errors.length, 0);
  assert.equal(res.warnings.length, 0);
  assert.equal(res.sector, 'iron_steel');
  assert.ok(res.xmlPreview.includes('signatureBytes="4627"'));
});

test('2. REJECTS all-zero 4,627-byte forged ML-DSA-87 signature', () => {
  const passport = makeSigned();
  passport.attestation.signatureBase64 = Buffer.alloc(FIPS204_MLDSA87_SIG_BYTES, 0x00).toString('base64');
  const res = verifyCbamPassport(passport, { strict: true });
  assert.equal(res.valid, false);
  assert.equal(res.cryptographicSignatureVerified, false);
  assert.ok(res.errors.some((e) => e.includes('INVALID_MLDSA87_SIGNATURE')));
});

test('3. REJECTS random 4,627-byte forged ML-DSA-87 signature', () => {
  const passport = makeSigned();
  passport.attestation.signatureBase64 = crypto.randomBytes(FIPS204_MLDSA87_SIG_BYTES).toString('base64');
  const res = verifyCbamPassport(passport, { strict: true });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('INVALID_MLDSA87_SIGNATURE')));
});

test('4. REJECTS 1-bit flipped ML-DSA-87 signature', () => {
  const passport = makeSigned();
  const raw = Buffer.from(passport.attestation.signatureBase64, 'base64');
  raw[100] ^= 0x01;
  passport.attestation.signatureBase64 = raw.toString('base64');
  const res = verifyCbamPassport(passport, { strict: true });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('INVALID_MLDSA87_SIGNATURE')));
});

test('5. REJECTS wrong public key and wrong signature byte length', () => {
  const passport = makeSigned();
  const otherKp = generateCbamMlDsa87KeyPair(crypto.createHash('sha256').update('OTHER-KEY').digest());
  passport.attestation.publicKeyBase64 = otherKp.publicKeyBase64;
  const res = verifyCbamPassport(passport, { strict: true });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('INVALID_MLDSA87_SIGNATURE')));

  const badLen = makeSigned();
  badLen.attestation.signatureBase64 = Buffer.alloc(3309, 1).toString('base64');
  const res2 = verifyCbamPassport(badLen, { strict: true });
  assert.equal(res2.valid, false);
  assert.ok(res2.errors.some((e) => e.includes('INVALID_MLDSA87_LENGTH')));
});

test('6. REJECTS missing ML-DSA-87 attestation in strict mode and warns in non-strict mode', () => {
  const { attestation: _drop, ...unsigned } = makeSigned();
  const strictRes = verifyCbamPassport(unsigned, { strict: true });
  assert.equal(strictRes.valid, false);
  assert.ok(strictRes.errors.some((e) => e.includes('MISSING_MLDSA87_ATTESTATION')));

  const laxRes = verifyCbamPassport(unsigned, { strict: false });
  assert.equal(laxRes.valid, true);
  assert.equal(laxRes.cryptographicSignatureVerified, false);
  assert.ok(laxRes.warnings.some((w) => w.includes('UNSIGNED_PASSPORT_WARNING')));
});

test('7. detects tampered payload after ML-DSA-87 signing (SHA-512 & SHA3-512 mismatch)', () => {
  const passport = makeSigned();
  passport.declaredTco2PerTonne = 0.71;
  const res = verifyCbamPassport(passport, { strict: true });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('DIGEST_MISMATCH_SHA512')));
  assert.ok(res.errors.some((e) => e.includes('DIGEST_MISMATCH_SHA3_512')));
});

// 8-14: Real XML Parsing, Round-Trip, Escaping & XXE Hard Blocking
test('8. round-trips signed passport through renderCbamPassportXml -> verifyCbamXml (strict)', () => {
  const passport = createSampleValidCbamPassport();
  const r1 = verifyCbamPassport(passport, { strict: true });
  assert.equal(r1.valid, true);
  const xml = renderCbamPassportXml(passport, r1.digest);
  const r2 = verifyCbamXml(xml, { strict: true });
  assert.equal(r2.valid, true);
  assert.equal(r2.cryptographicSignatureVerified, true);
  assert.equal(r2.digest.sha512Hex, r1.digest.sha512Hex);
});

test('9. HARD-BLOCKS XML XXE <!DOCTYPE> & <!ENTITY> external file read attack', () => {
  const xxeXml = `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<CbamEmbeddedCarbonPassport><PassportId>&xxe;</PassportId></CbamEmbeddedCarbonPassport>`;
  assert.throws(() => parseCbamPassportXml(xxeXml), CbamXmlSecurityError);
  const res = verifyCbamXml(xxeXml, { strict: true });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('XXE_PROHIBITED')));
});

test('10. HARD-BLOCKS Billion-Laughs custom entity expansion without DOCTYPE', () => {
  const customEntXml = `<CbamEmbeddedCarbonPassport><PassportId>&lol9;</PassportId></CbamEmbeddedCarbonPassport>`;
  assert.throws(() => parseCbamPassportXml(customEntXml), CbamXmlSecurityError);
});

test('11. rejects malformed XML (mismatched tags, unclosed element, empty input)', () => {
  assert.throws(() => parseCbamPassportXml('<A><B></A>'), CbamXmlSyntaxError);
  assert.throws(() => parseCbamPassportXml('<A><B>'), CbamXmlSyntaxError);
  assert.throws(() => parseCbamPassportXml('   '), CbamXmlSyntaxError);
});

test('12. parses namespaced EU DG TAXUD style XML with comments and CDATA cleanly', () => {
  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<!-- EU CBAM Definitive Declaration -->
<cbam:Declaration xmlns:cbam="urn:eu:taxud:cbam:definitive:2026" id="TAXUD-2026-01">
  <cbam:GoodsImported>
    <cbam:CNCode>7601 10 00</cbam:CNCode>
    <cbam:ProductionProcess>aluminium_primary_hall_heroult</cbam:ProductionProcess>
    <cbam:CountryOfOrigin><![CDATA[IN]]></cbam:CountryOfOrigin>
    <cbam:ReportingYear>2026</cbam:ReportingYear>
    <cbam:NetMassTonnes>250</cbam:NetMassTonnes>
    <cbam:SEE>6.4</cbam:SEE>
    <cbam:AuthorisedDeclarantId>NL-CBAM-AD-99</cbam:AuthorisedDeclarantId>
  </cbam:GoodsImported>
</cbam:Declaration>`;
  const parsed = parseCbamPassportXml(xml);
  assert.equal(parsed.cnCode, '7601 10 00');
  assert.equal(parsed.installationCountryIso2, 'IN');
  const res = verifyCbamPassport(parsed, { strict: false });
  assert.equal(res.valid, true);
  assert.equal(res.sector, 'aluminium');
});

test('13. escapeXml escapes all 5 XML characters including single quote apostrophe', () => {
  assert.equal(escapeXml(`A&B<C>"D"'E'`), 'A&amp;B&lt;C&gt;&quot;D&quot;&apos;E&apos;');
});

test('14. parseCbamInputAuto distinguishes XML, JSON, and rejects unknown format', () => {
  assert.equal(parseCbamInputAuto('{"passportId":"P1"}').format, 'json');
  assert.equal(parseCbamInputAuto('  <CbamEmbeddedCarbonPassport><PassportId>P1</PassportId></CbamEmbeddedCarbonPassport>').format, 'xml');
  assert.throws(() => parseCbamInputAuto('plain-text-not-xml-or-json'), CbamXmlSyntaxError);
});

// 15-20: Annex I CN Codes, Routes & EU/EEA/CH Third-Country Scope
test('15. validates all 6 Reg (EU) 2023/956 Annex I CBAM sectors and rejects invalid CN codes', () => {
  assert.equal(resolveCbamSectorForCnCode('7208'), 'iron_steel');
  assert.equal(resolveCbamSectorForCnCode('7318 15 00'), 'iron_steel');
  assert.equal(resolveCbamSectorForCnCode('2523 29 00'), 'cement');
  assert.equal(resolveCbamSectorForCnCode('7601'), 'aluminium');
  assert.equal(resolveCbamSectorForCnCode('3102 10 10'), 'fertilisers');
  assert.equal(resolveCbamSectorForCnCode('2804 10 00'), 'hydrogen');
  assert.equal(resolveCbamSectorForCnCode('2716 00 00'), 'electricity');
  assert.equal(resolveCbamSectorForCnCode('NOT-A-CN-CODE-!!!'), null);
  assert.equal(resolveCbamSectorForCnCode('7204'), null); // ferrous scrap excluded
  assert.equal(resolveCbamSectorForCnCode('7602'), null); // aluminium scrap excluded
});

test('16. REJECTS bogus CN code, bogus route, and bogus country code', () => {
  const res = verifyCbamPassport({
    passportId: 'BOGUS',
    cnCode: 'NOT-A-CN-CODE-!!!',
    route: 'completely_made_up_route',
    installationCountryIso2: 'INVALID_COUNTRY_999',
    reportingYear: 2026,
    quantityTonnes: 100,
    declaredTco2PerTonne: 0.5,
  });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('INVALID_CN_CODE')));
  assert.ok(res.errors.some((e) => e.includes('UNKNOWN_PRODUCTION_ROUTE')));
  assert.ok(res.errors.some((e) => e.includes('INVALID_COUNTRY_ISO2')));
});

test('17. REJECTS route-to-CN sector mismatch (cement route with steel CN code)', () => {
  const p = makeSigned({ cnCode: '7208', route: 'cement_lc3_50' });
  const res = verifyCbamPassport(p, { strict: true });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('ROUTE_SECTOR_MISMATCH')));
});

test('18. REJECTS EU Member States (SE, DE, NL, PL) & EEA/CH origins as exempt from CBAM third-country imports', () => {
  for (const iso of ['SE', 'DE', 'NL', 'PL', 'NO', 'CH']) {
    const p = makeSigned({ installationCountryIso2: iso });
    const res = verifyCbamPassport(p, { strict: true });
    assert.equal(res.valid, false, `Expected ${iso} to fail EU_ETS_EXEMPT_ORIGIN`);
    assert.ok(res.errors.some((e) => e.includes('EU_ETS_EXEMPT_ORIGIN')));
  }
});

test('19. allows EU origin ONLY when explicit allowEuOriginBenchmark=true opt-in is set', () => {
  const p = makeSigned({ installationCountryIso2: 'SE' });
  const res = verifyCbamPassport(p, { strict: true, allowEuOriginBenchmark: true });
  assert.equal(res.valid, true);
});

// 20-24: 2025 CBAM Omnibus (Reg (EU) 2025/2083) 50t De Minimis, Shell-Splitting & Calendar
test('20. exempts sub-50t annual steel import under Reg (EU) 2025/2083 Omnibus de minimis', () => {
  const p = makeSigned({
    quantityTonnes: 32,
    annualCumulativeTonnes: 32,
    authorisedDeclarantId: undefined,
  });
  const res = verifyCbamPassport(p, { strict: true });
  assert.equal(res.valid, true);
  assert.equal(res.omnibus50t.deMinimisThresholdTonnes, CBAM_OMNIBUS_DE_MINIMIS_TONNES);
  assert.equal(res.omnibus50t.deMinimisExempt, true);
  assert.equal(res.omnibus50t.authorisedDeclarantRequired, false);
  assert.equal(res.cbamEconomics.verifiedTariffEurPerTonne, 0);
});

test('21. DOES NOT exempt hydrogen or electricity below 50t under Reg (EU) 2025/2083', () => {
  const h2 = makeSigned({
    cnCode: '2804 10 00',
    route: 'hydrogen_electrolysis',
    installationCountryIso2: 'US',
    quantityTonnes: 10,
    annualCumulativeTonnes: 10,
    h2KgPerTonneFe: undefined,
    declaredTco2PerTonne: 1.2,
    authorisedDeclarantId: undefined,
  });
  const res = verifyCbamPassport(h2, { strict: true });
  assert.equal(res.omnibus50t.sectorExemptible, false);
  assert.equal(res.omnibus50t.deMinimisExempt, false);
  assert.equal(res.omnibus50t.authorisedDeclarantRequired, true);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('AUTHORISED_DECLARANT_REQUIRED')));
});

test('22. DETECTS and REJECTS Reg (EU) 2025/2083 importer shell-splitting circumvention (<50t each, >=50t combined)', () => {
  const split = makeSigned({
    quantityTonnes: 28,
    annualCumulativeTonnes: 28,
    relatedImporterConsignments: [
      { importerEori: 'NL999000001', beneficialOwnerId: 'UBO-SHELL-1', quantityTonnes: 26, cnCode: '7208' },
    ],
  });
  const res = verifyCbamPassport(split, { strict: true });
  assert.equal(res.valid, false);
  assert.equal(res.omnibus50t.shellSplittingDetected, true);
  assert.equal(res.omnibus50t.aggregatedAnnualTonnes, 54);
  assert.ok(res.errors.some((e) => e.includes('CBAM_SHELL_SPLITTING_DETECTED')));
});

test('23. enforces 1 Feb 2027 CBAM certificate sales start date (rejects premature 2026 purchase)', () => {
  const p = makeSigned({ reportingYear: 2026, certificatePurchaseDateIso: '2026-11-15' });
  const res = verifyCbamPassport(p, { strict: true });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('PREMATURE_CERTIFICATE_PURCHASE')));
});

test('24. enforces 30 Sept 2027 annual surrender deadline (rejects late surrender with Art. 26 penalty)', () => {
  const p = makeSigned({
    reportingYear: 2026,
    certificatePurchaseDateIso: '2027-02-15',
    surrenderDateIso: '2027-10-05',
  });
  const res = verifyCbamPassport(p, { strict: true });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('LATE_SURRENDER_PENALTY')));
});

// 25-31: Thermodynamic / Electrochemical Physics & Art. 31 / Art. 9 Economics
test('25. rejects thermodynamically impossible H2-DRI below 54.15 kg H2/t Fe', () => {
  const p = makeSigned({ h2KgPerTonneFe: 38.0 });
  const res = verifyCbamPassport(p, { strict: true });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('STOICHIOMETRY_VIOLATION')));
});

test('26. emits fossil-grid crossover warning above 350 gCO2/kWh on H2-DRI', () => {
  const p = makeSigned({ gridCarbonGco2PerKwh: 420, declaredTco2PerTonne: 1.85 });
  const res = verifyCbamPassport(p, { strict: false });
  assert.equal(res.valid, true);
  assert.ok(res.warnings.some((w) => w.includes('FOSSIL_GRID_CROSSOVER')));
});

test('27. enforces Steel MOE (Molten Oxide Electrolysis) >=2.60 MWh/t Fe floor and inert anode check', () => {
  const validMoe = makeSigned({
    route: 'steel_moe',
    installationCountryIso2: 'US',
    h2KgPerTonneFe: undefined,
    electricityMwhPerTonne: 3.1,
    gridCarbonGco2PerKwh: 40,
    inertAnodeAttested: true,
    declaredTco2PerTonne: 0.16,
  });
  assert.equal(verifyCbamPassport(validMoe, { strict: true }).valid, true);

  const lowEnergyMoe = makeSigned({
    route: 'steel_moe',
    installationCountryIso2: 'US',
    h2KgPerTonneFe: undefined,
    electricityMwhPerTonne: 1.8,
    gridCarbonGco2PerKwh: 40,
    inertAnodeAttested: true,
    declaredTco2PerTonne: 0.16,
  });
  const resLow = verifyCbamPassport(lowEnergyMoe, { strict: true });
  assert.equal(resLow.valid, false);
  assert.ok(resLow.errors.some((e) => e.includes('MOE_ENERGY_FLOOR_VIOLATION')));

  const nonInertMoe = makeSigned({
    route: 'steel_moe',
    installationCountryIso2: 'US',
    h2KgPerTonneFe: undefined,
    electricityMwhPerTonne: 3.1,
    gridCarbonGco2PerKwh: 40,
    inertAnodeAttested: false,
    declaredTco2PerTonne: 0.15,
  });
  const resAnode = verifyCbamPassport(nonInertMoe, { strict: true });
  assert.equal(resAnode.valid, false);
  assert.ok(resAnode.errors.some((e) => e.includes('MOE_CARBON_FLOOR_VIOLATION')));
});

test('28. enforces irreducible 0.526 tCO2/t clinker calcination floor on LC3-50 cement (TR origin)', () => {
  const okLc3 = makeSigned({
    cnCode: '2523',
    route: 'cement_lc3_50',
    installationCountryIso2: 'TR',
    h2KgPerTonneFe: undefined,
    clinkerRatio: 0.5,
    declaredTco2PerTonne: 0.472,
  });
  assert.equal(verifyCbamPassport(okLc3, { strict: true }).valid, true);

  const fraudLc3 = makeSigned({
    cnCode: '2523',
    route: 'cement_lc3_50',
    installationCountryIso2: 'TR',
    h2KgPerTonneFe: undefined,
    clinkerRatio: 0.5,
    declaredTco2PerTonne: 0.12,
  });
  const res = verifyCbamPassport(fraudLc3, { strict: true });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('CALCINATION_FLOOR_VIOLATION')));
});

test('29. hard-blocks unapproved Eurocode EN 206 structural biocement claims', () => {
  const p = makeSigned({
    cnCode: '2523',
    route: 'cement_structural_biocement_en206',
    installationCountryIso2: 'TR',
    h2KgPerTonneFe: undefined,
    declaredTco2PerTonne: 0.1,
  });
  const res = verifyCbamPassport(p, { strict: true });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('HARD_VETO_EUROCODE_BIOCEMENT')));
});

test('30. rejects negative gridCarbonGco2PerKwh', () => {
  const p = makeSigned({ gridCarbonGco2PerKwh: -10 });
  const res = verifyCbamPassport(p, { strict: true });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('INVALID_GRID_INTENSITY')));
});

test('31. computes Art. 31 free-allocation benchmark offset and Art. 9 origin carbon-price deduction accurately', () => {
  // 2030 phaseIn = 0.485 -> freeAllocationOffset = 1.328 * (1 - 0.485) = 0.68392
  // declaredTco2 = 1.68392 -> netChargeableSee = 1.0000
  // euaPrice = 80, originCarbonPrice = 20 -> verifiedTariff = 1.0 * (80 - 20) = 60.00 EUR/t
  const p = makeSigned({
    reportingYear: 2030,
    route: 'steel_bf_bof',
    h2KgPerTonneFe: undefined,
    declaredTco2PerTonne: 1.68392,
    euaPriceEurPerTonne: 80,
    originCarbonPricePaidEurPerTco2: 20,
    freeAllocationBenchmarkTco2PerT: 1.328,
  });
  const res = verifyCbamPassport(p, { strict: true });
  assert.equal(res.valid, true);
  assert.equal(res.cbamEconomics.netChargeableSeeTco2PerT, 1);
  assert.equal(res.cbamEconomics.originCarbonCreditEurPerTonne, 20);
  assert.equal(res.cbamEconomics.verifiedTariffEurPerTonne, 60);
  assert.equal(res.cbamEconomics.art26NonSurrenderPenaltyExposureEur, 100000);
});

// 32-34: SARIF 2.1.0, CycloneDX 1.6 CBOM & Canonicalization
test('32. formatCbamSarif emits valid OASIS SARIF 2.1.0 with all 16 rules and non-passing results', () => {
  const bad = makeSigned({ h2KgPerTonneFe: 20 });
  const res = verifyCbamPassport(bad, { strict: true });
  const sarif = formatCbamSarif(res, 'exports/bad.xml');
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.rules.length, CBAM_VERIFY_RULES.length);
  assert.ok(sarif.runs[0].results.length >= 1);
  assert.equal(sarif.runs[0].results[0].ruleId, 'CBAM-010');
});

test('33. formatCbamCycloneDxCbom emits valid CycloneDX 1.6 CBOM with RFC 4122 UUID and verified ML-DSA-87 OID', () => {
  const ok = verifyCbamPassport(makeSigned(), { strict: true });
  const cbom = formatCbamCycloneDxCbom(ok, 'passport.xml');
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  assert.match(cbom.serialNumber, /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.ok(cbom.components.some((c) => c.name === 'ML-DSA-87' && c.cryptoProperties.oid === '2.16.840.1.101.3.4.3.19'));
});

test('34. canonicalizePassport normalizes -0 to 0 and sorts nested keys deterministically', () => {
  assert.equal(canonicalizePassport({ b: -0, a: 1 }), '{"a":1,"b":0}');
  assert.equal(
    computeDualTranscriptDigest({ z: 1, a: 2 }).sha512Hex,
    computeDualTranscriptDigest({ a: 2, z: 1 }).sha512Hex,
  );
});

// 35-38: End-to-End CLI Subprocess Tests (XML, JSON, XXE, --license, --sarif, --cbom, ENOENT)
test('35. CLI selftest, rules --json, and version succeed with exit 0', () => {
  const st = runCli(['selftest']);
  assert.equal(st.status, 0);
  const parsed = JSON.parse(st.stdout);
  assert.equal(parsed.status, 'SELF_TEST_PASS');
  assert.equal(parsed.cryptographicSignatureVerified, true);
  assert.equal(parsed.xmlRoundTripVerified, true);
  assert.equal(parsed.xxeBlocked, true);
  assert.equal(parsed.forgedZeroSigRejected, true);

  assert.equal(runCli(['rules', '--json']).status, 0);
  assert.equal(runCli(['version']).status, 0);
});

test('36. CLI sample --format xml -> verify --strict, --sarif, --cbom all succeed end-to-end', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbam-cli-test-'));
  try {
    const xmlPath = path.join(tmpDir, 'passport.xml');
    const sarifPath = path.join(tmpDir, 'out.sarif');
    const cbomPath = path.join(tmpDir, 'out.cdx.json');

    assert.equal(runCli(['sample', '--format', 'xml', '--out', xmlPath]).status, 0);
    const vRes = runCli(['verify', xmlPath, '--strict']);
    assert.equal(vRes.status, 0);
    assert.equal(JSON.parse(vRes.stdout).cryptographicSignatureVerified, true);

    assert.equal(runCli(['verify', xmlPath, '--strict', '--sarif', '--out', sarifPath]).status, 0);
    assert.equal(JSON.parse(fs.readFileSync(sarifPath, 'utf8')).version, '2.1.0');

    assert.equal(runCli(['verify', xmlPath, '--strict', '--cbom', '--out', cbomPath]).status, 0);
    assert.equal(JSON.parse(fs.readFileSync(cbomPath, 'utf8')).specVersion, '1.6');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('37. CLI handles --license before AND after subcommand cleanly without positional crash', () => {
  const r1 = runCli(['--license', '/tmp/nonexistent-lic.json', 'selftest']);
  assert.equal(r1.status, 0);
  const r2 = runCli(['selftest', '--license', '/tmp/nonexistent-lic.json', '--quiet']);
  assert.equal(r2.status, 0);
});

test('38. CLI rejects XXE XML with exit 2 and missing file cleanly with exit 1 (no uncaught stack)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbam-xxe-test-'));
  try {
    const xxePath = path.join(tmpDir, 'xxe.xml');
    fs.writeFileSync(xxePath, '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY b SYSTEM "file:///etc/hosts">]><a>&b;</a>');
    const xxeRun = runCli(['verify', xxePath]);
    assert.equal(xxeRun.status, 2);
    assert.ok(JSON.parse(xxeRun.stdout).errors.some((e) => e.includes('XXE_PROHIBITED')));

    const missingRun = runCli(['verify', path.join(tmpDir, 'does-not-exist.xml')]);
    assert.equal(missingRun.status, 1);
    assert.ok(missingRun.stderr.includes('Unable to read'));
    assert.ok(!missingRun.stderr.includes('at Object.readFileSync'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
