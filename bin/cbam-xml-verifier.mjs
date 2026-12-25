#!/usr/bin/env node
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * CLI for @syzygy-pqc/cbam-xml-verifier (€0 Forever Apache-2.0)
 */

import { readFileSync } from 'node:fs';
import {
  FIPS204_MLDSA87_SIG_BYTES,
  computeDualTranscriptDigest,
  verifyCbamPassport,
} from '../src/index.mjs';

const [, , command, fileArg] = process.argv;

function runSelfTest() {
  const sampleBody = {
    passportId: 'CBAM-NL-2030-STEGRA-001',
    cnCode: '7208',
    route: 'steel_h2_dri',
    installationCountryIso2: 'SE',
    reportingYear: 2030,
    quantityTonnes: 10000,
    h2KgPerTonneFe: 60.0,
    gridCarbonGco2PerKwh: 65,
    declaredTco2PerTonne: 0.354,
    euaPriceEurPerTonne: 80,
  };
  const digest = computeDualTranscriptDigest(sampleBody);
  const signedSample = {
    ...sampleBody,
    attestation: {
      algorithm: 'FIPS-204-ML-DSA-87',
      signatureBase64: Buffer.alloc(FIPS204_MLDSA87_SIG_BYTES, 0x42).toString('base64'),
      sha512Hex: digest.sha512Hex,
      sha3_512Hex: digest.sha3_512Hex,
    },
  };
  const res = verifyCbamPassport(signedSample);
  if (!res.valid) {
    console.error('SELF-TEST FAILED:', res.errors);
    process.exit(1);
  }
  console.log(
    JSON.stringify(
      {
        status: 'SELF_TEST_PASS',
        package: '@syzygy-pqc/cbam-xml-verifier',
        signatureBytes: FIPS204_MLDSA87_SIG_BYTES,
        savingsEurPerTonne: res.cbamEconomics.passportSavingsEurPerTonne,
      },
      null,
      2,
    ),
  );
}

if (command === 'selftest' || !command) {
  runSelfTest();
} else if (command === 'verify' && fileArg) {
  const raw = JSON.parse(readFileSync(fileArg, 'utf8'));
  const res = verifyCbamPassport(raw);
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.valid ? 0 : 1);
} else {
  console.error('Usage: cbam-xml-verifier <selftest | verify <passport.json>>');
  process.exit(2);
}
