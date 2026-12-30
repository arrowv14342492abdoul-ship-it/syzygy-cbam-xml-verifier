#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'cbam-xml-verifier', starterSkuId: 'syz-cbam-sme-starter-mo', cliffSlug: 'cbam-edip-battery-feb', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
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
