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
  const __syzJson =
    __syzArgv.includes('--json') ||
    __syzArgv.includes('--sarif') ||
    __syzArgv.includes('--cbom') ||
    __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif') || a.startsWith('--format=cbom'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({
        pkgSlug: 'cbam-xml-verifier',
        starterSkuId: 'syz-cbam-sme-starter-mo',
        cliffSlug: 'cbam-edip-battery-feb',
        quiet: __syzQuiet,
        jsonMode: __syzJson,
        exitCode: typeof code === 'number' ? code : 0,
      });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * CLI for @syzygy-pqc/cbam-xml-verifier v1.1.0 (€0 Forever Apache-2.0)
 * Supports both XML (.xml) and JSON (.json) EU CBAM passports with XXE blocking,
 * Omnibus 50t threshold & shell-splitting checks, real FIPS 204 ML-DSA-87 verification,
 * SARIF 2.1.0, and CycloneDX 1.6 CBOM output.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  CBAM_VERIFY_RULES,
  FIPS204_MLDSA87_SIG_BYTES,
  PACKAGE_NAME,
  PACKAGE_VERSION,
  createSampleValidCbamPassport,
  formatCbamCycloneDxCbom,
  formatCbamSarif,
  parseCbamInputAuto,
  renderCbamPassportXml,
  verifyCbamPassport,
  verifyCbamXml,
} from '../src/index.mjs';

const HELP_TEXT = `${PACKAGE_NAME} v${PACKAGE_VERSION}
EU CBAM Definitive Regime (Reg (EU) 2023/956 & Omnibus Reg (EU) 2025/2083) XML & FIPS 204 ML-DSA-87 Verifier

USAGE:
  cbam-xml-verifier <command> [options]

COMMANDS:
  verify <passport.xml|passport.json> [--strict] [--json|--sarif|--cbom] [--out <file>] [--license <file>] [--quiet]
      Verify an EU CBAM XML or JSON passport (auto-detected, XXE-hardened).
  selftest [--json] [--quiet]
      Run built-in end-to-end real ML-DSA-87 + XML round-trip + XXE + 50t self-test.
  sample [--format xml|json] [--out <file>]
      Emit a valid, real ML-DSA-87 signed third-country (TR) CBAM passport fixture.
  rules [--json]
      List all ${CBAM_VERIFY_RULES.length} deterministic CBAM verification rules (CBAM-001..CBAM-016).
  version | --help

EXIT CODES:
  0  CBAM compliant (PASS)
  2  CBAM non-compliant, tampered signature, XXE detected, or --strict violation
  1  CLI usage or file I/O error
`;

const BOOL_FLAGS = new Set(['strict', 'json', 'sarif', 'cbom', 'quiet', 'help', 'version']);
const VAL_FLAGS = new Set(['out', 'format', 'license', 'crl']);

function parseCliArgs(argv) {
  const flags = {};
  const positionals = [];
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok === '-h' || tok === '--help') {
      flags.help = true;
    } else if (tok === '-V' || tok === '--version') {
      flags.version = true;
    } else if (tok.startsWith('--')) {
      const eq = tok.indexOf('=');
      const key = eq !== -1 ? tok.slice(2, eq) : tok.slice(2);
      if (BOOL_FLAGS.has(key)) {
        flags[key] = eq !== -1 ? ['true', '1'].includes(tok.slice(eq + 1).toLowerCase()) : true;
      } else if (VAL_FLAGS.has(key)) {
        if (eq !== -1) {
          flags[key] = tok.slice(eq + 1);
        } else {
          const next = argv[i + 1];
          if (next === undefined || next.startsWith('-')) {
            return { error: `Flag --${key} requires a value.` };
          }
          flags[key] = next;
          i += 1;
        }
      } else {
        return { error: `Unknown option: --${key}` };
      }
    } else {
      positionals.push(tok);
    }
  }
  return { flags, positionals, error: null };
}

function writeOut(content, outPath) {
  const text = content.endsWith('\n') ? content : `${content}\n`;
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, text, 'utf8');
    return resolved;
  }
  process.stdout.write(text);
  return null;
}

function runSelfTest(flags) {
  const signedSample = createSampleValidCbamPassport();
  const jsonRes = verifyCbamPassport(signedSample, { strict: true });
  const xmlStr = renderCbamPassportXml(signedSample, jsonRes.digest);
  const xmlRes = verifyCbamXml(xmlStr, { strict: true });
  const xxeRes = verifyCbamXml('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><CbamEmbeddedCarbonPassport><PassportId>&xxe;</PassportId></CbamEmbeddedCarbonPassport>');
  const zeroSigRes = verifyCbamPassport(
    {
      ...signedSample,
      attestation: {
        ...signedSample.attestation,
        signatureBase64: Buffer.alloc(FIPS204_MLDSA87_SIG_BYTES, 0x00).toString('base64'),
      },
    },
    { strict: true },
  );

  const ok =
    jsonRes.valid &&
    jsonRes.cryptographicSignatureVerified &&
    xmlRes.valid &&
    xmlRes.cryptographicSignatureVerified &&
    !xxeRes.valid &&
    !zeroSigRes.valid;

  const summary = {
    status: ok ? 'SELF_TEST_PASS' : 'SELF_TEST_FAIL',
    package: PACKAGE_NAME,
    version: PACKAGE_VERSION,
    signatureAlgorithm: 'FIPS-204-ML-DSA-87',
    signatureBytes: FIPS204_MLDSA87_SIG_BYTES,
    cryptographicSignatureVerified: xmlRes.cryptographicSignatureVerified,
    xmlRoundTripVerified: xmlRes.valid,
    xxeBlocked: !xxeRes.valid,
    forgedZeroSigRejected: !zeroSigRes.valid,
    savingsEurPerTonne: jsonRes.cbamEconomics?.passportSavingsEurPerTonne ?? 0,
  };
  writeOut(JSON.stringify(summary, null, 2), flags.out);
  return ok ? 0 : 2;
}

function main() {
  const parsed = parseCliArgs(process.argv.slice(2));
  if (parsed.error) {
    process.stderr.write(`Error: ${parsed.error}\n`);
    return 1;
  }
  const { flags, positionals } = parsed;
  if (flags.help) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }
  if (flags.version) {
    process.stdout.write(`${PACKAGE_NAME} v${PACKAGE_VERSION}\n`);
    return 0;
  }

  const command = positionals[0] || 'selftest';
  if (command === 'version') {
    process.stdout.write(`${PACKAGE_NAME} v${PACKAGE_VERSION}\n`);
    return 0;
  }
  if (command === 'selftest' || command === 'self-test') {
    return runSelfTest(flags);
  }
  if (command === 'rules') {
    if (flags.json || flags.format === 'json') {
      writeOut(JSON.stringify({ totalRules: CBAM_VERIFY_RULES.length, rules: CBAM_VERIFY_RULES }, null, 2), flags.out);
    } else {
      const lines = CBAM_VERIFY_RULES.map((r) => `${r.id} [${r.severity.padEnd(8)}] ${r.title} (${r.basis})`);
      writeOut(lines.join('\n'), flags.out);
    }
    return 0;
  }
  if (command === 'sample') {
    const sample = createSampleValidCbamPassport();
    const fmt = (flags.format || 'xml').toLowerCase();
    if (fmt === 'xml') {
      const res = verifyCbamPassport(sample, { strict: true });
      writeOut(renderCbamPassportXml(sample, res.digest), flags.out);
    } else if (fmt === 'json') {
      writeOut(JSON.stringify(sample, null, 2), flags.out);
    } else {
      process.stderr.write(`Error: Unsupported sample format "${fmt}". Expected xml or json.\n`);
      return 1;
    }
    return 0;
  }
  if (command === 'verify') {
    const fileArg = positionals[1];
    if (!fileArg) {
      process.stderr.write('Error: Missing passport file path. Usage: cbam-xml-verifier verify <passport.xml|passport.json>\n');
      return 1;
    }
    let rawText;
    try {
      rawText = fs.readFileSync(fileArg, 'utf8');
    } catch (err) {
      process.stderr.write(`Error: Unable to read "${fileArg}": ${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }

    let res;
    try {
      const detected = parseCbamInputAuto(rawText);
      res = verifyCbamPassport(detected.passport, { strict: Boolean(flags.strict) });
    } catch (err) {
      const code = err?.code || 'PARSE_ERROR';
      const msg = err instanceof Error ? err.message : String(err);
      res = {
        valid: false,
        verdict: 'CBAM_NON_COMPLIANT_REJECTED',
        sector: null,
        cryptographicSignatureVerified: false,
        errors: [`[CBAM-INPUT] ${code}: ${msg}`],
        warnings: [],
        findings: [{ ruleId: 'CBAM-001', status: 'FAIL', message: `${code}: ${msg}` }],
        digest: null,
        omnibus50t: null,
        cbamEconomics: null,
        xmlPreview: null,
      };
    }

    const fmt = flags.sarif || flags.format === 'sarif'
      ? 'sarif'
      : flags.cbom || flags.format === 'cbom'
        ? 'cbom'
        : 'json';

    const payload =
      fmt === 'sarif'
        ? JSON.stringify(formatCbamSarif(res, fileArg), null, 2)
        : fmt === 'cbom'
          ? JSON.stringify(formatCbamCycloneDxCbom(res, fileArg), null, 2)
          : JSON.stringify(res, null, 2);

    writeOut(payload, flags.out);
    if (!res.valid) return 2;
    if (flags.strict && res.warnings.length > 0) return 2;
    return 0;
  }

  process.stderr.write(`Error: Unknown command "${command}". Run \`cbam-xml-verifier --help\` for usage.\n`);
  return 1;
}

process.exitCode = main();
