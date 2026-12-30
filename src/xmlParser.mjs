/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Strict zero-dependency XML parser & serializer for EU CBAM Definitive Regime
 * (Reg (EU) 2023/956 & Omnibus Reg (EU) 2025/2083) declarations and passports.
 *
 * Security invariants:
 * - Hard-blocks XXE, DTD, ENTITY declarations, external SYSTEM/PUBLIC references,
 *   and custom entity expansion ("Billion Laughs") before parsing.
 * - Enforces strict well-formed balanced-tag stack parsing, nesting depth <= 32,
 *   and input size <= 10 MiB.
 */

export const MAX_CBAM_XML_BYTES = 10 * 1024 * 1024;
export const MAX_CBAM_XML_DEPTH = 32;

export class CbamXmlSecurityError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'CbamXmlSecurityError';
    this.code = code;
  }
}

export class CbamXmlSyntaxError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'CbamXmlSyntaxError';
    this.code = code;
  }
}

/**
 * Escapes all 5 XML 1.0 special characters (&, <, >, ", ').
 */
export function escapeXml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

function decodeXmlEntities(text) {
  return text.replace(/&([a-zA-Z0-9#]+);/g, (match, ent) => {
    if (ent === 'amp') return '&';
    if (ent === 'lt') return '<';
    if (ent === 'gt') return '>';
    if (ent === 'quot') return '"';
    if (ent === 'apos') return "'";
    if (ent.startsWith('#x') || ent.startsWith('#X')) {
      const cp = Number.parseInt(ent.slice(2), 16);
      if (Number.isInteger(cp) && cp >= 0x09 && cp <= 0x10ffff) return String.fromCodePoint(cp);
      throw new CbamXmlSyntaxError('INVALID_NUMERIC_ENTITY', `Invalid hex entity: ${match}`);
    }
    if (ent.startsWith('#')) {
      const cp = Number.parseInt(ent.slice(1), 10);
      if (Number.isInteger(cp) && cp >= 0x09 && cp <= 0x10ffff) return String.fromCodePoint(cp);
      throw new CbamXmlSyntaxError('INVALID_NUMERIC_ENTITY', `Invalid decimal entity: ${match}`);
    }
    throw new CbamXmlSecurityError(
      'XXE_CUSTOM_ENTITY_PROHIBITED',
      `Custom XML entity reference "${match}" is forbidden to prevent XXE / entity-expansion attacks.`,
    );
  });
}

function localNameOf(rawTagName) {
  const idx = rawTagName.indexOf(':');
  return idx === -1 ? rawTagName : rawTagName.slice(idx + 1);
}

function parseAttributes(attrText) {
  const attrs = {};
  const attrRe = /([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m;
  let consumed = 0;
  while ((m = attrRe.exec(attrText)) !== null) {
    const [, name, dq, sq] = m;
    attrs[name] = decodeXmlEntities(dq !== undefined ? dq : sq);
    consumed += m[0].length;
  }
  const leftover = attrText.replace(attrRe, '').trim();
  if (leftover.length > 0 && consumed >= 0) {
    throw new CbamXmlSyntaxError('MALFORMED_ATTRIBUTES', `Malformed XML attributes near "${leftover.slice(0, 40)}"`);
  }
  return attrs;
}

/**
 * Parses an XML string into a normalized element tree with strict XXE protection.
 * @param {string} xmlText
 */
export function parseCbamXmlDocument(xmlText) {
  if (typeof xmlText !== 'string' || xmlText.trim().length === 0) {
    throw new CbamXmlSyntaxError('EMPTY_XML', 'XML input must be a non-empty UTF-8 string.');
  }
  if (Buffer.byteLength(xmlText, 'utf8') > MAX_CBAM_XML_BYTES) {
    throw new CbamXmlSecurityError('XML_TOO_LARGE', `XML exceeds maximum allowed size (${MAX_CBAM_XML_BYTES} bytes).`);
  }
  // Strip UTF-8 BOM if present
  const src = xmlText.charCodeAt(0) === 0xfeff ? xmlText.slice(1) : xmlText;

  // Hard XXE / DTD / ENTITY veto before any tokenization
  if (/<!\s*(DOCTYPE|ENTITY)\b/i.test(src)) {
    throw new CbamXmlSecurityError(
      'XXE_PROHIBITED',
      'XML <!DOCTYPE> and <!ENTITY> declarations are strictly prohibited (XXE / Billion-Laughs protection).',
    );
  }

  const stack = [];
  let root = null;
  let pos = 0;
  const len = src.length;

  while (pos < len) {
    const lt = src.indexOf('<', pos);
    if (lt === -1) {
      const trailing = src.slice(pos).trim();
      if (trailing.length > 0) {
        if (stack.length === 0) {
          throw new CbamXmlSyntaxError('TRAILING_TEXT', 'Unexpected text outside root XML element.');
        }
        stack[stack.length - 1].text += decodeXmlEntities(src.slice(pos));
      }
      break;
    }

    if (lt > pos) {
      const rawChunk = src.slice(pos, lt);
      if (stack.length > 0) {
        stack[stack.length - 1].text += decodeXmlEntities(rawChunk);
      } else if (rawChunk.trim().length > 0) {
        throw new CbamXmlSyntaxError('LEADING_TEXT', 'Unexpected non-whitespace content before root XML element.');
      }
    }

    // Comments <!-- ... -->
    if (src.startsWith('<!--', lt)) {
      const end = src.indexOf('-->', lt + 4);
      if (end === -1) throw new CbamXmlSyntaxError('UNCLOSED_COMMENT', 'Unclosed XML comment.');
      pos = end + 3;
      continue;
    }

    // CDATA <![CDATA[ ... ]]>
    if (src.startsWith('<![CDATA[', lt)) {
      const end = src.indexOf(']]>', lt + 9);
      if (end === -1) throw new CbamXmlSyntaxError('UNCLOSED_CDATA', 'Unclosed XML CDATA section.');
      if (stack.length === 0) {
        throw new CbamXmlSyntaxError('CDATA_OUTSIDE_ROOT', 'CDATA section cannot appear outside root element.');
      }
      stack[stack.length - 1].text += src.slice(lt + 9, end);
      pos = end + 3;
      continue;
    }

    // Processing instruction <?xml ... ?>
    if (src.startsWith('<?', lt)) {
      const end = src.indexOf('?>', lt + 2);
      if (end === -1) throw new CbamXmlSyntaxError('UNCLOSED_PI', 'Unclosed XML processing instruction.');
      pos = end + 2;
      continue;
    }

    // Other <! declarations (defensive reject)
    if (src.startsWith('<!', lt)) {
      throw new CbamXmlSecurityError('UNSUPPORTED_DECLARATION', 'Unsupported XML <! declaration rejected.');
    }

    // Closing tag </Tag>
    if (src.startsWith('</', lt)) {
      const gt = src.indexOf('>', lt + 2);
      if (gt === -1) throw new CbamXmlSyntaxError('UNCLOSED_END_TAG', 'Unclosed XML closing tag.');
      const closeName = src.slice(lt + 2, gt).trim();
      if (stack.length === 0) {
        throw new CbamXmlSyntaxError('UNEXPECTED_END_TAG', `Unexpected closing tag </${closeName}>.`);
      }
      const top = stack.pop();
      if (top.rawName !== closeName) {
        throw new CbamXmlSyntaxError(
          'MISMATCHED_TAG',
          `Mismatched closing tag </${closeName}> for open element <${top.rawName}>.`,
        );
      }
      pos = gt + 1;
      continue;
    }

    // Opening or self-closing tag <Tag attr="val" ...>
    const gt = src.indexOf('>', lt + 1);
    if (gt === -1) throw new CbamXmlSyntaxError('UNCLOSED_START_TAG', 'Unclosed XML start tag.');
    let inside = src.slice(lt + 1, gt).trim();
    const selfClosing = inside.endsWith('/');
    if (selfClosing) inside = inside.slice(0, -1).trim();

    const nameMatch = inside.match(/^([A-Za-z_][\w:.-]*)(?:\s+([\s\S]*))?$/);
    if (!nameMatch) {
      throw new CbamXmlSyntaxError('INVALID_TAG_NAME', `Invalid XML tag syntax: <${inside.slice(0, 40)}>`);
    }
    const [, rawName, attrChunk = ''] = nameMatch;
    const node = {
      rawName,
      name: localNameOf(rawName),
      attrs: attrChunk.trim().length > 0 ? parseAttributes(attrChunk) : {},
      children: [],
      text: '',
    };

    if (stack.length === 0) {
      if (root !== null) {
        throw new CbamXmlSyntaxError('MULTIPLE_ROOTS', 'XML document must have exactly one root element.');
      }
      root = node;
    } else {
      if (stack.length >= MAX_CBAM_XML_DEPTH) {
        throw new CbamXmlSecurityError(
          'XML_MAX_DEPTH_EXCEEDED',
          `XML nesting depth exceeds maximum (${MAX_CBAM_XML_DEPTH}).`,
        );
      }
      stack[stack.length - 1].children.push(node);
    }

    if (!selfClosing) {
      stack.push(node);
    }
    pos = gt + 1;
  }

  if (stack.length > 0) {
    throw new CbamXmlSyntaxError('UNCLOSED_ELEMENT', `Unclosed XML element <${stack[stack.length - 1].rawName}>.`);
  }
  if (!root) {
    throw new CbamXmlSyntaxError('MISSING_ROOT', 'XML document contains no root element.');
  }
  return root;
}

function findFirstChild(node, candidateNames) {
  const lowerSet = new Set(candidateNames.map((n) => n.toLowerCase()));
  for (const ch of node.children || []) {
    if (lowerSet.has(ch.name.toLowerCase())) return ch;
  }
  return null;
}

function findAllChildren(node, candidateNames) {
  const lowerSet = new Set(candidateNames.map((n) => n.toLowerCase()));
  const out = [];
  for (const ch of node.children || []) {
    if (lowerSet.has(ch.name.toLowerCase())) out.push(ch);
  }
  return out;
}

function childText(node, candidateNames) {
  const ch = findFirstChild(node, candidateNames);
  if (!ch) return undefined;
  const t = ch.text.trim();
  return t.length > 0 ? t : undefined;
}

function childNum(node, candidateNames) {
  const t = childText(node, candidateNames);
  if (t === undefined) return undefined;
  const n = Number(t);
  return Number.isFinite(n) ? n : undefined;
}

function childBool(node, candidateNames) {
  const t = childText(node, candidateNames);
  if (t === undefined) return undefined;
  const low = t.toLowerCase();
  if (low === 'true' || low === '1') return true;
  if (low === 'false' || low === '0') return false;
  return undefined;
}

/**
 * Parses a SYZYGY CBAM XML Passport or EU DG TAXUD CBAM Declaration XML into the
 * normalized passport object accepted by `verifyCbamPassport()`.
 *
 * @param {string} xmlText
 */
export function parseCbamPassportXml(xmlText) {
  const root = parseCbamXmlDocument(xmlText);
  // Support either root = CbamEmbeddedCarbonPassport or nested <GoodsImported>/<Passport>
  const target =
    findFirstChild(root, ['CbamEmbeddedCarbonPassport', 'Passport', 'GoodsImported', 'CBAMGoods']) || root;

  const passport = {
    passportId: childText(target, ['PassportId', 'DeclarationId', 'ReportId', 'Id']) ?? root.attrs.id,
    cnCode: childText(target, ['CnCode', 'CNCode', 'CombinedNomenclatureCode']),
    route: childText(target, ['ProductionRoute', 'Route', 'ProductionProcess']),
    installationCountryIso2: childText(target, [
      'InstallationCountryIso2',
      'CountryOfOrigin',
      'OriginCountry',
      'CountryIso2',
    ]),
    reportingYear: childNum(target, ['ReportingYear', 'Year']),
    quantityTonnes: childNum(target, ['QuantityTonnes', 'NetMassTonnes', 'Quantity']),
    declaredTco2PerTonne: childNum(target, [
      'SpecificEmbeddedEmissionsTco2PerT',
      'DeclaredTco2PerTonne',
      'SpecificEmbeddedEmissions',
      'SEE',
    ]),
  };

  const optionalNums = [
    ['annualCumulativeTonnes', ['AnnualCumulativeTonnes', 'AnnualImportedTonnes']],
    ['h2KgPerTonneFe', ['H2KgPerTonneFe', 'HydrogenKgPerTonneFe']],
    ['electricityMwhPerTonne', ['ElectricityMwhPerTonne', 'MoeElectricityMwhPerTonne']],
    ['gridCarbonGco2PerKwh', ['GridCarbonIntensityGco2PerKwh', 'GridCarbonGco2PerKwh']],
    ['clinkerRatio', ['ClinkerRatio']],
    ['ccsCaptureFraction', ['CcsCaptureFraction']],
    ['euaPriceEurPerTonne', ['EuaPriceEurPerTonne', 'CbamCertificatePriceEur']],
    ['originCarbonPricePaidEurPerTco2', ['OriginCarbonPricePaidEurPerTco2', 'CarbonPricePaidEur']],
    ['freeAllocationBenchmarkTco2PerT', ['FreeAllocationBenchmarkTco2PerT', 'FreeAllocationBenchmark']],
  ];
  for (const [field, tags] of optionalNums) {
    const val = childNum(target, tags);
    if (val !== undefined) passport[field] = val;
  }

  const optionalStrings = [
    ['importerEori', ['ImporterEori', 'EoriNumber', 'DeclarantEori']],
    ['authorisedDeclarantId', ['AuthorisedDeclarantId', 'AuthorizedDeclarantId', 'CbamAccountNumber']],
    ['surrenderDateIso', ['SurrenderDateIso', 'DeclarationDeadlineIso']],
    ['certificatePurchaseDateIso', ['CertificatePurchaseDateIso']],
  ];
  for (const [field, tags] of optionalStrings) {
    const val = childText(target, tags);
    if (val !== undefined) passport[field] = val;
  }

  const inertAnode = childBool(target, ['InertAnodeAttested', 'InertAnode']);
  if (inertAnode !== undefined) passport.inertAnodeAttested = inertAnode;
  const biocement = childBool(target, ['ClaimEurocodeStructuralBiocement']);
  if (biocement !== undefined) passport.claimEurocodeStructuralBiocement = biocement;

  // Optional related-importer consignments for Reg (EU) 2025/2083 50t shell-splitting aggregation
  const relatedParent = findFirstChild(target, ['RelatedImporterConsignments', 'LinkedConsignments']);
  if (relatedParent) {
    const rows = findAllChildren(relatedParent, ['Consignment', 'RelatedConsignment', 'Item']);
    if (rows.length > 0) {
      passport.relatedImporterConsignments = rows.map((row) => ({
        importerEori: childText(row, ['ImporterEori', 'Eori']) ?? row.attrs.eori ?? '',
        beneficialOwnerId: childText(row, ['BeneficialOwnerId', 'UboId']) ?? row.attrs.uboId ?? '',
        quantityTonnes: childNum(row, ['QuantityTonnes', 'NetMassTonnes']) ?? Number(row.attrs.quantityTonnes ?? 0),
        cnCode: childText(row, ['CnCode', 'CNCode']) ?? row.attrs.cnCode ?? passport.cnCode ?? '',
      }));
    }
  }

  // Optional FIPS 204 ML-DSA-87 CryptographicAttestation element
  const attNode = findFirstChild(target, ['CryptographicAttestation', 'Attestation']);
  if (attNode) {
    const att = {
      algorithm: attNode.attrs.algorithm || childText(attNode, ['Algorithm']),
      keyId: attNode.attrs.keyId || childText(attNode, ['KeyId']),
      sha512Hex: childText(attNode, ['DualDigestSha512', 'Sha512Hex']),
      sha3_512Hex: childText(attNode, ['DualDigestSha3_512', 'Sha3_512Hex']),
      publicKeyBase64: childText(attNode, ['PublicKeyBase64', 'MlDsa87PublicKeyBase64']),
      signatureBase64: childText(attNode, ['SignatureBase64', 'MlDsa87SignatureBase64']),
    };
    if (attNode.attrs.signatureBytes) {
      att.signatureBytes = Number(attNode.attrs.signatureBytes);
    }
    for (const k of Object.keys(att)) {
      if (att[k] === undefined) delete att[k];
    }
    if (Object.keys(att).length > 0) {
      passport.attestation = att;
    }
  }

  return passport;
}

/**
 * Auto-detects JSON vs XML input (stripping BOM/whitespace) and parses cleanly.
 */
export function parseCbamInputAuto(rawText) {
  if (typeof rawText !== 'string' || rawText.trim().length === 0) {
    throw new CbamXmlSyntaxError('EMPTY_INPUT', 'CBAM input file is empty.');
  }
  const trimmed = (rawText.charCodeAt(0) === 0xfeff ? rawText.slice(1) : rawText).trim();
  if (trimmed.startsWith('<')) {
    return { format: 'xml', passport: parseCbamPassportXml(trimmed) };
  }
  if (trimmed.startsWith('{')) {
    return { format: 'json', passport: JSON.parse(trimmed) };
  }
  throw new CbamXmlSyntaxError(
    'UNSUPPORTED_FORMAT',
    'Unsupported CBAM input format: expected XML (<...>) or JSON ({...}).',
  );
}
