/**
 * Pre-Model PII Governance Gateway for Web-Standard Edge Runtimes (zero dependencies).
 *
 * Implements statutory checksum validators (GB 11643-1999 CN ID, ISO/IEC 7812 Luhn bank
 * card, ISO 13616 IBAN Mod-97, Japanese 12-digit MyNumber Mod-11, Taiwan National ID Mod-10
 * & UBN, German 11-digit Steuer-ID ISO/IEC 7064 Mod 11,10 & USt-IdNr, US SSN, multilingual
 * phones), normalization, ASR spoken-digit folding, BOM/SKU/pallet hard-negative suppression,
 * deterministic typed vault tokens ([PII_<TYPE>_01]), and 3-tier role-scoped restoration.
 */

export const PII_ROLES = Object.freeze({
  ADMIN_COMPLIANCE: "ADMIN_COMPLIANCE",
  REGIONAL_MANAGER: "REGIONAL_MANAGER",
  FRONTLINE_AGENT: "FRONTLINE_AGENT",
});

const VALID_CN_PROVINCES = new Set([
  "11", "12", "13", "14", "15",
  "21", "22", "23",
  "31", "32", "33", "34", "35", "36", "37",
  "41", "42", "43", "44", "45", "46",
  "50", "51", "52", "53", "54",
  "61", "62", "63", "64", "65",
  "71", "81", "82",
]);

const GB11643_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const GB11643_CHECK_MAP = ["1", "0", "X", "9", "8", "7", "6", "5", "4", "3", "2"];
const JA_MYNUMBER_WEIGHTS = [6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2];
const TW_UBN_WEIGHTS = [1, 2, 1, 2, 1, 2, 4, 1];

const TW_ID_LETTER_MAP = Object.freeze({
  A: 10, B: 11, C: 12, D: 13, E: 14, F: 15, G: 16, H: 17,
  I: 34, J: 18, K: 19, L: 20, M: 21, N: 22, O: 35, P: 23,
  Q: 24, R: 25, S: 26, T: 27, U: 28, V: 29, W: 32, X: 30,
  Y: 31, Z: 33,
});

const ZERO_WIDTH_CODEPOINTS = new Set([
  // Zero-width & soft-hyphen invisibles
  0x200b, 0x200c, 0x200d, 0xfeff, 0x2060, 0x00ad,
  // Unicode BiDi directional control characters (LRM/RLM/ALM, overrides, isolates)
  0x200e, 0x200f, 0x061c,
  0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
  0x2066, 0x2067, 0x2068, 0x2069,
]);
const DASH_CODEPOINTS = new Set([
  0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2212, 0xfe58, 0xfe63,
]);

// Cyrillic and Greek single-character confusable skeleton map (UTS #39 subset).
const CONFUSABLE_HOMOGLYPHS = Object.freeze({
  // Cyrillic uppercase
  "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E", "\u0404": "E",
  "\u041d": "H", "\u0406": "I", "\u0408": "J", "\u041a": "K", "\u041c": "M",
  "\u041e": "O", "\u0420": "P", "\u0405": "S", "\u0422": "T", "\u0425": "X",
  "\u04ae": "Y",
  // Cyrillic lowercase
  "\u0430": "a", "\u0441": "c", "\u0435": "e", "\u0456": "i", "\u0458": "j",
  "\u043a": "k", "\u043c": "m", "\u043e": "o", "\u0440": "p", "\u0455": "s",
  "\u0442": "t", "\u0445": "x", "\u0443": "y",
  // Greek uppercase & lowercase
  "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
  "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
  "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
  "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p", "\u03c5": "u",
  "\u03c7": "x",
});

export const BENIGN_TECHNICAL_JSON_KEYS = new Set([
  "asset_tag", "barcode", "batch_id", "batch_no", "batch_number",
  "batch_timestamp", "bom_code", "bom_id", "calibration_id", "carton_id",
  "container_no", "crate_id", "device_serial", "device_sn",
  "firmware_semver", "firmware_version", "internal_ip", "invoice_batch",
  "job_id", "lot_no", "material_code", "model_no", "order_id", "order_no",
  "pallet_code", "pallet_id", "pallet_no", "panel_spec", "part_no",
  "po_number", "product_code", "quantity", "region_id", "scene",
  "serial_code", "serial_no", "shipment_id", "sku", "sku_code", "status",
  "store_code", "store_id", "telemetry_type", "ticket_id", "tracking_no",
  "warehouse_code", "warehouse_zone", "waybill_no",
]);

const HIGH_SENSITIVITY_TYPES = new Set([
  "CN_ID", "BANK_CARD", "IBAN", "JA_MYNUMBER", "TW_NATIONAL_ID",
  "TW_UBN", "DE_STEUER_ID", "DE_UST_IDNR", "US_SSN",
]);

const NEGATIVE_PROXIMITY_RE =
  /(?:\b(?:pallet|crate|bom|sku|tracking|waybill|shipment|carton|container|barcode|serial|batch|lot|part\s*no|part#|warehouse|inventory|partition|scheduler|job\s+batch|firmware|telemetry|device|model|sn-|inv-|cab-)\b|\u6258\u76d8|\u8d27\u7bb1|\u7269\u6599|\u8fd0\u5355|\u7269\u6d41|\u6279\u6b21|\u5e8f\u5217\u53f7|\u8d27\u53f7|\u7bb1\u53f7)/i;

const POSITIVE_PII_CUE_RE =
  /(?:\b(?:card|bank|account|settlement|iban|ssn|tax\s*id|steuer|mynumber|my\s*number|national\s*id|id\s*card|passport|phone|mobile|tel|contact|callback|cell|notify|social\s*security|ubn|ust-idnr|vat)\b|\u8eab\u4efd\u8bc1|\u8bc1\u4ef6|\u94f6\u884c\u5361|\u5361\u53f7|\u624b\u673a|\u7535\u8bdd|\u8054\u7cfb|\u53f7\u7801|\u7a0e\u53f7|\u30de\u30a4\u30ca\u30f3\u30d0\u30fc|\u500b\u4eba\u756a\u53f7|\u8eab\u5206\u8b49|\u7d71\u4e00\u7de8\u865f)/i;

// Leading \b ensures "SSN: " never matches "SN: ", and direct-prefix matching prevents
// loose proximity-camouflage bypasses like "SKU-001 13812345678" or "near pallet tag <PII>".
const BOM_SKU_PREFIX_RE =
  /(?:\b(?:BOM|SKU|PALLET|CRATE|LOT|BATCH|SN|BARCODE|WAYBILL|TRACKING|PART|CAB|INV|SERIAL|ASSET|EPOCH|TIMESTAMP)(?:\s+(?:ID|NO|NO\.|NUM|NUMBER|CODE|LABEL|LOT|BATCH))?[-_:#\s]+$|(?:\u6258\u76d8|\u8d27\u7bb1|\u7269\u6599|\u8fd0\u5355|\u7269\u6d41|\u6279\u6b21|\u5e8f\u5217\u53f7|\u8d27\u53f7|\u7bb1\u53f7|\u5355\u53f7|\u8d44\u4ea7)(?:\u7f16\u53f7|\u5355\u53f7|\u4f5c\u4e1a|\u53f7)?[\s:\uff1a#-]*$)/i;

const ZH_SPOKEN_MAP = Object.freeze({
  "\u96f6": "0", "\u3007": "0", "\u6d1e": "0",
  "\u4e00": "1", "\u5e7a": "1", "\u58f9": "1",
  "\u4e8c": "2", "\u4e24": "2", "\u8d30": "2",
  "\u4e09": "3", "\u53c1": "3",
  "\u56db": "4", "\u8086": "4",
  "\u4e94": "5", "\u4f0d": "5",
  "\u516d": "6", "\u9646": "6",
  "\u4e03": "7", "\u62d0": "7", "\u67d2": "7",
  "\u516b": "8", "\u634c": "8",
  "\u4e5d": "9", "\u52fe": "9", "\u7396": "9",
});

const ZH_SPOKEN_RUN_RE =
  /[\u96f6\u3007\u6d1e\u4e00\u5e7a\u58f9\u4e8c\u4e24\u8d30\u4e09\u53c1\u56db\u8086\u4e94\u4f0d\u516d\u9646\u4e03\u62d0\u67d2\u516b\u634c\u4e5d\u52fe\u7396](?:[\s-]*[\u96f6\u3007\u6d1e\u4e00\u5e7a\u58f9\u4e8c\u4e24\u8d30\u4e09\u53c1\u56db\u8086\u4e94\u4f0d\u516d\u9646\u4e03\u62d0\u67d2\u516b\u634c\u4e5d\u52fe\u7396]){10,18}(?:[\s-]*[Xx])?/g;

const EN_DE_SPOKEN_MAP = Object.freeze({
  zero: "0", oh: "0", one: "1", two: "2", three: "3", four: "4",
  five: "5", six: "6", seven: "7", eight: "8", nine: "9",
  null: "0", eins: "1", ein: "1", zwei: "2", zwo: "2", drei: "3",
  vier: "4", fuenf: "5", funf: "5", "f\u00fcnf": "5", sechs: "6", sieben: "7", acht: "8", neun: "9",
});

const EN_DE_SPOKEN_RUN_RE =
  /\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine|null|eins|ein|zwei|zwo|drei|vier|fuenf|funf|f\u00fcnf|sechs|sieben|acht|neun)(?:[\s,-]+(?:zero|oh|one|two|three|four|five|six|seven|eight|nine|null|eins|ein|zwei|zwo|drei|vier|fuenf|funf|f\u00fcnf|sechs|sieben|acht|neun)){8,19}\b/gi;

const VAULT_TOKEN_RE = /\[PII_([A-Z0-9_]+)_(\d{2,})\]/g;

// ============================================================================
// Normalization & ASR Spoken-Digit Folding
// ============================================================================

function isCombiningDiacritic(code) {
  return (
    (code >= 0x0300 && code <= 0x036f) ||
    (code >= 0x1ab0 && code <= 0x1aff) ||
    (code >= 0x1dc0 && code <= 0x1dff) ||
    (code >= 0x20d0 && code <= 0x20ff) ||
    (code >= 0xfe20 && code <= 0xfe2f)
  );
}

function foldAltDigit(code) {
  if (code >= 0x0660 && code <= 0x0669) return String.fromCharCode(48 + (code - 0x0660));
  if (code >= 0x06f0 && code <= 0x06f9) return String.fromCharCode(48 + (code - 0x06f0));
  if (code >= 0x0966 && code <= 0x096f) return String.fromCharCode(48 + (code - 0x0966));
  if (code >= 0x09e6 && code <= 0x09ef) return String.fromCharCode(48 + (code - 0x09e6));
  if (code >= 0x0e50 && code <= 0x0e59) return String.fromCharCode(48 + (code - 0x0e50));
  if (code === 0x24ea || code === 0x24ff) return "0";
  if (code >= 0x2460 && code <= 0x2468) return String.fromCharCode(49 + (code - 0x2460));
  if (code >= 0x2776 && code <= 0x277e) return String.fromCharCode(49 + (code - 0x2776));
  if (code >= 0x2780 && code <= 0x2788) return String.fromCharCode(49 + (code - 0x2780));
  if (code >= 0x278a && code <= 0x2792) return String.fromCharCode(49 + (code - 0x278a));
  if (code >= 0x1d7ce && code <= 0x1d7ff) return String.fromCharCode(48 + ((code - 0x1d7ce) % 10));
  return null;
}

function isTokenCharForHomoglyph(ch) {
  const c = ch.charCodeAt(0);
  return (
    (c >= 0x30 && c <= 0x39) ||
    (c >= 0x41 && c <= 0x5a) ||
    (c >= 0x61 && c <= 0x7a) ||
    ch === "@" ||
    ch === "." ||
    ch === "_" ||
    ch === "-" ||
    CONFUSABLE_HOMOGLYPHS[ch] !== undefined
  );
}

function foldMixedScriptHomoglyphs(text) {
  const chars = [...text];
  const n = chars.length;
  let i = 0;
  while (i < n) {
    if (!isTokenCharForHomoglyph(chars[i])) {
      i++;
      continue;
    }
    const start = i;
    let hasConfusable = false;
    let hasAsciiAlnum = false;
    while (i < n && isTokenCharForHomoglyph(chars[i])) {
      const ch = chars[i];
      if (CONFUSABLE_HOMOGLYPHS[ch] !== undefined) {
        hasConfusable = true;
      } else {
        const oc = ch.charCodeAt(0);
        if ((oc >= 0x30 && oc <= 0x39) || (oc >= 0x41 && oc <= 0x5a) || (oc >= 0x61 && oc <= 0x7a) || ch === "@") {
          hasAsciiAlnum = true;
        }
      }
      i++;
    }
    if (hasConfusable && hasAsciiAlnum) {
      for (let k = start; k < i; k++) {
        const mapped = CONFUSABLE_HOMOGLYPHS[chars[k]];
        if (mapped !== undefined) chars[k] = mapped;
      }
    }
  }
  return chars.join("");
}

export function normalizeText(text) {
  if (typeof text !== "string" || text.length === 0) {
    return "";
  }
  let hasNonAscii = false;
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) > 0x7f) {
      hasNonAscii = true;
      break;
    }
  }
  if (!hasNonAscii) {
    return text;
  }
  const nfd = text.normalize("NFD");
  let out = "";
  let hasConfusable = false;
  for (const ch of nfd) {
    const code = ch.codePointAt(0);
    if (ZERO_WIDTH_CODEPOINTS.has(code) || isCombiningDiacritic(code)) {
      continue;
    }
    if (code >= 0xff01 && code <= 0xff5e) {
      out += String.fromCharCode(code - 0xfee0);
    } else if (code === 0x3000) {
      out += " ";
    } else if (DASH_CODEPOINTS.has(code)) {
      out += "-";
    } else {
      const alt = foldAltDigit(code);
      if (alt !== null) {
        out += alt;
      } else {
        if (CONFUSABLE_HOMOGLYPHS[ch] !== undefined) hasConfusable = true;
        out += ch;
      }
    }
  }
  const recomposed = out.normalize("NFC");
  return hasConfusable ? foldMixedScriptHomoglyphs(recomposed) : recomposed;
}

export function foldSpokenDigits(text) {
  const normalized = normalizeText(text);
  const afterZh = normalized.replace(ZH_SPOKEN_RUN_RE, (run) => {
    let digits = "";
    for (const ch of run) {
      if (ZH_SPOKEN_MAP[ch] !== undefined) {
        digits += ZH_SPOKEN_MAP[ch];
      } else if (ch === "X" || ch === "x") {
        digits += "X";
      }
    }
    return digits;
  });
  return afterZh.replace(EN_DE_SPOKEN_RUN_RE, (run) => {
    const words = run.toLowerCase().split(/[\s,-]+/);
    return words.map((w) => EN_DE_SPOKEN_MAP[w] ?? "").join("");
  });
}

// ============================================================================
// Statutory Checksum Validators
// ============================================================================

export function computeCnIdCheckDigit(body17) {
  if (typeof body17 !== "string" || !/^\d{17}$/.test(body17)) {
    throw new Error("Invalid 17-digit CN ID body");
  }
  let total = 0;
  for (let i = 0; i < 17; i++) {
    total += (body17.charCodeAt(i) - 48) * GB11643_WEIGHTS[i];
  }
  return GB11643_CHECK_MAP[total % 11];
}

export function isValidCnId(raw) {
  const clean = normalizeText(raw).replace(/[\s-]/g, "").toUpperCase();
  if (!/^\d{17}[\dX]$/.test(clean)) {
    return false;
  }
  if (!VALID_CN_PROVINCES.has(clean.slice(0, 2))) {
    return false;
  }
  const year = Number(clean.slice(6, 10));
  const month = Number(clean.slice(10, 12));
  const day = Number(clean.slice(12, 14));
  if (year < 1900 || year > 2026 || month < 1 || month > 12 || day < 1 || day > 31) {
    return false;
  }
  const dt = new Date(Date.UTC(year, month - 1, day));
  if (
    dt.getUTCFullYear() !== year ||
    dt.getUTCMonth() !== month - 1 ||
    dt.getUTCDate() !== day
  ) {
    return false;
  }
  return computeCnIdCheckDigit(clean.slice(0, 17)) === clean[17];
}

export function computeLuhnCheckDigit(payloadDigits) {
  if (typeof payloadDigits !== "string" || !/^\d+$/.test(payloadDigits)) {
    throw new Error("Invalid Luhn payload");
  }
  let total = 0;
  let shouldDouble = true;
  for (let i = payloadDigits.length - 1; i >= 0; i--) {
    let digit = payloadDigits.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    total += digit;
    shouldDouble = !shouldDouble;
  }
  return String((10 - (total % 10)) % 10);
}

export function isValidBankCard(raw) {
  const clean = normalizeText(raw).replace(/[\s-]/g, "");
  if (!/^\d{16,19}$/.test(clean)) {
    return false;
  }
  const knownIin =
    clean.startsWith("62") ||
    clean.startsWith("4") ||
    /^5[1-5]/.test(clean) ||
    /^2(?:22[1-9]|2[3-9]\d|[3-6]\d\d|7[01]\d|720)/.test(clean) ||
    /^3[47]/.test(clean);
  if (!knownIin) {
    return false;
  }
  let total = 0;
  let shouldDouble = false;
  for (let i = clean.length - 1; i >= 0; i--) {
    let digit = clean.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    total += digit;
    shouldDouble = !shouldDouble;
  }
  return total % 10 === 0;
}

export function isValidIban(raw) {
  const clean = normalizeText(raw).replace(/[\s-]/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) {
    return false;
  }
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    if (code >= 65 && code <= 90) {
      const val = code - 55;
      remainder = (remainder * 10 + Math.floor(val / 10)) % 97;
      remainder = (remainder * 10 + (val % 10)) % 97;
    } else {
      remainder = (remainder * 10 + (code - 48)) % 97;
    }
  }
  return remainder === 1;
}

export function buildValidIban(countryCode, bban) {
  const cc = countryCode.toUpperCase();
  const body = bban.toUpperCase();
  const base = `${body}${cc}00`;
  let remainder = 0;
  for (let i = 0; i < base.length; i++) {
    const code = base.charCodeAt(i);
    if (code >= 65 && code <= 90) {
      const val = code - 55;
      remainder = (remainder * 10 + Math.floor(val / 10)) % 97;
      remainder = (remainder * 10 + (val % 10)) % 97;
    } else {
      remainder = (remainder * 10 + (code - 48)) % 97;
    }
  }
  const check = String(98 - remainder).padStart(2, "0");
  return `${cc}${check}${body}`;
}

export function computeJaMyNumberCheckDigit(body11) {
  if (typeof body11 !== "string" || !/^\d{11}$/.test(body11)) {
    throw new Error("Invalid 11-digit JP MyNumber body");
  }
  let total = 0;
  for (let i = 0; i < 11; i++) {
    total += (body11.charCodeAt(i) - 48) * JA_MYNUMBER_WEIGHTS[i];
  }
  const rem = total % 11;
  return String(rem <= 1 ? 0 : 11 - rem);
}

export function isValidJaMyNumber(raw) {
  const clean = normalizeText(raw).replace(/[\s-]/g, "");
  if (!/^\d{12}$/.test(clean)) {
    return false;
  }
  if (new Set(clean).size === 1) {
    return false;
  }
  return computeJaMyNumberCheckDigit(clean.slice(0, 11)) === clean[11];
}

export function computeTwNationalIdCheckDigit(prefix9) {
  const clean = normalizeText(prefix9).replace(/[\s-]/g, "").toUpperCase();
  if (!/^[A-Z][1289]\d{7}$/.test(clean)) {
    throw new Error("Invalid 9-char TW National ID prefix");
  }
  const letterCode = TW_ID_LETTER_MAP[clean[0]];
  const x1 = Math.floor(letterCode / 10);
  const x2 = letterCode % 10;
  const weights = [8, 7, 6, 5, 4, 3, 2, 1];
  let total = x1 + x2 * 9;
  for (let i = 0; i < 8; i++) {
    total += (clean.charCodeAt(i + 1) - 48) * weights[i];
  }
  return String((10 - (total % 10)) % 10);
}

export function isValidTwNationalId(raw) {
  const clean = normalizeText(raw).replace(/[\s-]/g, "").toUpperCase();
  if (!/^[A-Z][1289]\d{8}$/.test(clean)) {
    return false;
  }
  return computeTwNationalIdCheckDigit(clean.slice(0, 9)) === clean[9];
}

export function isValidTwUbn(raw) {
  const clean = normalizeText(raw).replace(/[\s-]/g, "");
  if (!/^\d{8}$/.test(clean) || clean === "00000000") {
    return false;
  }
  let total = 0;
  for (let i = 0; i < 8; i++) {
    const prod = (clean.charCodeAt(i) - 48) * TW_UBN_WEIGHTS[i];
    total += Math.floor(prod / 10) + (prod % 10);
  }
  if (total % 10 === 0) {
    return true;
  }
  return clean[6] === "7" && (total + 1) % 10 === 0;
}

export function computeIso7064Mod1110(digits) {
  if (typeof digits !== "string" || !/^\d+$/.test(digits)) {
    throw new Error("Invalid ISO 7064 Mod 11,10 payload");
  }
  let product = 10;
  for (let i = 0; i < digits.length; i++) {
    let total = (digits.charCodeAt(i) - 48 + product) % 10;
    if (total === 0) total = 10;
    product = (2 * total) % 11;
  }
  const check = 11 - product;
  return String(check === 10 ? 0 : check);
}

export function isValidDeSteuerId(raw) {
  const clean = normalizeText(raw).replace(/[\s-]/g, "");
  if (!/^\d{11}$/.test(clean) || clean[0] === "0") {
    return false;
  }
  const body10 = clean.slice(0, 10);
  if (/(\d)\1\1/.test(body10)) {
    return false;
  }
  const freq = new Array(10).fill(0);
  for (let i = 0; i < 10; i++) {
    freq[body10.charCodeAt(i) - 48]++;
  }
  let countZero = 0;
  let countTwo = 0;
  let countThree = 0;
  for (const f of freq) {
    if (f === 0) countZero++;
    else if (f === 2) countTwo++;
    else if (f === 3) countThree++;
    else if (f > 3) return false;
  }
  const validFreq =
    (countTwo === 1 && countThree === 0 && countZero === 1) ||
    (countThree === 1 && countTwo === 0 && countZero === 2);
  if (!validFreq) {
    return false;
  }
  return computeIso7064Mod1110(body10) === clean[10];
}

export function isValidDeUstIdNr(raw) {
  const clean = normalizeText(raw).replace(/[\s-]/g, "").toUpperCase();
  if (!/^DE[1-9]\d{8}$/.test(clean)) {
    return false;
  }
  const digits = clean.slice(2);
  return computeIso7064Mod1110(digits.slice(0, 8)) === digits[8];
}

export function isValidUsSsn(raw) {
  const clean = normalizeText(raw).trim();
  const m = /^(\d{3})-(\d{2})-(\d{4})$/.exec(clean);
  if (!m) return false;
  const area = Number(m[1]);
  const group = Number(m[2]);
  const serial = Number(m[3]);
  if (area === 0 || area === 666 || area >= 900) return false;
  return group !== 0 && serial !== 0;
}

export function isValidCnMobile(raw) {
  const clean = normalizeText(raw).replace(/[\s-]/g, "");
  const stripped = clean.replace(/^\+?86/, "");
  return /^1[3-9]\d{9}$/.test(stripped);
}

export function isValidJaMobile(raw) {
  const clean = normalizeText(raw).replace(/[\s()-]/g, "");
  let stripped = clean;
  if (clean.startsWith("+81")) stripped = "0" + clean.slice(3);
  else if (clean.startsWith("81") && clean.length === 12) stripped = "0" + clean.slice(2);
  return /^0[789]0\d{8}$/.test(stripped);
}

export function isValidTwMobile(raw) {
  const clean = normalizeText(raw).replace(/[\s()-]/g, "");
  let stripped = clean;
  if (clean.startsWith("+886")) stripped = "0" + clean.slice(4);
  else if (clean.startsWith("886") && clean.length === 12) stripped = "0" + clean.slice(3);
  return /^09\d{8}$/.test(stripped);
}

export function isValidDePhone(raw) {
  const clean = normalizeText(raw).replace(/[\s()./-]/g, "");
  return /^(?:\+49|0049)0?[1-9]\d{8,11}$/.test(clean);
}

// ============================================================================
// Candidate Detectors & Vault Gateway
// ============================================================================

const DETECTORS = [
  {
    type: "IBAN",
    priority: 100,
    re: /(?<![A-Za-z0-9-])[A-Z]{2}\d{2}(?:[A-Z0-9]{11,30}|(?:[\s-][A-Z0-9]{4}){2,7}(?:[\s-][A-Z0-9]{1,4})?)(?![A-Za-z0-9-])/g,
    validate: isValidIban,
  },
  {
    type: "CN_ID",
    priority: 96,
    re: /(?<![A-Za-z0-9-])\d{6}[\s-]?\d{8}[\s-]?\d{3}[\dXx](?![A-Za-z0-9-])/g,
    validate: isValidCnId,
  },
  {
    type: "BANK_CARD",
    priority: 92,
    re: /(?<![A-Za-z0-9-])(?:\d[\s-]?){15,18}\d(?![A-Za-z0-9-])/g,
    validate: isValidBankCard,
  },
  {
    type: "US_SSN",
    priority: 88,
    re: /(?<![A-Za-z0-9-])\d{3}-\d{2}-\d{4}(?![A-Za-z0-9-])/g,
    validate: isValidUsSsn,
  },
  {
    type: "DE_UST_IDNR",
    priority: 86,
    re: /(?<![A-Za-z0-9-])DE[\s-]?[1-9]\d{8}(?![A-Za-z0-9-])/g,
    validate: isValidDeUstIdNr,
  },
  {
    type: "TW_NATIONAL_ID",
    priority: 85,
    re: /(?<![A-Za-z0-9-])[A-Z][1289]\d{8}(?![A-Za-z0-9-])/g,
    validate: isValidTwNationalId,
  },
  {
    type: "JA_MYNUMBER",
    priority: 82,
    re: /(?<![A-Za-z0-9-])\d{4}[\s-]?\d{4}[\s-]?\d{4}(?![A-Za-z0-9-])/g,
    validate: isValidJaMyNumber,
  },
  {
    type: "DE_STEUER_ID",
    priority: 80,
    re: /(?<![A-Za-z0-9-])[1-9]\d{1}(?:[\s-]?\d{3}){3}(?![A-Za-z0-9-])/g,
    validate: isValidDeSteuerId,
  },
  {
    type: "CN_PHONE",
    priority: 70,
    re: /(?<![A-Za-z0-9-])(?:\+?86[\s-]?)?1[3-9]\d[\s-]?\d{4}[\s-]?\d{4}(?![A-Za-z0-9-])/g,
    validate: isValidCnMobile,
  },
  {
    type: "JA_MOBILE",
    priority: 68,
    re: /(?<![A-Za-z0-9-])(?:\+81[\s-]?[789]0|0[789]0)[\s-]?\d{4}[\s-]?\d{4}(?![A-Za-z0-9-])/g,
    validate: isValidJaMobile,
  },
  {
    type: "TW_MOBILE",
    priority: 66,
    re: /(?<![A-Za-z0-9-])(?:\+886[\s-]?9|09)\d{2}[\s-]?\d{3}[\s-]?\d{3}(?![A-Za-z0-9-])/g,
    validate: isValidTwMobile,
  },
  {
    type: "DE_PHONE",
    priority: 64,
    re: /(?<![A-Za-z0-9-])(?:\+49|0049)[\s-]?0?[1-9]\d{1,4}[\s./-]?\d{3,8}(?![A-Za-z0-9-])/g,
    validate: isValidDePhone,
  },
];

function canonicalize(entityType, raw) {
  const norm = normalizeText(raw).trim();
  if (["CN_ID", "IBAN", "TW_NATIONAL_ID", "DE_UST_IDNR"].includes(entityType)) {
    return norm.replace(/[\s-]/g, "").toUpperCase();
  }
  if (["BANK_CARD", "JA_MYNUMBER", "DE_STEUER_ID", "TW_UBN"].includes(entityType)) {
    return norm.replace(/[\s-]/g, "");
  }
  if (entityType === "CN_PHONE") {
    return norm.replace(/[\s-]/g, "").replace(/^\+?86/, "");
  }
  if (entityType === "JA_MOBILE") {
    const c = norm.replace(/[\s()-]/g, "");
    return c.startsWith("+81") ? "0" + c.slice(3) : c;
  }
  if (entityType === "TW_MOBILE") {
    const c = norm.replace(/[\s()-]/g, "");
    return c.startsWith("+886") ? "0" + c.slice(4) : c;
  }
  return norm;
}

function isSuppressedHardNegative(text, cand) {
  const immediatePrefix = text.slice(Math.max(0, cand.start - 32), cand.start);
  return BOM_SKU_PREFIX_RE.test(immediatePrefix);
}

function maskPartially(entityType, canonical) {
  const len = canonical.length;
  if (len <= 4) return "****";
  if (entityType === "CN_PHONE" && len === 11) {
    return `${canonical.slice(0, 3)}****${canonical.slice(7)}`;
  }
  if (entityType === "US_SSN" && len >= 4) {
    return `***-**-${canonical.slice(len - 4)}`;
  }
  const prefixLen = len >= 10 ? 3 : 2;
  const suffixLen = 4;
  const maskLen = Math.max(4, len - prefixLen - suffixLen);
  return `${canonical.slice(0, prefixLen)}${"*".repeat(maskLen)}${canonical.slice(len - suffixLen)}`;
}

export class PreModelPiiGateway {
  constructor() {
    /** @type {Map<string, {keyToToken: Map<string, string>, tokenToEntry: Map<string, {entityType: string, canonicalValue: string, originalValue: string}>, counters: Map<string, number>}>} */
    this._sessions = new Map();
  }

  _getOrCreateSession(sessionId) {
    let sess = this._sessions.get(sessionId);
    if (!sess) {
      sess = {
        keyToToken: new Map(),
        tokenToEntry: new Map(),
        counters: new Map(),
      };
      this._sessions.set(sessionId, sess);
    }
    return sess;
  }

  _registerToken(sessionId, entityType, canonicalValue, originalValue) {
    const sess = this._getOrCreateSession(sessionId);
    const key = `${entityType}:${canonicalValue}`;
    const existing = sess.keyToToken.get(key);
    if (existing) {
      return existing;
    }
    const next = (sess.counters.get(entityType) ?? 0) + 1;
    sess.counters.set(entityType, next);
    const token = `[PII_${entityType}_${String(next).padStart(2, "0")}]`;
    sess.keyToToken.set(key, token);
    sess.tokenToEntry.set(token, { entityType, canonicalValue, originalValue });
    return token;
  }

  redactText(sessionId, rawText) {
    if (!sessionId || typeof sessionId !== "string") {
      throw new Error("sessionId must be a non-empty string");
    }
    if (typeof rawText !== "string" || rawText.length === 0) {
      return { sessionId, redactedText: "", entities: [], piiDetected: false };
    }
    const text = foldSpokenDigits(rawText);
    const candidates = [];

    for (const det of DETECTORS) {
      const re = new RegExp(det.re.source, det.re.flags);
      let m;
      while ((m = re.exec(text)) !== null) {
        const raw = m[0];
        if (det.validate(raw)) {
          candidates.push({
            entityType: det.type,
            start: m.index,
            end: m.index + raw.length,
            raw,
            priority: det.priority,
          });
        }
      }
    }

    candidates.sort((a, b) => {
      if (b.priority !== a.priority) return b.priority - a.priority;
      const lenDiff = (b.end - b.start) - (a.end - a.start);
      if (lenDiff !== 0) return lenDiff;
      return a.start - b.start;
    });

    const selected = [];
    for (const cand of candidates) {
      if (isSuppressedHardNegative(text, cand)) {
        continue;
      }
      const overlaps = selected.some((s) => cand.start < s.end && cand.end > s.start);
      if (!overlaps) {
        selected.push(cand);
      }
    }

    selected.sort((a, b) => a.start - b.start);
    let out = "";
    let cursor = 0;
    const entities = [];
    for (const m of selected) {
      out += text.slice(cursor, m.start);
      const canonical = canonicalize(m.entityType, m.raw);
      const token = this._registerToken(sessionId, m.entityType, canonical, m.raw);
      out += token;
      entities.push({
        entityType: m.entityType,
        token,
        start: m.start,
        end: m.end,
      });
      cursor = m.end;
    }
    out += text.slice(cursor);

    return {
      sessionId,
      redactedText: out,
      entities,
      piiDetected: entities.length > 0,
    };
  }

  redactObject(sessionId, payload) {
    const collected = [];
    const walk = (keyName, node) => {
      if (node === null || node === undefined) return node;
      if (typeof node === "string") {
        if (keyName && BENIGN_TECHNICAL_JSON_KEYS.has(keyName.toLowerCase())) {
          return node;
        }
        const res = this.redactText(sessionId, node);
        collected.push(...res.entities);
        return res.redactedText;
      }
      if (Array.isArray(node)) {
        return node.map((item) => walk(keyName, item));
      }
      if (typeof node === "object") {
        const out = {};
        for (const [k, v] of Object.entries(node)) {
          out[k] = walk(k, v);
        }
        return out;
      }
      return node;
    };
    const redactedPayload = walk(null, payload);
    return {
      sessionId,
      redactedPayload,
      entities: collected,
      piiDetected: collected.length > 0,
    };
  }

  restoreText(sessionId, textWithTokens, role = PII_ROLES.FRONTLINE_AGENT) {
    if (typeof textWithTokens !== "string" || textWithTokens.length === 0) {
      return "";
    }
    const sess = this._sessions.get(sessionId);
    if (!sess) {
      return textWithTokens;
    }
    return textWithTokens.replace(VAULT_TOKEN_RE, (token) => {
      const entry = sess.tokenToEntry.get(token);
      if (!entry) return token;
      if (role === PII_ROLES.ADMIN_COMPLIANCE) {
        return entry.originalValue;
      }
      if (role === PII_ROLES.REGIONAL_MANAGER) {
        return maskPartially(entry.entityType, entry.canonicalValue);
      }
      if (HIGH_SENSITIVITY_TYPES.has(entry.entityType)) {
        return token;
      }
      return maskPartially(entry.entityType, entry.canonicalValue);
    });
  }
}
