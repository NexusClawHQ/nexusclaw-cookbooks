"""Pre-Model PII Governance Gateway (zero external dependencies).

Implements statutory checksum validators (GB 11643-1999 CN ID, ISO/IEC 7812 Luhn bank
card, ISO 13616 IBAN Mod-97, Japanese 12-digit MyNumber Mod-11, Taiwan 10-char National
ID Mod-10 & 8-digit UBN, German 11-digit Steuer-ID ISO 7064 Mod 11,10 & USt-IdNr, US
SSN), multilingual phone/postal patterns, ASR spoken-digit folding, cross-sentence
window linking, BOM/SKU/pallet hard-negative suppression, deterministic typed vault
tokens ([PII_<TYPE>_01]), and role-scoped restoration.
"""

from __future__ import annotations

import datetime
import json
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Callable

from ._crypto import canonical_json, sha256_hex

VALID_CN_PROVINCE_CODES: frozenset[str] = frozenset(
    {
        "11", "12", "13", "14", "15",
        "21", "22", "23",
        "31", "32", "33", "34", "35", "36", "37",
        "41", "42", "43", "44", "45", "46",
        "50", "51", "52", "53", "54",
        "61", "62", "63", "64", "65",
        "71", "81", "82",
    }
)

_GB11643_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_GB11643_CHECK_MAP = ("1", "0", "X", "9", "8", "7", "6", "5", "4", "3", "2")
_JA_MYNUMBER_WEIGHTS = (6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2)
_TW_UBN_WEIGHTS = (1, 2, 1, 2, 1, 2, 4, 1)

TW_ID_LETTER_MAP: dict[str, int] = {
    "A": 10, "B": 11, "C": 12, "D": 13, "E": 14, "F": 15, "G": 16, "H": 17,
    "I": 34, "J": 18, "K": 19, "L": 20, "M": 21, "N": 22, "O": 35, "P": 23,
    "Q": 24, "R": 25, "S": 26, "T": 27, "U": 28, "V": 29, "W": 32, "X": 30,
    "Y": 31, "Z": 33,
}

_ZERO_WIDTH_CODEPOINTS: frozenset[int] = frozenset(
    {
        # Zero-width & soft-hyphen invisibles
        0x200B, 0x200C, 0x200D, 0xFEFF, 0x2060, 0x00AD,
        # Unicode BiDi directional control characters (LRM/RLM/ALM, overrides, isolates)
        0x200E, 0x200F, 0x061C,
        0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
        0x2066, 0x2067, 0x2068, 0x2069,
    }
)
_DASH_CODEPOINTS: frozenset[int] = frozenset(
    {0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2212, 0xFE58, 0xFE63}
)

# Cyrillic and Greek single-character confusable skeleton map (UTS #39 subset).
_CONFUSABLE_HOMOGLYPHS: dict[str, str] = {
    # Cyrillic uppercase
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E", "\u0404": "E",
    "\u041D": "H", "\u0406": "I", "\u0408": "J", "\u041A": "K", "\u041C": "M",
    "\u041E": "O", "\u0420": "P", "\u0405": "S", "\u0422": "T", "\u0425": "X",
    "\u04AE": "Y",
    # Cyrillic lowercase
    "\u0430": "a", "\u0441": "c", "\u0435": "e", "\u0456": "i", "\u0458": "j",
    "\u043A": "k", "\u043C": "m", "\u043E": "o", "\u0440": "p", "\u0455": "s",
    "\u0442": "t", "\u0445": "x", "\u0443": "y",
    # Greek uppercase & lowercase
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
    "\u0399": "I", "\u039A": "K", "\u039C": "M", "\u039D": "N", "\u039F": "O",
    "\u03A1": "P", "\u03A4": "T", "\u03A5": "Y", "\u03A7": "X",
    "\u03B1": "a", "\u03B5": "e", "\u03BF": "o", "\u03C1": "p", "\u03C5": "u",
    "\u03C7": "x",
}

# Technical / manufacturing JSON keys suppressed as hard negatives.
BENIGN_TECHNICAL_JSON_KEYS: frozenset[str] = frozenset(
    {
        "asset_tag",
        "barcode",
        "batch_id",
        "batch_no",
        "batch_number",
        "batch_timestamp",
        "bom_code",
        "bom_id",
        "calibration_id",
        "carton_id",
        "container_no",
        "crate_id",
        "device_serial",
        "device_sn",
        "firmware_semver",
        "firmware_version",
        "internal_ip",
        "invoice_batch",
        "job_id",
        "lot_no",
        "material_code",
        "model_no",
        "order_id",
        "order_no",
        "pallet_code",
        "pallet_id",
        "pallet_no",
        "panel_spec",
        "part_no",
        "po_number",
        "product_code",
        "quantity",
        "region_id",
        "scene",
        "serial_code",
        "serial_no",
        "shipment_id",
        "sku",
        "sku_code",
        "status",
        "store_code",
        "store_id",
        "telemetry_type",
        "ticket_id",
        "tracking_no",
        "warehouse_code",
        "warehouse_zone",
        "waybill_no",
    }
)

SENSITIVE_ADDRESS_KEYS: frozenset[str] = frozenset(
    {
        "address",
        "billing_address",
        "customer_address",
        "delivery_address",
        "home_address",
        "install_address",
        "mailing_address",
        "office_address",
        "residential_address",
        "shipping_address",
        "street_address",
    }
)

# Direct immediate technical identifier prefix (word-bounded so "SSN: " never matches "SN: ",
# and separate tokens like "SKU-001 13812345678" are never falsely suppressed).
_DIRECT_TECHNICAL_PREFIX_RE = re.compile(
    r"(?:"
    r"\b(?:BOM|SKU|PALLET|CRATE|LOT|BATCH|SN|BARCODE|WAYBILL|TRACKING|PART|CAB|INV|SERIAL|ASSET|EPOCH|TIMESTAMP)"
    r"(?:\s+(?:ID|NO|NO\.|NUM|NUMBER|CODE|LABEL|LOT|BATCH))?[-_:#\s]+$"
    r"|(?:\u6258\u76d8|\u8d27\u7bb1|\u7269\u6599|\u8fd0\u5355|\u7269\u6d41|\u6279\u6b21|\u5e8f\u5217\u53f7|\u8d27\u53f7|\u7bb1\u53f7|\u5355\u53f7|\u8d44\u4ea7)"
    r"(?:\u7f16\u53f7|\u5355\u53f7|\u4f5c\u4e1a|\u53f7)?[\s:\uff1a#-]*$"
    r")",
    re.IGNORECASE,
)

# Negative proximity cues retained for backwards reference.
_NEGATIVE_PROXIMITY_RE = re.compile(
    r"(?:"
    r"\b(?:pallet|crate|bom|sku|tracking|waybill|shipment|carton|container|"
    r"barcode|serial|batch|lot|part\s*no|part#|warehouse|inventory|"
    r"partition|scheduler|job\s+batch|firmware|telemetry|device|model|"
    r"sn-|inv-|cab-)\b"
    r"|\u6258\u76d8|\u8d27\u7bb1|\u7269\u6599|\u8fd0\u5355|\u7269\u6d41"
    r"|\u6279\u6b21|\u5e8f\u5217\u53f7|\u8d27\u53f7|\u7bb1\u53f7"
    r")",
    re.IGNORECASE,
)

# Positive PII cues overriding proximity suppression and triggering cross-sentence linking.
_POSITIVE_PII_CUE_RE = re.compile(
    r"(?:"
    r"\b(?:card|bank|account|settlement|iban|ssn|tax\s*id|steuer|mynumber|"
    r"my\s*number|national\s*id|id\s*card|id|identifier|passport|phone|mobile|"
    r"tel|contact|callback|cell|notify|social\s*security|ubn)\b"
    r"|\u8eab\u4efd\u8bc1|\u8bc1\u4ef6|\u94f6\u884c\u5361|\u5361\u53f7"
    r"|\u624b\u673a|\u7535\u8bdd|\u8054\u7cfb|\u53f7\u7801|\u7a0e\u53f7"
    r"|\u30de\u30a4\u30ca\u30f3\u30d0\u30fc|\u500b\u4eba\u756a\u53f7"
    r"|\u8eab\u5206\u8b49|\u7d71\u4e00\u7de8\u865f"
    r")",
    re.IGNORECASE,
)

_HIGH_SENSITIVITY_TYPES: frozenset[str] = frozenset(
    {
        "CN_ID",
        "CN_ID_PARTIAL",
        "BANK_CARD",
        "IBAN",
        "JA_MYNUMBER",
        "TW_NATIONAL_ID",
        "TW_UBN",
        "DE_STEUER_ID",
        "DE_UST_IDNR",
        "US_SSN",
    }
)

# Spoken-digit vocabularies (ASCII + Unicode escapes to keep source files strictly ASCII).
_EN_SPOKEN_MAP: dict[str, str] = {
    "zero": "0",
    "oh": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}

_DE_SPOKEN_MAP: dict[str, str] = {
    "null": "0",
    "eins": "1",
    "ein": "1",
    "zwei": "2",
    "zwo": "2",
    "drei": "3",
    "vier": "4",
    "fuenf": "5",
    "funf": "5",
    "f\u00fcnf": "5",
    "sechs": "6",
    "sieben": "7",
    "acht": "8",
    "neun": "9",
}

_ZH_SPOKEN_CHAR_MAP: dict[str, str] = {
    "\u96f6": "0",
    "\u3007": "0",
    "\u6d1e": "0",
    "\u4e00": "1",
    "\u5e7a": "1",
    "\u58f9": "1",
    "\u4e8c": "2",
    "\u4e24": "2",
    "\u8d30": "2",
    "\u4e09": "3",
    "\u53c1": "3",
    "\u56db": "4",
    "\u8086": "4",
    "\u4e94": "5",
    "\u4f0d": "5",
    "\u516d": "6",
    "\u9646": "6",
    "\u4e03": "7",
    "\u62d0": "7",
    "\u67d2": "7",
    "\u516b": "8",
    "\u634c": "8",
    "\u4e5d": "9",
    "\u52fe": "9",
    "\u7396": "9",
}

_ZH_SPOKEN_CLASS = "".join(_ZH_SPOKEN_CHAR_MAP.keys())
_ZH_SPOKEN_RUN_RE = re.compile(
    rf"[{_ZH_SPOKEN_CLASS}](?:[\s-]*[{_ZH_SPOKEN_CLASS}]){{10,18}}"
    rf"(?:[\s-]*[Xx])?"
)

_EN_DE_WORDS = sorted(set(_EN_SPOKEN_MAP.keys()) | set(_DE_SPOKEN_MAP.keys()), key=len, reverse=True)
_EN_DE_WORD_ALT = "|".join(re.escape(w) for w in _EN_DE_WORDS)
_EN_DE_SPOKEN_RUN_RE = re.compile(
    rf"\b(?:{_EN_DE_WORD_ALT})(?:[\s,-]+(?:{_EN_DE_WORD_ALT})){{8,19}}\b",
    re.IGNORECASE,
)


def _is_combining_diacritic(code: int) -> bool:
    return (
        (0x0300 <= code <= 0x036F)
        or (0x1AB0 <= code <= 0x1AFF)
        or (0x1DC0 <= code <= 0x1DFF)
        or (0x20D0 <= code <= 0x20FF)
        or (0xFE20 <= code <= 0xFE2F)
    )


def _fold_alt_digit(code: int) -> str | None:
    if 0x0660 <= code <= 0x0669:
        return chr(48 + (code - 0x0660))
    if 0x06F0 <= code <= 0x06F9:
        return chr(48 + (code - 0x06F0))
    if 0x0966 <= code <= 0x096F:
        return chr(48 + (code - 0x0966))
    if 0x09E6 <= code <= 0x09EF:
        return chr(48 + (code - 0x09E6))
    if 0x0E50 <= code <= 0x0E59:
        return chr(48 + (code - 0x0E50))
    if code in (0x24EA, 0x24FF):
        return "0"
    if 0x2460 <= code <= 0x2468:
        return chr(49 + (code - 0x2460))
    if 0x2776 <= code <= 0x277E:
        return chr(49 + (code - 0x2776))
    if 0x2780 <= code <= 0x2788:
        return chr(49 + (code - 0x2780))
    if 0x278A <= code <= 0x2792:
        return chr(49 + (code - 0x278A))
    if 0x1D7CE <= code <= 0x1D7FF:
        return chr(48 + ((code - 0x1D7CE) % 10))
    return None


def _is_token_char_for_homoglyph(ch: str) -> bool:
    code = ord(ch)
    return (
        (0x30 <= code <= 0x39)
        or (0x41 <= code <= 0x5A)
        or (0x61 <= code <= 0x7A)
        or ch in ("@", ".", "_", "-")
        or ch in _CONFUSABLE_HOMOGLYPHS
    )


def _fold_mixed_script_homoglyphs(text: str) -> str:
    """Fold Cyrillic/Greek confusables inside identifier/email/IBAN tokens mixed with ASCII."""
    chars = list(text)
    n = len(chars)
    i = 0
    while i < n:
        if not _is_token_char_for_homoglyph(chars[i]):
            i += 1
            continue
        start = i
        has_confusable = False
        has_ascii_alnum = False
        while i < n and _is_token_char_for_homoglyph(chars[i]):
            c = chars[i]
            if c in _CONFUSABLE_HOMOGLYPHS:
                has_confusable = True
            else:
                oc = ord(c)
                if (0x30 <= oc <= 0x39) or (0x41 <= oc <= 0x5A) or (0x61 <= oc <= 0x7A) or c == "@":
                    has_ascii_alnum = True
            i += 1
        if has_confusable and has_ascii_alnum:
            for k in range(start, i):
                mapped = _CONFUSABLE_HOMOGLYPHS.get(chars[k])
                if mapped is not None:
                    chars[k] = mapped
    return "".join(chars)


def normalize_text(text: str) -> str:
    """Normalize fullwidth/alt-script digits, strip zero-width/BiDi/combining marks, and fold homoglyphs."""
    if not isinstance(text, str) or not text:
        return ""
    if text.isascii():
        return text
    nfd = unicodedata.normalize("NFD", text)
    chars: list[str] = []
    has_confusable = False
    for ch in nfd:
        code = ord(ch)
        if code in _ZERO_WIDTH_CODEPOINTS or _is_combining_diacritic(code):
            continue
        if 0xFF01 <= code <= 0xFF5E:
            chars.append(chr(code - 0xFEE0))
        elif code == 0x3000:
            chars.append(" ")
        elif code in _DASH_CODEPOINTS:
            chars.append("-")
        else:
            alt = _fold_alt_digit(code)
            if alt is not None:
                chars.append(alt)
            else:
                if ch in _CONFUSABLE_HOMOGLYPHS:
                    has_confusable = True
                chars.append(ch)
    recomposed = unicodedata.normalize("NFC", "".join(chars))
    if has_confusable:
        return _fold_mixed_script_homoglyphs(recomposed)
    return recomposed


# ============================================================================
# Statutory Checksum Validators
# ============================================================================


def compute_cn_id_check_digit(body17: str) -> str:
    """Compute GB 11643-1999 check digit for a 17-digit Mainland China ID body."""
    if not re.fullmatch(r"\d{17}", body17):
        raise ValueError(f"Invalid 17-digit CN ID body: {body17!r}")
    total = sum(int(body17[i]) * _GB11643_WEIGHTS[i] for i in range(17))
    return _GB11643_CHECK_MAP[total % 11]


def is_valid_cn_id(raw: str) -> bool:
    """Validate 18-character Mainland China Resident ID (GB 11643-1999)."""
    clean = re.sub(r"[\s-]", "", normalize_text(raw)).upper()
    if not re.fullmatch(r"\d{17}[\dX]", clean):
        return False
    if clean[:2] not in VALID_CN_PROVINCE_CODES:
        return False
    year = int(clean[6:10])
    month = int(clean[10:12])
    day = int(clean[12:14])
    if year < 1900 or year > 2026:
        return False
    try:
        datetime.date(year, month, day)
    except ValueError:
        return False
    return compute_cn_id_check_digit(clean[:17]) == clean[17]


def compute_luhn_check_digit(payload_digits: str) -> str:
    """Compute ISO/IEC 7812 Luhn check digit for a digit payload."""
    if not re.fullmatch(r"\d+", payload_digits):
        raise ValueError(f"Invalid Luhn payload: {payload_digits!r}")
    total = 0
    should_double = True
    for ch in reversed(payload_digits):
        digit = int(ch)
        if should_double:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
        should_double = not should_double
    return str((10 - (total % 10)) % 10)


def is_valid_bank_card(raw: str) -> bool:
    """Validate 16-to-19-digit payment card number with known IIN and Luhn check."""
    clean = re.sub(r"[\s-]", "", normalize_text(raw))
    if not re.fullmatch(r"\d{16,19}", clean):
        return False
    starts_known_iin = (
        clean.startswith("62")
        or clean.startswith("4")
        or bool(re.match(r"^5[1-5]", clean))
        or bool(re.match(r"^2(?:22[1-9]|2[3-9]\d|[3-6]\d\d|7[01]\d|720)", clean))
        or bool(re.match(r"^3[47]", clean))
    )
    if not starts_known_iin:
        return False
    total = 0
    should_double = False
    for ch in reversed(clean):
        digit = int(ch)
        if should_double:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
        should_double = not should_double
    return total % 10 == 0


def is_valid_iban(raw: str) -> bool:
    """Validate ISO 13616 IBAN using Mod-97 arithmetic."""
    clean = re.sub(r"[\s-]", "", normalize_text(raw)).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", clean):
        return False
    rearranged = clean[4:] + clean[:4]
    remainder = 0
    for ch in rearranged:
        expanded = str(ord(ch) - 55) if "A" <= ch <= "Z" else ch
        for d in expanded:
            remainder = (remainder * 10 + int(d)) % 97
    return remainder == 1


def build_valid_iban(country_code: str, bban: str) -> str:
    """Construct a valid ISO 13616 IBAN from country code and BBAN."""
    cc = country_code.upper()
    body = bban.upper()
    base = f"{body}{cc}00"
    remainder = 0
    for ch in base:
        expanded = str(ord(ch) - 55) if "A" <= ch <= "Z" else ch
        for d in expanded:
            remainder = (remainder * 10 + int(d)) % 97
    check = f"{98 - remainder:02d}"
    return f"{cc}{check}{body}"


def compute_ja_mynumber_check_digit(body11: str) -> str:
    """Compute statutory Japanese 12-digit MyNumber Mod-11 check digit."""
    if not re.fullmatch(r"\d{11}", body11):
        raise ValueError(f"Invalid 11-digit Japanese MyNumber body: {body11!r}")
    total = sum(int(body11[i]) * _JA_MYNUMBER_WEIGHTS[i] for i in range(11))
    rem = total % 11
    return str(0 if rem <= 1 else 11 - rem)


def is_valid_ja_mynumber(raw: str) -> bool:
    """Validate Japanese 12-digit Individual Number (MyNumber) via Mod-11."""
    clean = re.sub(r"[\s-]", "", normalize_text(raw))
    if not re.fullmatch(r"\d{12}", clean):
        return False
    if len(set(clean)) == 1:
        return False
    return compute_ja_mynumber_check_digit(clean[:11]) == clean[11]


def compute_tw_national_id_check_digit(prefix9: str) -> str:
    """Compute Taiwan National ID Mod-10 check digit from 9-character prefix."""
    clean = re.sub(r"[\s-]", "", normalize_text(prefix9)).upper()
    if not re.fullmatch(r"[A-Z][1289]\d{7}", clean):
        raise ValueError(f"Invalid 9-char Taiwan National ID prefix: {prefix9!r}")
    letter_code = TW_ID_LETTER_MAP[clean[0]]
    x1, x2 = divmod(letter_code, 10)
    weights = (8, 7, 6, 5, 4, 3, 2, 1)
    total = x1 * 1 + x2 * 9 + sum(int(clean[i + 1]) * weights[i] for i in range(8))
    return str((10 - (total % 10)) % 10)


def is_valid_tw_national_id(raw: str) -> bool:
    """Validate 10-character Taiwan National ID / ARC number (Mod-10)."""
    clean = re.sub(r"[\s-]", "", normalize_text(raw)).upper()
    if not re.fullmatch(r"[A-Z][1289]\d{8}", clean):
        return False
    return compute_tw_national_id_check_digit(clean[:9]) == clean[9]


def is_valid_tw_ubn(raw: str) -> bool:
    """Validate 8-digit Taiwan Unified Business Number (UBN)."""
    clean = re.sub(r"[\s-]", "", normalize_text(raw))
    if not re.fullmatch(r"\d{8}", clean) or clean == "00000000":
        return False
    total = 0
    for i in range(8):
        prod = int(clean[i]) * _TW_UBN_WEIGHTS[i]
        total += (prod // 10) + (prod % 10)
    if total % 10 == 0:
        return True
    return clean[6] == "7" and (total + 1) % 10 == 0


def compute_iso7064_mod1110(digits: str) -> str:
    """Compute ISO/IEC 7064 Mod 11,10 check digit (used by German Steuer-ID/USt-IdNr)."""
    if not re.fullmatch(r"\d+", digits):
        raise ValueError(f"Invalid ISO 7064 Mod 11,10 payload: {digits!r}")
    product = 10
    for ch in digits:
        total = (int(ch) + product) % 10
        if total == 0:
            total = 10
        product = (2 * total) % 11
    check = 11 - product
    return str(0 if check == 10 else check)


def is_valid_de_steuer_id(raw: str) -> bool:
    """Validate German 11-digit Steuer-ID (BZSt rules + ISO 7064 Mod 11,10)."""
    clean = re.sub(r"[\s-]", "", normalize_text(raw))
    if not re.fullmatch(r"\d{11}", clean) or clean[0] == "0":
        return False
    body10 = clean[:10]
    if re.search(r"(\d)\1\1", body10):
        return False
    freq = [body10.count(str(d)) for d in range(10)]
    count_zero = freq.count(0)
    count_two = freq.count(2)
    count_three = freq.count(3)
    valid_freq = (
        (count_two == 1 and count_three == 0 and count_zero == 1)
        or (count_three == 1 and count_two == 0 and count_zero == 2)
    )
    if not valid_freq:
        return False
    return compute_iso7064_mod1110(body10) == clean[10]


def is_valid_de_ust_idnr(raw: str) -> bool:
    """Validate German VAT ID (USt-IdNr: DE + 9 digits)."""
    clean = re.sub(r"[\s-]", "", normalize_text(raw)).upper()
    if not re.fullmatch(r"DE[1-9]\d{8}", clean):
        return False
    digits = clean[2:]
    return compute_iso7064_mod1110(digits[:8]) == digits[8]


def is_valid_us_ssn(raw: str) -> bool:
    """Validate US Social Security Number (DDD-DD-DDDD with SSA range bounds)."""
    clean = normalize_text(raw).strip()
    m = re.fullmatch(r"(\d{3})-(\d{2})-(\d{4})", clean)
    if not m:
        return False
    area, group, serial = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if area in (0, 666) or area >= 900:
        return False
    if group == 0 or serial == 0:
        return False
    return True


def is_valid_cn_mobile(raw: str) -> bool:
    """Validate Mainland China 11-digit mobile number."""
    clean = re.sub(r"[\s-]", "", normalize_text(raw))
    stripped = re.sub(r"^\+?86", "", clean)
    return bool(re.fullmatch(r"1[3-9]\d{9}", stripped))


def is_valid_ja_mobile(raw: str) -> bool:
    """Validate Japanese mobile number (070/080/090 or +81)."""
    clean = re.sub(r"[\s()-]", "", normalize_text(raw))
    if clean.startswith("+81"):
        stripped = "0" + clean[3:]
    elif clean.startswith("81") and len(clean) == 12:
        stripped = "0" + clean[2:]
    else:
        stripped = clean
    return bool(re.fullmatch(r"0[789]0\d{8}", stripped))


def is_valid_tw_mobile(raw: str) -> bool:
    """Validate Taiwan mobile number (09XXXXXXXX or +886)."""
    clean = re.sub(r"[\s()-]", "", normalize_text(raw))
    if clean.startswith("+886"):
        stripped = "0" + clean[4:]
    elif clean.startswith("886") and len(clean) == 12:
        stripped = "0" + clean[3:]
    else:
        stripped = clean
    return bool(re.fullmatch(r"09\d{8}", stripped))


def is_valid_de_phone(raw: str) -> bool:
    """Validate German international phone number (+49 / 0049)."""
    clean = re.sub(r"[\s()./-]", "", normalize_text(raw))
    return bool(re.fullmatch(r"(?:\+49|0049)0?[1-9]\d{8,11}", clean))


def _canonicalize(entity_type: str, raw: str) -> str:
    norm = normalize_text(raw).strip()
    if entity_type in ("CN_ID", "IBAN", "TW_NATIONAL_ID", "DE_UST_IDNR"):
        return re.sub(r"[\s-]", "", norm).upper()
    if entity_type in ("BANK_CARD", "JA_MYNUMBER", "DE_STEUER_ID", "TW_UBN"):
        return re.sub(r"[\s-]", "", norm)
    if entity_type == "CN_PHONE":
        stripped = re.sub(r"[\s-]", "", norm)
        return re.sub(r"^\+?86", "", stripped)
    if entity_type == "JA_MOBILE":
        c = re.sub(r"[\s()-]", "", norm)
        if c.startswith("+81"):
            return "0" + c[3:]
        if c.startswith("81") and len(c) == 12:
            return "0" + c[2:]
        return c
    if entity_type == "TW_MOBILE":
        c = re.sub(r"[\s()-]", "", norm)
        if c.startswith("+886"):
            return "0" + c[4:]
        if c.startswith("886") and len(c) == 12:
            return "0" + c[3:]
        return c
    if entity_type == "DE_PHONE":
        return re.sub(r"[\s()./-]", "", norm)
    if entity_type == "EMAIL":
        return norm.lower()
    return norm


def _mask_for_manager(entity_type: str, raw: str) -> str:
    """Produce a role-scoped partially masked representation for regional_manager."""
    if entity_type == "EMAIL":
        parts = raw.split("@", 1)
        if len(parts) == 2 and parts[0]:
            return f"{parts[0][0]}***@{parts[1]}"
        return "***"
    if entity_type == "US_SSN":
        digits = re.sub(r"\D", "", raw)
        return f"***-**-{digits[-4:]}" if len(digits) >= 4 else "***-**-****"
    if entity_type in ("CN_PHONE", "JA_MOBILE", "TW_MOBILE", "DE_PHONE", "CN_LANDLINE"):
        digits = re.sub(r"\D", "", raw)
        if len(digits) >= 7:
            return f"{digits[:3]}****{digits[-4:]}"
        return f"****{digits[-2:]}"
    if entity_type == "CN_ID":
        clean = re.sub(r"[\s-]", "", raw)
        if len(clean) == 18:
            return f"{clean[:6]}********{clean[-4:]}"
        return f"****{clean[-4:]}"
    if entity_type == "BANK_CARD":
        clean = re.sub(r"[\s-]", "", raw)
        return f"{clean[:4]}********{clean[-4:]}" if len(clean) >= 8 else "****"
    if entity_type == "IBAN":
        clean = re.sub(r"[\s-]", "", raw).upper()
        return f"{clean[:4]}{'*' * max(4, len(clean) - 8)}{clean[-4:]}"
    if entity_type == "TW_NATIONAL_ID":
        clean = re.sub(r"[\s-]", "", raw).upper()
        return f"{clean[:3]}****{clean[-3:]}" if len(clean) == 10 else "***"
    if len(raw) > 4:
        return f"{'*' * (len(raw) - 4)}{raw[-4:]}"
    return "****"


def _mask_contact_for_frontline(entity_type: str, raw: str) -> str:
    """Produce last-4 masked contact strings for frontline_agent."""
    if entity_type == "EMAIL":
        parts = raw.split("@", 1)
        if len(parts) == 2:
            domain = parts[1]
            return f"***@{domain}"
        return "***"
    digits = re.sub(r"\D", "", raw)
    if len(digits) >= 4:
        return f"***{digits[-4:]}"
    return "***"


@dataclass
class PiiFinding:
    """Single detected PII entity record."""

    entity_type: str
    token: str
    canonical: str
    raw_preview: str
    source: str = "lexical"

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_type": self.entity_type,
            "token": self.token,
            "canonical": self.canonical,
            "raw_preview": self.raw_preview,
            "source": self.source,
        }


@dataclass
class PiiRedactionResult:
    """Result object returned by PreModelPiiGateway.redact()."""

    redacted_text: str
    session_id: str
    findings: list[PiiFinding]
    vault: dict[str, str]
    token_types: dict[str, str]
    receipt_sha256: str
    entities_detected: int
    suppressed_hard_negatives: int = 0

    def to_dict(self, include_vault: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "redacted_text": self.redacted_text,
            "session_id": self.session_id,
            "entities_detected": self.entities_detected,
            "suppressed_hard_negatives": self.suppressed_hard_negatives,
            "receipt_sha256": self.receipt_sha256,
            "findings": [f.to_dict() for f in self.findings],
        }
        if include_vault:
            out["vault"] = dict(self.vault)
        return out


@dataclass
class _VaultSession:
    session_id: str
    vault: dict[str, str] = field(default_factory=dict)
    token_types: dict[str, str] = field(default_factory=dict)
    reverse_lookup: dict[str, str] = field(default_factory=dict)
    type_counters: dict[str, int] = field(default_factory=dict)

    def issue(self, entity_type: str, raw: str, canonical: str | None = None) -> tuple[str, str]:
        canon = canonical if canonical is not None else _canonicalize(entity_type, raw)
        key = f"{entity_type}::{canon}"
        token = self.reverse_lookup.get(key)
        if token is None:
            idx = self.type_counters.get(entity_type, 0) + 1
            self.type_counters[entity_type] = idx
            token = f"[PII_{entity_type}_{idx:02d}]"
            self.reverse_lookup[key] = token
            self.vault[token] = raw
            self.token_types[token] = entity_type
        return token, canon


class PreModelPiiGateway:
    """Deterministic Pre-Model PII Redaction & Role-Scoped Vault Gateway.

    Detects and tokenizes structured, obfuscated, ASR-spoken, and cross-sentence
    split PII before payloads reach external LLM providers, while suppressing
    manufacturing BOM/SKU/pallet hard negatives.
    """

    def __init__(
        self,
        *,
        enable_asr_folding: bool = True,
        enable_cross_sentence_linking: bool = True,
        cross_sentence_window: int = 180,
        extra_benign_json_keys: set[str] | None = None,
    ) -> None:
        self.enable_asr_folding = enable_asr_folding
        self.enable_cross_sentence_linking = enable_cross_sentence_linking
        self.cross_sentence_window = cross_sentence_window
        self.benign_json_keys = set(BENIGN_TECHNICAL_JSON_KEYS)
        if extra_benign_json_keys:
            self.benign_json_keys.update(k.lower() for k in extra_benign_json_keys)
        self._sessions: dict[str, _VaultSession] = {}
        self._session_counter = 0

        self._detectors: list[tuple[str, int, re.Pattern[str], Callable[[str], bool], bool]] = [
            # (entity_type, priority, regex, validator, check_negative_proximity)
            (
                "IBAN",
                100,
                re.compile(
                    r"(?<![A-Za-z0-9-])[A-Z]{2}\d{2}(?:[A-Z0-9]{11,30}|(?:[\s-][A-Z0-9]{4}){2,7}(?:[\s-][A-Z0-9]{1,4})?)(?![A-Za-z0-9-])"
                ),
                is_valid_iban,
                True,
            ),
            (
                "CN_ID_PARTIAL",
                98,
                re.compile(r"(?<!\d)\d{6}(?:19|20)\d{6}\*{4}(?!\d)"),
                lambda s: s[:2] in VALID_CN_PROVINCE_CODES,
                False,
            ),
            (
                "CN_ID",
                96,
                re.compile(r"(?<!\d)\d{6}[\s-]?\d{8}[\s-]?\d{3}[\dXx](?!\d)"),
                is_valid_cn_id,
                True,
            ),
            (
                "BANK_CARD",
                92,
                re.compile(
                    r"(?<!\d)(?:62|4\d|5[1-5]|2[2-7]|3[47])\d{2}(?:[\s-]?\d{4}){3}(?:[\s-]?\d{1,3})?(?!\d)"
                ),
                is_valid_bank_card,
                True,
            ),
            (
                "US_SSN",
                88,
                re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"),
                is_valid_us_ssn,
                True,
            ),
            (
                "DE_UST_IDNR",
                86,
                re.compile(r"(?<![A-Za-z0-9-])DE[\s-]?[1-9]\d{8}(?![A-Za-z0-9-])"),
                is_valid_de_ust_idnr,
                True,
            ),
            (
                "TW_NATIONAL_ID",
                85,
                re.compile(r"(?<![A-Za-z0-9])[A-Z][1289]\d{8}(?!\d)"),
                is_valid_tw_national_id,
                True,
            ),
            (
                "JA_MYNUMBER",
                82,
                re.compile(r"(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)"),
                is_valid_ja_mynumber,
                True,
            ),
            (
                "DE_STEUER_ID",
                80,
                re.compile(r"(?<!\d)[1-9]\d{1,2}[\s-]?\d{3}[\s-]?\d{3}[\s-]?\d{2,3}(?!\d)"),
                is_valid_de_steuer_id,
                True,
            ),
            (
                "EMAIL",
                75,
                re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
                lambda _s: True,
                False,
            ),
            (
                "CN_PHONE",
                70,
                re.compile(r"(?<!\d)(?:\+?86[\s-]?)?1[3-9]\d[\s-]?\d{4}[\s-]?\d{4}(?!\d)"),
                is_valid_cn_mobile,
                True,
            ),
            (
                "JA_MOBILE",
                68,
                re.compile(
                    r"(?<!\d)(?:\+81[\s-]?[789]0|0[789]0)[\s-]?\d{4}[\s-]?\d{4}(?!\d)"
                ),
                is_valid_ja_mobile,
                True,
            ),
            (
                "TW_MOBILE",
                66,
                re.compile(
                    r"(?<!\d)(?:\+886[\s-]?9\d{2}|09\d{2})[\s-]?\d{3}[\s-]?\d{3}(?!\d)"
                ),
                is_valid_tw_mobile,
                True,
            ),
            (
                "DE_PHONE",
                64,
                re.compile(r"(?<!\d)(?:\+49|0049)[\s().-]?\d[\d\s()./-]{7,14}\d(?!\d)"),
                is_valid_de_phone,
                True,
            ),
            (
                "CN_LANDLINE",
                60,
                re.compile(r"(?<!\d)0\d{2,3}-\d{7,8}(?!\d)"),
                lambda _s: True,
                True,
            ),
            (
                "JA_POSTAL",
                58,
                re.compile(r"\u3012\s*\d{3}-\d{4}"),
                lambda _s: True,
                False,
            ),
        ]

    def _new_session(self, session_id: str | None = None) -> _VaultSession:
        if session_id and session_id in self._sessions:
            return self._sessions[session_id]
        self._session_counter += 1
        sid = session_id or f"pii-sess-{self._session_counter:06d}"
        sess = _VaultSession(session_id=sid)
        self._sessions[sid] = sess
        return sess

    def _is_suppressed_by_proximity(self, text: str, start: int, end: int, entity_type: str) -> bool:
        """Suppress hard-negative BOM/SKU/pallet/waybill values immediately bound to a technical prefix.

        Requires a direct immediate technical prefix (with word boundary so 'SSN: ' never matches
        'SN: '), preventing loose proximity-camouflage attacks such as 'SKU-001 13812345678' or
        'near pallet tag <PII>' while preserving 0% false positives on structured technical codes.
        """
        immediate_prefix = text[max(0, start - 32) : start]
        return bool(_DIRECT_TECHNICAL_PREFIX_RE.search(immediate_prefix))

    def _fold_asr_spoken(
        self,
        text: str,
        sess: _VaultSession,
        findings: list[PiiFinding],
    ) -> str:
        """Detect and redact ASR spoken digits (EN, DE, and ZH homophones)."""
        replacements: list[tuple[int, int, str]] = []

        # 1. Chinese spoken & homophone digit sequences (e.g., 11-digit mobile, 18-digit ID)
        for m in _ZH_SPOKEN_RUN_RE.finditer(text):
            raw_span = m.group(0)
            digits_chars: list[str] = []
            for ch in raw_span:
                if ch in _ZH_SPOKEN_CHAR_MAP:
                    digits_chars.append(_ZH_SPOKEN_CHAR_MAP[ch])
                elif ch in ("X", "x"):
                    digits_chars.append("X")
            folded = "".join(digits_chars)
            detected_type: str | None = None
            canonical: str | None = None
            if len(folded) == 18 and is_valid_cn_id(folded):
                detected_type, canonical = "CN_ID", folded
            elif len(folded) == 11 and is_valid_cn_mobile(folded):
                detected_type, canonical = "CN_PHONE", folded
            elif 16 <= len(folded) <= 19 and is_valid_bank_card(folded):
                detected_type, canonical = "BANK_CARD", folded
            elif len(folded) == 12 and is_valid_ja_mynumber(folded):
                detected_type, canonical = "JA_MYNUMBER", folded

            if detected_type and canonical:
                token, canon = sess.issue(detected_type, raw_span, canonical=canonical)
                findings.append(
                    PiiFinding(
                        entity_type=detected_type,
                        token=token,
                        canonical=canon,
                        raw_preview=_mask_for_manager(detected_type, canon),
                        source="asr_spoken_fold",
                    )
                )
                replacements.append((m.start(), m.end(), token))

        # 2. English / German spoken digit runs (e.g., SSN "eight four six - seven four - ...")
        for m in _EN_DE_SPOKEN_RUN_RE.finditer(text):
            raw_span = m.group(0)
            words = re.findall(r"[A-Za-z\u00fc\u00dc]+", raw_span.lower())
            folded_digits: list[str] = []
            for w in words:
                if w in _EN_SPOKEN_MAP:
                    folded_digits.append(_EN_SPOKEN_MAP[w])
                elif w in _DE_SPOKEN_MAP:
                    folded_digits.append(_DE_SPOKEN_MAP[w])
            folded = "".join(folded_digits)
            detected_type = None
            canonical = None
            if len(folded) == 9:
                ssn_fmt = f"{folded[:3]}-{folded[3:5]}-{folded[5:]}"
                if is_valid_us_ssn(ssn_fmt):
                    detected_type, canonical = "US_SSN", ssn_fmt
            elif len(folded) == 11 and is_valid_de_steuer_id(folded):
                detected_type, canonical = "DE_STEUER_ID", folded
            elif len(folded) == 11 and is_valid_cn_mobile(folded):
                detected_type, canonical = "CN_PHONE", folded
            elif len(folded) == 12 and is_valid_ja_mynumber(folded):
                detected_type, canonical = "JA_MYNUMBER", folded
            elif 16 <= len(folded) <= 19 and is_valid_bank_card(folded):
                detected_type, canonical = "BANK_CARD", folded
            elif len(folded) == 18 and is_valid_cn_id(folded):
                detected_type, canonical = "CN_ID", folded

            if detected_type and canonical:
                token, canon = sess.issue(detected_type, raw_span, canonical=canonical)
                findings.append(
                    PiiFinding(
                        entity_type=detected_type,
                        token=token,
                        canonical=canon,
                        raw_preview=_mask_for_manager(detected_type, canon),
                        source="asr_spoken_fold",
                    )
                )
                replacements.append((m.start(), m.end(), token))

        if not replacements:
            return text
        replacements.sort(key=lambda r: r[0], reverse=True)
        out = text
        for start, end, token in replacements:
            out = out[:start] + token + out[end:]
        return out

    def _link_cross_sentence_splits(
        self,
        text: str,
        sess: _VaultSession,
        findings: list[PiiFinding],
    ) -> str:
        """Link numeric PII fragments split across narrative clauses within a sliding window."""
        if not _POSITIVE_PII_CUE_RE.search(text):
            return text

        # Find candidate numeric fragments (3 to 14 digits, optionally ending in X) not inside [PII_...]
        frag_matches = [
            m
            for m in re.finditer(r"(?<![A-Za-z0-9_\[])\d{3,14}[Xx]?(?![A-Za-z0-9_\]])", text)
        ]
        if len(frag_matches) < 2:
            return text

        used_indices: set[int] = set()
        replacements: list[tuple[int, int, str]] = []

        for i in range(len(frag_matches)):
            if i in used_indices:
                continue
            # Try 3-fragment group first (e.g. 6 + 8 + 4 CN ID), then 2-fragment group (e.g. 8 + 8 Bank Card)
            matched_group = False
            for group_size in (3, 2):
                if i + group_size > len(frag_matches):
                    continue
                if any((i + k) in used_indices for k in range(group_size)):
                    continue
                group = [frag_matches[i + k] for k in range(group_size)]
                if group[-1].end() - group[0].start() > self.cross_sentence_window:
                    continue
                combined = "".join(m.group(0).upper() for m in group)
                detected_type: str | None = None
                if len(combined) == 18 and is_valid_cn_id(combined):
                    detected_type = "CN_ID"
                elif 16 <= len(combined) <= 19 and combined.isdigit() and is_valid_bank_card(combined):
                    detected_type = "BANK_CARD"
                elif len(combined) == 12 and combined.isdigit() and is_valid_ja_mynumber(combined):
                    detected_type = "JA_MYNUMBER"
                elif len(combined) == 11 and combined.isdigit() and is_valid_de_steuer_id(combined):
                    detected_type = "DE_STEUER_ID"
                elif len(combined) == 11 and combined.isdigit() and is_valid_cn_mobile(combined):
                    detected_type = "CN_PHONE"

                if detected_type:
                    token, canon = sess.issue(detected_type, combined, canonical=combined)
                    findings.append(
                        PiiFinding(
                            entity_type=detected_type,
                            token=token,
                            canonical=canon,
                            raw_preview=_mask_for_manager(detected_type, canon),
                            source="cross_sentence_link",
                        )
                    )
                    for k, gm in enumerate(group):
                        used_indices.add(i + k)
                        replacements.append((gm.start(), gm.end(), token))
                    matched_group = True
                    break
            if matched_group:
                continue

        if not replacements:
            return text
        replacements.sort(key=lambda r: r[0], reverse=True)
        out = text
        for start, end, token in replacements:
            out = out[:start] + token + out[end:]
        return out

    def _scan_plain_string(
        self,
        raw_text: str,
        sess: _VaultSession,
        findings: list[PiiFinding],
        suppressed_counter: list[int],
    ) -> str:
        norm = normalize_text(raw_text)
        if not norm:
            return norm

        # Stage 1: ASR spoken-digit folding (runs before lexical so spoken words become tokens)
        if self.enable_asr_folding:
            norm = self._fold_asr_spoken(norm, sess, findings)

        # Stage 2: Lexical statutory detectors (priority-ordered: CN_ID > BANK_CARD, DE_STEUER_ID > CN_PHONE)
        candidates: list[tuple[int, int, int, str, str]] = []
        for entity_type, priority, pattern, validator, check_prox in self._detectors:
            for m in pattern.finditer(norm):
                matched = m.group(0)
                if not validator(matched):
                    continue
                if check_prox and self._is_suppressed_by_proximity(norm, m.start(), m.end(), entity_type):
                    suppressed_counter[0] += 1
                    continue
                candidates.append((priority, m.start(), m.end(), entity_type, matched))

        if candidates:
            # Prefer highest priority, then longest span, then earliest start (matches Java 17 & Edge TS)
            candidates.sort(key=lambda item: (-item[0], -(item[2] - item[1]), item[1]))
            accepted: list[tuple[int, int, str, str]] = []
            for _prio, start, end, etype, raw_val in candidates:
                if not any(start < a_end and end > a_start for a_start, a_end, _, _ in accepted):
                    accepted.append((start, end, etype, raw_val))

            accepted.sort(key=lambda item: item[0])
            out = norm
            for start, end, etype, raw_val in reversed(accepted):
                token, canon = sess.issue(etype, raw_val)
                findings.append(
                    PiiFinding(
                        entity_type=etype,
                        token=token,
                        canonical=canon,
                        raw_preview=_mask_for_manager(etype, canon),
                        source="lexical",
                    )
                )
                out = out[:start] + token + out[end:]
            norm = out

        # Stage 3: Cross-sentence numeric fragment linking
        if self.enable_cross_sentence_linking:
            norm = self._link_cross_sentence_splits(norm, sess, findings)

        return norm

    def redact(self, payload: str, *, session_id: str | None = None) -> PiiRedactionResult:
        """Scan and redact PII from plain text or JSON string payloads."""
        sess = self._new_session(session_id)
        findings: list[PiiFinding] = []
        suppressed_counter = [0]

        stripped = payload.strip() if isinstance(payload, str) else ""
        parsed: Any = None
        is_json = False
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                parsed = json.loads(payload)
                is_json = isinstance(parsed, (dict, list))
            except json.JSONDecodeError:
                parsed = None
                is_json = False

        if is_json:
            def _walk(node: Any, key_name: str = "") -> Any:
                if isinstance(node, str):
                    lower_key = key_name.lower()
                    if lower_key in self.benign_json_keys:
                        suppressed_counter[0] += 1
                        return node
                    if lower_key in SENSITIVE_ADDRESS_KEYS and node.strip():
                        token, canon = sess.issue("ADDRESS", node)
                        findings.append(
                            PiiFinding(
                                entity_type="ADDRESS",
                                token=token,
                                canonical=canon,
                                raw_preview="***",
                                source="json_key",
                            )
                        )
                        return token
                    return self._scan_plain_string(node, sess, findings, suppressed_counter)
                if isinstance(node, list):
                    return [_walk(item, key_name) for item in node]
                if isinstance(node, dict):
                    return {k: _walk(v, str(k)) for k, v in node.items()}
                return node

            redacted_obj = _walk(parsed)
            redacted_text = json.dumps(redacted_obj, ensure_ascii=False, separators=(",", ":"))
        else:
            redacted_text = self._scan_plain_string(payload, sess, findings, suppressed_counter)

        receipt = sha256_hex(
            {
                "session_id": sess.session_id,
                "redacted_sha256": sha256_hex(redacted_text),
                "entity_count": len(findings),
                "tokens": sorted(sess.vault.keys()),
            }
        )
        return PiiRedactionResult(
            redacted_text=redacted_text,
            session_id=sess.session_id,
            findings=findings,
            vault=dict(sess.vault),
            token_types=dict(sess.token_types),
            receipt_sha256=receipt,
            entities_detected=len(findings),
            suppressed_hard_negatives=suppressed_counter[0],
        )

    def redact_dict(
        self,
        data: dict[str, Any],
        *,
        session_id: str | None = None,
    ) -> tuple[dict[str, Any], PiiRedactionResult]:
        """Redact PII inside a Python dictionary and return the parsed redacted dict."""
        serialized = canonical_json(data)
        res = self.redact(serialized, session_id=session_id)
        return json.loads(res.redacted_text), res

    def restore(
        self,
        text: str,
        *,
        session_id: str | None = None,
        vault: dict[str, str] | None = None,
        token_types: dict[str, str] | None = None,
        role: str = "frontline_agent",
    ) -> str:
        """Restore vault tokens according to caller privilege tier (default-deny).

        Roles:
          - ``admin_compliance``: restores full plaintext values.
          - ``regional_manager``: restores partially masked values.
          - ``frontline_agent``: keeps opaque tokens for financial/national IDs and
            restores last-4 masked contact channels (phones/emails).
          - Any other role: default-deny (returns text with opaque tokens intact).
        """
        resolved_vault: dict[str, str] = {}
        resolved_types: dict[str, str] = {}

        if session_id and session_id in self._sessions:
            sess = self._sessions[session_id]
            resolved_vault.update(sess.vault)
            resolved_types.update(sess.token_types)
        if vault:
            resolved_vault.update(vault)
        if token_types:
            resolved_types.update(token_types)

        if role not in ("admin_compliance", "regional_manager", "frontline_agent"):
            return text

        out = text
        for token, original in resolved_vault.items():
            if token not in out:
                continue
            etype = resolved_types.get(token)
            if not etype:
                m = re.match(r"^\[PII_([A-Z0-9_]+)_\d+\]$", token)
                etype = m.group(1) if m else "UNKNOWN"

            if role == "admin_compliance":
                replacement = original
            elif role == "regional_manager":
                replacement = _mask_for_manager(etype, original)
            else:  # frontline_agent
                if etype in _HIGH_SENSITIVITY_TYPES:
                    replacement = token
                else:
                    replacement = _mask_contact_for_frontline(etype, original)
            out = out.replace(token, replacement)
        return out
