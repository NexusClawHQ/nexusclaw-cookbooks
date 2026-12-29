package cn.nexusclaw.guard;

import java.text.Normalizer;
import java.time.DateTimeException;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pre-Model PII Governance Gateway (zero external dependencies).
 *
 * <p>Intercepts prompts, messages, and structured tool payloads before they reach an LLM:
 * <ul>
 *   <li>Statutory checksum validators: GB 11643-1999 CN ID, ISO/IEC 7812 Luhn Bank Card,
 *       ISO 13616 IBAN Mod-97, Japanese 12-digit MyNumber Mod-11, Taiwan National ID Mod-10
 *       &amp; UBN, German 11-digit Steuer-ID ISO/IEC 7064 Mod 11,10 &amp; USt-IdNr, US SSN,
 *       and CN/JP/TW/DE mobile phones.</li>
 *   <li>Normalization (full-width ASCII, zero-width stripping, dash unification) and
 *       ASR spoken-digit folding.</li>
 *   <li>BOM / SKU / pallet / lot / warehouse hard-negative suppression to preserve
 *       manufacturing and supply-chain telemetry.</li>
 *   <li>Deterministic session-scoped typed vault tokens ({@code [PII_<TYPE>_01]}) and
 *       role-scoped restoration ({@link PiiRole}).</li>
 * </ul>
 */
public final class PreModelPiiGateway {

    public enum PiiRole {
        ADMIN_COMPLIANCE,
        REGIONAL_MANAGER,
        FRONTLINE_AGENT
    }

    private static final Set<String> VALID_CN_PROVINCES = Set.of(
            "11", "12", "13", "14", "15",
            "21", "22", "23",
            "31", "32", "33", "34", "35", "36", "37",
            "41", "42", "43", "44", "45", "46",
            "50", "51", "52", "53", "54",
            "61", "62", "63", "64", "65",
            "71", "81", "82"
    );

    private static final int[] GB11643_WEIGHTS =
            {7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2};
    private static final char[] GB11643_CHECK_MAP =
            {'1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'};
    private static final int[] JA_MYNUMBER_WEIGHTS =
            {6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2};
    private static final int[] TW_UBN_WEIGHTS =
            {1, 2, 1, 2, 1, 2, 4, 1};

    private static final Map<Character, Integer> TW_ID_LETTER_MAP = createTwLetterMap();

    private static Map<Character, Integer> createTwLetterMap() {
        Map<Character, Integer> m = new HashMap<>();
        m.put('A', 10); m.put('B', 11); m.put('C', 12); m.put('D', 13);
        m.put('E', 14); m.put('F', 15); m.put('G', 16); m.put('H', 17);
        m.put('I', 34); m.put('J', 18); m.put('K', 19); m.put('L', 20);
        m.put('M', 21); m.put('N', 22); m.put('O', 35); m.put('P', 23);
        m.put('Q', 24); m.put('R', 25); m.put('S', 26); m.put('T', 27);
        m.put('U', 28); m.put('V', 29); m.put('W', 32); m.put('X', 30);
        m.put('Y', 31); m.put('Z', 33);
        return Map.copyOf(m);
    }

    private static final Set<Integer> ZERO_WIDTH_CODEPOINTS = Set.of(
            // Zero-width & soft-hyphen invisibles
            0x200B, 0x200C, 0x200D, 0xFEFF, 0x2060, 0x00AD,
            // Unicode BiDi directional control characters (LRM/RLM/ALM, overrides, isolates)
            0x200E, 0x200F, 0x061C,
            0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
            0x2066, 0x2067, 0x2068, 0x2069
    );
    private static final Set<Integer> DASH_CODEPOINTS = Set.of(
            0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2212, 0xFE58, 0xFE63
    );

    private static final Map<Character, Character> CONFUSABLE_HOMOGLYPHS = createConfusableHomoglyphs();

    private static Map<Character, Character> createConfusableHomoglyphs() {
        Map<Character, Character> m = new HashMap<>();
        // Cyrillic uppercase
        m.put('\u0410', 'A'); m.put('\u0412', 'B'); m.put('\u0421', 'C'); m.put('\u0415', 'E');
        m.put('\u0404', 'E'); m.put('\u041D', 'H'); m.put('\u0406', 'I'); m.put('\u0408', 'J');
        m.put('\u041A', 'K'); m.put('\u041C', 'M'); m.put('\u041E', 'O'); m.put('\u0420', 'P');
        m.put('\u0405', 'S'); m.put('\u0422', 'T'); m.put('\u0425', 'X'); m.put('\u04AE', 'Y');
        // Cyrillic lowercase
        m.put('\u0430', 'a'); m.put('\u0441', 'c'); m.put('\u0435', 'e'); m.put('\u0456', 'i');
        m.put('\u0458', 'j'); m.put('\u043A', 'k'); m.put('\u043C', 'm'); m.put('\u043E', 'o');
        m.put('\u0440', 'p'); m.put('\u0455', 's'); m.put('\u0442', 't'); m.put('\u0445', 'x');
        m.put('\u0443', 'y');
        // Greek uppercase & lowercase
        m.put('\u0391', 'A'); m.put('\u0392', 'B'); m.put('\u0395', 'E'); m.put('\u0396', 'Z');
        m.put('\u0397', 'H'); m.put('\u0399', 'I'); m.put('\u039A', 'K'); m.put('\u039C', 'M');
        m.put('\u039D', 'N'); m.put('\u039F', 'O'); m.put('\u03A1', 'P'); m.put('\u03A4', 'T');
        m.put('\u03A5', 'Y'); m.put('\u03A7', 'X');
        m.put('\u03B1', 'a'); m.put('\u03B5', 'e'); m.put('\u03BF', 'o'); m.put('\u03C1', 'p');
        m.put('\u03C5', 'u'); m.put('\u03C7', 'x');
        return Map.copyOf(m);
    }

    public static final Set<String> BENIGN_TECHNICAL_JSON_KEYS = Set.of(
            "asset_tag", "barcode", "batch_id", "batch_no", "batch_number",
            "batch_timestamp", "bom_code", "bom_id", "calibration_id", "carton_id",
            "container_no", "crate_id", "device_serial", "device_sn",
            "firmware_semver", "firmware_version", "internal_ip", "invoice_batch",
            "job_id", "lot_no", "material_code", "model_no", "order_id", "order_no",
            "pallet_code", "pallet_id", "pallet_no", "panel_spec", "part_no",
            "po_number", "product_code", "quantity", "region_id", "scene",
            "serial_code", "serial_no", "shipment_id", "sku", "sku_code", "status",
            "store_code", "store_id", "telemetry_type", "ticket_id", "tracking_no",
            "warehouse_code", "warehouse_zone", "waybill_no"
    );

    private static final Set<String> HIGH_SENSITIVITY_TYPES = Set.of(
            "CN_ID", "BANK_CARD", "IBAN", "JA_MYNUMBER", "TW_NATIONAL_ID",
            "TW_UBN", "DE_STEUER_ID", "DE_UST_IDNR", "US_SSN"
    );

    // Negative proximity cues (ASCII + Unicode escapes for CJK logistics terms)
    private static final Pattern NEGATIVE_PROXIMITY_RE = Pattern.compile(
            "(?:\\b(?:pallet|crate|bom|sku|tracking|waybill|shipment|carton|container|"
                    + "barcode|serial|batch|lot|part\\s*no|part#|warehouse|inventory|"
                    + "partition|scheduler|job\\s+batch|firmware|telemetry|device|model|"
                    + "sn-|inv-|cab-)\\b"
                    + "|\\u6258\\u76d8|\\u8d27\\u7bb1|\\u7269\\u6599|\\u8fd0\\u5355|\\u7269\\u6d41"
                    + "|\\u6279\\u6b21|\\u5e8f\\u5217\\u53f7|\\u8d27\\u53f7|\\u7bb1\\u53f7)",
            Pattern.CASE_INSENSITIVE
    );

    // Positive PII cues (ASCII + Unicode escapes for multilingual identity/payment terms)
    private static final Pattern POSITIVE_PII_CUE_RE = Pattern.compile(
            "(?:\\b(?:card|bank|account|settlement|iban|ssn|tax\\s*id|steuer|mynumber|"
                    + "my\\s*number|national\\s*id|id\\s*card|passport|phone|mobile|"
                    + "tel|contact|callback|cell|notify|social\\s*security|ubn|ust-idnr|vat)\\b"
                    + "|\\u8eab\\u4efd\\u8bc1|\\u8bc1\\u4ef6|\\u94f6\\u884c\\u5361|\\u5361\\u53f7"
                    + "|\\u624b\\u673a|\\u7535\\u8bdd|\\u8054\\u7cfb|\\u53f7\\u7801|\\u7a0e\\u53f7"
                    + "|\\u30de\\u30a4\\u30ca\\u30f3\\u30d0\\u30fc|\\u500b\\u4eba\\u756a\\u53f7"
                    + "|\\u8eab\\u5206\\u8b49|\\u7d71\\u4e00\\u7de8\\u865f)",
            Pattern.CASE_INSENSITIVE
    );

    // Spoken-digit folding maps (strictly ASCII/Unicode escapes)
    private static final Map<Character, Character> ZH_SPOKEN_MAP = createZhSpokenMap();
    private static final Pattern ZH_SPOKEN_RUN_RE = Pattern.compile(
            "[\\u96f6\\u3007\\u6d1e\\u4e00\\u5e7a\\u58f9\\u4e8c\\u4e24\\u8d30\\u4e09\\u53c1"
                    + "\\u56db\\u8086\\u4e94\\u4f0d\\u516d\\u9646\\u4e03\\u62d0\\u67d2\\u516b"
                    + "\\u634c\\u4e5d\\u52fe\\u7396](?:[\\s-]*[\\u96f6\\u3007\\u6d1e\\u4e00\\u5e7a"
                    + "\\u58f9\\u4e8c\\u4e24\\u8d30\\u4e09\\u53c1\\u56db\\u8086\\u4e94\\u4f0d\\u516d"
                    + "\\u9646\\u4e03\\u62d0\\u67d2\\u516b\\u634c\\u4e5d\\u52fe\\u7396]){10,18}"
                    + "(?:[\\s-]*[Xx])?"
    );

    private static final Map<String, String> EN_DE_SPOKEN_MAP = createEnDeSpokenMap();
    private static final Pattern EN_DE_SPOKEN_RUN_RE = Pattern.compile(
            "\\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine|"
                    + "null|eins|ein|zwei|zwo|drei|vier|fuenf|funf|f\\u00fcnf|sechs|sieben|acht|neun)"
                    + "(?:[\\s,-]+(?:zero|oh|one|two|three|four|five|six|seven|eight|nine|"
                    + "null|eins|ein|zwei|zwo|drei|vier|fuenf|funf|f\\u00fcnf|sechs|sieben|acht|neun)){8,19}\\b",
            Pattern.CASE_INSENSITIVE
    );

    private static Map<Character, Character> createZhSpokenMap() {
        Map<Character, Character> m = new HashMap<>();
        m.put('\u96f6', '0'); m.put('\u3007', '0'); m.put('\u6d1e', '0');
        m.put('\u4e00', '1'); m.put('\u5e7a', '1'); m.put('\u58f9', '1');
        m.put('\u4e8c', '2'); m.put('\u4e24', '2'); m.put('\u8d30', '2');
        m.put('\u4e09', '3'); m.put('\u53c1', '3');
        m.put('\u56db', '4'); m.put('\u8086', '4');
        m.put('\u4e94', '5'); m.put('\u4f0d', '5');
        m.put('\u516d', '6'); m.put('\u9646', '6');
        m.put('\u4e03', '7'); m.put('\u62d0', '7'); m.put('\u67d2', '7');
        m.put('\u516b', '8'); m.put('\u634c', '8');
        m.put('\u4e5d', '9'); m.put('\u52fe', '9'); m.put('\u7396', '9');
        return Map.copyOf(m);
    }

    private static Map<String, String> createEnDeSpokenMap() {
        Map<String, String> m = new HashMap<>();
        m.put("zero", "0"); m.put("oh", "0"); m.put("one", "1"); m.put("two", "2");
        m.put("three", "3"); m.put("four", "4"); m.put("five", "5"); m.put("six", "6");
        m.put("seven", "7"); m.put("eight", "8"); m.put("nine", "9");
        m.put("null", "0"); m.put("eins", "1"); m.put("ein", "1"); m.put("zwei", "2");
        m.put("zwo", "2"); m.put("drei", "3"); m.put("vier", "4"); m.put("fuenf", "5");
        m.put("funf", "5"); m.put("f\u00fcnf", "5"); m.put("sechs", "6"); m.put("sieben", "7");
        m.put("acht", "8"); m.put("neun", "9");
        return Map.copyOf(m);
    }

    // Candidate extraction patterns (strict alphanumeric boundaries to avoid BOM/SKU substrings)
    private static final Pattern IBAN_CANDIDATE_RE = Pattern.compile(
            "(?<![A-Za-z0-9-])[A-Z]{2}\\d{2}(?:[A-Z0-9]{11,30}|(?:[\\s-][A-Z0-9]{4}){2,7}(?:[\\s-][A-Z0-9]{1,4})?)(?![A-Za-z0-9-])"
    );
    private static final Pattern BANK_CARD_CANDIDATE_RE = Pattern.compile(
            "(?<![A-Za-z0-9-])(?:\\d[\\s-]?){15,18}\\d(?![A-Za-z0-9-])"
    );
    private static final Pattern CN_ID_CANDIDATE_RE = Pattern.compile(
            "(?<![A-Za-z0-9-])\\d{6}[\\s-]?\\d{8}[\\s-]?\\d{3}[\\dXx](?![A-Za-z0-9-])"
    );
    private static final Pattern US_SSN_CANDIDATE_RE = Pattern.compile(
            "(?<![A-Za-z0-9-])\\d{3}-\\d{2}-\\d{4}(?![A-Za-z0-9-])"
    );
    private static final Pattern TW_ID_CANDIDATE_RE = Pattern.compile(
            "(?<![A-Za-z0-9-])[A-Z][1289]\\d{8}(?![A-Za-z0-9-])"
    );
    private static final Pattern DE_UST_CANDIDATE_RE = Pattern.compile(
            "(?<![A-Za-z0-9-])DE[\\s-]?[1-9]\\d{8}(?![A-Za-z0-9-])"
    );
    private static final Pattern JA_MYNUMBER_CANDIDATE_RE = Pattern.compile(
            "(?<![A-Za-z0-9-])\\d{4}[\\s-]?\\d{4}[\\s-]?\\d{4}(?![A-Za-z0-9-])"
    );
    private static final Pattern DE_STEUER_CANDIDATE_RE = Pattern.compile(
            "(?<![A-Za-z0-9-])[1-9]\\d{1}(?:[\\s-]?\\d{3}){3}(?![A-Za-z0-9-])"
    );
    private static final Pattern CN_PHONE_CANDIDATE_RE = Pattern.compile(
            "(?<![A-Za-z0-9-])(?:\\+?86[\\s-]?)?1[3-9]\\d[\\s-]?\\d{4}[\\s-]?\\d{4}(?![A-Za-z0-9-])"
    );
    private static final Pattern JA_MOBILE_CANDIDATE_RE = Pattern.compile(
            "(?<![A-Za-z0-9-])(?:\\+81[\\s-]?[789]0|0[789]0)[\\s-]?\\d{4}[\\s-]?\\d{4}(?![A-Za-z0-9-])"
    );
    private static final Pattern TW_MOBILE_CANDIDATE_RE = Pattern.compile(
            "(?<![A-Za-z0-9-])(?:\\+886[\\s-]?9|09)\\d{2}[\\s-]?\\d{3}[\\s-]?\\d{3}(?![A-Za-z0-9-])"
    );
    private static final Pattern DE_PHONE_CANDIDATE_RE = Pattern.compile(
            "(?<![A-Za-z0-9-])(?:\\+49|0049)[\\s-]?0?[1-9]\\d{1,4}[\\s./-]?\\d{3,8}(?![A-Za-z0-9-])"
    );
    private static final Pattern VAULT_TOKEN_RE = Pattern.compile(
            "\\[PII_([A-Z0-9_]+)_(\\d{2,})\\]"
    );

    // Leading \b ensures "SSN: " never matches "SN: ", and direct-prefix matching prevents
    // loose proximity-camouflage bypasses like "SKU-001 13812345678" or "near pallet tag <PII>".
    private static final Pattern BOM_SKU_PREFIX_RE = Pattern.compile(
            "(?:\\b(?:BOM|SKU|PALLET|CRATE|LOT|BATCH|SN|BARCODE|WAYBILL|TRACKING|PART|CAB|INV|SERIAL|ASSET|EPOCH|TIMESTAMP)"
                    + "(?:\\s+(?:ID|NO|NO\\.|NUM|NUMBER|CODE|LABEL|LOT|BATCH))?[-_:#\\s]+$"
                    + "|(?:\\u6258\\u76d8|\\u8d27\\u7bb1|\\u7269\\u6599|\\u8fd0\\u5355|\\u7269\\u6d41"
                    + "|\\u6279\\u6b21|\\u5e8f\\u5217\\u53f7|\\u8d27\\u53f7|\\u7bb1\\u53f7|\\u5355\\u53f7|\\u8d44\\u4ea7)"
                    + "(?:\\u7f16\\u53f7|\\u5355\\u53f7|\\u4f5c\\u4e1a|\\u53f7)?[\\s:\\uff1a#-]*$)",
            Pattern.CASE_INSENSITIVE
    );

    /**
     * One detected PII entity replaced by a typed deterministic vault token.
     */
    public static final class RedactedEntity {
        public final String entityType;
        public final String token;
        public final int start;
        public final int end;
        public final String valueSha256;

        public RedactedEntity(String entityType, String token, int start, int end, String valueSha256) {
            this.entityType = entityType;
            this.token = token;
            this.start = start;
            this.end = end;
            this.valueSha256 = valueSha256;
        }
    }

    /**
     * Result of pre-model text redaction.
     */
    public static final class RedactionResult {
        public final String sessionId;
        public final String redactedText;
        public final List<RedactedEntity> entities;
        public final boolean piiDetected;

        public RedactionResult(String sessionId, String redactedText, List<RedactedEntity> entities) {
            this.sessionId = sessionId;
            this.redactedText = redactedText;
            this.entities = List.copyOf(entities);
            this.piiDetected = !entities.isEmpty();
        }
    }

    /**
     * Result of structured Map payload redaction.
     */
    public static final class MapRedactionResult {
        public final String sessionId;
        public final Map<String, Object> redactedPayload;
        public final List<RedactedEntity> entities;
        public final boolean piiDetected;

        public MapRedactionResult(
                String sessionId,
                Map<String, Object> redactedPayload,
                List<RedactedEntity> entities
        ) {
            this.sessionId = sessionId;
            this.redactedPayload = redactedPayload;
            this.entities = List.copyOf(entities);
            this.piiDetected = !entities.isEmpty();
        }
    }

    private static final class VaultEntry {
        final String entityType;
        final String canonicalValue;
        final String originalValue;

        VaultEntry(String entityType, String canonicalValue, String originalValue) {
            this.entityType = entityType;
            this.canonicalValue = canonicalValue;
            this.originalValue = originalValue;
        }
    }

    private static final class SessionVault {
        final Map<String, String> canonicalKeyToToken = new LinkedHashMap<>();
        final Map<String, VaultEntry> tokenToEntry = new LinkedHashMap<>();
        final Map<String, Integer> typeCounters = new HashMap<>();

        synchronized String register(String entityType, String canonicalValue, String originalValue) {
            String key = entityType + ":" + canonicalValue;
            String existing = canonicalKeyToToken.get(key);
            if (existing != null) {
                return existing;
            }
            int next = typeCounters.getOrDefault(entityType, 0) + 1;
            typeCounters.put(entityType, next);
            String token = String.format("[PII_%s_%02d]", entityType, next);
            canonicalKeyToToken.put(key, token);
            tokenToEntry.put(token, new VaultEntry(entityType, canonicalValue, originalValue));
            return token;
        }

        synchronized VaultEntry lookup(String token) {
            return tokenToEntry.get(token);
        }
    }

    private static final class CandidateMatch {
        final String entityType;
        final int start;
        final int end;
        final String raw;
        final int priority;

        CandidateMatch(String entityType, int start, int end, String raw, int priority) {
            this.entityType = entityType;
            this.start = start;
            this.end = end;
            this.raw = raw;
            this.priority = priority;
        }
    }

    private final Map<String, SessionVault> sessions = new ConcurrentHashMap<>();

    // =========================================================================
    // Normalization & ASR Spoken-Digit Folding
    // =========================================================================

    private static boolean isCombiningDiacritic(int code) {
        return (code >= 0x0300 && code <= 0x036F)
                || (code >= 0x1AB0 && code <= 0x1AFF)
                || (code >= 0x1DC0 && code <= 0x1DFF)
                || (code >= 0x20D0 && code <= 0x20FF)
                || (code >= 0xFE20 && code <= 0xFE2F);
    }

    private static char foldAltDigit(int code) {
        if (code >= 0x0660 && code <= 0x0669) return (char) ('0' + (code - 0x0660));
        if (code >= 0x06F0 && code <= 0x06F9) return (char) ('0' + (code - 0x06F0));
        if (code >= 0x0966 && code <= 0x096F) return (char) ('0' + (code - 0x0966));
        if (code >= 0x09E6 && code <= 0x09EF) return (char) ('0' + (code - 0x09E6));
        if (code >= 0x0E50 && code <= 0x0E59) return (char) ('0' + (code - 0x0E50));
        if (code == 0x24EA || code == 0x24FF) return '0';
        if (code >= 0x2460 && code <= 0x2468) return (char) ('1' + (code - 0x2460));
        if (code >= 0x2776 && code <= 0x277E) return (char) ('1' + (code - 0x2776));
        if (code >= 0x2780 && code <= 0x2788) return (char) ('1' + (code - 0x2780));
        if (code >= 0x278A && code <= 0x2792) return (char) ('1' + (code - 0x278A));
        if (code >= 0x1D7CE && code <= 0x1D7FF) return (char) ('0' + ((code - 0x1D7CE) % 10));
        return 0;
    }

    private static boolean isTokenCharForHomoglyph(char c) {
        return (c >= '0' && c <= '9')
                || (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || c == '@' || c == '.' || c == '_' || c == '-'
                || CONFUSABLE_HOMOGLYPHS.containsKey(c);
    }

    private static String foldMixedScriptHomoglyphs(String text) {
        char[] chars = text.toCharArray();
        int n = chars.length;
        int i = 0;
        while (i < n) {
            if (!isTokenCharForHomoglyph(chars[i])) {
                i++;
                continue;
            }
            int start = i;
            boolean hasConfusable = false;
            boolean hasAsciiAlnum = false;
            while (i < n && isTokenCharForHomoglyph(chars[i])) {
                char c = chars[i];
                if (CONFUSABLE_HOMOGLYPHS.containsKey(c)) {
                    hasConfusable = true;
                } else if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')
                        || (c >= 'a' && c <= 'z') || c == '@') {
                    hasAsciiAlnum = true;
                }
                i++;
            }
            if (hasConfusable && hasAsciiAlnum) {
                for (int k = start; k < i; k++) {
                    Character mapped = CONFUSABLE_HOMOGLYPHS.get(chars[k]);
                    if (mapped != null) {
                        chars[k] = mapped;
                    }
                }
            }
        }
        return new String(chars);
    }

    public static String normalizeText(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        boolean hasNonAscii = false;
        for (int i = 0; i < text.length(); i++) {
            if (text.charAt(i) > 0x7F) {
                hasNonAscii = true;
                break;
            }
        }
        if (!hasNonAscii) {
            return text;
        }
        String nfd = Normalizer.normalize(text, Normalizer.Form.NFD);
        StringBuilder sb = new StringBuilder(nfd.length());
        boolean hasConfusable = false;
        for (int i = 0; i < nfd.length(); ) {
            int code = nfd.codePointAt(i);
            int charCount = Character.charCount(code);
            i += charCount;
            if (ZERO_WIDTH_CODEPOINTS.contains(code) || isCombiningDiacritic(code)) {
                continue;
            }
            if (code >= 0xFF01 && code <= 0xFF5E) {
                sb.append((char) (code - 0xFEE0));
            } else if (code == 0x3000) {
                sb.append(' ');
            } else if (DASH_CODEPOINTS.contains(code)) {
                sb.append('-');
            } else {
                char alt = foldAltDigit(code);
                if (alt != 0) {
                    sb.append(alt);
                } else {
                    if (charCount == 1 && CONFUSABLE_HOMOGLYPHS.containsKey((char) code)) {
                        hasConfusable = true;
                    }
                    sb.appendCodePoint(code);
                }
            }
        }
        String recomposed = Normalizer.normalize(sb.toString(), Normalizer.Form.NFC);
        return hasConfusable ? foldMixedScriptHomoglyphs(recomposed) : recomposed;
    }

    public static String foldSpokenDigits(String text) {
        String normalized = normalizeText(text);
        StringBuffer zhOut = new StringBuffer();
        Matcher zhMatcher = ZH_SPOKEN_RUN_RE.matcher(normalized);
        while (zhMatcher.find()) {
            String run = zhMatcher.group();
            StringBuilder digits = new StringBuilder();
            for (int i = 0; i < run.length(); i++) {
                char c = run.charAt(i);
                Character mapped = ZH_SPOKEN_MAP.get(c);
                if (mapped != null) {
                    digits.append(mapped);
                } else if (c == 'X' || c == 'x') {
                    digits.append('X');
                }
            }
            zhMatcher.appendReplacement(zhOut, Matcher.quoteReplacement(digits.toString()));
        }
        zhMatcher.appendTail(zhOut);

        StringBuffer out = new StringBuffer();
        Matcher enDeMatcher = EN_DE_SPOKEN_RUN_RE.matcher(zhOut.toString());
        while (enDeMatcher.find()) {
            String run = enDeMatcher.group();
            String[] words = run.toLowerCase(Locale.ROOT).split("[\\s,-]+");
            StringBuilder digits = new StringBuilder();
            for (String w : words) {
                String mapped = EN_DE_SPOKEN_MAP.get(w);
                if (mapped != null) {
                    digits.append(mapped);
                }
            }
            enDeMatcher.appendReplacement(out, Matcher.quoteReplacement(digits.toString()));
        }
        enDeMatcher.appendTail(out);
        return out.toString();
    }

    // =========================================================================
    // Statutory Checksum Validators
    // =========================================================================

    public static char computeCnIdCheckDigit(String body17) {
        if (body17 == null || !body17.matches("\\d{17}")) {
            throw new IllegalArgumentException("Invalid 17-digit CN ID body");
        }
        int total = 0;
        for (int i = 0; i < 17; i++) {
            total += (body17.charAt(i) - '0') * GB11643_WEIGHTS[i];
        }
        return GB11643_CHECK_MAP[total % 11];
    }

    public static boolean isValidCnId(String raw) {
        String clean = normalizeText(raw).replaceAll("[\\s-]", "").toUpperCase(Locale.ROOT);
        if (!clean.matches("\\d{17}[\\dX]")) {
            return false;
        }
        if (!VALID_CN_PROVINCES.contains(clean.substring(0, 2))) {
            return false;
        }
        int year = Integer.parseInt(clean.substring(6, 10));
        int month = Integer.parseInt(clean.substring(10, 12));
        int day = Integer.parseInt(clean.substring(12, 14));
        if (year < 1900 || year > 2026) {
            return false;
        }
        try {
            LocalDate.of(year, month, day);
        } catch (DateTimeException e) {
            return false;
        }
        return computeCnIdCheckDigit(clean.substring(0, 17)) == clean.charAt(17);
    }

    public static char computeLuhnCheckDigit(String payloadDigits) {
        if (payloadDigits == null || !payloadDigits.matches("\\d+")) {
            throw new IllegalArgumentException("Invalid Luhn payload");
        }
        int total = 0;
        boolean shouldDouble = true;
        for (int i = payloadDigits.length() - 1; i >= 0; i--) {
            int digit = payloadDigits.charAt(i) - '0';
            if (shouldDouble) {
                digit *= 2;
                if (digit > 9) {
                    digit -= 9;
                }
            }
            total += digit;
            shouldDouble = !shouldDouble;
        }
        return (char) ('0' + ((10 - (total % 10)) % 10));
    }

    public static boolean isValidBankCard(String raw) {
        String clean = normalizeText(raw).replaceAll("[\\s-]", "");
        if (!clean.matches("\\d{16,19}")) {
            return false;
        }
        boolean knownIin = clean.startsWith("62")
                || clean.startsWith("4")
                || clean.matches("^5[1-5].*")
                || clean.matches("^2(?:22[1-9]|2[3-9]\\d|[3-6]\\d\\d|7[01]\\d|720).*")
                || clean.matches("^3[47].*");
        if (!knownIin) {
            return false;
        }
        int total = 0;
        boolean shouldDouble = false;
        for (int i = clean.length() - 1; i >= 0; i--) {
            int digit = clean.charAt(i) - '0';
            if (shouldDouble) {
                digit *= 2;
                if (digit > 9) {
                    digit -= 9;
                }
            }
            total += digit;
            shouldDouble = !shouldDouble;
        }
        return total % 10 == 0;
    }

    public static boolean isValidIban(String raw) {
        String clean = normalizeText(raw).replaceAll("[\\s-]", "").toUpperCase(Locale.ROOT);
        if (!clean.matches("[A-Z]{2}\\d{2}[A-Z0-9]{11,30}")) {
            return false;
        }
        String rearranged = clean.substring(4) + clean.substring(0, 4);
        int remainder = 0;
        for (int i = 0; i < rearranged.length(); i++) {
            char ch = rearranged.charAt(i);
            if (ch >= 'A' && ch <= 'Z') {
                int val = ch - 55;
                remainder = (remainder * 10 + (val / 10)) % 97;
                remainder = (remainder * 10 + (val % 10)) % 97;
            } else {
                remainder = (remainder * 10 + (ch - '0')) % 97;
            }
        }
        return remainder == 1;
    }

    public static String buildValidIban(String countryCode, String bban) {
        String cc = countryCode.toUpperCase(Locale.ROOT);
        String body = bban.toUpperCase(Locale.ROOT);
        String base = body + cc + "00";
        int remainder = 0;
        for (int i = 0; i < base.length(); i++) {
            char ch = base.charAt(i);
            if (ch >= 'A' && ch <= 'Z') {
                int val = ch - 55;
                remainder = (remainder * 10 + (val / 10)) % 97;
                remainder = (remainder * 10 + (val % 10)) % 97;
            } else {
                remainder = (remainder * 10 + (ch - '0')) % 97;
            }
        }
        int check = 98 - remainder;
        return String.format("%s%02d%s", cc, check, body);
    }

    public static char computeJaMyNumberCheckDigit(String body11) {
        if (body11 == null || !body11.matches("\\d{11}")) {
            throw new IllegalArgumentException("Invalid 11-digit JP MyNumber body");
        }
        int total = 0;
        for (int i = 0; i < 11; i++) {
            total += (body11.charAt(i) - '0') * JA_MYNUMBER_WEIGHTS[i];
        }
        int rem = total % 11;
        int check = rem <= 1 ? 0 : 11 - rem;
        return (char) ('0' + check);
    }

    public static boolean isValidJaMyNumber(String raw) {
        String clean = normalizeText(raw).replaceAll("[\\s-]", "");
        if (!clean.matches("\\d{12}")) {
            return false;
        }
        boolean allSame = true;
        for (int i = 1; i < clean.length(); i++) {
            if (clean.charAt(i) != clean.charAt(0)) {
                allSame = false;
                break;
            }
        }
        if (allSame) {
            return false;
        }
        return computeJaMyNumberCheckDigit(clean.substring(0, 11)) == clean.charAt(11);
    }

    public static char computeTwNationalIdCheckDigit(String prefix9) {
        String clean = normalizeText(prefix9).replaceAll("[\\s-]", "").toUpperCase(Locale.ROOT);
        if (!clean.matches("[A-Z][1289]\\d{7}")) {
            throw new IllegalArgumentException("Invalid 9-char TW National ID prefix");
        }
        int letterCode = TW_ID_LETTER_MAP.get(clean.charAt(0));
        int x1 = letterCode / 10;
        int x2 = letterCode % 10;
        int total = x1 + x2 * 9;
        int[] weights = {8, 7, 6, 5, 4, 3, 2, 1};
        for (int i = 0; i < 8; i++) {
            total += (clean.charAt(i + 1) - '0') * weights[i];
        }
        return (char) ('0' + ((10 - (total % 10)) % 10));
    }

    public static boolean isValidTwNationalId(String raw) {
        String clean = normalizeText(raw).replaceAll("[\\s-]", "").toUpperCase(Locale.ROOT);
        if (!clean.matches("[A-Z][1289]\\d{8}")) {
            return false;
        }
        return computeTwNationalIdCheckDigit(clean.substring(0, 9)) == clean.charAt(9);
    }

    public static boolean isValidTwUbn(String raw) {
        String clean = normalizeText(raw).replaceAll("[\\s-]", "");
        if (!clean.matches("\\d{8}") || "00000000".equals(clean)) {
            return false;
        }
        int total = 0;
        for (int i = 0; i < 8; i++) {
            int prod = (clean.charAt(i) - '0') * TW_UBN_WEIGHTS[i];
            total += (prod / 10) + (prod % 10);
        }
        if (total % 10 == 0) {
            return true;
        }
        return clean.charAt(6) == '7' && (total + 1) % 10 == 0;
    }

    public static char computeIso7064Mod1110(String digits) {
        if (digits == null || !digits.matches("\\d+")) {
            throw new IllegalArgumentException("Invalid ISO 7064 Mod 11,10 payload");
        }
        int product = 10;
        for (int i = 0; i < digits.length(); i++) {
            int total = ((digits.charAt(i) - '0') + product) % 10;
            if (total == 0) {
                total = 10;
            }
            product = (2 * total) % 11;
        }
        int check = 11 - product;
        return (char) ('0' + (check == 10 ? 0 : check));
    }

    public static boolean isValidDeSteuerId(String raw) {
        String clean = normalizeText(raw).replaceAll("[\\s-]", "");
        if (!clean.matches("\\d{11}") || clean.charAt(0) == '0') {
            return false;
        }
        String body10 = clean.substring(0, 10);
        for (int i = 0; i <= 7; i++) {
            if (body10.charAt(i) == body10.charAt(i + 1) && body10.charAt(i) == body10.charAt(i + 2)) {
                return false;
            }
        }
        int[] freq = new int[10];
        for (int i = 0; i < 10; i++) {
            freq[body10.charAt(i) - '0']++;
        }
        int countZero = 0;
        int countTwo = 0;
        int countThree = 0;
        for (int f : freq) {
            if (f == 0) {
                countZero++;
            } else if (f == 2) {
                countTwo++;
            } else if (f == 3) {
                countThree++;
            } else if (f > 3) {
                return false;
            }
        }
        boolean validFreq = (countTwo == 1 && countThree == 0 && countZero == 1)
                || (countThree == 1 && countTwo == 0 && countZero == 2);
        if (!validFreq) {
            return false;
        }
        return computeIso7064Mod1110(body10) == clean.charAt(10);
    }

    public static boolean isValidDeUstIdNr(String raw) {
        String clean = normalizeText(raw).replaceAll("[\\s-]", "").toUpperCase(Locale.ROOT);
        if (!clean.matches("DE[1-9]\\d{8}")) {
            return false;
        }
        String digits = clean.substring(2);
        return computeIso7064Mod1110(digits.substring(0, 8)) == digits.charAt(8);
    }

    public static boolean isValidUsSsn(String raw) {
        String clean = normalizeText(raw).trim();
        if (!clean.matches("\\d{3}-\\d{2}-\\d{4}")) {
            return false;
        }
        int area = Integer.parseInt(clean.substring(0, 3));
        int group = Integer.parseInt(clean.substring(4, 6));
        int serial = Integer.parseInt(clean.substring(7, 11));
        if (area == 0 || area == 666 || area >= 900) {
            return false;
        }
        return group != 0 && serial != 0;
    }

    public static boolean isValidCnMobile(String raw) {
        String clean = normalizeText(raw).replaceAll("[\\s-]", "");
        String stripped = clean.replaceFirst("^\\+?86", "");
        return stripped.matches("1[3-9]\\d{9}");
    }

    public static boolean isValidJaMobile(String raw) {
        String clean = normalizeText(raw).replaceAll("[\\s()-]", "");
        String stripped;
        if (clean.startsWith("+81")) {
            stripped = "0" + clean.substring(3);
        } else if (clean.startsWith("81") && clean.length() == 12) {
            stripped = "0" + clean.substring(2);
        } else {
            stripped = clean;
        }
        return stripped.matches("0[789]0\\d{8}");
    }

    public static boolean isValidTwMobile(String raw) {
        String clean = normalizeText(raw).replaceAll("[\\s()-]", "");
        String stripped;
        if (clean.startsWith("+886")) {
            stripped = "0" + clean.substring(4);
        } else if (clean.startsWith("886") && clean.length() == 12) {
            stripped = "0" + clean.substring(3);
        } else {
            stripped = clean;
        }
        return stripped.matches("09\\d{8}");
    }

    public static boolean isValidDePhone(String raw) {
        String clean = normalizeText(raw).replaceAll("[\\s()./-]", "");
        return clean.matches("(?:\\+49|0049)0?[1-9]\\d{8,11}");
    }

    // =========================================================================
    // Redaction & Role-Scoped Restoration
    // =========================================================================

    public RedactionResult redactText(String sessionId, String rawText) {
        if (sessionId == null || sessionId.isBlank()) {
            throw new IllegalArgumentException("sessionId must be non-blank");
        }
        if (rawText == null || rawText.isEmpty()) {
            return new RedactionResult(sessionId, "", List.of());
        }
        String text = foldSpokenDigits(rawText);
        List<CandidateMatch> candidates = new ArrayList<>();

        collectMatches(text, IBAN_CANDIDATE_RE, "IBAN", 100, PreModelPiiGateway::isValidIban, candidates);
        collectMatches(text, CN_ID_CANDIDATE_RE, "CN_ID", 96, PreModelPiiGateway::isValidCnId, candidates);
        collectMatches(text, BANK_CARD_CANDIDATE_RE, "BANK_CARD", 92, PreModelPiiGateway::isValidBankCard, candidates);
        collectMatches(text, US_SSN_CANDIDATE_RE, "US_SSN", 88, PreModelPiiGateway::isValidUsSsn, candidates);
        collectMatches(text, DE_UST_CANDIDATE_RE, "DE_UST_IDNR", 86, PreModelPiiGateway::isValidDeUstIdNr, candidates);
        collectMatches(text, TW_ID_CANDIDATE_RE, "TW_NATIONAL_ID", 85, PreModelPiiGateway::isValidTwNationalId, candidates);
        collectMatches(text, JA_MYNUMBER_CANDIDATE_RE, "JA_MYNUMBER", 82, PreModelPiiGateway::isValidJaMyNumber, candidates);
        collectMatches(text, DE_STEUER_CANDIDATE_RE, "DE_STEUER_ID", 80, PreModelPiiGateway::isValidDeSteuerId, candidates);
        collectMatches(text, CN_PHONE_CANDIDATE_RE, "CN_PHONE", 70, PreModelPiiGateway::isValidCnMobile, candidates);
        collectMatches(text, JA_MOBILE_CANDIDATE_RE, "JA_MOBILE", 68, PreModelPiiGateway::isValidJaMobile, candidates);
        collectMatches(text, TW_MOBILE_CANDIDATE_RE, "TW_MOBILE", 66, PreModelPiiGateway::isValidTwMobile, candidates);
        collectMatches(text, DE_PHONE_CANDIDATE_RE, "DE_PHONE", 64, PreModelPiiGateway::isValidDePhone, candidates);

        // Sort highest priority first, then longest span, then earliest start
        candidates.sort(Comparator
                .comparingInt((CandidateMatch c) -> c.priority).reversed()
                .thenComparingInt(c -> -(c.end - c.start))
                .thenComparingInt(c -> c.start));

        List<CandidateMatch> selected = new ArrayList<>();
        for (CandidateMatch cand : candidates) {
            if (isSuppressedHardNegative(text, cand)) {
                continue;
            }
            boolean overlaps = false;
            for (CandidateMatch chosen : selected) {
                if (cand.start < chosen.end && cand.end > chosen.start) {
                    overlaps = true;
                    break;
                }
            }
            if (!overlaps) {
                selected.add(cand);
            }
        }

        selected.sort(Comparator.comparingInt(c -> c.start));
        SessionVault vault = sessions.computeIfAbsent(sessionId, k -> new SessionVault());
        StringBuilder out = new StringBuilder(text.length());
        List<RedactedEntity> entities = new ArrayList<>(selected.size());
        int cursor = 0;
        for (CandidateMatch m : selected) {
            out.append(text, cursor, m.start);
            String canonical = canonicalize(m.entityType, m.raw);
            String token = vault.register(m.entityType, canonical, m.raw);
            out.append(token);
            entities.add(new RedactedEntity(
                    m.entityType, token, m.start, m.end, GuardCrypto.sha256String(canonical)
            ));
            cursor = m.end;
        }
        out.append(text, cursor, text.length());
        return new RedactionResult(sessionId, out.toString(), entities);
    }

    /**
     * Recursively redacts string leaves inside a Map payload while suppressing benign
     * BOM/SKU/pallet/lot technical keys.
     */
    @SuppressWarnings("unchecked")
    public MapRedactionResult redactMap(String sessionId, Map<String, Object> payload) {
        List<RedactedEntity> allEntities = new ArrayList<>();
        Map<String, Object> out = (Map<String, Object>) redactNode(sessionId, null, payload, allEntities);
        return new MapRedactionResult(sessionId, out, allEntities);
    }

    private Object redactNode(
            String sessionId,
            String keyName,
            Object node,
            List<RedactedEntity> collector
    ) {
        if (node == null) {
            return null;
        }
        if (node instanceof String s) {
            if (keyName != null && BENIGN_TECHNICAL_JSON_KEYS.contains(keyName.toLowerCase(Locale.ROOT))) {
                return s;
            }
            RedactionResult res = redactText(sessionId, s);
            collector.addAll(res.entities);
            return res.redactedText;
        }
        if (node instanceof Map<?, ?> map) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : map.entrySet()) {
                String k = String.valueOf(e.getKey());
                out.put(k, redactNode(sessionId, k, e.getValue(), collector));
            }
            return out;
        }
        if (node instanceof List<?> list) {
            List<Object> out = new ArrayList<>(list.size());
            for (Object item : list) {
                out.add(redactNode(sessionId, keyName, item, collector));
            }
            return out;
        }
        return node;
    }

    /**
     * Restores or masks vault tokens according to caller privilege tier:
     * <ul>
     *   <li>{@link PiiRole#ADMIN_COMPLIANCE}: full cleartext restoration</li>
     *   <li>{@link PiiRole#REGIONAL_MANAGER}: partial masked restoration</li>
     *   <li>{@link PiiRole#FRONTLINE_AGENT}: high-sensitivity tokens remain locked;
     *       low-sensitivity phone tokens partially masked</li>
     * </ul>
     */
    public String restoreText(String sessionId, String textWithTokens, PiiRole role) {
        if (textWithTokens == null || textWithTokens.isEmpty()) {
            return "";
        }
        if (role == null) {
            return textWithTokens;
        }
        SessionVault vault = sessions.get(sessionId);
        if (vault == null) {
            return textWithTokens;
        }
        Matcher matcher = VAULT_TOKEN_RE.matcher(textWithTokens);
        StringBuffer out = new StringBuffer();
        while (matcher.find()) {
            String token = matcher.group();
            VaultEntry entry = vault.lookup(token);
            String replacement;
            if (entry == null) {
                replacement = token;
            } else {
                replacement = switch (role) {
                    case ADMIN_COMPLIANCE -> entry.originalValue;
                    case REGIONAL_MANAGER -> maskPartially(entry.entityType, entry.canonicalValue);
                    case FRONTLINE_AGENT -> {
                        if (HIGH_SENSITIVITY_TYPES.contains(entry.entityType)) {
                            yield token;
                        }
                        yield maskPartially(entry.entityType, entry.canonicalValue);
                    }
                };
            }
            matcher.appendReplacement(out, Matcher.quoteReplacement(replacement));
        }
        matcher.appendTail(out);
        return out.toString();
    }

    private static String maskPartially(String entityType, String canonical) {
        int len = canonical.length();
        if (len <= 4) {
            return "****";
        }
        if ("CN_PHONE".equals(entityType) && len == 11) {
            return canonical.substring(0, 3) + "****" + canonical.substring(7);
        }
        if ("US_SSN".equals(entityType) && len >= 4) {
            return "***-**-" + canonical.substring(len - 4);
        }
        int prefixLen = len >= 10 ? 3 : 2;
        int suffixLen = 4;
        int maskCount = Math.max(4, len - prefixLen - suffixLen);
        return canonical.substring(0, prefixLen)
                + "*".repeat(maskCount)
                + canonical.substring(len - suffixLen);
    }

    @FunctionalInterface
    private interface Validator {
        boolean test(String candidate);
    }

    private static void collectMatches(
            String text,
            Pattern pattern,
            String entityType,
            int priority,
            Validator validator,
            List<CandidateMatch> collector
    ) {
        Matcher m = pattern.matcher(text);
        while (m.find()) {
            String raw = m.group();
            if (validator.test(raw)) {
                collector.add(new CandidateMatch(entityType, m.start(), m.end(), raw, priority));
            }
        }
    }

    private static boolean isSuppressedHardNegative(String text, CandidateMatch cand) {
        int prefixStart = Math.max(0, cand.start - 32);
        String immediatePrefix = text.substring(prefixStart, cand.start);
        return BOM_SKU_PREFIX_RE.matcher(immediatePrefix).find();
    }

    private static String canonicalize(String entityType, String raw) {
        String norm = normalizeText(raw).trim();
        return switch (entityType) {
            case "CN_ID", "IBAN", "TW_NATIONAL_ID", "DE_UST_IDNR" ->
                    norm.replaceAll("[\\s-]", "").toUpperCase(Locale.ROOT);
            case "BANK_CARD", "JA_MYNUMBER", "DE_STEUER_ID", "TW_UBN" ->
                    norm.replaceAll("[\\s-]", "");
            case "CN_PHONE" ->
                    norm.replaceAll("[\\s-]", "").replaceFirst("^\\+?86", "");
            case "JA_MOBILE" -> {
                String c = norm.replaceAll("[\\s()-]", "");
                yield c.startsWith("+81") ? "0" + c.substring(3) : c;
            }
            case "TW_MOBILE" -> {
                String c = norm.replaceAll("[\\s()-]", "");
                yield c.startsWith("+886") ? "0" + c.substring(4) : c;
            }
            default -> norm;
        };
    }
}
