package cn.nexusclaw.guard;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Zero-dependency cryptographic and canonical serialization primitives for NexusClaw Guard.
 * Uses only standard JDK 17 {@link MessageDigest} (SHA-256).
 */
public final class GuardCrypto {

    public static final String GENESIS_HASH =
            "0000000000000000000000000000000000000000000000000000000000000000";

    private GuardCrypto() {
    }

    public static String utcNowIso() {
        return Instant.now().toString();
    }

    /**
     * Produces deterministic canonical JSON with recursively lexicographically sorted object keys.
     */
    public static String canonicalJson(Object value) {
        StringBuilder sb = new StringBuilder();
        writeCanonical(value, sb);
        return sb.toString();
    }

    private static void writeCanonical(Object value, StringBuilder sb) {
        if (value == null) {
            sb.append("null");
            return;
        }
        if (value instanceof String s) {
            writeJsonString(s, sb);
            return;
        }
        if (value instanceof Boolean b) {
            sb.append(b ? "true" : "false");
            return;
        }
        if (value instanceof Integer || value instanceof Long || value instanceof Short || value instanceof Byte) {
            sb.append(value);
            return;
        }
        if (value instanceof Double d) {
            if (!Double.isFinite(d)) {
                throw new IllegalArgumentException("Non-finite double cannot be canonically hashed");
            }
            if (d == 0.0) {
                sb.append(0L);
            } else if (d == Math.rint(d) && Math.abs(d) < 9e15) {
                sb.append(d.longValue());
            } else {
                sb.append(d);
            }
            return;
        }
        if (value instanceof Float f) {
            if (!Float.isFinite(f)) {
                throw new IllegalArgumentException("Non-finite float cannot be canonically hashed");
            }
            double d = f.doubleValue();
            if (d == 0.0) {
                sb.append(0L);
            } else if (d == Math.rint(d) && Math.abs(d) < 9e15) {
                sb.append((long) d);
            } else {
                sb.append(f);
            }
            return;
        }
        if (value instanceof Number n) {
            sb.append(n);
            return;
        }
        if (value instanceof Map<?, ?> map) {
            TreeMap<String, Object> sorted = new TreeMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                sorted.put(String.valueOf(entry.getKey()), entry.getValue());
            }
            sb.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> entry : sorted.entrySet()) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                writeJsonString(entry.getKey(), sb);
                sb.append(':');
                writeCanonical(entry.getValue(), sb);
            }
            sb.append('}');
            return;
        }
        if (value instanceof Collection<?> col) {
            sb.append('[');
            boolean first = true;
            for (Object item : col) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                writeCanonical(item, sb);
            }
            sb.append(']');
            return;
        }
        if (value.getClass().isArray()) {
            int len = java.lang.reflect.Array.getLength(value);
            sb.append('[');
            for (int i = 0; i < len; i++) {
                if (i > 0) {
                    sb.append(',');
                }
                writeCanonical(java.lang.reflect.Array.get(value, i), sb);
            }
            sb.append(']');
            return;
        }
        writeJsonString(String.valueOf(value), sb);
    }

    private static void writeJsonString(String s, StringBuilder sb) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }

    /**
     * Computes lowercase hexadecimal SHA-256 digest of a UTF-8 string.
     */
    public static String sha256String(String text) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                hex.append(Character.forDigit((b >>> 4) & 0xF, 16));
                hex.append(Character.forDigit(b & 0xF, 16));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable in JDK runtime", e);
        }
    }

    /**
     * Computes SHA-256 of canonical JSON representation of an arbitrary object graph.
     */
    public static String sha256Canonical(Object value) {
        return sha256String(canonicalJson(value));
    }

    /**
     * Constant-time UTF-8 string comparison using {@link MessageDigest#isEqual(byte[], byte[])}.
     */
    public static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8)
        );
    }

    /**
     * Deep-copies plain Map/List structures used across governance payloads and snapshots.
     */
    public static Object deepCopy(Object value) {
        if (value == null || value instanceof String || value instanceof Number || value instanceof Boolean) {
            return value;
        }
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> copy = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : map.entrySet()) {
                copy.put(String.valueOf(e.getKey()), deepCopy(e.getValue()));
            }
            return copy;
        }
        if (value instanceof Collection<?> col) {
            List<Object> copy = new ArrayList<>(col.size());
            for (Object item : col) {
                copy.add(deepCopy(item));
            }
            return copy;
        }
        return String.valueOf(value);
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> deepCopyMap(Map<String, Object> map) {
        if (map == null) {
            return new LinkedHashMap<>();
        }
        return (Map<String, Object>) deepCopy(map);
    }

    /**
     * Immutable entry stored in a SHA-256 hash-chained audit ledger.
     */
    public static final class AuditEntry {
        public final int seq;
        public final String timestamp;
        public final String eventType;
        public final Map<String, Object> payload;
        public final String prevHash;
        public final String entryHash;

        public AuditEntry(
                int seq,
                String timestamp,
                String eventType,
                Map<String, Object> payload,
                String prevHash,
                String entryHash
        ) {
            this.seq = seq;
            this.timestamp = timestamp;
            this.eventType = eventType;
            this.payload = payload;
            this.prevHash = prevHash;
            this.entryHash = entryHash;
        }

        public Map<String, Object> toMap() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("seq", seq);
            out.put("timestamp", timestamp);
            out.put("event_type", eventType);
            out.put("payload", deepCopyMap(payload));
            out.put("prev_hash", prevHash);
            out.put("entry_hash", entryHash);
            return out;
        }
    }

    /**
     * Result of verifying a hash-chained audit ledger.
     */
    public static final class ChainVerification {
        public final boolean valid;
        public final int entriesVerified;
        public final Integer brokenAtSeq;
        public final String reason;

        public ChainVerification(boolean valid, int entriesVerified, Integer brokenAtSeq, String reason) {
            this.valid = valid;
            this.entriesVerified = entriesVerified;
            this.brokenAtSeq = brokenAtSeq;
            this.reason = reason;
        }
    }

    /**
     * Append-only SHA-256 hash-chained audit ledger with cryptographic integrity verification.
     */
    public static final class HashChainLedger {
        private final List<AuditEntry> entries = new ArrayList<>();

        public synchronized AuditEntry append(String eventType, Map<String, Object> payload) {
            int seq = entries.size() + 1;
            String prevHash = entries.isEmpty() ? GENESIS_HASH : entries.get(entries.size() - 1).entryHash;
            String ts = utcNowIso();
            Map<String, Object> copiedPayload = deepCopyMap(payload);
            String entryHash = computeEntryHash(seq, ts, eventType, copiedPayload, prevHash);
            AuditEntry entry = new AuditEntry(seq, ts, eventType, copiedPayload, prevHash, entryHash);
            entries.add(entry);
            return entry;
        }

        public synchronized List<AuditEntry> getEntries() {
            return Collections.unmodifiableList(new ArrayList<>(entries));
        }

        /**
         * Package-private mutable list hook solely for tamper-detection unit tests.
         */
        synchronized List<AuditEntry> mutableEntriesForTest() {
            return entries;
        }

        public synchronized String latestHash() {
            return entries.isEmpty() ? GENESIS_HASH : entries.get(entries.size() - 1).entryHash;
        }

        public synchronized ChainVerification verify() {
            String expectedPrev = GENESIS_HASH;
            for (int i = 0; i < entries.size(); i++) {
                AuditEntry e = entries.get(i);
                int expectedSeq = i + 1;
                if (e.seq != expectedSeq) {
                    return new ChainVerification(false, i, e.seq, "Sequence mismatch at index " + i);
                }
                if (!constantTimeEquals(e.prevHash, expectedPrev)) {
                    return new ChainVerification(false, i, e.seq, "Previous hash link mismatch at seq " + e.seq);
                }
                String recomputed = computeEntryHash(e.seq, e.timestamp, e.eventType, e.payload, e.prevHash);
                if (!constantTimeEquals(e.entryHash, recomputed)) {
                    return new ChainVerification(false, i, e.seq, "Entry hash tamper detected at seq " + e.seq);
                }
                expectedPrev = e.entryHash;
            }
            return new ChainVerification(true, entries.size(), null, "OK");
        }

        private static String computeEntryHash(
                int seq,
                String timestamp,
                String eventType,
                Map<String, Object> payload,
                String prevHash
        ) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("seq", seq);
            body.put("timestamp", timestamp);
            body.put("event_type", eventType);
            body.put("payload", payload);
            body.put("prev_hash", prevHash);
            return sha256Canonical(body);
        }
    }
}
