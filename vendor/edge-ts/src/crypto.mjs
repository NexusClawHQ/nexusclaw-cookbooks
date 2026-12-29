/**
 * Web-Standard cryptographic and canonical JSON primitives for Edge runtimes.
 * Uses ONLY globalThis.crypto.subtle and TextEncoder (zero Node-specific imports).
 * Runs identically on Cloudflare Workers, Vercel Edge, Deno, Bun, and Node.js 22+.
 */

export const GENESIS_HASH =
  "0000000000000000000000000000000000000000000000000000000000000000";

const textEncoder = new TextEncoder();

export function utcNowIso() {
  return new Date().toISOString();
}

/**
 * Produces deterministic canonical JSON with recursively lexicographically sorted object keys.
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalJson(value) {
  if (value === null || value === undefined) {
    return "null";
  }
  const t = typeof value;
  if (t === "boolean") {
    return value ? "true" : "false";
  }
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("Non-finite number cannot be canonically hashed");
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  if (t === "object") {
    const obj = /** @type {Record<string, unknown>} */ (value);
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    const parts = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
    return `{${parts.join(",")}}`;
  }
  return JSON.stringify(String(value));
}

/**
 * Computes lowercase hexadecimal SHA-256 digest via Web Crypto API (crypto.subtle).
 * @param {string} text
 * @returns {Promise<string>}
 */
export async function sha256String(text) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("Web Crypto API (globalThis.crypto.subtle) is unavailable in this runtime");
  }
  const bytes = textEncoder.encode(String(text));
  const digest = await subtle.digest("SHA-256", bytes);
  const view = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < view.length; i++) {
    hex += view[i].toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * Computes SHA-256 hex digest of deterministic canonical JSON representation.
 * @param {unknown} value
 * @returns {Promise<string>}
 */
export async function sha256Canonical(value) {
  return sha256String(canonicalJson(value));
}

/**
 * Constant-time UTF-8 string comparison without short-circuiting.
 * @param {string | null | undefined} a
 * @param {string | null | undefined} b
 * @returns {boolean}
 */
export function constantTimeEquals(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  const bytesA = textEncoder.encode(a);
  const bytesB = textEncoder.encode(b);
  const maxLen = Math.max(bytesA.length, bytesB.length);
  let diff = bytesA.length ^ bytesB.length;
  for (let i = 0; i < maxLen; i++) {
    const ba = i < bytesA.length ? bytesA[i] : 0;
    const bb = i < bytesB.length ? bytesB[i] : 0;
    diff |= ba ^ bb;
  }
  return diff === 0;
}

/**
 * Deep-clones plain JSON-compatible objects/arrays safely in Edge runtimes.
 * @template T
 * @param {T} value
 * @returns {T}
 */
export function deepClone(value) {
  if (typeof structuredClone === "function") {
    return structuredClone(value);
  }
  return JSON.parse(JSON.stringify(value));
}

/**
 * Append-only async SHA-256 hash-chained audit ledger powered by Web Crypto API.
 */
export class AsyncHashChainLedger {
  constructor() {
    /** @type {Array<{seq: number, timestamp: string, eventType: string, payload: Record<string, unknown>, prevHash: string, entryHash: string}>} */
    this.entries = [];
  }

  /**
   * @param {string} eventType
   * @param {Record<string, unknown>} payload
   */
  async append(eventType, payload) {
    const seq = this.entries.length + 1;
    const prevHash =
      this.entries.length === 0
        ? GENESIS_HASH
        : this.entries[this.entries.length - 1].entryHash;
    const timestamp = utcNowIso();
    const clonedPayload = deepClone(payload ?? {});
    const entryHash = await this._computeEntryHash(
      seq,
      timestamp,
      eventType,
      clonedPayload,
      prevHash
    );
    const entry = {
      seq,
      timestamp,
      eventType,
      payload: clonedPayload,
      prevHash,
      entryHash,
    };
    this.entries.push(entry);
    return entry;
  }

  latestHash() {
    return this.entries.length === 0
      ? GENESIS_HASH
      : this.entries[this.entries.length - 1].entryHash;
  }

  async verify() {
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < this.entries.length; i++) {
      const e = this.entries[i];
      const expectedSeq = i + 1;
      if (e.seq !== expectedSeq) {
        return {
          valid: false,
          entriesVerified: i,
          brokenAtSeq: e.seq,
          reason: `Sequence mismatch at index ${i}`,
        };
      }
      if (!constantTimeEquals(e.prevHash, expectedPrev)) {
        return {
          valid: false,
          entriesVerified: i,
          brokenAtSeq: e.seq,
          reason: `Previous hash link mismatch at seq ${e.seq}`,
        };
      }
      const recomputed = await this._computeEntryHash(
        e.seq,
        e.timestamp,
        e.eventType,
        e.payload,
        e.prevHash
      );
      if (!constantTimeEquals(e.entryHash, recomputed)) {
        return {
          valid: false,
          entriesVerified: i,
          brokenAtSeq: e.seq,
          reason: `Entry hash tamper detected at seq ${e.seq}`,
        };
      }
      expectedPrev = e.entryHash;
    }
    return {
      valid: true,
      entriesVerified: this.entries.length,
      brokenAtSeq: null,
      reason: "OK",
    };
  }

  async _computeEntryHash(seq, timestamp, eventType, payload, prevHash) {
    return sha256Canonical({
      seq,
      timestamp,
      event_type: eventType,
      payload,
      prev_hash: prevHash,
    });
  }
}
