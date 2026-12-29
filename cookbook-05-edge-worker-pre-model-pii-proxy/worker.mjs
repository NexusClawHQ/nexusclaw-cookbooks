/**
 * Cookbook 05: Web-Standard Edge Worker Pre-Model PII Proxy (OpenAI /v1/chat/completions).
 *
 * Pure Web Standards ONLY (Request, Response, Headers, URL, crypto.subtle via @nexusclaw/guard-edge).
 * Zero Node.js built-in imports: runs identically on Cloudflare Workers, Vercel Edge, Deno, Bun, and Node 22+.
 */

import {
  AsyncHashChainLedger,
  PII_ROLES,
  PreModelPiiGateway,
  sha256Canonical,
  sha256String,
} from "../vendor/edge-ts/src/index.mjs";

const ROLE_HEADER_MAP = Object.freeze({
  frontline_agent: { normalized: "frontline_agent", piiRole: PII_ROLES.FRONTLINE_AGENT, allowRestore: true },
  regional_manager: { normalized: "regional_manager", piiRole: PII_ROLES.REGIONAL_MANAGER, allowRestore: true },
  admin_compliance: { normalized: "admin_compliance", piiRole: PII_ROLES.ADMIN_COMPLIANCE, allowRestore: true },
});

function jsonResponse(body, status = 200, extraHeaders = {}) {
  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    ...extraHeaders,
  });
  return new Response(JSON.stringify(body), { status, headers });
}

export function resolveCallerRole(headerValue) {
  if (!headerValue || !String(headerValue).trim()) {
    return ROLE_HEADER_MAP.frontline_agent;
  }
  const key = String(headerValue).trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(ROLE_HEADER_MAP, key)) {
    return ROLE_HEADER_MAP[key];
  }
  // Fail-closed: unknown roles never receive restored PII tokens
  return { normalized: `denied:${key}`, piiRole: null, allowRestore: false };
}

/**
 * Redact PII across OpenAI-compatible messages[] (supports string and multimodal array content).
 */
export function redactOpenAiMessages(piiGateway, sessionId, messages) {
  const allEntities = [];
  const sanitizedMessages = messages.map((msg) => {
    if (!msg || typeof msg !== "object") {
      return msg;
    }
    if (typeof msg.content === "string") {
      const res = piiGateway.redactText(sessionId, msg.content);
      allEntities.push(...res.entities);
      return { ...msg, content: res.redactedText };
    }
    if (Array.isArray(msg.content)) {
      const nextParts = msg.content.map((part) => {
        if (part && typeof part === "object" && part.type === "text" && typeof part.text === "string") {
          const res = piiGateway.redactText(sessionId, part.text);
          allEntities.push(...res.entities);
          return { ...part, text: res.redactedText };
        }
        return part;
      });
      return { ...msg, content: nextParts };
    }
    return msg;
  });

  return { sanitizedMessages, entities: allEntities };
}

/**
 * Built-in offline deterministic OpenAI-compatible upstream responder when UPSTREAM_BASE_URL is unset.
 */
async function defaultOfflineUpstreamFetch(_sanitizedRequest, sanitizedBody) {
  const lastUser = [...sanitizedBody.messages]
    .reverse()
    .find((m) => m && m.role === "user");
  let userSummary = "";
  if (lastUser) {
    if (typeof lastUser.content === "string") {
      userSummary = lastUser.content;
    } else if (Array.isArray(lastUser.content)) {
      userSummary = lastUser.content
        .filter((p) => p && p.type === "text")
        .map((p) => p.text)
        .join(" ");
    }
  }

  return jsonResponse({
    id: `chatcmpl-nc-${Date.now()}`,
    object: "chat.completion",
    created: Math.floor(Date.now() / 1000),
    model: sanitizedBody.model || "gpt-4o-mini",
    choices: [
      {
        index: 0,
        message: {
          role: "assistant",
          content: `Acknowledged request safely using tokenized context: ${userSummary}`,
        },
        finish_reason: "stop",
      },
    ],
    usage: { prompt_tokens: 48, completion_tokens: 24, total_tokens: 72 },
  });
}

/**
 * Restore vault tokens across OpenAI completion choices according to caller role.
 */
function applyRoleRestorationToCompletion(piiGateway, sessionId, completionBody, roleInfo) {
  if (!roleInfo.allowRestore || !roleInfo.piiRole) {
    return completionBody;
  }
  if (!completionBody || !Array.isArray(completionBody.choices)) {
    return completionBody;
  }
  const restoredChoices = completionBody.choices.map((choice) => {
    if (choice?.message && typeof choice.message.content === "string") {
      return {
        ...choice,
        message: {
          ...choice.message,
          content: piiGateway.restoreText(sessionId, choice.message.content, roleInfo.piiRole),
        },
      };
    }
    return choice;
  });
  return { ...completionBody, choices: restoredChoices };
}

/**
 * Factory creating a Cloudflare Workers / Vercel Edge compatible module worker.
 */
export function createOpenAiPiiProxyWorker(options = {}) {
  const piiGateway = options.piiGateway ?? new PreModelPiiGateway();
  const auditLedger = options.auditLedger ?? new AsyncHashChainLedger();
  const customUpstreamFetch = options.upstreamFetch ?? null;

  return {
    piiGateway,
    auditLedger,

    async fetch(request, env = {}, _ctx = {}) {
      const url = new URL(request.url);

      if (url.pathname === "/health" && request.method === "GET") {
        const verification = await auditLedger.verify();
        return jsonResponse({
          status: "ok",
          service: "nexusclaw-edge-openai-pii-proxy",
          auditChainValid: verification.valid,
          auditEntries: verification.entriesVerified,
        });
      }

      if (url.pathname !== "/v1/chat/completions") {
        return jsonResponse({ error: "Not Found", path: url.pathname }, 404);
      }

      if (request.method !== "POST") {
        return jsonResponse(
          { error: "Method Not Allowed", allowed: ["POST"] },
          405,
          { allow: "POST" }
        );
      }

      let body;
      try {
        body = await request.json();
      } catch (err) {
        const entry = await auditLedger.append("EDGE_PROXY_INVALID_JSON", {
          error: err instanceof Error ? err.message : String(err),
        });
        return jsonResponse(
          { error: "Invalid JSON request body", decision: "BLOCK" },
          400,
          {
            "x-nexusclaw-governance-decision": "BLOCK",
            "x-nexusclaw-audit-hash": entry.entryHash,
          }
        );
      }

      if (!body || typeof body !== "object" || !Array.isArray(body.messages) || body.messages.length === 0) {
        return jsonResponse(
          { error: "OpenAI request requires non-empty messages[] array", decision: "BLOCK" },
          400,
          { "x-nexusclaw-governance-decision": "BLOCK" }
        );
      }

      const sessionId =
        request.headers.get("x-nexusclaw-session-id") ||
        `edge-openai-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
      const roleInfo = resolveCallerRole(request.headers.get("x-nexusclaw-role"));

      // Step 1: Pre-model PII redaction across messages[]
      const { sanitizedMessages, entities } = redactOpenAiMessages(
        piiGateway,
        sessionId,
        body.messages
      );
      const sanitizedBody = {
        ...body,
        messages: sanitizedMessages,
      };
      const sanitizedBodyJson = JSON.stringify(sanitizedBody);
      const outboundBodySha256 = await sha256String(sanitizedBodyJson);

      const outboundHeaders = new Headers({
        "content-type": "application/json; charset=utf-8",
        "x-nexusclaw-session-id": sessionId,
        "x-nexusclaw-pii-redacted": String(entities.length),
      });
      const authHeader = request.headers.get("authorization") || (env.UPSTREAM_API_KEY ? `Bearer ${env.UPSTREAM_API_KEY}` : "");
      if (authHeader) {
        outboundHeaders.set("authorization", authHeader);
      }

      const upstreamUrl = env.UPSTREAM_BASE_URL
        ? `${String(env.UPSTREAM_BASE_URL).replace(/\/+$/, "")}/v1/chat/completions`
        : "https://upstream.invalid/v1/chat/completions";

      const sanitizedRequest = new Request(upstreamUrl, {
        method: "POST",
        headers: outboundHeaders,
        body: sanitizedBodyJson,
      });

      // Step 2: Invoke pluggable upstream LLM fetcher (or configured UPSTREAM_BASE_URL, or offline mock)
      let upstreamResponse;
      if (typeof customUpstreamFetch === "function") {
        upstreamResponse = await customUpstreamFetch(sanitizedRequest, sanitizedBody, env);
      } else if (env.UPSTREAM_BASE_URL) {
        upstreamResponse = await fetch(sanitizedRequest);
      } else {
        upstreamResponse = await defaultOfflineUpstreamFetch(sanitizedRequest, sanitizedBody);
      }

      if (!upstreamResponse.ok) {
        const errText = await upstreamResponse.text();
        return jsonResponse(
          { error: "Upstream LLM error", status: upstreamResponse.status, detail: errText },
          upstreamResponse.status
        );
      }

      const rawCompletion = await upstreamResponse.json();

      // Step 3: Post-model role-scoped restoration strictly driven by X-NexusClaw-Role
      const governedCompletion = applyRoleRestorationToCompletion(
        piiGateway,
        sessionId,
        rawCompletion,
        roleInfo
      );

      const responseContentHash = await sha256Canonical(governedCompletion.choices ?? []);
      const receiptPayload = {
        session_id: sessionId,
        applied_role: roleInfo.normalized,
        redacted_entities_count: entities.length,
        redacted_types: [...new Set(entities.map((e) => e.entityType))].sort(),
        outbound_body_sha256: outboundBodySha256,
        response_choices_sha256: responseContentHash,
      };
      const receiptSha256 = await sha256Canonical(receiptPayload);

      const auditEntry = await auditLedger.append("EDGE_OPENAI_CHAT_GOVERNED", {
        ...receiptPayload,
        receipt_sha256: receiptSha256,
      });

      const finalBody = {
        ...governedCompletion,
        nexusclaw_receipt: {
          ...receiptPayload,
          receipt_sha256: receiptSha256,
          audit_seq: auditEntry.seq,
          audit_entry_hash: auditEntry.entryHash,
        },
      };

      return jsonResponse(finalBody, 200, {
        "x-nexusclaw-governance-decision": "ALLOW",
        "x-nexusclaw-session-id": sessionId,
        "x-nexusclaw-role-applied": roleInfo.normalized,
        "x-nexusclaw-pii-redacted": String(entities.length),
        "x-nexusclaw-audit-hash": auditEntry.entryHash,
        "x-nexusclaw-audit-receipt": receiptSha256,
      });
    },
  };
}

export default createOpenAiPiiProxyWorker();
