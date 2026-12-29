/**
 * Web-Standard Edge Runtime Governance Middlewares (zero external dependencies).
 *
 * Drop-in Request -> Response adapters for:
 * - Cloudflare Workers: createCloudflareWorkerHandler()
 * - Vercel Edge Middleware: createVercelEdgeMiddleware()
 * - Next.js App Router / Edge API Routes: createNextApiGuard()
 *
 * Uses ONLY Web Standard Fetch API primitives (Request, Response, Headers, URL).
 */

import { AsyncHashChainLedger } from "./crypto.mjs";
import { PII_ROLES, PreModelPiiGateway } from "./pii.mjs";
import { FiveLayerRbacSqlGateway, SQL_DIALECTS } from "./rbac-sql.mjs";
import { HitlWriteGate } from "./hitl.mjs";

function jsonResponse(body, status = 200, extraHeaders = {}) {
  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    ...extraHeaders,
  });
  return new Response(JSON.stringify(body), { status, headers });
}

function defaultResolvePrincipal(request) {
  const h = request.headers;
  const rawScopes = h.get("x-nexusclaw-scopes") ?? "";
  const scopes = rawScopes
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return {
    principalId: h.get("x-nexusclaw-principal-id") ?? "anonymous",
    orgId: h.get("x-nexusclaw-org-id") ?? "",
    role: h.get("x-nexusclaw-role") ?? "",
    regionId: h.get("x-nexusclaw-region-id") ?? undefined,
    storeId: h.get("x-nexusclaw-store-id") ?? undefined,
    piiRole: h.get("x-nexusclaw-pii-role") ?? PII_ROLES.FRONTLINE_AGENT,
    scopes,
  };
}

function isJsonRequest(request) {
  const ct = request.headers.get("content-type") ?? "";
  return ct.toLowerCase().includes("application/json");
}

async function safeParseJsonBody(request) {
  if (!isJsonRequest(request)) {
    return { isJson: false, body: null, parseError: null };
  }
  try {
    const cloned = request.clone();
    const text = await cloned.text();
    if (!text.trim()) {
      return { isJson: true, body: {}, parseError: null };
    }
    return { isJson: true, body: JSON.parse(text), parseError: null };
  } catch (err) {
    return {
      isJson: true,
      body: null,
      parseError: err instanceof Error ? err.message : "Invalid JSON body",
    };
  }
}

async function applyPostResponseGovernance(response, piiGateway, sessionId, piiRole, extraHeaders) {
  const ct = response.headers.get("content-type") ?? "";
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(extraHeaders)) {
    headers.set(k, String(v));
  }
  if (ct.toLowerCase().includes("application/json") || ct.toLowerCase().startsWith("text/")) {
    const rawText = await response.text();
    const governedText = piiGateway.restoreText(sessionId, rawText, piiRole);
    return new Response(governedText, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

async function evaluateInboundRequest(request, options, env) {
  const piiGateway = options.piiGateway ?? new PreModelPiiGateway();
  const sqlGateway = options.sqlGateway ?? new FiveLayerRbacSqlGateway();
  const hitlGate = options.hitlGate ?? new HitlWriteGate();
  const auditLedger = options.auditLedger ?? new AsyncHashChainLedger();
  const resolvePrincipal = options.resolvePrincipal ?? defaultResolvePrincipal;

  const principal = await resolvePrincipal(request, env);
  const sessionId =
    request.headers.get("x-nexusclaw-session-id") ??
    `edge-${principal.principalId}-${Date.now()}`;

  const parsed = await safeParseJsonBody(request);
  if (parsed.parseError) {
    const entry = await auditLedger.append("EDGE_MALFORMED_JSON", {
      session_id: sessionId,
      error: parsed.parseError,
    });
    return {
      shortCircuit: jsonResponse(
        { error: "Invalid JSON payload", detail: parsed.parseError, decision: "BLOCK" },
        400,
        {
          "x-nexusclaw-governance-decision": "BLOCK",
          "x-nexusclaw-session-id": sessionId,
          "x-nexusclaw-audit-hash": entry.entryHash,
        }
      ),
    };
  }

  let workingBody = parsed.body;
  let redactedEntitiesCount = 0;
  let scopedSqlResult = null;
  let writeResult = null;

  if (workingBody && typeof workingBody === "object") {
    // 1. SQL RBAC Firewall check when SQL payload is present
    if (typeof workingBody.sql === "string") {
      const dialect = workingBody.dialect ?? options.defaultSqlDialect ?? SQL_DIALECTS.POSTGRESQL;
      scopedSqlResult = sqlGateway.rewriteParameterized(principal, workingBody.sql, dialect);
      if (!scopedSqlResult.allowed) {
        const entry = await auditLedger.append("EDGE_SQL_BLOCKED", {
          session_id: sessionId,
          principal: principal.principalId,
          layer: scopedSqlResult.evaluation.layerTriggered,
          reasons: scopedSqlResult.evaluation.reasons,
        });
        return {
          shortCircuit: jsonResponse(
            {
              decision: "BLOCK",
              layerTriggered: scopedSqlResult.evaluation.layerTriggered,
              reasons: scopedSqlResult.evaluation.reasons,
            },
            403,
            {
              "x-nexusclaw-governance-decision": "BLOCK",
              "x-nexusclaw-session-id": sessionId,
              "x-nexusclaw-audit-hash": entry.entryHash,
            }
          ),
        };
      }
    }

    // 2. HITL Write Gate check when writeTool payload is present
    if (typeof workingBody.writeTool === "string") {
      const writeParams = workingBody.writeParams ?? {};
      const ticketId = workingBody.approvalTicketId ?? null;
      writeResult = await hitlGate.executeWrite(
        principal,
        workingBody.writeTool,
        writeParams,
        ticketId
      );
      if (!writeResult.executed) {
        const status = writeResult.decision === "PENDING_HITL" ? 202 : 403;
        const entry = await auditLedger.append("EDGE_HITL_INTERCEPTED", {
          session_id: sessionId,
          principal: principal.principalId,
          tool: workingBody.writeTool,
          decision: writeResult.decision,
          params_hash: writeResult.paramsHash,
        });
        return {
          shortCircuit: jsonResponse(
            {
              decision: writeResult.decision,
              riskTier: writeResult.riskTier,
              paramsHash: writeResult.paramsHash,
              reason: writeResult.reason,
              dlqId: writeResult.dlqId,
            },
            status,
            {
              "x-nexusclaw-governance-decision": writeResult.decision,
              "x-nexusclaw-session-id": sessionId,
              "x-nexusclaw-audit-hash": entry.entryHash,
            }
          ),
        };
      }
    }

    // 3. Pre-model deterministic PII redaction across JSON body
    const redaction = piiGateway.redactObject(sessionId, workingBody);
    workingBody = redaction.redactedPayload;
    redactedEntitiesCount = redaction.entities.length;
  }

  const entry = await auditLedger.append("EDGE_REQUEST_ALLOWED", {
    session_id: sessionId,
    principal: principal.principalId,
    redacted_entities: redactedEntitiesCount,
    sql_checked: Boolean(scopedSqlResult),
    write_executed: Boolean(writeResult?.executed),
  });

  // Construct sanitized Request preserving method, URL, and headers
  let sanitizedRequest = request;
  if (parsed.isJson && workingBody !== null && request.method !== "GET" && request.method !== "HEAD") {
    const fwdHeaders = new Headers(request.headers);
    fwdHeaders.set("x-nexusclaw-session-id", sessionId);
    fwdHeaders.set("x-nexusclaw-pii-redacted", String(redactedEntitiesCount));
    fwdHeaders.set("x-nexusclaw-governance-decision", "ALLOW");
    fwdHeaders.delete("content-length");
    sanitizedRequest = new Request(request.url, {
      method: request.method,
      headers: fwdHeaders,
      body: JSON.stringify(workingBody),
    });
  }

  return {
    shortCircuit: null,
    piiGateway,
    principal,
    sessionId,
    sanitizedRequest,
    sanitizedBody: workingBody,
    redactedEntitiesCount,
    scopedSqlResult,
    writeResult,
    auditHash: entry.entryHash,
  };
}

/**
 * Creates a Cloudflare Workers module worker ({ fetch(request, env, ctx) }) with
 * pre-model PII redaction, 5-layer SQL RBAC firewall, HITL write gate, and
 * post-model role-scoped response restoration.
 */
export function createCloudflareWorkerHandler(options = {}) {
  const upstreamHandler =
    options.upstreamHandler ??
    (async (_sanitizedRequest, govCtx) =>
      jsonResponse({
        ok: true,
        sessionId: govCtx.sessionId,
        sanitizedBody: govCtx.sanitizedBody,
        scopedSql: govCtx.scopedSqlResult,
        writeResult: govCtx.writeResult,
      }));

  return {
    async fetch(request, env = {}, ctx = {}) {
      const evaluated = await evaluateInboundRequest(request, options, env);
      if (evaluated.shortCircuit) {
        return evaluated.shortCircuit;
      }
      const upstreamResponse = await upstreamHandler(
        evaluated.sanitizedRequest,
        {
          sessionId: evaluated.sessionId,
          principal: evaluated.principal,
          sanitizedBody: evaluated.sanitizedBody,
          redactedEntitiesCount: evaluated.redactedEntitiesCount,
          scopedSqlResult: evaluated.scopedSqlResult,
          writeResult: evaluated.writeResult,
          auditHash: evaluated.auditHash,
        },
        env,
        ctx
      );
      return applyPostResponseGovernance(
        upstreamResponse,
        evaluated.piiGateway,
        evaluated.sessionId,
        evaluated.principal.piiRole,
        {
          "x-nexusclaw-governance-decision": "ALLOW",
          "x-nexusclaw-pii-redacted": evaluated.redactedEntitiesCount,
          "x-nexusclaw-session-id": evaluated.sessionId,
          "x-nexusclaw-audit-hash": evaluated.auditHash,
        }
      );
    },
  };
}

/**
 * Creates a Vercel Edge Middleware function (async (request) => Response).
 * Short-circuits blocked SQL/HITL requests with 403/202 JSON, or passes the
 * PII-sanitized Request to nextHandler / Edge pass-through with governance headers.
 */
export function createVercelEdgeMiddleware(options = {}) {
  const nextHandler = options.nextHandler ?? null;

  return async function vercelEdgeMiddleware(request) {
    const evaluated = await evaluateInboundRequest(request, options, {});
    if (evaluated.shortCircuit) {
      return evaluated.shortCircuit;
    }

    const traceHeaders = {
      "x-nexusclaw-governance-decision": "ALLOW",
      "x-nexusclaw-pii-redacted": String(evaluated.redactedEntitiesCount),
      "x-nexusclaw-session-id": evaluated.sessionId,
      "x-nexusclaw-audit-hash": evaluated.auditHash,
    };

    if (typeof nextHandler === "function") {
      const downstream = await nextHandler(evaluated.sanitizedRequest, {
        sessionId: evaluated.sessionId,
        principal: evaluated.principal,
        sanitizedBody: evaluated.sanitizedBody,
        redactedEntitiesCount: evaluated.redactedEntitiesCount,
        scopedSqlResult: evaluated.scopedSqlResult,
        writeResult: evaluated.writeResult,
        auditHash: evaluated.auditHash,
      });
      return applyPostResponseGovernance(
        downstream,
        evaluated.piiGateway,
        evaluated.sessionId,
        evaluated.principal.piiRole,
        traceHeaders
      );
    }

    // Standard Vercel Edge pass-through signal when no custom nextHandler is wired
    const headers = new Headers({
      "x-middleware-next": "1",
      ...traceHeaders,
    });
    return new Response(null, { status: 200, headers });
  };
}

/**
 * Creates a Next.js App Router / Edge API Route higher-order guard wrapper:
 *   export const POST = withNextApiGuard(async (req, ctx) => { ... });
 */
export function createNextApiGuard(options = {}) {
  return function withNextApiGuard(routeHandler) {
    if (typeof routeHandler !== "function") {
      throw new TypeError("routeHandler must be a function");
    }
    return async function guardedNextRoute(request, routeContext = {}) {
      const evaluated = await evaluateInboundRequest(request, options, {});
      if (evaluated.shortCircuit) {
        return evaluated.shortCircuit;
      }
      const enrichedContext = {
        ...routeContext,
        governance: {
          sessionId: evaluated.sessionId,
          principal: evaluated.principal,
          sanitizedBody: evaluated.sanitizedBody,
          redactedEntitiesCount: evaluated.redactedEntitiesCount,
          scopedSqlResult: evaluated.scopedSqlResult,
          writeResult: evaluated.writeResult,
          auditHash: evaluated.auditHash,
        },
      };
      const rawResponse = await routeHandler(evaluated.sanitizedRequest, enrichedContext);
      return applyPostResponseGovernance(
        rawResponse,
        evaluated.piiGateway,
        evaluated.sessionId,
        evaluated.principal.piiRole,
        {
          "x-nexusclaw-governance-decision": "ALLOW",
          "x-nexusclaw-pii-redacted": evaluated.redactedEntitiesCount,
          "x-nexusclaw-session-id": evaluated.sessionId,
          "x-nexusclaw-audit-hash": evaluated.auditHash,
        }
      );
    };
  };
}
