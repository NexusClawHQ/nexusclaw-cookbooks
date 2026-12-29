/**
 * Automated verification tests for Cookbook 05 (Web-Standard Edge Worker Pre-Model PII Proxy).
 */

import test from "node:test";
import assert from "node:assert/strict";

import {
  buildValidIban,
  computeCnIdCheckDigit,
  computeLuhnCheckDigit,
} from "../vendor/edge-ts/src/index.mjs";
import { createOpenAiPiiProxyWorker } from "./worker.mjs";

function makeSyntheticPii() {
  const cnIdBody = "33010619920815123";
  const cnId = cnIdBody + computeCnIdCheckDigit(cnIdBody);
  const cardBody = "622202100112345";
  const bankCard = cardBody + computeLuhnCheckDigit(cardBody);
  const iban = buildValidIban("DE", "370400440532013000");
  const phone = "13812345678";
  return { cnId, bankCard, iban, phone };
}

function createSpyWorker() {
  const capturedUpstreamPayloads = [];
  const worker = createOpenAiPiiProxyWorker({
    upstreamFetch: async (sanitizedRequest, sanitizedBody) => {
      const rawBodySent = await sanitizedRequest.text();
      capturedUpstreamPayloads.push({ rawBodySent, sanitizedBody });
      return new Response(
        JSON.stringify({
          id: "chatcmpl-spy-001",
          object: "chat.completion",
          model: sanitizedBody.model,
          choices: [
            {
              index: 0,
              message: {
                role: "assistant",
                content:
                  "Verified order BOM-6222021001123456 (SKU-CAB-2026-088). " +
                  "Customer references: [PII_CN_ID_01], [PII_BANK_CARD_01], [PII_IBAN_01], [PII_CN_PHONE_01].",
              },
              finish_reason: "stop",
            },
          ],
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    },
  });
  return { worker, capturedUpstreamPayloads };
}

test("guarantees ZERO raw PII reaches upstream LLM while preserving BOM and SKU codes", async () => {
  const synth = makeSyntheticPii();
  const { worker, capturedUpstreamPayloads } = createSpyWorker();

  const req = new Request("https://edge-gateway.example/v1/chat/completions", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-nexusclaw-role": "frontline_agent",
      "x-nexusclaw-session-id": "sess-upstream-01",
    },
    body: JSON.stringify({
      model: "gpt-4o-mini",
      messages: [
        { role: "system", content: "You are a helpful custom-furniture after-sales assistant." },
        {
          role: "user",
          content:
            `Customer ID ${synth.cnId}, card ${synth.bankCard}, settlement IBAN ${synth.iban}, ` +
            `mobile ${synth.phone}. Inspect BOM-6222021001123456 and SKU-CAB-2026-088.`,
        },
      ],
    }),
  });

  const res = await worker.fetch(req);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-nexusclaw-governance-decision"), "ALLOW");
  assert.equal(res.headers.get("x-nexusclaw-pii-redacted"), "4");

  assert.equal(capturedUpstreamPayloads.length, 1);
  const sentToUpstream = capturedUpstreamPayloads[0].rawBodySent;
  assert.ok(!sentToUpstream.includes(synth.cnId), "CN ID must not reach upstream");
  assert.ok(!sentToUpstream.includes(synth.bankCard), "Bank card must not reach upstream");
  assert.ok(!sentToUpstream.includes(synth.iban), "IBAN must not reach upstream");
  assert.ok(!sentToUpstream.includes(synth.phone), "Phone must not reach upstream");
  assert.ok(sentToUpstream.includes("[PII_CN_ID_01]"));
  assert.ok(sentToUpstream.includes("[PII_BANK_CARD_01]"));
  assert.ok(sentToUpstream.includes("[PII_IBAN_01]"));
  assert.ok(sentToUpstream.includes("[PII_CN_PHONE_01]"));
  assert.ok(sentToUpstream.includes("BOM-6222021001123456"));
  assert.ok(sentToUpstream.includes("SKU-CAB-2026-088"));
});

test("role-restores responses strictly per X-NexusClaw-Role (frontline_agent masked, regional_manager masked, admin_compliance restored with audit receipt)", async () => {
  const synth = makeSyntheticPii();
  const { worker } = createSpyWorker();
  const payload = {
    model: "gpt-4o-mini",
    messages: [
      {
        role: "user",
        content: `Customer ID ${synth.cnId}, card ${synth.bankCard}, IBAN ${synth.iban}, phone ${synth.phone}.`,
      },
    ],
  };

  // frontline_agent: ID/card/IBAN stay opaque tokens; phone partially masked
  const frontlineRes = await worker.fetch(
    new Request("https://edge-gateway.example/v1/chat/completions", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-nexusclaw-role": "frontline_agent",
        "x-nexusclaw-session-id": "sess-roles-01",
      },
      body: JSON.stringify(payload),
    })
  );
  const frontlineBody = await frontlineRes.json();
  const frontlineText = frontlineBody.choices[0].message.content;
  assert.ok(!frontlineText.includes(synth.cnId));
  assert.ok(!frontlineText.includes(synth.bankCard));
  assert.ok(!frontlineText.includes(synth.iban));
  assert.ok(!frontlineText.includes(synth.phone));
  assert.ok(frontlineText.includes("[PII_CN_ID_01]"));
  assert.ok(frontlineText.includes("[PII_BANK_CARD_01]"));
  assert.ok(frontlineText.includes("138****5678"));
  assert.equal(frontlineBody.nexusclaw_receipt.applied_role, "frontline_agent");

  // regional_manager: partial masking across all sensitive entities
  const managerRes = await worker.fetch(
    new Request("https://edge-gateway.example/v1/chat/completions", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-nexusclaw-role": "regional_manager",
        "x-nexusclaw-session-id": "sess-roles-01",
      },
      body: JSON.stringify(payload),
    })
  );
  const managerBody = await managerRes.json();
  const managerText = managerBody.choices[0].message.content;
  assert.ok(!managerText.includes(synth.cnId));
  assert.ok(!managerText.includes(synth.bankCard));
  assert.ok(managerText.includes("138****5678"));
  assert.ok(!managerText.includes("[PII_CN_ID_01]"));

  // admin_compliance: restores original values with verifiable SHA-256 audit receipt
  const adminRes = await worker.fetch(
    new Request("https://edge-gateway.example/v1/chat/completions", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-nexusclaw-role": "admin_compliance",
        "x-nexusclaw-session-id": "sess-roles-01",
      },
      body: JSON.stringify(payload),
    })
  );
  const receiptHeader = adminRes.headers.get("x-nexusclaw-audit-receipt");
  assert.equal(receiptHeader.length, 64);
  const adminBody = await adminRes.json();
  const adminText = adminBody.choices[0].message.content;
  assert.ok(adminText.includes(synth.cnId));
  assert.ok(adminText.includes(synth.bankCard));
  assert.ok(adminText.includes(synth.iban));
  assert.ok(adminText.includes(synth.phone));
  assert.equal(adminBody.nexusclaw_receipt.receipt_sha256, receiptHeader);
  assert.equal(adminBody.nexusclaw_receipt.audit_entry_hash, adminRes.headers.get("x-nexusclaw-audit-hash"));
});

test("redacts multimodal message arrays and fails closed for unknown X-NexusClaw-Role headers", async () => {
  const synth = makeSyntheticPii();
  const worker = createOpenAiPiiProxyWorker();

  const mmRes = await worker.fetch(
    new Request("https://edge-gateway.example/v1/chat/completions", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-nexusclaw-role": "untrusted_external_bot",
      },
      body: JSON.stringify({
        model: "gpt-4o-mini",
        messages: [
          {
            role: "user",
            content: [
              { type: "text", text: `Callback phone ${synth.phone} and ID ${synth.cnId}.` },
              { type: "image_url", image_url: { url: "https://cdn.example/floorplan-01.png" } },
            ],
          },
        ],
      }),
    })
  );

  assert.equal(mmRes.status, 200);
  const mmBody = await mmRes.json();
  assert.equal(mmBody.nexusclaw_receipt.applied_role, "denied:untrusted_external_bot");
  assert.ok(!mmBody.choices[0].message.content.includes(synth.phone));
  assert.ok(!mmBody.choices[0].message.content.includes(synth.cnId));
  assert.ok(mmBody.choices[0].message.content.includes("[PII_CN_PHONE_01]"));
  assert.ok(mmBody.choices[0].message.content.includes("[PII_CN_ID_01]"));
});

test("enforces HTTP method, JSON validity, messages[] schema, and /health audit status", async () => {
  const worker = createOpenAiPiiProxyWorker();

  const notFound = await worker.fetch(new Request("https://edge-gateway.example/unknown"));
  assert.equal(notFound.status, 404);

  const methodNotAllowed = await worker.fetch(
    new Request("https://edge-gateway.example/v1/chat/completions", { method: "GET" })
  );
  assert.equal(methodNotAllowed.status, 405);

  const badJson = await worker.fetch(
    new Request("https://edge-gateway.example/v1/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{bad-json",
    })
  );
  assert.equal(badJson.status, 400);
  assert.equal(badJson.headers.get("x-nexusclaw-governance-decision"), "BLOCK");

  const emptyMsgs = await worker.fetch(
    new Request("https://edge-gateway.example/v1/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-4o-mini", messages: [] }),
    })
  );
  assert.equal(emptyMsgs.status, 400);

  const healthRes = await worker.fetch(new Request("https://edge-gateway.example/health"));
  assert.equal(healthRes.status, 200);
  const health = await healthRes.json();
  assert.equal(health.status, "ok");
  assert.equal(health.auditChainValid, true);
});

test("AsyncHashChainLedger maintains valid SHA-256 chain across multiple Edge requests", async () => {
  const synth = makeSyntheticPii();
  const { worker } = createSpyWorker();
  const roles = ["frontline_agent", "regional_manager", "admin_compliance"];

  for (const role of roles) {
    const res = await worker.fetch(
      new Request("https://edge-gateway.example/v1/chat/completions", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-nexusclaw-role": role,
          "x-nexusclaw-session-id": "sess-chain-01",
        },
        body: JSON.stringify({
          model: "gpt-4o-mini",
          messages: [{ role: "user", content: `Verify phone ${synth.phone}` }],
        }),
      })
    );
    assert.equal(res.status, 200);
  }

  const verification = await worker.auditLedger.verify();
  assert.equal(verification.valid, true);
  assert.equal(verification.entriesVerified, 3);
  assert.equal(verification.brokenAtSeq, null);
});
