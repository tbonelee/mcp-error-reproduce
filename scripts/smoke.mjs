import assert from "node:assert/strict";
import { createServer } from "node:net";

import { createReproServer } from "../src/server.mjs";

const port = await getFreePort();
const { httpServer } = createReproServer({ port });

const baseUrl = await new Promise((resolve) => {
  httpServer.listen(port, "127.0.0.1", () => {
    const address = httpServer.address();
    resolve(`http://127.0.0.1:${address.port}`);
  });
});

try {
  const metadata = await getJson(`${baseUrl}/.well-known/oauth-protected-resource`);
  assert.equal(metadata.resource, `${baseUrl}/mcp`);

  const authorize = new URL(`${baseUrl}/oauth/authorize`);
  authorize.searchParams.set("response_type", "code");
  authorize.searchParams.set("client_id", "codex-local-client");
  authorize.searchParams.set("redirect_uri", "http://127.0.0.1/callback");
  authorize.searchParams.set("state", "smoke");

  const authResponse = await fetch(authorize, { redirect: "manual" });
  assert.equal(authResponse.status, 302);

  const location = new URL(authResponse.headers.get("location"));
  const code = location.searchParams.get("code");
  assert.ok(code);

  const tokens = await postForm(`${baseUrl}/oauth/token`, {
    grant_type: "authorization_code",
    code,
  });
  assert.ok(tokens.access_token);
  assert.ok(tokens.refresh_token);

  const initialized = await postMcp(baseUrl, tokens.access_token, {
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2025-11-25",
      capabilities: {},
      clientInfo: { name: "smoke", version: "0.1.0" },
    },
  });
  assert.equal(initialized.status, 200);
  assert.match(initialized.body, /codex-oauth-invalid-token-repro/);

  const notification = await postMcp(baseUrl, tokens.access_token, {
    jsonrpc: "2.0",
    method: "notifications/initialized",
  });
  assert.equal(notification.status, 202);

  const tools = await postMcp(baseUrl, tokens.access_token, {
    jsonrpc: "2.0",
    id: 2,
    method: "tools/list",
  });
  assert.equal(tools.status, 200);
  assert.match(tools.body, /get_me/);
  assert.match(tools.body, /invalidate_access/);

  const invalidated = await fetch(`${baseUrl}/control/invalidate-access`, {
    method: "POST",
  });
  assert.equal(invalidated.status, 200);

  const rejected = await fetch(`${baseUrl}/mcp`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${tokens.access_token}`,
      "Content-Type": "application/json",
    },
    body: "{}",
  });
  assert.equal(rejected.status, 401);
  assert.match(
    rejected.headers.get("www-authenticate"),
    /Bearer .*error="invalid_token"/,
  );

  const refreshed = await postForm(`${baseUrl}/oauth/token`, {
    grant_type: "refresh_token",
    refresh_token: tokens.refresh_token,
  });
  assert.ok(refreshed.access_token);
  assert.notEqual(refreshed.access_token, tokens.access_token);

  console.log(`smoke ok: ${baseUrl}`);
} finally {
  await new Promise((resolve) => httpServer.close(resolve));
}

async function getJson(url) {
  const response = await fetch(url);
  assert.equal(response.status, 200);
  return response.json();
}

async function postForm(url, values) {
  const response = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams(values),
  });
  assert.equal(response.status, 200);
  return response.json();
}

async function postMcp(baseUrl, accessToken, body) {
  const response = await fetch(`${baseUrl}/mcp`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: "application/json, text/event-stream",
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });
  return {
    status: response.status,
    body: await response.text(),
  };
}

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const probe = createServer();
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const address = probe.address();
      probe.close(() => resolve(address.port));
    });
  });
}
