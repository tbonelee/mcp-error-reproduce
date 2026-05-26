import { createServer } from "node:http";
import { URL } from "node:url";

import { NodeStreamableHTTPServerTransport } from "@modelcontextprotocol/node";
import { McpServer } from "@modelcontextprotocol/server";
import * as z from "zod/v4";

import {
  OAuthError,
  bearerChallenge,
  createAuthState,
  parseBearerToken,
} from "./auth-state.mjs";

const DEFAULT_HOST = process.env.HOST ?? "127.0.0.1";
const DEFAULT_PORT = Number.parseInt(process.env.PORT ?? "3888", 10);

export function createReproServer({ host = DEFAULT_HOST, port = DEFAULT_PORT } = {}) {
  const advertisedHost = host === "0.0.0.0" ? "127.0.0.1" : host;
  const baseUrl = `http://${advertisedHost}:${port}`;
  const auth = createAuthState(baseUrl);

  const httpServer = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", baseUrl);

      if (req.method === "GET" && url.pathname === "/health") {
        return sendJson(res, 200, {
          ok: true,
          name: "mcp-oauth-invalid-token-repro",
          mcp: `${baseUrl}/mcp`,
          auth: redactSnapshot(auth.snapshot()),
        });
      }

      if (
        req.method === "GET" &&
        (url.pathname === "/.well-known/oauth-protected-resource" ||
          url.pathname === "/.well-known/oauth-protected-resource/mcp")
      ) {
        return sendJson(res, 200, protectedResourceMetadata(baseUrl));
      }

      if (
        req.method === "GET" &&
        (url.pathname === "/.well-known/oauth-authorization-server" ||
          url.pathname === "/.well-known/oauth-authorization-server/mcp" ||
          url.pathname === "/.well-known/openid-configuration")
      ) {
        return sendJson(res, 200, authorizationServerMetadata(baseUrl));
      }

      if (req.method === "POST" && url.pathname === "/oauth/register") {
        const metadata = await readJson(req);
        const client = auth.registerClient(metadata);
        console.log("[oauth] registered client", client.client_id);
        return sendJson(res, 201, client);
      }

      if (req.method === "GET" && url.pathname === "/oauth/authorize") {
        const code = auth.createAuthorizationCode();
        const redirectUri = url.searchParams.get("redirect_uri");
        const state = url.searchParams.get("state");

        if (!redirectUri) {
          return sendOAuthError(res, 400, "invalid_request", "Missing redirect_uri");
        }

        const redirectTarget = new URL(redirectUri);
        redirectTarget.searchParams.set("code", code);
        if (state) {
          redirectTarget.searchParams.set("state", state);
        }

        console.log("[oauth] auto-approved authorization code");
        res.writeHead(302, { Location: redirectTarget.toString() });
        return res.end();
      }

      if (req.method === "POST" && url.pathname === "/oauth/token") {
        return handleTokenRequest(req, res, auth);
      }

      if (req.method === "POST" && url.pathname === "/control/invalidate-access") {
        const rotated = auth.invalidateAccessToken();
        console.log("[control] invalidated access token");
        return sendJson(res, 200, redactSnapshot({ ...auth.snapshot(), ...rotated }));
      }

      if (url.pathname === "/mcp") {
        return handleMcpRequest(req, res, auth, baseUrl);
      }

      sendJson(res, 404, { error: "not_found" });
    } catch (error) {
      console.error("[server] unhandled error", error);
      sendJson(res, 500, {
        error: "server_error",
        message: error instanceof Error ? error.message : String(error),
      });
    }
  });

  return { auth, baseUrl, httpServer };
}

export async function startServer(options = {}) {
  const { httpServer, baseUrl } = createReproServer(options);
  await new Promise((resolve) => {
    httpServer.listen(options.port ?? DEFAULT_PORT, options.host ?? DEFAULT_HOST, resolve);
  });
  console.log(`[server] MCP OAuth repro listening at ${baseUrl}`);
  console.log(`[server] MCP endpoint: ${baseUrl}/mcp`);
  console.log(`[server] health: curl ${baseUrl}/health`);
  return { httpServer, baseUrl };
}

async function handleMcpRequest(req, res, auth, baseUrl) {
  const token = parseBearerToken(req.headers.authorization);
  if (!auth.isAccessTokenValid(token)) {
    console.log("[mcp] rejected request with invalid_token");
    return sendInvalidToken(res, baseUrl);
  }

  const mcpServer = createMcpToolServer(auth);
  const transport = new NodeStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
  });
  await mcpServer.connect(transport);
  await transport.handleRequest(req, res);
}

function createMcpToolServer(auth) {
  const mcpServer = new McpServer({
    name: "codex-oauth-invalid-token-repro",
    version: "0.1.0",
  });

  mcpServer.registerTool(
    "get_me",
    {
      title: "Get current fake user",
      description: "Returns a small payload when the bearer token is accepted.",
      inputSchema: z.object({}),
    },
    async () => {
      const snapshot = auth.snapshot();
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                user: "local-repro-user",
                accessVersion: snapshot.accessVersion,
                refreshVersion: snapshot.refreshVersion,
              },
              null,
              2,
            ),
          },
        ],
      };
    },
  );

  mcpServer.registerTool(
    "invalidate_access",
    {
      title: "Invalidate current access token",
      description:
        "Rotates the server-side access token while leaving the refresh token valid. The next MCP call with the cached access token should receive 401 invalid_token.",
      inputSchema: z.object({}),
    },
    async () => {
      auth.invalidateAccessToken();
      const snapshot = auth.snapshot();
      console.log("[tool] invalidated access token via MCP tool");
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                message:
                  "Access token rotated server-side. Call get_me again in the same Codex session to test 401 recovery.",
                accessVersion: snapshot.accessVersion,
                refreshVersion: snapshot.refreshVersion,
              },
              null,
              2,
            ),
          },
        ],
      };
    },
  );

  return mcpServer;
}

async function handleTokenRequest(req, res, auth) {
  const params = await readForm(req);
  const grantType = params.get("grant_type");

  try {
    if (grantType === "authorization_code") {
      const code = params.get("code");
      const tokens = auth.exchangeAuthorizationCode(code);
      console.log("[oauth] exchanged authorization code");
      return sendJson(res, 200, tokens, noStoreHeaders());
    }

    if (grantType === "refresh_token") {
      const refreshToken = params.get("refresh_token");
      const tokens = auth.refreshAccessToken(refreshToken);
      console.log("[oauth] refreshed access token");
      return sendJson(res, 200, tokens, noStoreHeaders());
    }

    return sendOAuthError(res, 400, "unsupported_grant_type", "Unsupported grant_type");
  } catch (error) {
    if (error instanceof OAuthError) {
      return sendOAuthError(res, 400, error.error, error.description);
    }
    throw error;
  }
}

function protectedResourceMetadata(baseUrl) {
  return {
    resource: `${baseUrl}/mcp`,
    authorization_servers: [baseUrl],
    bearer_methods_supported: ["header"],
    resource_documentation: `${baseUrl}/health`,
  };
}

function authorizationServerMetadata(baseUrl) {
  return {
    issuer: baseUrl,
    authorization_endpoint: `${baseUrl}/oauth/authorize`,
    token_endpoint: `${baseUrl}/oauth/token`,
    registration_endpoint: `${baseUrl}/oauth/register`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256", "plain"],
    token_endpoint_auth_methods_supported: ["none"],
    scopes_supported: ["openid", "profile", "mcp"],
  };
}

async function readJson(req) {
  const body = await readBody(req);
  if (!body) {
    return {};
  }
  return JSON.parse(body);
}

async function readForm(req) {
  const body = await readBody(req);
  const contentType = req.headers["content-type"] ?? "";
  if (contentType.includes("application/json")) {
    const parsed = body ? JSON.parse(body) : {};
    return new URLSearchParams(parsed);
  }
  return new URLSearchParams(body);
}

async function readBody(req) {
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf8");
}

function sendInvalidToken(res, baseUrl) {
  sendJson(
    res,
    401,
    {
      error: "invalid_token",
      error_description: "access token is stale or invalid",
    },
    {
      "WWW-Authenticate": bearerChallenge(baseUrl),
    },
  );
}

function sendOAuthError(res, status, error, description) {
  sendJson(res, status, {
    error,
    error_description: description,
  });
}

function sendJson(res, status, body, headers = {}) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    ...headers,
  });
  res.end(JSON.stringify(body, null, 2));
}

function noStoreHeaders() {
  return {
    "Cache-Control": "no-store",
    Pragma: "no-cache",
  };
}

function redactSnapshot(snapshot) {
  return Object.fromEntries(
    Object.entries(snapshot).map(([key, value]) => [
      key,
      typeof value === "string" && key.toLowerCase().includes("token")
        ? redactToken(value)
        : value,
    ]),
  );
}

function redactToken(token) {
  if (!token) {
    return token;
  }
  return `${token.slice(0, 12)}...`;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  startServer().catch((error) => {
    console.error(error);
    process.exitCode = 1;
  });
}
