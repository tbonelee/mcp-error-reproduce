# MCP OAuth Invalid Token Repro

Local repro server for [openai/codex#14991](https://github.com/openai/codex/issues/14991).

It exposes a Streamable HTTP MCP endpoint at `http://127.0.0.1:3888/mcp` plus a tiny fake OAuth authorization server. The `invalidate_access` MCP tool rotates only the server-side access token while keeping the refresh token valid, so the next MCP request from a client with cached credentials receives:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="invalid_token", ...
```

If the client recovers correctly, it should use the refresh token, retry once, and the next `get_me` call should succeed.

## Run

```bash
npm install
npm start
```

Health check:

```bash
curl http://127.0.0.1:3888/health
```

## Configure Codex

In another terminal:

```bash
codex mcp add local-oauth-repro --url http://127.0.0.1:3888/mcp
codex mcp login local-oauth-repro
```

The OAuth authorize endpoint auto-approves and redirects immediately.

## Repro Steps

1. Start a new Codex session after the MCP server has been added and logged in.
2. Call the `local-oauth-repro.get_me` MCP tool once. It should succeed.
3. Call `local-oauth-repro.invalidate_access`. It should succeed and rotate the server-side access token.
4. Call `local-oauth-repro.get_me` again in the same running session.
5. A client with the reported bug should surface `Auth required` instead of refreshing and retrying after the server returns `401 invalid_token`.

Cleanup:

```bash
codex mcp remove local-oauth-repro
```
