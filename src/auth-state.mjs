import { randomUUID } from "node:crypto";

export function parseBearerToken(authorization) {
  if (typeof authorization !== "string") {
    return null;
  }

  const match = authorization.match(/^bearer\s+(.+)$/i);
  return match ? match[1].trim() : null;
}

export function bearerChallenge(baseUrl) {
  const metadataUrl = `${baseUrl}/.well-known/oauth-protected-resource`;
  return [
    "Bearer",
    'error="invalid_token"',
    'error_description="access token is stale or invalid"',
    `resource_metadata="${metadataUrl}"`,
  ].join(" ");
}

export function createAuthState(baseUrl) {
  let accessVersion = 0;
  let refreshVersion = 0;
  let currentAccessToken = null;
  let currentRefreshToken = null;
  const authorizationCodes = new Set();
  const clientIds = new Set(["codex-local-client"]);

  function nextAccessToken() {
    accessVersion += 1;
    currentAccessToken = `access-${accessVersion}-${randomUUID()}`;
    return currentAccessToken;
  }

  function nextRefreshToken() {
    refreshVersion += 1;
    currentRefreshToken = `refresh-${refreshVersion}-${randomUUID()}`;
    return currentRefreshToken;
  }

  return {
    baseUrl,

    createAuthorizationCode() {
      const code = `code-${randomUUID()}`;
      authorizationCodes.add(code);
      return code;
    },

    registerClient(clientMetadata = {}) {
      const clientId = `client-${randomUUID()}`;
      clientIds.add(clientId);
      return {
        client_id: clientId,
        client_id_issued_at: Math.floor(Date.now() / 1000),
        redirect_uris: clientMetadata.redirect_uris ?? [],
        grant_types: clientMetadata.grant_types ?? [
          "authorization_code",
          "refresh_token",
        ],
        response_types: clientMetadata.response_types ?? ["code"],
        token_endpoint_auth_method:
          clientMetadata.token_endpoint_auth_method ?? "none",
      };
    },

    exchangeAuthorizationCode(code) {
      if (!authorizationCodes.has(code)) {
        throw new OAuthError("invalid_grant", "Unknown or already used code");
      }

      authorizationCodes.delete(code);
      return {
        access_token: nextAccessToken(),
        refresh_token: nextRefreshToken(),
        token_type: "Bearer",
        expires_in: 3600,
        scope: "openid profile mcp",
      };
    },

    refreshAccessToken(refreshToken) {
      if (!refreshToken || refreshToken !== currentRefreshToken) {
        throw new OAuthError(
          "invalid_grant",
          "Invalid or expired refresh token",
        );
      }

      return {
        access_token: nextAccessToken(),
        refresh_token: currentRefreshToken,
        token_type: "Bearer",
        expires_in: 3600,
        scope: "openid profile mcp",
      };
    },

    invalidateAccessToken() {
      const previousAccessToken = currentAccessToken;
      return {
        previousAccessToken,
        currentAccessToken: nextAccessToken(),
      };
    },

    isAccessTokenValid(accessToken) {
      return Boolean(accessToken && accessToken === currentAccessToken);
    },

    isRegisteredClient(clientId) {
      return Boolean(clientId && clientIds.has(clientId));
    },

    snapshot() {
      return {
        baseUrl,
        accessVersion,
        refreshVersion,
        hasAccessToken: Boolean(currentAccessToken),
        hasRefreshToken: Boolean(currentRefreshToken),
        currentAccessToken,
        currentRefreshToken,
      };
    },
  };
}

export class OAuthError extends Error {
  constructor(error, description) {
    super(description);
    this.name = "OAuthError";
    this.error = error;
    this.description = description;
  }
}
