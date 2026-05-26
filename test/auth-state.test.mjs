import assert from "node:assert/strict";
import { test } from "node:test";

import {
  bearerChallenge,
  createAuthState,
  parseBearerToken,
} from "../src/auth-state.mjs";

test("parseBearerToken extracts case-insensitive bearer credentials", () => {
  assert.equal(parseBearerToken("Bearer access-1"), "access-1");
  assert.equal(parseBearerToken("bearer access-2"), "access-2");
  assert.equal(parseBearerToken("Basic abc"), null);
  assert.equal(parseBearerToken(undefined), null);
});

test("auth state invalidates only the access token and refreshes successfully", () => {
  const auth = createAuthState("http://127.0.0.1:3888");

  const first = auth.exchangeAuthorizationCode(auth.createAuthorizationCode());
  assert.equal(auth.isAccessTokenValid(first.access_token), true);

  auth.invalidateAccessToken();
  assert.equal(auth.isAccessTokenValid(first.access_token), false);

  const refreshed = auth.refreshAccessToken(first.refresh_token);
  assert.equal(auth.isAccessTokenValid(refreshed.access_token), true);
  assert.equal(refreshed.refresh_token, first.refresh_token);
});

test("bearer challenge advertises invalid_token recovery metadata", () => {
  const header = bearerChallenge("http://127.0.0.1:3888");

  assert.match(header, /^Bearer /);
  assert.match(header, /error="invalid_token"/);
  assert.match(header, /resource_metadata="http:\/\/127\.0\.0\.1:3888\/\.well-known\/oauth-protected-resource"/);
});
