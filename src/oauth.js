import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const AUTH_CODE_TTL_MS = 2 * 60 * 1000; // 2 minutes
const PENDING_AUTH_TTL_MS = 5 * 60 * 1000; // 5 minutes
const ACCESS_TOKEN_TTL_SEC = 24 * 60 * 60; // 24 hours
const REFRESH_TOKEN_TTL_SEC = 30 * 24 * 60 * 60; // 30 days

function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function sha256Base64Url(value) {
  return crypto.createHash('sha256').update(String(value)).digest('base64url');
}

function safeEqual(a, b) {
  const hashA = crypto.createHash('sha256').update(String(a ?? '')).digest();
  const hashB = crypto.createHash('sha256').update(String(b ?? '')).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function isValidRedirectUri(uri) {
  try {
    const parsed = new URL(uri);
    if (parsed.protocol === 'https:') return true;
    if (
      parsed.protocol === 'http:' &&
      (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export function createAuditLogger(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const logPath = path.join(dataDir, 'audit.log');
  return function audit(event, details = {}) {
    const entry = JSON.stringify({
      ts: new Date().toISOString(),
      event,
      ...details,
    });
    fs.appendFile(logPath, `${entry}\n`, { mode: 0o600 }, () => {});
  };
}

export function createOAuthController({
  publicBaseUrl,
  clientId,
  clientSecret,
  ownerPassphrase,
  dataDir,
  audit,
}) {
  const baseUrl = publicBaseUrl.replace(/\/+$/, '');
  const mcpResourceUrl = `${baseUrl}/mcp`;
  const tokenStorePath = path.join(dataDir, 'tokens.json');

  // In-memory short-lived maps
  const pendingAuthRequests = new Map(); // csrf -> pending auth params
  const authCodes = new Map(); // codeHash -> code record
  const failedAttempts = new Map(); // key -> { count, resetAt }

  // Persistent token store (hashed tokens only)
  let tokenStore = { accessTokens: {}, refreshTokens: {} };
  if (fs.existsSync(tokenStorePath)) {
    try {
      tokenStore = JSON.parse(fs.readFileSync(tokenStorePath, 'utf8'));
    } catch {
      tokenStore = { accessTokens: {}, refreshTokens: {} };
    }
  }

  function persistTokens() {
    const now = Date.now();
    for (const [k, v] of Object.entries(tokenStore.accessTokens)) {
      if (v.expiresAt <= now) delete tokenStore.accessTokens[k];
    }
    for (const [k, v] of Object.entries(tokenStore.refreshTokens)) {
      if (v.expiresAt <= now) delete tokenStore.refreshTokens[k];
    }
    fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(tokenStorePath, JSON.stringify(tokenStore, null, 2), { mode: 0o600 });
    fs.chmodSync(tokenStorePath, 0o600);
  }

  function isRateLimited(key, maxAttempts = 5, windowMs = 15 * 60 * 1000) {
    const now = Date.now();
    const record = failedAttempts.get(key);
    if (!record || record.resetAt <= now) return false;
    return record.count >= maxAttempts;
  }

  function recordFailure(key, windowMs = 15 * 60 * 1000) {
    const now = Date.now();
    const record = failedAttempts.get(key);
    if (!record || record.resetAt <= now) {
      failedAttempts.set(key, { count: 1, resetAt: now + windowMs });
    } else {
      record.count += 1;
    }
  }

  function clearFailures(key) {
    failedAttempts.delete(key);
  }

  function cleanupEphemeral() {
    const now = Date.now();
    for (const [k, v] of pendingAuthRequests.entries()) {
      if (v.expiresAt <= now) pendingAuthRequests.delete(k);
    }
    for (const [k, v] of authCodes.entries()) {
      if (v.expiresAt <= now) authCodes.delete(k);
    }
  }

  function protectedResourceMetadata(_req, res) {
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      resource: mcpResourceUrl,
      authorization_servers: [baseUrl],
      bearer_methods_supported: ['header'],
      scopes_supported: ['mcp:tools'],
    });
  }

  function authorizationServerMetadata(_req, res) {
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      issuer: baseUrl,
      authorization_endpoint: `${baseUrl}/oauth/authorize`,
      token_endpoint: `${baseUrl}/oauth/token`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      token_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic'],
      code_challenge_methods_supported: ['S256', 'plain'],
      scopes_supported: ['mcp:tools'],
    });
  }

  function renderConsentPage({ csrf, redirectUri, scope, errorMessage = '' }) {
    const errHtml = errorMessage
      ? `<p style="color:#dc2626;background:#fef2f2;border:1px solid #fecaca;padding:10px;border-radius:6px;">${escapeHtml(errorMessage)}</p>`
      : '';
    return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Authorize PC MCP Server</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 16px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; max-width: 460px; width: 100%; padding: 24px; box-shadow: 0 20px 50px rgba(0,0,0,0.4); }
    h1 { margin: 0 0 8px; font-size: 1.25rem; }
    .warn { background: #451a03; border: 1px solid #b45309; color: #fde68a; padding: 10px 12px; border-radius: 8px; font-size: 0.9rem; margin: 12px 0 16px; }
    .meta { font-size: 0.85rem; color: #94a3b8; word-break: break-all; margin-bottom: 16px; }
    label { display: block; font-size: 0.9rem; margin-bottom: 6px; font-weight: 600; }
    input[type="password"] { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 1rem; margin-bottom: 16px; }
    .actions { display: flex; gap: 10px; }
    button { flex: 1; padding: 10px 14px; border-radius: 8px; border: none; font-size: 0.95rem; font-weight: 600; cursor: pointer; }
    .approve { background: #2563eb; color: #fff; }
    .deny { background: #334155; color: #e2e8f0; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Authorize Remote PC Access</h1>
    <div class="warn">
      <strong>Full PC Access Requested:</strong> Approving grants the client shell and filesystem access as your Linux user on this machine.
    </div>
    <div class="meta">
      <div><strong>Redirect URI:</strong> ${escapeHtml(redirectUri)}</div>
      <div><strong>Scope:</strong> ${escapeHtml(scope || 'mcp:tools')}</div>
    </div>
    ${errHtml}
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="csrf" value="${escapeHtml(csrf)}" />
      <label for="passphrase">Owner Approval Passphrase</label>
      <input id="passphrase" name="passphrase" type="password" autocomplete="current-password" required autofocus />
      <div class="actions">
        <button class="deny" type="submit" name="decision" value="deny">Deny</button>
        <button class="approve" type="submit" name="decision" value="approve">Approve</button>
      </div>
    </form>
  </div>
</body>
</html>`;
  }

  function handleAuthorizeGet(req, res) {
    cleanupEphemeral();
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'");

    const {
      response_type: responseType,
      client_id: reqClientId,
      redirect_uri: redirectUri,
      state = '',
      scope = 'mcp:tools',
      code_challenge: codeChallenge = '',
      code_challenge_method: codeChallengeMethod = '',
      resource = mcpResourceUrl,
    } = req.query;

    if (responseType !== 'code') {
      return res.status(400).send('Invalid response_type. Expected "code".');
    }
    if (!reqClientId || !safeEqual(reqClientId, clientId)) {
      audit('oauth_authorize_invalid_client', { ip: req.ip });
      return res.status(400).send('Invalid client_id.');
    }
    if (!redirectUri || !isValidRedirectUri(String(redirectUri))) {
      return res.status(400).send('Invalid redirect_uri.');
    }
    if (
      codeChallenge &&
      codeChallengeMethod &&
      !['S256', 'plain'].includes(String(codeChallengeMethod))
    ) {
      return res.status(400).send('Unsupported code_challenge_method.');
    }

    const csrf = crypto.randomBytes(24).toString('base64url');
    pendingAuthRequests.set(csrf, {
      clientId: String(reqClientId),
      redirectUri: String(redirectUri),
      state: String(state),
      scope: String(scope || 'mcp:tools'),
      codeChallenge: String(codeChallenge || ''),
      codeChallengeMethod: String(codeChallengeMethod || (codeChallenge ? 'plain' : '')),
      resource: String(resource || mcpResourceUrl),
      expiresAt: Date.now() + PENDING_AUTH_TTL_MS,
    });

    audit('oauth_authorize_page_served', { ip: req.ip, redirectUri: String(redirectUri) });
    return res.status(200).type('html').send(
      renderConsentPage({
        csrf,
        redirectUri: String(redirectUri),
        scope: String(scope || 'mcp:tools'),
      })
    );
  }

  function handleAuthorizePost(req, res) {
    cleanupEphemeral();
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Frame-Options', 'DENY');

    const { csrf, decision, passphrase } = req.body || {};
    const pending = csrf ? pendingAuthRequests.get(String(csrf)) : null;

    if (!pending || pending.expiresAt <= Date.now()) {
      return res.status(400).send('Authorization request expired. Please start again from Gemini.');
    }

    const redirect = new URL(pending.redirectUri);

    if (decision === 'deny') {
      pendingAuthRequests.delete(String(csrf));
      redirect.searchParams.set('error', 'access_denied');
      if (pending.state) redirect.searchParams.set('state', pending.state);
      audit('oauth_authorize_denied', { ip: req.ip });
      return res.redirect(302, redirect.toString());
    }

    const rateKey = `auth:${req.ip}`;
    if (isRateLimited(rateKey, 5)) {
      audit('oauth_authorize_rate_limited', { ip: req.ip });
      return res.status(429).send('Too many failed passphrase attempts. Try again in 15 minutes.');
    }

    if (!passphrase || !safeEqual(passphrase, ownerPassphrase)) {
      recordFailure(rateKey);
      audit('oauth_authorize_bad_passphrase', { ip: req.ip });
      return res.status(401).type('html').send(
        renderConsentPage({
          csrf: String(csrf),
          redirectUri: pending.redirectUri,
          scope: pending.scope,
          errorMessage: 'Incorrect passphrase. Please try again.',
        })
      );
    }

    clearFailures(rateKey);
    pendingAuthRequests.delete(String(csrf));

    const code = crypto.randomBytes(32).toString('base64url');
    authCodes.set(sha256Hex(code), {
      ...pending,
      expiresAt: Date.now() + AUTH_CODE_TTL_MS,
    });

    redirect.searchParams.set('code', code);
    if (pending.state) redirect.searchParams.set('state', pending.state);

    audit('oauth_authorize_approved', { ip: req.ip, redirectUri: pending.redirectUri });
    return res.redirect(302, redirect.toString());
  }

  function extractClientCredentials(req) {
    const authHeader = req.headers.authorization || '';
    if (authHeader.startsWith('Basic ')) {
      try {
        const decoded = Buffer.from(authHeader.slice(6).trim(), 'base64').toString('utf8');
        const idx = decoded.indexOf(':');
        if (idx !== -1) {
          return {
            id: decodeURIComponent(decoded.slice(0, idx)),
            secret: decodeURIComponent(decoded.slice(idx + 1)),
          };
        }
      } catch {
        // Fall through to body
      }
    }
    const body = req.body || {};
    return {
      id: body.client_id ? String(body.client_id) : '',
      secret: body.client_secret ? String(body.client_secret) : '',
    };
  }

  function issueTokenPair(scope) {
    const accessToken = crypto.randomBytes(32).toString('base64url');
    const refreshToken = crypto.randomBytes(32).toString('base64url');
    const now = Date.now();

    tokenStore.accessTokens[sha256Hex(accessToken)] = {
      scope,
      issuedAt: now,
      expiresAt: now + ACCESS_TOKEN_TTL_SEC * 1000,
    };
    tokenStore.refreshTokens[sha256Hex(refreshToken)] = {
      scope,
      issuedAt: now,
      expiresAt: now + REFRESH_TOKEN_TTL_SEC * 1000,
    };
    persistTokens();

    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: ACCESS_TOKEN_TTL_SEC,
      refresh_token: refreshToken,
      scope,
    };
  }

  function handleToken(req, res) {
    cleanupEphemeral();
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Pragma', 'no-cache');

    const rateKey = `token:${req.ip}`;
    if (isRateLimited(rateKey, 15)) {
      audit('oauth_token_rate_limited', { ip: req.ip });
      return res.status(429).json({ error: 'too_many_requests' });
    }

    const creds = extractClientCredentials(req);
    if (!creds.id || !creds.secret || !safeEqual(creds.id, clientId) || !safeEqual(creds.secret, clientSecret)) {
      recordFailure(rateKey);
      audit('oauth_token_invalid_client', { ip: req.ip });
      return res.status(401).json({
        error: 'invalid_client',
        error_description: 'Client authentication failed.',
      });
    }

    const body = req.body || {};
    const grantType = String(body.grant_type || '');

    if (grantType === 'authorization_code') {
      const code = String(body.code || '');
      const redirectUri = String(body.redirect_uri || '');
      const codeVerifier = String(body.code_verifier || '');

      const codeHash = sha256Hex(code);
      const record = authCodes.get(codeHash);
      authCodes.delete(codeHash); // single-use

      if (!record || record.expiresAt <= Date.now()) {
        recordFailure(rateKey);
        audit('oauth_token_invalid_code', { ip: req.ip });
        return res.status(400).json({ error: 'invalid_grant', error_description: 'Invalid or expired code.' });
      }

      if (redirectUri && redirectUri !== record.redirectUri) {
        recordFailure(rateKey);
        return res.status(400).json({ error: 'invalid_grant', error_description: 'redirect_uri mismatch.' });
      }

      if (record.codeChallenge) {
        if (!codeVerifier) {
          return res.status(400).json({ error: 'invalid_grant', error_description: 'Missing code_verifier.' });
        }
        const computed =
          record.codeChallengeMethod === 'S256' ? sha256Base64Url(codeVerifier) : codeVerifier;
        if (!safeEqual(computed, record.codeChallenge)) {
          recordFailure(rateKey);
          return res.status(400).json({ error: 'invalid_grant', error_description: 'PKCE verification failed.' });
        }
      }

      clearFailures(rateKey);
      const tokenResponse = issueTokenPair(record.scope || 'mcp:tools');
      audit('oauth_token_issued', { ip: req.ip, grantType: 'authorization_code' });
      return res.status(200).json(tokenResponse);
    }

    if (grantType === 'refresh_token') {
      const refreshToken = String(body.refresh_token || '');
      const refreshHash = sha256Hex(refreshToken);
      const record = tokenStore.refreshTokens[refreshHash];

      if (!record || record.expiresAt <= Date.now()) {
        recordFailure(rateKey);
        audit('oauth_token_invalid_refresh', { ip: req.ip });
        return res.status(400).json({ error: 'invalid_grant', error_description: 'Invalid or expired refresh_token.' });
      }

      delete tokenStore.refreshTokens[refreshHash];
      clearFailures(rateKey);
      const tokenResponse = issueTokenPair(record.scope || 'mcp:tools');
      audit('oauth_token_refreshed', { ip: req.ip });
      return res.status(200).json(tokenResponse);
    }

    return res.status(400).json({
      error: 'unsupported_grant_type',
      error_description: 'Supported grant types: authorization_code, refresh_token.',
    });
  }

  function requireBearerAuth(req, res, next) {
    const authHeader = req.headers.authorization || '';
    const match = authHeader.match(/^Bearer\s+(.+)$/i);

    const reject = () => {
      res.setHeader(
        'WWW-Authenticate',
        `Bearer realm="pc-mcp", resource_metadata="${baseUrl}/.well-known/oauth-protected-resource"`
      );
      return res.status(401).json({
        error: 'unauthorized',
        error_description: 'Valid Bearer access token required.',
      });
    };

    if (!match) {
      audit('mcp_unauthorized_missing_token', { ip: req.ip, method: req.method });
      return reject();
    }

    const tokenHash = sha256Hex(match[1].trim());
    const record = tokenStore.accessTokens[tokenHash];
    if (!record || record.expiresAt <= Date.now()) {
      if (record) {
        delete tokenStore.accessTokens[tokenHash];
        persistTokens();
      }
      audit('mcp_unauthorized_invalid_token', { ip: req.ip, method: req.method });
      return reject();
    }

    req.oauth = record;
    return next();
  }

  return {
    protectedResourceMetadata,
    authorizationServerMetadata,
    handleAuthorizeGet,
    handleAuthorizePost,
    handleToken,
    requireBearerAuth,
  };
}
