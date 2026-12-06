import crypto from 'node:crypto';
import dotenv from 'dotenv';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
dotenv.config({ path: path.join(rootDir, '.env') });

const BASE = process.env.PUBLIC_BASE_URL.replace(/\/+$/, '');
const CLIENT_ID = process.env.OAUTH_CLIENT_ID;
const CLIENT_SECRET = process.env.OAUTH_CLIENT_SECRET;
const PASSPHRASE = process.env.OWNER_PASSPHRASE;
const REDIRECT_URI = 'https://gemini.google.com/oauth/callback';

async function main() {
  // 1. PKCE setup
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const state = crypto.randomBytes(12).toString('hex');

  // 2. GET /oauth/authorize
  const authUrl = new URL(`${BASE}/oauth/authorize`);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', CLIENT_ID);
  authUrl.searchParams.set('redirect_uri', REDIRECT_URI);
  authUrl.searchParams.set('scope', 'mcp:tools');
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('code_challenge', challenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');

  const getRes = await fetch(authUrl, { signal: AbortSignal.timeout(10000) });
  if (getRes.status !== 200) throw new Error(`GET /oauth/authorize failed: ${getRes.status}`);
  const html = await getRes.text();
  const csrfMatch = html.match(/name="csrf"\s+value="([^"]+)"/);
  if (!csrfMatch) throw new Error('Could not find CSRF token in consent page');

  // 3. POST /oauth/authorize (approve with passphrase)
  const postRes = await fetch(`${BASE}/oauth/authorize`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      csrf: csrfMatch[1],
      decision: 'approve',
      passphrase: PASSPHRASE,
    }),
    signal: AbortSignal.timeout(10000),
  });
  if (postRes.status !== 302) throw new Error(`POST /oauth/authorize expected 302, got ${postRes.status}`);
  const loc = new URL(postRes.headers.get('location'));
  const code = loc.searchParams.get('code');
  if (!code || loc.searchParams.get('state') !== state) {
    throw new Error('Missing code or state mismatch on redirect');
  }
  console.log('OAuth authorize flow: OK (302 redirect with auth code)');

  // 4. POST /oauth/token (exchange code + PKCE verifier)
  const basic = Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString('base64');
  const tokenRes = await fetch(`${BASE}/oauth/token`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${basic}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: verifier,
    }),
    signal: AbortSignal.timeout(10000),
  });
  if (tokenRes.status !== 200) {
    throw new Error(`POST /oauth/token failed: ${tokenRes.status} ${await tokenRes.text()}`);
  }
  const tokenJson = await tokenRes.json();
  if (!tokenJson.access_token || !tokenJson.refresh_token) {
    throw new Error('Missing tokens in token response');
  }
  console.log(`OAuth token exchange: OK (token_type=${tokenJson.token_type}, expires_in=${tokenJson.expires_in}s)`);

  // 5. MCP initialize
  async function mcpCall(payload) {
    const res = await fetch(`${BASE}/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${tokenJson.access_token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(10000),
    });
    const text = await res.text();
    if (res.status !== 200) throw new Error(`MCP call ${payload.method} failed (${res.status}): ${text}`);
    return JSON.parse(text);
  }

  const init = await mcpCall({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'e2e-verifier', version: '1.0.0' },
    },
  });
  console.log('MCP initialize:', JSON.stringify(init.result?.serverInfo), 'protocol:', init.result?.protocolVersion);

  const tools = await mcpCall({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/list',
    params: {},
  });
  console.log('MCP tools:', tools.result?.tools?.map((t) => t.name).join(', '));

  const sys = await mcpCall({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'system_info', arguments: {} },
  });
  console.log('MCP tools/call(system_info): OK');
  console.log(sys.result?.content?.[0]?.text);
}

main().catch((err) => {
  console.error('E2E verification FAILED:', err.message);
  process.exit(1);
});
