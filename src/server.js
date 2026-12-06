import dotenv from 'dotenv';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { createAuditLogger, createOAuthController } from './oauth.js';
import { registerPcTools } from './tools.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const dataDir = path.join(rootDir, '.data');

dotenv.config({ path: path.join(rootDir, '.env') });

const HOST = process.env.HOST || '127.0.0.1';
const PORT = Number(process.env.PORT || 3456);
const PUBLIC_BASE_URL = process.env.PUBLIC_BASE_URL || `http://${HOST}:${PORT}`;
const OAUTH_CLIENT_ID = process.env.OAUTH_CLIENT_ID;
const OAUTH_CLIENT_SECRET = process.env.OAUTH_CLIENT_SECRET;
const OWNER_PASSPHRASE = process.env.OWNER_PASSPHRASE;

if (!OAUTH_CLIENT_ID || !OAUTH_CLIENT_SECRET || !OWNER_PASSPHRASE) {
  console.error('Missing OAUTH_CLIENT_ID, OAUTH_CLIENT_SECRET, or OWNER_PASSPHRASE in .env.');
  console.error('Run `npm run gen-creds` first.');
  process.exit(1);
}

const audit = createAuditLogger(dataDir);
const oauth = createOAuthController({
  publicBaseUrl: PUBLIC_BASE_URL,
  clientId: OAUTH_CLIENT_ID,
  clientSecret: OAUTH_CLIENT_SECRET,
  ownerPassphrase: OWNER_PASSPHRASE,
  dataDir,
  audit,
});

const app = express();
app.set('trust proxy', 1);

// CORS for web MCP clients (e.g. Gemini Web)
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
  res.setHeader(
    'Access-Control-Allow-Headers',
    'Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, ngrok-skip-browser-warning'
  );
  res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id, WWW-Authenticate');
  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }
  return next();
});

app.use(express.urlencoded({ extended: false }));
app.use(express.json({ limit: '4mb' }));

// Health check (minimal info only)
app.get('/health', (_req, res) => {
  res.json({ status: 'ok', server: 'pc-mcp-server' });
});

// OAuth 2.1 Discovery Metadata (RFC 9728 + RFC 8414)
app.get('/.well-known/oauth-protected-resource', oauth.protectedResourceMetadata);
app.get('/.well-known/oauth-protected-resource/mcp', oauth.protectedResourceMetadata);
app.get('/.well-known/oauth-authorization-server', oauth.authorizationServerMetadata);
app.get('/.well-known/oauth-authorization-server/mcp', oauth.authorizationServerMetadata);
app.get('/.well-known/openid-configuration', oauth.authorizationServerMetadata);

// OAuth 2.1 Endpoints
app.get('/oauth/authorize', oauth.handleAuthorizeGet);
app.post('/oauth/authorize', oauth.handleAuthorizePost);
app.post('/oauth/token', oauth.handleToken);

// Authenticated Streamable HTTP MCP Endpoint (stateless for reliable cloud client calls)
app.post('/mcp', oauth.requireBearerAuth, async (req, res) => {
  const server = new McpServer({
    name: 'pc-mcp-server',
    version: '1.0.0',
  });
  registerPcTools(server, audit, req.ip);

  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });

  res.on('close', () => {
    transport.close().catch(() => {});
    server.close().catch(() => {});
  });

  try {
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (err) {
    audit('mcp_request_error', { ip: req.ip, error: err.message });
    if (!res.headersSent) {
      res.status(500).json({
        jsonrpc: '2.0',
        error: { code: -32603, message: 'Internal server error' },
        id: null,
      });
    }
  }
});

app.get('/mcp', oauth.requireBearerAuth, (_req, res) => {
  res.status(405).json({
    jsonrpc: '2.0',
    error: { code: -32000, message: 'Method not allowed (stateless Streamable HTTP server).' },
    id: null,
  });
});

app.delete('/mcp', oauth.requireBearerAuth, (_req, res) => {
  res.status(405).json({
    jsonrpc: '2.0',
    error: { code: -32000, message: 'Method not allowed (stateless Streamable HTTP server).' },
    id: null,
  });
});

app.listen(PORT, HOST, () => {
  audit('server_started', { host: HOST, port: PORT, publicBaseUrl: PUBLIC_BASE_URL });
  console.log(`pc-mcp-server listening on http://${HOST}:${PORT}`);
  console.log(`MCP endpoint: ${PUBLIC_BASE_URL.replace(/\/+$/, '')}/mcp`);
});
