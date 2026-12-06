import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const envPath = path.join(rootDir, '.env');
const dataDir = path.join(rootDir, '.data');

const force = process.argv.includes('--force');

if (fs.existsSync(envPath) && !force) {
  console.log('.env already exists. Pass --force to regenerate credentials.');
  process.exit(0);
}

const clientId = `pc-mcp-${crypto.randomBytes(8).toString('hex')}`;
const clientSecret = crypto.randomBytes(32).toString('base64url');
const ownerPassphrase = crypto.randomBytes(18).toString('base64url');

const urlFlagIndex = process.argv.indexOf('--url');
const publicBaseUrl =
  (urlFlagIndex !== -1 && process.argv[urlFlagIndex + 1]) ||
  process.env.PUBLIC_BASE_URL ||
  'https://your-domain.ngrok-free.dev';

const envContent = [
  '# PC MCP Server Configuration (DO NOT COMMIT OR SHARE)',
  'HOST=127.0.0.1',
  'PORT=3456',
  `PUBLIC_BASE_URL=${publicBaseUrl}`,
  '',
  '# Pre-registered OAuth 2.1 client credentials (paste these into Gemini Web)',
  `OAUTH_CLIENT_ID=${clientId}`,
  `OAUTH_CLIENT_SECRET=${clientSecret}`,
  '',
  '# Owner passphrase required in the browser when approving an OAuth login',
  `OWNER_PASSPHRASE=${ownerPassphrase}`,
  '',
].join('\n');

fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
fs.writeFileSync(envPath, envContent, { mode: 0o600 });
fs.chmodSync(envPath, 0o600);

console.log(`Generated credentials at ${envPath} (mode 0600).`);
