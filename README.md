<p align="center">
  <img src="./assets/header.jpg" alt="PC MCP Server — OAuth 2.1 Streamable HTTP MCP Server via ngrok" width="100%" />
</p>

<h1 align="center">PC MCP Server</h1>

<p align="center">
  A self-hosted, <strong>OAuth 2.1–secured Streamable HTTP Model Context Protocol (MCP) server</strong> that gives remote AI clients (such as <strong>Gemini Web Connected Apps</strong>) authenticated shell and filesystem access to your Linux PC over <strong>ngrok</strong>.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Node.js-20%2B-339933?logo=node.js&logoColor=white" alt="Node.js 20+" />
  <img src="https://img.shields.io/badge/MCP-Streamable%20HTTP-2563eb" alt="MCP Streamable HTTP" />
  <img src="https://img.shields.io/badge/Auth-OAuth%202.1%20%2B%20PKCE-0ea5e9" alt="OAuth 2.1 + PKCE" />
  <img src="https://img.shields.io/badge/Tunnel-ngrok-1f1e37?logo=ngrok&logoColor=white" alt="ngrok" />
</p>

---

## Features

- **Stateless Streamable HTTP Transport** — Built on the official `@modelcontextprotocol/sdk` (`StreamableHTTPServerTransport`), avoiding stale-session issues across cloud MCP clients.
- **Built-in OAuth 2.1 Authorization Server** — Implements RFC 9728 (`/.well-known/oauth-protected-resource`) and RFC 8414 (`/.well-known/oauth-authorization-server`) discovery, PKCE (`S256` / `plain`), pre-registered `Client ID` + `Client Secret` (`client_secret_basic` & `client_secret_post`), and rotating refresh tokens.
- **Defense-in-Depth Browser Consent** — Approving a connection at `/oauth/authorize` requires your local `OWNER_PASSPHRASE` with CSRF protection, constant-time comparisons, and brute-force rate limiting.
- **Hashed Token Persistence & Audit Logging** — Only SHA-256 hashes of access/refresh tokens are saved in `.data/tokens.json` (`0600`). Every auth event and MCP tool invocation is recorded in `.data/audit.log`.
- **Full User-Level PC Tools** — Run bash commands, read/write/edit/list/search files, and inspect system health.

---

## Architecture

```text
Gemini Web / Remote MCP Client
        │  HTTPS + OAuth 2.1 Bearer Token
        ▼
  ngrok Public Endpoint  (https://<your-domain>.ngrok-free.dev/mcp)
        │  Localhost Tunnel
        ▼
  pc-mcp-server (127.0.0.1:3456)
   ├── /.well-known/oauth-protected-resource  (RFC 9728)
   ├── /.well-known/oauth-authorization-server (RFC 8414)
   ├── /oauth/authorize   (Interactive Owner Passphrase Consent)
   ├── /oauth/token       (PKCE + Client ID/Secret Token Exchange)
   └── /mcp               (Authenticated Streamable HTTP MCP)
```

---

## Available MCP Tools

| Tool | Description |
| :--- | :--- |
| `run_command` | Execute a bash command with optional working directory (`cwd`) and timeout (1s–300s). |
| `read_file` | Read text files with optional 1-based `start_line` and `end_line` range. |
| `write_file` | Create, overwrite, or append to a file (automatically creates parent directories). |
| `edit_file` | Replace exact target text in an existing file (`replace_all` supported). |
| `list_directory` | List directory entries with file type, size, and ISO modification timestamps. |
| `search_files` | Find files by glob pattern or grep text contents inside a directory. |
| `system_info` | Return hostname, user, OS/kernel, CPU, memory, load average, uptime, and root disk usage. |

---

## Quick Start

### Prerequisites

- **Node.js 20+**
- **ngrok CLI** installed and authenticated (`ngrok config add-authtoken <TOKEN>`)

### 1. Clone & Install

```bash
git clone https://github.com/dmudhitha/pc-mcp-server.git
cd pc-mcp-server
npm install
```

### 2. Generate OAuth Credentials

Generate a `.env` file (`chmod 600`) with random `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`, and `OWNER_PASSPHRASE`:

```bash
npm run gen-creds -- --url https://<your-domain>.ngrok-free.dev
```

View your generated credentials locally (never commit or share `.env`):

```bash
cat .env
```

### 3. Start the Server & ngrok Tunnel

Terminal 1 — start the local MCP server:

```bash
npm start
```

Terminal 2 — expose port `3456` with ngrok:

```bash
ngrok http 3456 --url https://<your-domain>.ngrok-free.dev
```

### 4. Verify End-to-End

Run the built-in end-to-end verification script (tests the full OAuth 2.1 PKCE flow + `initialize` + `tools/list` + `system_info` over your public ngrok URL without printing any secrets):

```bash
node scripts/verify-e2e.js
```

---

## Connecting to Gemini Web (Custom Connected Apps)

1. Open **Gemini Web → Settings → Connected Apps → Connect to an MCP server**.
2. Fill in the form using values from your `.env` file:
   - **MCP Server URL:** `https://<your-domain>.ngrok-free.dev/mcp`
   - **Client ID:** `OAUTH_CLIENT_ID`
   - **Client secret:** `OAUTH_CLIENT_SECRET`
3. When Gemini redirects your browser to `/oauth/authorize`:
   - On ngrok's free plan, click **Visit Site** on the one-time ngrok interstitial page (`ERR_NGROK_6024`).
   - Enter your `OWNER_PASSPHRASE` and click **Approve**.
4. Gemini will exchange the authorization code for a Bearer token and connect to `/mcp`.

---

## Security & Operations

> [!CAUTION]
> This server grants **full user-level shell and filesystem access** to your machine. Never disable OAuth, never commit `.env` or `.data/`, and stop both `node` and `ngrok` when you are not actively using it.

- **Inspect live tool & auth logs:**
  ```bash
  tail -f .data/audit.log
  ```
- **Inspect HTTP requests in ngrok:** open `http://127.0.0.1:4040`
- **Revoke all active OAuth sessions:**
  ```bash
  rm -f .data/tokens.json
  ```
  Then restart the server (`npm start`).
- **Rotate all credentials:**
  ```bash
  npm run gen-creds -- --force --url https://<your-domain>.ngrok-free.dev
  rm -f .data/tokens.json
  ```

---

## Project Structure

```text
pc-mcp-server/
├── assets/
│   └── header.jpg                # README header banner
├── scripts/
│   ├── generate-credentials.js   # Cryptographically random .env generator
│   └── verify-e2e.js             # OAuth 2.1 PKCE + MCP end-to-end verifier
├── src/
│   ├── oauth.js                  # OAuth 2.1 server, PKCE, rate limits, audit log
│   ├── server.js                 # Express + Streamable HTTP MCP entrypoint
│   └── tools.js                  # PC shell, filesystem, and system info tools
├── .env.example                  # Environment variable template
├── .gitignore
├── package.json
└── README.md
```

## License

MIT
