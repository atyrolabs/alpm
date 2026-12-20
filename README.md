# ALPM — Proxmox VPS Management Panel (v3.1)

<p align="center">
  <img src="https://img.shields.io/badge/ALPM-v3.1-orange?style=for-the-badge" alt="ALPM Version">
  <img src="https://img.shields.io/badge/Developer-Atyro%20Labs-white?style=for-the-badge" alt="Atyro Labs">
  <img src="https://img.shields.io/badge/Platform-Proxmox%20VE%207%20%2F%208%20%2F%209-orange?style=for-the-badge" alt="Proxmox VE">
  <img src="https://img.shields.io/badge/Node.js-20%2B-green?style=for-the-badge" alt="Node.js">
  <img src="https://img.shields.io/badge/Mobile%20App%20UI-Optimized-8b5cf6?style=for-the-badge" alt="Mobile App UI">
  <img src="https://img.shields.io/badge/noVNC%20%2B%20xterm.js-Consoles-0ea5e9?style=for-the-badge" alt="noVNC and xterm.js">
  <img src="https://img.shields.io/badge/Discord%202FA-Enabled-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Discord 2FA">
  <img src="https://img.shields.io/badge/Encryption-HKDF--SHA256%20%2B%20AES--256--GCM-10b981?style=for-the-badge" alt="Encryption">
</p>

<p align="center">
  <b>A modern, high-performance, self-hosted Proxmox VE control panel built for VPS hosting providers, cloud operators, and infrastructure administrators.</b>
</p>

<p align="center">
  <a href="https://github.com/atyrolabs/alpm">GitHub Repository</a> •
  <a href="https://github.com/atyrolabs">Atyro Labs</a> •
  <a href="ALPM-API_DOCS.md">API Documentation</a> •
  <a href="https://github.com/atyrolabs/alpm/issues">Report Issues</a>
</p>

---

## 🚀 Introduction

**ALPM (Atyro Labs Proxmox Management) v3.1** is a full-featured Proxmox VE VPS management panel developed by **Atyro Labs**.

Built on **Node.js, Express.js, EJS, SQLite (`better-sqlite3`), and Socket.IO** communicating directly with the official Proxmox VE REST API, ALPM v3.1 provides a fast, app-like, multi-view control panel for provisioning, monitoring, and managing **QEMU/KVM Virtual Machines** and **LXC Containers** across multiple Proxmox nodes — including Cloudflare-proxied endpoints.

### ✨ What's New in v3.1

- **Native Mobile App UI/UX**:
  - Fixed frosted-glass **Mobile Bottom Navigation Bar** (`Home`, `Servers`, elevated `+ Deploy` pill, `Nodes`, `Menu`) with safe-area notch/gesture-bar support and auto-hide when the drawer opens.
  - Smooth spring slide-in sidebar drawer (`z-index: 900`), bottom-sheet modals (`92dvh`), sticky frosted topbar, horizontal swipeable filter & tab pills, compact **2+1 KPI grid** and **3-column capacity strip** on `/admin`, and **PWA meta tags** (`mobile-web-app-capable`).
  - Fixed mobile `.page-head` vertical gap and perfected circular **avatar framing** (`aspect-ratio: 1/1`, `object-fit: cover`) with live sidebar avatar sync.
- **Multi-Node VMID Collision Fix**: Strictly scoped live WebSocket telemetry (`pollLiveMetrics`), batch stats, and profile status maps to **`node_id:vmid`** so multiple Proxmox nodes sharing the same VMIDs (e.g., `102`, `105`) never overwrite each other's status or uptime.
- **LVM-Thin & Full Storage Pool Aggregation (`/admin`)**: Cluster Disk capacity now aggregates all active Proxmox storage pools (`lvmthin`, `lvm`, `zfspool`, `rbd`, `dir`, etc.) with shared-pool deduplication and rootfs fallback.
- **Privacy Click-to-Reveal Blur (`.sensitive-blur`)**: Sensitive frontend values (IP addresses, Token IDs, Node Hosts, SSL Fingerprints, MAC addresses, SMBIOS UUIDs, and API key allowed/last IPs) are blurred by default for safe screenshots/screen-sharing — click once to reveal, click again to hide.
- **Fast Pagination & Live Search**:
  - Reusable pagination bar (`Showing X–Y of Z`, `Prev` / page numbers / `Next`) on `/servers` (**12/page**), `/admin/tasks` (**20/page**), and `/admin/logs` (**25/page**).
  - Live instant search & filter chips on **`/admin/nodes`**, **`/servers`**, and **`/admin/users`**.
- **Admin Alerts Clear & Tasks Overflow Fix**:
  - Added **`Clear`** button (`POST /api/admin/overview/clear-alerts`) on `/admin` **Errors & System Alerts** to dismiss resolved task/audit alerts while still showing any new errors immediately.
  - Fixed `/admin/tasks` horizontal clipping on long Proxmox error strings with wrapped expandable error messages and mobile card layout.
- **Clean Repository**: Removed legacy `index.html`, duplicate API docs, empty DB stubs, and old backup archives.

### Earlier in v3.0

- **Modular EJS Views & Dark/Light Matte UI** (`views/auth/`, `views/user/`, `views/admin/`)
- **Graphical noVNC + xterm.js Consoles** & admin-only **Proxmox Node Root Shell**
- **Cloudflare Proxied Proxmox Node Support** (`https://<domain>:443`)
- **Full Proxmox VE Hardware Parity** (custom CPU Sockets `1–128`, all 14 VGA adapters, Q35/i440fx, SeaBIOS/OVMF, SCSI controllers, Disk Cache, NIC models)
- **Dynamic OS CDN Icons (`thesvg.org`) & QEMU Guest Agent OS Detection**
- **Node Locations, Country Flags (`flagcdn.com`), Alert Muting & Safe OS Reinstall**
- **HKDF-SHA256 + AES-256-GCM Encryption, `session_version`, CSRF/Origin & Zero-Trust File Shield**

---

## ⚡ Core Features

### 🖥️ Virtual Machine & Container Management
- **QEMU/KVM & LXC Support**: Provision via Cloud-Init OS templates, bootable ISO installers, or LXC container templates.
- **Power & Lifecycle Controls**: Start, graceful ACPI shutdown, stop, reboot, hard reset, clone, suspend/unsuspend, renew, assign/unassign, and destroy.
- **Live Specifications Editor**: Edit cores, custom sockets (`1–128`), CPU model, RAM, ballooning/swap, disk resize & I/O/IOPS limits, network bridge, NIC model, VLAN, MAC, firewall, rate limits, IPv4/IPv6, Cloud-Init credentials, BIOS, VGA, and boot order.
- **Proxmox Auto-Detection**: Live discovery of node storage pools, ISOs, templates, bridges, CPU models, and machine types.
- **Admin Raw Config Viewer**: Inspect raw Proxmox configuration parameters (`admin` only).

### 🔐 Security, Encryption & Discord 2FA
- **End-to-End & At-Rest Protection**:
  - Proxmox API tokens encrypted at rest using **HKDF-SHA256** key derivation and **AES-256-GCM** (`v2` authenticated ciphertexts, backwards-compatible with `v1`).
  - **Session Versioning (`session_version`)**: Password changes, 2FA resets, role updates, or account deactivation immediately invalidate all old sessions and Socket.IO connections.
  - **WebSocket Session Binding**: `/ws/vnc`, `/ws/console`, and `/ws/node-shell` verify both `Origin` and the authenticated HTTP session owner.
  - **CSRF & Zero-Trust File Shield**: Timing-safe `x-csrf-token` + `Origin` verification, `no-store` API cache headers, Helmet CSP/HSTS, rate limiting, and strict blocking of `.env`, `.sqlite`, and source file access.
- **Discord Bot DM 2FA & OAuth2**:
  - 6-digit single-use OTPs delivered via Discord Bot DM (with Simulation Mode fallback when `DISCORD_BOT_TOKEN` is unset).
  - OAuth2 Discord account linking, 10 hashed backup recovery codes (`XXXX-XXXX-XXXX`), and Discord-verified password reset.

### 💻 Consoles & Real-Time Telemetry
- **noVNC Graphical Console**: Full interactive VNC display in the browser with no Proxmox login prompt required.
- **xterm.js Terminal & Node Root Shell**: Responsive web terminal for LXC/serial consoles and Proxmox host root shell (`xterm.js` + `xterm-addon-fit`).
- **Live Charts & RRD Graphs**: Real-time CPU, RAM, Disk I/O, and Network RX/TX telemetry via Socket.IO plus Hour/Day/Week/Month/Year RRD charts.

### 🔑 REST API, IP Pools & Expiration
- **Bearer API Keys**: `Authorization: Bearer atyro_live_...` with SHA-256 hashed storage, granular scopes, per-key rate limits, and CIDR IP whitelisting. See [ALPM-API_DOCS.md](ALPM-API_DOCS.md).
- **Dedicated IP Pools**: Attach static IPv4/IPv6 pools to VM templates with automatic lease on deploy and release on delete.
- **Plan Expiration & Auto-Suspend**: Configurable durations (`7d` to `Lifetime`) with automatic suspension and one-click renewal.

---

## 🛠️ Technology Stack

| Component | Technology | Purpose |
|---|---|---|
| **Runtime** | Node.js (v20+) | High-performance asynchronous JavaScript engine |
| **Backend Framework** | Express.js 4 | REST API routing, EJS rendering, and security middleware |
| **Views & Frontend** | EJS + Vanilla JS + CSS3 | Dedicated auth/user/admin views with Dark & Light themes |
| **Database** | SQLite 3 via `better-sqlite3` | Fast embedded SQL engine in WAL mode |
| **Session Store** | `connect-sqlite3` | Persistent SQLite sessions (`SameSite=Lax`, `session_version`) |
| **Virtualization API** | Proxmox VE REST API v2 | Direct HTTPS / Cloudflare Proxy management of QEMU & LXC |
| **Real-Time Stream** | Socket.IO & `ws` | Scoped live telemetry, node alerts, VNC, and terminal proxying |
| **Consoles** | `noVNC`, `xterm.js`, `xterm-addon-fit` | Graphical VNC display, serial terminal, and node root shell |
| **Security & Crypto** | Node.js `crypto` & `bcryptjs` | HKDF-SHA256 + AES-256-GCM encryption, HMAC-SHA256, bcrypt |
| **HTTP Security** | `helmet` & `express-rate-limit` | CSP, HSTS, CSRF/Origin checks, and brute-force mitigation |

---

## 📋 Requirements

| Requirement | Minimum | Recommended |
|---|---|---|
| **Operating System** | Ubuntu 22.04 / 24.04, Debian 12 / 13 | Ubuntu 24.04 LTS or Debian 12 |
| **Node.js** | Node.js 20.x LTS | Node.js 22.x LTS |
| **Memory (RAM)** | 512 MB | 1 GB or more |
| **Disk Space** | 1 GB free | 5 GB free (for logs and backups) |
| **Proxmox VE** | Proxmox VE 7.4+ | Proxmox VE 8.x / 9.x |
| **Network** | Network route to Proxmox port `8006` | Low-latency private network / VPN |

---

## 📥 Installation & Setup

### Step 1 — Update Server & Install Prerequisites
```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y git curl wget openssl ca-certificates build-essential python3
```

### Step 2 — Install Node.js (v20 or v22 LTS)
```bash
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt install -y nodejs
node -v && npm -v
```

### Step 3 — Clone the Repository
```bash
git clone https://github.com/atyrolabs/alpm.git
cd alpm
```

### Step 4 — Install Dependencies
```bash
npm install
```

### Step 5 — Configure Environment Variables
Copy the template configuration:
```bash
cp .env.example .env
```

Generate two secure 64-character hexadecimal keys:
```bash
openssl rand -hex 32
openssl rand -hex 32
```

Edit your `.env` file:
```bash
nano .env
```

Set the values:
```env
PORT=3000
HOST=0.0.0.0
NODE_ENV=production

DB_PATH=./data/atyro.sqlite

# Paste the generated 64-character secrets below
SESSION_SECRET=YOUR_FIRST_64_CHAR_HEX_SECRET
ENCRYPTION_KEY=YOUR_SECOND_DIFFERENT_64_CHAR_HEX_SECRET

COOKIE_SECURE=false
TRUST_PROXY=0

# Discord Bot & 2FA Configuration (Optional but recommended)
DISCORD_BOT_TOKEN=YOUR_DISCORD_BOT_TOKEN
DISCORD_CLIENT_ID=YOUR_DISCORD_CLIENT_ID
DISCORD_CLIENT_SECRET=YOUR_DISCORD_CLIENT_SECRET
DISCORD_REDIRECT_URI=http://YOUR_SERVER_IP:3000/api/auth/discord/callback
DISCORD_2FA_ENABLED=true
```

> [!IMPORTANT]
> **Keep your `ENCRYPTION_KEY` backed up securely!** Stored Proxmox API credentials and API keys are encrypted using this key. Losing it will prevent previously saved credentials from being decrypted.

### Step 6 — Start the Application
Run directly:
```bash
npm start
```

Or run in background with PM2:
```bash
npm install -g pm2
pm2 start app.js --name alpm
pm2 save
pm2 startup
```

### Step 7 — Access the Dashboard
Open your web browser and navigate to:
```text
http://YOUR_SERVER_IP:3000
```
On your first visit, the panel will prompt you to complete initial administrator setup.

---

## ⚙️ Environment Variables Reference

| Variable | Required | Default | Description |
|---|:---:|---|---|
| `PORT` | No | `3000` | The TCP port ALPM listens on. |
| `HOST` | No | `0.0.0.0` | Network interface to bind (`0.0.0.0` for all interfaces, `127.0.0.1` for localhost). |
| `NODE_ENV` | No | `production` | Set to `production` or `development`. |
| `DB_PATH` | No | `./data/atyro.sqlite` | File path to the SQLite database. |
| `SESSION_SECRET` | **Yes** | — | Cryptographic secret used to sign session cookies and OAuth state tokens (min. 32 chars). |
| `ENCRYPTION_KEY` | **Yes** | — | AES-256-GCM master key used to encrypt Proxmox token secrets and API keys at rest. |
| `COOKIE_SECURE` | No | `false` | Set to `true` when serving over HTTPS/TLS so session cookies require HTTPS. |
| `TRUST_PROXY` | No | `0` | Set to `1` (or your proxy IP) when behind Nginx, Caddy, or Cloudflare. |
| `DISCORD_BOT_TOKEN` | No | — | Discord Bot Token from Discord Developer Portal for sending 2FA OTP DMs. |
| `DISCORD_CLIENT_ID` | No | — | OAuth2 Client ID from Discord Developer Portal. |
| `DISCORD_CLIENT_SECRET` | No | — | OAuth2 Client Secret from Discord Developer Portal. |
| `DISCORD_REDIRECT_URI` | No | `http://localhost:3000/api/auth/discord/callback` | OAuth2 redirect URL (must match the Redirects in Discord Developer Portal). |
| `DISCORD_2FA_ENABLED` | No | `true` | Enables or disables Discord Two-Factor Authentication features. |

---

## 🤖 Discord Bot & OAuth2 Setup Guide

To enable Discord 2FA and OAuth2 linking:

1. Visit the [Discord Developer Portal](https://discord.com/developers/applications) and click **New Application**.
2. **Bot Setup**:
   - Go to **Bot** in the left sidebar.
   - Click **Reset Token** to copy your `DISCORD_BOT_TOKEN`.
   - Under **Privileged Gateway Intents**, enable **Server Members Intent** and **Message Content Intent**.
   - Invite the bot to your Discord community server using the URL Generator (**OAuth2** &rarr; **URL Generator** &rarr; Select `bot` with `Send Messages` and `Embed Links` permissions).
3. **OAuth2 Setup**:
   - Go to **OAuth2** &rarr; **General**.
   - Copy your **Client ID** (`DISCORD_CLIENT_ID`) and **Client Secret** (`DISCORD_CLIENT_SECRET`).
   - Under **Redirects**, add your callback URL:
     ```text
     http://YOUR_SERVER_IP:3000/api/auth/discord/callback
     ```
     *(If using a custom domain with SSL: `https://panel.yourdomain.com/api/auth/discord/callback`)*
4. Paste the credentials into your `.env` file and restart the panel (`pm2 restart alpm`).
5. Verify connectivity under **Admin** &rarr; **Settings** or test with `GET /api/admin/security/discord-bot-status`.

---

## 📖 REST API Documentation

ALPM provides a comprehensive RESTful API for automated provisioning, server monitoring, and integration with third-party billing platforms (WHMCS, Blesta, payment gateways, custom bots).

### Authentication
Include your secret API key with every request in the `Authorization` header:
```http
Authorization: Bearer atyro_live_a073...ac22
```

### Example Requests

#### Get Infrastructure Overview
```bash
curl -X GET "http://localhost:3000/api/overview" \
  -H "Authorization: Bearer atyro_live_..."
```

#### List Virtual Servers
```bash
curl -X GET "http://localhost:3000/api/servers" \
  -H "Authorization: Bearer atyro_live_..."
```

#### Perform VPS Power Action
```bash
curl -X POST "http://localhost:3000/api/servers/12/action" \
  -H "Authorization: Bearer atyro_live_..." \
  -H "Content-Type: application/json" \
  -d '{"action": "start"}'
```

For the complete API documentation with all request/response schemas, scopes, and error codes, refer to:
👉 **[ALPM-API_DOCS.md](ALPM-API_DOCS.md)**

---

## 📁 Project Directory Layout

```text
alpm/
├── app.js                    # Core backend server (Express, Proxmox client, Discord 2FA/OAuth2, WebSockets)
├── views/                    # Dedicated EJS templates (auth/, user/, admin/, partials/)
├── public/assets/            # Frontend controller (panel-core.js) & Dark/Light theme styles (theme.css)
├── package.json              # Project dependencies and npm scripts
├── package-lock.json         # Dependency lockfile
├── .env                      # Active server configuration (ignored in git)
├── .env.example              # Template environment configuration
├── ALPM-API_DOCS.md          # Comprehensive REST API reference guide
├── README.md                 # Project documentation (v3.0)
│
└── data/                     # Automatic persistent application storage
    ├── atyro.sqlite          # Primary SQLite database (users, nodes, servers, api_keys, identities, etc.)
    ├── sessions.sqlite       # Session store
    └── uploads/              # Custom brand logo files and user avatars
```

---

## 🔒 Security Best Practices

1. **Use Reverse Proxy with HTTPS**: Always deploy behind Nginx or Caddy with automated Let's Encrypt certificates (`COOKIE_SECURE=true`).
2. **Proxmox API Token Scoping**: In Proxmox VE Datacenter Permissions, assign API tokens only the required roles (e.g. `PVEVMAdmin`, `PVEAuditor`, `Datastore.AllocateSpace`) rather than cluster-wide `Administrator`.
3. **Keep Encryption Key Safe**: Never commit `.env` or encryption secrets to version control.
4. **Regular Database Backups**: Back up `data/atyro.sqlite` regularly:
   ```bash
   sqlite3 data/atyro.sqlite ".backup 'backup_$(date +%F).sqlite'"
   ```

---

## 🐛 Troubleshooting & FAQ

<details>
<summary><b>Q: Proxmox node shows "CONNECTION TIMEOUT (15s)"</b></summary>
<br>
Verify that the ALPM server can reach the Proxmox node's IP on port <code>8006</code>:

```bash
curl -k https://PROXMOX_NODE_IP:8006/api2/json
```
If this fails, check your Proxmox firewall (`pve-firewall`), network routes, or TLS certificate verification settings.
</details>

<details>
<summary><b>Q: Discord 2FA says "Cannot send Discord DM to this account" (Error 50007)</b></summary>
<br>
Discord requires that the user and the bot share at least one mutual server and that the user's Discord privacy settings allow Direct Messages from server members.
</details>

<details>
<summary><b>Q: Discord link returns "invalid_oauth_state"</b></summary>
<br>
Verify that your <code>DISCORD_REDIRECT_URI</code> in <code>.env</code> matches the exact URL configured under <b>Redirects</b> in the Discord Developer Portal, and confirm that your session cookie policy is set to <code>SameSite: Lax</code> (standard in ALPM v2.1+).
</details>

---

## 📜 License

ALPM is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

---

<p align="center">
  <b>Developed & Maintained with ❤️ by Atyro Labs</b><br>
  <sub>Next-Generation Cloud & Virtualization Management Infrastructure</sub><br><br>
  <a href="https://github.com/atyrolabs/alpm">⭐ Star ALPM on GitHub</a>
</p>
