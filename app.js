require("dotenv").config();

const express = require("express");
const session = require("express-session");
const SQLiteStoreFactory = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const axios = require("axios");
const https = require("https");
const http = require("http");
const dns = require("dns");
const net = require("net");
if (typeof net.setDefaultAutoSelectFamily === "function") {
  try { net.setDefaultAutoSelectFamily(true); } catch {}
}
if (typeof net.setDefaultAutoSelectFamilyAttemptTimeout === "function") {
  try { net.setDefaultAutoSelectFamilyAttemptTimeout(800); } catch {}
}
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const fs = require("fs");
const { Server } = require("socket.io");
const readline = require("readline");
const WebSocket = require("ws");

function isAllowedSameOrigin(originHeader, req) {
  if (!originHeader) return true; // Non-browser / server-side WebSocket or CLI client
  try {
    const parsedOrigin = new URL(String(originHeader));
    const originHost = parsedOrigin.host.toLowerCase();
    const hostHdr = String(req?.headers?.host || "").toLowerCase();
    const fwdHostHdr = String(req?.headers?.["x-forwarded-host"] || "").split(",")[0].trim().toLowerCase();
    const extraAllowed = String(process.env.ALLOWED_ORIGINS || "")
      .split(",")
      .map(s => s.trim().toLowerCase())
      .filter(Boolean);
    if (hostHdr && originHost === hostHdr) return true;
    if (fwdHostHdr && originHost === fwdHostHdr) return true;
    if (extraAllowed.some(allowed => allowed === originHost || allowed === parsedOrigin.origin.toLowerCase())) return true;
    return false;
  } catch {
    return false;
  }
}

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  allowRequest: (req, callback) => {
    const ok = isAllowedSameOrigin(req.headers.origin, req);
    if (!ok) {
      return callback("Cross-origin Socket.IO connection denied", false);
    }
    callback(null, true);
  },
  transports: ["websocket", "polling"]
});
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const DB_PATH = path.resolve(process.env.DB_PATH || "./data/atyro.sqlite");
const SESSION_SECRET = process.env.SESSION_SECRET;
const ENCRYPTION_KEY = process.env.ENCRYPTION_KEY;

// ==========================================
// PANEL VERSION & GITHUB UPDATE CHECKER
// ==========================================
// Update PANEL_VERSION here when releasing a new panel version.
const PANEL_VERSION = "v3.1";
const PANEL_VERSION_URL = "https://github.com/atyrolabs/alpm/blob/main/version";
const PANEL_VERSION_CACHE_TTL_MS = 10 * 60 * 1000;
let panelVersionCache = null;

function resolveRawGithubVersionUrl(urlStr) {
  try {
    const u = new URL(String(urlStr || PANEL_VERSION_URL));
    if (u.hostname.toLowerCase() === "github.com") {
      const m = u.pathname.match(/^\/([^/]+)\/([^/]+)\/blob\/([^/]+)\/(.+)$/);
      if (m) return `https://raw.githubusercontent.com/${m[1]}/${m[2]}/${m[3]}/${m[4]}`;
    }
    return u.toString();
  } catch {
    return "https://raw.githubusercontent.com/atyrolabs/alpm/main/version";
  }
}

function normalizeVersionParts(ver) {
  return String(ver || "")
    .trim()
    .replace(/^v/i, "")
    .split(/[^0-9]+/)
    .filter(Boolean)
    .map(n => Number(n));
}

function comparePanelVersions(installed, latest) {
  const a = normalizeVersionParts(installed);
  const b = normalizeVersionParts(latest);
  const len = Math.max(a.length, b.length);
  if (len === 0) return 0;
  for (let i = 0; i < len; i++) {
    const av = a[i] || 0;
    const bv = b[i] || 0;
    if (av < bv) return -1;
    if (av > bv) return 1;
  }
  return 0;
}

async function fetchLatestPanelVersion({ forceRefresh = false } = {}) {
  const now = Date.now();
  if (!forceRefresh && panelVersionCache && (now - panelVersionCache.checkedAtMs < PANEL_VERSION_CACHE_TTL_MS)) {
    return panelVersionCache.data;
  }
  const rawUrl = resolveRawGithubVersionUrl(PANEL_VERSION_URL);
  let latest = null;
  let status = "check_failed";
  let error = null;

  try {
    const resp = await axios.get(rawUrl, {
      timeout: 4500,
      responseType: "text",
      headers: { "User-Agent": `ALPM-Panel/${PANEL_VERSION}`, Accept: "text/plain,*/*" }
    });
    const body = typeof resp.data === "string" ? resp.data : JSON.stringify(resp.data || "");
    const firstLine = body.split(/\r?\n/).map(s => s.trim()).find(Boolean) || "";
    const matched = firstLine.match(/v?\d+(?:\.\d+){1,3}(?:-[a-zA-Z0-9.-]+)?/);
    if (matched) {
      latest = matched[0].startsWith("v") || matched[0].startsWith("V") ? `v${matched[0].slice(1)}` : `v${matched[0]}`;
      const cmp = comparePanelVersions(PANEL_VERSION, latest);
      status = cmp < 0 ? "update_available" : "up_to_date";
    } else {
      error = "Version file returned an unrecognized format.";
    }
  } catch (err) {
    error = err?.message || "Unable to reach GitHub version endpoint.";
  }

  const data = {
    installed: PANEL_VERSION,
    latest,
    status,
    error,
    sourceUrl: PANEL_VERSION_URL,
    rawUrl,
    checkedAt: new Date(now).toISOString()
  };
  panelVersionCache = { checkedAtMs: now, data };
  return data;
}

if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error("SESSION_SECRET must be set and at least 32 characters long.");
  process.exit(1);
}
if (!ENCRYPTION_KEY || ENCRYPTION_KEY.length < 32) {
  console.error("ENCRYPTION_KEY must be set and at least 32 characters long.");
  process.exit(1);
}

// ==========================================
// DISCORD 2FA & OAUTH2 SERVICE MODULE
// ==========================================
const DISCORD_API_BASE = "https://discord.com/api/v10";

function getDiscordConfig() {
  return {
    botToken: (process.env.DISCORD_BOT_TOKEN || "").trim(),
    clientId: (process.env.DISCORD_CLIENT_ID || "").trim(),
    clientSecret: (process.env.DISCORD_CLIENT_SECRET || "").trim(),
    redirectUri: (process.env.DISCORD_REDIRECT_URI || "http://localhost:3000/api/auth/discord/callback").trim(),
    enabled: (process.env.DISCORD_2FA_ENABLED || "true").toLowerCase() !== "false"
  };
}

function generateOtpCode() {
  const codeInt = crypto.randomInt(100000, 1000000);
  return codeInt.toString();
}

function hashOtpCode(code) {
  const secret = process.env.ENCRYPTION_KEY || SESSION_SECRET;
  return crypto.createHmac("sha256", secret).update(String(code).trim()).digest("hex");
}

function verifyOtpCode(inputCode, storedHash) {
  if (!inputCode || !storedHash) return false;
  try {
    const inputHash = hashOtpCode(inputCode);
    const bufA = Buffer.from(inputHash, "utf8");
    const bufB = Buffer.from(storedHash, "utf8");
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
  } catch (err) {
    console.error("[2FA] Error in verifyOtpCode:", err);
    return false;
  }
}

function generateBackupCodes(count = 10) {
  const chars = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"; // 32 characters, no ambiguous 0/O or 1/I
  const codes = [];
  for (let i = 0; i < count; i++) {
    let part1 = "";
    let part2 = "";
    let part3 = "";
    for (let j = 0; j < 4; j++) part1 += chars[crypto.randomInt(0, chars.length)];
    for (let j = 0; j < 4; j++) part2 += chars[crypto.randomInt(0, chars.length)];
    for (let j = 0; j < 4; j++) part3 += chars[crypto.randomInt(0, chars.length)];
    codes.push(`${part1}-${part2}-${part3}`);
  }
  return codes;
}

function hashBackupCode(code, userUuid = "") {
  const normalized = String(code || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
  const secret = process.env.ENCRYPTION_KEY || SESSION_SECRET;
  return crypto.createHmac("sha256", secret).update(`${normalized}:${userUuid}`).digest("hex");
}

function verifyAndConsumeBackupCode(rawInputCode, storedHashedCodesArray = [], userUuid = "") {
  const normalized = String(rawInputCode || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (normalized.length < 8) return { valid: false };

  const inputHash = hashBackupCode(normalized, userUuid);
  const inputBuf = Buffer.from(inputHash, "utf8");

  let matchIndex = -1;
  for (let i = 0; i < storedHashedCodesArray.length; i++) {
    const candidateHash = storedHashedCodesArray[i];
    const candidateBuf = Buffer.from(candidateHash, "utf8");
    if (candidateBuf.length === inputBuf.length && crypto.timingSafeEqual(candidateBuf, inputBuf)) {
      matchIndex = i;
      break;
    }
  }

  if (matchIndex >= 0) {
    const remainingCodes = [...storedHashedCodesArray];
    remainingCodes.splice(matchIndex, 1);
    return { valid: true, remainingCodes, burnedCodeHash: storedHashedCodesArray[matchIndex] };
  }

  return { valid: false };
}

async function sendDiscordOtp(discordUserId, otpCode, options = {}) {
  const config = getDiscordConfig();
  const purpose = options.purpose || "login";
  const username = options.username || "User";
  const ip = options.ip || "Unknown IP";

  const purposeLabels = {
    login: "Panel Sign-In Verification",
    forgot_password: "Password Reset Request",
    setup_2fa: "Two-Factor Authentication Setup",
    admin_action: "Administrative Security Verification"
  };

  const actionName = purposeLabels[purpose] || "Security Verification";

  if (!config.botToken || config.botToken.length < 20 || config.botToken.includes("YOUR_BOT_TOKEN")) {
    console.log(`\n=============================================================`);
    console.log(`[DISCORD 2FA SIMULATION MODE]`);
    console.log(`Recipient Discord ID: ${discordUserId}`);
    console.log(`Purpose             : ${actionName}`);
    console.log(`6-Digit OTP Code    : >>> ${otpCode} <<<`);
    console.log(`Expires In          : 5 minutes`);
    console.log(`Client IP           : ${ip}`);
    console.log(`(Configure DISCORD_BOT_TOKEN in .env to deliver real Discord DMs)`);
    console.log(`=============================================================\n`);
    return {
      success: true,
      simulated: true,
      message: "Simulation mode: verification code generated and logged to panel server console."
    };
  }

  try {
    const channelRes = await axios.post(
      `${DISCORD_API_BASE}/users/@me/channels`,
      { recipient_id: String(discordUserId).trim() },
      {
        headers: {
          Authorization: `Bot ${config.botToken}`,
          "Content-Type": "application/json"
        },
        timeout: 8000
      }
    );

    const channelId = channelRes.data?.id;
    if (!channelId) {
      throw new Error("Failed to open Discord direct message channel with user.");
    }

    const embed = {
      title: "🔐 ALPM Security Verification Code",
      color: 0x5865F2,
      description: `Hello **${username}**,\n\nUse the single-use 6-digit verification code below to complete your **${actionName}**.\n\n# \`\`\`${otpCode}\`\`\`\n\n> ⏱️ **This code expires in 5 minutes.**`,
      fields: [
        {
          name: "Action",
          value: actionName,
          inline: true
        },
        {
          name: "Requested From",
          value: `\`${ip}\``,
          inline: true
        },
        {
          name: "Expires In",
          value: "5 Minutes",
          inline: true
        }
      ],
      footer: {
        text: "Never share this code with anyone. ALPM Staff will never ask for your verification code."
      },
      timestamp: new Date().toISOString()
    };

    await axios.post(
      `${DISCORD_API_BASE}/channels/${channelId}/messages`,
      { embeds: [embed] },
      {
        headers: {
          Authorization: `Bot ${config.botToken}`,
          "Content-Type": "application/json"
        },
        timeout: 8000
      }
    );

    return {
      success: true,
      simulated: false,
      channelId
    };
  } catch (error) {
    console.error(`[DISCORD 2FA ERROR] Failed to send OTP to Discord user ${discordUserId}:`, error.response?.data || error.message);
    const discordErrorCode = error.response?.data?.code;
    let friendlyMessage = "Failed to deliver verification code through Discord.";

    if (discordErrorCode === 50007) {
      friendlyMessage = "Cannot send Discord DM to this account. Please verify that your Discord Privacy Settings allow Direct Messages from server members, and ensure you share at least one Discord server with our bot.";
    } else if (discordErrorCode === 10013) {
      friendlyMessage = "The linked Discord user account was not found. Please re-link your Discord account in settings.";
    } else if (error.response?.status === 401) {
      friendlyMessage = "Discord Bot Token is invalid or unauthorized. Please verify DISCORD_BOT_TOKEN in .env.";
    } else if (error.code === "ECONNABORTED" || error.code === "ETIMEDOUT") {
      friendlyMessage = "Connection to Discord API timed out. Please try again shortly.";
    }

    const err = new Error(friendlyMessage);
    err.original = error.response?.data || error.message;
    err.discordCode = discordErrorCode;
    throw err;
  }
}

function getDiscordOAuthUrl(state) {
  const config = getDiscordConfig();
  if (!config.clientId) {
    throw new Error("DISCORD_CLIENT_ID is not configured in .env");
  }
  const redirectUri = encodeURIComponent(config.redirectUri);
  const encodedState = encodeURIComponent(state);
  return `https://discord.com/api/oauth2/authorize?client_id=${config.clientId}&redirect_uri=${redirectUri}&response_type=code&scope=identify%20email&state=${encodedState}&prompt=consent`;
}

async function exchangeDiscordCode(code) {
  const config = getDiscordConfig();
  if (!config.clientId || !config.clientSecret) {
    throw new Error("DISCORD_CLIENT_ID and DISCORD_CLIENT_SECRET must be configured in .env for OAuth2 linking.");
  }

  const params = new URLSearchParams();
  params.append("client_id", config.clientId);
  params.append("client_secret", config.clientSecret);
  params.append("grant_type", "authorization_code");
  params.append("code", code);
  params.append("redirect_uri", config.redirectUri);

  let tokenRes;
  try {
    tokenRes = await axios.post("https://discord.com/api/oauth2/token", params.toString(), {
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      timeout: 10000
    });
  } catch (err) {
    const errorDetails = err.response?.data?.error_description || err.response?.data?.message || err.message;
    console.error("[Discord OAuth2 Token Exchange Error]:", errorDetails, err.response?.data || "");
    throw new Error(errorDetails || "Failed to exchange Discord authorization code.");
  }

  const accessToken = tokenRes.data?.access_token;
  if (!accessToken) {
    throw new Error("Failed to obtain Discord OAuth2 access token.");
  }

  let userRes;
  try {
    userRes = await axios.get(`${DISCORD_API_BASE}/users/@me`, {
      headers: { Authorization: `Bearer ${accessToken}` },
      timeout: 10000
    });
  } catch (err) {
    const errorDetails = err.response?.data?.message || err.message;
    console.error("[Discord OAuth2 Profile Fetch Error]:", errorDetails);
    throw new Error("Failed to fetch Discord user profile: " + errorDetails);
  }

  const u = userRes.data;
  let avatarUrl = "";
  if (u.avatar) {
    const ext = u.avatar.startsWith("a_") ? "gif" : "png";
    avatarUrl = `https://cdn.discordapp.com/avatars/${u.id}/${u.avatar}.${ext}?size=256`;
  }

  return {
    id: u.id,
    username: u.username,
    discriminator: u.discriminator,
    globalName: u.global_name || u.username,
    avatar: avatarUrl,
    avatarHash: u.avatar || null,
    email: u.email || null,
    verified: !!u.verified
  };
}

async function getDiscordBotStatus() {
  const config = getDiscordConfig();
  if (!config.botToken || config.botToken.length < 20 || config.botToken.includes("YOUR_BOT_TOKEN")) {
    return {
      configured: false,
      online: false,
      status: "unconfigured",
      message: "DISCORD_BOT_TOKEN is not configured in .env.",
      clientId: config.clientId ? `${config.clientId.slice(0, 6)}...` : "Not set",
      redirectUri: config.redirectUri,
      twoFactorEnabled: config.enabled
    };
  }

  try {
    const res = await axios.get(`${DISCORD_API_BASE}/users/@me`, {
      headers: { Authorization: `Bot ${config.botToken}` },
      timeout: 6000
    });

    const bot = res.data;
    let botAvatar = "";
    if (bot.avatar) {
      botAvatar = `https://cdn.discordapp.com/avatars/${bot.id}/${bot.avatar}.png?size=128`;
    }

    return {
      configured: true,
      online: true,
      status: "online",
      bot: {
        id: bot.id,
        username: bot.username,
        discriminator: bot.discriminator,
        avatar: botAvatar,
        tag: `${bot.username}#${bot.discriminator}`
      },
      clientId: config.clientId ? `${config.clientId.slice(0, 6)}...` : "Not set",
      redirectUri: config.redirectUri,
      twoFactorEnabled: config.enabled
    };
  } catch (err) {
    return {
      configured: true,
      online: false,
      status: "error",
      message: err.response?.data?.message || err.message,
      httpStatus: err.response?.status,
      clientId: config.clientId ? `${config.clientId.slice(0, 6)}...` : "Not set",
      redirectUri: config.redirectUri,
      twoFactorEnabled: config.enabled
    };
  }
}

const discord2fa = {
  getDiscordConfig,
  generateOtpCode,
  hashOtpCode,
  verifyOtpCode,
  generateBackupCodes,
  hashBackupCode,
  verifyAndConsumeBackupCode,
  sendDiscordOtp,
  getDiscordOAuthUrl,
  exchangeDiscordCode,
  getDiscordBotStatus
};

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('admin','user')),
  active INTEGER NOT NULL DEFAULT 1,
  avatar_url TEXT DEFAULT '',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS nodes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL DEFAULT 8006,
  token_id TEXT NOT NULL,
  token_secret_enc TEXT NOT NULL,
  tls_verify INTEGER NOT NULL DEFAULT 1,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS servers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
  vmid INTEGER NOT NULL,
  type TEXT NOT NULL CHECK(type IN ('qemu','lxc')),
  pve_node TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(node_id, vmid, user_id)
);
CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER,
  action TEXT NOT NULL,
  detail TEXT,
  ip TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS sessions (
  sid TEXT PRIMARY KEY,
  sess TEXT NOT NULL,
  expire INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_servers_user ON servers(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at);

CREATE TABLE IF NOT EXISTS vm_templates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  type TEXT NOT NULL CHECK(type IN ('lxc','qemu')),
  description TEXT DEFAULT '',
  node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  template_source TEXT NOT NULL,
  cores INTEGER NOT NULL DEFAULT 2,
  sockets INTEGER NOT NULL DEFAULT 1,
  cpu TEXT NOT NULL DEFAULT 'host',
  numa INTEGER NOT NULL DEFAULT 0,
  memory INTEGER NOT NULL DEFAULT 2048,
  swap INTEGER NOT NULL DEFAULT 512,
  balloon INTEGER DEFAULT 0,
  disk_size INTEGER NOT NULL DEFAULT 25,
  storage TEXT NOT NULL DEFAULT 'local-lvm',
  disk_bus TEXT NOT NULL DEFAULT 'scsi',
  disk_cache TEXT NOT NULL DEFAULT 'none',
  discard INTEGER NOT NULL DEFAULT 1,
  ssd INTEGER NOT NULL DEFAULT 1,
  iothread INTEGER NOT NULL DEFAULT 1,
  bridge TEXT NOT NULL DEFAULT 'vmbr0',
  net_model TEXT NOT NULL DEFAULT 'virtio',
  netif_name TEXT NOT NULL DEFAULT 'eth0',
  vlan INTEGER DEFAULT NULL,
  firewall INTEGER NOT NULL DEFAULT 1,
  rate_limit INTEGER DEFAULT NULL,
  gateway TEXT DEFAULT '',
  cidr TEXT DEFAULT '24',
  nameservers TEXT DEFAULT '1.1.1.1 8.8.8.8',
  search_domain TEXT DEFAULT '',
  onboot INTEGER NOT NULL DEFAULT 1,
  unprivileged INTEGER NOT NULL DEFAULT 1,
  nesting INTEGER NOT NULL DEFAULT 1,
  qemu_agent INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS template_ips (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  template_id INTEGER NOT NULL REFERENCES vm_templates(id) ON DELETE CASCADE,
  ip_address TEXT NOT NULL,
  cidr TEXT DEFAULT '24',
  gateway TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'available' CHECK(status IN ('available','used')),
  server_id INTEGER REFERENCES servers(id) ON DELETE SET NULL,
  assigned_vmid INTEGER,
  assigned_server_name TEXT DEFAULT '',
  assigned_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  assigned_user_name TEXT DEFAULT '',
  assigned_at TEXT,
  notes TEXT DEFAULT '',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(template_id, ip_address)
);

CREATE INDEX IF NOT EXISTS idx_vm_templates_type ON vm_templates(type);
CREATE INDEX IF NOT EXISTS idx_vm_templates_node ON vm_templates(node_id);
CREATE INDEX IF NOT EXISTS idx_template_ips_status ON template_ips(template_id, status);
CREATE INDEX IF NOT EXISTS idx_template_ips_server ON template_ips(server_id);

CREATE TABLE IF NOT EXISTS api_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  key_token TEXT DEFAULT '',
  scopes TEXT NOT NULL DEFAULT '*',
  allowed_ips TEXT DEFAULT '',
  rate_limit INTEGER DEFAULT 120,
  expires_at TEXT DEFAULT NULL,
  active INTEGER DEFAULT 1,
  request_count INTEGER DEFAULT 0,
  last_used_at TEXT DEFAULT NULL,
  last_used_ip TEXT DEFAULT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  created_by_ip TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);
CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_active ON api_keys(active);
`);

// Dynamic column additions for api_keys
try {
  db.exec("ALTER TABLE api_keys ADD COLUMN key_token TEXT DEFAULT ''");
} catch (e) {
  if (!String(e.message).includes("duplicate column name")) console.warn("[API Key Schema Notice]:", e.message);
}

// Dynamic column additions for vm_templates if upgrading from earlier schema
const templateExtraCols = [
  "ALTER TABLE vm_templates ADD COLUMN scsihw TEXT DEFAULT 'virtio-scsi-single'",
  "ALTER TABLE vm_templates ADD COLUMN machine TEXT DEFAULT 'q35'",
  "ALTER TABLE vm_templates ADD COLUMN bios TEXT DEFAULT 'seabios'",
  "ALTER TABLE vm_templates ADD COLUMN vga TEXT DEFAULT 'std'",
  "ALTER TABLE vm_templates ADD COLUMN ci_user TEXT DEFAULT 'root'",
  "ALTER TABLE vm_templates ADD COLUMN ci_upgrade INTEGER DEFAULT 1",
  "ALTER TABLE vm_templates ADD COLUMN keyctl INTEGER DEFAULT 1",
  "ALTER TABLE vm_templates ADD COLUMN fuse INTEGER DEFAULT 0",
  "ALTER TABLE vm_templates ADD COLUMN ip6_type TEXT DEFAULT 'disabled'",
  "ALTER TABLE vm_templates ADD COLUMN ip6_gateway TEXT DEFAULT ''",
  "ALTER TABLE vm_templates ADD COLUMN start_after_create INTEGER DEFAULT 1",
  "ALTER TABLE vm_templates ADD COLUMN os_mode TEXT DEFAULT 'fixed'"
];
for (const sql of templateExtraCols) {
  try { db.exec(sql); } catch (e) { if (!String(e.message).includes("duplicate column name")) console.warn("[Template Schema Notice]:", e.message); }
}

// Dynamic column additions for servers table (Suspension & Expiry/Renew features)
const serverExtraCols = [
  "ALTER TABLE servers ADD COLUMN is_suspended INTEGER NOT NULL DEFAULT 0",
  "ALTER TABLE servers ADD COLUMN suspended_at TEXT DEFAULT NULL",
  "ALTER TABLE servers ADD COLUMN suspend_reason TEXT DEFAULT ''",
  "ALTER TABLE servers ADD COLUMN expires_at TEXT DEFAULT NULL",
  "ALTER TABLE servers ADD COLUMN duration_days INTEGER DEFAULT 0",
  "ALTER TABLE servers ADD COLUMN auto_renew INTEGER NOT NULL DEFAULT 0",
  "ALTER TABLE servers ADD COLUMN expired_at TEXT DEFAULT NULL",
  "ALTER TABLE servers ADD COLUMN last_renewed_at TEXT DEFAULT NULL",
  "ALTER TABLE servers ADD COLUMN os_type TEXT DEFAULT ''",
  "ALTER TABLE servers ADD COLUMN provision_mode TEXT DEFAULT ''",
  "ALTER TABLE servers ADD COLUMN os_label TEXT DEFAULT ''"
];
for (const sql of serverExtraCols) {
  try { db.exec(sql); } catch (e) { if (!String(e.message).includes("duplicate column name")) console.warn("[Server Schema Notice]:", e.message); }
}
const nodeExtraCols = [
  "ALTER TABLE nodes ADD COLUMN muted INTEGER NOT NULL DEFAULT 0",
  "ALTER TABLE nodes ADD COLUMN location TEXT NOT NULL DEFAULT ''",
  "ALTER TABLE nodes ADD COLUMN country_code TEXT NOT NULL DEFAULT ''"
];
for (const sql of nodeExtraCols) {
  try { db.exec(sql); } catch (e) { if (!String(e.message).includes("duplicate column name")) console.warn("[Node Schema Notice]:", e.message); }
}

try { db.exec("CREATE INDEX IF NOT EXISTS idx_servers_expires ON servers(expires_at)"); } catch (e) {}
try { db.exec("CREATE INDEX IF NOT EXISTS idx_servers_suspended ON servers(is_suspended)"); } catch (e) {}
try { db.exec("CREATE INDEX IF NOT EXISTS idx_servers_node_id ON servers(node_id)"); } catch (e) {}
try { db.exec("CREATE INDEX IF NOT EXISTS idx_servers_node_vmid ON servers(node_id, vmid)"); } catch (e) {}
try { db.exec("CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs(user_id, id DESC)"); } catch (e) {}

// Dynamic column additions for vm_templates (Default duration)
try {
  db.exec("ALTER TABLE vm_templates ADD COLUMN default_duration_days INTEGER DEFAULT 0");
} catch (e) {
  if (!String(e.message).includes("duplicate column name")) console.warn("[Template Duration Schema Notice]:", e.message);
}

// Centralized User Identity Mapping & Permanent ID Migrations
try {
  db.exec("ALTER TABLE users ADD COLUMN uuid TEXT");
} catch (e) {
  if (!String(e.message).includes("duplicate column name")) console.warn("[Users UUID Schema Notice]:", e.message);
}
try {
  db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_uuid ON users(uuid)");
} catch (e) {}

// Backfill any existing users without permanent UUID
try {
  const usersWithoutUuid = db.prepare("SELECT id FROM users WHERE uuid IS NULL OR uuid = ''").all();
  const updateUuid = db.prepare("UPDATE users SET uuid = ? WHERE id = ?");
  for (const u of usersWithoutUuid) {
    updateUuid.run("usr_" + crypto.randomUUID(), u.id);
  }
} catch (e) {
  console.warn("[Users UUID Backfill Notice]:", e.message);
}

// Two-Factor Authentication & Discord Integration Schema Migrations
const user2faCols = [
  "ALTER TABLE users ADD COLUMN two_factor_enabled INTEGER DEFAULT 0",
  "ALTER TABLE users ADD COLUMN two_factor_backup_codes TEXT DEFAULT '[]'",
  "ALTER TABLE users ADD COLUMN discord_id TEXT DEFAULT NULL",
  "ALTER TABLE users ADD COLUMN discord_username TEXT DEFAULT NULL",
  "ALTER TABLE users ADD COLUMN discord_avatar TEXT DEFAULT NULL",
  "ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1"
];
for (const sql of user2faCols) {
  try { db.exec(sql); } catch (e) {
    if (!String(e.message).includes("duplicate column name")) console.warn("[Users 2FA Schema Notice]:", e.message);
  }
}
try { db.exec("CREATE INDEX IF NOT EXISTS idx_users_discord_id ON users(discord_id)"); } catch (e) {}

// Two-Factor Challenges Table for Time-limited & Single-use OTPs
db.exec(`
CREATE TABLE IF NOT EXISTS two_factor_challenges (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  challenge_token TEXT UNIQUE NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL DEFAULT 'login',
  otp_hash TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  attempts INTEGER DEFAULT 0,
  resend_available_at TEXT NOT NULL,
  metadata TEXT DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_2fa_token ON two_factor_challenges(challenge_token);
CREATE INDEX IF NOT EXISTS idx_2fa_user ON two_factor_challenges(user_id);
`);

// User Identities mapping table (Centralized Identity Mapping)
db.exec(`
CREATE TABLE IF NOT EXISTS user_identities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider TEXT NOT NULL CHECK(provider IN ('discord', 'github', 'google', 'custom')),
  provider_user_id TEXT NOT NULL,
  provider_username TEXT DEFAULT '',
  provider_email TEXT DEFAULT '',
  provider_avatar TEXT DEFAULT '',
  metadata TEXT DEFAULT '{}',
  linked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  linked_by_ip TEXT DEFAULT '',
  UNIQUE(provider, provider_user_id)
);
CREATE INDEX IF NOT EXISTS idx_user_identities_lookup ON user_identities(provider, provider_user_id);
CREATE INDEX IF NOT EXISTS idx_user_identities_user ON user_identities(user_id);

CREATE TABLE IF NOT EXISTS identity_link_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
  provider TEXT NOT NULL DEFAULT 'discord',
  provider_user_id TEXT DEFAULT '',
  provider_username TEXT DEFAULT '',
  provider_email TEXT DEFAULT '',
  provider_avatar TEXT DEFAULT '',
  code TEXT NOT NULL UNIQUE,
  initiated_by TEXT NOT NULL DEFAULT 'panel' CHECK(initiated_by IN ('panel', 'bot')),
  expires_at TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_link_codes_code ON identity_link_codes(code);
CREATE INDEX IF NOT EXISTS idx_link_codes_user ON identity_link_codes(user_id);

CREATE TABLE IF NOT EXISTS oauth_states (
  state TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider TEXT NOT NULL DEFAULT 'discord',
  expires_at INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_oauth_states_user ON oauth_states(user_id);
`);

// Auto-migrate any existing discord_* placeholder usernames into user_identities if not already mapped
try {
  const discordUsers = db.prepare("SELECT id, username, email FROM users WHERE username LIKE 'discord_%'").all();
  const insertIdent = db.prepare(`
    INSERT OR IGNORE INTO user_identities (user_id, provider, provider_user_id, provider_username, metadata)
    VALUES (?, 'discord', ?, ?, ?)
  `);
  for (const du of discordUsers) {
    const rawDiscId = du.username.replace("discord_", "");
    if (/^\d{15,22}$/.test(rawDiscId)) {
      insertIdent.run(du.id, rawDiscId, `DiscordUser#${rawDiscId.slice(-4)}`, JSON.stringify({ auto_migrated: true }));
    }
  }
} catch (e) {}

// Seed default branding into settings table if not present (First-time bootstrap)
try {
  const initialDefaultSettings = [
    ["site_name", "ALPM"],
    ["site_description", "High-Performance Cloud & VPS Infrastructure Management"],
    ["site_icon", "https://i.imgur.com/G93UzrB.png"],
    ["site_favicon", "https://i.imgur.com/G93UzrB.png"],
    ["og_image", ""],
    ["seo_description", "ALPM Proxmox VE Virtual Machine & Container Management Panel"],
    ["allow_registration", "0"],
    ["site_bg_type", "none"],
    ["site_bg_url", ""],
    ["site_bg_opacity", "55"],
    ["site_bg_blur", "0"]
  ];
  const seedStmt = db.prepare("INSERT OR IGNORE INTO settings(key, value) VALUES(?, ?)");
  for (const [k, v] of initialDefaultSettings) {
    seedStmt.run(k, v);
  }
} catch (e) {}

// Auto-seed starter templates if vm_templates table is empty
try {
  const count = db.prepare("SELECT COUNT(*) as c FROM vm_templates").get();
  if (count && count.c === 0) {
    const node = db.prepare("SELECT id FROM nodes WHERE enabled = 1 ORDER BY id ASC LIMIT 1").get();
    if (node) {
      const insertTmpl = db.prepare(`
        INSERT INTO vm_templates (
          name, type, description, node_id, template_source,
          cores, sockets, cpu, memory, swap, balloon, disk_size, storage,
          bridge, net_model, netif_name, gateway, cidr, nameservers,
          onboot, unprivileged, nesting, qemu_agent
        ) VALUES (
          @name, @type, @description, @node_id, @template_source,
          @cores, @sockets, @cpu, @memory, @swap, @balloon, @disk_size, @storage,
          @bridge, @net_model, @netif_name, @gateway, @cidr, @nameservers,
          @onboot, @unprivileged, @nesting, @qemu_agent
        )
      `);
      const insertIp = db.prepare(`
        INSERT OR IGNORE INTO template_ips (template_id, ip_address, cidr, gateway, status)
        VALUES (?, ?, ?, ?, 'available')
      `);

      // 1. LXC Starter Template
      const lxcTmpl = insertTmpl.run({
        name: "Ubuntu 24.04 Standard LXC",
        type: "lxc",
        description: "Optimized lightweight Linux Container with Ubuntu 24.04 LTS and dedicated IPv4 pool.",
        node_id: node.id,
        template_source: "local:vztmpl/ubuntu-24.04-standard_24.04-2_amd64.tar.zst",
        cores: 2, sockets: 1, cpu: "host", memory: 2048, swap: 512, balloon: 0,
        disk_size: 20, storage: "local-lvm", bridge: "vmbr0", net_model: "virtio", netif_name: "eth0",
        gateway: "192.168.1.1", cidr: "24", nameservers: "1.1.1.1 8.8.8.8",
        onboot: 1, unprivileged: 1, nesting: 1, qemu_agent: 1
      });
      const lxcId = lxcTmpl.lastInsertRowid;
      ["192.168.1.110", "192.168.1.111", "192.168.1.112", "192.168.1.113", "192.168.1.114"].forEach(ip => {
        insertIp.run(lxcId, ip, "24", "192.168.1.1");
      });

      // 2. QEMU Starter Template
      const qemuTmpl = insertTmpl.run({
        name: "Ubuntu 24.04 Cloud QEMU",
        type: "qemu",
        description: "High-performance full KVM virtualization with Cloud-Init auto-configuration and dedicated IPv4 pool.",
        node_id: node.id,
        template_source: "1003",
        cores: 2, sockets: 1, cpu: "host", memory: 2048, swap: 0, balloon: 1024,
        disk_size: 30, storage: "local-lvm", bridge: "vmbr0", net_model: "virtio", netif_name: "eth0",
        gateway: "192.168.1.1", cidr: "24", nameservers: "1.1.1.1 8.8.8.8",
        onboot: 1, unprivileged: 1, nesting: 1, qemu_agent: 1
      });
      const qemuId = qemuTmpl.lastInsertRowid;
      ["192.168.1.120", "192.168.1.121", "192.168.1.122", "192.168.1.123", "192.168.1.124"].forEach(ip => {
        insertIp.run(qemuId, ip, "24", "192.168.1.1");
      });
      console.log("[Templates] Seeded 2 starter VM templates with dedicated IP pools.");
    }
  }
} catch (seedErr) {
  console.warn("[Templates Seed Notice]:", seedErr.message);
}

// Migration: Allow assigning one VPS to multiple users (UNIQUE on node_id, vmid, user_id)
try {
  const tbl = db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='servers'").get();
  if (tbl && tbl.sql && (tbl.sql.includes("UNIQUE(node_id, vmid)") || tbl.sql.includes("UNIQUE(node_id,vmid)") || tbl.sql.includes("UNIQUE (node_id, vmid)"))) {
    db.pragma("foreign_keys = OFF");
    db.transaction(() => {
      db.exec(`
        CREATE TABLE IF NOT EXISTS servers_new (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
          vmid INTEGER NOT NULL,
          type TEXT NOT NULL CHECK(type IN ('qemu','lxc')),
          pve_node TEXT NOT NULL DEFAULT '',
          name TEXT NOT NULL,
          created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
          UNIQUE(node_id, vmid, user_id)
        );
        INSERT INTO servers_new (id, user_id, node_id, vmid, type, pve_node, name, created_at)
          SELECT id, user_id, node_id, vmid, type, pve_node, name, created_at FROM servers;
        DROP TABLE servers;
        ALTER TABLE servers_new RENAME TO servers;
        CREATE INDEX IF NOT EXISTS idx_servers_user ON servers(user_id);
      `);
    })();
    db.pragma("foreign_keys = ON");
  }
} catch (migErr) {
  console.warn("[Migration Notice] Servers table constraint check:", migErr.message);
}

const UPLOADS_DIR = path.resolve("./data/uploads");
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

// Lightweight schema migration for installations created before pve_node was added.
try { db.exec("ALTER TABLE servers ADD COLUMN pve_node TEXT NOT NULL DEFAULT ''"); } catch (e) { if (!String(e.message).includes("duplicate column name")) throw e; }
try { db.exec("ALTER TABLE users ADD COLUMN avatar_url TEXT DEFAULT ''"); } catch (e) { if (!String(e.message).includes("duplicate column name")) throw e; }

const encryptionKey = crypto.createHash("sha256").update(ENCRYPTION_KEY).digest();
const encryptionKeyV2 = Buffer.from(crypto.hkdfSync("sha256", ENCRYPTION_KEY, "atyro-panel-e2e-salt-v2", "aes-256-gcm-storage", 32));
function encrypt(plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", encryptionKeyV2, iv);
  const data = Buffer.concat([cipher.update(String(plain), "utf8"), cipher.final()]);
  return ["v2", iv.toString("hex"), cipher.getAuthTag().toString("hex"), data.toString("hex")].join(":");
}
function decrypt(payload) {
  if (!payload || typeof payload !== "string") throw new Error("Invalid encrypted payload");
  const parts = payload.split(":");
  if (parts[0] === "v2" && parts.length === 4) {
    const [, ivHex, tagHex, dataHex] = parts;
    const decipher = crypto.createDecipheriv("aes-256-gcm", encryptionKeyV2, Buffer.from(ivHex, "hex"));
    decipher.setAuthTag(Buffer.from(tagHex, "hex"));
    return Buffer.concat([decipher.update(Buffer.from(dataHex, "hex")), decipher.final()]).toString("utf8");
  }
  const [ivHex, tagHex, dataHex] = parts;
  const decipher = crypto.createDecipheriv("aes-256-gcm", encryptionKey, Buffer.from(ivHex, "hex"));
  decipher.setAuthTag(Buffer.from(tagHex, "hex"));
  return Buffer.concat([decipher.update(Buffer.from(dataHex, "hex")), decipher.final()]).toString("utf8");
}

app.disable("x-powered-by");
app.set("trust proxy", process.env.TRUST_PROXY ? Number(process.env.TRUST_PROXY) : 1);

// ==========================================
// ZERO-TRUST SENSITIVE FILE & PATH SHIELD
// ==========================================
// Strictly blocks any direct request, path traversal, or download attempt for
// .env, sqlite/db databases, source files, backups, logs, archives, and internal directories.
app.use((req, res, next) => {
  let decodedPath = "";
  try {
    decodedPath = decodeURIComponent(req.path);
  } catch {
    return res.status(400).json({ error: "Malformed request URI." });
  }

  const normalized = path.normalize(decodedPath).replace(/\\/g, "/");

  // 1. Directory Traversal and Null Byte Protection
  if (req.path.includes("..") || decodedPath.includes("..") || normalized.includes("..") || req.path.includes("\0") || decodedPath.includes("\0")) {
    if (typeof audit === "function") {
      try { audit(req.session?.user?.id || null, "security.path_traversal_blocked", `Blocked directory traversal: ${req.path}`, req); } catch {}
    }
    return res.status(403).json({ error: "Access Denied: Path traversal is strictly prohibited." });
  }

  // 2. Sensitive File Extensions (raw DBs, backups, code, configs, archives)
  const forbiddenExtRegex = /\.(env|sqlite|sqlite3|db|db-shm|db-wal|sql|bak|backup|zip|tar|gz|rar|7z|log|lock|js|mjs|cjs|ts|jsx|tsx|json|yml|yaml|conf|ini|sh|bat|cmd|ps1)$/i;

  // 3. Sensitive Directory / File Names
  const forbiddenNamesRegex = /^\/(\.env|\.git|\.github|\.vscode|\.idea|data|services|scratch|node_modules|panel\.db|vps\.db|sessions\.sqlite|package\.json|package-lock\.json|app\.js|backup1\.zip|Proxmox Panel\.zip)(\/.*)?$/i;

  // Explicit allowed public static assets:
  const isXtermAsset = /^\/(xterm|xterm-addon-fit)\/(css|lib)\/[a-zA-Z0-9_\-.]+\.(css|js|map)$/i.test(normalized);
  const isNovncAsset = /^\/novnc\/(core|vendor)\/[a-zA-Z0-9_\-./]+\.(js|mjs|css|map)$/i.test(normalized) && !normalized.includes("..");
  const isPublicAsset = /^\/assets\/[a-zA-Z0-9_\-./]+\.(css|js|map|png|svg|ico)$/i.test(normalized) && !normalized.includes("..");
  const isAllowedUpload = /^\/uploads\/(avatars\/|backgrounds\/)?[a-zA-Z0-9_\-.]+\.(png|jpg|jpeg|gif|webp|svg|ico|mp4|webm)$/i.test(normalized);
  const isApiRoute = normalized.startsWith("/api/");
  const isFavicon = normalized === "/favicon.ico";
  const isRootOrHtml = normalized === "/" || normalized === "/index.html";
  const isPublicSeoAsset = ["/robots.txt", "/sitemap.xml", "/llms.txt", "/llms-full.txt", "/.well-known/ai-plugin.json"].includes(normalized);

  if (!isXtermAsset && !isNovncAsset && !isPublicAsset && !isAllowedUpload && !isApiRoute && !isFavicon && !isRootOrHtml && !isPublicSeoAsset) {
    if (forbiddenExtRegex.test(normalized) || forbiddenNamesRegex.test(normalized) || normalized.startsWith("/.")) {
      if (typeof audit === "function") {
        try { audit(req.session?.user?.id || null, "security.sensitive_file_blocked", `Blocked request to sensitive file/dir: ${req.path}`, req); } catch {}
      }
      return res.status(403).json({ error: "Access Denied: Requested resource is strictly protected and cannot be downloaded or read." });
    }
  }

  // Strict check on /uploads/ paths: only allowed media extensions
  if (normalized.startsWith("/uploads/")) {
    const isSafeUpload = /^\/uploads\/(avatars\/|backgrounds\/)?[a-zA-Z0-9_\-.]+\.(png|jpg|jpeg|gif|webp|svg|ico|mp4|webm)$/i.test(normalized);
    if (!isSafeUpload) {
      return res.status(403).json({ error: "Access Denied: Upload resource is restricted." });
    }
  }

  next();
});

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", "https://cdn.jsdelivr.net", "https://ajax.cloudflare.com", "https://static.cloudflareinsights.com"],
      scriptSrcAttr: ["'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com", "https://cdn.jsdelivr.net"],
      fontSrc: ["'self'", "https://fonts.gstatic.com", "data:"],
      imgSrc: ["'self'", "data:", "blob:", "https:", "http:"],
      mediaSrc: ["'self'", "data:", "blob:", "https:", "http:"],
      connectSrc: ["'self'", "ws:", "wss:", "https:", "http:", "https://cloudflareinsights.com"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"]
    }
  },
  referrerPolicy: { policy: "strict-origin-when-cross-origin" },
  crossOriginOpenerPolicy: { policy: "same-origin" },
  xFrameOptions: { action: "deny" },
  hsts: process.env.COOKIE_SECURE === "true" ? { maxAge: 31536000, includeSubDomains: true } : false,
  crossOriginEmbedderPolicy: false
}));
app.use(express.json({ limit: "15mb" }));
app.use(express.urlencoded({ extended: false, limit: "15mb" }));
app.use("/uploads", express.static(UPLOADS_DIR, {
  dotfiles: "deny",
  index: false,
  fallthrough: false,
  setHeaders: (res) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Content-Security-Policy", "default-src 'none'; sandbox");
    res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
    res.setHeader("Cache-Control", "public, max-age=86400");
  }
}));
const xtermStaticOptions = {
  setHeaders: (res) => {
    res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate, max-age=0");
    res.setHeader("Pragma", "no-cache");
    res.setHeader("Expires", "0");
  }
};
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));

app.use("/assets", express.static(path.join(__dirname, "public", "assets"), {
  dotfiles: "deny",
  index: false,
  setHeaders: (res) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Cache-Control", "no-cache, must-revalidate");
  }
}));
app.use("/xterm/css", express.static(path.join(__dirname, "node_modules", "xterm", "css"), xtermStaticOptions));
app.use("/xterm/lib", express.static(path.join(__dirname, "node_modules", "xterm", "lib"), xtermStaticOptions));
app.use("/xterm-addon-fit/lib", express.static(path.join(__dirname, "node_modules", "xterm-addon-fit", "lib"), xtermStaticOptions));
app.use("/novnc/core", express.static(path.join(__dirname, "node_modules", "@novnc", "novnc", "core"), xtermStaticOptions));
app.use("/novnc/vendor", express.static(path.join(__dirname, "node_modules", "@novnc", "novnc", "vendor"), xtermStaticOptions));

const sessionMiddleware = session({
  name: "atyro.sid",
  secret: SESSION_SECRET,
  store: new SQLiteStoreFactory({ db: "sessions.sqlite", dir: path.dirname(DB_PATH), table: "sessions" }),
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.COOKIE_SECURE === "true" ? true : (process.env.COOKIE_SECURE === "false" ? false : "auto"),
    maxAge: 1000 * 60 * 60 * 8
  }
});
app.use(sessionMiddleware);
io.engine.use(sessionMiddleware);

function extractApiKey(req) {
  const authHeader = req.get("authorization");
  if (authHeader && authHeader.toLowerCase().startsWith("bearer ")) {
    return authHeader.slice(7).trim();
  }
  const xApiKey = req.get("x-api-key");
  if (xApiKey) return xApiKey.trim();
  if (req.query && req.query.api_key) return String(req.query.api_key).trim();
  return null;
}

function ipInCidr(clientIp, cidr) {
  if (!cidr || !clientIp) return false;
  cidr = cidr.trim();
  clientIp = clientIp.trim();
  if (cidr === "*" || cidr === "0.0.0.0/0" || cidr === "::/0") return true;
  if (clientIp.startsWith("::ffff:")) clientIp = clientIp.replace("::ffff:", "");
  if (!cidr.includes("/")) {
    return clientIp === cidr;
  }
  const [rangeIp, prefixStr] = cidr.split("/");
  const prefix = parseInt(prefixStr, 10);
  if (isNaN(prefix)) return false;
  if (rangeIp.includes(".") && clientIp.includes(".")) {
    const ip2int = ip => ip.split(".").reduce((acc, oct) => ((acc << 8) + parseInt(oct, 10)) >>> 0, 0);
    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    return (ip2int(clientIp) & mask) === (ip2int(rangeIp) & mask);
  }
  return clientIp === rangeIp;
}

function checkIpWhitelist(clientIp, allowedIpsStr) {
  if (!allowedIpsStr || !allowedIpsStr.trim()) return true;
  const rawEntries = allowedIpsStr.split(/[\r\n,;\s]+/).map(s => s.trim()).filter(Boolean);
  if (rawEntries.length === 0 || rawEntries.includes("*")) return true;
  
  let normalizedIp = clientIp || "";
  if (normalizedIp.startsWith("::ffff:")) normalizedIp = normalizedIp.replace("::ffff:", "");
  if (normalizedIp === "::1") normalizedIp = "127.0.0.1";
  
  for (const entry of rawEntries) {
    let cleanEntry = entry;
    if (cleanEntry === "localhost" || cleanEntry === "::1") cleanEntry = "127.0.0.1";
    if (ipInCidr(normalizedIp, cleanEntry)) return true;
  }
  return false;
}

const serverLiveStatsMap = new Map();
const apiKeyRateLimits = new Map();
function checkApiKeyRateLimit(keyId, limitPerMin = 120) {
  const now = Date.now();
  let record = apiKeyRateLimits.get(keyId);
  if (!record || now >= record.resetAt) {
    record = { count: 1, resetAt: now + 60000 };
    apiKeyRateLimits.set(keyId, record);
    return { ok: true, remaining: Math.max(0, limitPerMin - 1), resetInSeconds: 60 };
  }
  record.count++;
  const remaining = Math.max(0, limitPerMin - record.count);
  const resetInSeconds = Math.ceil((record.resetAt - now) / 1000);
  if (record.count > limitPerMin) {
    return { ok: false, remaining: 0, resetInSeconds };
  }
  return { ok: true, remaining, resetInSeconds };
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of apiKeyRateLimits.entries()) {
    if (now >= v.resetAt) apiKeyRateLimits.delete(k);
  }
}, 5 * 60 * 1000);

function checkApiKeyScope(req, allowedScopesStr) {
  if (!allowedScopesStr || allowedScopesStr === "*" || allowedScopesStr.trim() === "") return true;
  const scopes = allowedScopesStr.split(",").map(s => s.trim().toLowerCase());
  if (scopes.includes("*")) return true;

  const path = (req.originalUrl || req.path || "").toLowerCase();
  const method = req.method.toUpperCase();

  // Servers / VPS actions & Application Servers API
  if (path.includes("/servers") || path.includes("/dashboard") || path.includes("/vps") || path.includes("/application/servers")) {
    if (scopes.includes("vps:*") || scopes.includes("servers:*") || scopes.includes("*")) return true;
    if (method === "GET" && (scopes.includes("vps:read") || scopes.includes("servers:read"))) return true;
    if ((path.includes("/action") || path.includes("/power")) && (scopes.includes("vps:power") || scopes.includes("vps:write") || scopes.includes("vps:*"))) return true;
    if ((path.includes("/suspend") || path.includes("/unsuspend") || path.includes("/toggle-suspend") || path.includes("/renew")) && (scopes.includes("vps:power") || scopes.includes("vps:write") || scopes.includes("vps:*"))) return true;
    if (path.includes("/reinstall") && (scopes.includes("vps:reinstall") || scopes.includes("vps:write"))) return true;
    if (["POST", "PUT", "DELETE", "PATCH"].includes(method) && scopes.includes("vps:write")) return true;
  }

  // VM Templates
  if (path.includes("/admin/templates")) {
    if (scopes.includes("templates:*")) return true;
    if (path.includes("/deploy") && (scopes.includes("templates:deploy") || scopes.includes("templates:write"))) return true;
    if (method === "GET" && (scopes.includes("templates:read") || scopes.includes("templates:*"))) return true;
    if (["POST", "PUT", "DELETE"].includes(method) && scopes.includes("templates:write")) return true;
  }

  // Nodes
  if (path.includes("/admin/nodes") || path.includes("/admin/proxmox")) {
    if (scopes.includes("nodes:*")) return true;
    if (method === "GET" && (scopes.includes("nodes:read") || scopes.includes("nodes:*"))) return true;
    if (["POST", "PUT", "DELETE"].includes(method) && scopes.includes("nodes:write")) return true;
  }

  // Users & Application Users API (Pterodactyl-compatible, Discord Bot & Billing)
  if (path.includes("/admin/users") || path.includes("/users") || path.includes("/application/users")) {
    if (scopes.includes("users:*") || scopes.includes("*")) return true;
    if (method === "GET" && (scopes.includes("users:read") || scopes.includes("users:manage") || scopes.includes("vps:read"))) return true;
    if (["POST", "PUT", "DELETE"].includes(method) && (scopes.includes("users:write") || scopes.includes("users:manage"))) return true;
  }

  // Logs & Tasks
  if (path.includes("/admin/logs") || path.includes("/admin/tasks") || path.includes("/admin/overview")) {
    if (scopes.includes("logs:*") || scopes.includes("logs:read") || scopes.includes("monitoring:read")) return true;
  }

  // Settings
  if (path.includes("/admin/settings")) {
    if (scopes.includes("settings:*")) return true;
    if (method === "GET" && scopes.includes("settings:read")) return true;
  }

  // API Keys management itself
  if (path.includes("/admin/api-keys")) {
    if (scopes.includes("keys:*") || scopes.includes("keys:manage")) return true;
  }

  // Centralized Identity Mapping scopes (Discord, Permanent ID, Linking)
  if (path.includes("/identity")) {
    if (scopes.includes("identity:*") || scopes.includes("*")) return true;
    if (method === "GET" && (scopes.includes("identity:read") || scopes.includes("users:read") || scopes.includes("users:*"))) return true;
    if (["POST", "PUT", "DELETE", "PATCH"].includes(method) && (scopes.includes("identity:write") || scopes.includes("users:manage") || scopes.includes("users:*"))) return true;
  }

  return false;
}

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 15,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many login attempts from this IP address. Please wait 15 minutes before retrying." }
});

const twoFactorLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  limit: 15,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many 2FA verification attempts from this IP address. Please wait 10 minutes before retrying." }
});

const passwordResetLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many password reset requests from this IP address. Please wait 15 minutes before retrying." }
});

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 240,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  skip: (req) => Boolean(extractApiKey(req)) || req.path === "/health"
});
app.use("/api", apiLimiter);

const consoleRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 35,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many console session requests. Please wait a moment before reconnecting." }
});

function validateUploadedImageBuffer(ext, buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 4) {
    return "Empty or corrupted image file.";
  }
  if (ext === "png") {
    const sig = buffer.subarray(0, 8);
    if (!sig.equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) {
      return "Uploaded file does not match a valid PNG signature.";
    }
  } else if (ext === "jpg" || ext === "jpeg") {
    if (buffer[0] !== 0xff || buffer[1] !== 0xd8 || buffer[2] !== 0xff) {
      return "Uploaded file does not match a valid JPEG signature.";
    }
  } else if (ext === "gif") {
    const hdr = buffer.subarray(0, 6).toString("ascii");
    if (hdr !== "GIF87a" && hdr !== "GIF89a") {
      return "Uploaded file does not match a valid GIF signature.";
    }
  } else if (ext === "webp") {
    if (buffer.length < 12 || buffer.subarray(0, 4).toString("ascii") !== "RIFF" || buffer.subarray(8, 12).toString("ascii") !== "WEBP") {
      return "Uploaded file does not match a valid WEBP signature.";
    }
  } else if (ext === "ico") {
    if (buffer[0] !== 0x00 || buffer[1] !== 0x00 || (buffer[2] !== 0x01 && buffer[2] !== 0x02) || buffer[3] !== 0x00) {
      return "Uploaded file does not match a valid ICO signature.";
    }
  } else if (ext === "svg") {
    const svgText = buffer.toString("utf8");
    if (!/<svg[\s>]/i.test(svgText)) {
      return "Uploaded SVG does not contain a valid <svg> element.";
    }
    if (/<(script|foreignObject|iframe|object|embed|applet|meta|link)\b|on[a-z]+\s*=|javascript\s*:|vbscript\s*:|data\s*:\s*text\/html/i.test(svgText)) {
      return "Security violation: Executable scripts or unsafe elements are strictly prohibited in SVG uploads.";
    }
  }
  return null;
}

function audit(userId, action, detail, req) {
  let ip = (req?.ip || "").trim();
  let fullDetail = detail ? String(detail).slice(0, 500) : null;
  if (req?.apiKey) {
    fullDetail = `[API: ${req.apiKey.name}] ${fullDetail || ""}`.trim().slice(0, 500);
  }
  db.prepare("INSERT INTO audit_logs(user_id,action,detail,ip) VALUES(?,?,?,?)")
    .run(userId || null, action, fullDetail, ip);
}

function requireAuth(req, res, next) {
  if (req.apiKey && req.user) return next();
  if (!req.session || !req.session.user) return res.status(401).json({ error: "Authentication required." });
  const current = db.prepare("SELECT * FROM users WHERE id=?").get(req.session.user.id);
  if (!current || !current.active) {
    if (req.session) req.session.destroy(() => {});
    return res.status(401).json({ error: "Account unavailable." });
  }
  const tokenSv = Number(req.session.user.sv || 1);
  const dbSv = Number(current.session_version || 1);
  if (tokenSv !== dbSv) {
    if (req.session) req.session.destroy(() => {});
    return res.status(401).json({ error: "Session expired due to security update. Please sign in again." });
  }
  if (!req.session.csrf) {
    req.session.csrf = crypto.randomBytes(32).toString("hex");
  }
  req.user = current;
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== "admin") return res.status(403).json({ error: "Administrator permission required." });
  next();
}

function csrf(req, res, next) {
  if (req.apiKey) return next();
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
  if (req.headers.origin && typeof isAllowedSameOrigin === "function" && !isAllowedSameOrigin(req.headers.origin, req)) {
    return res.status(403).json({ error: "Cross-origin state-changing request blocked." });
  }
  const supplied = req.get("x-csrf-token");
  if (!req.session || !req.session.csrf || !supplied || supplied.length !== req.session.csrf.length || !crypto.timingSafeEqual(Buffer.from(req.session.csrf), Buffer.from(supplied))) {
    return res.status(403).json({ error: "Invalid CSRF token. Refresh and try again." });
  }
  next();
}

app.use("/api", async (req, res, next) => {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("Expires", "0");
  // Only public endpoints bypass authentication. Setup creation is strictly guarded inside /setup/admin via isSetupLocked().
  const publicApiPaths = [
    "/auth/login",
    "/auth/register",
    "/health",
    "/settings",
    "/setup/status",
    "/setup/admin",
    "/auth/2fa/verify",
    "/auth/2fa/resend",
    "/auth/forgot-password/request",
    "/auth/forgot-password/verify-reset",
    "/auth/discord/callback"
  ];
  if (publicApiPaths.includes(req.path)) {
    return next();
  }

  const rawKey = extractApiKey(req);
  if (rawKey) {
    if (typeof rawKey !== "string" || !rawKey.startsWith("atyro_live_") || rawKey.length < 40) {
      return res.status(401).json({ error: "Invalid API key format." });
    }

    const keyHash = crypto.createHash("sha256").update(rawKey.trim()).digest("hex");
    const key = db.prepare(`
      SELECT k.*, u.username, u.email, u.role, u.active AS user_active
      FROM api_keys k
      JOIN users u ON k.user_id = u.id
      WHERE k.key_hash = ?
    `).get(keyHash);

    if (!key) {
      return res.status(401).json({ error: "Invalid API key." });
    }

    // Constant-time comparison against timing attacks
    const calcBuf = Buffer.from(keyHash, "hex");
    const dbBuf = Buffer.from(key.key_hash, "hex");
    if (calcBuf.length !== dbBuf.length || !crypto.timingSafeEqual(calcBuf, dbBuf)) {
      return res.status(401).json({ error: "Invalid API key." });
    }

    if (!key.active) {
      return res.status(403).json({ error: "API key is disabled or revoked." });
    }
    if (!key.user_active) {
      return res.status(403).json({ error: "Associated user account is disabled." });
    }
    if (key.expires_at) {
      const exp = new Date(key.expires_at).getTime();
      if (!isNaN(exp) && exp < Date.now()) {
        return res.status(403).json({ error: `API key expired on ${key.expires_at}.` });
      }
    }

    const clientIp = (req.headers["x-forwarded-for"]?.split(",")[0] || req.ip || req.socket.remoteAddress || "").trim();

    if (key.allowed_ips && !checkIpWhitelist(clientIp, key.allowed_ips)) {
      return res.status(403).json({
        error: `Access denied: IP ${clientIp} is not authorized by this API key's whitelist policy.`
      });
    }

    const rateCheck = checkApiKeyRateLimit(key.id, key.rate_limit || 120);
    res.set("X-RateLimit-Limit", String(key.rate_limit || 120));
    res.set("X-RateLimit-Remaining", String(rateCheck.remaining));
    res.set("X-RateLimit-Reset", String(rateCheck.resetInSeconds));

    if (!rateCheck.ok) {
      res.set("Retry-After", String(rateCheck.resetInSeconds));
      return res.status(429).json({
        error: `API rate limit exceeded (${key.rate_limit || 120} req/min). Try again in ${rateCheck.resetInSeconds}s.`,
        retry_after: rateCheck.resetInSeconds
      });
    }

    if (!checkApiKeyScope(req, key.scopes)) {
      return res.status(403).json({
        error: `Insufficient API key scope for ${req.method} ${req.path}. Allowed scopes: ${key.scopes}`
      });
    }

    try {
      db.prepare(`
        UPDATE api_keys
        SET last_used_at = CURRENT_TIMESTAMP,
            last_used_ip = ?,
            request_count = request_count + 1
        WHERE id = ?
      `).run(clientIp, key.id);
    } catch {}

    req.apiKey = key;
    req.user = {
      id: key.user_id,
      username: key.username,
      email: key.email,
      role: key.role,
      active: !!key.user_active
    };

    return next();
  }

  return requireAuth(req, res, () => csrf(req, res, next));
});

function safeUser(row) {
  if (!row) return null;
  return {
    id: row.id,
    uuid: row.uuid || null,
    permanent_id: row.uuid || null,
    username: row.username,
    email: row.email,
    role: row.role,
    active: !!row.active,
    avatar_url: row.avatar_url || "",
    two_factor_enabled: Boolean(row.two_factor_enabled),
    discord_id: row.discord_id || null,
    discord_username: row.discord_username || null,
    discord_avatar: row.discord_avatar || null,
    created_at: row.created_at
  };
}
function validateString(value, label, max = 100) {
  if (typeof value !== "string" || !value.trim() || value.length > max) {
    const e = new Error(`${label} is required and must be at most ${max} characters.`);
    e.status = 400;
    throw e;
  }
  return value.trim();
}
function parseIpEntries(raw, defaultCidr = "24", defaultGateway = "") {
  if (!raw) return [];
  const entries = [];
  const seen = new Set();
  const rawItems = Array.isArray(raw) ? raw : String(raw).split(/[\r\n,;\s]+/);
  for (let item of rawItems) {
    if (!item || typeof item !== "string") continue;
    item = item.trim();
    if (!item) continue;
    
    let ip = item;
    let cidr = defaultCidr || "24";
    let gw = defaultGateway || "";
    
    if (ip.includes("/")) {
      const parts = ip.split("/");
      ip = parts[0].trim();
      cidr = parts[1].trim() || cidr;
    }
    
    const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(ip);
    const isIpv6 = ip.includes(":") && /^[0-9a-fA-F:]+$/.test(ip);
    if (!isIpv4 && !isIpv6) continue;
    
    if (seen.has(ip)) continue;
    seen.add(ip);
    
    entries.push({ ip, cidr, gateway: gw });
  }
  return entries;
}
function buildIpConfig(ip4Type, rawIp4, rawGw4, ip6Type, rawIp6, rawGw6) {
  let ip4 = "";
  let gw4 = "";
  let cleanIp4Type = ip4Type === "static" ? "static" : "dhcp";

  if (rawIp4 && typeof rawIp4 === "string" && rawIp4.trim()) {
    let s4 = rawIp4.trim();
    if (!s4.includes(":")) {
      if (!s4.includes("/")) s4 += "/24";
      ip4 = s4;
      cleanIp4Type = "static";
      if (rawGw4 && typeof rawGw4 === "string" && rawGw4.trim()) {
        const g4 = rawGw4.trim().split("/")[0];
        if (!g4.includes(":")) gw4 = g4;
      }
    }
  }

  let ip6 = "";
  let gw6 = "";
  let cleanIp6Type = ["static", "dhcp", "auto", "disabled"].includes(ip6Type) ? ip6Type : "auto";

  if (cleanIp6Type === "static" && rawIp6 && typeof rawIp6 === "string" && rawIp6.trim()) {
    let s6 = rawIp6.trim();
    if (!s6.includes(":") && s6.includes(".")) {
      // User entered an IPv4 address into the IPv6 field! Rescue to IPv4 if empty
      if (!ip4) {
        if (!s6.includes("/")) s6 += "/24";
        ip4 = s6;
        cleanIp4Type = "static";
        if (rawGw6 && typeof rawGw6 === "string" && rawGw6.trim()) {
          const g = rawGw6.trim().split("/")[0];
          if (!g.includes(":")) gw4 = g;
        }
      }
      cleanIp6Type = "disabled";
    } else if (s6.includes(":")) {
      if (!s6.includes("/")) s6 += "/64";
      ip6 = s6;
      if (rawGw6 && typeof rawGw6 === "string" && rawGw6.trim()) {
        const g6 = rawGw6.trim().split("/")[0];
        if (g6.includes(":")) gw6 = g6;
      }
    } else {
      cleanIp6Type = "disabled";
    }
  } else if (cleanIp6Type === "dhcp") {
    ip6 = "dhcp";
  } else if (cleanIp6Type === "auto") {
    ip6 = "auto";
  }

  return { ip4, gw4, ip6, gw6, ip4Type: cleanIp4Type, ip6Type: cleanIp6Type };
}
const CLOUDFLARE_HTTPS_PORTS = [443, 8443, 2096, 2087, 2083, 2053];
const CLOUDFLARE_V4_RANGES = [
  ["173.245.48.0", 20], ["103.21.244.0", 22], ["103.22.200.0", 22], ["103.31.4.0", 22],
  ["141.101.64.0", 18], ["108.162.192.0", 18], ["190.93.240.0", 20], ["188.114.96.0", 20],
  ["197.234.240.0", 22], ["198.41.128.0", 17], ["162.158.0.0", 15], ["104.16.0.0", 13],
  ["104.24.0.0", 14], ["172.64.0.0", 13], ["131.0.72.0", 22]
];
const CLOUDFLARE_V6_PREFIXES = [
  "2400:cb00:", "2606:4700:", "2803:f800:", "2405:b500:", "2405:8100:", "2a06:98c0:", "2c0f:f248:"
];

function ipV4ToInt(ip) {
  const parts = String(ip).split(".").map(Number);
  if (parts.length !== 4 || parts.some(n => Number.isNaN(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function isCloudflareIp(ip) {
  const addr = String(ip || "").trim().toLowerCase();
  if (!addr) return false;
  if (net.isIPv4(addr)) {
    const ipInt = ipV4ToInt(addr);
    if (ipInt === null) return false;
    return CLOUDFLARE_V4_RANGES.some(([base, bits]) => {
      const baseInt = ipV4ToInt(base);
      const mask = bits === 0 ? 0 : (~((1 << (32 - bits)) - 1)) >>> 0;
      return (ipInt & mask) === (baseInt & mask);
    });
  }
  if (net.isIPv6(addr)) {
    return CLOUDFLARE_V6_PREFIXES.some(p => addr.startsWith(p));
  }
  return false;
}

function lookupIpv4Fallback(hostname, options, cb) {
  let opts = options;
  let callback = cb;
  if (typeof opts === "function") {
    callback = opts;
    opts = {};
  }
  dns.lookup(hostname, { ...opts, family: 4 }, (err, address, family) => {
    if (!err && address) {
      if (opts && opts.all) return callback(null, Array.isArray(address) ? address : [{ address, family: 4 }]);
      return callback(null, address, 4);
    }
    dns.resolve4(hostname, (rErr, addrs) => {
      if (!rErr && Array.isArray(addrs) && addrs.length) {
        if (opts && opts.all) return callback(null, addrs.map(a => ({ address: a, family: 4 })));
        return callback(null, addrs[0], 4);
      }
      callback(err || rErr || new Error(`DNS resolution failed for ${hostname}`));
    });
  });
}

async function hostUsesCloudflareProxy(host) {
  if (!host || net.isIP(host) !== 0) return false;
  try {
    const addrs = await Promise.race([
      dns.promises.lookup(host, { all: true, family: 4 }).catch(() => []),
      new Promise((_, reject) => setTimeout(() => reject(new Error("DNS timeout")), 3000))
    ]);
    if (Array.isArray(addrs) && addrs.some(a => isCloudflareIp(a.address))) return true;
    const v4 = await Promise.race([
      dns.promises.resolve4(host).catch(() => []),
      new Promise((_, reject) => setTimeout(() => reject(new Error("DNS timeout")), 2500))
    ]);
    if (Array.isArray(v4) && v4.some(ip => isCloudflareIp(ip))) return true;
    const allAddrs = await Promise.race([
      dns.promises.lookup(host, { all: true }).catch(() => []),
      new Promise((_, reject) => setTimeout(() => reject(new Error("DNS timeout")), 2500))
    ]);
    return Array.isArray(allAddrs) && allAddrs.some(a => isCloudflareIp(a.address));
  } catch {
    return false;
  }
}

function normalizeNodeConnectionInput(rawHost, rawPort, defaultPort = 8006) {
  let hostStr = String(rawHost || "").trim();
  let portNum = Number(rawPort);
  const rawPortProvided = rawPort !== undefined && rawPort !== null && String(rawPort).trim() !== "";
  let urlHadPort = false;

  if (/^https?:\/\//i.test(hostStr)) {
    try {
      const parsed = new URL(hostStr);
      hostStr = parsed.hostname.replace(/^\[|\]$/g, "");
      if (parsed.port) {
        portNum = Number(parsed.port);
        urlHadPort = true;
      } else if (parsed.protocol === "https:" && (!rawPortProvided || Number(rawPort) === 8006)) {
        portNum = 443;
      } else if (parsed.protocol === "http:" && (!rawPortProvided || Number(rawPort) === 8006)) {
        portNum = 80;
      }
    } catch {}
  } else {
    hostStr = hostStr.replace(/\/.*$/, "").trim();
    const ipv6BracketMatch = hostStr.match(/^\[([^\]]+)\](?::(\d+))?$/);
    if (ipv6BracketMatch) {
      hostStr = ipv6BracketMatch[1];
      if (ipv6BracketMatch[2]) {
        portNum = Number(ipv6BracketMatch[2]);
        urlHadPort = true;
      }
    } else if (hostStr.includes(":") && !net.isIPv6(hostStr)) {
      const idx = hostStr.lastIndexOf(":");
      const hPart = hostStr.slice(0, idx);
      const pPart = hostStr.slice(idx + 1);
      if (/^\d+$/.test(pPart)) {
        hostStr = hPart;
        portNum = Number(pPart);
        urlHadPort = true;
      }
    }
  }

  hostStr = hostStr.replace(/\.+$/, "").trim();
  if (!portNum || !Number.isInteger(portNum)) portNum = Number(defaultPort) || 8006;

  const isIp = net.isIP(hostStr) !== 0;
  const isDomain = /^[a-zA-Z0-9.-]+$/.test(hostStr) && !hostStr.startsWith(".") && !hostStr.startsWith("-");
  if (!hostStr || hostStr.length > 253 || (!isIp && !isDomain) || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    const err = new Error("Invalid host or port.");
    err.status = 400;
    throw err;
  }

  return { host: hostStr, port: portNum, urlHadPort };
}

function buildNodeBaseUrl(node, overridePort = null, useWs = false) {
  const port = Number(overridePort || node.port || 8006);
  const rawHost = String(node.host || "").trim();
  const hostPart = rawHost.includes(":") && !rawHost.startsWith("[") ? `[${rawHost}]` : rawHost;
  const proto = useWs ? "wss" : "https";
  const portSuffix = port === 443 ? "" : `:${port}`;
  return `${proto}://${hostPart}${portSuffix}/api2/json`;
}

const pveHttpsAgentPool = new Map();
const clusterVmCache = new Map();     // nodeId -> { ts, data, forbidden }
const clusterVmInflight = new Map();  // nodeId -> Promise
const pvePrimaryNodeCache = new Map(); // nodeId -> { ts, pveNode, nodesList }

function invalidateNodeVmCache(nodeId) {
  if (nodeId) {
    clusterVmCache.delete(Number(nodeId));
    pvePrimaryNodeCache.delete(Number(nodeId));
  } else {
    clusterVmCache.clear();
    pvePrimaryNodeCache.clear();
  }
}

function getNodeHttpsAgent(node, opts = {}) {
  const host = String(node.host || "").trim();
  const port = Number(opts.port || node.port || 8006);
  const rejectUnauthorized = !!node.tls_verify;
  const family = opts.family || 0;
  const key = `${host}:${port}:${rejectUnauthorized ? 1 : 0}:${family}`;
  let agent = pveHttpsAgentPool.get(key);
  if (!agent) {
    const isIp = net.isIP(host) !== 0;
    const agentOpts = {
      keepAlive: true,
      keepAliveMsecs: 15000,
      maxSockets: 24,
      maxFreeSockets: 8,
      timeout: 30000,
      rejectUnauthorized,
      autoSelectFamily: true,
      autoSelectFamilyAttemptTimeout: 800
    };
    if (!isIp && host) agentOpts.servername = host;
    if (opts.family) {
      agentOpts.family = opts.family;
      if (opts.family === 4) agentOpts.lookup = lookupIpv4Fallback;
    }
    agent = new https.Agent(agentOpts);
    if (pveHttpsAgentPool.size > 128) pveHttpsAgentPool.clear();
    pveHttpsAgentPool.set(key, agent);
  }
  return agent;
}

function nodeClient(node, opts = {}) {
  const tokenSecret = decrypt(node.token_secret_enc);
  const baseURL = buildNodeBaseUrl(node, opts.port, false);

  return axios.create({
    baseURL,
    timeout: opts.timeout || 20000,
    headers: {
      Authorization: `PVEAPIToken=${node.token_id}=${tokenSecret}`,
      Accept: "application/json",
      "User-Agent": "ALPM-Proxmox-Panel/2.0"
    },
    httpsAgent: getNodeHttpsAgent(node, opts)
  });
}

async function getNodeClusterVmsCached(node, opts = {}) {
  if (!node || !node.id || !node.enabled) return { ok: false, items: [], forbidden: false };
  const ttlMs = Number(opts.ttlMs ?? 4500);
  const cached = clusterVmCache.get(node.id);
  if (!opts.forceRefresh && cached && (Date.now() - cached.ts) < ttlMs) {
    return { ok: !cached.forbidden, items: cached.data, forbidden: Boolean(cached.forbidden), cached: true };
  }
  if (clusterVmInflight.has(node.id)) {
    return await clusterVmInflight.get(node.id);
  }

  // If this node was recently marked offline, probe with tight timeout so dashboard never stalls
  const health = nodeHealthState.get(node.id);
  const recentlyOffline = health && health.status === "offline" && (Date.now() - health.updatedAt) < 25000;
  const reqTimeout = opts.timeout || (recentlyOffline ? 2500 : 6000);

  const p = (async () => {
    try {
      const list = await pve(node, "GET", "/cluster/resources?type=vm", undefined, {
        timeout: reqTimeout,
        skipHealthAlert: Boolean(opts.skipHealthAlert)
      });
      const items = Array.isArray(list) ? list : [];
      clusterVmCache.set(node.id, { ts: Date.now(), data: items, forbidden: false });
      return { ok: true, items, forbidden: false, cached: false };
    } catch (err) {
      const forbidden = err?.status === 403 || /permission/i.test(String(err?.message || ""));
      if (forbidden) {
        clusterVmCache.set(node.id, { ts: Date.now(), data: [], forbidden: true });
      }
      return { ok: false, items: [], forbidden, error: err };
    } finally {
      clusterVmInflight.delete(node.id);
    }
  })();

  clusterVmInflight.set(node.id, p);
  return await p;
}

async function runWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let idx = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (idx < items.length) {
      const cur = idx++;
      results[cur] = await worker(items[cur], cur);
    }
  });
  await Promise.all(workers);
  return results;
}

function isTimeoutError(err) {
  const msg = String(err?.message || "").toLowerCase();
  return err?.code === "ECONNABORTED" || err?.code === "ETIMEDOUT" || err?.code === "UND_ERR_CONNECT_TIMEOUT" || msg.includes("timeout");
}

function isNetworkTransportError(err) {
  return ["ECONNREFUSED", "EHOSTUNREACH", "ENETUNREACH", "ENOTFOUND", "ECONNRESET", "EAI_AGAIN", "EPIPE"].includes(err?.code);
}

function detectCloudflareHttpError(err, node, port) {
  const res = err?.response;
  if (!res) return null;
  const serverHdr = String(res.headers?.server || "").toLowerCase();
  const hasCfRay = Boolean(res.headers?.["cf-ray"]);
  const bodyStr = typeof res.data === "string" ? res.data : "";
  const isCloudflare = serverHdr.includes("cloudflare") || hasCfRay || /cloudflare|cf-error-details|just a moment/i.test(bodyStr);
  if (!isCloudflare) return null;

  const status = Number(res.status);
  const hostLabel = node?.host || "node";
  if (status === 403 && (String(res.headers?.["cf-mitigated"] || "").toLowerCase() === "challenge" || /<html/i.test(bodyStr))) {
    return {
      status: 502,
      message: `Cloudflare WAF / Bot Fight Mode blocked API access to ${hostLabel} (port ${port}). In Cloudflare Security -> WAF / Custom Rules, add a Skip rule for path "/api2/*" or allowlist this panel server IP.`
    };
  }
  if (status === 525 || status === 526) {
    return {
      status: 502,
      message: `Cloudflare SSL handshake failed with Proxmox origin (${hostLabel}, HTTP ${status}). Set Cloudflare SSL/TLS encryption mode to "Full" (instead of "Full (Strict)") if Proxmox uses its self-signed certificate.`
    };
  }
  if (status === 521 || status === 522 || status === 523 || status === 520 || status === 524 || status === 530) {
    return {
      status: 504,
      isOriginDown: true,
      message: `Cloudflare proxy reached (${hostLabel}:${port}), but Proxmox origin or Cloudflare Tunnel is offline/unreachable (Cloudflare HTTP ${status}). Verify cloudflared/reverse proxy and Proxmox pveproxy are running.`
    };
  }
  return null;
}

async function execPveRequest(node, method, endpoint, data, opts = {}) {
  try {
    return await nodeClient(node, opts).request({ method, url: endpoint, data });
  } catch (err) {
    // Retry once cleanly over IPv4 if dual-stack / IPv6 resolution stalled or failed on domain hostnames
    const isHostname = net.isIP(String(node?.host || "")) === 0;
    if (!opts.family && isHostname && !err.response && (isTimeoutError(err) || isNetworkTransportError(err))) {
      return await nodeClient(node, { ...opts, family: 4 }).request({ method, url: endpoint, data });
    }
    throw err;
  }
}

async function tryProbeCloudflarePorts(node) {
  // Prioritize 443 first (standard Cloudflare Tunnel / Reverse Proxy HTTPS port)
  const testPort = async (port) => {
    const resp = await execPveRequest(node, "GET", "/version", undefined, { port, timeout: 7000 });
    return { port, resp };
  };

  try {
    const first = await testPort(443);
    return { port: 443, resp: first.resp };
  } catch (err443) {
    // If port 443 actually reached Cloudflare or Proxmox API (401/403/52x), surface that directly instead of hanging
    if (err443?.response) {
      const cfInfo = detectCloudflareHttpError(err443, node, 443);
      if (cfInfo || err443.response.status === 401 || err443.response.status === 403) {
        err443._cfReachedPort = 443;
        throw err443;
      }
    }
  }

  // Probe remaining Cloudflare-supported HTTPS ports concurrently
  const altPorts = CLOUDFLARE_HTTPS_PORTS.filter(p => p !== 443);
  try {
    return await Promise.any(altPorts.map(p => testPort(p)));
  } catch (aggErr) {
    const firstRespErr = Array.isArray(aggErr?.errors) ? aggErr.errors.find(e => e?.response) : null;
    if (firstRespErr) throw firstRespErr;
    return null;
  }
}

// In-memory real-time node health tracker
const nodeHealthState = new Map(); // nodeId -> { id, name, host, status, reason, message, updatedAt }

function normalizeCountryCode(val) {
  const code = String(val || "").trim().toLowerCase();
  return /^[a-z]{2}$/.test(code) ? code : "";
}

function isNodeMuted(node) {
  if (!node || !node.id) return false;
  if (typeof node.muted !== "undefined") return Boolean(node.muted);
  try {
    const row = db.prepare("SELECT muted FROM nodes WHERE id=?").get(node.id);
    return Boolean(row && row.muted);
  } catch (_) {
    return false;
  }
}

function markNodeOffline(node, reason, message) {
  if (!node || !node.id) return;
  const muted = isNodeMuted(node);
  const now = Date.now();
  const prev = nodeHealthState.get(node.id);
  nodeHealthState.set(node.id, {
    id: node.id,
    name: node.name,
    host: node.host,
    status: "offline",
    reason,
    message,
    muted,
    updatedAt: now,
    broadcastAt: prev?.broadcastAt || 0
  });

  // Broadcast via WebSocket ONLY to admins when transitioning to offline state and node is not muted
  if (!muted && (!prev || prev.status !== "offline")) {
    nodeHealthState.get(node.id).broadcastAt = now;
    if (typeof io !== "undefined" && io) {
      io.to("admins").emit("node_health_alert", {
        node_id: node.id,
        node_name: node.name,
        node_host: node.host,
        status: "offline",
        reason,
        message,
        timestamp: new Date().toISOString()
      });
    }
  }
}

function markNodeOnline(node) {
  if (!node || !node.id) return;
  const muted = isNodeMuted(node);
  const prev = nodeHealthState.get(node.id);
  if (prev && prev.status === "offline") {
    prev.status = "online"; // Immediate state transition to prevent race conditions
    nodeHealthState.set(node.id, {
      id: node.id,
      name: node.name,
      host: node.host,
      status: "online",
      reason: null,
      message: `Proxmox Node "${node.name}" is back online.`,
      muted,
      updatedAt: Date.now()
    });
    if (!muted && typeof io !== "undefined" && io) {
      io.to("admins").emit("node_health_alert", {
        node_id: node.id,
        node_name: node.name,
        node_host: node.host,
        status: "online",
        message: `Proxmox Node "${node.name}" is back online.`,
        timestamp: new Date().toISOString()
      });
    }
  }
}

async function pve(node, method, endpoint, data, opts = {}) {
  const configuredPort = Number(opts.port || node.port || 8006);
  const isHostname = net.isIP(String(node?.host || "")) === 0;
  let activePort = configuredPort;

  try {
    // Fast-path: if port is 8006 on a hostname resolved to Cloudflare Edge, port 8006 is always blocked by Cloudflare proxy.
    // Auto-switch straight to working Cloudflare HTTPS proxy port (e.g. 443) without waiting 15-20s to time out!
    if (configuredPort === 8006 && isHostname && !opts._skipCfPrecheck) {
      const cfDns = await hostUsesCloudflareProxy(node.host);
      if (cfDns) {
        const probe = await tryProbeCloudflarePorts(node);
        if (probe && probe.port) {
          activePort = probe.port;
          node.port = probe.port;
          if (node.id && Number(node.id) > 0) {
            try { db.prepare("UPDATE nodes SET port=? WHERE id=?").run(probe.port, node.id); } catch {}
          }
        }
      }
    }

    const response = await execPveRequest(node, method, endpoint, data, { ...opts, port: activePort });
    markNodeOnline(node);
    return response.data && response.data.data !== undefined ? response.data.data : response.data;
  } catch (err) {
    // Reactive fallback if port 8006 timed out/reset on a domain (even behind custom/non-listed CF IP)
    if (activePort === 8006 && isHostname && !err.response && (isTimeoutError(err) || isNetworkTransportError(err)) && !opts._skipCfFallback) {
      try {
        const probe = await tryProbeCloudflarePorts(node);
        if (probe && probe.port) {
          node.port = probe.port;
          if (node.id && Number(node.id) > 0) {
            try { db.prepare("UPDATE nodes SET port=? WHERE id=?").run(probe.port, node.id); } catch {}
          }
          const retryResp = await execPveRequest(node, method, endpoint, data, { ...opts, port: probe.port });
          markNodeOnline(node);
          return retryResp.data && retryResp.data.data !== undefined ? retryResp.data.data : retryResp.data;
        }
      } catch (probeErr) {
        if (probeErr?.response) err = probeErr;
      }
    }

    const nodeName = node?.name || node?.host || "Proxmox Node";
    const usedPort = err._cfReachedPort || activePort;
    const cfErr = detectCloudflareHttpError(err, node, usedPort);
    if (cfErr) {
      if (cfErr.isOriginDown && !opts.skipHealthAlert) {
        markNodeOffline(node, "offline", cfErr.message);
      }
      const e = new Error(cfErr.message);
      e.status = cfErr.status;
      e.isNodeDown = Boolean(cfErr.isOriginDown);
      e.nodeName = nodeName;
      e.nodeHost = node.host;
      e.nodeId = node.id;
      e.reason = "cloudflare_error";
      throw e;
    }

    const detail = err.response?.data?.errors || err.response?.data?.message || err.message;
    const detailStr = typeof detail === "string"
      ? (/<html/i.test(detail) ? `HTTP ${err.response?.status || 502} HTML response from ${node.host}:${usedPort}` : detail)
      : JSON.stringify(detail);

    const isTimeout = isTimeoutError(err);
    const isConnRefused = isNetworkTransportError(err);

    if (isTimeout || isConnRefused || err.response?.status === 504) {
      const reason = isTimeout ? "timeout" : "offline";
      const portHint = (usedPort === 8006 && isHostname)
        ? " Note: If this hostname uses Cloudflare Proxy (Orange Cloud), Cloudflare blocks port 8006 — use HTTPS port 443 (or 8443/2096) with a Cloudflare Tunnel or Reverse Proxy."
        : "";
      const niceMsg = isTimeout
        ? `Proxmox Node "${nodeName}" timed out (${node.host || 'node'}:${usedPort} not responding within 20s).${portHint}`
        : `Proxmox Node "${nodeName}" is offline or unreachable (${node.host || 'host'}:${usedPort}).${portHint}`;

      if (!opts.skipHealthAlert) {
        markNodeOffline(node, reason, niceMsg);
      }

      const e = new Error(niceMsg);
      e.status = 504;
      e.isNodeDown = true;
      e.nodeName = nodeName;
      e.nodeHost = node.host;
      e.nodeId = node.id;
      e.reason = reason;
      e.originalMessage = detailStr;
      throw e;
    }

    const e = new Error(`Proxmox API error (${node.host}:${usedPort}): ${detailStr}`);
    e.status = err.response?.status === 401 ? 502 : (err.response?.status || 502);
    throw e;
  }
}
function getNode(id) {
  const node = db.prepare("SELECT * FROM nodes WHERE id=? AND enabled=1").get(id);
  if (!node) {
    const e = new Error("Node not found or disabled.");
    e.status = 404;
    throw e;
  }
  return node;
}
function computeServerExpiry(durationDays, explicitExpiresAt, defaultDays = 0) {
  if (explicitExpiresAt) {
    const d = new Date(explicitExpiresAt);
    if (!isNaN(d.getTime())) {
      const days = Math.max(0, Math.round((d.getTime() - Date.now()) / 86400000));
      return { expires_at: d.toISOString(), duration_days: days };
    }
  }
  const days = durationDays !== undefined && durationDays !== null ? Number(durationDays) : Number(defaultDays);
  if (!days || isNaN(days) || days <= 0) {
    return { expires_at: null, duration_days: 0 };
  }
  const exp = new Date(Date.now() + days * 86400000);
  return { expires_at: exp.toISOString(), duration_days: days };
}

function enrichServerExpiry(server) {
  if (!server) return server;
  const now = Date.now();
  let isExpired = false;
  let daysLeft = null;
  let hoursLeft = null;
  let expiryStatus = "lifetime"; // lifetime, active, expiring_soon, expired

  if (server.expires_at) {
    const expTime = new Date(server.expires_at).getTime();
    if (!isNaN(expTime)) {
      const diffMs = expTime - now;
      daysLeft = Math.ceil(diffMs / 86400000);
      hoursLeft = Math.ceil(diffMs / 3600000);
      if (diffMs <= 0) {
        isExpired = true;
        expiryStatus = "expired";
        daysLeft = 0;
        hoursLeft = 0;
      } else if (daysLeft <= 3) {
        expiryStatus = "expiring_soon";
      } else {
        expiryStatus = "active";
      }
    }
  }

  return {
    ...server,
    is_expired: (isExpired || server.expired_at) ? 1 : 0,
    days_left: daysLeft,
    hours_left: hoursLeft,
    expiry_status: expiryStatus
  };
}

function ownedServer(req, id) {
  const server = db.prepare(`
    SELECT s.*, n.name AS node_name, n.location AS node_location, n.country_code AS node_country, n.host, n.port, n.token_id, n.token_secret_enc, n.tls_verify, n.enabled
    FROM servers s JOIN nodes n ON n.id=s.node_id WHERE s.id=?
  `).get(id);
  if (!server || (req.user.role !== "admin" && server.user_id !== req.user.id)) {
    const e = new Error("Server not found.");
    e.status = 404;
    throw e;
  }
  if (!server.enabled) {
    const e = new Error("The assigned node is disabled.");
    e.status = 409;
    throw e;
  }
  return server;
}
function serverEndpoint(server, suffix = "") {
  const pveNode = server.pve_node && server.pve_node.trim() ? server.pve_node : server.node_name;
  return `/nodes/${encodeURIComponent(pveNode)}/${server.type}/${server.vmid}${suffix}`;
}

async function ensureServerPveNode(server, node) {
  if (server.pve_node && server.pve_node.trim() !== "" && server.pve_node !== server.node_name) {
    return server.pve_node;
  }
  try {
    const resCluster = await getNodeClusterVmsCached(node, { timeout: 6000 });
    const found = resCluster.ok ? resCluster.items.find(x => Number(x.vmid) === Number(server.vmid)) : null;
    if (found && found.node) {
      server.pve_node = found.node;
      try { db.prepare("UPDATE servers SET pve_node=? WHERE id=?").run(found.node, server.id); } catch (_) {}
      return found.node;
    }
  } catch {}

  try {
    const nodesList = await pve(node, "GET", "/nodes", undefined, { timeout: 6000 });
    if (Array.isArray(nodesList)) {
      for (const n of nodesList) {
        try {
          await pve(node, "GET", `/nodes/${encodeURIComponent(n.node)}/${server.type}/${server.vmid}/status/current`, undefined, { timeout: 5000 });
          server.pve_node = n.node;
          try { db.prepare("UPDATE servers SET pve_node=? WHERE id=?").run(n.node, server.id); } catch (_) {}
          return n.node;
        } catch {}
      }
    }
  } catch {}

  return server.pve_node || server.node_name;
}

const DEFAULT_SITE_LOGO = "https://i.imgur.com/G93UzrB.png";

const defaultSettings = {
  site_name: "ALPM",
  site_description: "Next-Generation Proxmox VE VPS Cloud Management Platform",
  site_icon: DEFAULT_SITE_LOGO,
  site_favicon: DEFAULT_SITE_LOGO,
  og_image: "",
  seo_description: "ALPM Proxmox VE Virtual Machine & Container Management Panel",
  allow_registration: "0",
  site_bg_type: "none",
  site_bg_url: "",
  site_bg_opacity: "55",
  site_bg_blur: "0"
};

function getSettings() {
  try {
    const rows = db.prepare("SELECT key, value FROM settings").all();
    const res = { ...defaultSettings };
    for (const r of rows) {
      res[r.key] = r.value;
    }
    res.site_icon_url = res.site_icon || "";
    res.site_favicon_url = res.site_favicon || "";
    res.og_image_url = res.og_image || "";
    res.allow_registration = res.allow_registration !== undefined ? String(res.allow_registration) : "0";
    res.site_bg_type = res.site_bg_type || "none";
    res.site_bg_url = res.site_bg_url || "";
    res.site_bg_opacity = res.site_bg_opacity !== undefined ? String(res.site_bg_opacity) : "55";
    res.site_bg_blur = res.site_bg_blur !== undefined ? String(res.site_bg_blur) : "0";
    return res;
  } catch {
    const def = { ...defaultSettings };
    def.site_icon_url = def.site_icon || "";
    def.site_favicon_url = def.site_favicon || "";
    def.og_image_url = def.og_image || "";
    def.allow_registration = def.allow_registration !== undefined ? String(def.allow_registration) : "0";
    return def;
  }
}

function setSetting(key, value) {
  db.prepare(`
    INSERT INTO settings(key, value, updated_at)
    VALUES(?, ?, CURRENT_TIMESTAMP)
    ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=CURRENT_TIMESTAMP
  `).run(key, String(value || ""));
}

function getPublicSettings() {
  const all = getSettings();
  const icon = all.site_icon !== undefined ? all.site_icon : DEFAULT_SITE_LOGO;
  const fav = all.site_favicon !== undefined ? all.site_favicon : (icon || DEFAULT_SITE_LOGO);
  return {
    site_name: all.site_name || "ALPM",
    site_description: all.site_description || "",
    seo_description: all.seo_description || "",
    site_icon: icon,
    site_icon_url: all.site_icon_url || icon,
    site_favicon: fav,
    site_favicon_url: all.site_favicon_url || fav,
    og_image: all.og_image || "",
    og_image_url: all.og_image_url || "",
    allow_registration: all.allow_registration || "0",
    site_bg_type: all.site_bg_type || "none",
    site_bg_url: all.site_bg_url || "",
    site_bg_opacity: all.site_bg_opacity || "55",
    site_bg_blur: all.site_bg_blur || "0"
  };
}

app.get("/api/settings", (req, res) => {
  res.json({ settings: getPublicSettings() });
});

app.get("/api/health", (req, res) => res.json({ ok: true, name: "Atyro VPS Panel API" }));

const SETUP_LOCK_FILE = path.join(path.dirname(DB_PATH), ".setup_completed");

function isSetupLocked() {
  try {
    const adminCount = db.prepare("SELECT COUNT(*) as count FROM users WHERE role = 'admin'").get().count;
    if (adminCount > 0) {
      try {
        if (!fs.existsSync(SETUP_LOCK_FILE)) {
          fs.writeFileSync(SETUP_LOCK_FILE, JSON.stringify({ completed_at: new Date().toISOString(), locked: true }));
        }
      } catch {}
      return true;
    }
    return false;
  } catch {}
  return fs.existsSync(SETUP_LOCK_FILE);
}

function saveAdminAccount(username, email, passwordHash) {
  if (isSetupLocked()) {
    const err = new Error("Administrator account is permanently locked. Web setup is disabled.");
    err.status = 403;
    throw err;
  }
  const existingUser1 = db.prepare("SELECT id, uuid FROM users WHERE id=1").get();
  if (existingUser1) {
    const userUuid = existingUser1.uuid || ("usr_" + crypto.randomUUID());
    db.prepare("UPDATE users SET username=?, email=?, password_hash=?, role='admin', active=1, uuid=? WHERE id=1")
      .run(username, email, passwordHash, userUuid);
  } else {
    const userUuid = "usr_" + crypto.randomUUID();
    db.prepare("INSERT INTO users(id, username, email, password_hash, role, active, uuid) VALUES(1, ?, ?, ?, 'admin', 1, ?)")
      .run(username, email, passwordHash, userUuid);
  }
  try {
    fs.writeFileSync(SETUP_LOCK_FILE, JSON.stringify({ completed_at: new Date().toISOString(), locked: true }));
  } catch {}
}

app.get("/api/setup/status", (req, res) => {
  const locked = isSetupLocked();
  res.json({
    needSetup: !locked,
    setup_completed: locked,
    admin_exists: locked
  });
});

app.post("/api/setup/admin", loginLimiter, async (req, res) => {
  try {
    if (isSetupLocked()) {
      return res.status(403).json({ error: "Access denied. Initial setup is permanently locked and cannot be re-run." });
    }
    const username = validateString(req.body.username, "Username", 80);
    const email = validateString(req.body.email, "Email", 120).toLowerCase();
    const password = validateString(req.body.password, "Password", 200);

    if (username.length < 3) return res.status(400).json({ error: "Username must be at least 3 characters." });
    if (password.length < 8) return res.status(400).json({ error: "Password must be at least 8 characters." });
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) return res.status(400).json({ error: "Please enter a valid email address." });

    const hash = await bcrypt.hash(password, 12);
    saveAdminAccount(username, email, hash);

    console.log(`[SETUP] Initial administrator account created via Web Setup: ${username} (${email})`);
    res.json({ ok: true, message: "Administrator account created successfully! Please sign in." });
  } catch (err) {
    const status = String(err.message || "").includes("UNIQUE") ? 409 : (err.status || 500);
    res.status(status).json({ error: err.message || "Failed to create administrator account." });
  }
});

app.post("/api/auth/login", loginLimiter, async (req, res, next) => {
  try {
    const username = validateString(req.body.username, "Username", 80);
    const password = validateString(req.body.password, "Password", 200);
    const row = db.prepare("SELECT * FROM users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE").get(username, username);
    if (!row || !row.active || typeof row.password_hash !== "string" || !row.password_hash.startsWith("$2") || !(await bcrypt.compare(password, row.password_hash))) {
      audit(row?.id || null, "login_failed", `Invalid login attempt for: ${username}`, req);
      return res.status(401).json({ error: "Invalid username or password." });
    }

    // CHECK IF DISCORD TWO-FACTOR AUTHENTICATION (2FA) IS ENABLED
    const is2faActive = Boolean(row.two_factor_enabled && (row.discord_id || db.prepare("SELECT id FROM user_identities WHERE user_id=? AND provider='discord'").get(row.id)));
    if (is2faActive) {
      let discordId = row.discord_id;
      let discordUsername = row.discord_username || "";

      if (!discordId) {
        const ident = db.prepare("SELECT provider_user_id, provider_username, provider_avatar FROM user_identities WHERE user_id=? AND provider='discord'").get(row.id);
        if (ident) {
          discordId = ident.provider_user_id;
          discordUsername = ident.provider_username;
          db.prepare("UPDATE users SET discord_id=?, discord_username=?, discord_avatar=? WHERE id=?")
            .run(discordId, discordUsername, ident.provider_avatar || "", row.id);
        }
      }

      if (discordId) {
        const clientIp = String(req.ip || req.socket?.remoteAddress || "").trim();
        const otpCode = discord2fa.generateOtpCode();
        const otpHash = discord2fa.hashOtpCode(otpCode);
        const challengeToken = crypto.randomUUID();
        const expiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString().replace("T", " ").slice(0, 19);
        const resendAvailableAt = new Date(Date.now() + 60 * 1000).toISOString().replace("T", " ").slice(0, 19);

        // Clear any previous active login challenges for this user
        db.prepare("DELETE FROM two_factor_challenges WHERE user_id=? AND purpose='login'").run(row.id);

        db.prepare(`
          INSERT INTO two_factor_challenges (challenge_token, user_id, purpose, otp_hash, expires_at, attempts, resend_available_at, metadata)
          VALUES (?, ?, 'login', ?, ?, 0, ?, ?)
        `).run(challengeToken, row.id, otpHash, expiresAt, resendAvailableAt, JSON.stringify({ ip: clientIp, userAgent: req.get("user-agent") }));

        // Send OTP via Discord DM
        let delivery;
        try {
          delivery = await discord2fa.sendDiscordOtp(discordId, otpCode, {
            purpose: "login",
            username: row.username,
            ip: clientIp
          });
        } catch (deliveryErr) {
          console.error("[2FA] Discord OTP send failed:", deliveryErr.message);
          return res.status(502).json({
            error: deliveryErr.message || "Failed to deliver 2FA verification code to Discord.",
            discordError: true
          });
        }

        audit(row.id, "2fa.challenge_issued", `Discord 2FA challenge generated for user ${row.username} (IP: ${clientIp})`, req);

        const maskedDiscord = discordId.length > 4 ? `••••••••${discordId.slice(-4)}` : discordId;
        return res.json({
          requires2FA: true,
          challengeToken,
          maskedDiscord,
          discordUsername: discordUsername || "Discord",
          expiresIn: 300,
          resendCooldown: 60
        });
      }
    }

    // Direct Login (2FA not enabled)
    req.session.regenerate((err) => {
      if (err) return next(err);
      req.session.user = { id: row.id, sv: Number(row.session_version || 1) };
      req.session.csrf = crypto.randomBytes(32).toString("hex");
      audit(row.id, "login", "Successful login", req);
      res.json({ user: safeUser(row), csrfToken: req.session.csrf });
    });
  } catch (e) { next(e); }
});

app.post("/api/auth/register", loginLimiter, async (req, res, next) => {
  try {
    const s = getSettings();
    const allowReg = s.allow_registration === "1" || s.allow_registration === true || s.allow_registration === "true";
    if (!allowReg) {
      return res.status(403).json({ error: "Public registration is currently disabled by administrator." });
    }

    const username = validateString(req.body.username, "Username", 32).trim();
    const email = validateString(req.body.email, "Email", 120).trim().toLowerCase();
    const password = validateString(req.body.password, "Password", 200);

    // Block reserved and admin-impersonating names
    const reservedNames = ["admin", "administrator", "root", "system", "moderator", "superuser", "owner"];
    if (reservedNames.includes(username.toLowerCase())) {
      return res.status(400).json({ error: "This username is reserved and cannot be registered." });
    }

    if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username)) {
      return res.status(400).json({ error: "Username must be 3–32 characters (letters, numbers, . _ -)." });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: "Please enter a valid email address." });
    }
    if (password.length < 8) {
      return res.status(400).json({ error: "Password must be at least 8 characters long." });
    }

    const existingUser = db.prepare("SELECT id FROM users WHERE username=? COLLATE NOCASE").get(username);
    if (existingUser) {
      return res.status(409).json({ error: "Username is already taken. Please choose another." });
    }

    const existingEmail = db.prepare("SELECT id FROM users WHERE email=? COLLATE NOCASE").get(email);
    if (existingEmail) {
      return res.status(409).json({ error: "Email address is already in use by another account." });
    }

    const hash = await bcrypt.hash(password, 12);
    const userUuid = "usr_" + crypto.randomUUID();
    // Role is strictly hardcoded to 'user'. Any role parameter in req.body is completely ignored.
    const result = db.prepare("INSERT INTO users(username, email, password_hash, role, active, uuid) VALUES(?, ?, ?, 'user', 1, ?)").run(username, email, hash, userUuid);
    const newUser = db.prepare("SELECT * FROM users WHERE id=?").get(result.lastInsertRowid);

    audit(newUser.id, "user_register", `Public user self-registration: ${username} (${email})`, req);

    req.session.regenerate((err) => {
      if (err) return next(err);
      req.session.user = { id: newUser.id, sv: Number(newUser.session_version || 1) };
      req.session.csrf = crypto.randomBytes(32).toString("hex");
      res.status(201).json({ ok: true, user: safeUser(newUser), csrfToken: req.session.csrf });
    });
  } catch (e) {
    if (String(e.message).includes("UNIQUE")) e.status = 409;
    next(e);
  }
});
app.get("/api/auth/me", requireAuth, (req, res) => {
  if (req.session && !req.session.csrf) req.session.csrf = crypto.randomBytes(32).toString("hex");
  res.json({
    user: safeUser(req.user),
    csrfToken: req.session ? req.session.csrf : null,
    auth_type: req.apiKey ? "api_key" : "session",
    api_key: req.apiKey ? {
      id: req.apiKey.id,
      name: req.apiKey.name,
      prefix: req.apiKey.key_prefix,
      scopes: req.apiKey.scopes,
      rate_limit: req.apiKey.rate_limit,
      request_count: req.apiKey.request_count
    } : null
  });
});
app.get("/api/me", requireAuth, (req, res) => {
  res.json({
    user: safeUser(req.user),
    auth_type: req.apiKey ? "api_key" : "session",
    api_key: req.apiKey ? {
      id: req.apiKey.id,
      name: req.apiKey.name,
      prefix: req.apiKey.key_prefix,
      scopes: req.apiKey.scopes,
      rate_limit: req.apiKey.rate_limit,
      request_count: req.apiKey.request_count
    } : null
  });
});
app.post("/api/auth/logout", requireAuth, csrf, (req, res) => {
  audit(req.user.id, "logout", "User logged out", req);
  req.session.destroy(() => res.clearCookie("atyro.sid").json({ ok: true }));
});

// ==========================================
// DISCORD TWO-FACTOR AUTHENTICATION (2FA) API
// ==========================================

// Verify 2FA code (OTP or single-use Backup Code) during login
app.post("/api/auth/2fa/verify", twoFactorLimiter, async (req, res, next) => {
  try {
    const challengeToken = String(req.body.challengeToken || "").trim();
    const code = String(req.body.code || "").trim();
    const isBackupCode = Boolean(req.body.isBackupCode);

    if (!challengeToken) return res.status(400).json({ error: "Missing verification challenge token." });
    if (!code) return res.status(400).json({ error: "Verification code is required." });

    const challenge = db.prepare(`
      SELECT * FROM two_factor_challenges
      WHERE challenge_token = ? AND purpose = 'login' AND expires_at > CURRENT_TIMESTAMP
    `).get(challengeToken);

    if (!challenge) {
      return res.status(400).json({ error: "Verification session has expired or is invalid. Please sign in again." });
    }

    if (challenge.attempts >= 5) {
      db.prepare("DELETE FROM two_factor_challenges WHERE id = ?").run(challenge.id);
      audit(challenge.user_id, "2fa.rate_limited", "2FA challenge locked due to excessive failed attempts", req);
      return res.status(429).json({ error: "Too many failed attempts. Verification session terminated for security. Please sign in again." });
    }

    const user = db.prepare("SELECT * FROM users WHERE id = ?").get(challenge.user_id);
    if (!user || !user.active) {
      db.prepare("DELETE FROM two_factor_challenges WHERE id = ?").run(challenge.id);
      return res.status(401).json({ error: "User account unavailable." });
    }

    let isValid = false;
    let usedBackupCode = false;

    if (isBackupCode) {
      let storedBackupCodes = [];
      try {
        storedBackupCodes = JSON.parse(user.two_factor_backup_codes || "[]");
      } catch {}
      const backupResult = discord2fa.verifyAndConsumeBackupCode(code, storedBackupCodes, user.uuid);
      if (backupResult.valid) {
        isValid = true;
        usedBackupCode = true;
        // Update user's remaining backup codes (consumed single-use code)
        db.prepare("UPDATE users SET two_factor_backup_codes = ? WHERE id = ?")
          .run(JSON.stringify(backupResult.remainingCodes), user.id);
      }
    } else {
      isValid = discord2fa.verifyOtpCode(code, challenge.otp_hash);
    }

    if (!isValid) {
      db.prepare("UPDATE two_factor_challenges SET attempts = attempts + 1 WHERE id = ?").run(challenge.id);
      const remainingAttempts = Math.max(0, 4 - challenge.attempts);
      audit(user.id, "2fa.code_invalid", `Invalid 2FA code entered (${remainingAttempts} attempts remaining)`, req);
      return res.status(400).json({
        error: isBackupCode ? "Invalid backup recovery code." : `Invalid verification code. (${remainingAttempts} attempts remaining)`
      });
    }

    // Code is valid! Delete challenge immediately (single use!)
    db.prepare("DELETE FROM two_factor_challenges WHERE id = ?").run(challenge.id);

    if (challenge.purpose === "login") {
      req.session.regenerate((err) => {
        if (err) return next(err);
        req.session.user = { id: user.id, sv: Number(user.session_version || 1) };
        req.session.csrf = crypto.randomBytes(32).toString("hex");
        audit(user.id, usedBackupCode ? "2fa.backup_code_login" : "2fa.login_success", `Successful 2FA sign in${usedBackupCode ? ' using backup recovery code' : ''}`, req);
        res.json({
          ok: true,
          user: safeUser(user),
          csrfToken: req.session.csrf,
          usedBackupCode
        });
      });
    } else {
      res.json({ ok: true, message: "Verification successful." });
    }
  } catch (e) { next(e); }
});

// Resend 2FA OTP to Discord via Bot DM (enforces 60s cooldown)
app.post("/api/auth/2fa/resend", twoFactorLimiter, async (req, res, next) => {
  try {
    const challengeToken = String(req.body.challengeToken || "").trim();
    if (!challengeToken) return res.status(400).json({ error: "Missing challenge token." });

    const challenge = db.prepare("SELECT * FROM two_factor_challenges WHERE challenge_token = ?").get(challengeToken);
    if (!challenge) {
      return res.status(400).json({ error: "Verification session expired. Please sign in again." });
    }

    // Check resend cooldown
    const now = new Date();
    const resendAvail = new Date(challenge.resend_available_at.replace(" ", "T") + "Z");
    if (now < resendAvail) {
      const waitSec = Math.ceil((resendAvail.getTime() - now.getTime()) / 1000);
      return res.status(429).json({ error: `Please wait ${waitSec} seconds before requesting a new code.`, waitSeconds: waitSec });
    }

    const user = db.prepare("SELECT * FROM users WHERE id = ?").get(challenge.user_id);
    if (!user || !user.active) return res.status(400).json({ error: "User account unavailable." });

    let discordId = user.discord_id;
    if (!discordId) {
      const ident = db.prepare("SELECT provider_user_id FROM user_identities WHERE user_id=? AND provider='discord'").get(user.id);
      discordId = ident?.provider_user_id;
    }
    if (!discordId) {
      return res.status(400).json({ error: "No Discord account linked to this user." });
    }

    const clientIp = (req.headers["x-forwarded-for"]?.split(",")[0] || req.ip || req.socket.remoteAddress || "").trim();
    const newOtp = discord2fa.generateOtpCode();
    const newHash = discord2fa.hashOtpCode(newOtp);
    const newExpiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString().replace("T", " ").slice(0, 19);
    const newResendAt = new Date(Date.now() + 60 * 1000).toISOString().replace("T", " ").slice(0, 19);

    db.prepare(`
      UPDATE two_factor_challenges
      SET otp_hash = ?, expires_at = ?, resend_available_at = ?, attempts = 0
      WHERE id = ?
    `).run(newHash, newExpiresAt, newResendAt, challenge.id);

    const delivery = await discord2fa.sendDiscordOtp(discordId, newOtp, {
      purpose: challenge.purpose,
      username: user.username,
      ip: clientIp
    });

    audit(user.id, "2fa.code_resent", `Resent 2FA code to Discord for ${user.username}`, req);

    res.json({
      ok: true,
      message: "A new 6-digit verification code has been delivered to your Discord DM.",
      resendCooldown: 60,
      expiresIn: 300
    });
  } catch (e) { next(e); }
});

// Start 2FA Setup: sends test verification code to user's Discord DM
app.post("/api/auth/2fa/setup/start", requireAuth, async (req, res, next) => {
  try {
    const user = db.prepare("SELECT * FROM users WHERE id = ?").get(req.user.id);
    let discordId = user.discord_id;
    let discordUsername = user.discord_username || "";

    if (!discordId) {
      const ident = db.prepare("SELECT provider_user_id, provider_username, provider_avatar FROM user_identities WHERE user_id=? AND provider='discord'").get(user.id);
      if (ident) {
        discordId = ident.provider_user_id;
        discordUsername = ident.provider_username;
        db.prepare("UPDATE users SET discord_id=?, discord_username=?, discord_avatar=? WHERE id=?")
          .run(discordId, discordUsername, ident.provider_avatar || "", user.id);
      }
    }

    if (!discordId) {
      return res.status(400).json({ error: "Please link your Discord account first before setting up Two-Factor Authentication." });
    }

    const clientIp = (req.headers["x-forwarded-for"]?.split(",")[0] || req.ip || req.socket.remoteAddress || "").trim();
    const otpCode = discord2fa.generateOtpCode();
    const otpHash = discord2fa.hashOtpCode(otpCode);
    const challengeToken = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString().replace("T", " ").slice(0, 19);
    const resendAvailableAt = new Date(Date.now() + 60 * 1000).toISOString().replace("T", " ").slice(0, 19);

    db.prepare("DELETE FROM two_factor_challenges WHERE user_id=? AND purpose='setup_2fa'").run(user.id);

    db.prepare(`
      INSERT INTO two_factor_challenges (challenge_token, user_id, purpose, otp_hash, expires_at, attempts, resend_available_at, metadata)
      VALUES (?, ?, 'setup_2fa', ?, ?, 0, ?, ?)
    `).run(challengeToken, user.id, otpHash, expiresAt, resendAvailableAt, JSON.stringify({ ip: clientIp }));

    const delivery = await discord2fa.sendDiscordOtp(discordId, otpCode, {
      purpose: "setup_2fa",
      username: user.username,
      ip: clientIp
    });

    const maskedDiscord = discordId.length > 4 ? `••••••••${discordId.slice(-4)}` : discordId;
    res.json({
      ok: true,
      challengeToken,
      maskedDiscord,
      discordUsername: discordUsername || "Discord",
      expiresIn: 300
    });
  } catch (e) { next(e); }
});

// Confirm 2FA Setup: verifies test code, activates 2FA, generates 10 single-use backup recovery codes
app.post("/api/auth/2fa/setup/confirm", requireAuth, async (req, res, next) => {
  try {
    const challengeToken = String(req.body.challengeToken || "").trim();
    const code = String(req.body.code || "").trim();

    if (!challengeToken || !code) {
      return res.status(400).json({ error: "Challenge token and 6-digit code are required." });
    }

    const challenge = db.prepare(`
      SELECT * FROM two_factor_challenges
      WHERE challenge_token = ? AND user_id = ? AND purpose = 'setup_2fa' AND expires_at > CURRENT_TIMESTAMP
    `).get(challengeToken, req.user.id);

    if (!challenge) {
      return res.status(400).json({ error: "Verification code expired or invalid. Please try again." });
    }

    const isValid = discord2fa.verifyOtpCode(code, challenge.otp_hash);
    if (!isValid) {
      return res.status(400).json({ error: "Invalid verification code. Please check your Discord DM and re-enter." });
    }

    // Delete setup challenge
    db.prepare("DELETE FROM two_factor_challenges WHERE id = ?").run(challenge.id);

    // Generate 10 cryptographically random backup recovery codes
    const rawBackupCodes = discord2fa.generateBackupCodes(10);
    const hashedCodes = rawBackupCodes.map(c => discord2fa.hashBackupCode(c, req.user.uuid));

    // Enable 2FA on user account
    db.prepare(`
      UPDATE users
      SET two_factor_enabled = 1, two_factor_backup_codes = ?
      WHERE id = ?
    `).run(JSON.stringify(hashedCodes), req.user.id);

    audit(req.user.id, "2fa.enabled", "Two-Factor Authentication successfully enabled via Discord", req);

    res.json({
      ok: true,
      message: "Discord Two-Factor Authentication is now actively protecting your account!",
      backupCodes: rawBackupCodes
    });
  } catch (e) { next(e); }
});

// Disable 2FA (requires current password for security)
app.post("/api/auth/2fa/disable", requireAuth, async (req, res, next) => {
  try {
    const password = String(req.body.password || "").trim();
    if (!password) return res.status(400).json({ error: "Current password is required to disable Two-Factor Authentication." });

    const user = db.prepare("SELECT * FROM users WHERE id = ?").get(req.user.id);
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(400).json({ error: "Incorrect password. 2FA was not disabled." });
    }

    db.prepare(`
      UPDATE users
      SET two_factor_enabled = 0, two_factor_backup_codes = '[]'
      WHERE id = ?
    `).run(user.id);

    db.prepare("DELETE FROM two_factor_challenges WHERE user_id = ?").run(user.id);

    audit(user.id, "2fa.disabled", "Two-Factor Authentication disabled by user", req);

    res.json({ ok: true, message: "Two-Factor Authentication has been successfully disabled." });
  } catch (e) { next(e); }
});

// Regenerate Backup Recovery Codes (requires current password)
app.post("/api/auth/2fa/backup-codes/regenerate", requireAuth, async (req, res, next) => {
  try {
    const password = String(req.body.password || "").trim();
    if (!password) return res.status(400).json({ error: "Current password is required to regenerate backup recovery codes." });

    const user = db.prepare("SELECT * FROM users WHERE id = ?").get(req.user.id);
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(400).json({ error: "Incorrect password." });
    }

    if (!user.two_factor_enabled) {
      return res.status(400).json({ error: "Two-Factor Authentication is not enabled for this account." });
    }

    const rawBackupCodes = discord2fa.generateBackupCodes(10);
    const hashedCodes = rawBackupCodes.map(c => discord2fa.hashBackupCode(c, user.uuid));

    db.prepare("UPDATE users SET two_factor_backup_codes = ? WHERE id = ?")
      .run(JSON.stringify(hashedCodes), user.id);

    audit(user.id, "2fa.backup_codes_regenerated", "Regenerated 10 new 2FA backup recovery codes", req);

    res.json({
      ok: true,
      backupCodes: rawBackupCodes,
      message: "10 new backup recovery codes generated. All previous backup codes are now invalidated."
    });
  } catch (e) { next(e); }
});

// Request Password Reset via Discord 2FA OTP
app.post("/api/auth/forgot-password/request", passwordResetLimiter, async (req, res, next) => {
  try {
    const identifier = validateString(req.body.identifier || req.body.username || req.body.email, "Username or Email", 120);
    const user = db.prepare("SELECT * FROM users WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE").get(identifier, identifier);

    if (!user || !user.active) {
      // Generic response to prevent account enumeration
      return res.json({
        ok: true,
        message: "If an active account exists with linked Discord, a verification code has been sent."
      });
    }

    let discordId = user.discord_id;
    let discordUsername = user.discord_username;
    if (!discordId) {
      const ident = db.prepare("SELECT provider_user_id, provider_username FROM user_identities WHERE user_id=? AND provider='discord'").get(user.id);
      if (ident) {
        discordId = ident.provider_user_id;
        discordUsername = ident.provider_username;
        db.prepare("UPDATE users SET discord_id=?, discord_username=? WHERE id=?").run(discordId, discordUsername, user.id);
      }
    }

    if (!discordId) {
      return res.status(400).json({
        error: "This account does not have a linked Discord account for password recovery. Please contact a system administrator."
      });
    }

    const clientIp = (req.headers["x-forwarded-for"]?.split(",")[0] || req.ip || req.socket.remoteAddress || "").trim();
    const otpCode = discord2fa.generateOtpCode();
    const otpHash = discord2fa.hashOtpCode(otpCode);
    const challengeToken = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString().replace("T", " ").slice(0, 19);
    const resendAvailableAt = new Date(Date.now() + 60 * 1000).toISOString().replace("T", " ").slice(0, 19);

    db.prepare("DELETE FROM two_factor_challenges WHERE user_id=? AND purpose='forgot_password'").run(user.id);

    db.prepare(`
      INSERT INTO two_factor_challenges (challenge_token, user_id, purpose, otp_hash, expires_at, attempts, resend_available_at, metadata)
      VALUES (?, ?, 'forgot_password', ?, ?, 0, ?, ?)
    `).run(challengeToken, user.id, otpHash, expiresAt, resendAvailableAt, JSON.stringify({ ip: clientIp }));

    const delivery = await discord2fa.sendDiscordOtp(discordId, otpCode, {
      purpose: "forgot_password",
      username: user.username,
      ip: clientIp
    });

    audit(user.id, "auth.forgot_password_requested", `Password reset code sent to Discord for @${user.username} (IP: ${clientIp})`, req);

    const maskedDiscord = discordId.length > 4 ? `••••••••${discordId.slice(-4)}` : discordId;
    res.json({
      ok: true,
      requiresOtp: true,
      challengeToken,
      maskedDiscord,
      discordUsername: discordUsername || "Discord",
      expiresIn: 300,
      resendCooldown: 60
    });
  } catch (e) { next(e); }
});

// Verify Discord 2FA Reset OTP and Apply New Password
app.post("/api/auth/forgot-password/verify-reset", passwordResetLimiter, async (req, res, next) => {
  try {
    const challengeToken = String(req.body.challengeToken || "").trim();
    const code = String(req.body.code || "").trim();
    const newPassword = validateString(req.body.newPassword, "New Password", 200);

    if (!challengeToken) return res.status(400).json({ error: "Missing challenge token." });
    if (!code) return res.status(400).json({ error: "Verification code is required." });
    if (newPassword.length < 8) return res.status(400).json({ error: "New password must be at least 8 characters long." });

    const challenge = db.prepare(`
      SELECT * FROM two_factor_challenges
      WHERE challenge_token = ? AND purpose = 'forgot_password' AND expires_at > CURRENT_TIMESTAMP
    `).get(challengeToken);

    if (!challenge) {
      return res.status(400).json({ error: "Verification code expired or invalid. Please request a new reset code." });
    }

    if (challenge.attempts >= 5) {
      db.prepare("DELETE FROM two_factor_challenges WHERE id = ?").run(challenge.id);
      audit(challenge.user_id, "auth.password_reset_locked", "Password reset session locked due to excessive failed attempts", req);
      return res.status(429).json({ error: "Too many failed attempts. Please request a new password reset." });
    }

    const isValid = discord2fa.verifyOtpCode(code, challenge.otp_hash);
    if (!isValid) {
      db.prepare("UPDATE two_factor_challenges SET attempts = attempts + 1 WHERE id = ?").run(challenge.id);
      const remaining = Math.max(0, 4 - challenge.attempts);
      return res.status(400).json({ error: `Invalid verification code. (${remaining} attempts remaining)` });
    }

    // Hash new password with bcrypt & invalidate all existing sessions
    const hash = await bcrypt.hash(newPassword, 12);
    db.prepare("UPDATE users SET password_hash = ?, session_version = COALESCE(session_version, 1) + 1 WHERE id = ?").run(hash, challenge.user_id);
    db.prepare("DELETE FROM two_factor_challenges WHERE id = ?").run(challenge.id);

    audit(challenge.user_id, "auth.password_reset_discord_2fa", "Password reset successfully via Discord 2FA verification", req);

    res.json({
      ok: true,
      message: "Your password has been successfully reset! You can now sign in with your new password."
    });
  } catch (e) { next(e); }
});

// Get Discord OAuth2 Link Authorization URL
app.get("/api/auth/discord/connect", requireAuth, async (req, res, next) => {
  try {
    const nonce = crypto.randomBytes(24).toString("hex");
    const userId = req.user.id;
    const expiresAt = Date.now() + 15 * 60 * 1000; // 15-minute TTL
    const payload = `${nonce}:${userId}:${expiresAt}`;
    const signature = crypto.createHmac("sha256", SESSION_SECRET).update(payload).digest("hex");
    const fullState = `${payload}:${signature}`;

    // Clean up expired states and persist state to database table
    try {
      db.prepare("DELETE FROM oauth_states WHERE expires_at < ?").run(Date.now());
      db.prepare(`
        INSERT OR REPLACE INTO oauth_states (state, user_id, provider, expires_at)
        VALUES (?, ?, 'discord', ?)
      `).run(fullState, userId, expiresAt);
    } catch (dbErr) {
      console.warn("[Discord OAuth2] Warning storing oauth state in DB:", dbErr.message);
    }

    req.session.discordOAuthState = fullState;

    // Explicitly persist session to SQLite store before returning response
    await new Promise((resolve, reject) => {
      req.session.save((err) => (err ? reject(err) : resolve()));
    });

    const url = discord2fa.getDiscordOAuthUrl(fullState);
    res.json({ ok: true, url });
  } catch (e) { next(e); }
});

// Discord OAuth2 Redirect Callback Handler
app.get("/api/auth/discord/callback", async (req, res, next) => {
  try {
    // If Discord returned an error query param (e.g. user denied consent: ?error=access_denied)
    if (req.query.error) {
      const errReason = req.query.error_description || req.query.error;
      console.warn("[Discord OAuth2 Callback] Discord authorization returned error:", errReason);
      return res.redirect("/#profile?discord_error=" + encodeURIComponent(errReason));
    }

    const code = String(req.query.code || "").trim();
    let state = String(req.query.state || "").trim();

    if (!code) {
      return res.redirect("/#profile?discord_error=missing_code");
    }
    if (!state) {
      return res.redirect("/#profile?discord_error=invalid_oauth_state");
    }

    if (state.includes("%")) {
      try { state = decodeURIComponent(state); } catch (_) {}
    }

    let isValid = false;
    let targetUserId = null;

    // 1. Verify against database oauth_states table
    try {
      const dbEntry = db.prepare("SELECT * FROM oauth_states WHERE state = ? AND provider = 'discord'").get(state);
      if (dbEntry) {
        if (dbEntry.expires_at > Date.now()) {
          // Cryptographic HMAC signature verification
          const parts = state.split(":");
          if (parts.length === 4) {
            const [nonce, uidStr, expStr, sig] = parts;
            const expectedSig = crypto.createHmac("sha256", SESSION_SECRET).update(`${nonce}:${uidStr}:${expStr}`).digest("hex");
            if (sig.length === expectedSig.length && crypto.timingSafeEqual(Buffer.from(sig, "utf8"), Buffer.from(expectedSig, "utf8"))) {
              isValid = true;
              targetUserId = dbEntry.user_id;
            }
          } else {
            isValid = true;
            targetUserId = dbEntry.user_id;
          }
        }
        db.prepare("DELETE FROM oauth_states WHERE state = ?").run(state); // Single-use consumption
      }
    } catch (e) {
      console.warn("[Discord OAuth2 Callback] DB check error:", e.message);
    }

    // 2. Check session-stored state and ALWAYS delete session state to prevent replay
    if (req.session?.discordOAuthState) {
      if (!isValid && req.session.discordOAuthState === state) {
        isValid = true;
        if (!targetUserId && req.session.user?.id) {
          targetUserId = req.session.user.id;
        }
      }
      delete req.session.discordOAuthState;
    }

    if (!isValid || !targetUserId) {
      console.warn("[Discord OAuth2 Callback] State validation failed. Received state:", state);
      return res.redirect("/#profile?discord_error=invalid_oauth_state");
    }

    // Check session user: if session was dropped due to cross-site navigation, restore session safely
    if (!req.session?.user?.id) {
      const userRecord = db.prepare("SELECT id, username, role, active, session_version FROM users WHERE id = ?").get(targetUserId);
      if (!userRecord || !userRecord.active) {
        return res.redirect("/#profile?discord_error=account_unavailable");
      }
      await new Promise((resolve, reject) => req.session.regenerate((err) => err ? reject(err) : resolve()));
      req.session.user = { id: userRecord.id, sv: Number(userRecord.session_version || 1) };
      req.session.csrf = crypto.randomBytes(32).toString("hex");
    } else if (req.session.user.id !== targetUserId) {
      audit(req.session.user.id, "identity.discord_mismatch_blocked", `Blocked Discord OAuth link: session user #${req.session.user.id} does not match state user #${targetUserId}`, req);
      return res.redirect("/#profile?discord_error=user_mismatch");
    }

    // Exchange OAuth2 code for Discord user profile
    const profile = await discord2fa.exchangeDiscordCode(code);

    // Prevent duplicate account linking to different panel users
    const existing = db.prepare(`
      SELECT ui.user_id, u.username
      FROM user_identities ui
      JOIN users u ON ui.user_id = u.id
      WHERE ui.provider = 'discord' AND ui.provider_user_id = ?
    `).get(profile.id);

    if (existing && existing.user_id !== targetUserId) {
      audit(targetUserId, "identity.discord_link_blocked", `Blocked duplicate linking attempt for Discord ID ${profile.id} (already owned by @${existing.username})`, req);
      return res.redirect("/#profile?discord_error=already_linked");
    }

    const clientIp = (req.headers["x-forwarded-for"]?.split(",")[0] || req.ip || req.socket.remoteAddress || "").trim();

    // Upsert into user_identities
    db.prepare("DELETE FROM user_identities WHERE user_id = ? AND provider = 'discord'").run(targetUserId);
    db.prepare(`
      INSERT INTO user_identities (user_id, provider, provider_user_id, provider_username, provider_email, provider_avatar, metadata, linked_by_ip)
      VALUES (?, 'discord', ?, ?, ?, ?, ?, ?)
    `).run(targetUserId, profile.id, profile.username, profile.email || "", profile.avatar || "", JSON.stringify({ linked_via: "oauth2" }), clientIp);

    // Update users table
    db.prepare(`
      UPDATE users
      SET discord_id = ?, discord_username = ?, discord_avatar = ?
      WHERE id = ?
    `).run(profile.id, profile.username, profile.avatar || "", targetUserId);

    // Refresh session user if active
    if (req.session?.user) {
      req.session.user.discord_id = profile.id;
      req.session.user.discord_username = profile.username;
      req.session.user.discord_avatar = profile.avatar || "";
    }

    await new Promise((resolve) => req.session.save(resolve));

    audit(targetUserId, "identity.discord_linked", `Linked Discord account @${profile.username} (${profile.id}) via OAuth2`, req);

    res.redirect("/#profile?discord_success=linked");
  } catch (err) {
    console.error("[Discord OAuth2 Callback Error]:", err.message);
    res.redirect("/#profile?discord_error=" + encodeURIComponent(err.message || "Failed to link Discord"));
  }
});

// Unlink Discord Account (protected against accidental lockout)
app.post("/api/auth/discord/unlink", requireAuth, (req, res, next) => {
  try {
    const user = db.prepare("SELECT * FROM users WHERE id = ?").get(req.user.id);
    if (user.two_factor_enabled) {
      return res.status(400).json({
        error: "Please disable Two-Factor Authentication before unlinking your Discord account to prevent account lockout."
      });
    }

    db.prepare("DELETE FROM user_identities WHERE user_id = ? AND provider = 'discord'").run(user.id);
    db.prepare("UPDATE users SET discord_id = NULL, discord_username = NULL, discord_avatar = NULL WHERE id = ?").run(user.id);

    audit(user.id, "identity.discord_unlinked", "Unlinked Discord account from profile", req);

    res.json({ ok: true, message: "Discord account successfully unlinked." });
  } catch (e) { next(e); }
});

// Live Discord Bot Status for Administrators
app.get("/api/admin/security/discord-bot-status", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const status = await discord2fa.getDiscordBotStatus();
    res.json({ ok: true, botStatus: status });
  } catch (e) { next(e); }
});

// Admin Reset 2FA for locked-out user
app.post("/api/admin/users/:id/2fa/reset", requireAuth, requireAdmin, (req, res, next) => {
  try {
    const targetId = Number(req.params.id);
    const target = db.prepare("SELECT * FROM users WHERE id = ?").get(targetId);
    if (!target) return res.status(404).json({ error: "User not found." });

    db.prepare("UPDATE users SET two_factor_enabled = 0, two_factor_backup_codes = '[]' WHERE id = ?").run(targetId);
    db.prepare("DELETE FROM two_factor_challenges WHERE user_id = ?").run(targetId);

    audit(req.user.id, "admin.2fa_reset", `Admin reset 2FA protection for user #${target.id} (${target.username})`, req);

    res.json({
      ok: true,
      message: `Two-Factor Authentication for ${target.username} has been reset successfully.`
    });
  } catch (e) { next(e); }
});

// Profile Management Endpoints
app.get("/api/user/profile", requireAuth, async (req, res, next) => {
  try {
    const row = db.prepare("SELECT * FROM users WHERE id=?").get(req.user.id);
    if (!row) return res.status(404).json({ error: "User not found." });

    const serverCount = row.role === "admin"
      ? db.prepare("SELECT COUNT(*) AS count FROM servers").get().count
      : db.prepare("SELECT COUNT(*) AS count FROM servers WHERE user_id=?").get(req.user.id).count;

    const serverRows = row.role === "admin"
      ? db.prepare("SELECT s.id, s.name, s.vmid, s.type, s.pve_node, s.node_id, n.name AS node_name FROM servers s JOIN nodes n ON n.id=s.node_id ORDER BY s.id DESC LIMIT 30").all()
      : db.prepare("SELECT s.id, s.name, s.vmid, s.type, s.pve_node, s.node_id, n.name AS node_name FROM servers s JOIN nodes n ON n.id=s.node_id WHERE s.user_id=? ORDER BY s.id DESC").all(req.user.id);

    // Query live cluster resources in parallel to get exact status for all assigned servers
    const nodeIds = [...new Set(serverRows.map(s => s.node_id))];
    const pveVmMap = new Map();

    await Promise.allSettled(nodeIds.map(async (nId) => {
      try {
        const node = getNode(nId);
        if (node && node.enabled) {
          const clusterRes = await getNodeClusterVmsCached(node, { timeout: 5500 });
          if (clusterRes.ok) {
            for (const item of clusterRes.items) {
              const st = item.status || "stopped";
              pveVmMap.set(`${nId}_${Number(item.vmid)}`, st);
            }
          }
        }
      } catch (_) {}
    }));

    const servers = serverRows.map(s => {
      const liveStatus = pveVmMap.get(`${s.node_id}_${Number(s.vmid)}`) || "unknown";
      return {
        id: s.id,
        name: s.name,
        vmid: s.vmid,
        type: s.type,
        node: s.pve_node || s.node_name || "Proxmox",
        status: liveStatus
      };
    });

    let identities = [];
    try {
      identities = db.prepare(`
        SELECT id, provider, provider_user_id, provider_username, provider_email, provider_avatar, metadata, linked_at
        FROM user_identities
        WHERE user_id = ?
        ORDER BY id ASC
      `).all(req.user.id);
    } catch {}

    let backupCodesCount = 0;
    try {
      backupCodesCount = JSON.parse(row.two_factor_backup_codes || "[]").length;
    } catch {}

    res.json({
      user: {
        ...safeUser(row),
        two_factor_backup_codes_count: backupCodesCount
      },
      identities,
      stats: {
        serverCount,
        servers
      }
    });
  } catch (err) {
    next(err);
  }
});

app.patch("/api/user/profile", requireAuth, async (req, res, next) => {
  try {
    const user = db.prepare("SELECT * FROM users WHERE id=?").get(req.user.id);
    if (!user) return res.status(404).json({ error: "User not found." });

    // Explicit Privilege Escalation Prevention: Block attempts to tamper with role/status
    if (req.body.role !== undefined || req.body.active !== undefined || req.body.id !== undefined || req.body.uuid !== undefined) {
      audit(req.user.id, "security.privilege_escalation_blocked", `Blocked unauthorized role/permission escalation attempt on user #${req.user.id}`, req);
      return res.status(403).json({ error: "Permission denied: Account role and administrative flags cannot be altered." });
    }

    const updates = [];
    const params = [];

    // 1. Username
    if (req.body.username !== undefined && req.body.username.trim() !== user.username) {
      const username = validateString(req.body.username, "Username", 32);
      if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username)) {
        return res.status(400).json({ error: "Username must be 3–32 characters (letters, numbers, . _ -)." });
      }
      const existing = db.prepare("SELECT id FROM users WHERE username=? COLLATE NOCASE AND id!=?").get(username, user.id);
      if (existing) {
        return res.status(409).json({ error: "This username is already taken by another account." });
      }
      updates.push("username=?");
      params.push(username);
    }

    // 2. Email
    if (req.body.email !== undefined && req.body.email.trim().toLowerCase() !== user.email.toLowerCase()) {
      const email = validateString(req.body.email, "Email", 120).toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return res.status(400).json({ error: "Please enter a valid email address." });
      }
      const existing = db.prepare("SELECT id FROM users WHERE email=? COLLATE NOCASE AND id!=?").get(email, user.id);
      if (existing) {
        return res.status(409).json({ error: "This email is already in use by another account." });
      }
      updates.push("email=?");
      params.push(email);
    }

    // 3. Avatar URL
    if (req.body.avatar_url !== undefined) {
      const avatarUrl = String(req.body.avatar_url || "").trim().slice(0, 2000);
      if (avatarUrl && !avatarUrl.startsWith("/uploads/") && !avatarUrl.startsWith("http://") && !avatarUrl.startsWith("https://")) {
        return res.status(400).json({ error: "Avatar URL must be a valid HTTP or HTTPS link, or an uploaded image." });
      }
      updates.push("avatar_url=?");
      params.push(avatarUrl);
    }

    // 4. Password Change
    if (req.body.new_password) {
      const currentPassword = req.body.current_password;
      if (!currentPassword) {
        return res.status(400).json({ error: "Current password is required to change your password." });
      }
      const isMatch = await bcrypt.compare(currentPassword, user.password_hash);
      if (!isMatch) {
        return res.status(400).json({ error: "Incorrect current password. Please try again." });
      }
      const newPassword = validateString(req.body.new_password, "New password", 200);
      if (newPassword.length < 8) {
        return res.status(400).json({ error: "New password must be at least 8 characters." });
      }
      const newHash = await bcrypt.hash(newPassword, 12);
      const nextSv = Number(user.session_version || 1) + 1;
      updates.push("password_hash=?", "session_version=?");
      params.push(newHash, nextSv);
      if (req.session?.user) req.session.user.sv = nextSv;
    }

    if (updates.length > 0) {
      params.push(user.id);
      db.prepare(`UPDATE users SET ${updates.join(", ")} WHERE id=?`).run(...params);
    }

    audit(user.id, "profile_update", "Updated personal profile information", req);

    const updated = db.prepare("SELECT * FROM users WHERE id=?").get(user.id);
    res.json({ ok: true, user: safeUser(updated), message: "Profile updated successfully!" });
  } catch (e) {
    next(e);
  }
});

app.post("/api/user/avatar/upload", requireAuth, (req, res) => {
  try {
    const rawData = req.body.data || req.body.fileData;
    if (!rawData || typeof rawData !== "string" || !rawData.startsWith("data:image/")) {
      return res.status(400).json({ error: "Invalid image format. Please upload a valid PNG, JPG, WEBP, or SVG image." });
    }

    const matches = rawData.match(/^data:image\/([a-zA-Z0-9+.-]+);base64,(.+)$/);
    if (!matches) {
      return res.status(400).json({ error: "Invalid base64 image data." });
    }

    let ext = matches[1].toLowerCase();
    if (ext === "svg+xml") ext = "svg";
    if (ext === "jpeg") ext = "jpg";
    const allowedExts = ["png", "jpg", "jpeg", "webp", "svg"];
    if (!allowedExts.includes(ext)) {
      return res.status(400).json({ error: "Unsupported image format. Allowed: PNG, JPG, WEBP, SVG." });
    }

    const buffer = Buffer.from(matches[2], "base64");
    if (buffer.length > 5 * 1024 * 1024) {
      return res.status(400).json({ error: "Image file exceeds maximum 5MB size limit." });
    }
    const imgErr = validateUploadedImageBuffer(ext, buffer);
    if (imgErr) {
      if (imgErr.includes("Security violation")) audit(req.user.id, "security.unsafe_upload_blocked", `Blocked unsafe avatar upload (${ext})`, req);
      return res.status(400).json({ error: imgErr });
    }

    const avatarDir = path.join(UPLOADS_DIR, "avatars");
    if (!fs.existsSync(avatarDir)) fs.mkdirSync(avatarDir, { recursive: true });

    const outFilename = `avatar-${req.user.id}-${Date.now()}.${ext}`;
    const outPath = path.join(avatarDir, outFilename);
    fs.writeFileSync(outPath, buffer);

    const publicUrl = `/uploads/avatars/${outFilename}`;
    db.prepare("UPDATE users SET avatar_url=? WHERE id=?").run(publicUrl, req.user.id);

    audit(req.user.id, "avatar_upload", `Updated avatar image (${outFilename})`, req);
    res.json({ ok: true, url: publicUrl, message: "Avatar uploaded successfully!" });
  } catch (err) {
    res.status(500).json({ error: err.message || "Failed to process avatar upload." });
  }
});

function normalizePveMachine(val) {
  const m = String(val || "").trim().toLowerCase();
  if (!m) return "";
  if (m === "i440fx" || m === "pc") return "pc";
  if (m === "q35") return "q35";
  return String(val).trim();
}

async function fetchProxmoxNodeCapabilities(node, pveNode) {
  const standardCpus = [
    { name: "host", desc: "host (Host CPU passthrough - Maximum performance & AES-NI)" },
    { name: "x86-64-v2-AES", desc: "x86-64-v2-AES (Recommended for cluster migration)" },
    { name: "x86-64-v3", desc: "x86-64-v3 (AVX, AVX2, modern instructions)" },
    { name: "x86-64-v4", desc: "x86-64-v4 (AVX-512 modern instructions)" },
    { name: "kvm64", desc: "kvm64 (Proxmox standard universal compatibility)" },
    { name: "qemu64", desc: "qemu64 (QEMU default)" },
    { name: "max", desc: "max (All features supported by host)" }
  ];
  const [cpuRes, machRes, netRes] = await Promise.allSettled([
    pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/capabilities/qemu/cpu`, undefined, { timeout: 4000 }),
    pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/capabilities/qemu/machines`, undefined, { timeout: 4000 }),
    pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/network`, undefined, { timeout: 4000 })
  ]);

  const cpuModels = [...standardCpus];
  if (cpuRes.status === "fulfilled" && Array.isArray(cpuRes.value)) {
    for (const p of cpuRes.value) {
      if (p?.name && !cpuModels.some(c => c.name === p.name)) {
        cpuModels.push({ name: p.name, desc: `${p.name}${p.vendor ? ` (${p.vendor})` : ""}` });
      }
    }
  }

  const machineTypes = [
    { id: "q35", label: "q35 (Modern PCIe Architecture)" },
    { id: "pc", label: "pc / i440fx (Legacy Intel PC Architecture)" }
  ];
  if (machRes.status === "fulfilled" && Array.isArray(machRes.value)) {
    for (const m of machRes.value) {
      if (m?.id && !machineTypes.some(x => x.id === m.id)) {
        machineTypes.push({ id: m.id, label: `${m.id}${m.type ? ` (${m.type})` : ""}` });
      }
    }
  }

  let bridges = [];
  if (netRes.status === "fulfilled" && Array.isArray(netRes.value)) {
    bridges = netRes.value
      .filter(x => x.type === "bridge" || x.type === "OVSBridge" || String(x.iface).startsWith("vmbr"))
      .map(x => ({
        iface: x.iface,
        cidr: x.cidr || (x.address ? `${x.address}/${x.netmask || "24"}` : ""),
        address: x.address || "",
        gateway: x.gateway || "",
        ports: x.bridge_ports || "",
        active: x.active === 1 || x.active === true || x.exists === 1,
        comment: x.comments || x.comment || ""
      }));
  }
  if (!bridges.length) {
    bridges = [{ iface: "vmbr0", cidr: "", gateway: "", ports: "", active: true, comment: "" }];
  }
  bridges.sort((a, b) => {
    if (a.gateway && !b.gateway) return -1;
    if (!a.gateway && b.gateway) return 1;
    return a.iface.localeCompare(b.iface);
  });

  return { cpuModels, machineTypes, bridges };
}

function detectOsSlugFromText(txt = "") {
  const s = String(txt || "").toLowerCase();
  if (!s) return "";
  if (/ubuntu/.test(s)) return "ubuntu";
  if (/debian/.test(s)) return "debian";
  if (/rocky/.test(s)) return "rocky-linux";
  if (/alma/.test(s)) return "almalinux";
  if (/centos/.test(s)) return "centos";
  if (/fedora/.test(s)) return "fedora";
  if (/arch/.test(s)) return "arch-linux";
  if (/kali/.test(s)) return "kali-linux";
  if (/suse|opensuse/.test(s)) return "opensuse";
  if (/nixos/.test(s)) return "nixos";
  if (/gentoo/.test(s)) return "gentoo";
  if (/freebsd/.test(s)) return "freebsd";
  if (/win(11|10|8|7|2k|201|202|dows)/.test(s)) return "windows";
  return "";
}

function detectProvisionModeFromConfig(cfg = {}, type = "qemu") {
  if (type === "lxc") return "lxc";
  const entries = Object.entries(cfg || {});
  const hasCloudInit = Boolean(
    cfg?.ciuser || cfg?.ipconfig0 || cfg?.sshkeys ||
    entries.some(([k, v]) => /^(ide|sata|scsi|virtio)\d+$/i.test(k) && /cloudinit/i.test(String(v || "")))
  );
  if (hasCloudInit) return "cloud-init";
  const hasIso = entries.some(([k, v]) => /^(ide|sata|scsi)\d+$/i.test(k) && /media=cdrom/i.test(String(v || "")) && /\.iso/i.test(String(v || "")));
  if (hasIso) return "iso";
  return "";
}

function detectOsSlugFromConfig(cfg = {}, fallbackName = "") {
  const rawOs = String(cfg?.ostype || "").trim().toLowerCase();
  const diskHints = Object.entries(cfg || {})
    .filter(([k]) => /^(ide|sata|scsi|virtio)\d+$/i.test(k))
    .map(([, v]) => String(v || ""))
    .join(" ");
  const hints = [cfg?.tags, cfg?.cdrom, diskHints, cfg?.ciuser, cfg?.description, cfg?.notes, cfg?.name, fallbackName]
    .filter(Boolean).join(" ").toLowerCase();
  if (rawOs.startsWith("win") || rawOs.startsWith("w2k")) return "windows";
  const directMap = {
    ubuntu: "ubuntu",
    debian: "debian",
    centos: "centos",
    fedora: "fedora",
    archlinux: "arch-linux",
    opensuse: "opensuse",
    gentoo: "gentoo",
    nixos: "nixos",
    rocky: "rocky-linux",
    alma: "almalinux",
    freebsd: "freebsd"
  };
  if (directMap[rawOs]) return directMap[rawOs];
  const fromHints = detectOsSlugFromText(hints);
  if (fromHints) return fromHints;
  if (rawOs === "l26" || rawOs === "l24" || rawOs === "alpine" || rawOs === "devuan") return "linux";
  return "";
}

async function probeQemuAgentOs(node, pveNode, vmid) {
  try {
    const res = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/qemu/${Number(vmid)}/agent/get-osinfo`, undefined, { timeout: 1500 });
    const info = res?.result || res || {};
    const pretty = String(info["pretty-name"] || info.name || "").trim();
    const slug = detectOsSlugFromText([info.id, info["id-like"], info.name, info["pretty-name"]].filter(Boolean).join(" "));
    return { slug, label: pretty };
  } catch (_) {
    return { slug: "", label: "" };
  }
}

const serverOsProbeCache = new Map(); // serverId -> ts

app.get("/api/dashboard", requireAuth, async (req, res, next) => {
  try {
    const rows = req.user.role === "admin"
      ? db.prepare("SELECT s.*,u.username,n.name AS node_name,n.location AS node_location,n.country_code AS node_country FROM servers s JOIN users u ON u.id=s.user_id JOIN nodes n ON n.id=s.node_id ORDER BY s.id DESC").all()
      : db.prepare("SELECT s.*,n.name AS node_name,n.location AS node_location,n.country_code AS node_country FROM servers s JOIN nodes n ON n.id=s.node_id WHERE s.user_id=? ORDER BY s.id DESC").all(req.user.id);
    const counts = { total: rows.length, qemu: rows.filter(x => x.type === "qemu").length, lxc: rows.filter(x => x.type === "lxc").length };

    if (!rows.length) {
      return res.json({ counts, servers: [] });
    }

    // Batch 1 request per unique enabled node instead of N per-VM requests
    const nodeMap = new Map();
    const clusterVmByKey = new Map();
    const forbiddenNodes = new Set();
    const downNodes = new Set();
    const uniqueNodeIds = [...new Set(rows.map(r => r.node_id))];

    await Promise.allSettled(uniqueNodeIds.map(async (nId) => {
      let node;
      try {
        node = getNode(nId);
      } catch {
        downNodes.add(nId);
        return;
      }
      nodeMap.set(nId, node);
      const clusterRes = await getNodeClusterVmsCached(node, { timeout: 6000 });
      if (clusterRes.ok) {
        for (const item of clusterRes.items) {
          clusterVmByKey.set(`${nId}:${Number(item.vmid)}`, item);
        }
      } else if (clusterRes.forbidden) {
        forbiddenNodes.add(nId);
      } else {
        downNodes.add(nId);
      }
    }));

    const fallbackServers = [];
    for (const s of rows) {
      s.status = "unknown";
      s.uptime = 0;
      s.cpu = 0;
      s.mem = 0;
      s.maxmem = 0;
      const vmItem = clusterVmByKey.get(`${s.node_id}:${Number(s.vmid)}`);
      if (vmItem) {
        s.status = vmItem.status || "unknown";
        s.uptime = vmItem.uptime || 0;
        s.cpu = vmItem.cpu || 0;
        s.mem = vmItem.mem || 0;
        s.maxmem = vmItem.maxmem || 0;
        if (vmItem.node && vmItem.node !== s.pve_node) {
          s.pve_node = vmItem.node;
          try { db.prepare("UPDATE servers SET pve_node=? WHERE id=?").run(vmItem.node, s.id); } catch (_) {}
        }
      } else if (!downNodes.has(s.node_id) && (forbiddenNodes.has(s.node_id) || nodeMap.has(s.node_id))) {
        fallbackServers.push(s);
      }
    }

    // Bounded-concurrency fallback ONLY for VMs omitted from cluster/resources (e.g. scoped API tokens)
    if (fallbackServers.length > 0 && fallbackServers.length <= 24) {
      await runWithConcurrency(fallbackServers, 6, async (s) => {
        try {
          const node = nodeMap.get(s.node_id);
          if (!node) return;
          await ensureServerPveNode(s, node);
          const st = await pve(node, "GET", serverEndpoint(s, "/status/current"), undefined, { timeout: 5000 });
          if (st && st.status) {
            s.status = st.status;
            s.uptime = st.uptime || 0;
            s.cpu = st.cpu || 0;
            s.mem = st.mem || 0;
            s.maxmem = st.maxmem || 0;
          }
        } catch {
          s.status = "unknown";
        }
      });
    }

    // Lazy-detect real OS & provision mode (Cloud-Init vs ISO) from Proxmox /config
    const nowProbe = Date.now();
    const missingOs = rows.filter(s => {
      if (downNodes.has(s.node_id) || !nodeMap.has(s.node_id)) return false;
      const lastProbe = serverOsProbeCache.get(s.id) || 0;
      if (nowProbe - lastProbe < 600000 && s.os_type) return false;
      return !s.os_type || (s.type === "qemu" && (s.os_type === "linux" || !s.provision_mode));
    }).slice(0, 12);
    if (missingOs.length > 0) {
      await runWithConcurrency(missingOs, 6, async (s) => {
        serverOsProbeCache.set(s.id, nowProbe);
        try {
          const node = nodeMap.get(s.node_id);
          if (!node) return;
          const cfg = await pve(node, "GET", serverEndpoint(s, "/config"), undefined, { timeout: 2500 });
          let detected = detectOsSlugFromConfig(cfg, s.name);
          const pMode = detectProvisionModeFromConfig(cfg, s.type);
          let agentLabel = "";
          if (s.type === "qemu" && s.status === "running" && (!detected || detected === "linux")) {
            const agentOs = await probeQemuAgentOs(node, s.pve_node, s.vmid);
            if (agentOs.slug) detected = agentOs.slug;
            if (agentOs.label) agentLabel = agentOs.label;
          }
          if (detected && (!s.os_type || s.os_type === "linux")) s.os_type = detected;
          if (pMode && !s.provision_mode) s.provision_mode = pMode;
          if (agentLabel && !s.os_label) s.os_label = agentLabel;
          if (s.os_type || s.provision_mode || s.os_label) {
            try { db.prepare("UPDATE servers SET os_type=?, provision_mode=?, os_label=COALESCE(NULLIF(?, ''), os_label) WHERE id=?").run(s.os_type || "", s.provision_mode || "", s.os_label || "", s.id); } catch (_) {}
          }
        } catch (_) {}
      });
    }

    const enrichedRows = rows.map(s => enrichServerExpiry(s));
    let recentActivity = [];
    try {
      recentActivity = db.prepare("SELECT action, details, created_at FROM audit_logs WHERE user_id=? ORDER BY id DESC LIMIT 8").all(req.user.id);
    } catch (_) {}
    res.json({ counts, servers: enrichedRows, recentActivity });
  } catch (e) { next(e); }
});

app.get("/api/servers/:id/status", requireAuth, async (req, res, next) => {
  try {
    const s = ownedServer(req, Number(req.params.id));
    const node = getNode(s.node_id);
    await ensureServerPveNode(s, node);
    const status = await pve(node, "GET", serverEndpoint(s, "/status/current"));
    const enriched = enrichServerExpiry(s);
    res.json({
      status,
      node_location: s.node_location || "",
      node_country: s.node_country || "",
      os_type: s.os_type || "",
      provision_mode: s.provision_mode || "",
      is_suspended: Boolean(s.is_suspended),
      suspended_at: s.suspended_at || null,
      suspend_reason: s.suspend_reason || null,
      expires_at: enriched.expires_at,
      duration_days: enriched.duration_days,
      is_expired: enriched.is_expired,
      days_left: enriched.days_left,
      expiry_status: enriched.expiry_status
    });
  } catch (e) { next(e); }
});
const SAFE_SUMMARY_CONFIG_KEYS = new Set([
  "cores", "sockets", "cpu", "machine", "numa", "memory", "balloon", "swap",
  "ostype", "scsihw", "rootfs", "boot", "net0", "ipconfig0", "ciuser", "smbios1"
]);

function scrubServerConfigSecrets(config = {}) {
  const clean = { ...(config || {}) };
  for (const key of Object.keys(clean)) {
    if (/pass|secret|token|sshkeys/i.test(key)) delete clean[key];
  }
  return clean;
}

app.get("/api/servers/:id/config", requireAuth, async (req, res, next) => {
  try {
    const s = ownedServer(req, Number(req.params.id));
    const node = getNode(s.node_id);
    await ensureServerPveNode(s, node);
    const config = scrubServerConfigSecrets(await pve(node, "GET", serverEndpoint(s, "/config")));
    let detectedOs = detectOsSlugFromConfig(config, s.name);
    const detectedMode = detectProvisionModeFromConfig(config, s.type);
    let nextLabel = s.os_label || "";
    if (s.type === "qemu" && (!detectedOs || detectedOs === "linux" || !nextLabel)) {
      const agentOs = await probeQemuAgentOs(node, s.pve_node, s.vmid);
      if (agentOs.slug && (!detectedOs || detectedOs === "linux")) detectedOs = agentOs.slug;
      if (agentOs.label && !nextLabel) nextLabel = agentOs.label;
    }
    const nextOs = (detectedOs && (!s.os_type || s.os_type === "linux")) ? detectedOs : s.os_type;
    const nextMode = detectedMode || s.provision_mode || "";
    if (nextOs !== s.os_type || nextMode !== s.provision_mode || nextLabel !== (s.os_label || "")) {
      try { db.prepare("UPDATE servers SET os_type=?, provision_mode=?, os_label=? WHERE id=?").run(nextOs || "", nextMode, nextLabel || "", s.id); } catch (_) {}
    }
    if (req.user.role === "admin") {
      return res.json({ config, os_type: nextOs || "", os_label: nextLabel || "" });
    }
    const summary = {};
    for (const [k, v] of Object.entries(config)) {
      if (SAFE_SUMMARY_CONFIG_KEYS.has(k) || /^(?:scsi|sata|virtio|ide)\d+$/i.test(k)) {
        summary[k] = v;
      }
    }
    res.json({ config: summary, os_type: nextOs || "", os_label: nextLabel || "" });
  } catch (e) { next(e); }
});

app.get("/api/servers/:id/raw-config", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const s = ownedServer(req, Number(req.params.id));
    const node = getNode(s.node_id);
    await ensureServerPveNode(s, node);
    const config = scrubServerConfigSecrets(await pve(node, "GET", serverEndpoint(s, "/config")));
    res.json({ config });
  } catch (e) { next(e); }
});

const activeConsoleSessions = new Map();

function cleanConsoleSessions() {
  const now = Date.now();
  for (const [id, sess] of activeConsoleSessions.entries()) {
    if (now - sess.createdAt > 60000) {
      activeConsoleSessions.delete(id);
    }
  }
}

app.post("/api/servers/:id/termproxy", requireAuth, consoleRateLimiter, async (req, res, next) => {
  try {
    const s = ownedServer(req, Number(req.params.id));
    if (req.user.role !== "admin" && s.is_suspended) {
      return res.status(403).json({ error: "This virtual server is suspended by administration. Console access is disabled." });
    }
    const node = getNode(s.node_id);
    const pveNode = await ensureServerPveNode(s, node);

    let vmStatus = "unknown";
    try {
      const st = await pve(node, "GET", serverEndpoint(s, "/status/current"));
      vmStatus = st.status || "unknown";
    } catch {}

    const endpoint = `/nodes/${encodeURIComponent(pveNode)}/${s.type}/${s.vmid}/termproxy`;
    const pveData = await pve(node, "POST", endpoint);

    cleanConsoleSessions();

    const sessionId = crypto.randomBytes(24).toString("hex");
    activeConsoleSessions.set(sessionId, {
      server: s,
      node,
      pveNode,
      pveData,
      userId: req.user.id,
      userRole: req.user.role,
      createdAt: Date.now()
    });

    audit(req.user.id, "CONSOLE_OPEN", `Opened web console for ${s.type} #${s.vmid} (${s.name})`, req);

    res.json({
      ok: true,
      sessionId,
      name: s.name,
      vmid: s.vmid,
      type: s.type,
      pveNode,
      status: vmStatus
    });
  } catch (e) {
    next(e);
  }
});

// Active one-time VNC proxy sessions (cleaned automatically after 90s)
const activeVncSessions = new Map();

function cleanVncSessions() {
  const now = Date.now();
  for (const [id, sess] of activeVncSessions.entries()) {
    if (now - sess.createdAt > 90000) {
      activeVncSessions.delete(id);
    }
  }
}

app.post("/api/servers/:id/vncproxy", requireAuth, consoleRateLimiter, async (req, res, next) => {
  try {
    const s = ownedServer(req, Number(req.params.id));
    if (s.status === "suspended" && req.user.role !== "admin") {
      return res.status(403).json({ error: "VPS is suspended. Graphical VNC Console is disabled." });
    }
    const node = getNode(s.node_id);
    await ensureServerPveNode(s, node);
    const pveNode = s.pve_node || s.node_name;

    let vmStatus = "unknown";
    try {
      const curr = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/${s.type}/${s.vmid}/status/current`);
      vmStatus = curr?.status || "unknown";
    } catch (_) {}

    if (s.type === "qemu" && vmStatus === "stopped") {
      return res.status(400).json({ error: "Virtual machine is stopped. Please start the VPS first before opening Graphical VNC Console." });
    }

    const vncEndpoint = `/nodes/${encodeURIComponent(pveNode)}/${s.type}/${s.vmid}/vncproxy`;
    let pveData;
    if (s.type === "qemu") {
      try {
        pveData = await pve(node, "POST", vncEndpoint, { websocket: 1, "generate-password": 1 });
      } catch (err) {
        // Older Proxmox builds may reject generate-password; retry with plain websocket ticket
        if (!/generate-password|parameter/i.test(String(err?.message || ""))) throw err;
        pveData = await pve(node, "POST", vncEndpoint, { websocket: 1 });
      }
    } else {
      pveData = await pve(node, "POST", vncEndpoint, { websocket: 1 });
    }

    if (!pveData || !pveData.port || !pveData.ticket) {
      throw new Error("Proxmox did not return valid VNC proxy credentials.");
    }

    cleanVncSessions();
    const sessionId = crypto.randomBytes(24).toString("hex");
    activeVncSessions.set(sessionId, {
      server: s,
      node,
      pveNode,
      pveData,
      userId: req.user.id,
      userRole: req.user.role,
      createdAt: Date.now()
    });

    audit(req.user.id, "VNC_CONSOLE_OPEN", `Opened graphical VNC console for ${s.type} #${s.vmid} (${s.name})`, req);

    res.json({
      ok: true,
      sessionId,
      password: pveData.password || pveData.ticket,
      name: s.name,
      vmid: s.vmid,
      type: s.type,
      pveNode,
      status: vmStatus
    });
  } catch (e) {
    next(e);
  }
});
app.get("/api/servers/:id/rrd", requireAuth, async (req, res, next) => {
  try {
    const s = ownedServer(req, Number(req.params.id));
    const node = getNode(s.node_id);
    await ensureServerPveNode(s, node);
    const timeframe = ["hour", "day", "week", "month", "year"].includes(req.query.timeframe) ? req.query.timeframe : "hour";
    const pveNode = s.pve_node || s.node_name;
    const rrd = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/${s.type}/${s.vmid}/rrddata?timeframe=${timeframe}`);
    res.json({ rrd: Array.isArray(rrd) ? rrd : [] });
  } catch (e) {
    res.json({ rrd: [] });
  }
});
app.post("/api/servers/:id/action", requireAuth, async (req, res, next) => {
  try {
    const s = ownedServer(req, Number(req.params.id));
    if (req.user.role !== "admin" && s.is_suspended) {
      return res.status(403).json({ error: "This virtual server is suspended by administration. Actions are locked." });
    }
    const action = validateString(req.body.action, "Action", 30);
    const allowed = {
      start: ["POST", "/status/start"],
      stop: ["POST", "/status/stop"],
      shutdown: ["POST", "/status/shutdown"],
      reboot: ["POST", "/status/reboot"],
      reset: ["POST", "/status/reset"]
    };
    if (!allowed[action]) return res.status(400).json({ error: "Unsupported action." });
    const node = getNode(s.node_id);
    await ensureServerPveNode(s, node);
    const [method, suffix] = allowed[action];
    const task = await pve(node, method, serverEndpoint(s, suffix));
    audit(req.user.id, `server_${action}`, `${s.type}:${s.vmid}`, req);
    notifyVpsChanged(s.id, action);
    res.json({ ok: true, task });
  } catch (e) { next(e); }
});

// One-click Suspend VPS (Admin only or API Key with vps:write/*)
app.post("/api/servers/:id/suspend", requireAuth, async (req, res, next) => {
  try {
    if (req.user.role !== "admin") {
      return res.status(403).json({ error: "Administrator permission required to suspend virtual servers." });
    }
    const s = ownedServer(req, Number(req.params.id));
    const reason = (typeof req.body.reason === "string" && req.body.reason.trim()) ? req.body.reason.trim() : "Administrative suspension";

    // Power off the VM if running so it stops consuming CPU/RAM resources
    let poweredDown = false;
    try {
      const node = getNode(s.node_id);
      await ensureServerPveNode(s, node);
      const st = await pve(node, "GET", serverEndpoint(s, "/status/current"));
      if (st && st.status === "running") {
        await pve(node, "POST", serverEndpoint(s, "/status/stop"));
        poweredDown = true;
      }
    } catch (pveErr) {
      console.warn(`[Suspend Notice] Could not issue stop to Proxmox VM ${s.vmid}:`, pveErr.message);
    }

    db.prepare(`
      UPDATE servers
      SET is_suspended = 1,
          suspended_at = CURRENT_TIMESTAMP,
          suspend_reason = ?
      WHERE id = ?
    `).run(reason, s.id);

    audit(req.user.id, "server_suspend", `VPS #${s.id} (VMID ${s.vmid}) suspended. Reason: ${reason}. Powered off: ${poweredDown}`, req);
    notifyVpsChanged(s.id, "suspend");
    if (typeof io !== "undefined" && io) {
      emitToServerOwnerAndAdmins(s, "vps:suspended", { id: s.id, vmid: s.vmid, is_suspended: 1, reason });
    }

    res.json({
      ok: true,
      is_suspended: true,
      suspended: true,
      is_suspended_int: 1,
      powered_down: poweredDown,
      message: `VPS "${s.name}" (VMID ${s.vmid}) suspended successfully.${poweredDown ? " Virtual machine powered off." : ""}`
    });
  } catch (e) { next(e); }
});

// One-click Unsuspend VPS (Admin only or API Key with vps:write/*)
app.post("/api/servers/:id/unsuspend", requireAuth, async (req, res, next) => {
  try {
    if (req.user.role !== "admin") {
      return res.status(403).json({ error: "Administrator permission required to unsuspend virtual servers." });
    }
    const s = ownedServer(req, Number(req.params.id));

    db.prepare(`
      UPDATE servers
      SET is_suspended = 0,
          suspended_at = NULL,
          suspend_reason = ''
      WHERE id = ?
    `).run(s.id);

    audit(req.user.id, "server_unsuspend", `VPS #${s.id} (VMID ${s.vmid}) unsuspended. User access restored.`, req);
    notifyVpsChanged(s.id, "unsuspend");
    if (typeof io !== "undefined" && io) {
      emitToServerOwnerAndAdmins(s, "vps:unsuspended", { id: s.id, vmid: s.vmid, is_suspended: 0 });
    }

    res.json({
      ok: true,
      is_suspended: false,
      suspended: false,
      is_suspended_int: 0,
      message: `VPS "${s.name}" (VMID ${s.vmid}) unsuspended successfully. User access restored.`
    });
  } catch (e) { next(e); }
});

// One-click Toggle Suspend
app.post("/api/servers/:id/toggle-suspend", requireAuth, async (req, res, next) => {
  try {
    if (req.user.role !== "admin") {
      return res.status(403).json({ error: "Administrator permission required." });
    }
    const s = ownedServer(req, Number(req.params.id));
    const targetAction = s.is_suspended ? "unsuspend" : "suspend";
    const reason = (typeof req.body.reason === "string" && req.body.reason.trim()) ? req.body.reason.trim() : "Administrative toggle";

    let poweredDown = false;
    if (!s.is_suspended) {
      try {
        const node = getNode(s.node_id);
        await ensureServerPveNode(s, node);
        const st = await pve(node, "GET", serverEndpoint(s, "/status/current"));
        if (st && st.status === "running") {
          await pve(node, "POST", serverEndpoint(s, "/status/stop"));
          poweredDown = true;
        }
      } catch (err) {}

      db.prepare(`
        UPDATE servers
        SET is_suspended = 1,
            suspended_at = CURRENT_TIMESTAMP,
            suspend_reason = ?
        WHERE id = ?
      `).run(reason, s.id);
      audit(req.user.id, "server_suspend", `VPS #${s.id} (VMID ${s.vmid}) suspended via toggle.`, req);
      notifyVpsChanged(s.id, "suspend");
      if (typeof io !== "undefined" && io) {
        emitToServerOwnerAndAdmins(s, "vps:suspended", { id: s.id, vmid: s.vmid, is_suspended: 1, reason });
      }
      return res.json({
        ok: true,
        is_suspended: true,
        suspended: true,
        is_suspended_int: 1,
        powered_down: poweredDown,
        message: `VPS "${s.name}" suspended successfully.`
      });
    } else {
      db.prepare(`
        UPDATE servers
        SET is_suspended = 0,
            suspended_at = NULL,
            suspend_reason = ''
        WHERE id = ?
      `).run(s.id);
      audit(req.user.id, "server_unsuspend", `VPS #${s.id} (VMID ${s.vmid}) unsuspended via toggle.`, req);
      notifyVpsChanged(s.id, "unsuspend");
      if (typeof io !== "undefined" && io) {
        emitToServerOwnerAndAdmins(s, "vps:unsuspended", { id: s.id, vmid: s.vmid, is_suspended: 0 });
      }
      return res.json({
        ok: true,
        is_suspended: 0,
        message: `VPS "${s.name}" unsuspended successfully. User access restored.`
      });
    }
  } catch (e) { next(e); }
});

// One-click / Granular Renew VPS Endpoint: POST /api/servers/:id/renew
// Extends duration, recalculates expires_at, and automatically unsuspends if suspended
app.post("/api/servers/:id/renew", requireAuth, async (req, res, next) => {
  try {
    if (req.user.role !== "admin") {
      return res.status(403).json({ error: "Administrator permission required to renew virtual servers." });
    }
    const s = ownedServer(req, Number(req.params.id));
    const now = Date.now();
    let newExpiresAt = null;
    let daysAdded = 0;
    const isLifetime = req.body.lifetime === true || req.body.lifetime === "true";

    if (isLifetime) {
      newExpiresAt = null;
      daysAdded = 0;
    } else if (req.body.expires_at) {
      const explicitDate = new Date(req.body.expires_at);
      if (isNaN(explicitDate.getTime())) {
        return res.status(400).json({ error: "Invalid expires_at date provided." });
      }
      if (explicitDate.getTime() <= now) {
        return res.status(400).json({ error: "Expiration date must be set to a future date." });
      }
      newExpiresAt = explicitDate.toISOString();
      daysAdded = Math.max(1, Math.round((explicitDate.getTime() - now) / 86400000));
    } else {
      let days = Number(req.body.days || 0);
      if (!days && req.body.months) {
        days = Number(req.body.months) * 30;
      }
      if (!days || isNaN(days) || days <= 0) {
        return res.status(400).json({ error: "Please specify duration in days (e.g. 30), months, lifetime, or a valid future expires_at date." });
      }
      daysAdded = days;

      // If server currently has an active future expiration, extend from that future date!
      // Otherwise extend from now.
      let baseTime = now;
      if (s.expires_at) {
        const curExp = new Date(s.expires_at).getTime();
        if (!isNaN(curExp) && curExp > now) {
          baseTime = curExp;
        }
      }
      const expDate = new Date(baseTime + daysAdded * 86400000);
      newExpiresAt = expDate.toISOString();
    }

    const shouldUnsuspend = req.body.auto_unsuspend !== false && req.body.auto_unsuspend !== "false";
    let autoUnsuspended = false;

    let updateSql = `
      UPDATE servers
      SET expires_at = ?,
          duration_days = ?,
          expired_at = NULL,
          last_renewed_at = CURRENT_TIMESTAMP
    `;
    const params = [newExpiresAt, isLifetime ? 0 : daysAdded];

    if (shouldUnsuspend && s.is_suspended) {
      updateSql += `,
          is_suspended = 0,
          suspended_at = NULL,
          suspend_reason = ''
      `;
      autoUnsuspended = true;
    }

    updateSql += ` WHERE id = ?`;
    params.push(s.id);

    db.prepare(updateSql).run(...params);

    const renewalSummary = isLifetime
      ? "Set to Lifetime plan (no expiration)"
      : `Extended by ${daysAdded} days (New expiration: ${newExpiresAt})`;

    audit(req.user.id, "server_renew", `VPS #${s.id} (VMID ${s.vmid}) renewed. ${renewalSummary}.${autoUnsuspended ? " Auto-unsuspended and restored access." : ""}`, req);
    notifyVpsChanged(s.id, "renew");

    if (typeof io !== "undefined" && io) {
      emitToServerOwnerAndAdmins(s, "vps:renewed", {
        id: s.id,
        vmid: s.vmid,
        expires_at: newExpiresAt,
        days_added: daysAdded,
        is_lifetime: isLifetime,
        auto_unsuspended: autoUnsuspended
      });
      if (autoUnsuspended) {
        emitToServerOwnerAndAdmins(s, "vps:unsuspended", { id: s.id, vmid: s.vmid, is_suspended: 0 });
      }
    }

    const updated = db.prepare("SELECT * FROM servers WHERE id = ?").get(s.id);
    const enriched = enrichServerExpiry(updated);

    res.json({
      ok: true,
      message: `VPS "${s.name}" renewed successfully! ${isLifetime ? "Server has no expiration (Lifetime)." : `New expiration date: ${new Date(newExpiresAt).toLocaleString()}`}.${autoUnsuspended ? " Server was automatically unsuspended and restored." : ""}`,
      server: enriched,
      auto_unsuspended: autoUnsuspended,
      new_expires_at: newExpiresAt,
      days_added: daysAdded
    });
  } catch (e) { next(e); }
});

app.get("/api/servers/:id/clone/options", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const s = ownedServer(req, Number(req.params.id));
    const node = getNode(s.node_id);
    const pveNode = await ensureServerPveNode(s, node);

    let nextVmid = 100;
    try {
      const nid = await pve(node, "GET", "/cluster/nextid");
      if (nid) nextVmid = Number(nid);
    } catch {
      const maxRow = db.prepare("SELECT MAX(vmid) as max FROM servers WHERE node_id=?").get(node.id);
      nextVmid = (maxRow?.max || 100) + 1;
    }

    let storages = [];
    try {
      const stList = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/storage`);
      if (Array.isArray(stList)) {
        storages = stList.filter(x => x.active === 1).map(x => x.storage).filter(Boolean);
      }
    } catch {}

    const users = db.prepare("SELECT id, username, email, role FROM users WHERE active=1 ORDER BY username ASC").all();

    res.json({
      server: s,
      nextVmid,
      storages,
      users,
      pveNode
    });
  } catch (e) { next(e); }
});

app.post("/api/servers/:id/clone", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const s = ownedServer(req, Number(req.params.id));
    const node = getNode(s.node_id);
    const pveNode = await ensureServerPveNode(s, node);

    const name = validateString(req.body.name, "Clone name", 80);
    const newVmid = Number(req.body.newVmid);
    if (!newVmid || newVmid < 100) {
      return res.status(400).json({ error: "Invalid new VMID (must be >= 100)." });
    }
    const fullClone = req.body.full !== false && req.body.full !== 0 && req.body.full !== "0";
    const targetUserId = req.body.userId ? Number(req.body.userId) : req.user.id;
    const targetStorage = req.body.storage ? String(req.body.storage).trim() : undefined;

    const dbExisting = db.prepare("SELECT id FROM servers WHERE node_id = ? AND vmid = ?").get(s.node_id, newVmid);
    if (dbExisting) {
      return res.status(409).json({ error: `VMID ${newVmid} is already registered in panel for this node.` });
    }

    let upid;
    if (s.type === "qemu") {
      const cloneParams = {
        newid: newVmid,
        name: name,
        full: fullClone ? 1 : 0
      };
      if (targetStorage) cloneParams.storage = targetStorage;
      upid = await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/qemu/${s.vmid}/clone`, cloneParams);
    } else {
      const cloneParams = {
        newid: newVmid,
        hostname: name,
        full: fullClone ? 1 : 0
      };
      if (targetStorage) cloneParams.storage = targetStorage;
      upid = await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/lxc/${s.vmid}/clone`, cloneParams);
    }

    if (upid) {
      await waitForPveTask(node, pveNode, upid, 240);
    }

    const ins = db.prepare(
      "INSERT INTO servers (user_id, node_id, vmid, type, pve_node, name, os_type, provision_mode) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    ).run(targetUserId, s.node_id, newVmid, s.type, pveNode, name, s.os_type || "", s.provision_mode || "");

    audit(req.user.id, "server_clone", `Cloned ${s.type}:${s.vmid} to new ${s.type}:${newVmid} (${name})`, req);

    res.status(201).json({
      ok: true,
      id: ins.lastInsertRowid,
      vmid: newVmid,
      name,
      type: s.type,
      message: `Virtual server cloned successfully as "${name}" (VMID ${newVmid})!`
    });
  } catch (e) {
    if (String(e.message).includes("UNIQUE")) e.status = 409;
    next(e);
  }
});

async function waitForPveTask(node, pveNode, upid, maxWaitSec = 90, throwOnTimeout = false) {
  if (!upid || typeof upid !== "string" || !upid.startsWith("UPID:")) return null;
  const encUpid = encodeURIComponent(upid);
  const start = Date.now();
  while ((Date.now() - start) < maxWaitSec * 1000) {
    await new Promise(r => setTimeout(r, 1500));
    try {
      const res = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/tasks/${encUpid}/status`);
      if (res && res.status === "stopped") {
        if (res.exitstatus && res.exitstatus !== "OK") {
          if (typeof res.exitstatus === "string" && res.exitstatus.startsWith("WARNINGS:")) {
            console.warn(`[Proxmox Task Notice] Task ${upid} completed with non-fatal warnings: ${res.exitstatus}`);
            return res;
          }
          throw new Error(`Proxmox task failed: ${res.exitstatus}`);
        }
        return res;
      }
    } catch (err) {
      if (err.message && err.message.includes("Proxmox task failed")) throw err;
    }
  }
  if (throwOnTimeout) {
    throw new Error(`Proxmox task ${upid} timed out after ${maxWaitSec}s and may still be holding a lock.`);
  }
  return null;
}

/**
 * Ensures an LXC container template is downloaded and available on the Proxmox VE node.
 * If the template is an official appliance that is not yet downloaded, it triggers an
 * automated download via Proxmox aplinfo API and waits for completion.
 */
async function ensureLxcTemplateDownloaded(node, pveNode, rawTemplate, defaultStorage = "local", forceDownload = false) {
  if (!rawTemplate || typeof rawTemplate !== "string") {
    throw new Error("Invalid OS template name specified.");
  }

  // 1. Determine storage and filename
  let storage = defaultStorage || "local";
  let filename = rawTemplate.trim();

  if (filename.includes(":")) {
    const parts = filename.split(":");
    storage = parts[0];
    filename = parts[1].replace(/^vztmpl\//, "");
  } else if (filename.includes("/")) {
    filename = filename.split("/").pop();
  }

  // 2. Validate/discover a storage that supports 'vztmpl'
  try {
    const sList = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/storage`);
    if (Array.isArray(sList)) {
      const supportsVz = sList.some(s => s.storage === storage && s.content && s.content.includes("vztmpl"));
      if (!supportsVz) {
        const validVzStorage = sList.find(s => s.active !== 0 && s.enabled !== 0 && s.content && s.content.includes("vztmpl"));
        if (validVzStorage) {
          storage = validVzStorage.storage;
        }
      }
    }
  } catch (err) {
    console.warn("[LXC Template Warning] Failed to inspect storages:", err.message);
  }

  const expectedVolid = `${storage}:vztmpl/${filename}`;

  // 3. Check if already downloaded on this storage (unless forceDownload requested)
  if (!forceDownload) {
    try {
      const contents = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/storage/${encodeURIComponent(storage)}/content?content=vztmpl`);
      if (Array.isArray(contents)) {
        const exists = contents.find(c => c.volid === expectedVolid || c.volid?.endsWith("/" + filename));
        if (exists) {
          console.log(`[LXC Template] "${filename}" already exists on storage "${storage}" (${exists.volid}). Ready to use.`);
          return exists.volid;
        }
      }
    } catch (checkErr) {
      console.warn("[LXC Template Check Notice]:", checkErr.message);
    }
  }

  // 4. Also check if it already exists on any other vztmpl storage on the node
  if (!forceDownload) {
    try {
      const sList = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/storage`);
      if (Array.isArray(sList)) {
        for (const s of sList) {
          if (s.storage !== storage && s.content && s.content.includes("vztmpl")) {
            try {
              const otherContents = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/storage/${encodeURIComponent(s.storage)}/content?content=vztmpl`);
              if (Array.isArray(otherContents)) {
                const found = otherContents.find(c => c.volid?.endsWith("/" + filename));
                if (found) {
                  console.log(`[LXC Template] "${filename}" found on alternative storage "${s.storage}" (${found.volid}). Ready to use.`);
                  return found.volid;
                }
              }
            } catch {}
          }
        }
      }
    } catch {}
  }

  // 5. Template is not downloaded yet — find exact template name in Proxmox aplinfo
  console.log(`[LXC Template] "${filename}" is not downloaded on node '${pveNode}'. Initiating download to storage '${storage}'...`);
  let templateToDownload = filename;
  try {
    const aplList = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/aplinfo`);
    if (Array.isArray(aplList)) {
      const match = aplList.find(a =>
        a.template === filename ||
        a.template?.endsWith("/" + filename) ||
        a.package === filename ||
        (a.package && filename.includes(a.package))
      );
      if (match && match.template) {
        templateToDownload = match.template;
      }
    }
  } catch (aplErr) {
    console.warn("[LXC Template Notice] Could not query aplinfo list:", aplErr.message);
  }

  // 6. Trigger download task in Proxmox VE
  try {
    const dlTask = await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/aplinfo`, {
      storage,
      template: templateToDownload
    });
    console.log(`[LXC Template] Download task submitted for "${templateToDownload}": ${dlTask}. Waiting for completion...`);
    await waitForPveTask(node, pveNode, dlTask, 300);
    console.log(`[LXC Template] Successfully downloaded "${templateToDownload}" to ${expectedVolid}.`);
  } catch (dlErr) {
    // If download task returned an error or warning, check if file exists anyway
    try {
      const contentsAfter = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/storage/${encodeURIComponent(storage)}/content?content=vztmpl`);
      if (Array.isArray(contentsAfter) && contentsAfter.some(c => c.volid === expectedVolid || c.volid?.endsWith("/" + filename))) {
        return expectedVolid;
      }
    } catch {}

    if (dlErr.message && (dlErr.message.includes("Datastore.AllocateTemplate") || dlErr.message.includes("Permission check failed"))) {
      const permErr = new Error(
        `Proxmox permission required: Datastore.AllocateTemplate on storage '${storage}'. ` +
        `The OS template "${filename}" is not yet downloaded on node '${pveNode}'. ` +
        `To allow automatic OS template downloads, please go to Proxmox VE (Datacenter -> Permissions) and grant role 'PVEDatastoreAdmin' or 'Administrator' to API token '${node.token_id}' on path '/storage' (or remove the '/storage' override so it inherits Administrator from '/'). ` +
        `Alternatively, download "${filename}" once directly in Proxmox VE under '${pveNode}' -> '${storage}' -> 'CT Templates' -> 'Templates'.`
      );
      permErr.status = 403;
      throw permErr;
    }

    const customErr = new Error(`Failed to download LXC OS template "${filename}" to storage "${storage}": ${dlErr.message}`);
    customErr.status = 400;
    throw customErr;
  }

  return expectedVolid;
}

app.get("/api/servers/:id/reinstall/options", requireAuth, async (req, res, next) => {
  try {
    const s = ownedServer(req, Number(req.params.id));
    const node = getNode(s.node_id);
    const pveNode = await ensureServerPveNode(s, node);

    let templates = [];
    let datastorePermissionRequired = false;
    let canDownloadTemplate = false;

    try {
      const perms = await pve(node, "GET", "/access/permissions");
      const storagePerms = perms?.["/storage"] || perms?.["/"] || {};
      if (req.user.role === "admin" && !storagePerms["Datastore.AllocateSpace"] && !storagePerms["Administrator"]) {
        datastorePermissionRequired = true;
      }
      canDownloadTemplate = Boolean(storagePerms["Datastore.AllocateTemplate"] || storagePerms["Administrator"]);
    } catch {}

    // 1. Fetch Panel VM Templates from SQLite for this node and server type
    try {
      const panelTmpls = db.prepare("SELECT * FROM vm_templates WHERE (node_id=? OR node_id IS NULL) AND type=? ORDER BY id ASC").all(s.node_id, s.type);
      for (const pt of panelTmpls) {
        templates.push({
          id: `panel_${pt.id}`,
          panelTemplateId: pt.id,
          vmid: pt.type === "qemu" ? Number(pt.template_source) : null,
          name: `[Template] ${pt.name}`,
          template: pt.template_source,
          type: pt.type,
          node: pveNode,
          isLocal: true,
          isPanelTemplate: true
        });
      }
    } catch (dbErr) {
      console.warn("Could not query panel templates:", dbErr.message);
    }

    // 2. Fetch live Proxmox templates
    if (s.type === "qemu") {
      try {
        const allVms = await pve(node, "GET", "/cluster/resources?type=vm");
        if (Array.isArray(allVms)) {
          allVms
            .filter(v => v.template === 1 && v.type === "qemu")
            .forEach(v => {
              if (!templates.some(t => Number(t.vmid) === Number(v.vmid) || t.id === String(v.vmid))) {
                templates.push({
                  id: String(v.vmid),
                  vmid: v.vmid,
                  name: `[Proxmox VM ${v.vmid}] ${v.name || `Template ${v.vmid}`}`,
                  type: "qemu",
                  node: v.node || pveNode,
                  disk: v.maxdisk || 0,
                  isLocal: true
                });
              }
            });
        }
      } catch (err) {
        console.warn("Could not query cluster templates:", err.message);
      }
    } else if (s.type === "lxc") {
      try {
        const vzList = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/storage`);
        if (Array.isArray(vzList)) {
          for (const st of vzList) {
            if (st.content && st.content.includes("vztmpl")) {
              try {
                const tmpls = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/storage/${encodeURIComponent(st.storage)}/content?content=vztmpl`);
                if (Array.isArray(tmpls)) {
                  for (const t of tmpls) {
                    if (t.volid && !templates.some(ex => ex.template === t.volid || ex.id === t.volid)) {
                      const cleanName = t.volid.split("/").pop();
                      templates.push({
                        id: t.volid,
                        package: cleanName,
                        name: `[Local Storage] ${cleanName}`,
                        template: t.volid,
                        type: "lxc",
                        isLocal: true
                      });
                    }
                  }
                }
              } catch {}
            }
          }
        }
      } catch {}

      // Only query un-downloaded aplinfo if token has permission to download
      if (canDownloadTemplate) {
        try {
          const apl = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/aplinfo`);
          if (Array.isArray(apl)) {
            const popular = apl.filter(x => 
              /ubuntu|debian|alpine|almalinux|rocky|centos|archlinux/i.test(x.package) &&
              (x.architecture === "amd64" || !x.architecture)
            );
            for (const x of popular) {
              if (!templates.some(t => t.id === x.template || t.template === x.template || t.name.includes(x.package))) {
                templates.push({
                  id: x.template,
                  package: x.package,
                  name: x.headline || x.package,
                  template: x.template,
                  type: "lxc",
                  isLocal: false
                });
              }
            }
          }
        } catch (err) {
          console.warn("Could not query aplinfo:", err.message);
        }
      }
    }

    res.json({
      ok: true,
      server: {
        id: s.id,
        vmid: s.vmid,
        name: s.name,
        type: s.type,
        node_name: s.node_name,
        pve_node: pveNode
      },
      templates,
      datastorePermissionRequired
    });
  } catch (e) { next(e); }
});

/**
 * Checks whether a Proxmox API error is transient due to VM/CT locking or busy state.
 */
function isPveLockOrBusyError(err) {
  const msg = String(err?.message || err || "").toLowerCase();
  return (
    msg.includes("can't lock") ||
    msg.includes("is locked") ||
    msg.includes("lock timeout") ||
    msg.includes("got timeout") ||
    msg.includes("try again") ||
    msg.includes("ebusy") ||
    msg.includes("temporarily unavailable") ||
    msg.includes("too many requests") ||
    msg.includes("(429)")
  );
}

/**
 * Retries a Proxmox operation on transient lock/busy errors with backoff.
 */
async function pveRetryOnLock(fn, maxAttempts = 5, baseDelayMs = 1500) {
  let lastErr;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      if (attempt >= maxAttempts || !isPveLockOrBusyError(err)) {
        throw err;
      }
      await new Promise(r => setTimeout(r, baseDelayMs * attempt));
    }
  }
  throw lastErr;
}

/**
 * Parses a Proxmox disk string or size value (e.g. "local-lvm:vm-105-disk-0,size=50G", "8.5G", "32768M")
 * into exact bytes, GiB, and a Proxmox-compatible resize target string.
 */
function parsePveSizeSpec(val) {
  if (val == null) return null;
  const raw = String(val).trim();
  if (!raw) return null;

  const embedded = raw.match(/(?:^|,)size=([0-9]+(?:\.[0-9]+)?)([GMKT]?)(?:,|$)/i);
  const standalone = embedded ? null : raw.match(/^([0-9]+(?:\.[0-9]+)?)([GMKT]?)$/i);
  const m = embedded || standalone;
  if (!m) return null;

  const num = parseFloat(m[1]);
  if (!Number.isFinite(num) || num <= 0) return null;

  const unit = (m[2] || (num >= 1048576 && !embedded ? "B" : "G")).toUpperCase();
  const multipliers = {
    B: 1,
    K: 1024,
    M: 1024 * 1024,
    G: 1024 * 1024 * 1024,
    T: 1024 * 1024 * 1024 * 1024
  };
  const bytes = Math.round(num * (multipliers[unit] || multipliers.G));
  const gib = bytes / multipliers.G;

  let resizeArg = "";
  if (unit !== "B" && Number.isInteger(num)) {
    resizeArg = `${num}${unit}`;
  } else {
    const wholeMib = Math.ceil(bytes / multipliers.M);
    resizeArg = wholeMib % 1024 === 0 ? `${wholeMib / 1024}G` : `${wholeMib}M`;
  }

  return { bytes, gib, resizeArg, unit };
}

/**
 * Finds the primary data disk in a QEMU config object, skipping CD-ROM, Cloud-Init, and "none" entries.
 */
function findPrimaryDiskEntry(cfg) {
  if (!cfg || typeof cfg !== "object") return null;
  const candidateKeys = [];
  for (let i = 0; i < 16; i++) {
    candidateKeys.push(`scsi${i}`, `virtio${i}`, `sata${i}`, `ide${i}`);
  }
  for (const k of candidateKeys) {
    const dStr = cfg[k];
    if (dStr && typeof dStr === "string" && !dStr.includes("media=cdrom") && !dStr.includes("cloudinit") && !dStr.includes("none")) {
      const storageMatch = dStr.match(/^([^:,]+):/);
      const sizeSpec = parsePveSizeSpec(dStr);
      return {
        diskKey: k,
        rawValue: dStr,
        storage: storageMatch ? storageMatch[1] : null,
        sizeSpec
      };
    }
  }
  return null;
}

/**
 * Checks whether any IDE/SCSI/SATA slot in a QEMU config already holds a Cloud-Init drive.
 */
function hasCloudInitDrive(cfg) {
  if (!cfg || typeof cfg !== "object") return false;
  const keys = [];
  for (let i = 0; i < 4; i++) keys.push(`ide${i}`);
  for (let i = 0; i < 16; i++) keys.push(`scsi${i}`);
  for (let i = 0; i < 6; i++) keys.push(`sata${i}`);
  return keys.some(k => typeof cfg[k] === "string" && cfg[k].includes("cloudinit"));
}

/**
 * Sanitizes or constructs a valid QEMU net0 config string (never emitting LXC keys like name= or ip=).
 */
function sanitizeQemuNet0(net0Str, tmpl = null) {
  const model = tmpl?.net_model || tmpl?.tmpl_net_model || "virtio";
  const bridge = tmpl?.bridge || tmpl?.tmpl_bridge || "vmbr0";
  const buildFallback = () => {
    let s = `${model},bridge=${bridge}`;
    if (tmpl?.vlan || tmpl?.tmpl_vlan) s += `,tag=${tmpl.vlan || tmpl.tmpl_vlan}`;
    if (tmpl?.firewall || tmpl?.tmpl_firewall) s += `,firewall=1`;
    if (tmpl?.rate_limit || tmpl?.tmpl_rate_limit) s += `,rate=${tmpl.rate_limit || tmpl.tmpl_rate_limit}`;
    return s;
  };

  if (!net0Str || typeof net0Str !== "string") return buildFallback();

  // Strip LXC-only fields if any ever leaked into net0
  const invalidPrefixes = ["name=", "ip=", "gw=", "ip6=", "gw6=", "type="];
  const parts = net0Str.split(",").map(p => p.trim()).filter(Boolean);
  const cleaned = parts.filter(p => !invalidPrefixes.some(pre => p.toLowerCase().startsWith(pre)));
  if (cleaned.length === 0 || !cleaned.some(p => p.toLowerCase().startsWith("bridge="))) {
    return buildFallback();
  }
  // Ensure first token looks like a NIC model (virtio, e1000, vmxnet3, rtl8139, etc.)
  const first = cleaned[0];
  if (!/^(virtio|e1000e?|vmxnet3|rtl8139|ne2k_pci)(=[0-9a-f:]+)?$/i.test(first)) {
    return buildFallback();
  }
  return cleaned.join(",");
}

/**
 * Sanitizes or constructs a valid LXC net0 config string, restoring static IP from template_ips if missing.
 */
function sanitizeLxcNet0(net0Str, assignedIpRow = null, tmpl = null) {
  if (net0Str && typeof net0Str === "string") {
    const cleaned = net0Str.split(",").map(p => p.trim()).filter(p => p && !p.toLowerCase().startsWith("type="));
    if (cleaned.length > 0 && cleaned.some(p => p.startsWith("bridge="))) {
      return cleaned.join(",");
    }
  }
  const bridge = tmpl?.bridge || assignedIpRow?.tmpl_bridge || "vmbr0";
  const name = tmpl?.netif_name || "eth0";
  let net = `name=${name},bridge=${bridge}`;
  if (tmpl?.vlan || assignedIpRow?.tmpl_vlan) net += `,tag=${tmpl?.vlan || assignedIpRow?.tmpl_vlan}`;
  if (tmpl?.firewall || assignedIpRow?.tmpl_firewall) net += `,firewall=1`;
  if (assignedIpRow?.ip_address) {
    const cidr = assignedIpRow.cidr || tmpl?.cidr || "24";
    net += `,ip=${assignedIpRow.ip_address}/${cidr}`;
    if (assignedIpRow.gateway) net += `,gw=${assignedIpRow.gateway}`;
  } else {
    net += ",ip=dhcp";
  }
  return net;
}

/**
 * Resolves all hardware, disk, network, and Cloud-Init values to preserve across reinstall.
 */
function buildReinstallSpecSnapshot({ serverType, currentConfig = {}, panelTemplate = null, assignedIpRow = null }) {
  const tmpl = panelTemplate || assignedIpRow || null;
  const cores = Math.max(1, Number(currentConfig.cores || panelTemplate?.cores || assignedIpRow?.tmpl_cores || 1));
  const sockets = Math.max(1, Number(currentConfig.sockets || panelTemplate?.sockets || assignedIpRow?.tmpl_sockets || 1));
  const memory = Math.max(64, Number(currentConfig.memory || panelTemplate?.memory || assignedIpRow?.tmpl_memory || (serverType === "lxc" ? 1024 : 2048)));
  const swap = Math.max(0, Number(currentConfig.swap ?? panelTemplate?.swap ?? assignedIpRow?.tmpl_swap ?? (serverType === "lxc" ? 512 : 0)));

  let balloon = null;
  if (currentConfig.balloon !== undefined && currentConfig.balloon !== "") {
    balloon = Math.min(Math.max(0, Number(currentConfig.balloon)), memory);
  } else if (panelTemplate?.balloon > 0 || assignedIpRow?.tmpl_balloon > 0) {
    balloon = Math.min(Number(panelTemplate?.balloon || assignedIpRow?.tmpl_balloon), memory);
  }

  const cpu = currentConfig.cpu || panelTemplate?.cpu || assignedIpRow?.tmpl_cpu || "";
  const numa = currentConfig.numa !== undefined ? (Number(currentConfig.numa) ? 1 : 0) : (panelTemplate?.numa || assignedIpRow?.tmpl_numa ? 1 : 0);
  const vcpus = currentConfig.vcpus !== undefined && Number(currentConfig.vcpus) > 0 ? Number(currentConfig.vcpus) : null;
  const agent = currentConfig.agent !== undefined ? currentConfig.agent : (panelTemplate?.qemu_agent ? 1 : null);
  const onboot = currentConfig.onboot !== undefined ? (Number(currentConfig.onboot) ? 1 : 0) : (panelTemplate?.onboot !== undefined ? Number(panelTemplate.onboot) : 1);
  const startup = currentConfig.startup || "";
  const nameservers = currentConfig.nameserver || panelTemplate?.nameservers || assignedIpRow?.tmpl_nameservers || "";
  const searchdomain = currentConfig.searchdomain || panelTemplate?.search_domain || assignedIpRow?.tmpl_search_domain || "";
  const ciuser = currentConfig.ciuser || panelTemplate?.ci_user || "root";

  let ipconfig0 = currentConfig.ipconfig0 || "";
  if (!ipconfig0 && assignedIpRow?.ip_address) {
    const cidr = assignedIpRow.cidr || panelTemplate?.cidr || "24";
    ipconfig0 = `ip=${assignedIpRow.ip_address}/${cidr}`;
    if (assignedIpRow.gateway) ipconfig0 += `,gw=${assignedIpRow.gateway}`;
  }

  const extraNics = {};
  for (let idx = 1; idx <= 9; idx++) {
    if (currentConfig[`net${idx}`]) {
      extraNics[`net${idx}`] = serverType === "qemu"
        ? sanitizeQemuNet0(currentConfig[`net${idx}`], tmpl)
        : sanitizeLxcNet0(currentConfig[`net${idx}`], null, tmpl);
    }
    if (serverType === "qemu" && currentConfig[`ipconfig${idx}`]) {
      extraNics[`ipconfig${idx}`] = currentConfig[`ipconfig${idx}`];
    }
  }

  const net0 = serverType === "qemu"
    ? sanitizeQemuNet0(currentConfig.net0, tmpl)
    : sanitizeLxcNet0(currentConfig.net0, assignedIpRow, panelTemplate);

  let targetStorage = null;
  let originalDiskSizeSpec = null;
  let diskOptions = [];
  if (serverType === "qemu") {
    const diskEntry = findPrimaryDiskEntry(currentConfig);
    if (diskEntry) {
      targetStorage = diskEntry.storage;
      originalDiskSizeSpec = diskEntry.sizeSpec;
      diskOptions = diskEntry.rawValue
        .split(",")
        .slice(1)
        .map(p => p.trim())
        .filter(p => p && !p.toLowerCase().startsWith("size="));
    }
    if (!targetStorage) targetStorage = panelTemplate?.storage || assignedIpRow?.tmpl_storage || null;
    if (!originalDiskSizeSpec && (panelTemplate?.disk_size || assignedIpRow?.tmpl_disk_size)) {
      const gb = Number(panelTemplate?.disk_size || assignedIpRow?.tmpl_disk_size);
      if (gb > 0) originalDiskSizeSpec = parsePveSizeSpec(`${gb}G`);
    }
  } else {
    if (currentConfig.rootfs) {
      const match = String(currentConfig.rootfs).match(/^([^:,]+):/);
      if (match) targetStorage = match[1];
      originalDiskSizeSpec = parsePveSizeSpec(currentConfig.rootfs);
      diskOptions = String(currentConfig.rootfs)
        .split(",")
        .slice(1)
        .map(p => p.trim())
        .filter(p => p && !p.toLowerCase().startsWith("size="));
    }
    if (!targetStorage) targetStorage = panelTemplate?.storage || assignedIpRow?.tmpl_storage || "local-lvm";
    if (!originalDiskSizeSpec && (panelTemplate?.disk_size || assignedIpRow?.tmpl_disk_size)) {
      const gb = Number(panelTemplate?.disk_size || assignedIpRow?.tmpl_disk_size);
      if (gb > 0) originalDiskSizeSpec = parsePveSizeSpec(`${gb}G`);
    }
  }

  // Preserve safe hardware/resource/metadata keys unchanged across reinstall
  const preservedOptional = {};
  const sharedKeys = ["cpulimit", "cpuunits", "protection", "tags", "description"];
  const qemuOnlyKeys = ["shares", "hugepages", "hotplug", "tablet", "kvm", "acpi", "localtime", "rng0", "watchdog", "args"];
  const lxcOnlyKeys = ["console", "tty", "cmode"];
  const copyKeys = serverType === "qemu" ? [...sharedKeys, ...qemuOnlyKeys] : [...sharedKeys, ...lxcOnlyKeys];
  for (const k of copyKeys) {
    if (currentConfig[k] !== undefined && currentConfig[k] !== "") {
      preservedOptional[k] = currentConfig[k];
    }
  }

  return {
    cores,
    sockets,
    memory,
    swap,
    balloon,
    cpu,
    numa,
    vcpus,
    agent,
    onboot,
    startup,
    nameservers,
    searchdomain,
    ciuser,
    existingQemuSshKeys: currentConfig.sshkeys || "",
    existingLxcSshKeys: currentConfig["ssh-public-keys"] || "",
    net0,
    ipconfig0,
    extraNics,
    targetStorage,
    originalDiskSizeSpec,
    diskOptions,
    preservedOptional
  };
}

/**
 * Applies hardware, network, and Cloud-Init settings after QEMU clone without silently dropping specs.
 */
async function applyQemuReinstallConfig({ node, pveNode, vmid, requiredConfig, optionalConfig, cloudinitStorage, pveFn, waitTaskFn }) {
  const warnings = [];
  const cfgPath = `/nodes/${encodeURIComponent(pveNode)}/qemu/${vmid}/config`;

  const applyAndWait = async (payload) => {
    const res = await pveRetryOnLock(() => pveFn(node, "POST", cfgPath, payload));
    if (typeof res === "string" && res.startsWith("UPID:")) {
      await waitTaskFn(node, pveNode, res, 60, true);
    }
    return res;
  };

  // Ensure Cloud-Init drive exists when IP or Cloud-Init credentials need to boot inside the guest
  let clonedCfg = await pveRetryOnLock(() => pveFn(node, "GET", cfgPath));
  if (!hasCloudInitDrive(clonedCfg) && (requiredConfig.ipconfig0 || requiredConfig.ciuser || requiredConfig.cipassword)) {
    const fallbackSlots = ["ide2", "ide0", "ide1", "ide3", "sata1", "sata2", "sata3"];
    const freeSlot = fallbackSlots.find(k => !clonedCfg?.[k]);
    const ciStor = cloudinitStorage || findPrimaryDiskEntry(clonedCfg)?.storage || "local-lvm";
    if (freeSlot) {
      try {
        await applyAndWait({ [freeSlot]: `${ciStor}:cloudinit` });
      } catch (ciErr) {
        warnings.push(`Could not attach Cloud-Init drive (${freeSlot}): ${ciErr.message}`);
      }
    }
  }

  // First try applying required + optional parameters together
  const combined = { ...requiredConfig, ...optionalConfig };
  let combinedApplied = false;
  try {
    await applyAndWait(combined);
    combinedApplied = true;
  } catch (err) {
    // Only split if Proxmox rejected one of the parameters (not permission error); always guarantee required specs!
    warnings.push(`Combined config fallback triggered: ${err.message}`);
    await applyAndWait(requiredConfig);
  }

  if (!combinedApplied) {
    for (const [key, val] of Object.entries(optionalConfig)) {
      if (val === undefined || val === null || val === "") continue;
      try {
        await applyAndWait({ [key]: val });
      } catch (optErr) {
        warnings.push(`Optional config '${key}' skipped: ${optErr.message}`);
      }
    }
  }

  // Refresh Cloud-Init ISO image if supported
  if (requiredConfig.ipconfig0 || requiredConfig.ciuser || requiredConfig.cipassword) {
    try {
      await pveRetryOnLock(() => pveFn(node, "PUT", `/nodes/${encodeURIComponent(pveNode)}/qemu/${vmid}/cloudinit`), 2, 1000);
    } catch {}
  }

  return { clonedCfg, warnings };
}

app.post("/api/servers/:id/reinstall", requireAuth, async (req, res, next) => {
  try {
    const s = ownedServer(req, Number(req.params.id));
    const password = validateString(req.body.password, "Root password", 128);
    if (password.length < 8) {
      return res.status(400).json({ error: "Password must be at least 8 characters long." });
    }
    const sshKey = typeof req.body.sshKey === "string" ? req.body.sshKey.trim() : "";
    const hostname = typeof req.body.hostname === "string" && req.body.hostname.trim()
      ? req.body.hostname.trim().replace(/[^a-zA-Z0-9.-]/g, "")
      : s.name.replace(/[^a-zA-Z0-9.-]/g, "");

    const node = getNode(s.node_id);
    let pveNode = await ensureServerPveNode(s, node);

    // STEP A: Resolve template source
    let rawTemplateId = String(req.body.templateId || "").trim();
    if (!rawTemplateId) {
      return res.status(400).json({ error: "Please select an operating system template to reinstall." });
    }

    let resolvedTemplate = rawTemplateId;
    let panelTemplate = null;

    // Check if it's a panel template (e.g. "panel_1" or small integer ID)
    let panelId = null;
    if (rawTemplateId.startsWith("panel_")) {
      panelId = Number(rawTemplateId.replace("panel_", ""));
    } else if (/^\d+$/.test(rawTemplateId) && Number(rawTemplateId) < 100) {
      panelId = Number(rawTemplateId);
    }

    if (panelId) {
      panelTemplate = db.prepare("SELECT * FROM vm_templates WHERE id=?").get(panelId);
      if (panelTemplate && panelTemplate.template_source) {
        resolvedTemplate = panelTemplate.template_source;
      }
    }

    // Lookup assigned IP & originating template in SQLite as backup source of truth
    const assignedIpRow = db.prepare(`
      SELECT ti.*, vt.bridge as tmpl_bridge, vt.net_model as tmpl_net_model, vt.vlan as tmpl_vlan,
             vt.firewall as tmpl_firewall, vt.rate_limit as tmpl_rate_limit,
             vt.nameservers as tmpl_nameservers, vt.search_domain as tmpl_search_domain,
             vt.storage as tmpl_storage, vt.cores as tmpl_cores, vt.sockets as tmpl_sockets,
             vt.memory as tmpl_memory, vt.swap as tmpl_swap, vt.disk_size as tmpl_disk_size,
             vt.balloon as tmpl_balloon, vt.cpu as tmpl_cpu, vt.numa as tmpl_numa,
             vt.qemu_agent as tmpl_agent, vt.onboot as tmpl_onboot, vt.cidr as tmpl_cidr
      FROM template_ips ti
      LEFT JOIN vm_templates vt ON vt.id = ti.template_id
      WHERE ti.server_id = ? AND ti.status = 'used'
      ORDER BY ti.id DESC LIMIT 1
    `).get(s.id);

    // STEP B: Capture current hardware and network config before touching the server
    let currentConfig = {};
    let vmExistsOnProxmox = true;
    try {
      currentConfig = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/${s.type}/${s.vmid}/config`) || {};
    } catch (err) {
      const msg = String(err.message || "").toLowerCase();
      if (msg.includes("does not exist") || msg.includes("no such")) {
        // Verify across cluster resources in case the VM migrated to another cluster node
        let relocatedNode = null;
        try {
          const allClusterVms = await pve(node, "GET", "/cluster/resources?type=vm");
          const foundVm = Array.isArray(allClusterVms)
            ? allClusterVms.find(v => Number(v.vmid) === Number(s.vmid) && v.type === s.type)
            : null;
          if (foundVm && foundVm.node) {
            relocatedNode = foundVm.node;
          }
        } catch {}

        if (relocatedNode && relocatedNode !== pveNode) {
          pveNode = relocatedNode;
          db.prepare("UPDATE servers SET pve_node=? WHERE id=?").run(relocatedNode, s.id);
          currentConfig = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/${s.type}/${s.vmid}/config`) || {};
        } else {
          vmExistsOnProxmox = false;
          console.warn(`[Reinstall Notice] Server #${s.id} (VMID ${s.vmid}) config not found on Proxmox node '${pveNode}'. Will deploy fresh.`);
        }
      } else {
        throw new Error(`Could not read current ${s.type.toUpperCase()} configuration before reinstalling: ${err.message}. Aborted safely to protect resources and IP config.`);
      }
    }

    if (vmExistsOnProxmox && Object.keys(currentConfig).length === 0) {
      throw new Error(`Received empty configuration for ${s.type.toUpperCase()} ${s.vmid} from Proxmox. Aborted safely to protect resources and IP config.`);
    }

    const snapshot = buildReinstallSpecSnapshot({
      serverType: s.type,
      currentConfig,
      panelTemplate,
      assignedIpRow
    });

    // STEP C: For LXC, verify and ensure template is available BEFORE stopping or deleting
    let verifiedLxcTemplate = null;
    if (s.type === "lxc") {
      verifiedLxcTemplate = await ensureLxcTemplateDownloaded(node, pveNode, resolvedTemplate, "local");
    }

    // STEP D: For QEMU, verify the source template VMID exists BEFORE stopping or deleting
    let qemuSourceVmid = null;
    let qemuSourceNode = pveNode;
    let templateStorageFallback = null;
    if (s.type === "qemu") {
      qemuSourceVmid = Number(resolvedTemplate);
      if (!Number.isInteger(qemuSourceVmid) || qemuSourceVmid < 100) {
        return res.status(400).json({ error: "Invalid QEMU template selected. Expected a template VMID >= 100." });
      }
      try {
        const tmplCfg = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/qemu/${qemuSourceVmid}/config`);
        const tmplDisk = findPrimaryDiskEntry(tmplCfg);
        if (tmplDisk?.storage) templateStorageFallback = tmplDisk.storage;
      } catch (tmplErr) {
        try {
          const allRes = await pve(node, "GET", "/cluster/resources?type=vm");
          const foundTmpl = Array.isArray(allRes) ? allRes.find(x => Number(x.vmid) === qemuSourceVmid) : null;
          if (!foundTmpl) {
            throw new Error(`QEMU template VMID ${qemuSourceVmid} does not exist on cluster.`);
          }
          qemuSourceNode = foundTmpl.node || pveNode;
          try {
            const tmplCfg = await pve(node, "GET", `/nodes/${encodeURIComponent(qemuSourceNode)}/qemu/${qemuSourceVmid}/config`);
            const tmplDisk = findPrimaryDiskEntry(tmplCfg);
            if (tmplDisk?.storage) templateStorageFallback = tmplDisk.storage;
          } catch {}
        } catch {
          throw new Error(`Selected QEMU template VMID ${qemuSourceVmid} is unreachable: ${tmplErr.message}`);
        }
      }
    }

    // STEP E: Stop VPS if currently running
    if (vmExistsOnProxmox) {
      try {
        const stRes = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/${s.type}/${s.vmid}/status/current`);
        if (stRes && stRes.status === "running") {
          const stopTask = await pveRetryOnLock(() => pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/${s.type}/${s.vmid}/status/stop`));
          await waitForPveTask(node, pveNode, stopTask, 60, true);
        }
      } catch (err) {
        console.warn("Stop task notice:", err.message);
      }

      // STEP F: Delete previous VM/CT if exists
      try {
        const delTask = await pveRetryOnLock(() => pve(node, "DELETE", `/nodes/${encodeURIComponent(pveNode)}/${s.type}/${s.vmid}?purge=1`));
        await waitForPveTask(node, pveNode, delTask, 90, true);
      } catch (err) {
        const msg = String(err.message || "").toLowerCase();
        if (msg.includes("does not exist") || msg.includes("no such")) {
          // Already deleted, proceed cleanly
        } else if (msg.includes("allocatespace")) {
          if (req.user.role === "admin") {
            return res.status(403).json({
              error: "Proxmox permission required: Datastore.AllocateSpace. Please add role 'PVEDatastoreUser' or 'Administrator' to API token in Proxmox VE."
            });
          }
          return res.status(503).json({
            error: "Operating system reinstallation is temporarily unavailable. Please contact support."
          });
        } else {
          throw new Error(`Failed to remove previous ${s.type.toUpperCase()}: ${err.message}`);
        }
      }

      // Allow Proxmox cluster lock briefly to settle after purge
      await new Promise(r => setTimeout(r, 1500));
    }

    // STEP G: Deploy Fresh Operating System
    const warnings = [];
    if (s.type === "qemu") {
      const targetStorage = snapshot.targetStorage || templateStorageFallback || "local-lvm";

      // Clone template to same VMID
      try {
        const clonePayload = {
          newid: s.vmid,
          name: hostname || s.name,
          full: 1,
          storage: targetStorage
        };
        if (qemuSourceNode !== pveNode) {
          clonePayload.target = pveNode;
        }
        const cloneTask = await pveRetryOnLock(() =>
          pve(node, "POST", `/nodes/${encodeURIComponent(qemuSourceNode)}/qemu/${qemuSourceVmid}/clone`, clonePayload)
        );
        await waitForPveTask(node, qemuSourceNode, cloneTask, 240, true);
      } catch (err) {
        if (String(err.message).includes("AllocateSpace")) {
          if (req.user.role === "admin") {
            return res.status(403).json({
              error: "Proxmox permission required: Datastore.AllocateSpace."
            });
          }
          return res.status(503).json({
            error: "Operating system reinstallation is temporarily unavailable. Please contact support."
          });
        }
        throw new Error(`Failed to clone template: ${err.message}`);
      }

      // Restore hardware resources, networking, and inject Cloud-Init credentials reliably
      const requiredConfig = {
        cores: snapshot.cores,
        sockets: snapshot.sockets,
        memory: snapshot.memory,
        net0: snapshot.net0,
        ciuser: snapshot.ciuser || "root",
        cipassword: password,
        onboot: snapshot.onboot,
        ...snapshot.extraNics
      };
      if (snapshot.ipconfig0) requiredConfig.ipconfig0 = snapshot.ipconfig0;

      const optionalConfig = { ...snapshot.preservedOptional };
      if (snapshot.cpu) optionalConfig.cpu = snapshot.cpu;
      if (snapshot.balloon !== null) optionalConfig.balloon = snapshot.balloon;
      if (snapshot.numa) optionalConfig.numa = snapshot.numa;
      if (snapshot.vcpus) optionalConfig.vcpus = snapshot.vcpus;
      if (snapshot.agent !== null && snapshot.agent !== "") optionalConfig.agent = snapshot.agent;
      if (snapshot.nameservers) optionalConfig.nameserver = snapshot.nameservers;
      if (snapshot.searchdomain) optionalConfig.searchdomain = snapshot.searchdomain;
      if (sshKey) optionalConfig.sshkeys = encodeURIComponent(sshKey);
      else if (snapshot.existingQemuSshKeys) optionalConfig.sshkeys = snapshot.existingQemuSshKeys;
      if (snapshot.startup) optionalConfig.startup = snapshot.startup;

      const cfgResult = await applyQemuReinstallConfig({
        node,
        pveNode,
        vmid: s.vmid,
        requiredConfig,
        optionalConfig,
        cloudinitStorage: targetStorage,
        pveFn: pve,
        waitTaskFn: waitForPveTask
      });
      if (cfgResult.warnings.length > 0) {
        warnings.push(...cfgResult.warnings);
      }

      // Preserve original primary disk options (cache, discard, ssd, iothread, bandwidth/IOPS limits)
      if (snapshot.diskOptions.length > 0) {
        const clonedPrimary = findPrimaryDiskEntry(cfgResult.clonedCfg);
        if (clonedPrimary) {
          const volPart = clonedPrimary.rawValue.split(",")[0];
          const sizePart = clonedPrimary.rawValue.split(",").find(p => p.trim().toLowerCase().startsWith("size="));
          const updatedParts = [volPart, ...snapshot.diskOptions];
          if (sizePart) updatedParts.push(sizePart.trim());
          try {
            await pveRetryOnLock(() =>
              pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/qemu/${s.vmid}/config`, {
                [clonedPrimary.diskKey]: updatedParts.join(",")
              })
            );
          } catch (diskOptErr) {
            warnings.push(`Disk options (${clonedPrimary.diskKey}) skipped: ${diskOptErr.message}`);
          }
        }
      }

      // Resize disk to original provisioned size when target size exceeds cloned template disk size
      if (snapshot.originalDiskSizeSpec) {
        const freshCfg = await pveRetryOnLock(() => pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/qemu/${s.vmid}/config`));
        const clonedDisk = findPrimaryDiskEntry(freshCfg);
        const targetDiskKey = clonedDisk?.diskKey || "scsi0";
        const currentBytes = clonedDisk?.sizeSpec?.bytes || 0;
        const targetBytes = snapshot.originalDiskSizeSpec.bytes;

        if (targetBytes > currentBytes + (1024 * 1024)) {
          try {
            const resizeRes = await pveRetryOnLock(() =>
              pve(node, "PUT", `/nodes/${encodeURIComponent(pveNode)}/qemu/${s.vmid}/resize`, {
                disk: targetDiskKey,
                size: snapshot.originalDiskSizeSpec.resizeArg
              })
            );
            if (typeof resizeRes === "string" && resizeRes.startsWith("UPID:")) {
              await waitForPveTask(node, pveNode, resizeRes, 90, true);
            }
          } catch (resizeErr) {
            const rMsg = String(resizeErr.message || "").toLowerCase();
            if (!rMsg.includes("smaller") && !rMsg.includes("same size")) {
              throw new Error(`Failed to resize disk to ${snapshot.originalDiskSizeSpec.resizeArg}: ${resizeErr.message}`);
            }
          }
        }
      }

      // Start the newly reinstalled VM
      try {
        const startRes = await pveRetryOnLock(() => pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/qemu/${s.vmid}/status/start`));
        if (typeof startRes === "string" && startRes.startsWith("UPID:")) {
          await waitForPveTask(node, pveNode, startRes, 30, false);
        }
      } catch (startErr) {
        console.warn("Start VM notice:", startErr.message);
        warnings.push(`VM cloned and configured, but start returned a notice: ${startErr.message}`);
      }

    } else if (s.type === "lxc") {
      const targetStorage = snapshot.targetStorage || "local-lvm";
      const rootfsSize = snapshot.originalDiskSizeSpec
        ? String(Math.max(1, Math.ceil(snapshot.originalDiskSizeSpec.gib)))
        : "8";
      const rootfsSpec = snapshot.diskOptions.length > 0
        ? `${targetStorage}:${rootfsSize},${snapshot.diskOptions.join(",")}`
        : `${targetStorage}:${rootfsSize}`;

      // Create fresh container
      const createParams = {
        ...snapshot.preservedOptional,
        vmid: s.vmid,
        ostemplate: verifiedLxcTemplate,
        hostname: hostname || s.name,
        cores: snapshot.cores,
        memory: snapshot.memory,
        swap: snapshot.swap,
        net0: snapshot.net0,
        ...snapshot.extraNics,
        rootfs: rootfsSpec,
        password,
        unprivileged: currentConfig.unprivileged !== undefined ? Number(currentConfig.unprivileged) : 1
      };
      if (snapshot.nameservers) createParams.nameserver = snapshot.nameservers;
      if (snapshot.searchdomain) createParams.searchdomain = snapshot.searchdomain;
      if (sshKey) createParams["ssh-public-keys"] = encodeURIComponent(sshKey);
      else if (snapshot.existingLxcSshKeys) createParams["ssh-public-keys"] = snapshot.existingLxcSshKeys;
      if (snapshot.onboot) createParams.onboot = 1;
      if (snapshot.startup) createParams.startup = snapshot.startup;
      if (currentConfig.features) createParams.features = currentConfig.features;

      try {
        const createTask = await pveRetryOnLock(() => pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/lxc`, createParams));
        await waitForPveTask(node, pveNode, createTask, 120, true);
      } catch (err) {
        const errMsg = String(err.message || "").toLowerCase();
        if (errMsg.includes("does not exist") || errMsg.includes("no such file")) {
          const forcedVolid = await ensureLxcTemplateDownloaded(node, pveNode, resolvedTemplate, "local", true);
          createParams.ostemplate = forcedVolid;
          const retryTask = await pveRetryOnLock(() => pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/lxc`, createParams));
          await waitForPveTask(node, pveNode, retryTask, 120, true);
        } else if (errMsg.includes("changing feature flags") || errMsg.includes("root@pam")) {
          const hasNesting = String(createParams.features || "").includes("nesting=1");
          if (hasNesting) {
            createParams.features = "nesting=1";
          } else {
            delete createParams.features;
          }
          warnings.push("Advanced LXC feature flags dropped due to non-root@pam API token permissions (kept nesting=1 if enabled).");
          const retryTask = await pveRetryOnLock(() => pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/lxc`, createParams));
          await waitForPveTask(node, pveNode, retryTask, 120, true);
        } else if (String(err.message).includes("AllocateSpace")) {
          if (req.user.role === "admin") {
            return res.status(403).json({
              error: "Proxmox permission required: Datastore.AllocateSpace."
            });
          }
          return res.status(503).json({
            error: "Operating system reinstallation is temporarily unavailable. Please contact support."
          });
        } else {
          throw new Error(`Failed to create fresh container: ${err.message}`);
        }
      }

      // Start the fresh container
      try {
        const startRes = await pveRetryOnLock(() => pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/lxc/${s.vmid}/status/start`));
        if (typeof startRes === "string" && startRes.startsWith("UPID:")) {
          await waitForPveTask(node, pveNode, startRes, 30, false);
        }
      } catch (startErr) {
        console.warn("Start container notice:", startErr.message);
        warnings.push(`Container created, but start returned a notice: ${startErr.message}`);
      }
    }

    const newOsSlug = detectOsSlugFromText([req.body.templateName, req.body.ostemplate, req.body.templateId, s.name].filter(Boolean).join(" "));
    const newProvMode = s.type === "qemu" ? "cloud-init" : "lxc";
    const newOsLabel = req.body.templateName
      ? String(req.body.templateName).replace(/^\[Template\]\s*/i, "").replace(/\s*\(VMID\s*\d+\)\s*$/i, "").trim()
      : (req.body.ostemplate ? String(req.body.ostemplate).split("/").pop().trim() : "");
    if (newOsSlug || newProvMode || newOsLabel) {
      try { db.prepare("UPDATE servers SET os_type=?, provision_mode=?, os_label=COALESCE(NULLIF(?, ''), os_label) WHERE id=?").run(newOsSlug || s.os_type || "", newProvMode, newOsLabel, s.id); } catch (_) {}
    }
    audit(req.user.id, "server_reinstall", `${s.type}:${s.vmid} (${s.name})`, req);
    res.json({
      ok: true,
      warnings: warnings.length > 0 ? warnings : undefined,
      message: `VPS "${s.name}" (VMID ${s.vmid}) reinstalled successfully! Hardware specs and network configuration have been restored.`
    });
  } catch (e) {
    next(e);
  }
});

app.get("/api/servers/:id/edit/options", requireAuth, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const row = db.prepare(`
      SELECT s.*, n.name as node_name, n.host, n.port, u.username, u.email
      FROM servers s
      JOIN nodes n ON s.node_id = n.id
      JOIN users u ON s.user_id = u.id
      WHERE s.id = ?
    `).get(id);

    if (!row) return res.status(404).json({ error: "Virtual server not found." });
    if (req.user.role !== "admin" && row.user_id !== req.user.id) {
      return res.status(403).json({ error: "Access denied." });
    }

    const node = getNode(row.node_id);
    const pveNode = await ensureServerPveNode(row, node);

    // 1. Live Proxmox config directly from hypervisor
    let config = null;
    let configError = null;
    try {
      config = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/${row.type}/${row.vmid}/config`);
    } catch (err) {
      configError = err.message;
      console.error(`[Edit Options] Failed to fetch Proxmox config for VM ${row.vmid} on node ${pveNode}:`, err.message);
    }

    if (!config) {
      if (req.user.role === "admin") {
        return res.status(502).json({
          error: `Could not fetch live configuration from Proxmox VE (Node: ${pveNode}): ${configError || 'Hypervisor unavailable'}. Please verify node connectivity.`
        });
      }
      return res.status(503).json({
        error: "This virtual server is temporarily unreachable. Please try again in a few moments or contact support."
      });
    }

    // 2. Live Proxmox status
    let status = {};
    try {
      status = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/${row.type}/${row.vmid}/status/current`);
    } catch (stErr) {
      console.warn(`[Edit Options] Live status fetch notice:`, stErr.message);
    }

    // 3 & 11. Live Network bridges, CPU models & Machine types directly from Proxmox VE
    const nodeCaps = await fetchProxmoxNodeCapabilities(node, pveNode);
    const bridges = nodeCaps.bridges.map(b => b.iface);
    const cpuModels = nodeCaps.cpuModels;
    const machineTypes = nodeCaps.machineTypes;

    // 4. Panel users (for admin re-assignment)
    let users = [];
    if (req.user.role === "admin") {
      users = db.prepare("SELECT id, username, email, role FROM users WHERE active=1 ORDER BY username ASC").all();
    }

    // 5. Detect primary disk and current disk size in GB directly from live Proxmox config
    let diskKey = row.type === "lxc" ? "rootfs" : "scsi0";
    let currentDiskGb = 0;
    if (row.type === "lxc") {
      const rootfsStr = config.rootfs || "";
      const m = rootfsStr.match(/size=([0-9.]+)([GMKT])/i);
      if (m) {
        const num = parseFloat(m[1]);
        const unit = m[2].toUpperCase();
        currentDiskGb = unit === "M" ? Math.round(num / 1024) : (unit === "T" ? num * 1024 : num);
      }
    } else {
      const candidateKeys = [];
      for (let i = 0; i < 16; i++) {
        candidateKeys.push(`scsi${i}`, `virtio${i}`, `sata${i}`, `ide${i}`);
      }
      for (const k of candidateKeys) {
        const dStr = config[k] || "";
        if (dStr && typeof dStr === "string" && !dStr.includes("media=cdrom") && !dStr.includes("cloudinit") && !dStr.includes("none")) {
          diskKey = k;
          const m = dStr.match(/size=([0-9.]+)([GMKT])/i);
          if (m) {
            const num = parseFloat(m[1]);
            const unit = m[2].toUpperCase();
            currentDiskGb = unit === "M" ? Math.round(num / 1024) : (unit === "T" ? num * 1024 : num);
          }
          break;
        }
      }
    }
    if (!currentDiskGb && status.maxdisk) {
      currentDiskGb = Math.round(status.maxdisk / (1024 * 1024 * 1024));
    }

    // 6. Granular primary disk options
    let diskOptions = {
      cache: "writeback",
      discard: false,
      ssd: false,
      mbps_rd: "",
      mbps_wr: "",
      iops_rd: "",
      iops_wr: ""
    };
    const primaryDiskStr = config[diskKey] || "";
    if (primaryDiskStr && typeof primaryDiskStr === "string") {
      const cacheM = primaryDiskStr.match(/cache=([a-z0-9_-]+)/i);
      if (cacheM) diskOptions.cache = cacheM[1].toLowerCase();
      diskOptions.discard = primaryDiskStr.includes("discard=on");
      diskOptions.ssd = primaryDiskStr.includes("ssd=1");
      const mbpsRdM = primaryDiskStr.match(/mbps_rd=([0-9.]+)/i);
      if (mbpsRdM) diskOptions.mbps_rd = mbpsRdM[1];
      const mbpsWrM = primaryDiskStr.match(/mbps_wr=([0-9.]+)/i);
      if (mbpsWrM) diskOptions.mbps_wr = mbpsWrM[1];
      const iopsRdM = primaryDiskStr.match(/iops_rd=([0-9]+)/i);
      if (iopsRdM) diskOptions.iops_rd = iopsRdM[1];
      const iopsWrM = primaryDiskStr.match(/iops_wr=([0-9]+)/i);
      if (iopsWrM) diskOptions.iops_wr = iopsWrM[1];
    }

    // 7. Network bandwidth rate limit from net0
    let netRate = "";
    if (config.net0 && typeof config.net0 === "string") {
      const rateM = config.net0.match(/rate=([0-9.]+)/i);
      if (rateM) netRate = rateM[1];
    }

    // 8. Startup order & delay parameters
    let startupOrder = "";
    let startupUp = "";
    let startupDown = "";
    if (config.startup && typeof config.startup === "string") {
      const orderM = config.startup.match(/order=([0-9]+)/i);
      if (orderM) startupOrder = orderM[1];
      const upM = config.startup.match(/up=([0-9]+)/i);
      if (upM) startupUp = upM[1];
      const downM = config.startup.match(/down=([0-9]+)/i);
      if (downM) startupDown = downM[1];
    }

    // 9. Live Proxmox Name / Hostname synchronization
    const proxmoxName = config.name || config.hostname || row.name;
    if (proxmoxName && proxmoxName !== row.name) {
      db.prepare("UPDATE servers SET name=? WHERE node_id=? AND vmid=?").run(proxmoxName, row.node_id, row.vmid);
      row.name = proxmoxName;
    }

    // 10. Live QEMU Guest Agent reported IPs
    let guestIps = [];
    if (row.type === "qemu") {
      try {
        const agRes = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/qemu/${row.vmid}/agent/network-get-interfaces`);
        const ifaces = agRes?.result || agRes;
        if (Array.isArray(ifaces)) {
          for (const ifc of ifaces) {
            if (ifc.name === "lo") continue;
            const ips = ifc["ip-addresses"] || [];
            for (const ipObj of ips) {
              if (ipObj["ip-address-type"] === "ipv4" && !ipObj["ip-address"].startsWith("127.")) {
                guestIps.push(ipObj["ip-address"]);
              }
            }
          }
        }
      } catch {}
    }

    const safeServerPayload = { ...row, pve_node: pveNode };
    if (req.user.role !== "admin") {
      delete safeServerPayload.host;
      delete safeServerPayload.port;
    }

    res.json({
      server: safeServerPayload,
      config,
      status,
      bridges,
      bridgeDetails: nodeCaps.bridges,
      users,
      diskKey,
      currentDiskGb,
      diskOptions,
      netRate,
      startupOrder,
      startupUp,
      startupDown,
      proxmoxName,
      guestIps,
      cpuModels,
      machineTypes,
      fetchedAt: new Date().toISOString()
    });
  } catch (e) {
    next(e);
  }
});

app.post("/api/servers/:id/edit", requireAuth, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const row = db.prepare(`
      SELECT s.*, n.name as node_name, n.host, n.port, u.username
      FROM servers s
      JOIN nodes n ON s.node_id = n.id
      JOIN users u ON s.user_id = u.id
      WHERE s.id = ?
    `).get(id);

    if (!row) return res.status(404).json({ error: "Virtual server not found." });
    if (req.user.role !== "admin" && row.user_id !== req.user.id) {
      return res.status(403).json({ error: "Access denied." });
    }

    const node = getNode(row.node_id);
    const pveNode = await ensureServerPveNode(row, node);

    const newName = req.body.name ? validateString(req.body.name, "Server name", 80) : row.name;
    const newUserId = (req.user.role === "admin" && req.body.userId) ? Number(req.body.userId) : row.user_id;

    // 1. Update Database record if name or user changed
    if (newName !== row.name || newUserId !== row.user_id) {
      if (newUserId !== row.user_id) {
        const existingForUser = db.prepare("SELECT id FROM servers WHERE node_id=? AND vmid=? AND user_id=?").get(row.node_id, row.vmid, newUserId);
        if (existingForUser) {
          return res.status(409).json({ error: "The target user is already assigned to this VPS." });
        }
      }
      db.prepare("UPDATE servers SET name=?, user_id=? WHERE id=?").run(newName, newUserId, id);
      db.prepare("UPDATE servers SET name=? WHERE node_id=? AND vmid=?").run(newName, row.node_id, row.vmid);
    }

    // 2. Prepare Proxmox config changes
    const configUpdate = {};
    const toDelete = [];

    // Name / Hostname in Proxmox
    if (row.type === "lxc") {
      configUpdate.hostname = newName;
    } else {
      configUpdate.name = newName;
    }

    const isAdmin = req.user.role === "admin";

    // Plan Expiry & Duration (Admin only)
    if (isAdmin && (req.body.expires_at !== undefined || req.body.duration_days !== undefined || req.body.lifetime !== undefined)) {
      let newExpiresAt = row.expires_at;
      let newDurationDays = row.duration_days || 0;
      if (req.body.lifetime === true || req.body.lifetime === "true" || req.body.expires_at === null || req.body.expires_at === "") {
        newExpiresAt = null;
        newDurationDays = 0;
      } else if (req.body.expires_at) {
        const d = new Date(req.body.expires_at);
        if (!isNaN(d.getTime())) {
          newExpiresAt = d.toISOString();
        }
      }
      if (req.body.duration_days !== undefined && !req.body.lifetime) {
        newDurationDays = Number(req.body.duration_days) || 0;
      }
      db.prepare("UPDATE servers SET expires_at=?, duration_days=? WHERE id=?").run(newExpiresAt, newDurationDays, id);

      // If set to lifetime or future expiration, clear expired_at and auto-unsuspend if suspended due to expiry
      if (!newExpiresAt || new Date(newExpiresAt).getTime() > Date.now()) {
        db.prepare("UPDATE servers SET expired_at = NULL WHERE id = ?").run(id);
        if (row.is_suspended && row.suspend_reason && row.suspend_reason.toLowerCase().includes("expired")) {
          db.prepare("UPDATE servers SET is_suspended = 0, suspended_at = NULL, suspend_reason = '' WHERE id = ?").run(id);
          if (typeof io !== "undefined" && io) {
            emitToServerOwnerAndAdmins(row, "vps:unsuspended", { id: row.id, vmid: row.vmid, is_suspended: 0 });
          }
        }
      }
    }

    // CPU, Sockets, Type, Limits & Memory (Admin only)
    if (isAdmin) {
      if (req.body.cores) {
        configUpdate.cores = Math.max(1, Math.min(128, Number(req.body.cores)));
      }
      if (row.type === "qemu") {
        if (req.body.sockets) {
          configUpdate.sockets = Math.max(1, Math.min(128, Number(req.body.sockets)));
        }
        if (req.body.cpu) {
          configUpdate.cpu = String(req.body.cpu).trim();
        }
        if (req.body.numa != null) {
          configUpdate.numa = (req.body.numa === true || req.body.numa === "true" || req.body.numa === 1 || req.body.numa === "on") ? 1 : 0;
        }
      }
      if (req.body.cpulimit != null && req.body.cpulimit !== "") {
        const lim = Number(req.body.cpulimit);
        if (lim > 0) configUpdate.cpulimit = lim;
        else toDelete.push("cpulimit");
      } else if (req.body.cpulimit === "") {
        toDelete.push("cpulimit");
      }
      if (req.body.cpuunits != null && req.body.cpuunits !== "") {
        const units = Number(req.body.cpuunits);
        if (units > 0) configUpdate.cpuunits = units;
        else toDelete.push("cpuunits");
      }
      if (req.body.memory) {
        configUpdate.memory = Math.max(256, Math.min(524288, Number(req.body.memory)));
      }
      if (row.type === "qemu") {
        if (req.body.balloon != null && req.body.balloon !== "" && Number(req.body.balloon) > 0) {
          configUpdate.balloon = Math.max(0, Math.min(524288, Number(req.body.balloon)));
        } else if (req.body.balloon === "" || Number(req.body.balloon) === 0) {
          toDelete.push("balloon");
        }
      }
      if (row.type === "lxc" && req.body.swap != null) {
        configUpdate.swap = Math.max(0, Math.min(65536, Number(req.body.swap)));
      }
    }

    // Network & IP Settings (Restricted strictly to Administrator only)
    if (isAdmin && req.body.bridge) {
      const bridge = validateString(req.body.bridge, "Bridge", 30);
      const vlan = req.body.vlan ? Number(req.body.vlan) : null;
      const mac = req.body.mac ? req.body.mac.trim() : null;
      const firewall = req.body.firewall != null ? (req.body.firewall === true || req.body.firewall === "true" || req.body.firewall === 1 || req.body.firewall === "on") : null;
      const netRate = req.body.netRate ? Number(req.body.netRate) : null;
      const net = buildIpConfig(req.body.ip4Type, req.body.ip4Address, req.body.ip4Gateway, req.body.ip6Type, req.body.ip6Address, req.body.ip6Gateway);

      if (row.type === "lxc") {
        let net0Str = `name=eth0,bridge=${bridge}`;
        if (vlan) net0Str += `,tag=${vlan}`;
        if (mac) net0Str += `,hwaddr=${mac}`;
        if (firewall) net0Str += `,firewall=1`;
        if (netRate && netRate > 0) net0Str += `,rate=${netRate}`;
        if (net.ip4Type === "static" && net.ip4) {
          net0Str += `,ip=${net.ip4}`;
          if (net.gw4) net0Str += `,gw=${net.gw4}`;
        } else {
          net0Str += ",ip=dhcp";
        }
        if (net.ip6Type === "static" && net.ip6) {
          net0Str += `,ip6=${net.ip6}`;
          if (net.gw6) net0Str += `,gw6=${net.gw6}`;
        } else if (net.ip6Type === "dhcp") {
          net0Str += ",ip6=dhcp";
        } else if (net.ip6Type === "auto") {
          net0Str += ",ip6=auto";
        }
        configUpdate.net0 = net0Str;
      } else {
        // QEMU
        const allowedNetModels = ["virtio", "e1000", "e1000e", "rtl8139", "vmxnet3", "ne2k_pci", "pcnet"];
        const netModel = allowedNetModels.includes(req.body.netModel) ? req.body.netModel : "virtio";
        let net0Str = mac ? `${netModel}=${mac},bridge=${bridge}` : `${netModel},bridge=${bridge}`;
        if (vlan) net0Str += `,tag=${vlan}`;
        if (firewall) net0Str += `,firewall=1`;
        if (netRate && netRate > 0) net0Str += `,rate=${netRate}`;
        configUpdate.net0 = net0Str;

        let ipconfig0Str = "";
        if (net.ip4Type === "static" && net.ip4) {
          ipconfig0Str = `ip=${net.ip4}`;
          if (net.gw4) ipconfig0Str += `,gw=${net.gw4}`;
        } else {
          ipconfig0Str = "ip=dhcp";
        }
        if (net.ip6Type === "static" && net.ip6) {
          ipconfig0Str += `,ip6=${net.ip6}`;
          if (net.gw6) ipconfig0Str += `,gw6=${net.gw6}`;
        } else if (net.ip6Type === "dhcp") {
          ipconfig0Str += ",ip6=dhcp";
        } else if (net.ip6Type === "auto") {
          ipconfig0Str += ",ip6=auto";
        }
        configUpdate.ipconfig0 = ipconfig0Str;
      }
    }

    // Primary Disk Options & Policies (Admin only, QEMU)
    if (isAdmin && row.type === "qemu") {
      let targetDiskKey = req.body.diskKey || "scsi0";
      try {
        const liveCfg = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/qemu/${row.vmid}/config`);
        if (!liveCfg[targetDiskKey]) {
          for (let i = 0; i < 16; i++) {
            const kCandidates = [`scsi${i}`, `virtio${i}`, `sata${i}`, `ide${i}`];
            for (const cand of kCandidates) {
              const val = liveCfg[cand] || "";
              if (val && typeof val === "string" && !val.includes("media=cdrom") && !val.includes("cloudinit") && !val.includes("none")) {
                targetDiskKey = cand;
                break;
              }
            }
            if (liveCfg[targetDiskKey]) break;
          }
        }
        const existingDiskStr = liveCfg[targetDiskKey] || "";
        if (existingDiskStr && typeof existingDiskStr === "string") {
          const parts = existingDiskStr.split(",");
          const volPart = parts[0];
          const sizePart = parts.find(p => p.startsWith("size=")) || "";
          let updatedParts = [volPart];
          if (sizePart) updatedParts.push(sizePart);

          const cacheMode = req.body.diskCache || "writeback";
          if (cacheMode) updatedParts.push(`cache=${cacheMode}`);

          if (req.body.discard === true || req.body.discard === "true" || req.body.discard === "on" || req.body.discard === 1) {
            updatedParts.push("discard=on");
          }
          if (req.body.ssd === true || req.body.ssd === "true" || req.body.ssd === "on" || req.body.ssd === 1) {
            updatedParts.push("ssd=1");
          }
          if (req.body.mbps_rd && Number(req.body.mbps_rd) > 0) updatedParts.push(`mbps_rd=${Number(req.body.mbps_rd)}`);
          if (req.body.mbps_wr && Number(req.body.mbps_wr) > 0) updatedParts.push(`mbps_wr=${Number(req.body.mbps_wr)}`);
          if (req.body.iops_rd && Number(req.body.iops_rd) > 0) updatedParts.push(`iops_rd=${Number(req.body.iops_rd)}`);
          if (req.body.iops_wr && Number(req.body.iops_wr) > 0) updatedParts.push(`iops_wr=${Number(req.body.iops_wr)}`);

          configUpdate[targetDiskKey] = updatedParts.join(",");
        }
      } catch (err) {
        console.warn("Could not pre-configure disk parameters:", err.message);
      }
    }

    // DNS Settings (Restricted to Administrator only)
    if (isAdmin) {
      if (req.body.searchDomain != null) {
        const sd = req.body.searchDomain.trim();
        if (sd) configUpdate.searchdomain = sd;
        else toDelete.push("searchdomain");
      }
      if (req.body.nameServers != null) {
        const ns = req.body.nameServers.trim();
        if (ns) configUpdate.nameserver = ns;
        else toDelete.push("nameserver");
      }
    }

    // Credentials & Keys (Owner / Client can update their root password and SSH keys)
    if (req.body.password && req.body.password.trim().length >= 8) {
      if (row.type === "qemu") {
        configUpdate.cipassword = req.body.password.trim();
      }
    }
    if (req.body.sshKey != null) {
      const k = req.body.sshKey.trim();
      if (row.type === "qemu") {
        if (k) configUpdate.sshkeys = encodeURIComponent(k);
        else toDelete.push("sshkeys");
      }
    }
    if (isAdmin && row.type === "qemu" && req.body.ciUser) {
      configUpdate.ciuser = req.body.ciUser.trim();
    }

    // Hypervisor Flags & Features (Restricted to Administrator only)
    if (isAdmin && row.type === "lxc") {
      const feats = [];
      if (req.body.nesting === true || req.body.nesting === "true" || req.body.nesting === "on" || req.body.nesting === 1) feats.push("nesting=1");
      if (req.body.keyctl === true || req.body.keyctl === "true" || req.body.keyctl === "on" || req.body.keyctl === 1) feats.push("keyctl=1");
      if (req.body.fuse === true || req.body.fuse === "true" || req.body.fuse === "on" || req.body.fuse === 1) feats.push("fuse=1");
      if (req.body.mknod === true || req.body.mknod === "true" || req.body.mknod === "on" || req.body.mknod === 1) feats.push("mknod=1");
      if (feats.length > 0) {
        configUpdate.features = feats.join(",");
      } else {
        toDelete.push("features");
      }
    }
    if (isAdmin && row.type === "qemu") {
      if (req.body.qemuAgent != null) {
        const agentOn = req.body.qemuAgent === true || req.body.qemuAgent === "true" || req.body.qemuAgent === "on" || req.body.qemuAgent === 1;
        configUpdate.agent = agentOn ? 1 : 0;
      }
      if (req.body.vga) {
        configUpdate.vga = String(req.body.vga).trim();
      }
      if (req.body.bios) {
        configUpdate.bios = String(req.body.bios).trim();
      }
      if (req.body.machine) {
        const normMachine = normalizePveMachine(req.body.machine);
        if (normMachine) configUpdate.machine = normMachine;
      }
      if (req.body.ostype) {
        configUpdate.ostype = String(req.body.ostype).trim();
      }
      if (req.body.scsihw) {
        configUpdate.scsihw = String(req.body.scsihw).trim();
      }
      if (req.body.tablet != null) {
        configUpdate.tablet = (req.body.tablet === true || req.body.tablet === "true" || req.body.tablet === 1 || req.body.tablet === "1") ? 1 : 0;
      }
      if (req.body.protection != null) {
        configUpdate.protection = (req.body.protection === true || req.body.protection === "true" || req.body.protection === 1 || req.body.protection === "1") ? 1 : 0;
      }
      if (typeof req.body.tags === "string") {
        configUpdate.tags = req.body.tags.trim();
      }
    }

    // Boot & Autostart options (Restricted to Administrator only)
    if (isAdmin) {
      if (req.body.onboot != null) {
        configUpdate.onboot = (req.body.onboot === true || req.body.onboot === "true" || req.body.onboot === 1 || req.body.onboot === "1" || req.body.onboot === "on") ? 1 : 0;
      }
      if (req.body.startupOrder != null || req.body.startupUp != null || req.body.startupDown != null) {
        const sParts = [];
        if (req.body.startupOrder !== "" && req.body.startupOrder != null && Number(req.body.startupOrder) >= 0) sParts.push(`order=${Number(req.body.startupOrder)}`);
        if (req.body.startupUp !== "" && req.body.startupUp != null && Number(req.body.startupUp) >= 0) sParts.push(`up=${Number(req.body.startupUp)}`);
        if (req.body.startupDown !== "" && req.body.startupDown != null && Number(req.body.startupDown) >= 0) sParts.push(`down=${Number(req.body.startupDown)}`);
        if (sParts.length > 0) {
          configUpdate.startup = sParts.join(",");
        } else {
          toDelete.push("startup");
        }
      }
      if (row.type === "qemu") {
        if (req.body.boot != null && String(req.body.boot).trim()) {
          configUpdate.boot = String(req.body.boot).trim();
        } else if (req.body.boot === "") {
          toDelete.push("boot");
        }
      }
    }

    // Handle delete keys
    if (toDelete.length > 0) {
      configUpdate.delete = toDelete.join(",");
    }

    // Apply config update to Proxmox (LXC requires PUT, QEMU accepts POST or PUT)
    if (Object.keys(configUpdate).length > 0) {
      const configMethod = row.type === "lxc" ? "PUT" : "POST";
      await pve(node, configMethod, `/nodes/${encodeURIComponent(pveNode)}/${row.type}/${row.vmid}/config`, configUpdate);
    }

    // 3. Disk Expansion (admin only)
    let diskMessage = "";
    if (isAdmin) {
      const addDiskGb = Number(req.body.addDiskGb || 0);
      const newTotalDiskGb = Number(req.body.newTotalDiskGb || req.body.totalDiskGb || 0);
      const currentDiskGb = Number(req.body.currentDiskGb || 0);

      let resizeSizeStr = "";
      if (addDiskGb > 0) {
        resizeSizeStr = `+${addDiskGb}G`;
      } else if (newTotalDiskGb > 0) {
        if (currentDiskGb > 0 && newTotalDiskGb <= currentDiskGb) {
          return res.status(400).json({
            error: `New disk size (${newTotalDiskGb} GB) must be greater than current size (${currentDiskGb} GB). Proxmox does not support shrinking virtual disks.`
          });
        }
        resizeSizeStr = `${newTotalDiskGb}G`;
      }

      if (resizeSizeStr) {
        try {
          let targetDiskKey = row.type === "lxc" ? "rootfs" : (req.body.diskKey || "scsi0");
          if (row.type === "qemu") {
            const cfg = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/qemu/${row.vmid}/config`);
            const candidateKeys = [];
            for (let i = 0; i < 16; i++) {
              candidateKeys.push(`scsi${i}`, `virtio${i}`, `sata${i}`, `ide${i}`);
            }
            for (const k of candidateKeys) {
              const dStr = cfg[k] || "";
              if (dStr && typeof dStr === "string" && !dStr.includes("media=cdrom") && !dStr.includes("cloudinit") && !dStr.includes("none")) {
                targetDiskKey = k;
                break;
              }
            }
          }
          const resizeRes = await pve(node, "PUT", `/nodes/${encodeURIComponent(pveNode)}/${row.type}/${row.vmid}/resize`, {
            disk: targetDiskKey,
            size: resizeSizeStr
          });
          if (typeof resizeRes === "string" && resizeRes.startsWith("UPID")) {
            await waitForPveTask(node, pveNode, resizeRes, 60);
          }
          diskMessage = ` Disk expanded by ${resizeSizeStr}.`;
        } catch (err) {
          console.error("Disk resize error on edit:", err.message);
          throw new Error(`Failed to expand disk in Proxmox: ${err.message}`);
        }
      }
    }

    audit(req.user.id, "server_edit", `${row.type}:${row.vmid} (${newName}) configuration edited`, req);

    res.json({
      ok: true,
      name: newName,
      message: `VPS configuration updated successfully!${diskMessage}`
    });
  } catch (e) {
    next(e);
  }
});

app.get("/api/admin/settings", requireAuth, requireAdmin, (req, res) => {
  res.json({ settings: getSettings() });
});

app.patch("/api/admin/settings", requireAuth, requireAdmin, (req, res) => {
  const { site_name, site_description, seo_description, site_bg_type, site_bg_url, site_bg_opacity, site_bg_blur } = req.body;
  const site_icon = req.body.site_icon !== undefined ? req.body.site_icon : req.body.site_icon_url;
  const site_favicon = req.body.site_favicon !== undefined ? req.body.site_favicon : req.body.site_favicon_url;
  const og_image = req.body.og_image !== undefined ? req.body.og_image : req.body.og_image_url;

  const isValidUrl = (url) => !url || url.startsWith("/") || url.startsWith("http://") || url.startsWith("https://");

  if (site_name !== undefined) setSetting("site_name", String(site_name).trim().slice(0, 100));
  if (site_description !== undefined) setSetting("site_description", String(site_description).trim().slice(0, 500));
  if (site_icon !== undefined) {
    const s = String(site_icon).trim().slice(0, 2000);
    if (isValidUrl(s)) setSetting("site_icon", s);
  }
  if (site_favicon !== undefined) {
    const s = String(site_favicon).trim().slice(0, 2000);
    if (isValidUrl(s)) setSetting("site_favicon", s);
  }
  if (og_image !== undefined) {
    const s = String(og_image).trim().slice(0, 2000);
    if (isValidUrl(s)) setSetting("og_image", s);
  }
  if (seo_description !== undefined) setSetting("seo_description", String(seo_description).trim().slice(0, 1000));

  if (site_bg_type !== undefined) {
    const safeType = ["none", "image", "video"].includes(site_bg_type) ? site_bg_type : "none";
    setSetting("site_bg_type", safeType);
  }
  if (site_bg_url !== undefined) {
    const s = String(site_bg_url).trim().slice(0, 2000);
    if (isValidUrl(s)) setSetting("site_bg_url", s);
  }
  if (site_bg_opacity !== undefined) {
    const num = Math.min(100, Math.max(0, parseInt(site_bg_opacity, 10) || 55));
    setSetting("site_bg_opacity", String(num));
  }
  if (site_bg_blur !== undefined) {
    const num = Math.min(30, Math.max(0, parseInt(site_bg_blur, 10) || 0));
    setSetting("site_bg_blur", String(num));
  }

  if (req.body.allow_registration !== undefined) {
    const allow = req.body.allow_registration === true || req.body.allow_registration === "1" || req.body.allow_registration === 1 || req.body.allow_registration === "true";
    setSetting("allow_registration", allow ? "1" : "0");
  }

  audit(req.user.id, "settings_update", "Updated site branding, background, registration & SEO settings", req);
  const updated = getSettings();
  if (io) io.to("authenticated").emit("settings:updated", { settings: updated });
  res.json({ ok: true, settings: updated, message: "Settings saved successfully." });
});

app.post("/api/admin/settings/upload", requireAuth, requireAdmin, (req, res) => {
  try {
    const rawData = req.body.data || req.body.fileData;
    const type = req.body.type || req.body.assetType || "asset";
    const filename = req.body.filename || req.body.fileName;
    if (!rawData || typeof rawData !== "string" || !rawData.startsWith("data:image/")) {
      return res.status(400).json({ error: "Invalid image data format. Please upload a valid image file." });
    }

    const matches = rawData.match(/^data:image\/([a-zA-Z0-9+.-]+);base64,(.+)$/);
    if (!matches) {
      return res.status(400).json({ error: "Invalid base64 image data." });
    }

    let ext = matches[1].toLowerCase();
    if (ext === "svg+xml") ext = "svg";
    if (ext === "x-icon" || ext === "vnd.microsoft.icon") ext = "ico";
    if (ext === "jpeg") ext = "jpg";

    const allowed = ["png", "jpg", "jpeg", "webp", "svg", "ico", "gif"];
    if (!allowed.includes(ext)) {
      return res.status(400).json({ error: `Unsupported image format (${ext}). Allowed: PNG, JPG, WEBP, SVG, ICO, GIF.` });
    }

    const buffer = Buffer.from(matches[2], "base64");
    if (buffer.length > 8 * 1024 * 1024) {
      return res.status(400).json({ error: "Image file exceeds maximum allowed size of 8 MB." });
    }
    const imgErr = validateUploadedImageBuffer(ext, buffer);
    if (imgErr) {
      if (imgErr.includes("Security violation")) audit(req.user.id, "security.unsafe_upload_blocked", `Blocked unsafe settings image upload (${ext})`, req);
      return res.status(400).json({ error: imgErr });
    }

    const safeType = ["icon", "favicon", "og_image"].includes(type) ? type : "asset";
    const outFilename = `${safeType}-${Date.now()}-${crypto.randomBytes(4).toString("hex")}.${ext}`;
    const filePath = path.join(UPLOADS_DIR, outFilename);
    fs.writeFileSync(filePath, buffer);

    const publicUrl = `/uploads/${outFilename}`;
    audit(req.user.id, "settings_upload", `Uploaded ${safeType} image (${outFilename})`, req);
    res.json({ ok: true, url: publicUrl, filename: outFilename });
  } catch (err) {
    res.status(500).json({ error: `Failed to process image upload: ${err.message}` });
  }
});

app.get("/api/admin/version", requireAuth, requireAdmin, async (req, res) => {
  const forceRefresh = req.query.refresh === "1" || req.query.refresh === "true";
  const versionInfo = await fetchLatestPanelVersion({ forceRefresh });
  res.json({ version: versionInfo });
});

app.get("/api/admin/overview", requireAuth, requireAdmin, async (req, res) => {
  const usersCount = db.prepare("SELECT COUNT(*) AS count FROM users").get().count;
  const activeUsersCount = db.prepare("SELECT COUNT(*) AS count FROM users WHERE active=1").get().count;
  const disabledUsersCount = Math.max(0, usersCount - activeUsersCount);
  const nodesRows = db.prepare("SELECT * FROM nodes ORDER BY id DESC").all();
  const serversCount = db.prepare("SELECT COUNT(*) AS count FROM servers").get().count;
  const suspendedCount = db.prepare("SELECT COUNT(*) AS count FROM servers WHERE is_suspended=1").get().count;
  const enabledNodes = nodesRows.filter(n => n.enabled);
  const disabledNodesCount = Math.max(0, nodesRows.length - enabledNodes.length);

  let memUsed = 0;
  let memTotal = 0;
  let diskUsed = 0;
  let diskTotal = 0;
  const globalSeenPveNodes = new Set();
  const globalSeenLocalPools = new Set();
  const globalSeenSharedPools = new Set();
  const offlineNodes = [];
  const nodeHealth = [];
  const failedTasks = [];

  const forceVersionRefresh = req.query.refreshVersion === "1";
  const [versionInfo] = await Promise.all([
    fetchLatestPanelVersion({ forceRefresh: forceVersionRefresh }),
    Promise.allSettled(nodesRows.map(async (node) => {
      if (!node.enabled) {
        nodeHealth.push({ id: node.id, name: node.name, host: node.host, port: node.port, enabled: false, online: false, status: "disabled", error: "Node disabled by administrator" });
        return;
      }
      try {
        const [nodesList, tasksList] = await Promise.all([
          pve(node, "GET", "/nodes", undefined, { timeout: 4500 }),
          pve(node, "GET", "/cluster/tasks", undefined, { timeout: 3500 }).catch(() => [])
        ]);
        let nodeMemUsed = 0, nodeMemTotal = 0, nodeCpuSum = 0, nodeOnlineCount = 0, pveNodeNames = [];
        let nodeDiskUsed = 0, nodeDiskTotal = 0, nodeRootUsed = 0, nodeRootTotal = 0;
        let nodeStoragePoolCount = 0;
        let nodeLvmThinCount = 0;
        if (Array.isArray(nodesList) && nodesList.length) {
          const ownPveName = String(node.name || "").trim().toLowerCase();
          const matchedOwn = nodesList.find(p => String(p.node || "").trim().toLowerCase() === ownPveName);
          const relevantNodes = matchedOwn ? [matchedOwn] : (nodesList.length === 1 ? nodesList : [nodesList[0]]);
          for (const p of relevantNodes) {
            const pKey = String(p.node || "").trim().toLowerCase();
            nodeMemUsed += Number(p.mem || 0);
            nodeMemTotal += Number(p.maxmem || 0);
            if (p.cpu !== undefined && p.cpu !== null) nodeCpuSum += Number(p.cpu || 0) * 100;
            if (p.node) pveNodeNames.push(p.node);
            if (p.status !== "offline") nodeOnlineCount++;
            if (!pKey || !globalSeenPveNodes.has(pKey)) {
              if (pKey) globalSeenPveNodes.add(pKey);
              memUsed += Number(p.mem || 0);
              memTotal += Number(p.maxmem || 0);
              nodeRootUsed += Number(p.disk || 0);
              nodeRootTotal += Number(p.maxdisk || 0);
            }
          }
          const storageResults = await Promise.allSettled(
            pveNodeNames.map(async (pn) => ({
              pveNode: pn,
              pools: await pve(node, "GET", `/nodes/${encodeURIComponent(pn)}/storage`, undefined, { timeout: 3500 })
            }))
          );
          let hasAnyPool = false;
          let storageDiskUsed = 0;
          let storageDiskTotal = 0;
          for (const sr of storageResults) {
            if (sr.status !== "fulfilled" || !Array.isArray(sr.value?.pools)) continue;
            const pnKey = String(sr.value.pveNode || "").trim().toLowerCase();
            for (const st of sr.value.pools) {
              if (!st || st.enabled === 0 || st.active === 0) continue;
              const tot = Number(st.total || 0);
              const used = Number(st.used || 0);
              if (tot <= 0) continue;
              const stName = String(st.storage || "").trim().toLowerCase();
              const stType = String(st.type || "").toLowerCase();
              if (st.shared === 1 && stName) {
                if (globalSeenSharedPools.has(stName)) continue;
                globalSeenSharedPools.add(stName);
              } else {
                const localKey = `${pnKey}:${stName}:${tot}`;
                if (globalSeenLocalPools.has(localKey)) continue;
                globalSeenLocalPools.add(localKey);
              }
              hasAnyPool = true;
              nodeStoragePoolCount++;
              if (stType === "lvmthin" || stType === "lvm") nodeLvmThinCount++;
              storageDiskUsed += used;
              storageDiskTotal += tot;
            }
          }
          if (hasAnyPool && storageDiskTotal > 0) {
            nodeDiskUsed = storageDiskUsed;
            nodeDiskTotal = storageDiskTotal;
          } else {
            nodeDiskUsed = nodeRootUsed;
            nodeDiskTotal = nodeRootTotal;
          }
          diskUsed += nodeDiskUsed;
          diskTotal += nodeDiskTotal;
        }
        nodeHealth.push({
          id: node.id,
          name: node.name,
          host: node.host,
          port: node.port,
          enabled: true,
          online: true,
          status: "online",
          pveNodes: pveNodeNames.length || 1,
          cpuPct: nodeOnlineCount > 0 ? Number((nodeCpuSum / Math.max(1, nodesList.length)).toFixed(1)) : 0,
          memUsed: nodeMemUsed,
          memTotal: nodeMemTotal,
          diskUsed: nodeDiskUsed,
          diskTotal: nodeDiskTotal,
          storagePools: nodeStoragePoolCount,
          lvmThinPools: nodeLvmThinCount
        });
        if (Array.isArray(tasksList)) {
          for (const t of tasksList) {
            const st = String(t.status || "").trim();
            if (st && st.toUpperCase() !== "OK" && st.toLowerCase() !== "unknown") {
              failedTasks.push({
                nodeId: node.id,
                nodeName: node.name,
                pveNode: t.node || pveNodeNames[0] || node.name,
                type: t.type || "task",
                status: st,
                upid: t.upid || "",
                starttime: t.starttime || 0,
                user: t.user || ""
              });
            }
          }
        }
      } catch (err) {
        const errMsg = String(err?.message || "Connection failed or timed out").slice(0, 260);
        offlineNodes.push({ id: node.id, name: node.name, host: node.host, port: node.port, error: errMsg });
        nodeHealth.push({ id: node.id, name: node.name, host: node.host, port: node.port, enabled: true, online: false, status: "offline", error: errMsg });
      }
    }))
  ]);

  failedTasks.sort((a, b) => Number(b.starttime || 0) - Number(a.starttime || 0));

  let totalIps = 0;
  let availableIps = 0;
  let templatesCount = 0;
  let depletedTemplates = [];
  try {
    totalIps = db.prepare("SELECT COUNT(*) AS c FROM template_ips").get().c;
    availableIps = db.prepare("SELECT COUNT(*) AS c FROM template_ips WHERE status='available'").get().c;
    templatesCount = db.prepare("SELECT COUNT(*) AS c FROM vm_templates").get().c;
    depletedTemplates = db.prepare(`
      SELECT t.id, t.name, n.name AS node_name, COUNT(i.id) AS total_ips,
             SUM(CASE WHEN i.status='available' THEN 1 ELSE 0 END) AS avail_ips
      FROM vm_templates t
      LEFT JOIN nodes n ON n.id = t.node_id
      INNER JOIN template_ips i ON i.template_id = t.id
      GROUP BY t.id
      HAVING total_ips > 0 AND avail_ips = 0
    `).all();
  } catch {}

  const recentLogs = db.prepare("SELECT a.*,u.username FROM audit_logs a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 30").all();
  let alertsClearedAtMs = 0;
  try {
    const clrRow = db.prepare("SELECT value FROM settings WHERE key='alerts_cleared_at'").get();
    if (clrRow && clrRow.value) {
      const parsed = Number(clrRow.value);
      alertsClearedAtMs = Number.isFinite(parsed) && parsed > 0 ? parsed : (Date.parse(clrRow.value) || 0);
    }
  } catch {}
  const filteredFailedTasks = alertsClearedAtMs > 0
    ? failedTasks.filter(t => !t.starttime || (Number(t.starttime) * 1000) > alertsClearedAtMs)
    : failedTasks;
  const rawErrorAuditLogs = db.prepare(`
    SELECT a.*, u.username
    FROM audit_logs a
    LEFT JOIN users u ON u.id=a.user_id
    WHERE lower(a.action) LIKE '%fail%'
       OR lower(a.action) LIKE '%error%'
       OR lower(a.action) LIKE '%denied%'
       OR lower(a.action) LIKE '%invalid%'
       OR lower(a.action) LIKE '%block%'
       OR lower(a.action) LIKE '%suspend%'
    ORDER BY a.id DESC
    LIMIT 12
  `).all();
  const errorAuditLogs = alertsClearedAtMs > 0
    ? rawErrorAuditLogs.filter(l => {
        const ts = Date.parse(String(l.created_at || "").replace(" ", "T") + (String(l.created_at || "").includes("Z") ? "" : "Z"));
        return !isNaN(ts) && ts > alertsClearedAtMs;
      })
    : rawErrorAuditLogs;

  res.json({
    version: versionInfo,
    users: usersCount,
    activeUsers: activeUsersCount,
    disabledUsers: disabledUsersCount,
    nodes: nodesRows.length,
    servers: serversCount,
    suspendedServers: suspendedCount,
    enabledNodes: enabledNodes.length,
    disabledNodes: disabledNodesCount,
    offlineNodes,
    nodeHealth,
    failedTasks: filteredFailedTasks.slice(0, 10),
    depletedTemplates,
    errorAuditLogs,
    capacity: {
      memUsed,
      memTotal,
      diskUsed,
      diskTotal,
      totalIps,
      availableIps,
      templatesCount
    },
    recentLogs
  });
});

app.post("/api/admin/overview/clear-alerts", requireAuth, requireAdmin, (req, res) => {
  try {
    const nowMs = String(Date.now());
    db.prepare("INSERT INTO settings(key, value) VALUES('alerts_cleared_at', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(nowMs);
    res.json({ ok: true, clearedAt: Number(nowMs), message: "Errors & system alerts cleared." });
  } catch (e) {
    res.status(500).json({ error: e.message || "Failed to clear alerts." });
  }
});
app.get("/api/admin/users", requireAuth, requireAdmin, (req, res) => {
  const users = db.prepare("SELECT id, uuid, username, email, role, active, created_at, avatar_url FROM users ORDER BY id DESC").all();
  let identities = [];
  try {
    identities = db.prepare("SELECT user_id, provider, provider_user_id, provider_username, linked_at FROM user_identities").all();
  } catch {}
  const identityMap = new Map();
  for (const ident of identities) {
    if (!identityMap.has(ident.user_id)) identityMap.set(ident.user_id, []);
    identityMap.get(ident.user_id).push(ident);
  }
  const result = users.map(u => ({
    ...safeUser(u),
    identities: identityMap.get(u.id) || []
  }));
  res.json({ users: result });
});
app.post("/api/admin/users", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const username = validateString(req.body.username, "Username", 32);
    const email = validateString(req.body.email, "Email", 120).toLowerCase();
    const password = validateString(req.body.password, "Password", 200);
    const role = req.body.role === "admin" ? "admin" : "user";
    if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username)) return res.status(400).json({ error: "Username must be 3–32 characters (letters, numbers, . _ -)." });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: "Enter a valid email address." });
    if (password.length < 12) return res.status(400).json({ error: "Password must be at least 12 characters." });
    const hash = await bcrypt.hash(password, 12);
    const userUuid = "usr_" + crypto.randomUUID();
    const result = db.prepare("INSERT INTO users(username,email,password_hash,role,uuid) VALUES(?,?,?,?,?)").run(username,email,hash,role,userUuid);
    audit(req.user.id, "user_create", `${username} (${role})`, req);
    res.status(201).json({ user: safeUser(db.prepare("SELECT * FROM users WHERE id=?").get(result.lastInsertRowid)) });
  } catch (e) { if (String(e.message).includes("UNIQUE")) e.status = 409; next(e); }
});
app.patch("/api/admin/users/:id", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const target = db.prepare("SELECT * FROM users WHERE id=?").get(id);
    if (!target) return res.status(404).json({ error: "User not found." });

    const newActive = typeof req.body.active === "boolean" ? (req.body.active ? 1 : 0) : (req.body.active !== undefined ? (Number(req.body.active) ? 1 : 0) : target.active);
    const newRole = req.body.role ? (req.body.role === "admin" ? "admin" : "user") : target.role;

    if (id === req.user.id && newActive === 0) {
      return res.status(400).json({ error: "You cannot disable your own administrator account." });
    }
    if (id === req.user.id && newRole !== "admin") {
      return res.status(400).json({ error: "You cannot revoke your own administrator role." });
    }

    if (target.role === "admin" && (newActive === 0 || newRole === "user")) {
      const activeAdminCount = db.prepare("SELECT COUNT(*) AS c FROM users WHERE role='admin' AND active=1 AND id!=?").get(id).c;
      if (activeAdminCount < 1) {
        return res.status(400).json({ error: "Cannot modify this user: platform must have at least one active administrator." });
      }
    }

    let newUsername = target.username;
    if (req.body.username && typeof req.body.username === "string" && req.body.username.trim() && req.body.username.trim() !== target.username) {
      const u = validateString(req.body.username.trim(), "Username", 32);
      if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(u)) {
        return res.status(400).json({ error: "Username must be 3–32 characters (letters, numbers, . _ -)." });
      }
      const existing = db.prepare("SELECT id FROM users WHERE username=? COLLATE NOCASE AND id!=?").get(u, id);
      if (existing) {
        return res.status(409).json({ error: "Username is already taken by another account." });
      }
      newUsername = u;
    }

    let newEmail = target.email;
    if (req.body.email && typeof req.body.email === "string" && req.body.email.trim() && req.body.email.trim().toLowerCase() !== target.email.toLowerCase()) {
      const e = validateString(req.body.email.trim().toLowerCase(), "Email", 120);
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) {
        return res.status(400).json({ error: "Please enter a valid email address." });
      }
      const existing = db.prepare("SELECT id FROM users WHERE email=? COLLATE NOCASE AND id!=?").get(e, id);
      if (existing) {
        return res.status(409).json({ error: "Email address is already in use by another account." });
      }
      newEmail = e;
    }

    let newHash = target.password_hash;
    if (req.body.password && typeof req.body.password === "string" && req.body.password.trim()) {
      const p = req.body.password.trim();
      if (p.length < 8) {
        return res.status(400).json({ error: "New password must be at least 8 characters long." });
      }
      newHash = await bcrypt.hash(p, 12);
    }

    const securityChanged = (newHash !== target.password_hash) || (newRole !== target.role) || (Number(newActive) !== Number(target.active));
    db.prepare(`
      UPDATE users SET
        username = ?,
        email = ?,
        password_hash = ?,
        role = ?,
        active = ?,
        session_version = COALESCE(session_version, 1) + ?
      WHERE id = ?
    `).run(newUsername, newEmail, newHash, newRole, newActive, securityChanged ? 1 : 0, id);

    audit(req.user.id, "user_edit", `Edited user #${id} (${newUsername}, role: ${newRole}, active: ${newActive})`, req);
    const updated = db.prepare("SELECT * FROM users WHERE id=?").get(id);
    res.json({ ok: true, user: safeUser(updated) });
  } catch (e) {
    if (String(e.message).includes("UNIQUE")) e.status = 409;
    next(e);
  }
});
app.delete("/api/admin/users/:id", requireAuth, requireAdmin, (req, res, next) => {
  try {
    const id = Number(req.params.id);
    if (id === req.user.id) return res.status(400).json({ error: "You cannot delete your own account." });
    const target = db.prepare("SELECT * FROM users WHERE id=?").get(id);
    if (!target) return res.status(404).json({ error: "User not found." });

    if (target.role === "admin") {
      const activeAdminCount = db.prepare("SELECT COUNT(*) AS c FROM users WHERE role='admin' AND active=1 AND id!=?").get(id).c;
      if (activeAdminCount < 1) {
        return res.status(400).json({ error: "Cannot delete the last active administrator." });
      }
    }

    db.prepare("DELETE FROM servers WHERE user_id=?").run(id);
    db.prepare("DELETE FROM users WHERE id=?").run(id);
    audit(req.user.id, "user_delete", `User ${id} (${target.username})`, req);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.get("/api/nodes/health", requireAuth, requireAdmin, (req, res) => {
  const nodes = db.prepare("SELECT id, name, host, port, enabled, muted, location, country_code FROM nodes WHERE enabled = 1").all();
  const list = nodes.map(n => {
    const h = nodeHealthState.get(n.id);
    return {
      id: n.id,
      name: n.name,
      host: n.host,
      port: n.port,
      muted: Boolean(n.muted),
      location: n.location || "",
      country_code: n.country_code || "",
      status: h ? h.status : "unknown",
      reason: h ? h.reason : null,
      message: h ? h.message : null,
      updated_at: h ? h.updatedAt : null
    };
  });
  res.json({ ok: true, nodes: list });
});

app.get("/api/admin/nodes", requireAuth, requireAdmin, (req, res) => {
  const nodes = db.prepare("SELECT id,name,host,port,token_id,tls_verify,enabled,muted,location,country_code,created_at FROM nodes ORDER BY id DESC").all();
  res.json({ nodes });
});
app.post("/api/admin/nodes", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const name = validateString(req.body.name, "Node name", 60);
    const rawHost = validateString(req.body.host, "Node host", 320);
    const tokenId = validateString(req.body.tokenId, "API token ID", 180);
    const tokenSecret = validateString(req.body.tokenSecret, "API token secret", 300);
    const location = String(req.body.location || "").trim().slice(0, 80);
    const countryCode = normalizeCountryCode(req.body.countryCode || req.body.country_code);
    const muted = (req.body.muted === true || req.body.muted === "true" || req.body.muted === 1 || req.body.muted === "1") ? 1 : 0;

    const dup = db.prepare("SELECT id FROM nodes WHERE name = ? COLLATE NOCASE").get(name);
    if (dup) {
      return res.status(409).json({ error: `A Proxmox node named "${name}" already exists.` });
    }

    const normalized = normalizeNodeConnectionInput(rawHost, req.body.port, 8006);
    const requestedPort = normalized.port;
    const tlsVerify = (req.body.tlsVerify === false || req.body.tlsVerify === "false" || req.body.tlsVerify === 0 || req.body.tlsVerify === "0") ? 0 : 1;
    const tokenSecretEnc = encrypt(tokenSecret);

    const candidateNode = {
      id: 0,
      name,
      host: normalized.host,
      port: normalized.port,
      token_id: tokenId,
      token_secret_enc: tokenSecretEnc,
      tls_verify: tlsVerify,
      enabled: 1,
      muted
    };

    // Verify connectivity and auto-resolve Cloudflare proxy HTTPS port BEFORE inserting into SQLite
    await pve(candidateNode, "GET", "/version", undefined, { skipHealthAlert: true });

    const finalPort = Number(candidateNode.port || requestedPort);
    const portSwitched = finalPort !== requestedPort;

    const result = db.prepare("INSERT INTO nodes(name,host,port,token_id,token_secret_enc,tls_verify,muted,location,country_code) VALUES(?,?,?,?,?,?,?,?,?)")
      .run(name, normalized.host, finalPort, tokenId, tokenSecretEnc, tlsVerify, muted, location, countryCode);
    const savedNode = db.prepare("SELECT * FROM nodes WHERE id=?").get(result.lastInsertRowid);
    markNodeOnline(savedNode);

    let warning = null;
    try {
      const perms = await pve(savedNode, "GET", "/access/permissions");
      if (!perms || Object.keys(perms).length === 0) {
        warning = "API token has no permissions assigned in Proxmox VE. Please assign an ACL permission (e.g. 'PVEVMAdmin' or 'Administrator' on '/') in Proxmox VE under Datacenter -> Permissions.";
      }
    } catch {}

    audit(req.user.id, "node_create", `${name} (${normalized.host}:${finalPort})`, req);
    const baseMsg = portSwitched
      ? `Node connected via Cloudflare Proxy (auto-configured port ${finalPort}) and saved.`
      : "Node connected and saved.";
    res.status(201).json({
      ok: true,
      id: result.lastInsertRowid,
      host: normalized.host,
      port: finalPort,
      message: warning ? `${baseMsg} Warning: ${warning}` : baseMsg,
      warning
    });
  } catch (e) {
    if (String(e.message).includes("UNIQUE")) e.status = 409;
    next(e);
  }
});
app.post("/api/admin/nodes/:id/test", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const node = db.prepare("SELECT * FROM nodes WHERE id=?").get(Number(req.params.id));
    if (!node) return res.status(404).json({ error: "Node not found." });
    const prevPort = Number(node.port);
    const version = await pve(node, "GET", "/version");
    const portChanged = Number(node.port) !== prevPort;

    let warning = null;
    try {
      const perms = await pve(node, "GET", "/access/permissions");
      if (!perms || Object.keys(perms).length === 0) {
        warning = "API token has no permissions assigned in Proxmox VE. In Proxmox (Datacenter -> Permissions), add an API Token Permission for this token with Path '/' and Role 'PVEVMAdmin' (or uncheck Privilege Separation).";
      }
    } catch {}

    let pveNodes = [];
    try {
      const nodesList = await pve(node, "GET", "/nodes");
      if (Array.isArray(nodesList)) pveNodes = nodesList.map(n => n.node).filter(Boolean);
    } catch {}

    res.json({ ok: true, version, warning, pveNodes, port: Number(node.port), autoDetectedPort: portChanged ? Number(node.port) : null });
  } catch (e) { next(e); }
});
async function updateNodeHandler(req, res, next) {
  try {
    const id = Number(req.params.id);
    const node = db.prepare("SELECT * FROM nodes WHERE id=?").get(id);
    if (!node) return res.status(404).json({ error: "Node not found." });

    // If only toggling enabled or muted:
    const bodyKeys = Object.keys(req.body);
    if (bodyKeys.length === 1 && typeof req.body.enabled !== "undefined") {
      const enabledVal = req.body.enabled === true || req.body.enabled === 1 ? 1 : 0;
      db.prepare("UPDATE nodes SET enabled=? WHERE id=?").run(enabledVal, id);
      invalidateNodeVmCache(id);
      audit(req.user.id, "node_toggle", `Node ${id} (${node.name}) enabled=${enabledVal}`, req);
      return res.json({ ok: true, message: `Node ${enabledVal ? "enabled" : "disabled"}.` });
    }
    if (bodyKeys.length === 1 && typeof req.body.muted !== "undefined") {
      const mutedVal = req.body.muted === true || req.body.muted === "true" || req.body.muted === 1 || req.body.muted === "1" ? 1 : 0;
      db.prepare("UPDATE nodes SET muted=? WHERE id=?").run(mutedVal, id);
      const h = nodeHealthState.get(id);
      if (h) h.muted = Boolean(mutedVal);
      audit(req.user.id, "node_mute", `Node ${id} (${node.name}) muted=${mutedVal}`, req);
      return res.json({ ok: true, muted: Boolean(mutedVal), message: mutedVal ? `Down notifications muted for "${node.name}".` : `Down notifications unmuted for "${node.name}".` });
    }

    // Full node update:
    const name = validateString(req.body.name || node.name, "Node name", 60);
    const rawHost = validateString(req.body.host || node.host, "Node host", 320);
    const normalized = normalizeNodeConnectionInput(rawHost, req.body.port || node.port || 8006, 8006);
    const requestedPort = normalized.port;
    const tokenId = validateString(req.body.tokenId || node.token_id, "API token ID", 180);
    const tlsVerify = typeof req.body.tlsVerify !== "undefined" ? (req.body.tlsVerify === true || req.body.tlsVerify === "true" || req.body.tlsVerify === 1 ? 1 : 0) : node.tls_verify;
    const enabled = typeof req.body.enabled !== "undefined" ? (req.body.enabled === true || req.body.enabled === "true" || req.body.enabled === 1 ? 1 : 0) : node.enabled;
    const muted = typeof req.body.muted !== "undefined" ? (req.body.muted === true || req.body.muted === "true" || req.body.muted === 1 || req.body.muted === "1" ? 1 : 0) : (node.muted ? 1 : 0);
    const location = typeof req.body.location !== "undefined" ? String(req.body.location || "").trim().slice(0, 80) : (node.location || "");
    const countryCode = typeof req.body.countryCode !== "undefined" || typeof req.body.country_code !== "undefined"
      ? normalizeCountryCode(req.body.countryCode ?? req.body.country_code)
      : (node.country_code || "");

    let tokenSecretEnc = node.token_secret_enc;
    if (req.body.tokenSecret && typeof req.body.tokenSecret === "string" && req.body.tokenSecret.trim()) {
      tokenSecretEnc = encrypt(req.body.tokenSecret.trim());
    }

    // Verify Proxmox connection with updated credentials (supports Cloudflare proxy auto-port resolution)
    const updatedNode = { ...node, name, host: normalized.host, port: requestedPort, token_id: tokenId, token_secret_enc: tokenSecretEnc, tls_verify: tlsVerify, muted };
    await pve(updatedNode, "GET", "/version", undefined, { skipHealthAlert: true });
    const finalPort = Number(updatedNode.port || requestedPort);

    let warning = null;
    try {
      const perms = await pve(updatedNode, "GET", "/access/permissions", undefined, { skipHealthAlert: true });
      if (!perms || Object.keys(perms).length === 0) {
        warning = "API token has no permissions assigned in Proxmox VE. Please assign an ACL permission (e.g. 'PVEVMAdmin' or 'Administrator' on '/') in Proxmox VE under Datacenter -> Permissions.";
      }
    } catch {}

    db.prepare(`
      UPDATE nodes 
      SET name=?, host=?, port=?, token_id=?, token_secret_enc=?, tls_verify=?, enabled=?, muted=?, location=?, country_code=?
      WHERE id=?
    `).run(name, normalized.host, finalPort, tokenId, tokenSecretEnc, tlsVerify, enabled, muted, location, countryCode, id);

    markNodeOnline({ ...updatedNode, id, port: finalPort });
    invalidateNodeVmCache(id);

    audit(req.user.id, "node_update", `Node ${id} (${name}) -> ${normalized.host}:${finalPort}`, req);
    const baseMsg = finalPort !== requestedPort
      ? `Node updated and connected via Cloudflare Proxy (port ${finalPort}).`
      : "Node updated and verified successfully.";
    res.json({ ok: true, host: normalized.host, port: finalPort, message: warning ? `${baseMsg} Warning: ${warning}` : baseMsg, warning });
  } catch (e) {
    if (String(e.message).includes("UNIQUE")) e.status = 409;
    next(e);
  }
}

app.patch("/api/admin/nodes/:id", requireAuth, requireAdmin, updateNodeHandler);
app.put("/api/admin/nodes/:id", requireAuth, requireAdmin, updateNodeHandler);

app.delete("/api/admin/nodes/:id", requireAuth, requireAdmin, (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const node = db.prepare("SELECT * FROM nodes WHERE id=?").get(id);
    if (!node) return res.status(404).json({ error: "Node not found." });
    const count = db.prepare("SELECT COUNT(*) AS c FROM servers WHERE node_id=?").get(id).c;
    if (count > 0) {
      return res.status(409).json({ error: `Cannot delete node: ${count} assigned VPS record(s) are linked to this node. Please delete or reassign them first.` });
    }
    db.prepare("DELETE FROM nodes WHERE id=?").run(id);
    invalidateNodeVmCache(id);
    audit(req.user.id, "node_delete", `Node ${id} (${node.name})`, req);
    res.json({ ok: true, message: `Node "${node.name}" deleted successfully.` });
  } catch (e) { next(e); }
});

// Active one-time Proxmox node root shell sessions (60s TTL, admin-only)
const activeNodeShellSessions = new Map();

function cleanNodeShellSessions() {
  const now = Date.now();
  for (const [id, sess] of activeNodeShellSessions.entries()) {
    if (now - sess.createdAt > 60000) {
      activeNodeShellSessions.delete(id);
    }
  }
}

app.post("/api/admin/nodes/:id/shell", requireAuth, requireAdmin, consoleRateLimiter, async (req, res, next) => {
  try {
    if (req.apiKey) {
      return res.status(403).json({ error: "API keys cannot open interactive Proxmox node root shells. Sign in as an Administrator in the panel." });
    }
    const id = Number(req.params.id);
    const node = db.prepare("SELECT * FROM nodes WHERE id=?").get(id);
    if (!node) return res.status(404).json({ error: "Node not found." });
    if (!node.enabled) return res.status(400).json({ error: "Proxmox node is disabled. Enable the node first to launch Root Shell." });

    let pveNode = String(req.body?.pveNode || "").trim();
    if (!pveNode) {
      const cached = pvePrimaryNodeCache.get(id);
      if (cached?.pveNode) {
        pveNode = cached.pveNode;
      } else {
        try {
          const nodesList = await pve(node, "GET", "/nodes", undefined, { timeout: 8000 });
          if (Array.isArray(nodesList) && nodesList[0]?.node) {
            pveNode = nodesList[0].node;
            pvePrimaryNodeCache.set(id, { ts: Date.now(), pveNode, nodesList });
          }
        } catch (_) {}
      }
    }
    if (!pveNode) {
      pveNode = node.name.toLowerCase().replace(/[^a-z0-9_-]/g, "");
    }

    let pveData;
    try {
      pveData = await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/termproxy`, undefined, { timeout: 10000 });
    } catch (err) {
      const msg = String(err?.message || "");
      if (/permission|Sys\.Console|403/i.test(msg)) {
        return res.status(403).json({
          error: `Proxmox rejected Node Shell access on "${pveNode}": API token "${node.token_id}" needs Sys.Console permission (e.g. Administrator role or root@pam ACL on '/').`
        });
      }
      throw err;
    }

    if (!pveData || !pveData.port || !pveData.ticket || !pveData.user) {
      throw new Error("Proxmox did not return valid node termproxy credentials.");
    }

    cleanNodeShellSessions();
    const sessionId = crypto.randomBytes(24).toString("hex");
    activeNodeShellSessions.set(sessionId, {
      isNodeShell: true,
      node,
      pveNode,
      pveData,
      userId: req.user.id,
      userRole: "admin",
      createdAt: Date.now()
    });

    audit(req.user.id, "NODE_SHELL_OPEN", `Opened Proxmox host root shell on node #${id} (${node.name} / ${pveNode})`, req);

    res.json({
      ok: true,
      sessionId,
      nodeId: node.id,
      nodeName: node.name,
      pveNode
    });
  } catch (e) {
    next(e);
  }
});

app.get("/api/admin/nodes/:id/details", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const node = db.prepare("SELECT id, name, host, port, token_id, tls_verify, enabled, muted, location, country_code, created_at, token_secret_enc FROM nodes WHERE id=?").get(id);
    if (!node) return res.status(404).json({ error: "Node not found." });

    // 1. Resolve internal PVE node name (with short in-memory cache)
    let pveNode = "";
    let pveNodesList = [];
    const cachedNodeMeta = pvePrimaryNodeCache.get(id);
    if (cachedNodeMeta && (Date.now() - cachedNodeMeta.ts) < 60000) {
      pveNode = cachedNodeMeta.pveNode;
      pveNodesList = cachedNodeMeta.nodesList;
    } else {
      try {
        const nodesData = await pve(node, "GET", "/nodes", undefined, { timeout: 8000 });
        if (Array.isArray(nodesData)) {
          pveNodesList = nodesData;
          pveNode = nodesData[0]?.node || "";
          pvePrimaryNodeCache.set(id, { ts: Date.now(), pveNode, nodesList: pveNodesList });
        }
      } catch (err) {
        console.warn("Could not query /nodes:", err.message);
      }
    }
    if (!pveNode) {
      pveNode = node.name.toLowerCase().replace(/[^a-z0-9_-]/g, "");
    }

    // 2. Query node status, version, network, storage, VMs (cached), and rrd in parallel with bounded timeouts
    const [verResult, statusResult, netResult, storageResult, vmResult, rrdResult] = await Promise.allSettled([
      pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/version`, undefined, { timeout: 8000 }).catch(() => pve(node, "GET", "/version", undefined, { timeout: 8000 })),
      pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/status`, undefined, { timeout: 8000 }),
      pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/network`, undefined, { timeout: 8000 }),
      pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/storage`, undefined, { timeout: 8000 }).catch(() => pve(node, "GET", "/storage", undefined, { timeout: 8000 })),
      getNodeClusterVmsCached(node, { timeout: 8000 }).then(r => (r.ok ? r.items : [])),
      pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/rrddata?timeframe=hour`, undefined, { timeout: 6000 })
    ]);

    const version = verResult.status === "fulfilled" ? verResult.value : null;
    const status = statusResult.status === "fulfilled" ? statusResult.value : null;
    const statusSysAuditRequired = statusResult.status === "rejected" && String(statusResult.reason?.message || "").includes("Sys.Audit");
    const network = netResult.status === "fulfilled" && Array.isArray(netResult.value) ? netResult.value : [];
    const storage = storageResult.status === "fulfilled" && Array.isArray(storageResult.value) ? storageResult.value : [];
    const allVms = vmResult.status === "fulfilled" && Array.isArray(vmResult.value) ? vmResult.value : [];
    const rrd = rrdResult.status === "fulfilled" && Array.isArray(rrdResult.value) ? rrdResult.value : [];

    // Filter VMs for this specific node (or fallback to probing if cluster/resources was restricted)
    let nodeVms = allVms.filter(v => !v.node || v.node === pveNode);
    if (nodeVms.length === 0) {
      try {
        const qemu = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/qemu`);
        if (Array.isArray(qemu)) nodeVms.push(...qemu.map(x => ({ ...x, type: "qemu", node: pveNode })));
      } catch {}
      try {
        const lxc = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/lxc`);
        if (Array.isArray(lxc)) nodeVms.push(...lxc.map(x => ({ ...x, type: "lxc", node: pveNode })));
      } catch {}
    }

    // Map panel servers to see which VMs are assigned
    const assignedServers = db.prepare("SELECT id, vmid, name, user_id FROM servers WHERE node_id=?").all(id);
    const assignedMap = new Map();
    for (const s of assignedServers) assignedMap.set(Number(s.vmid), s.id);

    let allocatedCpu = 0;
    let allocatedMem = 0;
    let allocatedDisk = 0;
    let runningCount = 0;
    let stoppedCount = 0;

    for (const v of nodeVms) {
      if (v.status === "running") runningCount++;
      else stoppedCount++;
      allocatedCpu += Number(v.maxcpu || v.cpus || 0);
      allocatedMem += Number(v.maxmem || 0);
      allocatedDisk += Number(v.maxdisk || 0);
      v.assignedServerId = assignedMap.get(Number(v.vmid)) || null;
    }

    const nodeClusterInfo = pveNodesList.find(n => n.node === pveNode) || pveNodesList[0] || null;

    res.json({
      ok: true,
      node: {
        id: node.id,
        name: node.name,
        host: node.host,
        port: node.port,
        token_id: node.token_id,
        tls_verify: node.tls_verify,
        enabled: node.enabled,
        muted: Boolean(node.muted),
        location: node.location || "",
        country_code: node.country_code || "",
        created_at: node.created_at
      },
      pveNode,
      clusterInfo: nodeClusterInfo,
      version,
      status,
      statusSysAuditRequired,
      network,
      storage,
      rrd,
      vmSummary: {
        total: nodeVms.length,
        running: runningCount,
        stopped: stoppedCount,
        allocatedCpu,
        allocatedMem,
        allocatedDisk
      },
      vms: nodeVms.map(v => ({
        vmid: v.vmid,
        name: v.name || `VM ${v.vmid}`,
        type: v.type,
        status: v.status,
        cpu: v.cpu || 0,
        maxcpu: v.maxcpu || 0,
        mem: v.mem || 0,
        maxmem: v.maxmem || 0,
        disk: v.disk || 0,
        maxdisk: v.maxdisk || 0,
        uptime: v.uptime || 0,
        netin: v.netin || 0,
        netout: v.netout || 0,
        diskread: v.diskread || 0,
        diskwrite: v.diskwrite || 0,
        assignedServerId: v.assignedServerId
      }))
    });
  } catch (e) {
    next(e);
  }
});

app.get("/api/admin/proxmox/nodes/:nodeId/resources", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const node = getNode(Number(req.params.nodeId));
    let resources = [];
    try {
      const clusterRes = await pve(node, "GET", "/cluster/resources?type=vm");
      if (Array.isArray(clusterRes)) resources = clusterRes;
    } catch {}

    if (resources.length === 0) {
      try {
        const nodesList = await pve(node, "GET", "/nodes");
        if (Array.isArray(nodesList)) {
          for (const n of nodesList) {
            try {
              const qemu = await pve(node, "GET", `/nodes/${encodeURIComponent(n.node)}/qemu`);
              if (Array.isArray(qemu)) {
                resources.push(...qemu.map(x => ({ ...x, type: "qemu", node: n.node })));
              }
            } catch {}
            try {
              const lxc = await pve(node, "GET", `/nodes/${encodeURIComponent(n.node)}/lxc`);
              if (Array.isArray(lxc)) {
                resources.push(...lxc.map(x => ({ ...x, type: "lxc", node: n.node })));
              }
            } catch {}
          }
        }
      } catch {}
    }
    res.json({ resources });
  } catch (e) { next(e); }
});

app.get("/api/admin/servers/create/options", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const nodes = db.prepare("SELECT id, name, host, port FROM nodes WHERE enabled=1 ORDER BY id DESC").all();
    const users = db.prepare("SELECT id, username, email, role FROM users WHERE active=1 ORDER BY username ASC").all();

    if (nodes.length === 0) {
      return res.json({ ok: true, nodes: [], users, error: "No enabled Proxmox nodes found." });
    }

    const requestedNodeId = req.query.nodeId ? Number(req.query.nodeId) : nodes[0].id;
    const node = getNode(requestedNodeId);

    // Resolve internal node name
    let pveNode = "";
    try {
      const nodesList = await pve(node, "GET", "/nodes");
      if (Array.isArray(nodesList)) {
        const found = nodesList.find(n => n.node === node.name || n.status === "online") || nodesList[0];
        pveNode = found?.node || "";
      }
    } catch {}
    if (!pveNode) pveNode = node.name.toLowerCase().replace(/[^a-z0-9_-]/g, "");

    // 1. Node system stats & hardware summary
    let nodeStats = null;
    try {
      const statusRes = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/status`);
      if (statusRes) {
        nodeStats = {
          node: pveNode,
          cpuModel: statusRes.cpuinfo?.model || "",
          cpus: statusRes.cpuinfo?.cpus || statusRes.cpus || 0,
          memoryTotal: statusRes.memory?.total || 0,
          memoryFree: statusRes.memory?.free || 0,
          memoryUsed: statusRes.memory?.used || 0,
          pveVersion: statusRes.pveversion || ""
        };
      }
    } catch {}

    // 2. Next free VMID
    let nextVmid = 100;
    try {
      const nid = await pve(node, "GET", "/cluster/nextid");
      if (nid) nextVmid = Number(nid);
    } catch {
      const maxRow = db.prepare("SELECT MAX(vmid) as max FROM servers WHERE node_id=?").get(node.id);
      nextVmid = (maxRow?.max || 100) + 1;
    }

    // 3. QEMU Templates (Real templates on this node or cluster)
    let qemuTemplates = [];
    try {
      const allVms = await pve(node, "GET", "/cluster/resources?type=vm");
      if (Array.isArray(allVms)) {
        qemuTemplates = allVms
          .filter(v => v.template === 1 && v.type === "qemu" && (v.node === pveNode || !v.node))
          .map(v => ({
            id: v.vmid,
            vmid: v.vmid,
            name: v.name || `Template ${v.vmid}`,
            type: "qemu",
            node: v.node || pveNode,
            disk: v.maxdisk || 0,
            mem: v.maxmem || 0,
            cpus: v.maxcpu || 1
          }));
      }
    } catch {}
    if (qemuTemplates.length === 0) {
      try {
        const qList = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/qemu`);
        if (Array.isArray(qList)) {
          qemuTemplates = qList
            .filter(v => v.template === 1)
            .map(v => ({
              id: v.vmid,
              vmid: v.vmid,
              name: v.name || `Template ${v.vmid}`,
              type: "qemu",
              node: pveNode,
              disk: v.maxdisk || 0,
              mem: v.maxmem || 0,
              cpus: v.maxcpu || 1
            }));
        }
      } catch {}
    }

    // 4. Storages: query real storages on this node
    let allStorages = [];
    let vmStorages = [];
    let ctStorages = [];
    let isoStorages = [];
    let vztmplStorages = [];
    try {
      const stList = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/storage`);
      if (Array.isArray(stList)) {
        allStorages = stList.map(s => ({
          storage: s.storage,
          type: s.type || "",
          content: s.content || "",
          avail: s.avail || 0,
          total: s.total || 0,
          used: s.used || 0,
          shared: s.shared === 1,
          enabled: s.enabled !== 0 && s.active !== 0
        }));

        vmStorages = allStorages.filter(s => s.enabled && s.content.includes("images"));
        ctStorages = allStorages.filter(s => s.enabled && s.content.includes("rootdir"));
        isoStorages = allStorages.filter(s => s.enabled && s.content.includes("iso"));
        vztmplStorages = allStorages.filter(s => s.enabled && s.content.includes("vztmpl"));
      }
    } catch {}

    const diskStorages = allStorages.filter(s => s.enabled && (s.content.includes("images") || s.content.includes("rootdir")));

    // 5. ISOs across real ISO storages
    let isoList = [];
    try {
      const searchStorages = isoStorages.length > 0 ? isoStorages.map(s => s.storage) : ["local"];
      for (const st of searchStorages) {
        try {
          const res = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/storage/${encodeURIComponent(st)}/content?content=iso`);
          if (Array.isArray(res)) {
            for (const item of res) {
              if (item.volid) {
                isoList.push({
                  volid: item.volid,
                  name: item.volid.split("/").pop() || item.volid,
                  storage: st,
                  size: item.size || 0,
                  format: item.format || "iso"
                });
              }
            }
          }
        } catch {}
      }
    } catch {}

    // 6. LXC Templates: (A) Locally downloaded vztmpl + (B) Online appliance repository
    let localLxcTemplates = [];
    try {
      const vzStorages = vztmplStorages.length > 0 ? vztmplStorages.map(s => s.storage) : ["local"];
      for (const st of vzStorages) {
        try {
          const res = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/storage/${encodeURIComponent(st)}/content?content=vztmpl`);
          if (Array.isArray(res)) {
            for (const item of res) {
              if (item.volid) {
                localLxcTemplates.push({
                  volid: item.volid,
                  package: item.volid.split("/").pop(),
                  name: item.volid.split("/").pop(),
                  storage: st,
                  size: item.size || 0,
                  isLocal: true
                });
              }
            }
          }
        } catch {}
      }
    } catch {}

    let onlineLxcTemplates = [];
    try {
      const apl = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/aplinfo`);
      if (Array.isArray(apl)) {
        const x64 = apl.filter(x => x.architecture === "amd64" || !x.architecture);
        onlineLxcTemplates = x64.map(x => ({
          volid: x.template,
          package: x.package,
          name: x.headline || x.package,
          section: x.section || "system",
          version: x.version || "",
          description: x.description || "",
          isLocal: false
        }));
      }
    } catch {}

    // Combined LXC templates list
    let lxcTemplates = [...localLxcTemplates];
    if (onlineLxcTemplates.length > 0) {
      for (const onl of onlineLxcTemplates) {
        if (!lxcTemplates.some(t => t.volid === onl.volid || t.package === onl.package)) {
          lxcTemplates.push(onl);
        }
      }
    }

    // 7 & 8. Live Network Bridges, CPU Models & Machine Types from Proxmox VE
    const { bridges, cpuModels, machineTypes } = await fetchProxmoxNodeCapabilities(node, pveNode);

    // 9. Check Datastore permissions
    let datastorePermissionRequired = false;
    try {
      const perms = await pve(node, "GET", "/access/permissions");
      const storagePerms = perms?.["/storage"] || perms?.["/"] || {};
      if (!storagePerms["Datastore.AllocateSpace"] && !storagePerms["Administrator"]) {
        datastorePermissionRequired = true;
      }
    } catch {}

    res.json({
      ok: true,
      selectedNodeId: node.id,
      pveNode,
      nodeStats,
      nodes,
      users,
      nextVmid,
      qemuTemplates,
      lxcTemplates,
      localLxcTemplates,
      isoList,
      storages: diskStorages,
      vmStorages,
      ctStorages,
      isoStorages,
      vztmplStorages,
      allStorages,
      cpuModels,
      machineTypes,
      bridges,
      datastorePermissionRequired
    });
  } catch (e) {
    next(e);
  }
});

app.post("/api/admin/servers/create", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const userId = Number(req.body.userId);
    const nodeId = Number(req.body.nodeId);
    const vmid = Number(req.body.vmid);
    const name = validateString(req.body.name, "Server name", 80);
    const type = req.body.type === "lxc" ? "lxc" : "qemu";
    const provisionMethod = (req.body.provisionMethod === "iso" || req.body.source === "iso") ? "iso" : (req.body.source === "none" ? "none" : "template");

    const createDurationDays = req.body.duration_days !== undefined && req.body.duration_days !== null ? Number(req.body.duration_days) : (req.body.duration ? Number(req.body.duration) : 0);
    const createExplicitExpiresAt = req.body.expires_at || null;
    const { expires_at: serverExpiresAt, duration_days: serverDurationDays } = computeServerExpiry(createDurationDays, createExplicitExpiresAt, 0);

    if (!Number.isInteger(userId) || !Number.isInteger(nodeId) || !Number.isInteger(vmid) || vmid < 100) {
      return res.status(400).json({ error: "Invalid user, node, or VMID (must be >= 100)." });
    }
    const user = db.prepare("SELECT id, username FROM users WHERE id=? AND active=1").get(userId);
    if (!user) return res.status(404).json({ error: "Active user not found." });

    const node = getNode(nodeId);

    // Resolve internal node name
    let pveNode = "";
    try {
      const nodesList = await pve(node, "GET", "/nodes");
      if (Array.isArray(nodesList)) {
        const found = nodesList.find(n => n.node === node.name || n.status === "online") || nodesList[0];
        pveNode = found?.node || "";
      }
    } catch {}
    if (!pveNode) pveNode = node.name.toLowerCase().replace(/[^a-z0-9_-]/g, "");

    // Check if VMID is already taken in panel database
    const existingInDb = db.prepare("SELECT id FROM servers WHERE node_id=? AND vmid=?").get(nodeId, vmid);
    if (existingInDb) {
      return res.status(409).json({ error: `A VPS with VMID ${vmid} already exists in the panel database.` });
    }

    // CPU Specifications
    const cores = Math.max(1, Math.min(128, Number(req.body.cores || 2)));
    const sockets = Math.max(1, Math.min(128, Number(req.body.sockets || 1)));
    const cpu = validateString(req.body.cpu || "host", "CPU Model", 50);
    const numa = req.body.numa === true || req.body.numa === "true" || req.body.numa === 1 || req.body.numa === "1";

    // Memory Specifications
    const memory = Math.max(256, Math.min(1048576, Number(req.body.memory || 2048)));
    const balloon = req.body.balloon != null && req.body.balloon !== "" && Number(req.body.balloon) > 0 ? Number(req.body.balloon) : null;
    const swap = Math.max(0, Math.min(65536, Number(req.body.swap != null ? req.body.swap : 512)));

    // Storage & Disk Configuration
    const diskSize = Math.max(1, Math.min(50000, Number(req.body.disk || req.body.diskSize || req.body.disk_size || 25)));
    const storage = validateString(req.body.storage || "local-lvm", "Storage", 50);
    const diskBus = ["scsi", "virtio", "sata", "ide"].includes(req.body.diskBus) ? req.body.diskBus : "scsi";
    const diskCache = ["none", "writeback", "writethrough", "directsync", "unsafe"].includes(req.body.diskCache) ? req.body.diskCache : "none";
    const discard = req.body.discard !== false && req.body.discard !== "false" && req.body.discard !== 0;
    const ssd = req.body.ssd !== false && req.body.ssd !== "false" && req.body.ssd !== 0;
    const iothread = req.body.iothread !== false && req.body.iothread !== "false" && req.body.iothread !== 0;

    // QEMU System Options
    const machine = normalizePveMachine(req.body.machine) || "q35";
    const bios = req.body.bios === "ovmf" ? "ovmf" : "seabios";
    const allowedVgas = ["std", "virtio", "virtio-gl", "qxl", "qxl2", "qxl3", "qxl4", "vmware", "cirrus", "serial0", "serial1", "serial2", "serial3", "none"];
    const vga = allowedVgas.includes(req.body.vga) ? req.body.vga : "std";
    const rawScsiHw = req.body.scsihw === "virtio-scsi" ? "virtio-scsi-pci" : (req.body.scsihw === "megaraid" ? "megasas" : req.body.scsihw);
    const scsihw = ["virtio-scsi-single", "virtio-scsi-pci", "lsi", "lsi53c810", "megasas", "pvscsi"].includes(rawScsiHw) ? rawScsiHw : "virtio-scsi-single";

    // Network & IP Settings
    const bridge = validateString(req.body.bridge || "vmbr0", "Bridge", 30);
    const netModel = ["virtio", "e1000", "e1000e", "rtl8139", "vmxnet3", "ne2k_pci", "pcnet"].includes(req.body.netModel) ? req.body.netModel : "virtio";
    const netifName = req.body.netifName && typeof req.body.netifName === "string" ? req.body.netifName.trim() : "eth0";
    const vlan = req.body.vlan ? Number(req.body.vlan) : null;
    const mac = req.body.mac && typeof req.body.mac === "string" && req.body.mac.trim() ? req.body.mac.trim() : null;
    const firewall = req.body.firewall !== false && req.body.firewall !== "false" && req.body.firewall !== 0 && req.body.firewall !== "0";
    const rateLimit = req.body.rateLimit && Number(req.body.rateLimit) > 0 ? Number(req.body.rateLimit) : null;

    const net = buildIpConfig(req.body.ip4Type, req.body.ip4Address, req.body.ip4Gateway, req.body.ip6Type, req.body.ip6Address, req.body.ip6Gateway);

    // DNS Settings
    const searchDomain = req.body.searchDomain && typeof req.body.searchDomain === "string" ? req.body.searchDomain.trim() : "";
    const nameServers = req.body.nameServers && typeof req.body.nameServers === "string" ? req.body.nameServers.trim() : "";

    // Credentials & Keys
    const password = req.body.password && typeof req.body.password === "string" ? req.body.password.trim() : "";
    const sshKey = req.body.sshKey && typeof req.body.sshKey === "string" ? req.body.sshKey.trim() : "";
    const ciUser = req.body.ciUser && typeof req.body.ciUser === "string" && req.body.ciUser.trim() ? req.body.ciUser.trim() : "root";

    // Boot & Startup Options
    const onboot = req.body.onboot === true || req.body.onboot === "true" || req.body.onboot === 1 || req.body.onboot === "1";
    const startAfterCreate = req.body.start !== false && req.body.startAfterCreate !== false && req.body.start !== "false" && req.body.startAfterCreate !== "false";

    // Container / QEMU Options
    const unprivileged = req.body.unprivileged !== false && req.body.unprivileged !== "false";
    const nesting = req.body.nesting !== false && req.body.nesting !== "false";
    const keyctl = req.body.keyctl === true || req.body.keyctl === "true" || req.body.keyctl === 1 || req.body.keyctl === "1";
    const fuse = req.body.fuse === true || req.body.fuse === "true" || req.body.fuse === 1 || req.body.fuse === "1";
    const ciUpgrade = req.body.ciUpgrade === true || req.body.ciUpgrade === "true" || req.body.ciUpgrade === 1 || req.body.ciUpgrade === "1";
    const qemuAgent = req.body.qemuAgent !== false && req.body.qemuAgent !== "false";

    if (provisionMethod === "template" && password.length < 8) {
      return res.status(400).json({ error: "Root password must be at least 8 characters long." });
    }

    // Execution
    if (type === "qemu") {
      if (provisionMethod === "template") {
        const templateId = Number(req.body.templateId);
        if (!Number.isInteger(templateId) || templateId < 100) {
          return res.status(400).json({ error: "Please select a valid QEMU template." });
        }

        // Clone template
        try {
          const cloneTask = await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/qemu/${templateId}/clone`, {
            newid: vmid,
            name,
            full: 1,
            storage
          });
          await waitForPveTask(node, pveNode, cloneTask, 180);
        } catch (err) {
          if (String(err.message).includes("AllocateSpace")) {
            return res.status(403).json({
              error: "Proxmox permission required: Datastore.AllocateSpace. Please add role 'PVEDatastoreUser' or 'Administrator' to API token in Proxmox VE (Datacenter -> Permissions)."
            });
          }
          throw new Error(`Failed to clone VM template: ${err.message}`);
        }

        // Build net0 string
        let net0Str = `${netModel}`;
        if (mac) net0Str += `=${mac}`;
        net0Str += `,bridge=${bridge}`;
        if (vlan) net0Str += `,tag=${vlan}`;
        if (firewall) net0Str += `,firewall=1`;
        if (rateLimit) net0Str += `,rate=${rateLimit}`;

        // Build Cloud-Init ipconfig0 string
        let ipconfig0Str = "";
        if (net.ip4Type === "static" && net.ip4) {
          ipconfig0Str = `ip=${net.ip4}`;
          if (net.gw4) ipconfig0Str += `,gw=${net.gw4}`;
        } else {
          ipconfig0Str = "ip=dhcp";
        }
        if (net.ip6Type === "static" && net.ip6) {
          ipconfig0Str += `,ip6=${net.ip6}`;
          if (net.gw6) ipconfig0Str += `,gw6=${net.gw6}`;
        } else if (net.ip6Type === "dhcp") {
          ipconfig0Str += ",ip6=dhcp";
        } else if (net.ip6Type === "auto") {
          ipconfig0Str += ",ip6=auto";
        }

        // Update hardware specifications and Cloud-Init config
        const configUpdate = {
          cores,
          sockets,
          cpu,
          memory,
          net0: net0Str,
          ipconfig0: ipconfig0Str,
          ciuser: ciUser,
          cipassword: password
        };
        if (numa) configUpdate.numa = 1;
        if (balloon != null && balloon > 0) configUpdate.balloon = balloon;
        if (scsihw) configUpdate.scsihw = scsihw;
        if (vga) configUpdate.vga = vga;
        if (onboot) configUpdate.onboot = 1;
        if (sshKey) configUpdate.sshkeys = encodeURIComponent(sshKey);
        if (searchDomain) configUpdate.searchdomain = searchDomain;
        if (nameServers) configUpdate.nameserver = nameServers;
        if (ciUpgrade) configUpdate.ciupgrade = 1;
        if (qemuAgent) configUpdate.agent = 1;

        await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/qemu/${vmid}/config`, configUpdate);

        // Resize disk to target size if larger
        try {
          const newCfg = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/qemu/${vmid}/config`);
          let newDiskKey = "scsi0";
          let templateDiskGb = 0;
          const candidateKeys = [];
          for (let i = 0; i < 16; i++) {
            candidateKeys.push(`scsi${i}`, `virtio${i}`, `sata${i}`, `ide${i}`);
          }
          for (const k of candidateKeys) {
            const dStr = newCfg[k] || "";
            if (dStr && typeof dStr === "string" && !dStr.includes("media=cdrom") && !dStr.includes("cloudinit") && !dStr.includes("none")) {
              newDiskKey = k;
              const m = dStr.match(/size=([0-9.]+)([GMKT])/i);
              if (m) {
                const num = parseFloat(m[1]);
                const unit = m[2].toUpperCase();
                templateDiskGb = unit === "M" ? Math.round(num / 1024) : (unit === "T" ? num * 1024 : num);
              }
              break;
            }
          }

          if (diskSize > templateDiskGb) {
            const resizeRes = await pve(node, "PUT", `/nodes/${encodeURIComponent(pveNode)}/qemu/${vmid}/resize`, {
              disk: newDiskKey,
              size: `${diskSize}G`
            });
            if (typeof resizeRes === "string" && resizeRes.startsWith("UPID")) {
              await waitForPveTask(node, pveNode, resizeRes, 60);
            }
          }
        } catch (resizeErr) {
          console.error("Disk resize notice on create:", resizeErr.message);
        }

        if (startAfterCreate) {
          try {
            await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/qemu/${vmid}/status/start`);
          } catch {}
        }

      } else {
        // Provision from ISO or Blank Disk
        const isoVolid = req.body.iso || req.body.isoVolid || "";
        const allowedOsTypes = ["l26", "l24", "win11", "win10", "win8", "win7", "w2k8", "w2k3", "solaris", "other"];
        const osType = req.body.osType && allowedOsTypes.includes(req.body.osType) ? req.body.osType : "l26";

        let net0Qemu = `${netModel}`;
        if (mac) net0Qemu += `=${mac}`;
        net0Qemu += `,bridge=${bridge}`;
        if (vlan) net0Qemu += `,tag=${vlan}`;
        if (firewall) net0Qemu += `,firewall=1`;
        if (rateLimit) net0Qemu += `,rate=${rateLimit}`;

        const createParams = {
          vmid,
          name,
          memory,
          cores,
          sockets,
          cpu,
          ostype: osType,
          machine,
          bios,
          vga,
          scsihw,
          net0: net0Qemu,
          agent: qemuAgent ? 1 : 0
        };
        if (numa) createParams.numa = 1;
        if (onboot) createParams.onboot = 1;
        if (balloon != null && balloon > 0) createParams.balloon = balloon;

        let diskOptions = `${storage}:${diskSize}`;
        if (discard) diskOptions += ",discard=on";
        if (ssd) diskOptions += ",ssd=1";
        if (iothread) diskOptions += ",iothread=1";
        if (diskCache && diskCache !== "none") diskOptions += `,cache=${diskCache}`;

        const diskKey = `${diskBus}0`;
        createParams[diskKey] = diskOptions;

        if (isoVolid && isoVolid !== "__none__" && isoVolid !== "__custom__") {
          createParams.ide2 = `${isoVolid},media=cdrom`;
          createParams.boot = `order=ide2;${diskKey}`;
        } else {
          createParams.boot = `order=${diskKey}`;
        }

        try {
          const createTask = await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/qemu`, createParams);
          await waitForPveTask(node, pveNode, createTask, 90);
        } catch (err) {
          if (String(err.message).includes("AllocateSpace")) {
            return res.status(403).json({
              error: "Proxmox permission required: Datastore.AllocateSpace. Please add role 'PVEDatastoreUser' or 'Administrator' to API token in Proxmox VE (Datacenter -> Permissions)."
            });
          }
          throw new Error(`Failed to create VM: ${err.message}`);
        }

        if (startAfterCreate) {
          try {
            await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/qemu/${vmid}/status/start`);
          } catch {}
        }
      }

    } else if (type === "lxc") {
      const templateVolid = validateString(req.body.templateId, "LXC Template", 250);

      // Build net0 for LXC
      let net0Lxc = `name=${netifName},bridge=${bridge}`;
      if (mac) net0Lxc += `,hwaddr=${mac}`;
      if (vlan) net0Lxc += `,tag=${vlan}`;
      if (firewall) net0Lxc += `,firewall=1`;
      if (rateLimit) net0Lxc += `,rate=${rateLimit}`;

      if (net.ip4Type === "static" && net.ip4) {
        net0Lxc += `,ip=${net.ip4}`;
        if (net.gw4) net0Lxc += `,gw=${net.gw4}`;
      } else {
        net0Lxc += ",ip=dhcp";
      }

      if (net.ip6Type === "static" && net.ip6) {
        net0Lxc += `,ip6=${net.ip6}`;
        if (net.gw6) net0Lxc += `,gw6=${net.gw6}`;
      } else if (net.ip6Type === "dhcp") {
        net0Lxc += ",ip6=dhcp";
      } else if (net.ip6Type === "auto") {
        net0Lxc += ",ip6=auto";
      }

      // Automatically check and download template if not already present on Proxmox VE
      const verifiedTemplate = await ensureLxcTemplateDownloaded(node, pveNode, templateVolid, "local");

      const featureList = [];
      if (nesting) featureList.push("nesting=1");
      if (keyctl) featureList.push("keyctl=1");
      if (fuse) featureList.push("fuse=1");

      const createParams = {
        vmid,
        hostname: name,
        ostemplate: verifiedTemplate,
        cores,
        memory,
        swap,
        net0: net0Lxc,
        rootfs: `${storage}:${diskSize},acl=1`,
        password,
        unprivileged: unprivileged ? 1 : 0
      };
      if (featureList.length > 0) createParams.features = featureList.join(",");
      if (onboot) createParams.onboot = 1;
      if (sshKey) createParams["ssh-public-keys"] = encodeURIComponent(sshKey);
      if (searchDomain) createParams.searchdomain = searchDomain;
      if (nameServers) createParams.nameserver = nameServers;

      try {
        const createTask = await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/lxc`, createParams);
        await waitForPveTask(node, pveNode, createTask, 120);
      } catch (err) {
        const errMsg = String(err.message).toLowerCase();
        if (errMsg.includes("does not exist") || errMsg.includes("no such file")) {
          const forcedVolid = await ensureLxcTemplateDownloaded(node, pveNode, templateVolid, "local", true);
          createParams.ostemplate = forcedVolid;
          const retryTask = await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/lxc`, createParams);
          await waitForPveTask(node, pveNode, retryTask, 120);
        } else if (String(err.message).includes("AllocateSpace")) {
          return res.status(403).json({
            error: "Proxmox permission required: Datastore.AllocateSpace. Please add role 'PVEDatastoreUser' or 'Administrator' to API token in Proxmox VE (Datacenter -> Permissions)."
          });
        } else {
          throw new Error(`Failed to create LXC container: ${err.message}`);
        }
      }

      if (startAfterCreate) {
        try {
          await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/lxc/${vmid}/status/start`);
        } catch {}
      }
    }

    // Detect real OS slug, display label & provision mode (Cloud-Init vs ISO vs LXC)
    let createdOsSlug = detectOsSlugFromText([req.body.templateName, req.body.templateVolid, req.body.iso, req.body.isoVolid, req.body.osType, name].filter(Boolean).join(" "));
    const createdProvMode = type === "lxc" ? "lxc" : (provisionMethod === "template" ? "cloud-init" : "iso");
    let createdOsLabel = "";
    if (provisionMethod === "iso") {
      const rawIso = String(req.body.isoVolid || req.body.iso || "").trim();
      const mIso = rawIso.match(/([^/:]+\.iso)/i);
      createdOsLabel = mIso ? mIso[1] : rawIso.split("/").pop();
    } else if (req.body.templateName) {
      createdOsLabel = String(req.body.templateName).replace(/^\[Template\]\s*/i, "").replace(/\s*\(VMID\s*\d+\)\s*$/i, "").trim();
    } else if (req.body.templateVolid || req.body.templateId) {
      const rawTmpl = String(req.body.templateVolid || req.body.templateId || "").trim();
      createdOsLabel = rawTmpl.includes("/") ? rawTmpl.split("/").pop() : rawTmpl;
    }
    if (!createdOsSlug && type === "qemu" && provisionMethod === "template" && req.body.templateId) {
      try {
        const tCfg = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/qemu/${Number(req.body.templateId)}/config`, undefined, { timeout: 2500 });
        createdOsSlug = detectOsSlugFromConfig(tCfg, name);
        if (!createdOsLabel && tCfg?.name) createdOsLabel = String(tCfg.name).trim();
      } catch (_) {}
    }
    if (!createdOsSlug) createdOsSlug = type === "qemu" && String(req.body.osType || "").startsWith("win") ? "windows" : "linux";

    // Insert newly created server into panel SQLite database with duration & expiry
    const result = db.prepare(`
      INSERT INTO servers(user_id, node_id, vmid, type, pve_node, name, expires_at, duration_days, os_type, provision_mode, os_label)
      VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(userId, nodeId, vmid, type, pveNode, name, serverExpiresAt, serverDurationDays, createdOsSlug, createdProvMode, createdOsLabel);

    audit(req.user.id, "server_create", `${type}:${vmid} (${name}) created for user ${user.username}`, req);
    io.to("authenticated").emit("vps:list_changed");
    setTimeout(pollLiveMetrics, 300);

    res.status(201).json({
      ok: true,
      id: result.lastInsertRowid,
      vmid,
      name,
      type,
      message: `${type.toUpperCase()} instance "${name}" (VMID ${vmid}) created and deployed successfully!`
    });
  } catch (e) {
    if (String(e.message).includes("UNIQUE")) e.status = 409;
    next(e);
  }
});

app.post("/api/admin/servers/assign", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const userId = Number(req.body.userId), nodeId = Number(req.body.nodeId), vmid = Number(req.body.vmid);
    let type = req.body.type === "lxc" ? "lxc" : "qemu";
    const name = validateString(req.body.name, "Server name", 80);
    if (!Number.isInteger(userId) || !Number.isInteger(nodeId) || !Number.isInteger(vmid) || vmid < 100) {
      return res.status(400).json({ error: "Invalid user, node or VMID." });
    }
    if (!db.prepare("SELECT id FROM users WHERE id=? AND active=1").get(userId)) {
      return res.status(404).json({ error: "Active user not found." });
    }
    const node = getNode(nodeId);

    // 1. Try to find the VM in Proxmox cluster resources
    let resource = null;
    let allResources = [];
    try {
      const res = await pve(node, "GET", "/cluster/resources?type=vm");
      if (Array.isArray(res)) allResources = res;
    } catch (err) {
      console.warn("Could not query /cluster/resources:", err.message);
    }

    if (allResources.length > 0) {
      resource = allResources.find(x => Number(x.vmid) === vmid && x.type === type);
      if (!resource) {
        resource = allResources.find(x => Number(x.vmid) === vmid);
        if (resource) type = resource.type;
      }
    }

    // 2. If not found in cluster resources (e.g. restricted API token permissions or standalone node), probe nodes directly
    if (!resource) {
      let pveNodes = [];
      try {
        const nodesList = await pve(node, "GET", "/nodes");
        if (Array.isArray(nodesList)) {
          pveNodes = nodesList.map(n => n.node).filter(Boolean);
        }
      } catch (err) {
        console.warn("Could not list /nodes:", err.message);
      }

      if (pveNodes.length === 0) {
        const cleanName = node.name.toLowerCase().replace(/[^a-z0-9_-]/g, "");
        if (cleanName) pveNodes.push(cleanName);
      }

      const typesToTry = [type, type === "qemu" ? "lxc" : "qemu"];
      let lastPermError = null;

      for (const pveNode of pveNodes) {
        for (const t of typesToTry) {
          try {
            await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/${t}/${vmid}/status/current`);
            resource = { vmid, node: pveNode, type: t };
            type = t;
            break;
          } catch (probeErr) {
            const detail = probeErr.response?.data?.errors || probeErr.response?.data?.message || probeErr.message;
            if (probeErr.status === 403 || String(detail).includes("Permission check failed")) {
              lastPermError = { status: 403, message: detail };
            }
          }
        }
        if (resource) break;
      }

      if (!resource) {
        if (lastPermError) {
          return res.status(403).json({
            error: `Proxmox permission denied for VM ${vmid}. The API token '${node.token_id}' does not have sufficient permissions. In Proxmox VE (Datacenter -> Permissions), grant '${node.token_id}' a role with VM permissions (e.g. 'PVEVMAdmin' or 'VM.Audit') on path '/vms' or '/', or recreate the token with 'Privilege Separation' unchecked.`
          });
        }

        let hasAnyPerms = false;
        try {
          const perms = await pve(node, "GET", "/access/permissions");
          if (perms && Object.keys(perms).length > 0) hasAnyPerms = true;
        } catch {}

        if (!hasAnyPerms && allResources.length === 0) {
          return res.status(403).json({
            error: `Proxmox API token '${node.token_id}' has no permissions assigned. In Proxmox VE (Datacenter -> Permissions), add an API Token Permission for '${node.token_id}' with Path '/' and Role 'PVEVMAdmin' (or 'Administrator'), or recreate the token without 'Privilege Separation'.`
          });
        }

        const searchedWhere = pveNodes.length > 0 ? ` on node(s): ${pveNodes.join(", ")}` : "";
        return res.status(404).json({
          error: `VM/container with VMID ${vmid} was not found${searchedWhere} on the connected Proxmox host. Please verify that VM ${vmid} exists in Proxmox VE.`
        });
      }
    }

    const pveNode = resource.node;
    // Check if this exact VPS is already assigned to this specific user
    const alreadyAssigned = db.prepare("SELECT id FROM servers WHERE node_id=? AND vmid=? AND user_id=?").get(nodeId, vmid, userId);
    if (alreadyAssigned) {
      return res.status(409).json({ error: `This VPS (VMID ${vmid}) is already assigned to this user.` });
    }

    // Read-only inspect Proxmox /config ONLY to cache OS icon & Cloud-Init/ISO badge (NEVER alters Proxmox VM config)
    let assignOs = "", assignMode = type === "lxc" ? "lxc" : "", assignLabel = "";
    try {
      const assignCfg = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/${type}/${vmid}/config`, undefined, { timeout: 2500 });
      assignOs = detectOsSlugFromConfig(assignCfg, name);
      assignMode = detectProvisionModeFromConfig(assignCfg, type) || assignMode;
      if (type === "qemu" && (!assignOs || assignOs === "linux")) {
        const agentOs = await probeQemuAgentOs(node, pveNode, vmid);
        if (agentOs.slug) assignOs = agentOs.slug;
        if (agentOs.label) assignLabel = agentOs.label;
      }
    } catch (_) {}

    const result = db.prepare("INSERT INTO servers(user_id,node_id,vmid,type,pve_node,name,os_type,provision_mode,os_label) VALUES(?,?,?,?,?,?,?,?,?)").run(userId,nodeId,vmid,type,pveNode,name,assignOs,assignMode,assignLabel);
    audit(req.user.id, "server_assign", `${type}:${vmid} (node: ${pveNode}) to user ${userId}`, req);
    io.to("authenticated").emit("vps:list_changed");
    setTimeout(pollLiveMetrics, 300);
    res.status(201).json({ ok: true, id: result.lastInsertRowid, pve_node: pveNode, type });
  } catch (e) {
    if (String(e.message).includes("UNIQUE")) {
      return res.status(409).json({ error: `This VPS is already assigned to this user.` });
    }
    next(e);
  }
});
app.delete("/api/admin/servers/:id/assignment", requireAuth, requireAdmin, (req, res, next) => {
  try {
    const sId = Number(req.params.id);
    const existing = db.prepare("SELECT s.*, u.username FROM servers s LEFT JOIN users u ON u.id = s.user_id WHERE s.id=?").get(sId);
    if (!existing) {
      return res.status(404).json({ error: "Server assignment not found." });
    }
    db.prepare("DELETE FROM servers WHERE id=?").run(sId);
    audit(req.user.id, "server_unassign", `${existing.type}:${existing.vmid} (${existing.name || 'unnamed'}) removed from user #${existing.user_id} (${existing.username || 'unknown'})`, req);
    io.to("authenticated").emit("vps:list_changed");
    setTimeout(pollLiveMetrics, 300);
    res.json({ ok: true, name: existing.name, vmid: existing.vmid, type: existing.type, username: existing.username });
  } catch (e) { next(e); }
});

async function destroyVpsHandler(req, res, next) {
  try {
    const sId = Number(req.params.id);
    if (!sId || isNaN(sId)) {
      return res.status(400).json({ error: "Invalid server ID." });
    }

    if (req.user.role !== "admin") {
      return res.status(403).json({ error: "Administrator privileges required to permanently destroy virtual servers." });
    }

    if (req.apiKey) {
      const scopes = (req.apiKey.scopes || "").split(",").map(x => x.trim());
      const hasPerm = scopes.includes("*") || scopes.includes("admin") || scopes.includes("servers:delete") || scopes.includes("vps:write");
      if (!hasPerm) {
        return res.status(403).json({ error: "API key lacks 'servers:delete' or 'vps:write' scope." });
      }
    }

    const s = db.prepare(`
      SELECT s.*, n.name AS node_name, n.host, n.port, n.token_id, n.token_secret_enc, n.tls_verify, n.enabled, u.username
      FROM servers s
      LEFT JOIN nodes n ON n.id = s.node_id
      LEFT JOIN users u ON u.id = s.user_id
      WHERE s.id = ?
    `).get(sId);

    if (!s) {
      return res.status(404).json({ error: "Server not found." });
    }

    const confirmVmid = req.body && req.body.confirm_vmid ? String(req.body.confirm_vmid).trim() : (req.query.confirm_vmid ? String(req.query.confirm_vmid).trim() : null);
    if (confirmVmid && confirmVmid !== String(s.vmid)) {
      return res.status(400).json({ error: `Confirmation VMID '${confirmVmid}' does not match target VMID ${s.vmid}.` });
    }

    const purge = (req.body?.purge === 0 || req.body?.purge === false || req.query?.purge === "0" || req.query?.purge === "false") ? 0 : 1;
    const rawDisks = req.body?.["destroy-unreferenced-disks"] ?? req.body?.destroy_unreferenced_disks ?? req.query?.["destroy-unreferenced-disks"] ?? req.query?.destroy_unreferenced_disks;
    const destroyDisks = (rawDisks === 0 || rawDisks === false || rawDisks === "0" || rawDisks === "false") ? 0 : 1;
    const isForce = Boolean(req.body?.force || req.query?.force === "true" || req.query?.force === "1");

    let pveNode = s.pve_node || s.node_name || "proxmox";
    let upid = null;
    let pveError = null;

    if (s.node_id) {
      let node = null;
      try {
        node = getNode(s.node_id);
      } catch (err) {
        if (!isForce) throw err;
      }

      if (node && node.enabled) {
        try {
          pveNode = await ensureServerPveNode(s, node);
        } catch {}

        try {
          const st = await pve(node, "GET", serverEndpoint(s, "/status/current"));
          if (st && (st.status === "running" || st.qmpstatus === "running")) {
            try {
              await pve(node, "POST", serverEndpoint(s, "/status/stop"));
              for (let i = 0; i < 10; i++) {
                await new Promise(r => setTimeout(r, 1000));
                try {
                  const checkSt = await pve(node, "GET", serverEndpoint(s, "/status/current"));
                  if (!checkSt || checkSt.status === "stopped") break;
                } catch {
                  break;
                }
              }
            } catch (stopErr) {
              console.warn(`[Destroy] Warning while stopping VM ${s.vmid}:`, stopErr.message);
            }
          }
        } catch (statusErr) {}

        try {
          const pveDeleteUrl = `/nodes/${encodeURIComponent(pveNode)}/${s.type}/${s.vmid}?purge=${purge}&destroy-unreferenced-disks=${destroyDisks}`;
          upid = await pve(node, "DELETE", pveDeleteUrl);
        } catch (delErr) {
          const msg = delErr.originalMessage || delErr.message || "";
          if (msg.includes("does not exist") || msg.includes("not found") || delErr.status === 404) {
            // Already destroyed on Proxmox VE
          } else if (isForce) {
            pveError = msg;
            console.warn(`[Destroy] Forced removal of VM #${s.vmid} despite Proxmox error: ${msg}`);
          } else {
            throw new Error(`Proxmox VE error while destroying guest #${s.vmid}: ${msg}`);
          }
        }
      }
    }

    try {
      db.prepare(`
        UPDATE template_ips SET
          status = 'available',
          server_id = NULL,
          assigned_vmid = NULL,
          assigned_server_name = '',
          assigned_user_id = NULL,
          assigned_user_name = '',
          assigned_at = NULL
        WHERE server_id = ? OR assigned_vmid = ?
      `).run(s.id, s.vmid);
    } catch (ipErr) {
      console.warn("[Destroy] Error freeing template_ips:", ipErr.message);
    }

    for (const [sessId, sess] of activeConsoleSessions.entries()) {
      if (sess.server && (sess.server.id === s.id || sess.server.vmid === s.vmid)) {
        activeConsoleSessions.delete(sessId);
      }
    }

    db.prepare("DELETE FROM servers WHERE id = ?").run(s.id);

    audit(
      req.user.id,
      "vps_destroy",
      `Permanently destroyed ${s.type.toUpperCase()} #${s.vmid} (${s.name}) on node ${pveNode} (purge=${purge}, destroy-unreferenced-disks=${destroyDisks})${pveError ? ` [PVE warning: ${pveError}]` : ''}`,
      req
    );

    emitToServerOwnerAndAdmins(s, "vps:deleted", { id: s.id, vmid: s.vmid, name: s.name });
    io.to("authenticated").emit("vps:list_changed");
    setTimeout(pollLiveMetrics, 300);

    res.json({
      ok: true,
      message: `Virtual server #${s.vmid} (${s.name}) was permanently destroyed and deleted from Proxmox VE.`,
      vmid: s.vmid,
      name: s.name,
      type: s.type,
      node: pveNode,
      upid,
      purge: Boolean(purge),
      destroy_unreferenced_disks: Boolean(destroyDisks),
      pve_warning: pveError || null
    });
  } catch (e) {
    next(e);
  }
}

app.delete("/api/servers/:id", requireAuth, requireAdmin, destroyVpsHandler);
app.delete("/api/admin/servers/:id", requireAuth, requireAdmin, destroyVpsHandler);

app.get("/api/admin/logs", requireAuth, requireAdmin, (req, res) => {
  const logs = db.prepare("SELECT a.*,u.username FROM audit_logs a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 200").all();
  res.json({ logs });
});

app.get("/api/admin/tasks", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const nodes = db.prepare("SELECT * FROM nodes WHERE enabled = 1").all();
    if (!nodes.length) return res.json({ tasks: [] });

    const results = await Promise.allSettled(nodes.map(async (n) => {
      try {
        const list = await pve(n, "GET", "/cluster/tasks");
        if (Array.isArray(list)) {
          return list.map(t => ({ ...t, node_name: n.name }));
        }
      } catch {
        try {
          const nDetails = await pve(n, "GET", "/nodes");
          if (Array.isArray(nDetails) && nDetails[0]) {
            const pveName = nDetails[0].node;
            const nTasks = await pve(n, "GET", `/nodes/${encodeURIComponent(pveName)}/tasks`);
            if (Array.isArray(nTasks)) {
              return nTasks.map(t => ({ ...t, node_name: n.name }));
            }
          }
        } catch {}
      }
      return [];
    }));

    let allTasks = [];
    results.forEach(r => {
      if (r.status === "fulfilled" && Array.isArray(r.value)) {
        allTasks.push(...r.value);
      }
    });

    allTasks.sort((a, b) => (b.starttime || 0) - (a.starttime || 0));
    res.json({ tasks: allTasks.slice(0, 100) });
  } catch (e) { next(e); }
});

// --- VM Templates Management Endpoints ---

app.get("/api/admin/templates", requireAuth, requireAdmin, (req, res) => {
  const templates = db.prepare(`
    SELECT t.*, n.name as node_name, n.host as node_host,
      (SELECT COUNT(*) FROM template_ips WHERE template_id = t.id) as total_ips,
      (SELECT COUNT(*) FROM template_ips WHERE template_id = t.id AND status = 'available') as available_ips,
      (SELECT COUNT(*) FROM template_ips WHERE template_id = t.id AND status = 'used') as used_ips,
      (SELECT ip_address FROM template_ips WHERE template_id = t.id AND status = 'available' ORDER BY id ASC LIMIT 1) as next_ip
    FROM vm_templates t
    LEFT JOIN nodes n ON n.id = t.node_id
    ORDER BY t.type ASC, t.id DESC
  `).all();
  res.json({ templates });
});

app.get("/api/admin/templates/options", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const nodes = db.prepare("SELECT id, name, host, enabled FROM nodes WHERE enabled = 1").all();
    const users = db.prepare("SELECT id, username, email, role FROM users WHERE active = 1 ORDER BY username ASC").all();

    const requestedNodeId = req.query.nodeId ? Number(req.query.nodeId) : null;
    const matchedNode = requestedNodeId ? nodes.find(n => Number(n.id) === requestedNodeId) : null;
    const nodeId = matchedNode ? Number(matchedNode.id) : (nodes[0]?.id || null);
    let lxcTemplates = [];
    let qemuTemplates = [];
    let storages = [];
    let bridges = [];
    let nextVmid = 100;
    let nodeStats = null;

    if (nodeId) {
      const node = getNode(nodeId);
      let pveNode = "";
      try {
        const nList = await pve(node, "GET", "/nodes");
        if (Array.isArray(nList)) {
          const found = nList.find(n => n.node === node.name || n.status === "online") || nList[0];
          pveNode = found?.node || "";
        }
      } catch {}
      if (!pveNode) pveNode = node.name.toLowerCase().replace(/[^a-z0-9_-]/g, "");

      // 1. Next free VMID from Proxmox cluster
      try {
        const nid = await pve(node, "GET", "/cluster/nextid");
        if (nid) nextVmid = Number(nid);
      } catch {
        const maxRow = db.prepare("SELECT MAX(vmid) as max FROM servers WHERE node_id=?").get(node.id);
        nextVmid = (maxRow?.max || 100) + 1;
      }

      // 2. Node system stats
      try {
        const stRes = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/status`);
        if (stRes) {
          nodeStats = {
            node: pveNode,
            cpuModel: stRes.cpuinfo?.model || "",
            cpus: stRes.cpuinfo?.cpus || stRes.cpus || 0,
            memoryTotal: stRes.memory?.total || 0,
            memoryFree: stRes.memory?.free || 0
          };
        }
      } catch {}

      // 3. Storages on this node
      let vmStorages = [];
      let ctStorages = [];
      let allStorages = [];
      try {
        const sList = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/storage`);
        if (Array.isArray(sList)) {
          allStorages = sList.map(s => ({
            storage: s.storage,
            type: s.type || "",
            content: s.content || "",
            avail: s.avail || 0,
            total: s.total || 0,
            used: s.used || 0,
            shared: s.shared === 1,
            enabled: s.enabled !== 0 && s.active !== 0
          }));

          storages = allStorages.filter(s => s.enabled && (s.content.includes("images") || s.content.includes("rootdir") || s.content.includes("vztmpl")));
          vmStorages = allStorages.filter(s => s.enabled && s.content.includes("images"));
          ctStorages = allStorages.filter(s => s.enabled && s.content.includes("rootdir"));

          // Downloaded local vztmpl from storages
          for (const st of sList) {
            if (st.content && st.content.includes("vztmpl")) {
              try {
                const tmpl = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/storage/${encodeURIComponent(st.storage)}/content?content=vztmpl`);
                if (Array.isArray(tmpl)) {
                  lxcTemplates.push(...tmpl.map(t => ({
                    volid: t.volid,
                    name: t.volid.split("/").pop(),
                    size: t.size,
                    storage: st.storage,
                    isLocal: true
                  })));
                }
              } catch {}
            }
          }
        }
      } catch {}

      // Official Proxmox appliance repository for LXC
      try {
        const apl = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/aplinfo`);
        if (Array.isArray(apl)) {
          const x64 = apl.filter(x => x.architecture === "amd64" || !x.architecture);
          for (const a of x64) {
            if (!lxcTemplates.some(t => t.volid === a.template || t.name === a.package)) {
              lxcTemplates.push({
                volid: a.template,
                name: a.headline || a.package,
                package: a.package,
                section: a.section || "system",
                isLocal: false
              });
            }
          }
        }
      } catch {}

      // 4. Real QEMU Templates (check cluster resources and node)
      try {
        const allVms = await pve(node, "GET", "/cluster/resources?type=vm");
        if (Array.isArray(allVms)) {
          qemuTemplates = allVms
            .filter(v => v.template === 1 && v.type === "qemu" && (v.node === pveNode || !v.node))
            .map(v => ({
              id: v.vmid,
              vmid: v.vmid,
              name: v.name || `Template ${v.vmid}`,
              disk: v.maxdisk || 0,
              mem: v.maxmem || 0,
              cpus: v.maxcpu || 1,
              node: v.node || pveNode
            }));
        }
      } catch {}
      if (qemuTemplates.length === 0) {
        try {
          const qList = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/qemu`);
          if (Array.isArray(qList)) {
            qemuTemplates = qList.filter(v => v.template === 1).map(v => ({
              id: v.vmid,
              vmid: v.vmid,
              name: v.name,
              disk: v.maxdisk || 0,
              mem: v.maxmem || 0
            }));
          }
        } catch {}
      }

      // 5. Network Bridges (real interfaces from Proxmox)
      try {
        const nList = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/network`);
        if (Array.isArray(nList)) {
          bridges = nList
            .filter(n => n.type === "bridge" || (n.iface && n.iface.startsWith("vmbr")))
            .map(n => ({
              iface: n.iface,
              active: n.active === 1,
              cidr: n.cidr || "",
              gateway: n.gateway || "",
              comments: n.comments || ""
            }));
        }
      } catch {}
      if (bridges.length === 0) {
        bridges = [{ iface: "vmbr0", active: true, cidr: "", gateway: "" }];
      }

      // 6. CPU Models (Query capabilities from Proxmox VE)
      let pveCpuModels = [];
      try {
        const caps = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/capabilities/qemu/cpu`);
        if (Array.isArray(caps)) {
          pveCpuModels = caps.map(c => ({
            name: c.name,
            vendor: c.vendor || "",
            custom: c.custom === 1
          }));
        }
      } catch {}

      const standardCpus = [
        { name: "host", desc: "host (Host CPU passthrough - Maximum performance & AES-NI)" },
        { name: "x86-64-v2-AES", desc: "x86-64-v2-AES (Recommended for cluster migration)" },
        { name: "x86-64-v3", desc: "x86-64-v3 (AVX, AVX2, modern instructions)" },
        { name: "kvm64", desc: "kvm64 (Proxmox standard universal compatibility)" },
        { name: "qemu64", desc: "qemu64 (QEMU default)" },
        { name: "max", desc: "max (All features supported by host)" }
      ];

      const cpuModels = [...standardCpus];
      for (const p of pveCpuModels) {
        if (!cpuModels.some(c => c.name === p.name)) {
          cpuModels.push({
            name: p.name,
            desc: `${p.name} ${p.vendor ? `(${p.vendor})` : ''}`
          });
        }
      }

      return res.json({
        nodes,
        users,
        selectedNodeId: nodeId,
        nextVmid,
        nodeStats,
        lxcTemplates,
        qemuTemplates,
        storages,
        vmStorages,
        ctStorages,
        allStorages,
        cpuModels,
        bridges
      });
    }

    res.json({
      nodes,
      users,
      selectedNodeId: nodeId,
      nextVmid,
      nodeStats,
      lxcTemplates,
      qemuTemplates,
      storages,
      bridges
    });
  } catch (e) { next(e); }
});

app.get("/api/admin/templates/:id", requireAuth, requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  const template = db.prepare(`
    SELECT t.*, n.name as node_name, n.host as node_host
    FROM vm_templates t
    LEFT JOIN nodes n ON n.id = t.node_id
    WHERE t.id = ?
  `).get(id);
  if (!template) return res.status(404).json({ error: "Template not found." });

  const ips = db.prepare(`
    SELECT * FROM template_ips
    WHERE template_id = ?
    ORDER BY CASE status WHEN 'available' THEN 0 ELSE 1 END, id ASC
  `).all(id);

  const stats = {
    total: ips.length,
    available: ips.filter(x => x.status === "available").length,
    used: ips.filter(x => x.status === "used").length
  };

  res.json({ template, ips, stats });
});

app.post("/api/admin/templates", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const name = validateString(req.body.name, "Template name", 80);
    const type = req.body.type === "lxc" ? "lxc" : "qemu";
    const nodeId = Number(req.body.node_id);
    const osMode = (req.body.os_mode === "custom" || req.body.osMode === "custom") ? "custom" : "fixed";
    const templateSource = osMode === "custom"
      ? (req.body.template_source ? String(req.body.template_source).trim() : "custom")
      : validateString(req.body.template_source, "Template image/source", 250);
    const description = typeof req.body.description === "string" ? req.body.description.trim() : "";

    const node = getNode(nodeId);
    if (!node) return res.status(404).json({ error: "Proxmox node not found." });

    const cores = Math.max(1, Math.min(128, Number(req.body.cores || 2)));
    const sockets = Math.max(1, Math.min(128, Number(req.body.sockets || 1)));
    const cpu = validateString(req.body.cpu || "host", "CPU Model", 50);
    const numa = req.body.numa ? 1 : 0;
    const memory = Math.max(256, Math.min(1048576, Number(req.body.memory || 2048)));
    const swap = Math.max(0, Math.min(65536, Number(req.body.swap != null ? req.body.swap : 512)));
    const balloon = req.body.balloon ? Number(req.body.balloon) : 0;
    const diskSize = Math.max(1, Math.min(50000, Number(req.body.disk_size || 25)));
    const storage = validateString(req.body.storage || "local-lvm", "Storage", 50);
    const diskBus = ["scsi", "virtio", "sata", "ide"].includes(req.body.disk_bus) ? req.body.disk_bus : "scsi";
    const diskCache = ["none", "writeback", "writethrough", "directsync"].includes(req.body.disk_cache) ? req.body.disk_cache : "none";
    const discard = req.body.discard !== false && req.body.discard !== 0 ? 1 : 0;
    const ssd = req.body.ssd !== false && req.body.ssd !== 0 ? 1 : 0;
    const iothread = req.body.iothread !== false && req.body.iothread !== 0 ? 1 : 0;
    const bridge = validateString(req.body.bridge || "vmbr0", "Bridge", 30);
    const netModel = ["virtio", "e1000", "vmxnet3", "rtl8139"].includes(req.body.net_model) ? req.body.net_model : "virtio";
    const netifName = req.body.netif_name ? req.body.netif_name.trim() : "eth0";
    const vlan = req.body.vlan ? Number(req.body.vlan) : null;
    const firewall = req.body.firewall !== false && req.body.firewall !== 0 ? 1 : 0;
    const rateLimit = req.body.rate_limit ? Number(req.body.rate_limit) : null;
    const gateway = req.body.gateway ? req.body.gateway.trim() : "";
    const cidr = req.body.cidr ? String(req.body.cidr).replace("/", "").trim() : "24";
    const nameservers = req.body.nameservers ? req.body.nameservers.trim() : "1.1.1.1 8.8.8.8";
    const searchDomain = req.body.search_domain ? req.body.search_domain.trim() : "";
    const onboot = req.body.onboot ? 1 : 0;
    const unprivileged = req.body.unprivileged !== false && req.body.unprivileged !== 0 ? 1 : 0;
    const nesting = req.body.nesting !== false && req.body.nesting !== 0 ? 1 : 0;
    const qemuAgent = req.body.qemu_agent !== false && req.body.qemu_agent !== 0 ? 1 : 0;
    const scsihw = ["virtio-scsi-single", "virtio-scsi-pci", "lsi", "lsi53c810", "megasas", "pvscsi"].includes(req.body.scsihw) ? req.body.scsihw : "virtio-scsi-single";
    const machine = normalizePveMachine(req.body.machine) || "q35";
    const bios = req.body.bios === "ovmf" ? "ovmf" : "seabios";
    const vga = ["std", "serial0", "virtio", "qxl"].includes(req.body.vga) ? req.body.vga : "std";
    const ciUser = typeof req.body.ci_user === "string" && req.body.ci_user.trim() ? req.body.ci_user.trim() : (typeof req.body.ciUser === "string" && req.body.ciUser.trim() ? req.body.ciUser.trim() : "root");
    const ciUpgrade = req.body.ci_upgrade !== false && req.body.ci_upgrade !== 0 && req.body.ciUpgrade !== false && req.body.ciUpgrade !== 0 ? 1 : 0;
    const keyctl = req.body.keyctl !== false && req.body.keyctl !== 0 ? 1 : 0;
    const fuse = req.body.fuse ? 1 : 0;
    const ip6Type = ["disabled", "auto", "dhcp", "static"].includes(req.body.ip6_type || req.body.ip6Type) ? (req.body.ip6_type || req.body.ip6Type) : "disabled";
    const ip6Gateway = req.body.ip6_gateway ? req.body.ip6_gateway.trim() : (req.body.ip6Gateway ? req.body.ip6Gateway.trim() : "");
    const startAfterCreate = req.body.start_after_create !== false && req.body.start_after_create !== 0 ? 1 : 0;
    const defaultDurationDays = Math.max(0, Number(req.body.default_duration_days || req.body.duration_days || 0));

    const result = db.prepare(`
      INSERT INTO vm_templates (
        name, type, description, node_id, template_source, os_mode,
        cores, sockets, cpu, numa, memory, swap, balloon,
        disk_size, storage, disk_bus, disk_cache, discard, ssd, iothread,
        bridge, net_model, netif_name, vlan, firewall, rate_limit,
        gateway, cidr, nameservers, search_domain,
        onboot, unprivileged, nesting, qemu_agent,
        scsihw, machine, bios, vga, ci_user, ci_upgrade,
        keyctl, fuse, ip6_type, ip6_gateway, start_after_create, default_duration_days
      ) VALUES (
        ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?,
        ?, ?, ?, ?,
        ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?, ?
      )
    `).run(
      name, type, description, nodeId, templateSource, osMode,
      cores, sockets, cpu, numa, memory, swap, balloon,
      diskSize, storage, diskBus, diskCache, discard, ssd, iothread,
      bridge, netModel, netifName, vlan, firewall, rateLimit,
      gateway, cidr, nameservers, searchDomain,
      onboot, unprivileged, nesting, qemuAgent,
      scsihw, machine, bios, vga, ciUser, ciUpgrade,
      keyctl, fuse, ip6Type, ip6Gateway, startAfterCreate, defaultDurationDays
    );
    const templateId = result.lastInsertRowid;

    // Parse and insert initial IPs if provided
    let addedCount = 0;
    if (req.body.ips) {
      const parsedIps = parseIpEntries(req.body.ips, cidr, gateway);
      const insertIp = db.prepare(`
        INSERT OR IGNORE INTO template_ips (template_id, ip_address, cidr, gateway, status)
        VALUES (?, ?, ?, ?, 'available')
      `);
      for (const entry of parsedIps) {
        const ipRes = insertIp.run(templateId, entry.ip, entry.cidr || cidr, entry.gateway || gateway);
        if (ipRes.changes > 0) addedCount++;
      }
    }

    audit(req.user.id, "template_create", `${type.toUpperCase()} template "${name}" created (ID: ${templateId}) with ${addedCount} initial IPs.`, req);
    res.status(201).json({
      ok: true,
      id: templateId,
      message: `VM Template "${name}" created successfully with ${addedCount} IPs in its pool!`
    });
  } catch (e) { next(e); }
});

app.put("/api/admin/templates/:id", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existing = db.prepare("SELECT * FROM vm_templates WHERE id = ?").get(id);
    if (!existing) return res.status(404).json({ error: "Template not found." });

    const name = validateString(req.body.name || existing.name, "Template name", 80);
    const description = req.body.description !== undefined ? String(req.body.description).trim() : existing.description;
    const nodeId = req.body.node_id ? Number(req.body.node_id) : existing.node_id;
    const osMode = req.body.os_mode !== undefined ? (req.body.os_mode === "custom" ? "custom" : "fixed") : (existing.os_mode || "fixed");
    const templateSource = osMode === "custom"
      ? (req.body.template_source !== undefined ? String(req.body.template_source).trim() : (existing.template_source || "custom"))
      : (req.body.template_source ? validateString(req.body.template_source, "Template image/source", 250) : existing.template_source);
    const cores = Math.max(1, Math.min(128, Number(req.body.cores || existing.cores)));
    const sockets = Math.max(1, Math.min(128, Number(req.body.sockets || existing.sockets)));
    const cpu = validateString(req.body.cpu || existing.cpu, "CPU Model", 50);
    const numa = req.body.numa != null ? (req.body.numa ? 1 : 0) : existing.numa;
    const memory = Math.max(256, Math.min(1048576, Number(req.body.memory || existing.memory)));
    const swap = Math.max(0, Math.min(65536, Number(req.body.swap != null ? req.body.swap : existing.swap)));
    const balloon = req.body.balloon != null ? Number(req.body.balloon) : existing.balloon;
    const diskSize = Math.max(1, Math.min(50000, Number(req.body.disk_size || existing.disk_size)));
    const storage = validateString(req.body.storage || existing.storage, "Storage", 50);
    const diskBus = ["scsi", "virtio", "sata", "ide"].includes(req.body.disk_bus) ? req.body.disk_bus : existing.disk_bus;
    const diskCache = ["none", "writeback", "writethrough", "directsync"].includes(req.body.disk_cache) ? req.body.disk_cache : existing.disk_cache;
    const discard = req.body.discard != null ? (req.body.discard ? 1 : 0) : existing.discard;
    const ssd = req.body.ssd != null ? (req.body.ssd ? 1 : 0) : existing.ssd;
    const iothread = req.body.iothread != null ? (req.body.iothread ? 1 : 0) : existing.iothread;
    const bridge = validateString(req.body.bridge || existing.bridge, "Bridge", 30);
    const netModel = ["virtio", "e1000", "vmxnet3", "rtl8139"].includes(req.body.net_model) ? req.body.net_model : existing.net_model;
    const netifName = req.body.netif_name ? req.body.netif_name.trim() : existing.netif_name;
    const vlan = req.body.vlan !== undefined ? (req.body.vlan ? Number(req.body.vlan) : null) : existing.vlan;
    const firewall = req.body.firewall != null ? (req.body.firewall ? 1 : 0) : existing.firewall;
    const rateLimit = req.body.rate_limit !== undefined ? (req.body.rate_limit ? Number(req.body.rate_limit) : null) : existing.rate_limit;
    const gateway = req.body.gateway !== undefined ? req.body.gateway.trim() : existing.gateway;
    const cidr = req.body.cidr ? String(req.body.cidr).replace("/", "").trim() : existing.cidr;
    const nameservers = req.body.nameservers !== undefined ? req.body.nameservers.trim() : existing.nameservers;
    const searchDomain = req.body.search_domain !== undefined ? req.body.search_domain.trim() : existing.search_domain;
    const onboot = req.body.onboot != null ? (req.body.onboot ? 1 : 0) : existing.onboot;
    const unprivileged = req.body.unprivileged != null ? (req.body.unprivileged ? 1 : 0) : existing.unprivileged;
    const nesting = req.body.nesting != null ? (req.body.nesting ? 1 : 0) : existing.nesting;
    const qemuAgent = req.body.qemu_agent != null ? (req.body.qemu_agent ? 1 : 0) : existing.qemu_agent;
    const scsihw = req.body.scsihw ? (["virtio-scsi-single", "virtio-scsi-pci", "lsi", "lsi53c810", "megasas", "pvscsi"].includes(req.body.scsihw) ? req.body.scsihw : existing.scsihw) : existing.scsihw;
    const machine = req.body.machine ? (req.body.machine === "i440fx" ? "i440fx" : "q35") : existing.machine;
    const bios = req.body.bios ? (req.body.bios === "ovmf" ? "ovmf" : "seabios") : existing.bios;
    const vga = req.body.vga ? (["std", "serial0", "virtio", "qxl"].includes(req.body.vga) ? req.body.vga : existing.vga) : existing.vga;
    const ciUser = req.body.ci_user !== undefined ? String(req.body.ci_user).trim() : (req.body.ciUser !== undefined ? String(req.body.ciUser).trim() : existing.ci_user);
    const ciUpgrade = req.body.ci_upgrade != null ? (req.body.ci_upgrade ? 1 : 0) : (req.body.ciUpgrade != null ? (req.body.ciUpgrade ? 1 : 0) : existing.ci_upgrade);
    const keyctl = req.body.keyctl != null ? (req.body.keyctl ? 1 : 0) : existing.keyctl;
    const fuse = req.body.fuse != null ? (req.body.fuse ? 1 : 0) : existing.fuse;
    const ip6Type = req.body.ip6_type ? req.body.ip6_type : (req.body.ip6Type ? req.body.ip6Type : existing.ip6_type);
    const ip6Gateway = req.body.ip6_gateway !== undefined ? String(req.body.ip6_gateway).trim() : (req.body.ip6Gateway !== undefined ? String(req.body.ip6Gateway).trim() : existing.ip6_gateway);
    const startAfterCreate = req.body.start_after_create != null ? (req.body.start_after_create ? 1 : 0) : existing.start_after_create;
    const defaultDurationDays = req.body.default_duration_days !== undefined
      ? Math.max(0, Number(req.body.default_duration_days))
      : (req.body.duration_days !== undefined ? Math.max(0, Number(req.body.duration_days)) : (existing.default_duration_days || 0));

    db.prepare(`
      UPDATE vm_templates SET
        name = ?, description = ?, node_id = ?, template_source = ?, os_mode = ?,
        cores = ?, sockets = ?, cpu = ?, numa = ?, memory = ?, swap = ?, balloon = ?,
        disk_size = ?, storage = ?, disk_bus = ?, disk_cache = ?, discard = ?, ssd = ?, iothread = ?,
        bridge = ?, net_model = ?, netif_name = ?, vlan = ?, firewall = ?, rate_limit = ?,
        gateway = ?, cidr = ?, nameservers = ?, search_domain = ?,
        onboot = ?, unprivileged = ?, nesting = ?, qemu_agent = ?,
        scsihw = ?, machine = ?, bios = ?, vga = ?, ci_user = ?, ci_upgrade = ?,
        keyctl = ?, fuse = ?, ip6_type = ?, ip6_gateway = ?, start_after_create = ?, default_duration_days = ?,
        updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(
      name, description, nodeId, templateSource, osMode,
      cores, sockets, cpu, numa, memory, swap, balloon,
      diskSize, storage, diskBus, diskCache, discard, ssd, iothread,
      bridge, netModel, netifName, vlan, firewall, rateLimit,
      gateway, cidr, nameservers, searchDomain,
      onboot, unprivileged, nesting, qemuAgent,
      scsihw, machine, bios, vga, ciUser, ciUpgrade,
      keyctl, fuse, ip6Type, ip6Gateway, startAfterCreate, defaultDurationDays,
      id
    );

    // If new IPs are provided in update payload, append them
    let addedCount = 0;
    if (req.body.new_ips) {
      const parsedIps = parseIpEntries(req.body.new_ips, cidr, gateway);
      const insertIp = db.prepare(`
        INSERT OR IGNORE INTO template_ips (template_id, ip_address, cidr, gateway, status)
        VALUES (?, ?, ?, ?, 'available')
      `);
      for (const entry of parsedIps) {
        const ipRes = insertIp.run(id, entry.ip, entry.cidr || cidr, entry.gateway || gateway);
        if (ipRes.changes > 0) addedCount++;
      }
    }

    audit(req.user.id, "template_edit", `Template "${name}" (ID: ${id}) updated.${addedCount ? ` Added ${addedCount} new IPs.` : ""}`, req);
    res.json({
      ok: true,
      message: `Template "${name}" updated successfully!${addedCount ? ` (${addedCount} new IPs added to pool)` : ""}`
    });
  } catch (e) { next(e); }
});

app.delete("/api/admin/templates/:id", requireAuth, requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  const t = db.prepare("SELECT name FROM vm_templates WHERE id = ?").get(id);
  if (!t) return res.status(404).json({ error: "Template not found." });

  db.prepare("DELETE FROM template_ips WHERE template_id = ?").run(id);
  db.prepare("DELETE FROM vm_templates WHERE id = ?").run(id);

  audit(req.user.id, "template_delete", `Template "${t.name}" (ID: ${id}) and its IP pool deleted.`, req);
  res.json({ ok: true, message: `Template "${t.name}" deleted successfully.` });
});

app.post("/api/admin/templates/:id/ips", requireAuth, requireAdmin, (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const template = db.prepare("SELECT id, cidr, gateway FROM vm_templates WHERE id = ?").get(id);
    if (!template) return res.status(404).json({ error: "Template not found." });

    const raw = req.body.ips || req.body.ip;
    if (!raw) return res.status(400).json({ error: "Please enter at least one IP address." });

    const defaultCidr = req.body.cidr || template.cidr || "24";
    const defaultGateway = req.body.gateway || template.gateway || "";
    const parsed = parseIpEntries(raw, defaultCidr, defaultGateway);

    if (parsed.length === 0) {
      return res.status(400).json({ error: "No valid IPv4/IPv6 addresses found in input." });
    }

    const insertIp = db.prepare(`
      INSERT OR IGNORE INTO template_ips (template_id, ip_address, cidr, gateway, status)
      VALUES (?, ?, ?, ?, 'available')
    `);

    let added = 0;
    let duplicate = 0;
    for (const entry of parsed) {
      const r = insertIp.run(id, entry.ip, entry.cidr, entry.gateway);
      if (r.changes > 0) added++;
      else duplicate++;
    }

    res.json({
      ok: true,
      added,
      duplicate,
      message: `${added} IP address(es) added successfully to template pool.${duplicate > 0 ? ` (${duplicate} duplicates skipped)` : ""}`
    });
  } catch (e) { next(e); }
});

app.delete("/api/admin/templates/:id/ips/:ipId", requireAuth, requireAdmin, (req, res) => {
  const templateId = Number(req.params.id);
  const ipId = Number(req.params.ipId);
  const ipRow = db.prepare("SELECT ip_address, status FROM template_ips WHERE id = ? AND template_id = ?").get(ipId, templateId);
  if (!ipRow) return res.status(404).json({ error: "IP not found in template." });

  db.prepare("DELETE FROM template_ips WHERE id = ?").run(ipId);
  res.json({ ok: true, message: `IP ${ipRow.ip_address} removed from template pool.` });
});

app.post("/api/admin/templates/:id/ips/:ipId/release", requireAuth, requireAdmin, (req, res) => {
  const templateId = Number(req.params.id);
  const ipId = Number(req.params.ipId);
  const ipRow = db.prepare("SELECT ip_address, status FROM template_ips WHERE id = ? AND template_id = ?").get(ipId, templateId);
  if (!ipRow) return res.status(404).json({ error: "IP not found in template." });

  db.prepare(`
    UPDATE template_ips SET
      status = 'available',
      server_id = NULL,
      assigned_vmid = NULL,
      assigned_server_name = '',
      assigned_user_id = NULL,
      assigned_user_name = '',
      assigned_at = NULL
    WHERE id = ?
  `).run(ipId);

  audit(req.user.id, "template_ip_release", `IP ${ipRow.ip_address} in template ID ${templateId} released back to available.`, req);
  res.json({ ok: true, message: `IP ${ipRow.ip_address} has been marked as Available!` });
});

function parseDeploySizeValue(rawVal, unitType) {
  if (rawVal === undefined || rawVal === null) return null;
  const str = String(rawVal).trim();
  if (!str) return null;

  const lower = str.toLowerCase();
  if (unitType === "memory") {
    const match = lower.match(/^(\d+(?:\.\d+)?)\s*(gb|g|mb|m)?$/);
    if (!match) return NaN;
    const num = Number(match[1]);
    const suffix = match[2] || "m";
    return Math.round(suffix.startsWith("g") ? num * 1024 : num);
  }
  if (unitType === "disk") {
    const match = lower.match(/^(\d+(?:\.\d+)?)\s*(tb|t|gb|g)?$/);
    if (!match) return NaN;
    const num = Number(match[1]);
    const suffix = match[2] || "g";
    return Math.round(suffix.startsWith("t") ? num * 1024 : num);
  }
  return Number(str);
}

function resolveTemplateDeploySpecs(body = {}, template) {
  const err400 = (msg) => {
    const err = new Error(msg);
    err.status = 400;
    return err;
  };

  // CPU Cores (supports cores, cpu_cores, cpuCores, vcpus, or numeric cpu)
  const rawCpuField = body.cpu !== undefined && body.cpu !== null ? String(body.cpu).trim() : "";
  const numericCpuOverride = rawCpuField && /^\d+$/.test(rawCpuField) ? rawCpuField : undefined;
  const rawCores = body.cores ?? body.cpu_cores ?? body.cpuCores ?? body.vcpus ?? numericCpuOverride;
  let cores = template.cores;
  if (rawCores !== undefined && rawCores !== null && String(rawCores).trim() !== "") {
    const parsedCores = Number(rawCores);
    if (!Number.isFinite(parsedCores) || parsedCores < 1 || parsedCores > 128) {
      throw err400("Invalid CPU cores value. Must be between 1 and 128.");
    }
    cores = Math.round(parsedCores);
  }

  // CPU Sockets (optional)
  const rawSockets = body.sockets ?? body.cpu_sockets ?? body.cpuSockets;
  let sockets = template.sockets || 1;
  if (rawSockets !== undefined && rawSockets !== null && String(rawSockets).trim() !== "") {
    const parsedSockets = Number(rawSockets);
    if (!Number.isFinite(parsedSockets) || parsedSockets < 1 || parsedSockets > 128) {
      throw err400("Invalid CPU sockets value. Must be between 1 and 128.");
    }
    sockets = Math.round(parsedSockets);
  }

  // CPU Model (supports cpu_model, cpuModel, or non-numeric cpu string)
  const nonNumericCpu = rawCpuField && !/^\d+$/.test(rawCpuField) ? rawCpuField : undefined;
  const cpuRaw = body.cpu_model ?? body.cpuModel ?? nonNumericCpu;
  const cpu = (cpuRaw !== undefined && cpuRaw !== null && String(cpuRaw).trim() !== "")
    ? validateString(String(cpuRaw).trim(), "CPU Model", 50)
    : template.cpu;

  // RAM / Memory in MB (supports memory, ram, ram_gb, memory_gb, etc.)
  const rawRamGb = body.ram_gb ?? body.memory_gb ?? body.ramGb ?? body.memoryGb;
  const rawRamMb = body.memory ?? body.ram ?? body.memory_mb ?? body.ram_mb ?? body.memoryMb ?? body.ramMb ?? body.mem;
  let memory = template.memory;
  if (rawRamGb !== undefined && rawRamGb !== null && String(rawRamGb).trim() !== "") {
    const parsedGb = Number(rawRamGb);
    if (!Number.isFinite(parsedGb) || parsedGb * 1024 < 128 || parsedGb * 1024 > 1048576) {
      throw err400("Invalid RAM (GB) value. Must correspond to 128 MB - 1048576 MB.");
    }
    memory = Math.round(parsedGb * 1024);
  } else {
    const parsedMem = parseDeploySizeValue(rawRamMb, "memory");
    if (parsedMem !== null) {
      if (!Number.isFinite(parsedMem) || parsedMem < 128 || parsedMem > 1048576) {
        throw err400("Invalid RAM / memory value. Must be between 128 MB and 1048576 MB.");
      }
      memory = parsedMem;
    }
  }

  // Swap in MB (LXC, optional)
  const rawSwap = body.swap ?? body.swap_mb ?? body.swapMb;
  let swap = template.swap != null ? template.swap : 512;
  if (rawSwap !== undefined && rawSwap !== null && String(rawSwap).trim() !== "") {
    const parsedSwap = parseDeploySizeValue(rawSwap, "memory");
    if (!Number.isFinite(parsedSwap) || parsedSwap < 0 || parsedSwap > 65536) {
      throw err400("Invalid swap value. Must be between 0 MB and 65536 MB.");
    }
    swap = parsedSwap;
  }

  // Ballooning in MB (QEMU, must not exceed deployed memory)
  const rawBalloon = body.balloon;
  let balloon = template.balloon || 0;
  if (rawBalloon !== undefined && rawBalloon !== null && String(rawBalloon).trim() !== "") {
    const parsedBalloon = parseDeploySizeValue(rawBalloon, "memory");
    if (!Number.isFinite(parsedBalloon) || parsedBalloon < 0 || parsedBalloon > 1048576) {
      throw err400("Invalid balloon memory value.");
    }
    balloon = parsedBalloon;
  }
  if (balloon > memory) balloon = memory;

  // Disk Size in GB (supports disk_size, diskSize, disk, disk_gb, diskGb, storage_size)
  const rawDisk = body.disk_size ?? body.diskSize ?? body.disk ?? body.disk_gb ?? body.diskGb ?? body.storage_size;
  let diskSize = template.disk_size;
  const parsedDisk = parseDeploySizeValue(rawDisk, "disk");
  if (parsedDisk !== null) {
    if (!Number.isFinite(parsedDisk) || parsedDisk < 1 || parsedDisk > 50000) {
      throw err400("Invalid disk size value. Must be between 1 GB and 50000 GB.");
    }
    diskSize = parsedDisk;
  }

  const storage = (body.storage !== undefined && body.storage !== null && String(body.storage).trim() !== "")
    ? validateString(String(body.storage).trim(), "Storage", 50)
    : template.storage;
  const bridge = (body.bridge !== undefined && body.bridge !== null && String(body.bridge).trim() !== "")
    ? validateString(String(body.bridge).trim(), "Bridge", 30)
    : template.bridge;

  return { cores, sockets, cpu, memory, swap, balloon, diskSize, storage, bridge };
}

app.post("/api/admin/templates/:id/deploy", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const templateId = Number(req.params.id);
    const template = db.prepare("SELECT * FROM vm_templates WHERE id = ?").get(templateId);
    if (!template) return res.status(404).json({ error: "VM Template not found." });

    const userId = Number(req.body.userId ?? req.body.user_id);
    const user = db.prepare("SELECT id, username FROM users WHERE id = ? AND active = 1").get(userId);
    if (!user) return res.status(404).json({ error: "Selected user not found or inactive." });

    const name = validateString(req.body.name || req.body.hostname, "Server name / hostname", 80);
    const rawPass = req.body.password;
    const password = (rawPass && typeof rawPass === "string" && rawPass.trim().length >= 8)
      ? rawPass.trim()
      : ("At!" + crypto.randomBytes(6).toString("base64").replace(/[+/=]/g, "a") + "9");
    const rawSsh = req.body.sshKey ?? req.body.ssh_key;
    const sshKey = typeof rawSsh === "string" ? rawSsh.trim() : "";
    const startAfterCreate = req.body.start !== false && req.body.start !== "false" && req.body.start !== 0;

    // Resolve customized hardware specs (or fall back to template defaults)
    const specs = resolveTemplateDeploySpecs(req.body, template);

    // 1. Atomically pick the first available IP from this template's dedicated pool
    const allocatedIp = db.prepare(`
      SELECT * FROM template_ips 
      WHERE template_id = ? AND status = 'available' 
      ORDER BY id ASC LIMIT 1
    `).get(templateId);

    if (!allocatedIp) {
      return res.status(400).json({
        error: `No available IP addresses found in the "${template.name}" IP pool. Please add more IPs to this template before deploying.`
      });
    }

    const node = getNode(template.node_id);
    let pveNode = "";
    try {
      const nodesList = await pve(node, "GET", "/nodes");
      if (Array.isArray(nodesList)) {
        const found = nodesList.find(n => n.node === node.name || n.status === "online") || nodesList[0];
        pveNode = found?.node || "";
      }
    } catch {}
    if (!pveNode) pveNode = node.name.toLowerCase().replace(/[^a-z0-9_-]/g, "");

    // 2. Determine VMID
    let vmid = Number(req.body.vmid);
    if (!Number.isInteger(vmid) || vmid < 100) {
      try {
        const nextIdRes = await pve(node, "GET", "/cluster/nextid");
        vmid = Number(nextIdRes);
      } catch {}
      if (!Number.isInteger(vmid) || vmid < 100) {
        const maxVmidRow = db.prepare("SELECT MAX(vmid) as maxVmid FROM servers WHERE node_id = ?").get(template.node_id);
        vmid = (maxVmidRow?.maxVmid ? maxVmidRow.maxVmid + 1 : 110);
      }
    }

    // Ensure VMID not taken in DB
    const existingInDb = db.prepare("SELECT id FROM servers WHERE node_id = ? AND vmid = ?").get(template.node_id, vmid);
    if (existingInDb) {
      return res.status(409).json({ error: `A VPS with VMID ${vmid} already exists in the panel database.` });
    }

    // Ensure VMID not taken on Proxmox VE node / cluster
    let vmidTakenOnPve = false;
    try {
      const allClusterVms = await pve(node, "GET", "/cluster/resources?type=vm");
      if (Array.isArray(allClusterVms)) {
        vmidTakenOnPve = allClusterVms.some(v => Number(v.vmid) === Number(vmid));
      }
    } catch {
      try {
        const qCheck = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/qemu/${vmid}/status/current`);
        if (qCheck) vmidTakenOnPve = true;
      } catch {}
      if (!vmidTakenOnPve) {
        try {
          const lCheck = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/lxc/${vmid}/status/current`);
          if (lCheck) vmidTakenOnPve = true;
        } catch {}
      }
    }

    if (vmidTakenOnPve) {
      try {
        const nextFree = await pve(node, "GET", "/cluster/nextid");
        if (nextFree && Number(nextFree) !== Number(vmid)) {
          console.log(`[Deploy Notice] Requested VMID ${vmid} already exists on Proxmox node '${pveNode}'. Automatically assigned next free VMID ${nextFree}.`);
          vmid = Number(nextFree);
        } else {
          return res.status(409).json({ error: `VMID ${vmid} already exists on Proxmox node '${pveNode}'. Please enter another VMID.` });
        }
      } catch {
        return res.status(409).json({ error: `VMID ${vmid} already exists on Proxmox node '${pveNode}'. Please enter another VMID.` });
      }
    }

    const ipCidr = allocatedIp.cidr || template.cidr || "24";
    const fullIp = `${allocatedIp.ip_address}/${ipCidr}`;
    const gw = allocatedIp.gateway || template.gateway || "";

    const selectedSource = (req.body.templateSource && String(req.body.templateSource).trim()) ||
                           (req.body.template_source && String(req.body.template_source).trim()) ||
                           template.template_source;

    let actualDiskGb = specs.diskSize;

    // 3. Proxmox Provisioning
    if (template.type === "qemu") {
      const templateVmid = Number(selectedSource);
      if (!Number.isInteger(templateVmid) || templateVmid < 100) {
        return res.status(400).json({ error: `Selected template image "${selectedSource}" is not a valid QEMU template VMID. Please select a valid QEMU template.` });
      }

      // Clone QEMU template
      const cloneTask = await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/qemu/${templateVmid}/clone`, {
        newid: vmid,
        name,
        full: 1,
        storage: specs.storage
      });
      await waitForPveTask(node, pveNode, cloneTask, 180);

      // Cloud-Init & Hardware Config (with optional deploy-time overrides)
      let net0Str = `${template.net_model || 'virtio'},bridge=${specs.bridge}`;
      if (template.vlan) net0Str += `,tag=${template.vlan}`;
      if (template.firewall) net0Str += `,firewall=1`;
      if (template.rate_limit) net0Str += `,rate=${template.rate_limit}`;

      let ipconfig0Str = `ip=${fullIp}`;
      if (gw) ipconfig0Str += `,gw=${gw}`;

      const configUpdate = {
        cores: specs.cores,
        sockets: specs.sockets,
        cpu: specs.cpu,
        memory: specs.memory,
        net0: net0Str,
        ipconfig0: ipconfig0Str,
        ciuser: req.body.ciUser || req.body.ci_user || template.ci_user || "root",
        cipassword: password
      };
      if (template.numa) configUpdate.numa = 1;
      if (specs.balloon > 0) configUpdate.balloon = specs.balloon;
      if (template.onboot) configUpdate.onboot = 1;
      if (template.qemu_agent) configUpdate.agent = 1;
      if (template.machine) {
        const normMachine = normalizePveMachine(template.machine);
        if (normMachine) configUpdate.machine = normMachine;
      }
      if (template.bios) configUpdate.bios = template.bios;
      if (template.scsihw) configUpdate.scsihw = template.scsihw;
      if (template.vga) configUpdate.vga = template.vga;
      if (template.ci_upgrade) configUpdate.ciupgrade = 1;
      if (sshKey) configUpdate.sshkeys = encodeURIComponent(sshKey);
      if (template.search_domain) configUpdate.searchdomain = template.search_domain;
      if (template.nameservers) configUpdate.nameserver = template.nameservers;

      try {
        await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/qemu/${vmid}/config`, configUpdate);
      } catch (cfgErr) {
        if (configUpdate.machine && /machine|q35|pc|parameter verification/i.test(String(cfgErr.message || ""))) {
          const retryCfg = { ...configUpdate };
          delete retryCfg.machine;
          await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/qemu/${vmid}/config`, retryCfg);
        } else {
          throw cfgErr;
        }
      }

      // Resize disk if requested disk size > base template disk size
      try {
        const newCfg = await pve(node, "GET", `/nodes/${encodeURIComponent(pveNode)}/qemu/${vmid}/config`);
        let newDiskKey = "scsi0";
        let templateDiskGb = 0;
        const candidateKeys = [];
        for (let i = 0; i < 16; i++) candidateKeys.push(`scsi${i}`, `virtio${i}`, `sata${i}`, `ide${i}`);
        for (const k of candidateKeys) {
          const dStr = newCfg[k] || "";
          if (dStr && typeof dStr === "string" && !dStr.includes("media=cdrom") && !dStr.includes("cloudinit") && !dStr.includes("none")) {
            newDiskKey = k;
            const m = dStr.match(/size=([0-9.]+)([GMKT])/i);
            if (m) {
              const num = parseFloat(m[1]);
              const unit = m[2].toUpperCase();
              templateDiskGb = unit === "M" ? Math.round(num / 1024) : (unit === "T" ? num * 1024 : num);
            }
            break;
          }
        }
        if (specs.diskSize > templateDiskGb) {
          const resizeRes = await pve(node, "PUT", `/nodes/${encodeURIComponent(pveNode)}/qemu/${vmid}/resize`, {
            disk: newDiskKey,
            size: `${specs.diskSize}G`
          });
          if (typeof resizeRes === "string" && resizeRes.startsWith("UPID")) {
            await waitForPveTask(node, pveNode, resizeRes, 60);
          }
          actualDiskGb = specs.diskSize;
        } else if (templateDiskGb > 0) {
          actualDiskGb = templateDiskGb;
        }
      } catch (resizeErr) {
        console.warn("Template deploy disk resize warning:", resizeErr.message);
      }

      if (startAfterCreate) {
        try {
          await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/qemu/${vmid}/status/start`);
        } catch {}
      }

    } else if (template.type === "lxc") {
      let net0Lxc = `name=${template.netif_name || 'eth0'},bridge=${specs.bridge},ip=${fullIp}`;
      if (gw) net0Lxc += `,gw=${gw}`;
      if (template.vlan) net0Lxc += `,tag=${template.vlan}`;
      if (template.firewall) net0Lxc += `,firewall=1`;
      if (template.rate_limit) net0Lxc += `,rate=${template.rate_limit}`;

      let ostemplate = selectedSource;
      if (!ostemplate || ostemplate === "custom") {
        return res.status(400).json({ error: "Please select an LXC OS container template image for deployment." });
      }

      // Automatically check and download template if not already present on Proxmox VE
      ostemplate = await ensureLxcTemplateDownloaded(node, pveNode, ostemplate, "local");

      const featureList = [];
      if (template.nesting) featureList.push("nesting=1");
      if (template.keyctl !== 0) featureList.push("keyctl=1");
      if (template.fuse) featureList.push("fuse=1");

      const createParams = {
        vmid,
        hostname: name,
        ostemplate,
        cores: specs.cores,
        memory: specs.memory,
        swap: specs.swap,
        net0: net0Lxc,
        rootfs: `${specs.storage}:${specs.diskSize},acl=1`,
        password,
        unprivileged: template.unprivileged ? 1 : 0
      };
      if (featureList.length > 0) createParams.features = featureList.join(",");
      if (template.onboot) createParams.onboot = 1;
      if (sshKey) createParams["ssh-public-keys"] = encodeURIComponent(sshKey);
      if (template.search_domain) createParams.searchdomain = template.search_domain;
      if (template.nameservers) createParams.nameserver = template.nameservers;

      try {
        const createTask = await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/lxc`, createParams);
        await waitForPveTask(node, pveNode, createTask, 120);
      } catch (err) {
        const errMsg = String(err.message).toLowerCase();
        if (errMsg.includes("does not exist") || errMsg.includes("no such file")) {
          console.log(`[Deploy Notice] Container creation failed due to missing template. Forcing download and retrying...`);
          const forcedVolid = await ensureLxcTemplateDownloaded(node, pveNode, ostemplate, "local", true);
          createParams.ostemplate = forcedVolid;
          const retryTask = await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/lxc`, createParams);
          await waitForPveTask(node, pveNode, retryTask, 120);
        } else {
          throw err;
        }
      }

      if (startAfterCreate) {
        try {
          await pve(node, "POST", `/nodes/${encodeURIComponent(pveNode)}/lxc/${vmid}/status/start`);
        } catch {}
      }
    }

    // 4. Determine duration / expiry and save server in DB
    const deployDurationDays = req.body.duration_days !== undefined && req.body.duration_days !== null
      ? Number(req.body.duration_days)
      : (template.default_duration_days || 0);
    const deployExplicitExpiresAt = req.body.expires_at || null;
    const { expires_at: deployExpiresAt, duration_days: deployDurDays } = computeServerExpiry(deployDurationDays, deployExplicitExpiresAt, template.default_duration_days || 0);

    const deployOsSlug = detectOsSlugFromText([template.name, template.ostemplate, name].filter(Boolean).join(" ")) || "linux";
    const deployProvMode = template.type === "qemu" ? "cloud-init" : "lxc";
    const sRes = db.prepare(`
      INSERT INTO servers(user_id, node_id, vmid, type, pve_node, name, expires_at, duration_days, os_type, provision_mode)
      VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(userId, template.node_id, vmid, template.type, pveNode, name, deployExpiresAt, deployDurDays, deployOsSlug, deployProvMode);
    const newServerId = sRes.lastInsertRowid;

    // 5. Permanently mark IP as USED with complete tracking details
    db.prepare(`
      UPDATE template_ips SET
        status = 'used',
        server_id = ?,
        assigned_vmid = ?,
        assigned_server_name = ?,
        assigned_user_id = ?,
        assigned_user_name = ?,
        assigned_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(newServerId, vmid, name, user.id, user.username, allocatedIp.id);

    const specsCustomized = (specs.cores !== template.cores || specs.memory !== template.memory || actualDiskGb !== template.disk_size);
    const specsSummary = `${specs.cores} vCPU · ${specs.memory} MB RAM · ${actualDiskGb} GB Disk`;

    audit(
      req.user.id,
      "server_create_template",
      `${template.type.toUpperCase()}:${vmid} (${name}) created from template "${template.name}" (${specsSummary}${specsCustomized ? " [Custom Specs]" : ""}) with dedicated IP ${allocatedIp.ip_address} for user ${user.username}`,
      req
    );
    io.to("authenticated").emit("vps:list_changed");
    setTimeout(pollLiveMetrics, 300);

    res.status(201).json({
      ok: true,
      id: newServerId,
      vmid,
      name,
      type: template.type,
      ip: allocatedIp.ip_address,
      cidr: ipCidr,
      gateway: gw,
      cores: specs.cores,
      memory: specs.memory,
      disk_size: actualDiskGb,
      disk: actualDiskGb,
      customized: specsCustomized,
      server: {
        id: Number(newServerId),
        vmid,
        name,
        type: template.type,
        ip_address: allocatedIp.ip_address,
        node: pveNode,
        cores: specs.cores,
        memory: specs.memory,
        disk: actualDiskGb,
        status: startAfterCreate ? "running" : "stopped",
        expires_at: deployExpiresAt,
        duration_days: deployDurDays
      },
      message: `${template.type.toUpperCase()} instance "${name}" (VMID ${vmid}) deployed successfully (${specsSummary} · IP ${allocatedIp.ip_address})!`
    });

  } catch (e) {
    if (String(e.message).includes("UNIQUE")) e.status = 409;
    next(e);
  }
});

// ==========================================
// API KEYS MANAGEMENT ENDPOINTS
// ==========================================

app.get("/api/admin/api-keys", requireAuth, requireAdmin, (req, res) => {
  const keys = db.prepare(`
    SELECT k.id, k.name, k.key_prefix, k.key_token, k.scopes, k.allowed_ips, k.rate_limit,
           k.expires_at, k.active, k.request_count, k.last_used_at, k.last_used_ip,
           k.created_at, k.created_by_ip, u.id AS user_id, u.username AS user_name
    FROM api_keys k
    JOIN users u ON k.user_id = u.id
    ORDER BY k.id DESC
  `).all();

  for (const k of keys) {
    if (k.key_token) {
      try {
        const dec = decrypt(k.key_token);
        if (dec) k.key_token = dec;
      } catch (e) {
        // preserve existing if not encrypted format
      }
    }
  }

  const total = keys.length;
  const active = keys.filter(k => k.active === 1).length;
  const totalRequests = keys.reduce((acc, k) => acc + (k.request_count || 0), 0);

  res.json({
    keys,
    stats: {
      total,
      active,
      disabled: total - active,
      total_requests: totalRequests
    }
  });
});

app.post("/api/admin/api-keys", requireAuth, requireAdmin, (req, res) => {
  const name = validateString(req.body.name, "API Key Name", 80);
  const scopes = (typeof req.body.scopes === "string" && req.body.scopes.trim()) ? req.body.scopes.trim() : "*";
  const allowedIps = (typeof req.body.allowed_ips === "string") ? req.body.allowed_ips.trim() : "";
  let rateLimitVal = parseInt(req.body.rate_limit, 10);
  if (isNaN(rateLimitVal) || rateLimitVal < 10) rateLimitVal = 120;
  if (rateLimitVal > 10000) rateLimitVal = 10000;

  let expiresAt = null;
  if (req.body.expires_in_days) {
    const days = parseInt(req.body.expires_in_days, 10);
    if (!isNaN(days) && days > 0) {
      const d = new Date();
      d.setDate(d.getDate() + days);
      expiresAt = d.toISOString().replace("T", " ").slice(0, 19);
    }
  } else if (req.body.expires_at) {
    const d = new Date(req.body.expires_at);
    if (!isNaN(d.getTime())) {
      expiresAt = d.toISOString().replace("T", " ").slice(0, 19);
    }
  }

  // 64-char cryptographically secure random token (75 chars total with atyro_live_ prefix)
  const rawSecret = "atyro_live_" + crypto.randomBytes(32).toString("hex");
  const keyPrefix = rawSecret.slice(0, 15) + "..." + rawSecret.slice(-4);
  const keyHash = crypto.createHash("sha256").update(rawSecret).digest("hex");
  const encSecret = encrypt(rawSecret);
  const clientIp = (req.headers["x-forwarded-for"]?.split(",")[0] || req.ip || req.socket.remoteAddress || "").trim();

  const result = db.prepare(`
    INSERT INTO api_keys (
      user_id, name, key_prefix, key_hash, key_token, scopes, allowed_ips,
      rate_limit, expires_at, active, created_by_ip
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
  `).run(req.user.id, name, keyPrefix, keyHash, encSecret, scopes, allowedIps, rateLimitVal, expiresAt, clientIp);

  audit(req.user.id, "api_key.create", `Created API key "${name}" (${keyPrefix}) with scopes: ${scopes}`, req);

  res.status(201).json({
    ok: true,
    key: {
      id: result.lastInsertRowid,
      name,
      key_prefix: keyPrefix,
      key_token: rawSecret,
      scopes,
      allowed_ips: allowedIps,
      rate_limit: rateLimitVal,
      expires_at: expiresAt,
      active: 1
    },
    raw_key: rawSecret,
    message: "API Key created successfully. Store this key safely; it cannot be displayed again."
  });
});

app.put("/api/admin/api-keys/:id", requireAuth, requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  const existing = db.prepare("SELECT * FROM api_keys WHERE id = ?").get(id);
  if (!existing) return res.status(404).json({ error: "API key not found." });

  const name = validateString(req.body.name || existing.name, "API Key Name", 80);
  const scopes = (typeof req.body.scopes === "string" && req.body.scopes.trim()) ? req.body.scopes.trim() : existing.scopes;
  const allowedIps = (typeof req.body.allowed_ips === "string") ? req.body.allowed_ips.trim() : existing.allowed_ips;
  let rateLimitVal = req.body.rate_limit !== undefined ? parseInt(req.body.rate_limit, 10) : existing.rate_limit;
  if (isNaN(rateLimitVal) || rateLimitVal < 10) rateLimitVal = 120;
  if (rateLimitVal > 10000) rateLimitVal = 10000;

  let expiresAt = existing.expires_at;
  if (req.body.expires_at !== undefined) {
    if (!req.body.expires_at) {
      expiresAt = null;
    } else {
      const d = new Date(req.body.expires_at);
      if (!isNaN(d.getTime())) expiresAt = d.toISOString().replace("T", " ").slice(0, 19);
    }
  }

  db.prepare(`
    UPDATE api_keys SET
      name = ?, scopes = ?, allowed_ips = ?, rate_limit = ?, expires_at = ?
    WHERE id = ?
  `).run(name, scopes, allowedIps, rateLimitVal, expiresAt, id);

  audit(req.user.id, "api_key.update", `Updated API key #${id} ("${name}")`, req);
  res.json({ ok: true, message: "API key updated successfully." });
});

app.post("/api/admin/api-keys/:id/toggle", requireAuth, requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  const key = db.prepare("SELECT id, name, active FROM api_keys WHERE id = ?").get(id);
  if (!key) return res.status(404).json({ error: "API key not found." });

  const newActive = key.active ? 0 : 1;
  db.prepare("UPDATE api_keys SET active = ? WHERE id = ?").run(newActive, id);

  audit(req.user.id, "api_key.toggle", `${newActive ? "Enabled" : "Disabled"} API key #${id} ("${key.name}")`, req);
  res.json({ ok: true, active: newActive, message: `API key ${newActive ? "activated" : "disabled"} successfully.` });
});

app.delete("/api/admin/api-keys/:id", requireAuth, requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  const key = db.prepare("SELECT id, name FROM api_keys WHERE id = ?").get(id);
  if (!key) return res.status(404).json({ error: "API key not found." });

  db.prepare("DELETE FROM api_keys WHERE id = ?").run(id);
  apiKeyRateLimits.delete(id);

  audit(req.user.id, "api_key.delete", `Revoked and deleted API key #${id} ("${key.name}")`, req);
  res.json({ ok: true, message: "API key permanently revoked and deleted." });
});

app.post("/api/admin/api-keys/:id/regenerate", requireAuth, requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  const key = db.prepare("SELECT * FROM api_keys WHERE id = ?").get(id);
  if (!key) return res.status(404).json({ error: "API key not found." });

  const rawSecret = "atyro_live_" + crypto.randomBytes(32).toString("hex");
  const keyPrefix = rawSecret.slice(0, 15) + "..." + rawSecret.slice(-4);
  const keyHash = crypto.createHash("sha256").update(rawSecret).digest("hex");
  const encSecret = encrypt(rawSecret);

  db.prepare(`
    UPDATE api_keys SET
      key_prefix = ?, key_hash = ?, key_token = ?, active = 1
    WHERE id = ?
  `).run(keyPrefix, keyHash, encSecret, id);

  apiKeyRateLimits.delete(id);
  audit(req.user.id, "api_key.regenerate", `Regenerated secret token for API key #${id} ("${key.name}")`, req);

  res.json({
    ok: true,
    raw_key: rawSecret,
    key_prefix: keyPrefix,
    message: "New secret key generated. Save it now; it cannot be retrieved later."
  });
});

app.get("/api/admin/api-keys/docs", requireAuth, requireAdmin, (req, res) => {
  const docsData = {
    title: "Atyro Proxmox Panel REST API",
    version: "2.0",
    auth: {
      header: "Authorization: Bearer <your_api_key>",
      alternative_header: "X-API-Key: <your_api_key>",
      query_param: "?api_key=<your_api_key>"
    },
    endpoints: [
      {
        category: "Pterodactyl-Style User & VPS API (Discord Bot & Billing)",
        items: [
          { method: "GET", path: "/api/users/email/:email", desc: "Lookup user and their assigned VPS instances by email", scopes: ["users:read", "vps:read", "*"] },
          { method: "GET", path: "/api/application/users", desc: "Pterodactyl-compatible users query (supports ?filter[email]=, ?filter[username]=)", scopes: ["users:read", "*"] },
          { method: "GET", path: "/api/users/lookup", desc: "Lookup user by query parameter (?email=, ?username=, ?id=)", scopes: ["users:read", "*"] },
          { method: "GET", path: "/api/users/:id/servers", desc: "Get list of servers belonging to a specific user", scopes: ["vps:read", "users:read", "*"] },
          { method: "GET", path: "/api/application/servers", desc: "List all virtual servers across all cluster nodes with owner details", scopes: ["vps:read", "*"] },
          { method: "POST", path: "/api/servers/:id/power", desc: "Pterodactyl-compatible power control ({ action: 'start'|'stop'|'restart'|'kill' })", scopes: ["vps:power", "vps:write", "*"] },
          { method: "POST", path: "/api/servers/:id/suspend", desc: "1-Click suspend VPS and power off machine", scopes: ["vps:power", "vps:write", "*"] },
          { method: "POST", path: "/api/servers/:id/unsuspend", desc: "1-Click unsuspend VPS and restore user access", scopes: ["vps:power", "vps:write", "*"] },
          { method: "POST", path: "/api/servers/:id/renew", desc: "Renew/Extend VPS plan duration and auto-unsuspend: { days: 30, auto_unsuspend: true }", scopes: ["vps:power", "vps:write", "*"] }
        ]
      },
      {
        category: "System & Authentication",
        items: [
          { method: "GET", path: "/api/me", desc: "Get current user profile, role, and API key info", scopes: ["*"] },
          { method: "GET", path: "/api/health", desc: "Panel service health check", scopes: ["*"] },
          { method: "GET", path: "/api/settings", desc: "Panel public settings & branding", scopes: ["*"] }
        ]
      },
      {
        category: "Virtual Servers (VPS) Management",
        items: [
          { method: "GET", path: "/api/dashboard", desc: "List all virtual servers, status, IP, and summary statistics", scopes: ["vps:read", "*"] },
          { method: "GET", path: "/api/servers/:id/status", desc: "Get live runtime status, CPU/RAM/Disk metrics for a VPS", scopes: ["vps:read", "*"] },
          { method: "GET", path: "/api/servers/:id/config", desc: "Get Proxmox VM/CT hardware summary (full raw config for administrators)", scopes: ["vps:read", "*"] },
          { method: "GET", path: "/api/servers/:id/raw-config", desc: "Get full raw Proxmox VM/CT configuration parameters (Administrator only)", scopes: ["vps:read", "*"] },
          { method: "POST", path: "/api/servers/:id/action", desc: "Execute power action: { action: 'start' | 'stop' | 'reboot' | 'reset' | 'shutdown' }", scopes: ["vps:power", "vps:write", "*"] },
          { method: "POST", path: "/api/servers/:id/termproxy", desc: "Generate live WebSocket xterm.js / noVNC console credentials", scopes: ["vps:write", "*"] },
          { method: "GET", path: "/api/servers/:id/rrd", desc: "Get RRD performance historical graph points (cpu, memory, disk, net)", scopes: ["vps:read", "*"] },
          { method: "POST", path: "/api/servers/:id/resize", desc: "Live resize specs: { cores: 4, memory: 4096, diskSize: 50 }", scopes: ["vps:write", "*"] },
          { method: "POST", path: "/api/servers/:id/suspend", desc: "One-click suspend VPS (powers off VM & locks user access): { reason: '...' }", scopes: ["vps:write", "*"] },
          { method: "POST", path: "/api/servers/:id/unsuspend", desc: "One-click unsuspend VPS (restores user access)", scopes: ["vps:write", "*"] },
          { method: "POST", path: "/api/servers/:id/toggle-suspend", desc: "One-click toggle VPS suspension state", scopes: ["vps:write", "*"] },
          { method: "POST", path: "/api/servers/:id/reinstall", desc: "Reinstall OS: { templateId: '...', password: '...', hostname: '...' }", scopes: ["vps:reinstall", "vps:write", "*"] },
          { method: "DELETE", path: "/api/servers/:id", desc: "Permanently destroy VPS, wipe disks and purge from Proxmox VE: { purge: 1, 'destroy-unreferenced-disks': 1, confirm_vmid: 100 }", scopes: ["servers:delete", "vps:write", "*"] }
        ]
      },
      {
        category: "VM Templates & IP Pools",
        items: [
          { method: "GET", path: "/api/admin/templates", desc: "List all LXC and QEMU templates with IP pool statistics", scopes: ["templates:read", "*"] },
          { method: "GET", path: "/api/admin/templates/:id", desc: "Get detailed template specification and all assigned/available IPs", scopes: ["templates:read", "*"] },
          { method: "GET", path: "/api/admin/templates/options", desc: "Fetch live Proxmox nodes, storages, bridges, appliances, and templates", scopes: ["templates:read", "*"] },
          { method: "POST", path: "/api/admin/templates", desc: "Create a new LXC or QEMU template with initial IP pool", scopes: ["templates:write", "*"] },
          { method: "PUT", path: "/api/admin/templates/:id", desc: "Update existing VM template specifications", scopes: ["templates:write", "*"] },
          { method: "DELETE", path: "/api/admin/templates/:id", desc: "Delete a VM template", scopes: ["templates:write", "*"] },
          { method: "POST", path: "/api/admin/templates/:id/ips", desc: "Add IPs to template pool: { ips: '192.168.1.101\\n192.168.1.102', cidr: '24', gateway: '192.168.1.1' }", scopes: ["templates:write", "*"] },
          { method: "DELETE", path: "/api/admin/templates/:id/ips/:ipId", desc: "Remove an IP from the template pool", scopes: ["templates:write", "*"] },
          { method: "POST", path: "/api/admin/templates/:id/ips/:ipId/release", desc: "Force release a used IP back to available status", scopes: ["templates:write", "*"] },
          { method: "POST", path: "/api/admin/templates/:id/deploy", desc: "Deploy new VPS from template with auto dedicated IP & optional custom specs: { userId, name, password, sshKey, templateSource, cores, memory, ram, disk_size, disk, duration_days }", scopes: ["templates:deploy", "templates:write", "*"] }
        ]
      },
      {
        category: "Proxmox Nodes & Infrastructure",
        items: [
          { method: "GET", path: "/api/admin/nodes", desc: "List all Proxmox cluster nodes", scopes: ["nodes:read", "*"] },
          { method: "POST", path: "/api/admin/nodes", desc: "Connect new Proxmox node with API Token", scopes: ["nodes:write", "*"] },
          { method: "POST", path: "/api/admin/nodes/:id/test", desc: "Test connection to Proxmox VE API", scopes: ["nodes:read", "*"] },
          { method: "GET", path: "/api/admin/nodes/:id/details", desc: "Get node hardware specs, CPU cores, RAM, uptime, and PVE version", scopes: ["nodes:read", "*"] },
          { method: "GET", path: "/api/admin/proxmox/nodes/:nodeId/resources", desc: "Fetch live storage pools, network bridges, appliances, and ISOs", scopes: ["nodes:read", "*"] },
          { method: "PUT", path: "/api/admin/nodes/:id", desc: "Update Proxmox node connection parameters", scopes: ["nodes:write", "*"] },
          { method: "DELETE", path: "/api/admin/nodes/:id", desc: "Remove a Proxmox node from panel", scopes: ["nodes:write", "*"] }
        ]
      },
      {
        category: "User Management & Audit Logs",
        items: [
          { method: "GET", path: "/api/admin/users", desc: "List all panel users", scopes: ["users:read", "*"] },
          { method: "POST", path: "/api/admin/users", desc: "Create a user account: { username, email, password, role }", scopes: ["users:write", "*"] },
          { method: "PUT", path: "/api/admin/users/:id", desc: "Update user profile, role, password or active status", scopes: ["users:write", "*"] },
          { method: "DELETE", path: "/api/admin/users/:id", desc: "Delete a user account", scopes: ["users:write", "*"] },
          { method: "GET", path: "/api/admin/logs", desc: "Fetch system audit log trail", scopes: ["logs:read", "*"] },
          { method: "GET", path: "/api/admin/tasks", desc: "Fetch active Proxmox cluster tasks", scopes: ["logs:read", "*"] },
          { method: "GET", path: "/api/admin/overview", desc: "Get cluster-wide CPU, memory, and disk totals", scopes: ["monitoring:read", "*"] }
        ]
      },
      {
        category: "API Keys Management",
        items: [
          { method: "GET", path: "/api/admin/api-keys", desc: "List all created API keys with usage metrics", scopes: ["keys:manage", "*"] },
          { method: "POST", path: "/api/admin/api-keys", desc: "Generate a new API key: { name, scopes, allowed_ips, rate_limit, expires_in_days }", scopes: ["keys:manage", "*"] },
          { method: "PUT", path: "/api/admin/api-keys/:id", desc: "Update API key configuration", scopes: ["keys:manage", "*"] },
          { method: "POST", path: "/api/admin/api-keys/:id/toggle", desc: "Toggle API key active/disabled status", scopes: ["keys:manage", "*"] },
          { method: "POST", path: "/api/admin/api-keys/:id/regenerate", desc: "Regenerate API key secret token", scopes: ["keys:manage", "*"] },
          { method: "DELETE", path: "/api/admin/api-keys/:id", desc: "Permanently delete and revoke an API key", scopes: ["keys:manage", "*"] }
        ]
      },
      {
        category: "Centralized User Identity Mapping & Discord Bot",
        items: [
          { method: "GET", path: "/api/identity/lookup?provider=discord&id=:discord_id", desc: "Lookup panel user, role, permanent ID, and assigned VPS instances by external identity (Discord)", scopes: ["identity:read", "users:read", "*"] },
          { method: "GET", path: "/api/identity/discord/:id", desc: "Direct route alias to lookup user by Discord snowflake ID", scopes: ["identity:read", "users:read", "*"] },
          { method: "GET", path: "/api/identity/permanent/:permanent_id", desc: "Lookup user identity by global permanent UUID (usr_...)", scopes: ["identity:read", "users:read", "*"] },
          { method: "GET", path: "/api/identity/me", desc: "Fetch current user's permanent ID and all linked external platform accounts", scopes: ["identity:read", "*"] },
          { method: "POST", path: "/api/identity/link-code", desc: "Generate a secure, single-use 15-minute link code for Discord bot /link or panel pairing", scopes: ["identity:write", "*"] },
          { method: "POST", path: "/api/identity/verify-link", desc: "Verify link code and bind external identity with strict duplicate prevention: { code, provider_user_id, provider_username }", scopes: ["identity:write", "*"] },
          { method: "POST", path: "/api/identity/unlink", desc: "Unlink an external provider identity from panel user: { provider, user_id? }", scopes: ["identity:write", "*"] },
          { method: "GET", path: "/api/admin/users/:id/identities", desc: "Admin view of all external identities linked to a specific user", scopes: ["users:read", "identity:read", "*"] },
          { method: "POST", path: "/api/admin/users/:id/identities/link", desc: "Admin direct manual linking of an external provider identity: { provider, provider_user_id, provider_username }", scopes: ["users:manage", "identity:write", "*"] }
        ]
      },
      {
        category: "Discord Two-Factor Authentication (2FA) & Account Recovery",
        items: [
          { method: "POST", path: "/api/auth/2fa/verify", desc: "Verify 6-digit OTP code or single-use backup recovery code during login: { challengeToken, code, isBackupCode? }", scopes: ["*"] },
          { method: "POST", path: "/api/auth/2fa/resend", desc: "Resend 6-digit OTP code to user's Discord DM (60s cooldown): { challengeToken }", scopes: ["*"] },
          { method: "POST", path: "/api/auth/2fa/setup/start", desc: "Start 2FA enrollment: dispatches test 6-digit OTP to user's Discord DM", scopes: ["*"] },
          { method: "POST", path: "/api/auth/2fa/setup/confirm", desc: "Confirm test OTP, activate 2FA, and generate 10 single-use backup recovery codes: { challengeToken, code }", scopes: ["*"] },
          { method: "POST", path: "/api/auth/2fa/disable", desc: "Disable 2FA security protection: { password }", scopes: ["*"] },
          { method: "POST", path: "/api/auth/2fa/backup-codes/regenerate", desc: "Regenerate 10 new single-use backup recovery codes: { password }", scopes: ["*"] },
          { method: "POST", path: "/api/auth/forgot-password/request", desc: "Request account password reset OTP via Discord DM: { identifier }", scopes: ["*"] },
          { method: "POST", path: "/api/auth/forgot-password/verify-reset", desc: "Verify Discord reset OTP and set new password: { challengeToken, code, newPassword }", scopes: ["*"] },
          { method: "GET", path: "/api/auth/discord/connect", desc: "Get Discord OAuth2 account authorization URL", scopes: ["*"] },
          { method: "POST", path: "/api/auth/discord/unlink", desc: "Unlink Discord account from profile (requires 2FA disabled)", scopes: ["*"] },
          { method: "GET", path: "/api/admin/security/discord-bot-status", desc: "Admin check live Discord bot connection and API latency", scopes: ["monitoring:read", "*"] },
          { method: "POST", path: "/api/admin/users/:id/2fa/reset", desc: "Admin reset 2FA for locked-out user account", scopes: ["users:manage", "*"] }
        ]
      }
    ]
  };
  res.json({ ok: true, docs: docsData, ...docsData });
});

// ==========================================
// CENTRALIZED USER IDENTITY MAPPING ENDPOINTS
// ==========================================

function cleanupExpiredLinkCodes() {
  try {
    db.prepare("DELETE FROM identity_link_codes WHERE expires_at < CURRENT_TIMESTAMP OR used = 1").run();
  } catch {}
}

function handleIdentityLookup(provider, externalId, req, res, next) {
  try {
    if (!externalId) {
      return res.status(400).json({ error: "Missing external user identifier (e.g. Discord user ID)." });
    }

    const identityRow = db.prepare(`
      SELECT ui.*, u.id AS user_id, u.uuid, u.username, u.email, u.role, u.active, u.created_at AS user_created_at
      FROM user_identities ui
      JOIN users u ON ui.user_id = u.id
      WHERE ui.provider = ? AND ui.provider_user_id = ?
    `).get(provider, externalId);

    if (!req.apiKey && req.user.role !== "admin") {
      if (!identityRow || identityRow.user_id !== req.user.id) {
        return res.status(403).json({ error: "Access denied. Insufficient permissions to inspect another user's identity." });
      }
    }

    if (!identityRow) {
      return res.status(404).json({
        ok: false,
        found: false,
        provider,
        provider_user_id: externalId,
        error: `No panel user is mapped to ${provider} ID: ${externalId}. Account is not linked.`
      });
    }

    const servers = db.prepare(`
      SELECT s.id, s.vmid, s.name, s.type, s.pve_node, s.node_id, s.is_suspended, s.suspended_at, s.created_at, n.name AS node_name
      FROM servers s
      LEFT JOIN nodes n ON n.id = s.node_id
      WHERE s.user_id = ?
      ORDER BY s.id DESC
    `).all(identityRow.user_id);

    const enrichedServers = servers.map(s => {
      const live = serverLiveStatsMap.get(s.id) || {};
      return {
        ...s,
        status: live.status || "unknown",
        cpu_usage: live.cpu !== undefined ? live.cpu : null,
        mem_usage: live.mem !== undefined ? live.mem : null,
        ip: live.ip || null
      };
    });

    const allIdentities = db.prepare(`
      SELECT id, provider, provider_user_id, provider_username, provider_email, provider_avatar, linked_at
      FROM user_identities
      WHERE user_id = ?
      ORDER BY id ASC
    `).all(identityRow.user_id);

    audit(identityRow.user_id, "identity.lookup", `External query by ${req.apiKey ? 'API Key #' + req.apiKey.id : req.user.username} for ${provider}:${externalId}`, req);

    res.json({
      ok: true,
      found: true,
      permanent_id: identityRow.uuid,
      user: {
        id: identityRow.user_id,
        uuid: identityRow.uuid,
        permanent_id: identityRow.uuid,
        username: identityRow.username,
        email: identityRow.email,
        role: identityRow.role,
        active: !!identityRow.active,
        created_at: identityRow.user_created_at
      },
      matched_identity: {
        provider: identityRow.provider,
        provider_user_id: identityRow.provider_user_id,
        provider_username: identityRow.provider_username,
        provider_email: identityRow.provider_email,
        linked_at: identityRow.linked_at
      },
      linked_identities: allIdentities,
      stats: {
        total_servers: servers.length,
        suspended_servers: servers.filter(s => !!s.is_suspended).length,
        active_servers: servers.filter(s => !s.is_suspended).length
      },
      permissions: {
        is_admin: identityRow.role === "admin",
        is_active: !!identityRow.active,
        can_power: !!identityRow.active,
        can_reinstall: !!identityRow.active,
        can_create_vps: !!identityRow.active
      },
      servers: enrichedServers
    });
  } catch (e) {
    next(e);
  }
}

app.get("/api/identity/lookup", requireAuth, (req, res, next) => {
  const provider = String(req.query.provider || "discord").toLowerCase().trim();
  const externalId = String(req.query.id || req.query.discord_id || req.query.external_id || "").trim();
  handleIdentityLookup(provider, externalId, req, res, next);
});

app.get("/api/identity/discord/:id", requireAuth, (req, res, next) => {
  handleIdentityLookup("discord", String(req.params.id || "").trim(), req, res, next);
});

app.get("/api/identity/permanent/:permanent_id", requireAuth, (req, res, next) => {
  try {
    const permanentId = String(req.params.permanent_id || "").trim();
    if (!permanentId) return res.status(400).json({ error: "Missing permanent_id parameter." });

    if (!req.apiKey && req.user.role !== "admin" && permanentId !== req.user.uuid) {
      return res.status(403).json({ error: "Access denied. Insufficient permissions." });
    }

    const userRow = db.prepare(`
      SELECT id, uuid, username, email, role, active, created_at, avatar_url
      FROM users
      WHERE uuid = ?
    `).get(permanentId);

    if (!userRow) {
      return res.status(404).json({ ok: false, found: false, error: `No user found with permanent ID: ${permanentId}` });
    }

    const servers = db.prepare(`
      SELECT s.id, s.vmid, s.name, s.type, s.pve_node, s.node_id, s.is_suspended, s.suspended_at, s.created_at, n.name AS node_name
      FROM servers s
      LEFT JOIN nodes n ON n.id = s.node_id
      WHERE s.user_id = ?
      ORDER BY s.id DESC
    `).all(userRow.id);

    const enrichedServers = servers.map(s => {
      const live = serverLiveStatsMap.get(s.id) || {};
      return {
        ...s,
        status: live.status || "unknown",
        cpu_usage: live.cpu !== undefined ? live.cpu : null,
        mem_usage: live.mem !== undefined ? live.mem : null,
        ip: live.ip || null
      };
    });

    const linkedIdentities = db.prepare(`
      SELECT id, provider, provider_user_id, provider_username, provider_email, provider_avatar, linked_at
      FROM user_identities
      WHERE user_id = ?
      ORDER BY id ASC
    `).all(userRow.id);

    audit(userRow.id, "identity.permanent_lookup", `External query by ${req.apiKey ? 'API Key #' + req.apiKey.id : req.user.username} for permanent_id:${permanentId}`, req);

    res.json({
      ok: true,
      found: true,
      permanent_id: userRow.uuid,
      user: safeUser(userRow),
      linked_identities: linkedIdentities,
      stats: {
        total_servers: servers.length,
        suspended_servers: servers.filter(s => !!s.is_suspended).length,
        active_servers: servers.filter(s => !s.is_suspended).length
      },
      permissions: {
        is_admin: userRow.role === "admin",
        is_active: !!userRow.active,
        can_power: !!userRow.active,
        can_reinstall: !!userRow.active,
        can_create_vps: !!userRow.active
      },
      servers: enrichedServers
    });
  } catch (e) {
    next(e);
  }
});

app.get("/api/identity/by-uuid/:uuid", requireAuth, (req, res, next) => {
  req.params.permanent_id = req.params.uuid;
  try {
    const permanentId = String(req.params.permanent_id || "").trim();
    const userRow = db.prepare(`
      SELECT id, uuid, username, email, role, active, created_at, avatar_url
      FROM users
      WHERE uuid = ?
    `).get(permanentId);

    if (!userRow) {
      return res.status(404).json({ ok: false, found: false, error: `No user found with permanent ID: ${permanentId}` });
    }

    if (!req.apiKey && req.user.role !== "admin" && userRow.id !== req.user.id) {
      return res.status(403).json({ error: "Access denied. Insufficient permissions." });
    }

    const servers = db.prepare(`
      SELECT s.id, s.vmid, s.name, s.type, s.pve_node, s.node_id, s.is_suspended, s.suspended_at, s.created_at, n.name AS node_name
      FROM servers s
      LEFT JOIN nodes n ON n.id = s.node_id
      WHERE s.user_id = ?
      ORDER BY s.id DESC
    `).all(userRow.id);

    const enrichedServers = servers.map(s => {
      const live = serverLiveStatsMap.get(s.id) || {};
      return {
        ...s,
        status: live.status || "unknown",
        cpu_usage: live.cpu !== undefined ? live.cpu : null,
        mem_usage: live.mem !== undefined ? live.mem : null,
        ip: live.ip || null
      };
    });

    const linkedIdentities = db.prepare(`
      SELECT id, provider, provider_user_id, provider_username, provider_email, provider_avatar, linked_at
      FROM user_identities
      WHERE user_id = ?
      ORDER BY id ASC
    `).all(userRow.id);

    audit(userRow.id, "identity.permanent_lookup", `External query by ${req.apiKey ? 'API Key #' + req.apiKey.id : req.user.username} for permanent_id:${permanentId}`, req);

    res.json({
      ok: true,
      found: true,
      permanent_id: userRow.uuid,
      user: safeUser(userRow),
      linked_identities: linkedIdentities,
      stats: {
        total_servers: servers.length,
        suspended_servers: servers.filter(s => !!s.is_suspended).length,
        active_servers: servers.filter(s => !s.is_suspended).length
      },
      permissions: {
        is_admin: userRow.role === "admin",
        is_active: !!userRow.active,
        can_power: !!userRow.active,
        can_reinstall: !!userRow.active,
        can_create_vps: !!userRow.active
      },
      servers: enrichedServers
    });
  } catch (e) {
    next(e);
  }
});

app.get("/api/identity/me", requireAuth, (req, res, next) => {
  try {
    const userRow = db.prepare("SELECT id, uuid, username, email, role, active, created_at, avatar_url FROM users WHERE id=?").get(req.user.id);
    if (!userRow) return res.status(404).json({ error: "User not found." });

    const identities = db.prepare(`
      SELECT id, provider, provider_user_id, provider_username, provider_email, provider_avatar, linked_at
      FROM user_identities
      WHERE user_id = ?
      ORDER BY id ASC
    `).all(req.user.id);

    res.json({
      ok: true,
      permanent_id: userRow.uuid,
      user: safeUser(userRow),
      identities
    });
  } catch (e) {
    next(e);
  }
});

app.post("/api/identity/link-code", requireAuth, (req, res, next) => {
  try {
    cleanupExpiredLinkCodes();
    const provider = String(req.body.provider || "discord").toLowerCase().trim();
    if (!["discord", "github", "google", "custom"].includes(provider)) {
      return res.status(400).json({ error: "Unsupported identity provider: " + provider });
    }

    let isBotInitiated = false;
    let providerUserId = "";
    let providerUsername = "";

    if (req.body.provider_user_id) {
      if (!req.apiKey && req.user.role !== "admin") {
        return res.status(403).json({ error: "Only API keys or administrators can generate bot-initiated linking codes." });
      }
      isBotInitiated = true;
      providerUserId = String(req.body.provider_user_id).trim();
      providerUsername = String(req.body.provider_username || "").trim();

      // DUPLICATE ACCOUNT PREVENTION: Check if already mapped
      const existing = db.prepare("SELECT u.username, u.id FROM user_identities ui JOIN users u ON ui.user_id = u.id WHERE ui.provider = ? AND ui.provider_user_id = ?").get(provider, providerUserId);
      if (existing) {
        return res.status(409).json({
          error: `This ${provider} account (${providerUsername || providerUserId}) is already bound to user @${existing.username}. Duplicate linking is prevented.`,
          already_linked: true,
          linked_user_id: existing.id
        });
      }
    }

    // Generate secure 6-character code
    const randomChars = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let randomPart = "";
    for (let i = 0; i < 6; i++) {
      randomPart += randomChars[crypto.randomInt(0, randomChars.length)];
    }
    const code = "ATY-" + randomPart;

    const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString().replace("T", " ").slice(0, 19);

    if (isBotInitiated) {
      db.prepare("DELETE FROM identity_link_codes WHERE provider = ? AND provider_user_id = ?").run(provider, providerUserId);
      db.prepare(`
        INSERT INTO identity_link_codes (provider, provider_user_id, provider_username, code, initiated_by, expires_at)
        VALUES (?, ?, ?, ?, 'bot', ?)
      `).run(provider, providerUserId, providerUsername, code, expiresAt);

      audit(null, "identity.bot_link_code_generated", `Bot generated code ${code} for ${provider}:${providerUserId} (${providerUsername})`, req);
    } else {
      db.prepare("DELETE FROM identity_link_codes WHERE user_id = ? AND provider = ?").run(req.user.id, provider);
      db.prepare(`
        INSERT INTO identity_link_codes (user_id, provider, code, initiated_by, expires_at)
        VALUES (?, ?, ?, 'panel', ?)
      `).run(req.user.id, provider, code, expiresAt);

      audit(req.user.id, "identity.panel_link_code_generated", `Generated link code ${code} for ${provider}`, req);
    }

    res.json({
      ok: true,
      code,
      provider,
      expires_in_seconds: 900,
      expires_at: expiresAt,
      instructions: isBotInitiated
        ? `Enter code ${code} in your Proxmox Panel Profile settings within 15 minutes to link your account.`
        : `Run /link code:${code} in Discord within 15 minutes.`
    });
  } catch (e) {
    next(e);
  }
});

app.post("/api/identity/verify-link", requireAuth, (req, res, next) => {
  try {
    cleanupExpiredLinkCodes();
    const rawCode = String(req.body.code || "").trim().toUpperCase();
    if (!rawCode) return res.status(400).json({ error: "Link code is required." });

    const codeRow = db.prepare(`
      SELECT * FROM identity_link_codes
      WHERE code = ? AND used = 0 AND expires_at > CURRENT_TIMESTAMP
    `).get(rawCode);

    if (!codeRow) {
      audit(req.user?.id || null, "identity.link_failed", `Failed link attempt with invalid or expired code "${rawCode}"`, req);
      return res.status(400).json({ error: "Invalid, expired, or already used linking code. Please generate a new code and try again." });
    }

    let targetUserId;
    let provider = codeRow.provider;
    let providerUserId;
    let providerUsername = "";
    let providerEmail = "";
    let providerAvatar = "";

    if (codeRow.initiated_by === "panel") {
      targetUserId = codeRow.user_id;
      providerUserId = String(req.body.provider_user_id || "").trim();
      providerUsername = String(req.body.provider_username || "").trim();
      providerEmail = String(req.body.provider_email || "").trim();
      providerAvatar = String(req.body.provider_avatar || "").trim();

      if (!providerUserId) {
        return res.status(400).json({ error: "Missing 'provider_user_id' (e.g. Discord user Snowflake ID)." });
      }
    } else {
      targetUserId = req.user.id;
      providerUserId = codeRow.provider_user_id;
      providerUsername = codeRow.provider_username;
      providerEmail = codeRow.provider_email || "";
      providerAvatar = codeRow.provider_avatar || "";
    }

    // STRICT DUPLICATE PREVENTION:
    const existingOtherUser = db.prepare(`
      SELECT ui.*, u.username
      FROM user_identities ui
      JOIN users u ON ui.user_id = u.id
      WHERE ui.provider = ? AND ui.provider_user_id = ?
    `).get(provider, providerUserId);

    if (existingOtherUser && existingOtherUser.user_id !== targetUserId) {
      audit(targetUserId, "identity.link_duplicate_blocked", `Blocked attempt to link already claimed ${provider} account (${providerUserId}) of @${existingOtherUser.username}`, req);
      return res.status(409).json({
        error: `Security Check Failed: This ${provider} account (${providerUsername || providerUserId}) is already bound to another panel account (@${existingOtherUser.username}). Duplicate linking is strictly prohibited.`
      });
    }

    const clientIp = (req.headers["x-forwarded-for"]?.split(",")[0] || req.ip || req.socket.remoteAddress || "").trim();

    // Remove any previous link for this specific provider on this user
    db.prepare("DELETE FROM user_identities WHERE user_id = ? AND provider = ?").run(targetUserId, provider);

    const metadata = JSON.stringify({
      linked_via: "code_verification",
      initiated_by: codeRow.initiated_by,
      actor_ip: clientIp,
      verified_at: new Date().toISOString()
    });

    db.prepare(`
      INSERT INTO user_identities (
        user_id, provider, provider_user_id, provider_username, provider_email, provider_avatar, metadata, linked_by_ip
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(targetUserId, provider, providerUserId, providerUsername, providerEmail, providerAvatar, metadata, clientIp);

    if (provider === "discord") {
      db.prepare(`
        UPDATE users
        SET discord_id = ?, discord_username = ?, discord_avatar = ?
        WHERE id = ?
      `).run(providerUserId, providerUsername, providerAvatar, targetUserId);
    }

    db.prepare("UPDATE identity_link_codes SET used = 1 WHERE id = ?").run(codeRow.id);

    const targetUser = db.prepare("SELECT * FROM users WHERE id = ?").get(targetUserId);

    audit(targetUserId, "identity.linked", `Successfully linked ${provider} account (${providerUsername || providerUserId})`, req);

    io.to(`user_${targetUserId}`).to("admins").emit("identity:linked", {
      user_id: targetUserId,
      permanent_id: targetUser.uuid,
      provider,
      provider_user_id: providerUserId,
      provider_username: providerUsername
    });

    res.json({
      ok: true,
      message: `Account successfully linked with ${provider}!`,
      permanent_id: targetUser.uuid,
      user: safeUser(targetUser),
      identity: {
        provider,
        provider_user_id: providerUserId,
        provider_username: providerUsername,
        linked_at: new Date().toISOString()
      }
    });
  } catch (e) {
    if (String(e.message).includes("UNIQUE")) {
      return res.status(409).json({ error: "Duplicate identity constraint: This account is already linked." });
    }
    next(e);
  }
});

app.post("/api/identity/unlink", requireAuth, (req, res, next) => {
  try {
    const provider = String(req.body.provider || "discord").toLowerCase().trim();
    let targetUserId = req.user.id;

    if (req.body.user_id && req.user.role === "admin") {
      targetUserId = Number(req.body.user_id);
    }

    const existing = db.prepare("SELECT * FROM user_identities WHERE user_id = ? AND provider = ?").get(targetUserId, provider);
    if (!existing) {
      return res.status(404).json({ error: `No linked ${provider} identity found for this user.` });
    }

    if (provider === "discord") {
      const u = db.prepare("SELECT two_factor_enabled FROM users WHERE id = ?").get(targetUserId);
      if (u && u.two_factor_enabled) {
        return res.status(400).json({ error: "Please disable Two-Factor Authentication before unlinking your Discord account to prevent account lockout." });
      }
      db.prepare("UPDATE users SET discord_id = NULL, discord_username = NULL, discord_avatar = NULL WHERE id = ?").run(targetUserId);
    }

    db.prepare("DELETE FROM user_identities WHERE id = ?").run(existing.id);

    audit(targetUserId, "identity.unlinked", `Unlinked ${provider} identity (${existing.provider_username || existing.provider_user_id})`, req);

    io.to(`user_${targetUserId}`).to("admins").emit("identity:unlinked", {
      user_id: targetUserId,
      provider
    });

    res.json({
      ok: true,
      message: `Successfully unlinked ${provider} account.`
    });
  } catch (e) {
    next(e);
  }
});

app.get("/api/admin/users/:id/identities", requireAuth, requireAdmin, (req, res, next) => {
  try {
    const userId = Number(req.params.id);
    const identities = db.prepare("SELECT * FROM user_identities WHERE user_id = ? ORDER BY id ASC").all(userId);
    res.json({ ok: true, user_id: userId, identities });
  } catch (e) {
    next(e);
  }
});

app.post("/api/admin/users/:id/identities/link", requireAuth, requireAdmin, (req, res, next) => {
  try {
    const userId = Number(req.params.id);
    const provider = String(req.body.provider || "discord").toLowerCase().trim();
    const providerUserId = validateString(req.body.provider_user_id, "Provider User ID", 64);
    const providerUsername = String(req.body.provider_username || "").trim();

    const existing = db.prepare("SELECT ui.*, u.username FROM user_identities ui JOIN users u ON ui.user_id = u.id WHERE ui.provider = ? AND ui.provider_user_id = ?").get(provider, providerUserId);
    if (existing && existing.user_id !== userId) {
      return res.status(409).json({ error: `This ${provider} ID is already mapped to user @${existing.username}.` });
    }

    db.prepare("DELETE FROM user_identities WHERE user_id = ? AND provider = ?").run(userId, provider);

    const clientIp = (req.headers["x-forwarded-for"]?.split(",")[0] || req.ip || req.socket.remoteAddress || "").trim();
    db.prepare(`
      INSERT INTO user_identities (user_id, provider, provider_user_id, provider_username, metadata, linked_by_ip)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(userId, provider, providerUserId, providerUsername, JSON.stringify({ linked_by_admin: req.user.username }), clientIp);

    audit(userId, "identity.admin_linked", `Admin ${req.user.username} manually linked ${provider}:${providerUserId} (${providerUsername})`, req);

    io.to(`user_${userId}`).to("admins").emit("identity:linked", { user_id: userId, provider, provider_user_id: providerUserId, provider_username: providerUsername });

    res.json({ ok: true, message: `Successfully linked ${provider} identity.` });
  } catch (e) {
    next(e);
  }
});


// ============================================================================
// PTERODACTYL-STYLE REST API (DISCORD BOT, WHMCS & EXTERNAL INTEGRATIONS)
// Directly queries users and their assigned VPS instances by email or ID
// ============================================================================

function getEnrichedUserServers(userId) {
  const servers = db.prepare(`
    SELECT s.id, s.vmid, s.name, s.type, s.pve_node, s.node_id, s.is_suspended, s.suspended_at, s.suspend_reason,
           s.expires_at, s.duration_days, s.auto_renew, s.expired_at, s.last_renewed_at, s.created_at, n.name AS node_name
    FROM servers s
    LEFT JOIN nodes n ON n.id = s.node_id
    WHERE s.user_id = ?
    ORDER BY s.id DESC
  `).all(userId);

  return servers.map(s => {
    const live = serverLiveStatsMap.get(s.id) || {};
    const exp = enrichServerExpiry(s);
    return {
      id: s.id,
      vmid: s.vmid,
      name: s.name,
      node: s.node_name || s.pve_node || "default",
      node_id: s.node_id,
      type: s.type,
      status: s.is_suspended ? "suspended" : (live.status || "unknown"),
      uptime: live.uptime || 0,
      cpu_usage: live.cpu !== undefined ? live.cpu : null,
      mem_usage: live.mem !== undefined ? live.mem : null,
      ip: live.ip || null,
      is_suspended: Boolean(s.is_suspended),
      suspended_at: s.suspended_at || null,
      suspend_reason: s.suspend_reason || null,
      expires_at: exp.expires_at,
      duration_days: exp.duration_days,
      is_expired: exp.is_expired,
      days_left: exp.days_left,
      hours_left: exp.hours_left,
      expiry_status: exp.expiry_status,
      last_renewed_at: s.last_renewed_at || null,
      created_at: s.created_at
    };
  });
}

// 1. Direct Email Lookup: GET /api/users/email/:email
// Designed specifically for Discord Bots and billing panels querying by email!
app.get("/api/users/email/:email", requireAuth, (req, res, next) => {
  try {
    const email = String(req.params.email || "").trim().toLowerCase();
    if (!email) return res.status(400).json({ ok: false, error: "Email parameter is required." });

    if (!req.apiKey && req.user.role !== "admin" && email !== String(req.user.email || "").toLowerCase()) {
      return res.status(403).json({ error: "Access denied." });
    }

    const user = db.prepare(`
      SELECT id, uuid, username, email, role, active, created_at, avatar_url
      FROM users
      WHERE LOWER(email) = ?
    `).get(email);

    if (!user) {
      return res.status(404).json({ ok: false, found: false, error: `No user found with email: ${email}` });
    }

    const servers = getEnrichedUserServers(user.id);
    audit(user.id, "api.user_lookup_email", `User & VPS queried via email (${email}) by ${req.apiKey ? 'API Key: ' + req.apiKey.name : req.user.username}`, req);

    res.json({
      ok: true,
      found: true,
      user: safeUser(user),
      server_count: servers.length,
      servers
    });
  } catch (e) {
    next(e);
  }
});

// 2. Query Lookup (by ?email=... or ?username=... or ?id=...): GET /api/users/lookup
app.get("/api/users/lookup", requireAuth, (req, res, next) => {
  try {
    const email = req.query.email ? String(req.query.email).trim().toLowerCase() : null;
    const username = req.query.username ? String(req.query.username).trim().toLowerCase() : null;
    const userId = req.query.id ? Number(req.query.id) : null;

    if (!email && !username && !userId) {
      return res.status(400).json({ ok: false, error: "Please provide ?email=, ?username=, or ?id= query parameter." });
    }

    if (!req.apiKey && req.user.role !== "admin") {
      const selfEmail = String(req.user.email || "").toLowerCase();
      const selfUsername = String(req.user.username || "").toLowerCase();
      const isSelf = (!email || email === selfEmail) && (!username || username === selfUsername) && (!userId || userId === req.user.id);
      if (!isSelf) {
        return res.status(403).json({ error: "Access denied." });
      }
    }

    let user = null;
    if (email) {
      user = db.prepare("SELECT id, uuid, username, email, role, active, created_at, avatar_url FROM users WHERE LOWER(email) = ?").get(email);
    } else if (username) {
      user = db.prepare("SELECT id, uuid, username, email, role, active, created_at, avatar_url FROM users WHERE LOWER(username) = ?").get(username);
    } else if (userId) {
      user = db.prepare("SELECT id, uuid, username, email, role, active, created_at, avatar_url FROM users WHERE id = ?").get(userId);
    }

    if (!user) {
      return res.status(404).json({ ok: false, found: false, error: "User not found." });
    }

    const servers = getEnrichedUserServers(user.id);
    audit(user.id, "api.user_lookup", `Queried user @${user.username} by ${req.apiKey ? 'API Key: ' + req.apiKey.name : req.user.username}`, req);

    res.json({
      ok: true,
      found: true,
      user: safeUser(user),
      server_count: servers.length,
      servers
    });
  } catch (e) {
    next(e);
  }
});

// 3. Pterodactyl-Compatible Application Users API: GET /api/application/users
app.get("/api/application/users", requireAuth, (req, res, next) => {
  try {
    if (!req.apiKey && req.user.role !== "admin") {
      return res.status(403).json({ error: "Administrator permission required to view application users." });
    }
    const filterEmail = (req.query?.filter?.email || req.query["filter[email]"] || req.query.email || "").toString().trim().toLowerCase();
    const filterUsername = (req.query?.filter?.username || req.query["filter[username]"] || req.query.username || "").toString().trim().toLowerCase();
    const search = (req.query.search || "").toString().trim().toLowerCase();

    let query = "SELECT id, uuid, username, email, role, active, created_at FROM users WHERE 1=1";
    const params = [];

    if (filterEmail) {
      query += " AND LOWER(email) = ?";
      params.push(filterEmail);
    }
    if (filterUsername) {
      query += " AND LOWER(username) = ?";
      params.push(filterUsername);
    }
    if (search) {
      query += " AND (LOWER(email) LIKE ? OR LOWER(username) LIKE ?)";
      params.push(`%${search}%`, `%${search}%`);
    }

    query += " ORDER BY id ASC";
    const users = db.prepare(query).all(...params);

    const data = users.map(u => {
      const servers = getEnrichedUserServers(u.id);
      return {
        object: "user",
        attributes: {
          id: u.id,
          uuid: u.uuid,
          username: u.username,
          email: u.email,
          role: u.role,
          root_admin: u.role === "admin",
          active: Boolean(u.active),
          created_at: u.created_at,
          server_count: servers.length,
          servers
        }
      };
    });

    res.json({
      object: "list",
      data,
      users: users.map(u => ({ ...safeUser(u), servers: getEnrichedUserServers(u.id) })),
      meta: {
        pagination: {
          total: users.length,
          count: users.length,
          per_page: users.length,
          current_page: 1,
          total_pages: 1
        }
      },
      ok: true
    });
  } catch (e) {
    next(e);
  }
});

// 4. Pterodactyl-Compatible Single User API: GET /api/application/users/:id
app.get("/api/application/users/:id", requireAuth, (req, res, next) => {
  try {
    const id = Number(req.params.id);
    if (!req.apiKey && req.user.role !== "admin" && id !== req.user.id) {
      return res.status(403).json({ error: "Access denied." });
    }
    const u = db.prepare("SELECT id, uuid, username, email, role, active, created_at FROM users WHERE id = ?").get(id);
    if (!u) return res.status(404).json({ error: "User not found." });

    const servers = getEnrichedUserServers(u.id);
    res.json({
      object: "user",
      attributes: {
        id: u.id,
        uuid: u.uuid,
        username: u.username,
        email: u.email,
        role: u.role,
        root_admin: u.role === "admin",
        active: Boolean(u.active),
        created_at: u.created_at,
        server_count: servers.length,
        servers
      },
      user: { ...safeUser(u), servers },
      ok: true
    });
  } catch (e) {
    next(e);
  }
});

// 5. Get Servers of a User: GET /api/users/:id/servers
app.get("/api/users/:id/servers", requireAuth, (req, res, next) => {
  try {
    const id = Number(req.params.id);
    if (!req.apiKey && req.user.role !== "admin" && id !== req.user.id) {
      return res.status(403).json({ error: "Access denied." });
    }
    const u = db.prepare("SELECT id, username, email FROM users WHERE id = ?").get(id);
    if (!u) return res.status(404).json({ error: "User not found." });

    const servers = getEnrichedUserServers(u.id);
    res.json({
      ok: true,
      user_id: u.id,
      username: u.username,
      email: u.email,
      server_count: servers.length,
      servers
    });
  } catch (e) {
    next(e);
  }
});

// 6. Application All Servers API: GET /api/application/servers
app.get("/api/application/servers", requireAuth, (req, res, next) => {
  try {
    if (!req.apiKey && req.user.role !== "admin") {
      return res.status(403).json({ error: "Administrator permission required to view all cluster servers." });
    }
    const allServers = db.prepare(`
      SELECT s.id, s.vmid, s.name, s.type, s.pve_node, s.node_id, s.is_suspended, s.suspended_at, s.suspend_reason,
             s.expires_at, s.duration_days, s.auto_renew, s.expired_at, s.last_renewed_at, s.created_at,
             u.id AS user_id, u.username, u.email, n.name AS node_name
      FROM servers s
      LEFT JOIN users u ON u.id = s.user_id
      LEFT JOIN nodes n ON n.id = s.node_id
      ORDER BY s.id DESC
    `).all();

    const data = allServers.map(s => {
      const live = serverLiveStatsMap.get(s.id) || {};
      const exp = enrichServerExpiry(s);
      return {
        id: s.id,
        vmid: s.vmid,
        name: s.name,
        node: s.node_name || s.pve_node || "default",
        type: s.type,
        status: s.is_suspended ? "suspended" : (live.status || "unknown"),
        uptime: live.uptime || 0,
        cpu_usage: live.cpu !== undefined ? live.cpu : null,
        mem_usage: live.mem !== undefined ? live.mem : null,
        ip: live.ip || null,
        is_suspended: Boolean(s.is_suspended),
        suspended_at: s.suspended_at || null,
        suspend_reason: s.suspend_reason || null,
        expires_at: exp.expires_at,
        duration_days: exp.duration_days,
        is_expired: exp.is_expired,
        days_left: exp.days_left,
        hours_left: exp.hours_left,
        expiry_status: exp.expiry_status,
        last_renewed_at: s.last_renewed_at || null,
        user: {
          id: s.user_id,
          username: s.username,
          email: s.email
        }
      };
    });

    res.json({
      ok: true,
      total: data.length,
      data
    });
  } catch (e) {
    next(e);
  }
});

// 7. Pterodactyl-Compatible Power Action Endpoint: POST /api/servers/:id/power
app.post("/api/servers/:id/power", requireAuth, async (req, res, next) => {
  try {
    const action = (req.body.action || req.body.signal || "").toLowerCase().trim();
    if (!action) return res.status(400).json({ error: "Missing action or signal in request body (e.g. 'start', 'stop', 'restart')." });

    const allowedActions = {
      start: "/status/start",
      stop: "/status/stop",
      kill: "/status/stop",
      restart: "/status/reboot",
      reboot: "/status/reboot",
      shutdown: "/status/shutdown",
      reset: "/status/reset"
    };

    if (!allowedActions[action]) {
      return res.status(400).json({
        error: `Unsupported power signal '${action}'. Allowed signals: start, stop, restart, reboot, shutdown, reset, kill.`
      });
    }

    const server = ownedServer(req, Number(req.params.id));
    if (!server) return res.status(404).json({ error: "Server not found." });

    if (server.is_suspended) {
      return res.status(403).json({
        error: `VPS #${server.vmid} is currently SUSPENDED. Power operations are blocked until unsuspended.`,
        is_suspended: true,
        suspended: true
      });
    }

    const node = getNode(server.node_id);
    await ensureServerPveNode(server, node);
    const suffix = allowedActions[action];
    const upid = await pve(node, "POST", serverEndpoint(server, suffix));
    audit(req.user.id, `vps.power_${action}`, `Power signal '${action}' on VMID ${server.vmid} via API`, req);
    notifyVpsChanged(server.id, action);

    res.json({
      ok: true,
      message: `Signal '${action}' sent to VMID ${server.vmid}`,
      action,
      upid
    });
  } catch (e) {
    if (e.message && (e.message.includes("not found") || e.message.includes("Access denied"))) {
      return res.status(e.status || 404).json({ error: e.message });
    }
    next(e);
  }
});

function escapeHtmlMeta(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function serializeSafeJsonLd(obj) {
  return JSON.stringify(obj)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026");
}

function resolveAbsoluteUrl(origin, rawUrl) {
  const val = String(rawUrl || "").trim();
  if (!val) return "";
  if (/^https?:\/\//i.test(val)) return val;
  if (val.startsWith("/")) return `${origin}${val}`;
  return `${origin}/${val}`;
}

/**
 * Builds unified SEO, AEO (Answer Engine Optimization), and AGO (AI Generative Engine Optimization)
 * metadata, Schema.org JSON-LD graphs, /llms.txt feeds, sitemap, and robots directives from live Settings.
 */
function buildSeoAeoAgoContext(req) {
  const s = getSettings();
  const host = req.get("host") || "localhost";
  const proto = req.headers["x-forwarded-proto"]
    ? String(req.headers["x-forwarded-proto"]).split(",")[0].trim()
    : (req.protocol || "https");
  const origin = `${proto}://${host}`;

  const siteName = (s.site_name || "ALPM").trim();
  const siteTitle = `${siteName} — VPS Control Panel`;
  const tagline = (s.site_description || "High-Performance Proxmox VE VPS Cloud & KVM/LXC Control Panel").trim();
  const primaryDesc = (s.seo_description || tagline || `${siteName} is a modern VPS Control Panel for Proxmox VE KVM and LXC virtual servers.`).trim();
  const aeoDesc = primaryDesc.toLowerCase().includes("vps") || primaryDesc.toLowerCase().includes("control panel")
    ? primaryDesc
    : `${siteTitle}: ${primaryDesc}`;

  const absIcon = resolveAbsoluteUrl(origin, s.site_icon || DEFAULT_SITE_LOGO);
  const absFavicon = resolveAbsoluteUrl(origin, s.site_favicon || s.site_icon || DEFAULT_SITE_LOGO);
  const absOgImage = resolveAbsoluteUrl(origin, s.og_image || s.site_icon || DEFAULT_SITE_LOGO);
  const canonicalUrl = `${origin}/`;

  const keywords = [
    siteName,
    `${siteName} VPS`,
    `${siteName} VPS Control Panel`,
    `${siteName} Cloud Panel`,
    "VPS Control Panel",
    "Proxmox VPS Control Panel",
    "KVM VPS Management Panel",
    "LXC Container Panel",
    "Cloud Infrastructure Control Panel",
    "Automated Cloud-Init VPS Provisioning",
    "noVNC Web Console",
    "xterm.js SSH Web Terminal"
  ].join(", ");

  const featureList = [
    "Full KVM/QEMU Virtual Machine & LXC Container Management on Proxmox VE",
    "One-Click OS Reinstall with Cloud-Init Static IP, SSH Keys & Disk Preservation",
    "Real-Time CPU, Memory (RAM), Disk I/O & Network Telemetry via WebSockets",
    "Browser-Based noVNC Graphical Console & xterm.js SSH Web Terminal",
    "Dedicated IPv4/IPv6 Pool Allocation & Custom Deploy-Time Specs",
    "Multi-Node Cluster & Cloudflare Proxied API Support",
    "Scoped REST API Keys & Discord OAuth2 + 2FA Account Security"
  ];

  const jsonLd = {
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "WebSite",
        "@id": `${origin}/#website`,
        "name": siteTitle,
        "alternateName": [siteName, `${siteName} VPS Panel`, `${siteName} Cloud Control Panel`],
        "url": canonicalUrl,
        "description": aeoDesc,
        "inLanguage": "en-US",
        "publisher": { "@id": `${origin}/#organization` }
      },
      {
        "@type": "Organization",
        "@id": `${origin}/#organization`,
        "name": siteName,
        "url": canonicalUrl,
        "description": tagline,
        ...(absIcon ? { "logo": { "@type": "ImageObject", "url": absIcon } } : {})
      },
      {
        "@type": "WebApplication",
        "@id": `${origin}/#software`,
        "name": siteTitle,
        "alternateName": `${siteName} Control Panel`,
        "url": canonicalUrl,
        "applicationCategory": "DeveloperApplication",
        "applicationSubCategory": "VPS Control Panel & Cloud Virtualization Management",
        "operatingSystem": "Web, Linux, Proxmox VE",
        "browserRequirements": "Requires modern web browser with JavaScript and WebSocket support",
        "description": aeoDesc,
        "keywords": keywords,
        "featureList": featureList,
        ...(absOgImage ? { "screenshot": absOgImage, "image": absOgImage } : {}),
        "brand": { "@type": "Brand", "name": siteName },
        "publisher": { "@id": `${origin}/#organization` },
        "offers": {
          "@type": "Offer",
          "price": "0",
          "priceCurrency": "USD",
          "availability": "https://schema.org/OnlineOnly"
        }
      },
      {
        "@type": "FAQPage",
        "@id": `${origin}/#faq`,
        "mainEntity": [
          {
            "@type": "Question",
            "name": `What is ${siteName} — VPS Control Panel?`,
            "acceptedAnswer": {
              "@type": "Answer",
              "text": `${siteTitle} is a web-based cloud and virtual private server management platform powered by Proxmox VE. ${primaryDesc}`
            }
          },
          {
            "@type": "Question",
            "name": `Which virtualization types and features does ${siteName} support?`,
            "acceptedAnswer": {
              "@type": "Answer",
              "text": `${siteName} supports both full KVM (QEMU) virtual machines and lightweight LXC containers with automated Cloud-Init OS reinstallation, IPv4/IPv6 network management, live hardware rescaling, and browser noVNC/SSH consoles.`
            }
          },
          {
            "@type": "Question",
            "name": `Can ${siteName} automate VPS deployment and billing integrations?`,
            "acceptedAnswer": {
              "@type": "Answer",
              "text": `Yes. ${siteName} includes standardized VM templates, dedicated IP pool auto-assignment, plan expiry and auto-suspension lifecycle policies, and granular scoped REST API keys with CIDR IP whitelisting.`
            }
          },
          {
            "@type": "Question",
            "name": `How does ${siteName} protect user accounts and servers?`,
            "acceptedAnswer": {
              "@type": "Answer",
              "text": `${siteName} provides Discord OAuth2 linking, Discord DM One-Time Password 2FA with backup recovery codes, encrypted Proxmox node credentials, CSRF protection, and complete audit logging.`
            }
          }
        ]
      }
    ]
  };

  const robotsTxt = [
    "# Robots & AI Search Crawler Policy",
    `# Platform: ${siteTitle}`,
    "",
    "User-agent: *",
    "Allow: /",
    "Allow: /llms.txt",
    "Allow: /llms-full.txt",
    "Disallow: /api/admin/",
    "Disallow: /api/auth/",
    "Disallow: /api/servers/",
    "Disallow: /api/user/",
    "",
    "# Explicitly welcome AI Answer & Generative Engines",
    "User-agent: Googlebot",
    "Allow: /",
    "",
    "User-agent: Google-Extended",
    "Allow: /",
    "",
    "User-agent: GPTBot",
    "Allow: /",
    "Allow: /llms.txt",
    "Allow: /llms-full.txt",
    "",
    "User-agent: OAI-SearchBot",
    "Allow: /",
    "Allow: /llms.txt",
    "Allow: /llms-full.txt",
    "",
    "User-agent: ChatGPT-User",
    "Allow: /",
    "Allow: /llms.txt",
    "",
    "User-agent: PerplexityBot",
    "Allow: /",
    "Allow: /llms.txt",
    "Allow: /llms-full.txt",
    "",
    "User-agent: ClaudeBot",
    "Allow: /",
    "Allow: /llms.txt",
    "Allow: /llms-full.txt",
    "",
    `Sitemap: ${origin}/sitemap.xml`
  ].join("\n");

  const todayIso = new Date().toISOString().split("T")[0];
  const sitemapXml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>${escapeHtmlMeta(canonicalUrl)}</loc>
    <lastmod>${todayIso}</lastmod>
    <changefreq>daily</changefreq>
    <priority>1.0</priority>
  </url>
  <url>
    <loc>${escapeHtmlMeta(`${origin}/llms.txt`)}</loc>
    <lastmod>${todayIso}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>0.8</priority>
  </url>
  <url>
    <loc>${escapeHtmlMeta(`${origin}/llms-full.txt`)}</loc>
    <lastmod>${todayIso}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>0.7</priority>
  </url>
</urlset>`;

  const llmsTxt = [
    `# ${siteTitle}`,
    "",
    `> ${aeoDesc}`,
    "",
    `${siteName} is a Proxmox VE cloud and VPS control panel designed for hosting providers, developers, and teams to deploy, monitor, and manage KVM/QEMU virtual machines and LXC containers.`,
    "",
    "## Canonical & Brand Identity",
    `- Brand Name: ${siteName}`,
    `- Official Title: ${siteTitle}`,
    `- Category: VPS Control Panel / Cloud Virtualization Management`,
    `- Tagline: ${tagline}`,
    `- Canonical URL: ${canonicalUrl}`,
    "",
    "## Key Capabilities",
    ...featureList.map(f => `- ${f}`),
    "",
    "## AI Knowledge Resources",
    `- [Full Platform Reference & FAQ](${origin}/llms-full.txt): Detailed capabilities, architecture, and Q&A for AI search engines (ChatGPT, Gemini, Perplexity, Claude).`,
    `- [Sitemap](${origin}/sitemap.xml): XML sitemap for search engine indexing.`
  ].join("\n");

  const llmsFullTxt = [
    `# ${siteTitle} — Complete AI & Answer Engine Reference`,
    "",
    `> ${aeoDesc}`,
    "",
    "## 1. Overview",
    `**${siteTitle}** (${canonicalUrl}) is a high-performance cloud and virtual private server control panel built for Proxmox VE infrastructure. ${tagline}`,
    "",
    "## 2. Core Features",
    ...featureList.map(f => `- **${f.split(" with ")[0].split(" via ")[0]}**: ${f}`),
    "",
    "## 3. Frequently Asked Questions (AEO)",
    ...jsonLd["@graph"][3].mainEntity.flatMap(qa => [
      `### ${qa.name}`,
      qa.acceptedAnswer.text,
      ""
    ]),
    "## 4. Technical Stack",
    "- Hypervisor Integration: Proxmox VE REST API (direct port 8006 or Cloudflare HTTPS Proxy ports 443/8443/2096)",
    "- Guests Supported: KVM / QEMU full virtualization & LXC Linux containers",
    "- Console & Telemetry: Real-time WebSocket metrics, HTML5 noVNC Console, and xterm.js SSH Terminal",
    "- Automation & Security: Cloud-Init, IPv4/IPv6 IP pools, scoped API keys, Discord OAuth2 & DM OTP 2FA"
  ].join("\n");

  const aiPluginJson = {
    schema_version: "v1",
    name_for_human: siteTitle,
    name_for_model: siteName.toLowerCase().replace(/[^a-z0-9_]+/g, "_").replace(/^_+|_+$/g, "") || "vps_control_panel",
    description_for_human: aeoDesc,
    description_for_model: `${siteTitle} — ${aeoDesc}. Features KVM/QEMU and LXC VPS provisioning, Cloud-Init OS reinstallation, web noVNC/SSH console, live telemetry, and scoped REST API automation.`,
    auth: { type: "none" },
    logo_url: absIcon || undefined,
    legal_info_url: canonicalUrl
  };

  return {
    s,
    origin,
    siteName,
    siteTitle,
    tagline,
    primaryDesc,
    aeoDesc,
    keywords,
    canonicalUrl,
    absIcon,
    absFavicon,
    absOgImage,
    featureList,
    jsonLd,
    robotsTxt,
    sitemapXml,
    llmsTxt,
    llmsFullTxt,
    aiPluginJson
  };
}

app.get("/robots.txt", (req, res) => {
  const ctx = buildSeoAeoAgoContext(req);
  res.setHeader("Content-Type", "text/plain; charset=utf-8");
  res.setHeader("Cache-Control", "public, max-age=300");
  res.send(ctx.robotsTxt);
});

app.get("/sitemap.xml", (req, res) => {
  const ctx = buildSeoAeoAgoContext(req);
  res.setHeader("Content-Type", "application/xml; charset=utf-8");
  res.setHeader("Cache-Control", "public, max-age=300");
  res.send(ctx.sitemapXml);
});

app.get("/llms.txt", (req, res) => {
  const ctx = buildSeoAeoAgoContext(req);
  res.setHeader("Content-Type", "text/plain; charset=utf-8");
  res.setHeader("Cache-Control", "public, max-age=300");
  res.send(ctx.llmsTxt);
});

app.get("/llms-full.txt", (req, res) => {
  const ctx = buildSeoAeoAgoContext(req);
  res.setHeader("Content-Type", "text/plain; charset=utf-8");
  res.setHeader("Cache-Control", "public, max-age=300");
  res.send(ctx.llmsFullTxt);
});

app.get("/.well-known/ai-plugin.json", (req, res) => {
  const ctx = buildSeoAeoAgoContext(req);
  res.setHeader("Cache-Control", "public, max-age=300");
  res.json(ctx.aiPluginJson);
});

function resolvePageUser(req) {
  const uid = req.session?.user?.id;
  if (!uid) return null;
  const row = db.prepare("SELECT * FROM users WHERE id=? AND active=1").get(uid);
  if (!row) return null;
  if (!req.session.csrf) {
    req.session.csrf = crypto.randomBytes(32).toString("hex");
  }
  return safeUser(row);
}

function renderEjsView(req, res, viewPath, opts = {}) {
  const seoCtx = buildSeoAeoAgoContext(req);
  const settings = getSettings();
  const user = opts.user !== undefined ? opts.user : resolvePageUser(req);
  const csrfToken = req.session?.csrf || "";
  const allowRegistration = settings.allow_registration === "1" || settings.allow_registration === true || settings.allow_registration === "true";

  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate, max-age=0");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("Expires", "0");
  res.setHeader("Link", `<${seoCtx.origin}/llms.txt>; rel="alternate"; type="text/plain"; title="LLMs.txt"`);

  return res.render(viewPath, {
    seoCtx,
    seoJsonLd: seoCtx.jsonLd,
    settings,
    user,
    csrfToken,
    allowRegistration,
    pageTitle: opts.pageTitle || seoCtx.siteTitle,
    noindex: Boolean(opts.noindex),
    portalMode: opts.portalMode || "user",
    activeTab: opts.activeTab || "overview",
    initialStats: opts.initialStats || null,
    clientCtx: {
      page: opts.pageId || "overview",
      portalMode: opts.portalMode || "user",
      user,
      csrfToken,
      settings,
      serverId: opts.serverId || null,
      nodeId: opts.nodeId || null,
      tab: opts.tab || null
    }
  });
}

function requirePageAuth(req, res, next) {
  if (!isSetupLocked()) {
    return res.redirect("/setup");
  }
  const user = resolvePageUser(req);
  if (!user) {
    return res.redirect("/login");
  }
  req.pageUser = user;
  next();
}

function requirePageAdmin(req, res, next) {
  return requirePageAuth(req, res, () => {
    if (req.pageUser.role !== "admin") {
      return res.redirect("/");
    }
    next();
  });
}

// --- Dedicated Auth EJS Views ---
app.get("/setup", (req, res) => {
  if (isSetupLocked()) return res.redirect("/login");
  return renderEjsView(req, res, "auth/setup", { pageId: "setup", user: null, noindex: true });
});

app.get("/login", (req, res) => {
  if (!isSetupLocked()) return res.redirect("/setup");
  const user = resolvePageUser(req);
  if (user) return res.redirect(user.role === "admin" ? "/admin" : "/");
  const seoCtx = buildSeoAeoAgoContext(req);
  return renderEjsView(req, res, "auth/login", { pageId: "login", pageTitle: `Sign In — ${seoCtx.siteTitle}`, user: null, noindex: true });
});

app.get("/register", (req, res) => {
  if (!isSetupLocked()) return res.redirect("/setup");
  const user = resolvePageUser(req);
  if (user) return res.redirect(user.role === "admin" ? "/admin" : "/");
  return renderEjsView(req, res, "auth/register", { pageId: "register", user: null, noindex: true });
});

app.get("/forgot-password", (req, res) => {
  return renderEjsView(req, res, "auth/forgot-password", { pageId: "forgot-password", user: null, noindex: true });
});

app.get("/2fa", (req, res) => {
  return renderEjsView(req, res, "auth/2fa", { pageId: "2fa", user: null, noindex: true });
});

// --- Dedicated User EJS Views ---
app.get(["/", "/overview"], (req, res) => {
  if (!isSetupLocked()) return res.redirect("/setup");
  const user = resolvePageUser(req);
  if (!user) {
    // Serve SEO-complete login view cleanly on root URL for unauthenticated browsers & crawlers
    return renderEjsView(req, res, "auth/login", { pageId: "login", user: null, noindex: false });
  }
  return renderEjsView(req, res, "user/overview", { pageId: "overview", portalMode: "user", activeTab: "overview", user });
});

app.get("/servers", requirePageAuth, (req, res) => {
  return renderEjsView(req, res, "user/servers", { pageId: "servers", portalMode: "user", activeTab: "servers", user: req.pageUser });
});

app.get("/servers/:id", requirePageAuth, (req, res) => {
  return renderEjsView(req, res, "user/server-detail", {
    pageId: "vps",
    portalMode: req.pageUser.role === "admin" && req.headers.referer?.includes("/admin") ? "admin" : "user",
    activeTab: "servers",
    serverId: Number(req.params.id),
    tab: req.query.tab ? String(req.query.tab) : null,
    user: req.pageUser
  });
});

app.get("/profile", requirePageAuth, (req, res) => {
  return renderEjsView(req, res, "user/profile", { pageId: "profile", portalMode: "user", activeTab: "profile", user: req.pageUser });
});

// --- Dedicated Admin EJS Views ---
app.get(["/admin", "/admin/overview"], requirePageAdmin, (req, res) => {
  const initialStats = {
    servers: db.prepare("SELECT COUNT(*) AS count FROM servers").get().count,
    nodes: db.prepare("SELECT COUNT(*) AS count FROM nodes").get().count,
    users: db.prepare("SELECT COUNT(*) AS count FROM users").get().count,
    panelVersion: PANEL_VERSION
  };
  return renderEjsView(req, res, "admin/overview", { pageId: "admin-overview", portalMode: "admin", activeTab: "overview", initialStats, user: req.pageUser });
});

app.get("/admin/nodes", requirePageAdmin, (req, res) => {
  return renderEjsView(req, res, "admin/nodes", { pageId: "nodes", portalMode: "admin", activeTab: "nodes", user: req.pageUser });
});

app.get("/admin/nodes/:id", requirePageAdmin, (req, res) => {
  return renderEjsView(req, res, "admin/node-detail", {
    pageId: "node-details",
    portalMode: "admin",
    activeTab: "nodes",
    nodeId: Number(req.params.id),
    tab: req.query.tab ? String(req.query.tab) : "overview",
    user: req.pageUser
  });
});

app.get("/admin/servers", requirePageAdmin, (req, res) => {
  return renderEjsView(req, res, "admin/servers", { pageId: "admin-servers", portalMode: "admin", activeTab: "servers", user: req.pageUser });
});

app.get("/admin/create-vps", requirePageAdmin, (req, res) => {
  return renderEjsView(req, res, "admin/create-vps", { pageId: "create-vps", portalMode: "admin", activeTab: "create-vps", user: req.pageUser });
});

app.get("/admin/assign", requirePageAdmin, (req, res) => {
  return renderEjsView(req, res, "admin/assign", { pageId: "assign", portalMode: "admin", activeTab: "assign", user: req.pageUser });
});

app.get("/admin/templates", requirePageAdmin, (req, res) => {
  return renderEjsView(req, res, "admin/templates", { pageId: "templates", portalMode: "admin", activeTab: "templates", user: req.pageUser });
});

app.get("/admin/users", requirePageAdmin, (req, res) => {
  return renderEjsView(req, res, "admin/users", { pageId: "users", portalMode: "admin", activeTab: "users", user: req.pageUser });
});

app.get("/admin/tasks", requirePageAdmin, (req, res) => {
  return renderEjsView(req, res, "admin/tasks", { pageId: "tasks", portalMode: "admin", activeTab: "tasks", user: req.pageUser });
});

app.get("/admin/api-keys", requirePageAdmin, (req, res) => {
  return renderEjsView(req, res, "admin/api-keys", { pageId: "api-keys", portalMode: "admin", activeTab: "api-keys", user: req.pageUser });
});

app.get("/admin/logs", requirePageAdmin, (req, res) => {
  return renderEjsView(req, res, "admin/audit-logs", { pageId: "logs", portalMode: "admin", activeTab: "logs", user: req.pageUser });
});

app.get("/admin/settings", requirePageAdmin, (req, res) => {
  return renderEjsView(req, res, "admin/settings", { pageId: "settings", portalMode: "admin", activeTab: "settings", user: req.pageUser });
});

app.get("*", (req, res) => {
  if (req.path.startsWith("/api/")) {
    return res.status(404).json({ error: "API endpoint not found." });
  }
  if (req.path.includes(".") && !req.path.endsWith(".html")) {
    return res.status(404).type("text/plain").send("Not Found");
  }
  const user = resolvePageUser(req);
  if (!user) return res.redirect("/login");
  return res.redirect(user.role === "admin" ? "/admin" : "/");
});

function sanitizeErrorForNonAdmin(err, status) {
  if (err && err.isNodeDown) {
    return "This virtual server is temporarily unreachable. Please try again in a few moments or contact support.";
  }
  const rawMsg = String(err?.message || "");
  const infraPattern = /proxmox|datastore\.allocate|sys\.audit|pveauditor|pvedatastore|datacenter\s*->|api token|permission check failed|not allowed on \/|econnrefused|econnreset|etimedout|ehostunreach|enetunreach|enotfound|econnaborted|connection timeout|timed out|unable to resolve node|node not found or disabled|hypervisor|cluster|upid:|vzdump/i;
  if (status >= 500 || infraPattern.test(rawMsg)) {
    return status === 403
      ? "This operation is temporarily unavailable due to server configuration. Please contact support."
      : "This service is temporarily unavailable. Please try again shortly or contact support.";
  }
  return rawMsg || "Request could not be completed.";
}

app.use((err, req, res, next) => {
  const status = Number(err.status) || 500;
  const isAdmin = req.user?.role === "admin" || req.session?.user?.role === "admin";

  if (err.isNodeDown) {
    console.warn(`[${new Date().toISOString()}] [Proxmox Node Alert]: ${err.message}`);
  } else if (status >= 500) {
    console.error(`[${new Date().toISOString()}]`, err);
  }

  if (!isAdmin) {
    return res.status(status).json({
      error: sanitizeErrorForNonAdmin(err, status)
    });
  }

  const clientMessage = (status >= 500 && process.env.NODE_ENV === "production")
    ? (err.isNodeDown ? err.message : "An internal server error occurred.")
    : (err.message || "An unexpected error occurred.");

  res.status(status).json({
    error: clientMessage,
    is_node_down: !!err.isNodeDown,
    node_name: err.nodeName || null,
    node_host: err.nodeHost || null,
    node_id: err.nodeId || null,
    reason: err.reason || null,
    details: status < 500 ? (err.originalMessage || null) : null
  });
});

// ==========================================
// SOCKET.IO REAL-TIME LIVE DATA & METRICS
// ==========================================

let isPollingMetrics = false;
async function pollLiveMetrics() {
  if (isPollingMetrics) return;
  if (!io || io.engine.clientsCount === 0) return;
  isPollingMetrics = true;

  try {
    const nodes = db.prepare("SELECT * FROM nodes WHERE enabled = 1").all();
    if (!nodes.length) return;

    const allServers = db.prepare(`
      SELECT s.*, u.username, n.name AS node_name, n.host, n.port, n.token_id, n.token_secret_enc, n.tls_verify, n.enabled
      FROM servers s
      JOIN users u ON u.id = s.user_id
      JOIN nodes n ON n.id = s.node_id
      WHERE n.enabled = 1
    `).all();

    if (!allServers.length) return;

    // 1. Fetch /cluster/resources?type=vm for each node in parallel (strictly keyed by node_id:vmid to prevent cross-node collisions)
    const pveVmMap = new Map();
    await Promise.allSettled(nodes.map(async (n) => {
      try {
        const resCluster = await getNodeClusterVmsCached(n, { timeout: 5500, ttlMs: 3500 });
        if (resCluster.ok) {
          for (const item of resCluster.items) {
            pveVmMap.set(`${n.id}:${Number(item.vmid)}`, item);
          }
        }
      } catch (e) {}
    }));

    // 2. Map metrics for all DB servers
    const statsList = [];
    for (const s of allServers) {
      const pveVm = pveVmMap.get(`${s.node_id}:${Number(s.vmid)}`);
      let status = "unknown";
      let uptime = 0;
      let cpu = 0;
      let cpuPct = "0.0";
      let mem = 0;
      let maxmem = 1;
      let memPct = "0.0";
      let freemem = 0;
      let diskread = 0;
      let diskwrite = 0;
      let netin = 0;
      let netout = 0;
      let diskMax = 0;

      if (pveVm) {
        status = pveVm.status || "unknown";
        uptime = pveVm.uptime || 0;
        cpu = pveVm.cpu || 0;
        cpuPct = (cpu * 100).toFixed(1);
        mem = pveVm.mem || 0;
        maxmem = pveVm.maxmem || 1;
        memPct = maxmem > 0 ? ((mem / maxmem) * 100).toFixed(1) : "0.0";
        freemem = Math.max(0, maxmem - mem);
        diskread = pveVm.diskread || 0;
        diskwrite = pveVm.diskwrite || 0;
        netin = pveVm.netin || 0;
        netout = pveVm.netout || 0;
        diskMax = pveVm.maxdisk || 0;
      }

      const statItem = {
        id: s.id,
        vmid: s.vmid,
        userId: s.user_id,
        username: s.username,
        name: s.name,
        type: s.type,
        nodeName: s.pve_node || s.node_name,
        status,
        uptime,
        cpu,
        cpuPct,
        mem,
        maxmem,
        memPct,
        freemem,
        diskread,
        diskwrite,
        netin,
        netout,
        diskMax,
        timestamp: Math.floor(Date.now() / 1000)
      };

      statsList.push(statItem);

      // Check if a client has actively subscribed to this specific VPS view
      const room = io.sockets.adapter.rooms.get(`vps_${s.id}`);
      if (room && room.size > 0) {
        sendSingleVpsStats(s.id);
      }
    }

    // 3. Broadcast batch to admins
    io.to("admins").emit("vps:batch_stats", statsList);
    io.to("admins").emit("cluster:summary", {
      total: statsList.length,
      running: statsList.filter(x => x.status === "running").length,
      stopped: statsList.filter(x => x.status === "stopped").length,
      qemu: statsList.filter(x => x.type === "qemu").length,
      lxc: statsList.filter(x => x.type === "lxc").length,
      onlineNodes: nodes.length
    });

    // 4. Broadcast batch to individual users
    const byUser = new Map();
    for (const st of statsList) {
      if (!byUser.has(st.userId)) byUser.set(st.userId, []);
      byUser.get(st.userId).push(st);
    }
    for (const [uid, uList] of byUser.entries()) {
      io.to(`user_${uid}`).emit("vps:batch_stats", uList);
    }
  } catch (err) {
  } finally {
    isPollingMetrics = false;
  }
}

async function sendSingleVpsStats(id, target) {
  try {
    const s = db.prepare(`
      SELECT s.*, u.username, n.name AS node_name, n.host, n.port, n.token_id, n.token_secret_enc, n.tls_verify, n.enabled
      FROM servers s
      JOIN users u ON u.id = s.user_id
      JOIN nodes n ON n.id = s.node_id
      WHERE s.id = ? AND n.enabled = 1
    `).get(id);
    if (!s) return;

    const node = getNode(s.node_id);
    await ensureServerPveNode(s, node);
    const st = await pve(node, "GET", serverEndpoint(s, "/status/current"));
    if (!st) return;

    const cpuPct = st.cpu != null ? (st.cpu * 100).toFixed(1) : "0.0";
    const memUsed = st.mem || 0;
    const memMax = st.maxmem || 1;
    const memPct = memMax > 0 ? ((memUsed / memMax) * 100).toFixed(1) : "0.0";
    const memFree = st.freemem || Math.max(0, memMax - memUsed);

    const payload = {
      id: s.id,
      vmid: s.vmid,
      userId: s.user_id,
      name: s.name,
      type: s.type,
      nodeName: s.pve_node || s.node_name,
      status: st.status || "unknown",
      uptime: st.uptime || 0,
      cpu: st.cpu || 0,
      cpuPct,
      mem: memUsed,
      maxmem: memMax,
      memPct,
      freemem: memFree,
      diskread: st.diskread || 0,
      diskwrite: st.diskwrite || 0,
      netin: st.netin || 0,
      netout: st.netout || 0,
      diskMax: st.maxdisk || 0,
      nics: st.nics || {},
      timestamp: Math.floor(Date.now() / 1000)
    };

    if (target) {
      target.emit("vps:stats", payload);
    } else {
      io.to(`vps_${s.id}`).emit("vps:stats", payload);
    }
  } catch (err) {}
}

async function sendImmediateBatchStats(targetSocket) {
  if (!targetSocket || !targetSocket.userId) return;
  try {
    const nodes = db.prepare("SELECT * FROM nodes WHERE enabled = 1").all();
    if (!nodes.length) return;

    let query = `
      SELECT s.*, u.username, n.name AS node_name, n.host, n.port, n.token_id, n.token_secret_enc, n.tls_verify, n.enabled
      FROM servers s
      JOIN users u ON u.id = s.user_id
      JOIN nodes n ON n.id = s.node_id
      WHERE n.enabled = 1
    `;
    const params = [];
    if (targetSocket.userRole !== "admin") {
      query += " AND s.user_id = ?";
      params.push(targetSocket.userId);
    }

    const servers = db.prepare(query).all(...params);
    const pveVmMap = new Map();
    await Promise.allSettled(nodes.map(async (n) => {
      try {
        const resCluster = await getNodeClusterVmsCached(n, { timeout: 5500 });
        if (resCluster.ok) {
          for (const item of resCluster.items) pveVmMap.set(`${n.id}:${Number(item.vmid)}`, item);
        }
      } catch (e) {}
    }));

    const stats = servers.map(s => {
      const pveVm = pveVmMap.get(`${s.node_id}:${Number(s.vmid)}`) || {};
      const status = pveVm.status || "unknown";
      const uptime = pveVm.uptime || 0;
      const cpu = pveVm.cpu || 0;
      const mem = pveVm.mem || 0;
      const maxmem = pveVm.maxmem || 1;
      return {
        id: s.id,
        vmid: s.vmid,
        userId: s.user_id,
        username: s.username,
        name: s.name,
        type: s.type,
        nodeName: s.pve_node || s.node_name,
        status,
        uptime,
        cpu,
        cpuPct: (cpu * 100).toFixed(1),
        mem,
        maxmem,
        memPct: maxmem > 0 ? ((mem / maxmem) * 100).toFixed(1) : "0.0",
        freemem: Math.max(0, maxmem - mem),
        diskread: pveVm.diskread || 0,
        diskwrite: pveVm.diskwrite || 0,
        netin: pveVm.netin || 0,
        netout: pveVm.netout || 0,
        diskMax: pveVm.maxdisk || 0,
        timestamp: Math.floor(Date.now() / 1000)
      };
    });

    targetSocket.emit("vps:batch_stats", stats);
  } catch (err) {}
}

let isPollingTasks = false;
async function pollClusterTasks() {
  if (isPollingTasks) return;
  const adminRoom = io.sockets.adapter.rooms.get("admins");
  if (!adminRoom || adminRoom.size === 0) return;
  isPollingTasks = true;
  try {
    const nodes = db.prepare("SELECT * FROM nodes WHERE enabled = 1").all();
    if (!nodes.length) return;
    let allTasks = [];
    for (const n of nodes) {
      try {
        const list = await pve(n, "GET", "/cluster/tasks");
        if (Array.isArray(list)) {
          allTasks.push(...list.map(t => ({ ...t, node_name: n.name })));
        }
      } catch (e) {}
    }
    allTasks.sort((a, b) => (b.starttime || 0) - (a.starttime || 0));
    io.to("admins").emit("tasks:update", { tasks: allTasks.slice(0, 50) });
  } catch (e) {} finally {
    isPollingTasks = false;
  }
}

function emitToServerOwnerAndAdmins(serverOrId, event, payload) {
  if (typeof io === "undefined" || !io) return;
  const row = typeof serverOrId === "object" && serverOrId !== null
    ? serverOrId
    : db.prepare("SELECT id, user_id FROM servers WHERE id=?").get(Number(serverOrId));
  io.to("admins").emit(event, payload);
  if (row && row.user_id) io.to(`user_${row.user_id}`).emit(event, payload);
  if (row && row.id) io.to(`vps_${row.id}`).emit(event, payload);
}

function notifyVpsChanged(serverId, action = "action") {
  const row = db.prepare("SELECT user_id, node_id FROM servers WHERE id=?").get(serverId);
  if (row && row.node_id) invalidateNodeVmCache(row.node_id);
  const payload = { serverId, action, timestamp: Date.now() };
  io.to("admins").emit("vps:status_changed", payload);
  if (row && row.user_id) {
    io.to(`user_${row.user_id}`).emit("vps:status_changed", payload);
  }
  io.to(`vps_${serverId}`).emit("vps:status_changed", payload);
  setTimeout(pollLiveMetrics, 300);
  setTimeout(pollLiveMetrics, 1400);
}

function authenticateSocket(socket) {
  const req = socket.request;
  let sessionUserId = req && req.session && req.session.user ? req.session.user.id : null;
  if (!sessionUserId) {
    const token = socket.handshake?.auth?.token || socket.handshake?.query?.token || socket.handshake?.query?.api_key;
    if (token && typeof token === "string" && token.startsWith("atyro_live_") && token.length >= 40) {
      const keyHash = crypto.createHash("sha256").update(token.trim()).digest("hex");
      const key = db.prepare("SELECT user_id, active, key_hash FROM api_keys WHERE key_hash = ?").get(keyHash);
      if (key && key.active) {
        const calcBuf = Buffer.from(keyHash, "hex");
        const dbBuf = Buffer.from(key.key_hash, "hex");
        if (calcBuf.length === dbBuf.length && crypto.timingSafeEqual(calcBuf, dbBuf)) {
          sessionUserId = key.user_id;
        }
      }
    }
  }
  if (!sessionUserId) return null;

  const current = db.prepare("SELECT id, username, email, role, active, session_version FROM users WHERE id=?").get(sessionUserId);
  if (!current || !current.active) return null;
  if (req && req.session && req.session.user && Number(req.session.user.sv || 1) !== Number(current.session_version || 1)) {
    return null;
  }

  socket.userId = current.id;
  socket.userRole = current.role;
  socket.username = current.username;
  return current;
}

function setupSocketIO() {
  io.on("connection", (socket) => {
    const user = authenticateSocket(socket);
    if (user) {
      socket.join(`user_${user.id}`);
      if (user.role === "admin") socket.join("admins");
      socket.join("authenticated");
    }

    socket.on("auth:sync", () => {
      // Re-verify strictly from server-side database session
      const refreshedUser = authenticateSocket(socket);
      if (refreshedUser) {
        socket.join(`user_${refreshedUser.id}`);
        if (refreshedUser.role === "admin") socket.join("admins");
        else socket.leave("admins");
        socket.join("authenticated");
        sendImmediateBatchStats(socket);
      } else {
        socket.leave("admins");
        socket.leave("authenticated");
      }
    });

    socket.on("subscribe_vps", ({ id }) => {
      const vpsId = Number(id);
      if (!vpsId || isNaN(vpsId)) return;
      if (!socket.userId) return; // Unauthenticated clients cannot subscribe

      // Authorization check: User must be admin or the assigned owner of this VPS
      const server = db.prepare("SELECT id, user_id FROM servers WHERE id=?").get(vpsId);
      if (!server) return;
      if (socket.userRole !== "admin" && server.user_id !== socket.userId) {
        return; // Denied: Not authorized to view or subscribe to this VPS
      }

      socket.join(`vps_${vpsId}`);
      sendSingleVpsStats(vpsId, socket);
    });

    socket.on("unsubscribe_vps", ({ id }) => {
      const vpsId = Number(id);
      if (vpsId) {
        socket.leave(`vps_${vpsId}`);
      }
    });

    socket.on("request_sync", () => {
      if (socket.userId) {
        sendImmediateBatchStats(socket);
      }
    });
  });

  setInterval(pollLiveMetrics, 3000);
  setInterval(pollClusterTasks, 5000);
  setInterval(checkExpiredServers, 30000);
  setTimeout(checkExpiredServers, 2000);
}

// Background Auto-Suspension Worker for Expired VPS Instances
let isCheckingExpired = false;
async function checkExpiredServers() {
  if (isCheckingExpired) return;
  isCheckingExpired = true;
  try {
    const nowIso = new Date().toISOString();
    const expiredServers = db.prepare(`
      SELECT s.*, n.name AS node_name, n.host, n.port, n.token_id, n.token_secret_enc, n.tls_verify, n.enabled
      FROM servers s
      JOIN nodes n ON n.id = s.node_id
      WHERE s.expires_at IS NOT NULL
        AND s.expires_at != ''
        AND s.expires_at <= ?
        AND s.is_suspended = 0
    `).all(nowIso);

    if (expiredServers.length > 0) {
      console.log(`[Expiry Worker] Found ${expiredServers.length} expired VPS instance(s) to automatically suspend.`);
    }

    for (const s of expiredServers) {
      try {
        const reason = `Plan expired on ${new Date(s.expires_at).toLocaleString()}`;
        let poweredOff = false;

        // Gracefully attempt to shutdown/stop VM on Proxmox VE
        try {
          const node = getNode(s.node_id);
          await ensureServerPveNode(s, node);
          const st = await pve(node, "GET", serverEndpoint(s, "/status/current"));
          if (st && st.status === "running") {
            try {
              await pve(node, "POST", serverEndpoint(s, "/status/shutdown"));
            } catch (_) {
              await pve(node, "POST", serverEndpoint(s, "/status/stop"));
            }
            poweredOff = true;
          }
        } catch (pveErr) {
          console.warn(`[Expiry Worker Notice] Proxmox stop notice for VM ${s.vmid}:`, pveErr.message);
        }

        db.prepare(`
          UPDATE servers
          SET is_suspended = 1,
              suspended_at = CURRENT_TIMESTAMP,
              suspend_reason = ?,
              expired_at = CURRENT_TIMESTAMP
          WHERE id = ?
        `).run(reason, s.id);

        audit(1, "server_auto_suspend_expired", `VPS #${s.id} (VMID ${s.vmid}) automatically suspended due to plan expiration (${s.expires_at}). VM powered off: ${poweredOff}`, null);
        notifyVpsChanged(s.id, "suspend");

        if (typeof io !== "undefined" && io) {
          emitToServerOwnerAndAdmins(s, "vps:suspended", {
            id: s.id,
            vmid: s.vmid,
            is_suspended: 1,
            reason,
            is_expired: 1,
            expired_at: nowIso
          });
        }
        console.log(`[Expiry Worker] Successfully auto-suspended expired VPS #${s.id} (VMID ${s.vmid}).`);
      } catch (itemErr) {
        console.error(`[Expiry Worker] Failed auto-suspending VPS #${s.id}:`, itemErr.message);
      }
    }
  } catch (err) {
    console.error("[Expiry Worker Error]:", err.message);
  } finally {
    isCheckingExpired = false;
  }
}

function buildPveWsTarget(sessionData) {
  const { server: vps, node, pveNode, pveData, isNodeShell } = sessionData;
  const tokenSecret = decrypt(node.token_secret_enc);
  const query = `port=${encodeURIComponent(pveData.port)}&vncticket=${encodeURIComponent(pveData.ticket)}`;
  const pvePath = isNodeShell
    ? `/nodes/${encodeURIComponent(pveNode)}/vncwebsocket?${query}`
    : `/nodes/${encodeURIComponent(pveNode)}/${vps.type}/${vps.vmid}/vncwebsocket?${query}`;
  const pveWsUrl = `${buildNodeBaseUrl(node, null, true)}${pvePath}`;
  const wsOpts = {
    headers: {
      Authorization: `PVEAPIToken=${node.token_id}=${tokenSecret}`,
      "User-Agent": "ALPM-Proxmox-Panel/2.0"
    },
    rejectUnauthorized: Boolean(node.tls_verify),
    autoSelectFamily: true,
    autoSelectFamilyAttemptTimeout: 800,
    handshakeTimeout: 15000
  };
  if (node.host && net.isIP(String(node.host)) === 0) {
    wsOpts.servername = node.host;
  }
  return { pveWsUrl, wsOpts, vps };
}

function bridgeTermProxySession(clientWs, sessionData, targetLabel) {
  const { pveData } = sessionData;
  const { pveWsUrl, wsOpts } = buildPveWsTarget(sessionData);
  const pveWs = new WebSocket(pveWsUrl, wsOpts);

  let handshaken = false;
  let keepAliveTimer = null;
  const earlyQueue = [];

  pveWs.on("open", () => {
    pveWs.send(`${pveData.user}:${pveData.ticket}\n`);
    keepAliveTimer = setInterval(() => {
      if (pveWs.readyState === WebSocket.OPEN && handshaken) {
        try { pveWs.send("2"); } catch {}
      }
    }, 3000);
  });

  pveWs.on("message", (msg) => {
    const str = msg.toString("utf8");
    if (!handshaken && str.trim() === "OK") {
      handshaken = true;
      if (clientWs.readyState === WebSocket.OPEN) {
        clientWs.send(JSON.stringify({ type: "status", status: "connected" }));
      }
      while (earlyQueue.length > 0) {
        const item = earlyQueue.shift();
        try {
          if (pveWs.readyState === WebSocket.OPEN) pveWs.send(item);
        } catch (_) {}
      }
      return;
    }
    if (clientWs.readyState === WebSocket.OPEN) {
      clientWs.send(JSON.stringify({ type: "data", data: str }));
    }
  });

  pveWs.on("error", (err) => {
    console.error(`[Console Bridge] Proxmox WS error (${targetLabel}):`, err.message);
    if (clientWs.readyState === WebSocket.OPEN) {
      const msg = sessionData.userRole === "admin"
        ? `Proxmox connection error: ${err.message}`
        : "Terminal connection is temporarily unavailable. Please try again shortly.";
      clientWs.send(JSON.stringify({ type: "error", message: msg }));
    }
  });

  pveWs.on("close", () => {
    if (keepAliveTimer) clearInterval(keepAliveTimer);
    if (clientWs.readyState === WebSocket.OPEN) {
      clientWs.send(JSON.stringify({ type: "status", status: "disconnected" }));
      clientWs.close();
    }
  });

  clientWs.on("message", (raw) => {
    try {
      const msg = JSON.parse(raw.toString("utf8"));
      if (!pveWs) return;

      let payload = null;
      if (msg.type === "input" && typeof msg.data === "string") {
        payload = `0:${Buffer.byteLength(msg.data, "utf8")}:${msg.data}`;
      } else if (msg.type === "resize") {
        const cols = Math.max(10, Math.min(500, Number(msg.cols) || 80));
        const rows = Math.max(5, Math.min(200, Number(msg.rows) || 24));
        payload = `1:${cols}:${rows}:`;
      } else if (msg.type === "ping") {
        if (handshaken && pveWs.readyState === WebSocket.OPEN) pveWs.send("2");
        if (clientWs.readyState === WebSocket.OPEN) clientWs.send(JSON.stringify({ type: "pong" }));
        return;
      }

      if (payload) {
        if (!handshaken || pveWs.readyState !== WebSocket.OPEN) {
          if (earlyQueue.length < 256) earlyQueue.push(payload);
        } else {
          pveWs.send(payload);
        }
      }
    } catch (err) {
      console.warn("[Console Bridge] Client message error:", err.message);
    }
  });

  const cleanup = () => {
    if (keepAliveTimer) clearInterval(keepAliveTimer);
    if (pveWs && (pveWs.readyState === WebSocket.OPEN || pveWs.readyState === WebSocket.CONNECTING)) {
      try { pveWs.close(); } catch {}
    }
  };

  clientWs.on("close", cleanup);
  clientWs.on("error", cleanup);
}

function setupConsoleWebSocket() {
  const wssConsole = new WebSocket.Server({ noServer: true });
  const wssNodeShell = new WebSocket.Server({ noServer: true });
  const wssVnc = new WebSocket.Server({
    noServer: true,
    handleProtocols: (protocols) => (protocols.has("binary") ? "binary" : (protocols.values().next().value || false))
  });

  server.on("upgrade", (req, socket, head) => {
    try {
      const parsed = new URL(req.url, `http://${req.headers.host || "localhost"}`);
      const isPanelWs = parsed.pathname === "/ws/console" || parsed.pathname === "/ws/vnc" || parsed.pathname === "/ws/node-shell";
      if (!isPanelWs) return;

      if (!isAllowedSameOrigin(req.headers.origin, req)) {
        try { audit(null, "security.ws_origin_blocked", `Blocked cross-origin WebSocket upgrade to ${parsed.pathname} from ${req.headers.origin}`, req); } catch {}
        socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
        socket.destroy();
        return;
      }

      if (parsed.pathname === "/ws/console") {
        sessionMiddleware(req, {}, () => {
          const sessionId = parsed.searchParams.get("session");
          const sData = sessionId ? activeConsoleSessions.get(sessionId) : null;
          if (!sData || !req.session?.user?.id || Number(req.session.user.id) !== Number(sData.userId)) {
            socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
            socket.destroy();
            return;
          }
          wssConsole.handleUpgrade(req, socket, head, (ws) => {
            wssConsole.emit("connection", ws, req);
          });
        });
      } else if (parsed.pathname === "/ws/node-shell") {
        sessionMiddleware(req, {}, () => {
          const sessionId = parsed.searchParams.get("session");
          const sData = sessionId ? activeNodeShellSessions.get(sessionId) : null;
          if (!sData || !req.session?.user?.id || Number(req.session.user.id) !== Number(sData.userId)) {
            socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
            socket.destroy();
            return;
          }
          wssNodeShell.handleUpgrade(req, socket, head, (ws) => {
            wssNodeShell.emit("connection", ws, req);
          });
        });
      } else if (parsed.pathname === "/ws/vnc") {
        sessionMiddleware(req, {}, () => {
          const sessionId = parsed.searchParams.get("session");
          const sData = sessionId ? activeVncSessions.get(sessionId) : null;
          if (!sData || !req.session?.user?.id || Number(req.session.user.id) !== Number(sData.userId)) {
            socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
            socket.destroy();
            return;
          }
          wssVnc.handleUpgrade(req, socket, head, (ws) => {
            wssVnc.emit("connection", ws, req);
          });
        });
      }
    } catch (err) {
      console.error("[Console Bridge] Upgrade error:", err.message);
    }
  });

  wssConsole.on("connection", (clientWs, req) => {
    try {
      const parsed = new URL(req.url, `http://${req.headers.host || "localhost"}`);
      const sessionId = parsed.searchParams.get("session");
      if (!sessionId || !activeConsoleSessions.has(sessionId)) {
        clientWs.send(JSON.stringify({ type: "error", message: "Console session invalid or expired. Please retry." }));
        clientWs.close(4401, "Unauthorized or expired session");
        return;
      }
      const sessionData = activeConsoleSessions.get(sessionId);
      activeConsoleSessions.delete(sessionId);
      bridgeTermProxySession(clientWs, sessionData, `VM ${sessionData.server?.vmid}`);
    } catch (err) {
      console.error("[Console Bridge] Connection initialization error:", err);
      try {
        clientWs.send(JSON.stringify({ type: "error", message: "Console connection failed. Please try again." }));
        clientWs.close(1011, "Internal server error");
      } catch {}
    }
  });

  wssNodeShell.on("connection", (clientWs, req) => {
    try {
      const parsed = new URL(req.url, `http://${req.headers.host || "localhost"}`);
      const sessionId = parsed.searchParams.get("session");
      if (!sessionId || !activeNodeShellSessions.has(sessionId)) {
        clientWs.send(JSON.stringify({ type: "error", message: "Node Root Shell session invalid or expired. Please reconnect." }));
        clientWs.close(4401, "Unauthorized or expired node shell session");
        return;
      }
      const sessionData = activeNodeShellSessions.get(sessionId);
      activeNodeShellSessions.delete(sessionId);
      bridgeTermProxySession(clientWs, sessionData, `Node ${sessionData.pveNode}`);
    } catch (err) {
      console.error("[Node Shell Bridge] Initialization error:", err);
      try {
        clientWs.send(JSON.stringify({ type: "error", message: "Node root shell failed to initialize." }));
        clientWs.close(1011, "Internal server error");
      } catch {}
    }
  });

  wssVnc.on("connection", (clientWs, req) => {
    try {
      const parsed = new URL(req.url, `http://${req.headers.host || "localhost"}`);
      const sessionId = parsed.searchParams.get("session");

      if (!sessionId || !activeVncSessions.has(sessionId)) {
        try { clientWs.close(4401, "Unauthorized or expired VNC session"); } catch (_) {}
        return;
      }

      const sessionData = activeVncSessions.get(sessionId);
      activeVncSessions.delete(sessionId);

      const { pveWsUrl, wsOpts, vps } = buildPveWsTarget(sessionData);
      const pveWs = new WebSocket(pveWsUrl, ["binary"], wsOpts);
      let pveOpen = false;
      const earlyQueue = [];

      pveWs.on("open", () => {
        pveOpen = true;
        while (earlyQueue.length > 0) {
          const item = earlyQueue.shift();
          try {
            if (pveWs.readyState === WebSocket.OPEN) {
              pveWs.send(item.data, { binary: item.isBinary });
            }
          } catch (_) {}
        }
      });

      pveWs.on("message", (data, isBinary) => {
        if (clientWs.readyState === WebSocket.OPEN) {
          try {
            clientWs.send(data, { binary: isBinary !== false });
          } catch (_) {}
        }
      });

      pveWs.on("error", (err) => {
        console.error(`[VNC Bridge] Proxmox WS error for VM ${vps.vmid}:`, err.message);
        if (clientWs.readyState === WebSocket.OPEN) {
          try { clientWs.close(1011, "Proxmox VNC upstream error"); } catch (_) {}
        }
      });

      pveWs.on("close", (code) => {
        if (clientWs.readyState === WebSocket.OPEN) {
          const safeCode = code >= 1000 && code <= 4999 && code !== 1005 && code !== 1006 ? code : 1000;
          try { clientWs.close(safeCode, "Upstream closed"); } catch (_) {}
        }
      });

      clientWs.on("message", (data, isBinary) => {
        const frame = { data, isBinary: isBinary !== false };
        if (!pveOpen || pveWs.readyState !== WebSocket.OPEN) {
          if (earlyQueue.length < 256) earlyQueue.push(frame);
        } else {
          try {
            pveWs.send(frame.data, { binary: frame.isBinary });
          } catch (_) {}
        }
      });

      const cleanup = () => {
        if (pveWs && (pveWs.readyState === WebSocket.OPEN || pveWs.readyState === WebSocket.CONNECTING)) {
          try { pveWs.close(); } catch (_) {}
        }
      };

      clientWs.on("close", cleanup);
      clientWs.on("error", cleanup);
    } catch (err) {
      console.error("[VNC Bridge] Initialization error:", err);
      try { clientWs.close(1011, "Internal server error"); } catch (_) {}
    }
  });
}

function askCliQuestion(rl, query) {
  return new Promise((resolve) => {
    rl.question(query, (ans) => {
      resolve(ans.trim());
    });
  });
}

async function promptAdminCli() {
  console.log("\n" + "=".repeat(62));
  console.log("       ATYRO CLOUD — INITIAL ADMINISTRATOR SETUP");
  console.log("=".repeat(62));
  console.log("No administrator account found in the database.");
  console.log("Please create the primary administrator account now:\n");

  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
  });

  try {
    let username = "";
    while (!username) {
      username = await askCliQuestion(rl, "Enter Admin Username [admin]: ");
      if (!username) username = "admin";
      if (username.length < 3) {
        console.log("--> Error: Username must be at least 3 characters.");
        username = "";
      }
    }

    let email = "";
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    while (!email) {
      email = await askCliQuestion(rl, "Enter Admin Email: ");
      if (!email || !emailRegex.test(email)) {
        console.log("--> Error: Please enter a valid email address (e.g. admin@example.com).");
        email = "";
      }
    }

    let password = "";
    while (!password) {
      password = await askCliQuestion(rl, "Enter Admin Password (min 8 characters): ");
      if (!password || password.length < 8) {
        console.log("--> Error: Password must be at least 8 characters long.");
        password = "";
        continue;
      }
      const confirm = await askCliQuestion(rl, "Confirm Admin Password: ");
      if (password !== confirm) {
        console.log("--> Error: Passwords do not match. Please try again.");
        password = "";
      }
    }

    const hash = await bcrypt.hash(password, 12);
    saveAdminAccount(username, email, hash);

    console.log("\n" + "-".repeat(62));
    console.log("  Administrator account created successfully!");
    console.log(`  Username: ${username}`);
    console.log(`  Email:    ${email}`);
    console.log("-".repeat(62) + "\n");
  } finally {
    rl.close();
  }
}

function getCliArg(prefix) {
  const arg = process.argv.find(a => a.startsWith(prefix));
  return arg ? arg.split("=")[1]?.trim() : null;
}

async function bootstrapAdmin() {
  const adminCount = db.prepare("SELECT COUNT(*) as count FROM users WHERE role = 'admin'").get().count;
  const forceSetup = process.argv.includes("--create-admin") || process.argv.includes("--reset-admin");

  if (adminCount > 0 && !forceSetup) {
    try {
      if (!fs.existsSync(SETUP_LOCK_FILE)) {
        fs.writeFileSync(SETUP_LOCK_FILE, JSON.stringify({ completed_at: new Date().toISOString(), locked: true }));
      }
    } catch {}
    return;
  }

  // Check for CLI argument flags: --admin-user=..., --admin-email=..., --admin-pass=...
  const argUser = getCliArg("--admin-user");
  const argEmail = getCliArg("--admin-email");
  const argPass = getCliArg("--admin-pass");

  if (argUser && argEmail && argPass) {
    if (argPass.length < 8) throw new Error("Admin password must be at least 8 characters.");
    const hash = await bcrypt.hash(argPass, 12);
    saveAdminAccount(argUser, argEmail, hash);
    console.log(`Initial admin account created via CLI arguments: ${argUser} (${argEmail})`);
    return;
  }

  if (process.stdin.isTTY) {
    await promptAdminCli();
  } else {
    console.log("\n" + "!".repeat(64));
    console.log(" [SETUP REQUIRED] No administrator account found in the database!");
    console.log(` Please open http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT} in your browser to create the admin account,`);
    console.log(" or run 'node app.js' in an interactive terminal.");
    console.log("!".repeat(64) + "\n");
  }
}

setupSocketIO();
setupConsoleWebSocket();

bootstrapAdmin().then(() => {
  server.listen(PORT, HOST, () => console.log(`Atyro VPS Panel listening on http://${HOST}:${PORT}`));
}).catch(err => { console.error("Bootstrap failed:", err); process.exit(1); });
