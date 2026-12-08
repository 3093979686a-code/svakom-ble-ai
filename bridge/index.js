import express from "express";
import crypto from "node:crypto";

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(express.json({ limit: "4kb", strict: true }));

const PORT = Number(process.env.PORT || 3000);
const BRIDGE_SECRET = process.env.BRIDGE_SECRET || "";
const COMMAND_SECRET = process.env.COMMAND_SECRET || "";
const PANEL_PASSWORD = process.env.PANEL_PASSWORD || "";
const PANEL_CONTROL_ENABLED = process.env.PANEL_CONTROL_ENABLED === "1";

const MAX_QUEUE = 20;
const COMMAND_TTL_MS = 30_000;
const DEFAULT_DURATION_SEC = 5;
const MAX_DURATION_SEC = 15;
const RATE_WINDOW_MS = 60_000;
const RATE_LIMIT = 20;
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const LOGIN_RATE_LIMIT = 8;

if (BRIDGE_SECRET.length < 32 || COMMAND_SECRET.length < 32) {
  console.error("配置错误：BRIDGE_SECRET 和 COMMAND_SECRET 都必须设置为至少 32 位的独立随机密钥。");
  process.exit(1);
}
if (BRIDGE_SECRET === COMMAND_SECRET) {
  console.error("配置错误：BRIDGE_SECRET 与 COMMAND_SECRET 不能相同。");
  process.exit(1);
}
if (PANEL_PASSWORD && PANEL_PASSWORD.length < 16) {
  console.error("配置错误：PANEL_PASSWORD 至少需要 16 个字符。");
  process.exit(1);
}

const queue = [];
const commandRate = new Map();
const loginRate = new Map();
const sessions = new Map();
const bridgeStatus = {
  lastSeenAt: 0,
  bleConnected: false
};

function safeEqual(supplied, expected) {
  const a = Buffer.from(String(supplied || ""));
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function setSecurityHeaders(_req, res, next) {
  res.set({
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store"
  });
  next();
}
app.use(setSecurityHeaders);

function requireSameOrigin(req, res, next) {
  const origin = req.get("origin");
  if (origin) {
    const expected = `${req.protocol}://${req.get("host")}`;
    if (origin !== expected) return res.status(403).json({ error: "跨站请求已拒绝" });
  }
  next();
}

function parseCookies(header = "") {
  const result = {};
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (key) result[key] = value;
  }
  return result;
}

function getSession(req) {
  const token = parseCookies(req.get("cookie")).svakom_panel;
  if (!token) return null;
  const session = sessions.get(token);
  if (!session) return null;
  if (session.expiresAt <= Date.now()) {
    sessions.delete(token);
    return null;
  }
  return { token, session };
}

function requirePanelAuth(req, res, next) {
  const found = getSession(req);
  if (!found) return res.status(401).json({ error: "登录状态已失效，请重新登录" });
  const csrf = req.get("x-csrf-token");
  if (!safeEqual(csrf, found.session.csrfToken)) {
    return res.status(403).json({ error: "CSRF 校验失败，请刷新页面后重试" });
  }
  req.panelSession = found;
  next();
}

function rateLimit(map, key, limit) {
  const now = Date.now();
  const current = map.get(key);
  if (!current || now - current.start >= RATE_WINDOW_MS) {
    map.set(key, { start: now, count: 1 });
    return true;
  }
  if (current.count >= limit) return false;
  current.count += 1;
  return true;
}

function requireBridgeAuth(req, res, next) {
  if (!safeEqual(req.get("x-bridge-secret"), BRIDGE_SECRET)) {
    return res.status(401).json({ error: "unauthorized" });
  }
  next();
}

function requireCommandAuth(req, res, next) {
  if (!safeEqual(req.get("x-command-secret"), COMMAND_SECRET)) {
    return res.status(401).json({ error: "unauthorized" });
  }
  next();
}

function cleanExpiredQueue(now = Date.now()) {
  for (let i = queue.length - 1; i >= 0; i -= 1) {
    if (queue[i].expiresAt <= now) queue.splice(i, 1);
  }
}

function duration(value) {
  const n = value === undefined ? DEFAULT_DURATION_SEC : Number(value);
  if (!Number.isFinite(n) || n <= 0) return null;
  return Math.min(Math.round(n), MAX_DURATION_SEC);
}

function validateCommand(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { error: "请求内容必须是 JSON 对象" };
  }
  if (body.stop === true) return { command: { stop: true } };

  const hasPattern = Object.hasOwn(body, "pattern");
  const hasSpeed = Object.hasOwn(body, "speed");
  if (hasPattern === hasSpeed) {
    return { error: "每次只能提供 pattern 或 speed 其中一个字段" };
  }

  const sec = duration(body.sec);
  if (sec === null) return { error: "sec 必须是大于 0 的秒数" };

  if (hasPattern) {
    const pattern = Number(body.pattern);
    const level = body.level === undefined ? 0.5 : Number(body.level);
    if (!Number.isInteger(pattern) || pattern < 1 || pattern > 8) {
      return { error: "pattern 必须是 1 到 8 的整数" };
    }
    if (!Number.isFinite(level) || level < 0 || level > 1) {
      return { error: "level 必须在 0 到 1 之间" };
    }
    return { command: { pattern, level, sec } };
  }

  const speed = Number(body.speed);
  if (!Number.isFinite(speed) || speed < 0 || speed > 1) {
    return { error: "speed 必须在 0 到 1 之间" };
  }
  if (speed === 0) return { command: { stop: true } };
  return { command: { speed, sec } };
}

function enqueueCommand(command, res) {
  cleanExpiredQueue();
  if (command.stop) {
    queue.length = 0;
    queue.unshift({ command, expiresAt: Date.now() + COMMAND_TTL_MS });
    return res.status(202).json({ accepted: true, queued: 1, stop_priority: true });
  }
  if (queue.length >= MAX_QUEUE) {
    return res.status(429).json({ error: "指令队列已满，请稍后重试" });
  }
  queue.push({ command, expiresAt: Date.now() + COMMAND_TTL_MS });
  return res.status(202).json({
    accepted: true,
    queued: queue.length,
    duration_sec: command.sec
  });
}

app.get("/health", (_req, res) => {
  res.json({ ok: true, service: "svakom-ble-relay" });
});
app.post("/bridge/heartbeat", requireBridgeAuth, (req, res) => {
  const connected = req.body?.bleConnected;
  if (typeof connected !== "boolean") {
    return res.status(400).json({ error: "bleConnected 必须是布尔值" });
  }

  bridgeStatus.lastSeenAt = Date.now();
  bridgeStatus.bleConnected = connected;

  res.json({ ok: true, received: true });
});

app.get("/bridge/status", requireBridgeAuth, (_req, res) => {
  res.json({
    online: bridgeStatus.lastSeenAt > 0 &&
      Date.now() - bridgeStatus.lastSeenAt < 15000,
    bleConnected: bridgeStatus.bleConnected,
    lastSeenAt: bridgeStatus.lastSeenAt || null
  });
});

app.get("/toy-next", requireBridgeAuth, (_req, res) => {
  cleanExpiredQueue();
  const item = queue.shift();
  if (!item) return res.json({});
  return res.json(item.command);
});

app.post("/toy-command", requireCommandAuth, (req, res) => {
  const key = req.ip || "unknown";
  if (!rateLimit(commandRate, key, RATE_LIMIT)) {
    return res.status(429).json({ error: "请求过于频繁，请稍后重试" });
  }
  const result = validateCommand(req.body);
  if (result.error) return res.status(400).json({ error: result.error });
  return enqueueCommand(result.command, res);
});

// The panel is served separately; COMMAND_SECRET never reaches the browser.
app.use("/panel", express.static("public", {
  index: "index.html",
  etag: false,
  maxAge: 0,
  setHeaders(res) { res.setHeader("Cache-Control", "no-store"); }
}));

app.post("/panel/api/login", requireSameOrigin, (req, res) => {
  if (!PANEL_PASSWORD) {
    return res.status(503).json({ error: "面板尚未配置密码，请先在 Railway 设置 PANEL_PASSWORD" });
  }
  const key = req.ip || "unknown";
  if (!rateLimit(loginRate, key, LOGIN_RATE_LIMIT)) {
    return res.status(429).json({ error: "登录尝试过多，请 1 分钟后重试" });
  }
  const password = req.body?.password;
  if (typeof password !== "string" || !safeEqual(password, PANEL_PASSWORD)) {
    return res.status(401).json({ error: "密码不正确" });
  }

  const token = crypto.randomBytes(32).toString("hex");
  const csrfToken = crypto.randomBytes(24).toString("hex");
  sessions.set(token, { csrfToken, expiresAt: Date.now() + SESSION_TTL_MS });
  res.setHeader("Set-Cookie",
    `svakom_panel=${token}; Path=/panel; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_TTL_MS / 1000}`);
  return res.json({ ok: true, csrfToken });
});

app.get("/panel/api/status", requirePanelAuth, (_req, res) => {
  res.json({
    authenticated: true,
    controlEnabled: PANEL_CONTROL_ENABLED,
    maxDurationSec: MAX_DURATION_SEC
  });
});

app.post("/panel/api/command", requireSameOrigin, requirePanelAuth, (req, res) => {
  if (!PANEL_CONTROL_ENABLED) {
    return res.status(423).json({ error: "控制功能仍处于服务器锁定状态" });
  }
  const key = `panel:${req.ip || "unknown"}`;
  if (!rateLimit(commandRate, key, RATE_LIMIT)) {
    return res.status(429).json({ error: "请求过于频繁，请稍后重试" });
  }
  const result = validateCommand(req.body);
  if (result.error) return res.status(400).json({ error: result.error });
  return enqueueCommand(result.command, res);
});

app.post("/panel/api/logout", requireSameOrigin, requirePanelAuth, (req, res) => {
  sessions.delete(req.panelSession.token);
  res.setHeader("Set-Cookie",
    "svakom_panel=; Path=/panel; HttpOnly; Secure; SameSite=Strict; Max-Age=0");
  res.json({ ok: true });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`SVAKOM relay listening on port ${PORT}`);
  console.log(`Panel control enabled: ${PANEL_CONTROL_ENABLED}`);
});
