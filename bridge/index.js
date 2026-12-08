import express from "express";
import crypto from "node:crypto";

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "4kb", strict: true }));

const PORT = Number(process.env.PORT || 3000);
const BRIDGE_SECRET = process.env.BRIDGE_SECRET || "";
const COMMAND_SECRET = process.env.COMMAND_SECRET || "";

const MAX_QUEUE = 20;
const COMMAND_TTL_MS = 30_000;
const DEFAULT_DURATION_SEC = 5;
const MAX_DURATION_SEC = 15;
const RATE_WINDOW_MS = 60_000;
const RATE_LIMIT = 20;

if (BRIDGE_SECRET.length < 32 || COMMAND_SECRET.length < 32) {
  console.error(
    "配置错误：BRIDGE_SECRET 和 COMMAND_SECRET 都必须设置为至少 32 位的独立随机密钥。"
  );
  process.exit(1);
}
if (BRIDGE_SECRET === COMMAND_SECRET) {
  console.error("配置错误：BRIDGE_SECRET 与 COMMAND_SECRET 不能相同。");
  process.exit(1);
}

const queue = [];
const commandRate = new Map();

function safeEqual(supplied, expected) {
  const a = Buffer.from(String(supplied || ""));
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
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

function rateLimitCommands(req, res, next) {
  const now = Date.now();
  const key = req.ip || "unknown";
  const current = commandRate.get(key);

  if (!current || now - current.start >= RATE_WINDOW_MS) {
    commandRate.set(key, { start: now, count: 1 });
    return next();
  }

  if (current.count >= RATE_LIMIT) {
    return res.status(429).json({ error: "请求过于频繁，请稍后重试" });
  }

  current.count += 1;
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

  if (body.stop === true) {
    return { command: { stop: true } };
  }

  const hasPattern = Object.hasOwn(body, "pattern");
  const hasSpeed = Object.hasOwn(body, "speed");

  if (hasPattern === hasSpeed) {
    return { error: "每次只能提供 pattern 或 speed 其中一个字段" };
  }

  const sec = duration(body.sec);
  if (sec === null) {
    return { error: "sec 必须是大于 0 的秒数" };
  }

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

app.get("/health", (_req, res) => {
  res.json({ ok: true, service: "svakom-ble-relay" });
});

// 仅本地 BLE bridge 使用 BRIDGE_SECRET 读取指令。
app.get("/toy-next", requireBridgeAuth, (_req, res) => {
  cleanExpiredQueue();
  const item = queue.shift();
  if (!item) return res.json({});
  return res.json(item.command);
});

// 仅受信任的命令客户端使用 COMMAND_SECRET 提交指令。
app.post(
  "/toy-command",
  requireCommandAuth,
  rateLimitCommands,
  (req, res) => {
    const result = validateCommand(req.body);
    if (result.error) {
      return res.status(400).json({ error: result.error });
    }

    cleanExpiredQueue();
    const command = result.command;

    // 停止指令清空旧队列并放在最前，避免排在待执行动作之后。
    if (command.stop) {
      queue.length = 0;
      queue.unshift({
        command,
        expiresAt: Date.now() + COMMAND_TTL_MS
      });
      return res.status(202).json({ accepted: true, queued: 1, stop_priority: true });
    }

    if (queue.length >= MAX_QUEUE) {
      return res.status(429).json({ error: "指令队列已满，请稍后重试" });
    }

    queue.push({
      command,
      expiresAt: Date.now() + COMMAND_TTL_MS
    });

    return res.status(202).json({
      accepted: true,
      queued: queue.length,
      duration_sec: command.sec
    });
  }
);

app.listen(PORT, "0.0.0.0", () => {
  console.log(`SVAKOM relay listening on port ${PORT}`);
});
