import express from "express";
import crypto from "node:crypto";

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "4kb", strict: true }));

const PORT = Number(process.env.PORT || 3000);
const SECRET = process.env.BRIDGE_SECRET || "";
const MAX_QUEUE = 20;
const COMMAND_TTL_MS = 30_000;
const DEFAULT_DURATION_SEC = 15;
const MAX_DURATION_SEC = 60;

if (SECRET.length < 24) {
  console.error("配置错误：请在 Railway Variables 中设置至少 24 位的 BRIDGE_SECRET。");
  process.exit(1);
}

const queue = [];

function authorized(req) {
  const supplied = req.get("x-bridge-secret") || "";
  const a = Buffer.from(supplied);
  const b = Buffer.from(SECRET);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function requireAuth(req, res, next) {
  if (!authorized(req)) {
    return res.status(401).json({ error: "unauthorized" });
  }
  next();
}

function validateCommand(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { error: "请求内容必须是 JSON 对象" };
  }

  if (body.stop === true) {
    return { command: { stop: true } };
  }

  const hasPattern = Object.hasOwn(body, "pattern");
  const speedKey = ["speed", "suck", "intensity"].find((k) =>
    Object.hasOwn(body, k)
  );

  if (hasPattern && speedKey) {
    return { error: "一次只能发送一种控制指令" };
  }

  if (hasPattern) {
    const pattern = Number(body.pattern);
    const level = body.level === undefined ? 0.6 : Number(body.level);
    if (!Number.isInteger(pattern) || pattern < 1 || pattern > 8) {
      return { error: "pattern 必须是 1 到 8 的整数" };
    }
    if (!Number.isFinite(level) || level < 0 || level > 1) {
      return { error: "level 必须在 0 到 1 之间" };
    }
    const sec = duration(body.sec);
    return { command: { pattern, level, sec } };
  }

  if (speedKey) {
    const speed = Number(body[speedKey]);
    if (!Number.isFinite(speed) || speed < 0 || speed > 1) {
      return { error: "speed 必须在 0 到 1 之间" };
    }
    if (speed === 0) return { command: { stop: true } };
    const sec = duration(body.sec);
    return { command: { speed, sec } };
  }

  return { error: "支持的指令：{speed: 0-1, sec?: 秒}、{pattern: 1-8, level?: 0-1, sec?: 秒} 或 {stop: true}" };
}

function duration(value) {
  const n = value === undefined ? DEFAULT_DURATION_SEC : Number(value);
  if (!Number.isFinite(n) || n <= 0) return DEFAULT_DURATION_SEC;
  return Math.min(Math.round(n), MAX_DURATION_SEC);
}

app.get("/health", (_req, res) => {
  res.json({ ok: true, service: "svakom-ble-relay" });
});

// The local BLE bridge polls this endpoint. Each command is delivered once.
app.get("/toy-next", requireAuth, (_req, res) => {
  const now = Date.now();
  while (queue.length && queue[0].expiresAt <= now) queue.shift();

  const item = queue.shift();
  if (!item) return res.json({});
  return res.json(item.command);
});

// A trusted client submits a validated command here.
app.post("/toy-command", requireAuth, (req, res) => {
  const result = validateCommand(req.body);
  if (result.error) {
    return res.status(400).json({ error: result.error });
  }

  // Discard expired items before applying the queue limit.
  const now = Date.now();
  while (queue.length && queue[0].expiresAt <= now) queue.shift();

  if (queue.length >= MAX_QUEUE) {
    return res.status(429).json({ error: "指令队列已满，请稍后重试" });
  }

  queue.push({
    command: result.command,
    expiresAt: now + COMMAND_TTL_MS
  });

  res.status(202).json({
    accepted: true,
    queued: queue.length,
    duration_sec: result.command.sec ?? 0
  });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`SVAKOM relay listening on port ${PORT}`);
});
