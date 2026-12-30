const express = require("express");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const COOKIE_NAME = "ek_admin_session";
const SESSION_TTL = 8 * 60 * 60 * 1000;

app.use(express.json({ limit: "1mb" }));

function safeEqual(a, b) {
  const left = Buffer.from(String(a || ""));
  const right = Buffer.from(String(b || ""));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function sign(value) {
  return crypto.createHmac("sha256", process.env.ADMIN_SESSION_SECRET || process.env.ADMIN_PASSWORD).update(value).digest("hex");
}

function validSession(req) {
  const cookie = req.headers.cookie || "";
  const item = cookie.split(";").map(v => v.trim()).find(v => v.startsWith(COOKIE_NAME + "="));
  if (!item || !(process.env.ADMIN_SESSION_SECRET || process.env.ADMIN_PASSWORD)) return false;
  const token = decodeURIComponent(item.slice(COOKIE_NAME.length + 1));
  const parts = token.split(".");
  if (parts.length !== 2) return false;
  const [payload, signature] = parts;
  if (!safeEqual(signature, sign(payload))) return false;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    return data.exp > Date.now() && data.user === process.env.ADMIN_EMAIL;
  } catch {
    return false;
  }
}

function setSession(res) {
  const payload = Buffer.from(JSON.stringify({
    user: process.env.ADMIN_EMAIL,
    exp: Date.now() + SESSION_TTL
  })).toString("base64url");
  const token = payload + "." + sign(payload);
  res.setHeader("Set-Cookie", `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`);
}

const loginAttempts = new Map();
app.get("/health", (_req, res) => res.json({ status: "ok", app: "EFoot King WhatsApp Connect" }));
app.get("/auth/status", (req, res) => res.json({ authenticated: validSession(req) }));

app.post("/auth/login", (req, res) => {
  const ip = req.ip || req.socket.remoteAddress || "unknown";
  const now = Date.now();
  const recent = (loginAttempts.get(ip) || []).filter(t => now - t < 15 * 60 * 1000);
  if (recent.length >= 8) return res.status(429).json({ error: "Too many attempts. Try again in 15 minutes." });
  if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD) {
    return res.status(503).json({ error: "Admin email and password have not been configured yet." });
  }
  const { email, password } = req.body || {};
  if (!safeEqual(String(email || "").trim().toLowerCase(), process.env.ADMIN_EMAIL.trim().toLowerCase()) ||
      !safeEqual(password, process.env.ADMIN_PASSWORD)) {
    recent.push(now);
    loginAttempts.set(ip, recent);
    return res.status(401).json({ error: "Incorrect email or password." });
  }
  loginAttempts.delete(ip);
  setSession(res);
  res.json({ ok: true });
});

app.post("/auth/logout", (_req, res) => {
  res.setHeader("Set-Cookie", `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`);
  res.json({ ok: true });
});

// Meta's webhook must remain publicly reachable for verification and event delivery.
app.get("/webhooks/whatsapp", (req, res) => {
  const verifyToken = process.env.META_VERIFY_TOKEN;
  const mode = req.query["hub.mode"];
  const token = req.query["hub.verify_token"];
  const challenge = req.query["hub.challenge"];
  if (mode === "subscribe" && verifyToken && token === verifyToken) return res.status(200).send(String(challenge || ""));
  return res.sendStatus(403);
});

app.post("/webhooks/whatsapp", (req, res) => {
  console.log("WhatsApp webhook event received");
  console.log(JSON.stringify(req.body));
  res.sendStatus(200);
});

app.get("/styles.css", (_req, res) => res.sendFile(path.join(__dirname, "public", "styles.css")));
app.get("/app.js", (_req, res) => res.sendFile(path.join(__dirname, "public", "app.js")));
app.get("/login.js", (_req, res) => res.sendFile(path.join(__dirname, "public", "login.js")));
app.get("/admin/login", (_req, res) => res.sendFile(path.join(__dirname, "public", "login.html")));
app.get("/login", (_req, res) => res.redirect("/admin/login"));
app.get("/admin", (req, res) => {
  if (!validSession(req)) return res.redirect("/admin/login");
  return res.sendFile(path.join(__dirname, "public", "index.html"));
});
app.get("/", (_req, res) => res.redirect("/admin"));

app.get("*", (req, res) => {
  if (!validSession(req)) return res.redirect("/admin/login");
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`EFoot King WhatsApp Connect listening on port ${PORT}`);
});
