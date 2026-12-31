const express = require("express");
const path = require("path");
const crypto = require("crypto");
const nodemailer = require("nodemailer");

const app = express();
const PORT = process.env.PORT || 3000;
const COOKIE_NAME = "ek_admin_session";
const SESSION_TTL = 8 * 60 * 60 * 1000;
const processedMessages = new Set();

app.use(express.json({
  limit: "1mb",
  verify: (req, _res, buffer) => { req.rawBody = Buffer.from(buffer); }
}));

function safeEqual(a, b) {
  const left = Buffer.from(String(a || ""));
  const right = Buffer.from(String(b || ""));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function sign(value) {
  return crypto.createHmac("sha256", process.env.ADMIN_SESSION_SECRET || process.env.ADMIN_PASSWORD || "missing-admin-secret").update(value).digest("hex");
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
const securityAlertSentAt = new Map();

async function sendSecurityAlert({ ip, attemptedEmail, failedAttempts }) {
  const host = process.env.SMTP_HOST;
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;
  const recipient = process.env.SECURITY_ALERT_EMAIL || process.env.ADMIN_EMAIL;
  if (!host || !user || !pass || !recipient) {
    console.warn("Security alert email not sent: configure SMTP_HOST, SMTP_USER, SMTP_PASS, and SECURITY_ALERT_EMAIL (or ADMIN_EMAIL).");
    return;
  }
  const transporter = nodemailer.createTransport({
    host,
    port: Number(process.env.SMTP_PORT || 465),
    secure: String(process.env.SMTP_SECURE || "true").toLowerCase() === "true",
    auth: { user, pass }
  });
  await transporter.sendMail({
    from: process.env.SMTP_FROM || user,
    to: recipient,
    subject: "EFoot King security alert: repeated failed login attempts",
    text: [
      "EFoot King detected repeated failed attempts to access the admin account.",
      "",
      `Time (UTC): ${new Date().toISOString()}`,
      `Source IP: ${ip}`,
      `Login email entered: ${String(attemptedEmail || "(not provided)").slice(0, 200)}`,
      `Failed attempts from this IP in the last 15 minutes: ${failedAttempts}`,
      "",
      "If this was not you, use a strong unique admin password and review your hosting access logs."
    ].join("\n")
  });
}
app.get("/health", (_req, res) => res.json({ status: "ok", app: "EFoot King WhatsApp Connect" }));
app.get("/auth/status", (req, res) => res.json({ authenticated: validSession(req) }));

app.post("/auth/login", async (req, res) => {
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
    const lastAlert = securityAlertSentAt.get(ip) || 0;
    if (recent.length >= 3 && now - lastAlert >= 15 * 60 * 1000) {
      securityAlertSentAt.set(ip, now);
      sendSecurityAlert({ ip, attemptedEmail: email, failedAttempts: recent.length }).catch(error => {
        console.error("Security alert email failed:", error.message);
      });
    }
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

function verifyMetaSignature(req) {
  const secret = process.env.META_APP_SECRET;
  if (!secret) return true; // Configure META_APP_SECRET in production to authenticate webhook deliveries.
  const signature = req.get("x-hub-signature-256") || "";
  if (!signature.startsWith("sha256=") || !req.rawBody) return false;
  const expected = "sha256=" + crypto.createHmac("sha256", secret).update(req.rawBody).digest("hex");
  return safeEqual(signature, expected);
}

async function sendAutomaticReply(to, phoneNumberId, messageId) {
  const token = process.env.WHATSAPP_ACCESS_TOKEN;
  const version = process.env.META_GRAPH_VERSION;
  if (!token || !version || !phoneNumberId) {
    console.error("Auto-reply not sent: set WHATSAPP_ACCESS_TOKEN, META_GRAPH_VERSION, and WHATSAPP_PHONE_NUMBER_ID.");
    return;
  }
  if (messageId && processedMessages.has(messageId)) return;
  if (messageId) {
    processedMessages.add(messageId);
    if (processedMessages.size > 10000) processedMessages.clear();
  }

  const replyText = process.env.WHATSAPP_AUTO_REPLY_TEXT ||
    "Thanks for contacting us! We have received your message and will get back to you shortly.";
  const endpoint = `https://graph.facebook.com/${version}/${phoneNumberId}/messages`;
  const response = await fetch(endpoint, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      messaging_product: "whatsapp",
      recipient_type: "individual",
      to,
      type: "text",
      text: { preview_url: false, body: replyText }
    })
  });
  if (!response.ok) {
    const detail = await response.text();
    console.error("WhatsApp auto-reply failed:", response.status, detail);
  } else {
    console.log("Automatic WhatsApp reply sent.");
  }
}

function verifyMessengerSignature(req) {
  const secret = process.env.META_APP_SECRET;
  if (!secret) return false;
  const signature = req.get('x-hub-signature-256') || '';
  if (!signature.startsWith('sha256=') || !req.rawBody) return false;
  const expected = 'sha256=' + crypto.createHmac('sha256', secret).update(req.rawBody).digest('hex');
  return safeEqual(signature, expected);
}

app.get('/messenger/status', (_req, res) => {
  res.json({ configured: Boolean(process.env.META_VERIFY_TOKEN && process.env.META_APP_SECRET && process.env.MESSENGER_PAGE_ACCESS_TOKEN && process.env.MESSENGER_PAGE_ID), webhookUrl: '/webhooks/messenger', pageId: process.env.MESSENGER_PAGE_ID ? 'configured' : 'missing', autoReplyEnabled: Boolean(process.env.MESSENGER_AUTO_REPLY_TEXT) });
});

async function sendMessengerReply(recipientId, messageId) {
  const token = process.env.MESSENGER_PAGE_ACCESS_TOKEN;
  const version = process.env.META_GRAPH_VERSION || 'v23.0';
  if (!token || !recipientId) { console.error('Messenger reply not sent: configure MESSENGER_PAGE_ACCESS_TOKEN.'); return; }
  if (messageId && processedMessages.has('messenger:' + messageId)) return;
  if (messageId) processedMessages.add('messenger:' + messageId);
  const response = await fetch('https://graph.facebook.com/' + version + '/me/messages?access_token=' + encodeURIComponent(token), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ recipient: { id: recipientId }, messaging_type: 'RESPONSE', message: { text: process.env.MESSENGER_AUTO_REPLY_TEXT || 'Thanks for messaging EFoot King! We have received your message and will reply shortly.' } }) });
  if (!response.ok) console.error('Messenger auto-reply failed:', response.status, await response.text());
  else console.log('Messenger automatic reply sent.');
}

app.get('/webhooks/messenger', (req, res) => {
  const verifyToken = process.env.META_VERIFY_TOKEN;
  if (req.query['hub.mode'] === 'subscribe' && verifyToken && safeEqual(req.query['hub.verify_token'], verifyToken)) return res.status(200).send(String(req.query['hub.challenge'] || ''));
  return res.sendStatus(403);
});

app.post('/webhooks/messenger', (req, res) => {
  if (!verifyMessengerSignature(req)) return res.sendStatus(401);
  if (req.body?.object !== 'page') return res.sendStatus(404);
  res.sendStatus(200);
  for (const entry of req.body.entry || []) for (const event of entry.messaging || []) {
    if (event.message && !event.message.is_echo && event.sender?.id && !event.message.is_deleted) sendMessengerReply(event.sender.id, event.message.mid).catch(error => console.error('Messenger reply error:', error.message));
  }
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
  if (!verifyMetaSignature(req)) return res.sendStatus(401);
  // Acknowledge quickly; process message events asynchronously.
  res.sendStatus(200);
  const entries = req.body?.entry || [];
  for (const entry of entries) {
    for (const change of entry.changes || []) {
      const value = change.value || {};
      const phoneNumberId = value.metadata?.phone_number_id || process.env.WHATSAPP_PHONE_NUMBER_ID;
      for (const message of value.messages || []) {
        if (message.type === "text" && message.from) {
          sendAutomaticReply(message.from, phoneNumberId, message.id).catch(error => {
            console.error("WhatsApp auto-reply error:", error.message);
          });
        }
      }
    }
  }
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
