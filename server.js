const express = require("express");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));

app.get("/health", (_req, res) => {
  res.json({ status: "ok", app: "EFoot King WhatsApp Connect" });
});

// Meta webhook verification. Use the same random verify token in Meta
// and the META_VERIFY_TOKEN environment variable on the hosting service.
app.get("/webhooks/whatsapp", (req, res) => {
  const verifyToken = process.env.META_VERIFY_TOKEN;
  const mode = req.query["hub.mode"];
  const token = req.query["hub.verify_token"];
  const challenge = req.query["hub.challenge"];

  if (mode === "subscribe" && verifyToken && token === verifyToken) {
    return res.status(200).send(String(challenge || ""));
  }
  return res.sendStatus(403);
});

// Incoming WhatsApp events. This starter logs events only; persistent
// conversations and authenticated agent replies will be added next.
app.post("/webhooks/whatsapp", (req, res) => {
  console.log("WhatsApp webhook event received");
  console.log(JSON.stringify(req.body));
  res.sendStatus(200);
});

app.get("*", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`EFoot King WhatsApp Connect listening on port ${PORT}`);
});