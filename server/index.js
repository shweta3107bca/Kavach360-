const express = require("express");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const { analyzeUrl, analyzeUpiQr } = require("./fraudengine");

const app = express();
app.use(cors());
app.use(express.json());

// Cyber Defense: Anti-Bot & DDoS Rate Limiter
const scanLimiter = rateLimit({
  windowMs: 1 * 60 * 1000,
  max: 30,
  message: { error: "Too many requests detected. Cyber shield active." }
});

app.get("/", (req, res) => {
  res.json({ status: "Online", platform: "Kavach360 Cyber Defense API" });
});

// Phishing URL Scan Endpoint
app.post("/api/scan-url", scanLimiter, (req, res) => {
  const { url } = req.body;
  if (!url) return res.status(400).json({ error: "URL is required" });
  const result = analyzeUrl(url);
  res.json(result);
});

// UPI QR Fraud Scan Endpoint
app.post("/api/scan-qr", scanLimiter, (req, res) => {
  const { qrData } = req.body;
  if (!qrData) return res.status(400).json({ error: "QR payload is required" });
  const result = analyzeUpiQr(qrData);
  res.json(result);
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Kavach360 Server running on port ${PORT}`));