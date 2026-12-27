// Kavach360 - Core Phishing, UPI QR & Cyber Threat Detection Engine

function analyzeUrl(inputUrl) {
  let score = 0;
  const alerts = [];

  let url = inputUrl.trim();
  if (!url.startsWith("http://") && !url.startsWith("https://")) {
    url = "http://" + url;
  }

  let parsed;
  try {
    parsed = new URL(url);
  } catch (err) {
    return { target: inputUrl, riskScore: 100, status: "High Risk", alerts: ["Invalid or broken URL format"] };
  }

  const domain = parsed.hostname.toLowerCase();

  // 1. SSL Check
  if (parsed.protocol === "http:") {
    score += 25;
    alerts.push("Unsecured HTTP link (Missing SSL encryption)");
  }

  // 2. Direct IP Address Check
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(domain)) {
    score += 40;
    alerts.push("Direct IP address used instead of a verified domain");
  }

  // 3. Phishing Keywords Check
  const scamKeywords = ["kyc", "verify", "upi", "refund", "bank", "update", "free", "login", "reward", "block"];
  const foundWords = scamKeywords.filter((word) => url.toLowerCase().includes(word));
  if (foundWords.length > 0) {
    score += foundWords.length * 15;
    alerts.push(`Phishing keywords detected: ${foundWords.join(", ")}`);
  }

  // 4. Typosquatting Check
  if ((domain.match(/-/g) || []).length >= 2 || (domain.match(/\./g) || []).length >= 3) {
    score += 20;
    alerts.push("Suspicious subdomain or hyphen pattern (Typosquatting risk)");
  }

  const riskScore = Math.min(score, 100);
  const status = riskScore >= 65 ? "High Risk" : riskScore >= 30 ? "Suspicious" : "Safe";

  return {
    target: url,
    riskScore,
    status,
    alerts: alerts.length ? alerts : ["No immediate cyber threats detected"]
  };
}

function analyzeUpiQr(qrPayload) {
  let score = 0;
  const alerts = [];
  const data = qrPayload.trim();

  if (!data.startsWith("upi://pay")) {
    return { target: data, riskScore: 85, status: "High Risk", alerts: ["Unrecognized or non-standard UPI QR payload"] };
  }

  const params = new URLSearchParams(data.split("?")[1] || "");
  const pa = params.get("pa") || ""; // Payee VPA
  const mc = params.get("mc") || ""; // Merchant Code
  const am = params.get("am") || ""; // Amount

  if (!pa.includes("@")) {
    score += 50;
    alerts.push("Invalid UPI VPA address");
  }

  if (!mc) {
    score += 30;
    alerts.push("Personal account QR (No verified Merchant Code) — verify receiver name before paying");
  }

  if (am && parseFloat(am) > 0) {
    score += 20;
    alerts.push(`Pre-filled amount (₹${am}) detected — ensure you authorized this exact amount`);
  }

  const riskScore = Math.min(score, 100);
  const status = riskScore >= 65 ? "High Risk" : riskScore >= 30 ? "Suspicious" : "Safe";

  return {
    target: pa || data,
    riskScore,
    status,
    alerts: alerts.length ? alerts : ["Verified standard UPI payment request"]
  };
}

module.exports = { analyzeUrl, analyzeUpiQr };`````