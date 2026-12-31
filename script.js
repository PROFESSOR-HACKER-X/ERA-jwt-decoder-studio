"use strict";
// Offline JWT decoder. It decodes header + payload only; the signature is
// shown but NEVER verified, and no secret is requested or used.
const els = {
  input: document.getElementById("tokenInput"),
  error: document.getElementById("error"),
  result: document.getElementById("resultCard"),
  headerJson: document.getElementById("headerJson"),
  payloadJson: document.getElementById("payloadJson"),
  claimsBody: document.getElementById("claimsBody"),
  signature: document.getElementById("signatureText"),
  badge: document.getElementById("expiryBadge"),
  countdown: document.getElementById("countdown"),
  parts: document.getElementById("partsView")
};
const CLAIM_MEANINGS = {
  alg: "Signing algorithm (header)",
  typ: "Token type (header)",
  kid: "Key ID used to sign (header)",
  iss: "Issuer — who created the token",
  sub: "Subject — who the token is about (usually a user ID)",
  aud: "Audience — who the token is intended for",
  exp: "Expiration time — token must not be accepted after this",
  nbf: "Not before — token must not be accepted before this",
  iat: "Issued at — when the token was created",
  jti: "JWT ID — unique identifier for this token",
  name: "Full name of the subject",
  email: "Email address of the subject",
  role: "Role / permission level",
  roles: "Roles / permission levels",
  scope: "Granted permission scopes",
  azp: "Authorized party — the client the token was issued to"
};
let countdownTimer = null;
let currentExp = null;
let currentNbf = null;

function base64UrlDecode(segment) {
  let b64 = segment.replace(/-/g, "+").replace(/_/g, "/");
  while (b64.length % 4) b64 += "=";
  const binary = atob(b64); // throws on invalid characters
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return new TextDecoder("utf-8").decode(bytes);
}
function base64UrlEncodeText(text) {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  bytes.forEach((b) => { binary += String.fromCharCode(b); });
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeJwt(token) {
  const clean = token.trim().replace(/^Bearer\s+/i, "");
  if (!clean) throw new Error("Paste a JWT first, or press Sample Token to try one.");
  const parts = clean.split(".");
  if (parts.length !== 3) {
    throw new Error("A JWT must have exactly 3 parts separated by dots (header.payload.signature). This input has " + parts.length + " part" + (parts.length === 1 ? "" : "s") + ".");
  }
  let header, payload;
  try { header = JSON.parse(base64UrlDecode(parts[0])); }
  catch (e) { throw new Error("Header is not valid base64url JSON. Check the first part of the token."); }
  try { payload = JSON.parse(base64UrlDecode(parts[1])); }
  catch (e) { throw new Error("Payload is not valid base64url JSON. Check the second part of the token."); }
  if (typeof header !== "object" || header === null || Array.isArray(header)) throw new Error("Header decoded, but it is not a JSON object.");
  if (typeof payload !== "object" || payload === null || Array.isArray(payload)) throw new Error("Payload decoded, but it is not a JSON object.");
  return { header, payload, signature: parts[2], parts };
}

function humanTime(unixSeconds) {
  const d = new Date(unixSeconds * 1000);
  if (Number.isNaN(d.getTime())) return String(unixSeconds);
  return d.toLocaleString(undefined, { weekday: "short", day: "numeric", month: "short", year: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit" }) +
    " (local) · " + d.toISOString().replace("T", " ").replace(".000Z", " UTC");
}
function formatDuration(totalSeconds) {
  const s = Math.abs(Math.round(totalSeconds));
  const days = Math.floor(s / 86400), hours = Math.floor((s % 86400) / 3600);
  const mins = Math.floor((s % 3600) / 60), secs = s % 60;
  const bits = [];
  if (days) bits.push(days + "d");
  if (hours) bits.push(hours + "h");
  if (mins) bits.push(mins + "m");
  bits.push(secs + "s");
  return bits.join(" ");
}

function updateExpiry() {
  const now = Math.floor(Date.now() / 1000);
  if (currentNbf && now < currentNbf) {
    els.badge.className = "badge expired";
    els.badge.textContent = "Not yet valid";
    els.countdown.textContent = "Becomes valid in " + formatDuration(currentNbf - now) + " (nbf).";
    return;
  }
  if (!currentExp) {
    els.badge.className = "badge neutral";
    els.badge.textContent = "No exp claim";
    els.countdown.textContent = "This token carries no expiration time.";
    return;
  }
  if (now >= currentExp) {
    els.badge.className = "badge expired";
    els.badge.textContent = "Expired";
    els.countdown.textContent = "Expired " + formatDuration(now - currentExp) + " ago.";
  } else {
    els.badge.className = "badge ok";
    els.badge.textContent = "Not expired";
    els.countdown.textContent = "Expires in " + formatDuration(currentExp - now) + ".";
  }
}

function claimDisplayValue(keyName, value) {
  if ((keyName === "iat" || keyName === "exp" || keyName === "nbf") && typeof value === "number") {
    return value + " → " + humanTime(value);
  }
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function render(decoded) {
  els.error.hidden = true;
  els.result.hidden = false;
  els.headerJson.textContent = JSON.stringify(decoded.header, null, 2);
  els.payloadJson.textContent = JSON.stringify(decoded.payload, null, 2);
  els.signature.textContent = decoded.signature || "(empty signature — unsigned token)";
  els.parts.innerHTML = "";
  ["Header", "Payload", "Signature"].forEach((label, i) => {
    const span = document.createElement("span");
    const b = document.createElement("b"); b.textContent = label;
    span.appendChild(b);
    span.appendChild(document.createTextNode(decoded.parts[i] || "(empty)"));
    els.parts.appendChild(span);
  });
  els.claimsBody.innerHTML = "";
  const rows = [];
  Object.entries(decoded.header).forEach(([k, v]) => rows.push([k, v]));
  Object.entries(decoded.payload).forEach(([k, v]) => rows.push([k, v]));
  if (!rows.length) rows.push(["—", "No claims found"]);
  for (const [k, v] of rows) {
    const tr = document.createElement("tr");
    const td1 = document.createElement("td"); td1.className = "claim"; td1.textContent = k;
    const td2 = document.createElement("td"); td2.className = "value"; td2.textContent = claimDisplayValue(k, v);
    const td3 = document.createElement("td"); td3.className = "meaning"; td3.textContent = CLAIM_MEANINGS[k] || "Custom claim";
    tr.append(td1, td2, td3);
    els.claimsBody.appendChild(tr);
  }
  currentExp = typeof decoded.payload.exp === "number" ? decoded.payload.exp : null;
  currentNbf = typeof decoded.payload.nbf === "number" ? decoded.payload.nbf : null;
  clearInterval(countdownTimer);
  updateExpiry();
  countdownTimer = setInterval(updateExpiry, 1000);
}

function showError(message) {
  els.error.textContent = message;
  els.error.hidden = false;
  els.result.hidden = true;
  clearInterval(countdownTimer);
}

function runDecode() {
  try { render(decodeJwt(els.input.value)); }
  catch (e) { showError(e.message); }
}

function makeSampleToken() {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "HS256", typ: "JWT" };
  const payload = {
    sub: "1234567890",
    name: "PROFESSOR PARI",
    role: "admin",
    iat: now,
    nbf: now,
    exp: now + 3600,
    iss: "ERA | CODE X sample"
  };
  // Demo signature only — this sample is NOT cryptographically signed.
  const signature = base64UrlEncodeText("sample-signature-not-verified");
  return base64UrlEncodeText(JSON.stringify(header)) + "." +
         base64UrlEncodeText(JSON.stringify(payload)) + "." + signature;
}

document.getElementById("decodeBtn").addEventListener("click", runDecode);
els.input.addEventListener("input", () => { if (els.input.value.trim()) runDecode(); });
document.getElementById("sampleBtn").addEventListener("click", () => {
  els.input.value = makeSampleToken();
  runDecode();
});
document.getElementById("clearBtn").addEventListener("click", () => {
  els.input.value = "";
  els.error.hidden = true;
  els.result.hidden = true;
  clearInterval(countdownTimer);
  els.input.focus();
});
document.querySelectorAll("[data-copy]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const target = document.getElementById(btn.dataset.copy);
    const text = target ? target.textContent : "";
    const original = btn.textContent;
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = "Copied ✓";
    } catch (e) {
      const ta = document.createElement("textarea");
      ta.value = text; document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); btn.textContent = "Copied ✓"; }
      catch (err) { btn.textContent = "Copy failed"; }
      ta.remove();
    }
    setTimeout(() => { btn.textContent = original; }, 1600);
  });
});
