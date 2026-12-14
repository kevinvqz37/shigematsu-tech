// Product feedback from the site's "Send feedback" forms.
//
//   POST /api/feedback   JSON or form body: message (required), email (optional), product, lang, website (honeypot)
//                        → stored in Firestore collection "feedback"
//   GET  /api/feedback?token=<FM_ADMIN_TOKEN>   → the owner's list of recent feedback (newest first)
//
// Uses FIREBASE_SERVICE_ACCOUNT (same project as the social bot) and FM_ADMIN_TOKEN.

const crypto = require("crypto");
const { initializeApp, getApps, cert } = require("firebase-admin/app");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");

const PRODUCTS = new Set(["facemosaic", "dispatchos", "castwise", "other"]);

function db() {
  if (!getApps().length) initializeApp({ credential: cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT || "{}")) });
  return getFirestore();
}

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function sameToken(a, b) {
  if (!a || !b) return false;
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

async function readBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  if (typeof req.body === "string") {
    try { return JSON.parse(req.body); } catch (e) { return Object.fromEntries(new URLSearchParams(req.body)); }
  }
  return {};
}

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  try {
    if (req.method === "POST") {
      const b = await readBody(req);
      if (b.website) return res.status(200).json({ ok: true }); // honeypot: bots fill every field
      const message = String(b.message || "").trim().slice(0, 4000);
      const email = String(b.email || "").trim().slice(0, 200);
      if (message.length < 3) return res.status(400).json({ ok: false, error: "Please write a message." });
      if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ ok: false, error: "That email address doesn't look right." });
      const product = PRODUCTS.has(b.product) ? b.product : "other";
      await db().collection("feedback").add({
        message, email, product,
        lang: String(b.lang || "").slice(0, 8),
        page: String(req.headers.referer || "").slice(0, 300),
        country: String(req.headers["x-vercel-ip-country"] || ""),
        created: FieldValue.serverTimestamp(),
      });
      return res.status(200).json({ ok: true });
    }

    if (req.method === "GET") {
      const url = new URL(req.url, "http://x");
      if (!sameToken(url.searchParams.get("token"), process.env.FM_ADMIN_TOKEN)) return res.status(404).end("Not found");
      const snap = await db().collection("feedback").orderBy("created", "desc").limit(200).get();
      let rows = "";
      snap.forEach((d) => {
        const f = d.data();
        const when = f.created ? f.created.toDate().toISOString().replace("T", " ").slice(0, 16) : "";
        rows += `<tr><td>${esc(when)}</td><td>${esc(f.product)}<br><small>${esc(f.lang)} ${esc(f.country)}</small></td>` +
          `<td>${f.email ? `<a href="mailto:${esc(f.email)}">${esc(f.email)}</a>` : "–"}</td><td style="white-space:pre-wrap">${esc(f.message)}</td></tr>`;
      });
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.setHeader("X-Robots-Tag", "noindex");
      return res.end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Feedback</title><style>body{font:14px -apple-system,sans-serif;margin:16px;color:#111}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ddd;padding:6px;text-align:left;vertical-align:top}small{color:#777}</style>
<h2>Feedback (${snap.size})</h2><table><tr><th>When (UTC)</th><th>Product</th><th>Email</th><th>Message</th></tr>${rows}</table>`);
    }

    res.setHeader("Allow", "GET, POST");
    return res.status(405).end();
  } catch (e) {
    return res.status(500).json({ ok: false, error: "Couldn't save your feedback right now. Please try again later." });
  }
};
