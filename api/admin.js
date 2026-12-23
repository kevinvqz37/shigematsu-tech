// Owner sign-in page for the admin pages. GET shows the form; POST checks FM_ADMIN_TOKEN and sets
// the session cookie (see api/_admin.js), then shows links to the admin pages.
const { cookieOk, tokenOk, setSession } = require("./_admin");
const { LINKS } = require("./go");
const { initializeApp, getApps, cert } = require("firebase-admin/app");
const { getFirestore } = require("firebase-admin/firestore");

// Scan / click counts of the counted short links (see api/go.js), shown once signed in.
async function linkCounts() {
  try {
    if (!getApps().length) initializeApp({ credential: cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT || "{}")) });
    const db = getFirestore();
    const rows = await Promise.all(Object.keys(LINKS).map(async (code) => {
      const d = (await db.collection("linkClicks").doc(code).get()).data() || {};
      const recent = Object.entries(d.days || {}).sort().slice(-7).map(([day, n]) => `${day.slice(5)}: ${n}`).join(" · ");
      return `<li><b>${code}</b> — ${d.total || 0} visits${recent ? `<br><small style="color:#777">${recent}</small>` : ""}</li>`;
    }));
    return `<h3 style="margin-top:28px">Short links</h3><ul style="line-height:1.6">${rows.join("")}</ul>`;
  } catch (e) {
    return `<p style="color:#b00">Couldn't read link counts: ${String(e.message).replace(/[<>&]/g, "")}</p>`;
  }
}

function form(req) {
  if (req.body && typeof req.body === "object") return req.body;
  return Object.fromEntries(new URLSearchParams(String(req.body || "")));
}

const page = (body) => `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Admin</title><body style="font:16px/1.5 -apple-system,sans-serif;max-width:420px;margin:12vh auto;padding:0 16px;color:#111">${body}</body>`;

const LINKS_HTML = `<h2>Signed in</h2><ul style="line-height:2">
<li><a href="/api/mail">Email the trial list</a></li>
<li><a href="/api/trial">Trial sign-ups</a> · <a href="/api/trial?format=csv">CSV</a></li>
<li><a href="/api/feedback">Feedback</a></li></ul><p style="color:#777">Stays signed in for 12 hours on this browser.</p>`;

const FORM = (err) => `<h2>Admin sign-in</h2>${err ? `<p style="color:#b00">${err}</p>` : ""}
<form method="post" action="/api/admin"><input type="password" name="token" autocomplete="current-password" required placeholder="Admin token"
style="width:100%;box-sizing:border-box;padding:10px;border:1px solid #ccc;border-radius:8px;font:inherit;margin-bottom:10px">
<button style="padding:10px 16px">Sign in</button></form>`;

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Robots-Tag", "noindex");
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  if (req.method === "POST") {
    if (!tokenOk(form(req).token)) {
      await new Promise((r) => setTimeout(r, 800)); // slow down guessing
      return res.status(401).end(page(FORM("That token didn't match.")));
    }
    setSession(res);
    return res.end(page(LINKS_HTML + (await linkCounts())));
  }
  return res.end(page(cookieOk(req) ? LINKS_HTML + (await linkCounts()) : FORM("")));
};
