// The owner's page for emailing the FaceMosaic trial list.
//   GET  /api/mail?token=<FM_ADMIN_TOKEN>   → write a message, send a test to yourself, then send to the list
//   POST /api/mail                           → (from that page) token, subject, body, audience, action=test|send, test_to, sure
// Unsubscribed addresses are always skipped. Every email carries an unsubscribe link.
const crypto = require("crypto");
const { FieldValue } = require("firebase-admin/firestore");
const { db, configured, esc, leadId, message, sendBatch } = require("./_mail");

function tokenOk(t) {
  const a = Buffer.from(String(t || "")), b = Buffer.from(String(process.env.FM_ADMIN_TOKEN || ""));
  return b.length > 0 && a.length === b.length && crypto.timingSafeEqual(a, b);
}

function form(req) {
  if (req.body && typeof req.body === "object") return req.body;
  return Object.fromEntries(new URLSearchParams(String(req.body || "")));
}

async function audience(which) {
  const snap = await db().collection("trialLeads").get();
  const out = [];
  snap.forEach((d) => {
    const f = d.data();
    if (f.unsubscribed || !f.consent || !f.email) return;
    if (which === "en" && f.lang === "ja") return;
    if (which === "ja" && f.lang !== "ja") return;
    out.push({ email: f.email, lang: f.lang === "ja" ? "ja" : "en", id: d.id });
  });
  return out;
}

function page(token, counts, note, v = {}) {
  const inp = "width:100%;box-sizing:border-box;padding:10px;border:1px solid #ccc;border-radius:8px;font:inherit";
  return `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Email the trial list</title>
<body style="font:15px/1.5 -apple-system,sans-serif;max-width:680px;margin:24px auto;padding:0 16px;color:#111">
<h2>Email the FaceMosaic trial list</h2>
${configured() ? "" : `<p style="background:#fde8e8;padding:10px;border-radius:8px">Sending isn't set up yet: add <b>RESEND_API_KEY</b> and <b>MAIL_FROM</b> in Vercel → Settings → Environment Variables, then redeploy.</p>`}
${note ? `<p style="background:#eef6ee;padding:10px;border-radius:8px">${note}</p>` : ""}
<p>Subscribed: <b>${counts.all}</b> (English ${counts.en} · Japanese ${counts.ja}). Unsubscribed people are never emailed.</p>
<form method="post" action="/api/mail" style="display:flex;flex-direction:column;gap:12px">
<input type="hidden" name="token" value="${esc(token)}">
<label>Send to <select name="audience" style="padding:8px"><option value="all">Everyone</option><option value="en"${v.audience === "en" ? " selected" : ""}>English sign-ups</option><option value="ja"${v.audience === "ja" ? " selected" : ""}>Japanese sign-ups</option></select></label>
<label>Subject<input name="subject" required maxlength="150" value="${esc(v.subject || "")}" style="${inp}"></label>
<label>Message (plain text; a blank line starts a new paragraph; links work)<textarea name="body" required rows="12" style="${inp}">${esc(v.body || "")}</textarea></label>
<label>Test address <input name="test_to" type="email" value="${esc(v.test_to || "")}" style="${inp}"></label>
<div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center">
<button name="action" value="test" style="padding:10px 16px">Send a test to me</button>
<label><input type="checkbox" name="sure" value="1"> I checked the test</label>
<button name="action" value="send" style="padding:10px 16px;background:#d6453b;color:#fff;border:0;border-radius:8px">Send to the list</button>
</div></form></body>`;
}

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Robots-Tag", "noindex");
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  try {
    const b = req.method === "POST" ? form(req) : {};
    const token = req.method === "POST" ? b.token : new URL(req.url, "http://x").searchParams.get("token");
    if (!tokenOk(token)) return res.status(404).end("Not found");
    const all = await audience("all");
    const counts = { all: all.length, en: all.filter((x) => x.lang === "en").length, ja: all.filter((x) => x.lang === "ja").length };
    if (req.method !== "POST") return res.end(page(token, counts, ""));

    const subject = String(b.subject || "").trim().slice(0, 150), body = String(b.body || "").trim();
    const which = ["en", "ja"].includes(b.audience) ? b.audience : "all";
    if (!subject || !body) return res.end(page(token, counts, "Write a subject and a message first.", b));
    if (!configured()) return res.end(page(token, counts, "Sending isn't set up yet (see the note above).", b));

    if (b.action === "test") {
      const to = String(b.test_to || "").trim();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to)) return res.end(page(token, counts, "Enter a test address.", b));
      await sendBatch([message(to, "[TEST] " + subject, body, which === "ja" ? "ja" : "en", leadId(to))]);
      return res.end(page(token, counts, `Test sent to ${esc(to)}. Check it, tick “I checked the test”, then send to the list.`, b));
    }
    if (b.action === "send") {
      if (!b.sure) return res.end(page(token, counts, "Send a test first, then tick “I checked the test”.", b));
      const list = await audience(which);
      if (!list.length) return res.end(page(token, counts, "Nobody to send to.", b));
      const sent = await sendBatch(list.map((x) => message(x.email, subject, body, x.lang, x.id)));
      await db().collection("mailings").add({ subject, body, audience: which, sent, at: FieldValue.serverTimestamp() });
      return res.end(page(token, counts, `Sent to ${sent} ${sent === 1 ? "person" : "people"}.`));
    }
    return res.end(page(token, counts, "", b));
  } catch (e) {
    return res.status(500).end(`Error: ${esc(e.message)}`);
  }
};
